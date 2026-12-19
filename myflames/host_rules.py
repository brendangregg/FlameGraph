"""Host rules, Health Host family, and SQL-to-host cross-checks.

Pure diagnostic evaluation of a ``host-1.0`` report (from ``host_metrics``)
optionally joined with Health's SQL snapshot (``sql = {"variables": ...,
"status": ..., "status_rates": ...}``).

Every threshold in :data:`RULES` has an explicit source in Linux kernel
documentation, Linux manual pages, or the MySQL / MariaDB server source and
manuals. Where no authoritative threshold exists, the rule states
``"no threshold: compare with this server's usual values"`` (matching
``health.RULES["none"]``) and returns status ``"info"``. Null or unreadable
values return status ``"unknown"`` with the matching ``unreadable`` reason when
available.

Host and server strings are untrusted text and are stripped of control
characters before interpolation.
"""
import re

from . import health
from .perf_common import _bytes_text, _count_text, _number, _round, _version_tuple
from .server_info import product_identity

SCHEMA_VERSION = "host-rules-1.0"

#: Variables and status names cross_checks reads from sql when available.
SQL_VARIABLES = (
    "version",
    "version_comment",
    "villagesql_server_version",
    "duckdb_mode",
    "duckdb_memory_limit",
    "innodb_buffer_pool_size",
    "innodb_log_buffer_size",
    "innodb_log_file_mmap",
    "key_buffer_size",
    "query_cache_size",
    "aria_pagecache_buffer_size",
    "internal_tmp_mem_storage_engine",
    "temptable_max_ram",
    "temptable_max_mmap",
    "sort_buffer_size",
    "join_buffer_size",
    "read_buffer_size",
    "read_rnd_buffer_size",
    "thread_stack",
    "net_buffer_length",
    "binlog_cache_size",
    "binlog_stmt_cache_size",
    "log_bin",
    "tmp_table_size",
    "tmp_memory_table_size",
    "max_heap_table_size",
    "max_connections",
    "table_open_cache",
    "open_files_limit",
    "back_log",
    "extra_max_connections",
    "table_open_cache_instances",
    "slave_parallel_threads",
    "innodb_flush_method",
    "innodb_data_file_buffering",
    "innodb_log_file_buffering",
    "innodb_data_file_write_through",
    "innodb_log_file_write_through",
    "datadir",
    "innodb_dedicated_server",
    "innodb_flush_log_at_trx_commit",
    "innodb_temp_tablespaces_dir",
    "internal_tmp_disk_storage_engine",
    "innodb_data_home_dir",
    "innodb_temp_data_file_path",
)

SQL_STATUS = (
    "Threads_running",
    "Threads_connected",
    "Max_used_connections",
    "Open_files",
    "Innodb_num_open_files",
    "Innodb_os_log_fsyncs",
    "Innodb_data_fsyncs",
    "Innodb_os_log_pending_fsyncs",
    "Innodb_data_pending_fsyncs",
    "Innodb_log_writes",
    "Created_tmp_disk_tables",
    "Slaves_running",
)

_DB_ROLES = ("datadir", "redo", "binlog", "tmpdir")

#: Authoritative Linux sysctl defaults for context in setting entries.
_KERNEL_DEFAULTS = {
    "vm.swappiness": "60",
    "vm.dirty_ratio": "20",
    "vm.dirty_background_ratio": "10",
    "vm.dirty_bytes": "0",
    "vm.dirty_background_bytes": "0",
    "vm.overcommit_memory": "0",
    "vm.overcommit_ratio": "50",
    "net.core.somaxconn": "4096",
    "net.ipv4.tcp_keepalive_time": "7200",
}

_NO_THRESHOLD = health.RULES["none"]

RULES = {
    "cpu_steal": {
        "title": "CPU steal",
        "rule": _NO_THRESHOLD,
        "why": (
            "Steal time is CPU time the hypervisor gave to other virtual machines while a virtual CPU had a runnable "
            "task. Sustained steal starves query execution without mysqld appearing busy inside the guest."
        ),
        "caveat": (
            "Bare-metal hosts always report 0%. Small bursts on shared virtualized hosts can occur without impacting "
            "latency, and kernel documentation sets no universal percentage cutoff."
        ),
        "source": "Linux kernel Documentation/filesystems/proc.rst and proc_stat(5) (steal field in /proc/stat).",
        "settings": [],
    },
    "cpu_iowait": {
        "title": "CPU iowait",
        "rule": _NO_THRESHOLD,
        "why": (
            "iowait estimates CPU idle time while at least one task initiated on that CPU waited for block I/O. "
            "Elevated iowait alongside high device await or I/O pressure points to storage wait."
        ),
        "caveat": (
            "proc_stat(5) explicitly documents that iowait is not reliable: another task can run while I/O is "
            "pending (hiding wait), multi-core attribution is approximate, and the counter can decrease. Prefer "
            "I/O PSI and block device await."
        ),
        "source": "Linux kernel Documentation/filesystems/proc.rst and proc_stat(5) (iowait reliability notes).",
        "settings": [],
    },
    "cpu_pressure": {
        "title": "CPU pressure (PSI)",
        "rule": _NO_THRESHOLD,
        "why": (
            "PSI CPU 'some' measures the percentage of wall time in which at least one task was stalled waiting for "
            "CPU time rather than running."
        ),
        "caveat": (
            "Host /proc/pressure/cpu exports only 'some' (not 'full'), and PSI documentation defines no universal "
            "percentage threshold because acceptable stall depends on latency targets."
        ),
        "source": "Linux kernel Documentation/accounting/psi.rst (/proc/pressure/cpu).",
        "settings": [],
    },
    "memory_pressure": {
        "title": "Memory pressure (PSI)",
        "rule": _NO_THRESHOLD,
        "why": (
            "PSI memory 'some' tracks time with at least one task stalled in memory reclaim or paging; 'full' tracks "
            "time when all non-idle tasks stalled simultaneously on memory."
        ),
        "caveat": (
            "Kernel PSI documentation sets no universal percentage threshold. Any non-zero 'full' value means "
            "periods where no productive CPU work progressed due to memory reclaim or thrashing."
        ),
        "source": "Linux kernel Documentation/accounting/psi.rst (/proc/pressure/memory).",
        "settings": ["vm.swappiness"],
    },
    "io_pressure": {
        "title": "I/O pressure (PSI)",
        "rule": _NO_THRESHOLD,
        "why": (
            "PSI I/O 'some' tracks time with at least one task blocked on block I/O; 'full' tracks time when all "
            "non-idle tasks stalled on I/O simultaneously."
        ),
        "caveat": (
            "Kernel PSI documentation sets no universal percentage threshold; synchronous log flushes and "
            "checkpoints on busy write workloads normally generate some I/O wait."
        ),
        "source": "Linux kernel Documentation/accounting/psi.rst (/proc/pressure/io).",
        "settings": [],
    },
    "run_queue": {
        "title": "Run queue against CPUs",
        "rule": "watch when runnable tasks (procs_running) exceed logical CPUs",
        "why": (
            "Each logical CPU can run at most one task at a time. When procs_running exceeds host logical CPUs, "
            "runnable threads wait in the scheduler run queue for CPU time."
        ),
        "caveat": (
            "procs_running in /proc/stat is an instantaneous sample at read time (it includes the reading process and "
            "short spikes). Kernel documentation defines no universal problem multiplier above CPU count."
        ),
        "source": "Linux kernel Documentation/filesystems/proc.rst and proc_stat(5) (procs_running); health.py RULES['threads_running'].",
        "settings": [],
    },
    "memory_available": {
        "title": "Available host memory",
        "rule": _NO_THRESHOLD,
        "why": (
            "MemAvailable estimates physical memory available for new allocations without swapping, accounting for "
            "free pages, reclaimable slab, file page cache, and zone low watermarks."
        ),
        "caveat": (
            "Kernel documentation defines no percentage cutoff for MemAvailable because it already subtracts zone "
            "low watermarks. Inside a cgroup with memory.max, the cgroup can OOM while host MemAvailable looks high."
        ),
        "source": "Linux kernel Documentation/filesystems/proc.rst (/proc/meminfo MemAvailable); Documentation/admin-guide/cgroup-v2.rst.",
        "settings": ["vm.overcommit_memory", "vm.overcommit_ratio"],
    },
    "swap_activity": {
        "title": "Swap in and out rates",
        "rule": (
            "ok when swap_in_pages == 0 and swap_out_pages == 0; info (context) when swap_in_pages > 0 alone; "
            "watch when swap_out_pages > 0 or when both swap_in_pages > 0 and swap_out_pages > 0"
        ),
        "why": (
            "Paging anonymous database memory to swap (pswpout) and faulting it back in from disk (pswpin) adds disk "
            "latency to memory accesses and can stall InnoDB threads."
        ),
        "caveat": (
            "Activity is decided on raw window page deltas (pswpin and pswpout) so single-page events are not hidden "
            "when per-second rates round to 0.0/s. Cold anonymous pages can be paged out under vm.swappiness > 0, and "
            "short bursts of swapping in and out during a window can be harmless; swap-in alone provides context on "
            "previously swapped pages returning to RAM. If swap is disabled (swap_total_bytes = 0), deltas are 0 but "
            "the host has no swap buffer before OOM."
        ),
        "source": (
            "Linux kernel Documentation/filesystems/proc.rst (/proc/vmstat pswpin/pswpout, /proc/meminfo SwapTotal), "
            "Documentation/admin-guide/sysctl/vm.rst (swappiness), and MySQL 8.4 Reference Manual (Memory Use / InnoDB Buffer Pool)."
        ),
        "settings": ["vm.swappiness"],
    },
    "mysqld_rss": {
        "title": "mysqld resident memory and swap",
        "rule": "watch when mysqld VmSwap > 0; no threshold on RSS itself",
        "why": (
            "VmRSS is the total resident memory (RssAnon + RssFile + RssShmem): RssAnon tracks resident anonymous "
            "memory, RssFile tracks file-backed pages, RssShmem tracks resident shared memory (SysV shared memory, "
            "tmpfs mappings, and shared anonymous mappings), and VmSwap tracks anonymous private pages paged out to "
            "swap (excluding shmem swap)."
        ),
        "caveat": (
            "RSS accounting in /proc/<pid>/status is updated asynchronously for scalability (proc.rst), and "
            "VmSwap may be omitted if swap is disabled in the kernel. When VmRSS is null, total RSS is summed only "
            "when RssAnon, RssFile, and RssShmem are all known; a missing component is never treated as zero. Compare "
            "RSS against RAM or cgroup limits in the memory budget cross-check."
        ),
        "source": (
            "Linux kernel refs/linux/Documentation_filesystems_proc.rst:257-270 and "
            "proc_pid_status(5):199-235,260-264 (VmRSS, RssAnon, RssFile, RssShmem, VmSwap, oom_score_adj)."
        ),
        "settings": ["vm.swappiness"],
    },
    "cgroup_cpu_throttling": {
        "title": "cgroup CPU throttling",
        "rule": (
            "ok when leaf and ancestor throttled_periods == 0 and throttled_usec == 0; "
            "watch when raw leaf or ancestor throttled_periods > 0 or throttled_usec > 0"
        ),
        "why": (
            "When mysqld runs inside a cgroup with a CPU bandwidth quota (cpu.max) on its cgroup or any ancestor "
            "closer to the root, exhausting the quota pauses all threads in that subtree until the next period. "
            "cpu.stat nr_throttled and throttled_usec are non-hierarchical and exclude throttling inherited from "
            "ancestor cgroups."
        ),
        "caveat": (
            "Any throttling is decided on raw deltas (throttled_periods, throttled_usec), never rounded rates. "
            "cpu.max may be absent when the CPU controller is not enabled in the parent's cgroup.subtree_control, or "
            "set to 'max' (unlimited), which differs from an unreadable cpu.max (unknown). Kernel cgroup v2 "
            "documentation defines no separate problem cutoff above zero throttling."
        ),
        "source": (
            "Linux kernel refs/linux/Documentation_admin-guide_cgroup-v2.rst:134-141,455-490,1154-1165,1214-1224 "
            "(hierarchical restrictions, subtree_control, non-hierarchical cpu.stat, cpu.max)."
        ),
        "settings": [],
    },
    "cgroup_memory_limit": {
        "title": "cgroup memory limit",
        "rule": (
            "ok when below effective limits and memory.events max/high == 0 (or states unlimited with zero events); "
            "watch when memory.events high > 0 or usage >= effective memory.high; "
            "problem when memory.events max > 0 or usage >= effective memory.max"
        ),
        "why": (
            "cgroup v2 limits are hierarchical and restrictions set by ancestor cgroups cannot be overridden: the "
            "effective memory.high and memory.max are the tightest finite values across the leaf and its ancestors. "
            "memory.high throttles processes with direct reclaim; memory.max invokes the cgroup OOM killer."
        ),
        "caveat": (
            "memory.events counters ('high' and 'max') are cumulative since cgroup creation and hierarchical over "
            "descendants. Unreadable limit files or null memory.events keys are reported as unknown rather than "
            "unlimited or zero."
        ),
        "source": (
            "Linux kernel refs/linux/Documentation_admin-guide_cgroup-v2.rst:134-141,455-490,1328-1333,1381-1390,"
            "1407-1415,1499-1527 (hierarchical limits, subtree_control, memory.current, memory.high, memory.max, memory.events)."
        ),
        "settings": [],
    },
    "oom_kills": {
        "title": "OOM kills",
        "rule": "ok when oom == 0 and oom_kill == 0; watch when oom > 0 and oom_kill == 0; problem when oom_kill > 0",
        "why": (
            "memory.events oom counts times the cgroup hit its memory limit and invoked OOM handling; oom_kill counts "
            "processes in the cgroup terminated by any OOM killer."
        ),
        "caveat": (
            "memory.events counts are cumulative for the cgroup lifetime and hierarchical over descendants, not only "
            "the sample window, and exclude system-wide OOM kills outside mysqld's cgroup (recorded in the kernel "
            "log). Null event keys are unknown, never zero."
        ),
        "source": (
            "Linux kernel refs/linux/Documentation_admin-guide_cgroup-v2.rst:1499-1508,1529-1539 "
            "(memory.events oom and oom_kill); proc(5) (oom_score_adj)."
        ),
        "settings": [],
    },
    "disk_free_space": {
        "title": "Free space for datadir, binlog, redo and tmpdir",
        "rule": "ok when free_bytes > 0 and free_inodes > 0; problem when free_bytes == 0 or free_inodes == 0 (ENOSPC)",
        "why": (
            "Running out of space or inodes on datadir, redo, binlog, or tmpdir fails InnoDB writes, DDL, and "
            "temporary file writes with ENOSPC and stalls binary logging waiting for free space."
        ),
        "caveat": (
            "statvfs f_bavail reports blocks available to unprivileged users (excluding root-reserved blocks, e.g. 5% "
            "default in mkfs.ext4(8)). No universal percentage threshold exists above zero; plan headroom against "
            "table growth, redo capacity, and binary log retention. Free space is judged only when mysqld and the "
            "reader see the same mount at that path (filesystem_view \"same\"): mount points are relative to each process's "
            "root, so mysqld in a container or chroot can see a different filesystem at the same path."
        ),
        "source": (
            "POSIX statvfs(3), mkfs.ext4(8) (-m reserved blocks), Linux proc_pid_mountinfo(5) field 5 (mount point "
            "relative to the process's root directory), "
            "mysql-server 9.7.0 sql/binlog.cc:3800 (MY_WAIT_IF_FULL), mysys/my_write.cc:143-151, "
            "storage/innobase/os/os0file.cc:2775-2776, storage/innobase/handler/ha_innodb.cc:2204-2211, "
            "storage/innobase/handler/handler0alter.cc:385-393, and "
            "mariadb-server 13.0.1 sql/log.cc:3765-3766."
        ),
        "settings": [],
    },
    "disk_latency": {
        "title": "Device latency behind datadir",
        "rule": _NO_THRESHOLD,
        "why": (
            "read_await_ms and write_await_ms measure average kernel-observed time per completed I/O request (queue "
            "time plus device service time) for the block device backing datadir. An await is null when no request "
            "of that kind completed in the window; in_flight is the number of requests still in progress at the end."
        ),
        "caveat": (
            "Acceptable latency differs by orders of magnitude across NVMe, local SATA SSD, cloud block volumes, and "
            "rotational HDDs, so kernel iostats documentation defines no universal threshold. Also inspect separate "
            "redo or binlog devices if mounted separately. When no request completed in the window, the check is "
            "watch if requests were still in flight (outstanding requests, none finished: a stall or a long request, "
            "which one sample cannot tell apart) and ok if nothing was in flight (no I/O completed in the window)."
        ),
        "source": (
            "Linux kernel Documentation/admin-guide/iostats.rst:42-73 (fields 1, 4, 5 and 8 count completed "
            "requests; field 9 is I/Os currently in progress) and Documentation/ABI/testing/sysfs-block."
        ),
        "settings": [],
    },
    "disk_utilization": {
        "title": "Device utilization behind datadir",
        "rule": _NO_THRESHOLD,
        "why": (
            "Utilization is about the share of the window the kernel accounted the device as busy (iostats field 10, "
            "milliseconds spent doing I/Os; column 13 of /proc/diskstats), reported alongside queue depth and "
            "queue settings."
        ),
        "caveat": (
            "Since Linux 5.0 the busy-time counter counts jiffies in which a request started or completed, so it "
            "can miss time when requests overlap and run longer than 2 jiffies: utilization is approximate and can "
            "undercount. For parallel SSD, NVMe, and RAID devices, any non-zero in-flight request counts as busy, so "
            "utilization can approach 100% long before hardware queue saturation; judge saturation together with "
            "await and queue_depth."
        ),
        "source": (
            "Linux kernel Documentation/admin-guide/iostats.rst:75-80 (field 10 ms doing I/O and the Linux 5.0 "
            "accounting note) and :82 (field 11 weighted ms)."
        ),
        "settings": [],
    },
    "listen_overflows": {
        "title": "Listen queue overflows",
        "rule": "ok when listen_overflows == 0 and listen_drops == 0; watch when listen_drops > 0 alone; problem when listen_overflows > 0",
        "why": (
            "TcpExtListenOverflows increments when a listening socket's accept queue is full, both when a new "
            "connection request arrives and when the kernel creates the child socket after the handshake, so new "
            "connections were refused or delayed."
        ),
        "caveat": (
            "TcpExtListenDrops increments alongside ListenOverflows and also on other listening-socket drops such "
            "as memory allocation failures. Both counters cover every listening socket in mysqld's network "
            "namespace (/proc/<pid>/net/netstat), not one port. With tcp_abort_on_overflow=0 (the default) "
            "connections caught in a burst overflow can recover, so an overflow does not prove that clients failed "
            "for good. net.core.somaxconn is per network namespace: it is shown only when mysqld's namespace is "
            "confirmed to be the reader's or the comparison is unconfirmed (with a caveat)."
        ),
        "source": (
            "Linux kernel Documentation/networking/snmp_counter.rst (TcpExtListenOverflows, TcpExtListenDrops), "
            "net/ipv4/tcp_ipv4.c:1819 (tcp_v4_syn_recv_sock), Documentation/networking/ip-sysctl.rst:356-362 "
            "(tcp_abort_on_overflow)."
        ),
        "settings": ["net.core.somaxconn"],
    },
    "tcp_retransmits": {
        "title": "TCP retransmissions",
        "rule": _NO_THRESHOLD,
        "why": (
            "RetransSegs / OutSegs from /proc/<pid>/net/snmp measures the share of outgoing TCP segments retransmitted due "
            "to packet loss, congestion, or loss-recovery probes."
        ),
        "caveat": (
            "Kernel SNMP documentation defines no universal retransmission percentage threshold; WAN/cross-AZ links, "
            "Tail Loss Probes, and SACK retransmits differ from local LAN traffic. Counters are in mysqld's network "
            "namespace."
        ),
        "source": "Linux kernel Documentation/networking/snmp_counter.rst and /proc/<pid>/net/snmp (Tcp RetransSegs, OutSegs).",
        "settings": ["net.ipv4.tcp_keepalive_time"],
    },
    # ---- cross-checks (host + sql) ----
    "memory_budget_vs_host": {
        "title": "Memory sizing estimate vs host limit",
        "rule": (
            "ok when the sizing estimate is <= effective memory limit (host RAM or tighter cgroup memory.max / "
            "memory.high), with the stated omissions; watch when it exceeds the limit"
        ),
        "why": (
            "Sums configured global buffers (InnoDB buffer pool, redo log buffer, key buffer, plus MariaDB Aria/query "
            "cache or MySQL TempTable RAM cap) plus one instance of each per-session buffer times max_connections. "
            "This sizing estimate is not an upper bound and does not prove headroom; it is compared with the tightest "
            "known limit among host RAM, effective cgroup memory.max, and effective cgroup memory.high."
        ),
        "caveat": (
            "It leaves out several join or sort buffers per query, TempTable mmap, and other server memory. "
            "It is not measured usage or proof of headroom. When cgroup memory limits cannot be read (unknown), "
            "host RAM is shown for comparison without returning ok."
        ),
        "source": (
            "server_checks._memory_budget; MySQL 8.4 Manual (How MySQL Uses Memory); mysql-server 9.7.0 "
            "sql/sql_connect.cc:629-630 and sql-common/net_serv.cc:159; mariadb-server 13.0.1 "
            "sql/sql_connect.cc:1157 and sql-common/net_serv.cc:159; "
            "M/sql/binlog.cc:1158-1160, M/sql/sys_vars.cc:5188-5215; Ma/storage/innobase/log/log0log.cc:358-368; "
            "Linux refs/linux/Documentation_admin-guide_cgroup-v2.rst:134-141,455-490,1381-1390,1407-1415 "
            "(hierarchical memory.high, memory.max)."
        ),
        "settings": [
            "innodb_buffer_pool_size",
            "innodb_log_buffer_size",
            "key_buffer_size",
            "temptable_max_ram",
            "sort_buffer_size",
            "join_buffer_size",
            "read_buffer_size",
            "read_rnd_buffer_size",
            "thread_stack",
            "net_buffer_length",
            "binlog_cache_size",
            "binlog_stmt_cache_size",
            "tmp_table_size",
            "max_heap_table_size",
            "max_connections",
        ],
    },
    "open_files_limit_vs_os": {
        "title": "open_files_limit against /proc/<pid>/limits",
        "rule": (
            "ok when open_files_limit <= soft RLIMIT_NOFILE and meets the calculated base target; watch when "
            "open_files_limit is below that target; problem when open_files_limit > soft RLIMIT_NOFILE; "
            "unknown target when required SQL inputs are missing"
        ),
        "why": (
            "MySQL requests max(10 + max_connections + table_open_cache * 2, max_connections * 5, "
            "open_files_limit or 5000 when open_files_limit is 0). MariaDB's base request is "
            "max(30 + max_connections + extra_max_connections + table_open_cache * 2 * table_open_cache_instances, "
            "(max_connections + extra_max_connections) * 5, open_files_limit). When the request exceeds the hard "
            "limit and setrlimit fails, the server keeps its original soft limit."
        ),
        "caveat": (
            "Changing systemd LimitNOFILE or limits.conf requires a server restart. Runtime prlimit changes or soft "
            "caps below effective open_files_limit cause EMFILE ('Too many open files'). The target uses current "
            "SQL values, which may already have been reduced at startup; the original request is unknown. "
            "MariaDB's base formula excludes optional thread-pool descriptors."
        ),
        "source": (
            "mysql-server 9.7.0 sql/mysqld.cc:10737-10813, mysys/my_file.cc:86-99; "
            "mariadb-server 13.0.1 sql/mysqld.cc:4170-4230, mysys/my_file.c:59-73; "
            "Linux proc_pid_limits(5) (/proc/<pid>/limits Max open files)."
        ),
        "settings": ["open_files_limit", "max_connections", "table_open_cache", "extra_max_connections", "table_open_cache_instances"],
    },
    "back_log_vs_somaxconn": {
        "title": "back_log against somaxconn and listen overflows",
        "rule": (
            "ok when back_log <= somaxconn and listen_overflows == 0; watch when back_log > somaxconn alone; "
            "problem when listen_overflows > 0"
        ),
        "why": (
            "Linux listen(2) silently truncates mysqld's back_log to net.core.somaxconn. If connection bursts fill "
            "the effective accept queue faster than mysqld accepts, the accept queue overflows, new connections are "
            "refused or delayed, and the kernel increments ListenOverflows."
        ),
        "caveat": (
            "ListenOverflows covers all listening sockets in mysqld's network namespace (/proc/<pid>/net/netstat). "
            "net.core.somaxconn is per network namespace; when mysqld runs in another namespace the comparison is unknown, and when "
            "the namespace could not be confirmed the comparison carries a caveat. MySQL 5.7 defaults to "
            "min(900, 50 + max_connections / 5), with integer division. MySQL 8.0.3 through 9.3 defaults to 0, "
            "autosized to min(max_connections, 65535); early 8.0.0-8.0.2 uses the 5.7 formula. MySQL 9.4+ defaults "
            "to 10000. MariaDB auto-sizes to min(900, 50 + max_connections / 5). Matching a default does not "
            "prove how the setting was configured."
        ),
        "source": (
            "Linux listen(2) and Documentation/networking/snmp_counter.rst; "
            "mysql-server 5.7.44 sql/mysqld.cc:2955-2956; 8.0.2:3530-3531; 8.0.3:3576-3577; "
            "8.0.11:3915; 8.4.0:6704; 9.0.0:6743; 9.3.2 sql/sys_vars.cc:1119-1125, sql/mysqld.cc:6870; "
            "9.4.0 sql/sys_vars.cc:1120-1126, sql/mysqld.cc:6905; 9.7.0 sql/sys_vars.cc:1144-1150; "
            "mariadb-server 10.11.17 sql/mysqld.cc:4298-4305; 11.4.11:4226-4233; 11.8.7:4312-4319; "
            "13.0.1 sql/sys_vars.cc:526-531, sql/mysqld.cc:4263-4270."
        ),
        "settings": ["back_log", "net.core.somaxconn"],
    },
    "threads_running_vs_cpus": {
        "title": "Threads_running against CPUs and the run queue",
        "rule": (
            "Single-sample comparison: ok when both adjusted Threads_running and host procs_running <= CPUs; "
            "at most watch when either exceeds CPUs; this is not a CPU-problem threshold"
        ),
        "why": (
            "Compares database Threads_running with host runnable tasks (procs_running) and logical CPUs in a "
            "single sample. Threads_running includes waiting sessions; host runnable tasks include other processes. "
            "These counts alone cannot establish sustained CPU pressure or attribute it to database threads."
        ),
        "caveat": (
            "MySQL Threads_running counts queries waiting on locks or I/O and Health's own session; MariaDB counts "
            "all non-Sleep threads, including parallel workers. Subtract slave_parallel_threads only when "
            "Slaves_running > 0; replica I/O and SQL threads remain counted. SQL and host reads are separate "
            "point-in-time samples, and the worker adjustment is an estimate."
        ),
        "source": (
            "mysql-server 9.7.0 sql/sql_parse.cc:1835,2512; mariadb-server 13.0.1 sql/mysqld.cc:7991, "
            "sql/sql_show.cc:4119-4130, sql/slave.cc:4692,5225-5226,5475,5722, "
            "sql/rpl_parallel.cc:1252,1291,1960-1964; Linux Documentation/filesystems/proc.rst (procs_running)."
        ),
        "settings": ["slave_parallel_threads"],
    },
    "fsyncs_vs_device_latency": {
        "title": "Redo and data fsync rates against device latency",
        "rule": _NO_THRESHOLD,
        "why": (
            "Joins Innodb_os_log_fsyncs (MySQL) and Innodb_data_fsyncs rates with write_await_ms on the redo and "
            "datadir block devices to estimate serial fsync duty time and storage flush pressure."
        ),
        "caveat": (
            "MariaDB lacks Innodb_os_log_fsyncs; its Innodb_data_fsyncs counts both data-file and non-write-through "
            "redo flushes. On MySQL, Innodb_data_fsyncs also includes redo fsyncs. write_await_ms averages all block "
            "writes, not fsync cache flushes alone, and data fsyncs can run concurrently. A null write_await_ms means "
            "no write completed on that device in the window: no latency was measured, which is not a fast device."
        ),
        "source": (
            "M/storage/innobase/handler/ha_innodb.cc:1206,1255, log/log0files_io.cc:307, os/os0file.cc:2821; "
            "Ma/storage/innobase/handler/ha_innodb.cc:977 (no os_log_fsyncs), include/log0log.h:132, log/log0log.cc:1120; "
            "Linux Documentation/admin-guide/iostats.rst."
        ),
        "settings": [],
    },
    "tmp_disk_tables_vs_tmpdir": {
        "title": "Created_tmp_disk_tables against datadir/tmpdir space",
        "rule": (
            "ok when the active on-disk temp location (datadir or innodb_temp_tablespaces_dir on MySQL 8.0.13+ InnoDB; "
            "the temporary tablespace file under innodb_data_home_dir on MySQL before 8.0.13 with InnoDB; tmpdir on MariaDB and "
            "MySQL 5.7 MyISAM) has free space and is disk-backed (or no disk spill); watch "
            "when spilling onto tmpfs on MariaDB or MySQL 5.7 MyISAM (or MySQL datadir is tmpfs); problem when 0 "
            "free bytes or inodes (ENOSPC); unknown when the location or its free space cannot be established"
        ),
        "why": (
            "On MySQL (8.0+, and 5.7 unless internal_tmp_disk_storage_engine is MYISAM), Created_tmp_disk_tables "
            "creates InnoDB temporary tables in the InnoDB temporary tablespace (default ibtmp1 under innodb_data_home_dir "
            "before 8.0.13; #innodb_temp under datadir or innodb_temp_tablespaces_dir from 8.0.13), not tmpdir. On "
            "MariaDB (and MySQL 5.7 with MYISAM), internal on-disk temporary tables use tmpdir, consuming tmpdir "
            "capacity (or RAM and swap when MariaDB tmpdir is mounted on tmpfs)."
        ),
        "caveat": (
            "In MySQL 8.0.13+, InnoDB internal on-disk temp tables default to #innodb_temp under datadir. In 5.7 and "
            "8.0.0 to 8.0.12 every file in innodb_temp_data_file_path contributes to the temporary tablespace "
            "(ibtmp1 by default), placed under innodb_data_home_dir (datadir when empty). Before 8.0.16 the location "
            "depends on internal_tmp_disk_storage_engine, so a missing value is unknown rather than assumed InnoDB; "
            "the variable was removed in 8.0.16. Free space is judged only when mysqld and the reader see the same "
            "mount at the target path (filesystem_view \"same\"). MySQL filesort merges "
            "use tmpdir; TempTable mmap overflow uses tmpdir only while enabled (8.0.16 to 8.3 default ON; off by "
            "default from 8.4; temptable_use_mmap removed in 9.4 while temptable_max_mmap defaults to 0) and does not "
            "increment Created_tmp_disk_tables. Binary log cache spills go to tmpdir on MySQL and MariaDB up to "
            "11.6, and to #binlog_cache_files next to the binary log on MariaDB 11.7.1+. MariaDB counts heap-to-disk "
            "moves twice in Created_tmp_tables."
        ),
        "source": (
            "mysql-server 9.7.0 sql/sql_tmp_table.cc:2334-2336, sql/filesort.cc:1096-1101, sql/binlog_ostream.cc:256, "
            "storage/innobase/srv/srv0tmp.cc:49, storage/innobase/handler/ha_innodb.cc:4695-4733, "
            "storage/temptable/include/temptable/memutils.h:199, storage/temptable/include/temptable/allocator.h:107; "
            "mysql-server 8.4.0 sql/sys_vars.cc:5118-5133; mysql-server 8.0.46 sql/sys_vars.cc:5360-5375; "
            "mysql-server 8.0.15 sql/sys_vars.cc:4601-4606; mysql-server 5.7.44 sql/sys_vars.cc:4413-4416, "
            "sql/sql_tmp_table.cc:730, storage/innobase/handler/ha_innodb.cc:3677-3678,3723-3738,11826-11837, "
            "storage/innobase/fsp/fsp0sysspace.cc:299-301, storage/innobase/fil/fil0fil.cc:3186-3254 "
            "(fil_make_filepath); mysql-server 8.0.12 storage/innobase/handler/ha_innodb.cc:3718-3720,4027-4035; "
            "mysql-server 8.0.13 storage/innobase/srv/srv0tmp.cc:48,326-347, "
            "storage/innobase/include/sess0sess.h:137-144; "
            "mariadb-server 13.0.1 sql/sql_select.cc:22092,23331,23606-23609, sql/log_cache.cc:8,56-83, "
            "sql/log.cc:7541-7558; mariadb-server 11.4.12 sql/log.cc:6320-6322; mariadb-server 11.6.2 "
            "sql/log.cc:6214-6217; mariadb-server 11.7.1 sql/log_cache.cc:8,56-83; "
            "Linux Documentation/filesystems/tmpfs.rst and POSIX statvfs(3)."
        ),
        "settings": [
            "tmp_table_size",
            "max_heap_table_size",
            "temptable_max_ram",
            "temptable_max_mmap",
            "temptable_use_mmap",
            "internal_tmp_disk_storage_engine",
            "innodb_temp_tablespaces_dir",
            "innodb_data_home_dir",
            "innodb_temp_data_file_path",
        ],
    },
    "flush_method_vs_filesystem": {
        "title": "innodb_flush_method against the filesystem",
        "rule": (
            "ok when O_DIRECT (or MariaDB O_DSYNC) matches block filesystem (ext4/xfs/btrfs); watch on double "
            "buffering (fsync, MySQL O_DSYNC, or MariaDB buffered on ext4/xfs) or remote/COW caveats "
            "(nfs/zfs/fuse); problem on nosync/littlesync (MySQL and MariaDB <11.0.1) or datadir on tmpfs/ramfs"
        ),
        "why": (
            "O_DIRECT bypasses the Linux page cache for InnoDB data files so pages are not cached twice alongside "
            "the InnoDB buffer pool, provided the datadir filesystem supports O_DIRECT."
        ),
        "caveat": (
            "MariaDB 11.0.1+ deprecates read-only innodb_flush_method in favor of dynamic innodb_data_file_buffering, "
            "innodb_data_file_write_through, and innodb_log_file_write_through (all default OFF; buffering=OFF opens "
            "data files with O_DIRECT, falling back silently to buffered I/O on EINVAL), and maps fsync, littlesync, "
            "and nosync to buffered fsync without skipping fsync(). On MariaDB (10.11 and 11.0.1+), O_DSYNC opens "
            "data files with O_DIRECT (no double buffering) plus write-through, whereas MySQL O_DSYNC applies O_SYNC "
            "only to redo logs and keeps data files buffered. MariaDB innodb_log_file_buffering exists only on Linux "
            "and Windows since 10.8.4 (default OFF); on Linux the redo log uses O_DIRECT only when the device "
            "physical_block_size can be read (64 to 4096 bytes, power of two, aligned to log size) and stays "
            "buffered with innodb_flush_log_at_trx_commit=2. MySQL 5.7 and 8.0 to 8.3 default to fsync (8.0 to 8.3 "
            "probes O_DIRECT only when innodb_dedicated_server=ON, picking O_DIRECT_NO_FSYNC); the startup O_DIRECT "
            "probe default starts in MySQL 8.4.0. nosync and littlesync skip fsync() on MySQL and MariaDB 10.11."
        ),
        "source": (
            "mysql-server 9.7.0 storage/innobase/handler/ha_innodb.cc:4889-4899, os/os0file.cc:132-196,3166,"
            "3204-3208,5301-5315, include/srv0srv.h:863-882; mysql-server 8.4.0 "
            "storage/innobase/handler/ha_innodb.cc:4919-4925; mysql-server 8.0.46 "
            "storage/innobase/handler/ha_innodb.cc:5010-5028,22112-22115; mysql-server 5.7.44 "
            "storage/innobase/handler/ha_innodb.cc:19589-19591; mariadb-server 13.0.1 "
            "storage/innobase/handler/ha_innodb.cc:3980-4015,19271-19274,19649-19669, os/os0file.cc:1047-1082,"
            "1137-1193; mariadb-server 11.0.1 storage/innobase/handler/ha_innodb.cc:3964-3978,19335-19338; "
            "mariadb-server 10.11.10 storage/innobase/handler/ha_innodb.cc:19045-19049, os/os0file.cc:1013-1016,"
            "1192-1196,1231-1240, buf/buf0flu.cc:1994,2187, include/fil0fil.h:56-73; mariadb-server 10.8.4 "
            "storage/innobase/handler/ha_innodb.cc:19281-19286; Linux open(2), Documentation/filesystems/tmpfs.rst, "
            "Documentation/filesystems/nfs/."
        ),
        "settings": [
            "innodb_flush_method",
            "innodb_data_file_buffering",
            "innodb_log_file_buffering",
            "innodb_data_file_write_through",
            "innodb_log_file_write_through",
            "innodb_dedicated_server",
            "innodb_flush_log_at_trx_commit",
        ],
    },
}


# ---- small pure helpers ------------------------------------------------------

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _safe_text(value, max_len=160):
    """Strip control characters, collapse whitespace, and bound length."""
    if value is None:
        return ""
    cleaned = " ".join(_CTRL_RE.sub(" ", str(value)).split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _dict(value):
    return value if isinstance(value, dict) else {}


def _num(value):
    return _number(value)


def _unreadable_entries(host, prefixes, exact=()):
    """Matching entries from host['unreadable'] for path substrings or exact paths."""
    entries = _dict(host).get("unreadable")
    if not isinstance(entries, list):
        return []
    exact_set = set(p for p in exact if p)
    found = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or "")
        if path in exact_set:
            found.append(entry)
            continue
        for p in prefixes:
            if p and p in path:
                found.append(entry)
                break
    return found


def _unreadable_text(host, prefixes, default_msg, exact=()):
    """Human explanation for an unreadable/missing host metric."""
    if not isinstance(host, dict):
        return "Host metrics snapshot is unavailable."
    entries = _unreadable_entries(host, prefixes, exact=exact)
    if entries:
        parts = []
        for entry in entries[:3]:
            path = _safe_text(entry.get("path") or "path")
            reason = _safe_text(entry.get("reason") or "unreadable")
            parts.append("%s (%s)" % (path, reason))
        return "Unreadable host source: " + "; ".join(parts) + "."
    return default_msg


def _unknown_diag(key, host, prefixes, default_msg, sources=(), settings=(), exact=()):
    meta = RULES[key]
    text = _unreadable_text(host, prefixes, default_msg, exact=exact)
    return health._diagnostic(
        key,
        meta["title"],
        "unknown",
        "Unknown",
        text,
        meta["why"] + " " + meta["caveat"],
        "Not judged: " + text[0].lower() + text[1:],
        settings=settings,
        sources=sources,
    )


def _diag_from_rule(key, status, headline, verdict, value=None, unit="", numbers=(), settings=(),
                    recommendation=None, sources=(), state=None):
    meta = RULES[key]
    rule = None if meta["rule"] == _NO_THRESHOLD else meta["rule"]
    why = meta["why"] + " " + meta["caveat"]
    return health._diagnostic(
        key,
        meta["title"],
        status,
        headline,
        verdict,
        why,
        rule,
        value=value,
        unit=unit,
        numbers=numbers,
        settings=settings,
        recommendation=recommendation,
        sources=sources,
        state=state,
    )


def _kernel_setting(host, name):
    kernel = _dict(_dict(host).get("kernel"))
    if name not in kernel or kernel[name] is None:
        return None
    val = kernel[name]
    return {
        "name": name,
        "value": str(val),
        "display": _safe_text(val),
        "default": _KERNEL_DEFAULTS.get(name),
    }


def _sql_setting(variables, name, engine="mysql", version=""):
    if not isinstance(variables, dict) or name not in variables:
        return None
    val = variables.get(name)
    from .config_review import before_mysql80, defaults_for
    vt = _version_tuple(version or "")
    if before_mysql80(engine, vt):
        default = health.MYSQL57_DIAGNOSTIC_DEFAULTS.get(
            name, health.DIAGNOSTIC_DEFAULTS["mysql"].get(name, defaults_for("mysql", vt).get(name))
        )
    else:
        eng_defaults = health.DIAGNOSTIC_DEFAULTS.get(engine, {})
        default = eng_defaults.get(name, defaults_for(engine, vt).get(name) if engine in ("mysql", "mariadb") else None)
    return {
        "name": name,
        "value": str(val) if val is not None else "",
        "display": health._setting_text(name, val),
        "default": health._setting_text(name, default) if default is not None else None,
    }


def _disks_with_role(host, role):
    disks = _dict(host).get("disks")
    if not isinstance(disks, list):
        return []
    out = []
    for d in disks:
        if isinstance(d, dict) and role in (d.get("roles") or ()):
            out.append(d)
    return out


def _db_disks(host):
    disks = _dict(host).get("disks")
    if not isinstance(disks, list):
        return []
    out = []
    for d in disks:
        if not isinstance(d, dict):
            continue
        roles = [r for r in (d.get("roles") or ()) if r in _DB_ROLES]
        if roles:
            out.append((d, roles))
    return out


def _disk_label(disk):
    mount = _safe_text(disk.get("mount") or "")
    dev = _safe_text(disk.get("partition") or disk.get("device") or "")
    if mount and dev:
        return "%s (%s)" % (mount, dev)
    return mount or dev or "disk"


def _worst_status(diagnostics):
    """problem > watch > unknown > ok; info never raises above ok."""
    statuses = set(d["status"] for d in diagnostics if d.get("status") != "info")
    for s in ("problem", "watch", "unknown", "ok"):
        if s in statuses:
            return s
    return "ok"


# ---- host checks (Tier A, host-1.0) ------------------------------------------


def _check_cpu_steal(host):
    key = "cpu_steal"
    cpu = _dict(_dict(host).get("cpu"))
    steal = _num(cpu.get("steal_pct"))
    sources = ("cpu.steal_pct", "/proc/stat")
    if steal is None:
        return _unknown_diag(key, host, ("/proc/stat",), "CPU steal percentage was not reported.", sources)
    numbers = [health._number_item("steal_pct", "CPU steal time", steal, "%")]
    headline = "%.1f%% steal" % steal
    verdict = "Hypervisor CPU steal was %.1f%% over the sample window." % steal
    if steal == 0:
        verdict += " No stolen CPU cycles were observed."
    return _diag_from_rule(key, "info", headline, verdict, value=steal, unit="%", numbers=numbers, sources=sources)


def _check_cpu_iowait(host):
    key = "cpu_iowait"
    cpu = _dict(_dict(host).get("cpu"))
    iowait = _num(cpu.get("iowait_pct"))
    user = _num(cpu.get("user_pct"))
    system = _num(cpu.get("system_pct"))
    sources = ("cpu.iowait_pct", "/proc/stat")
    if iowait is None:
        return _unknown_diag(key, host, ("/proc/stat",), "CPU iowait percentage was not reported.", sources)
    numbers = [health._number_item("iowait_pct", "CPU iowait", iowait, "%")]
    if user is not None:
        numbers.append(health._number_item("user_pct", "CPU user", user, "%"))
    if system is not None:
        numbers.append(health._number_item("system_pct", "CPU system", system, "%"))
    headline = "%.1f%% iowait" % iowait
    verdict = "CPU iowait was %.1f%% over the sample window (verify against I/O PSI and device await)." % iowait
    return _diag_from_rule(key, "info", headline, verdict, value=iowait, unit="%", numbers=numbers, sources=sources)


def _check_psi(host, key, res_name, path, require_full=False):
    pressure = _dict(_dict(host).get("pressure"))
    entry = _dict(pressure.get(res_name))
    some_pct = _num(entry.get("some_pct"))
    some_avg10 = _num(entry.get("some_avg10"))
    full_pct = _num(entry.get("full_pct"))
    full_avg10 = _num(entry.get("full_avg10"))
    sources = ("pressure.%s" % res_name, path)
    settings = [_kernel_setting(host, "vm.swappiness")] if key == "memory_pressure" else []
    if not entry or (some_pct is None and (not require_full or full_pct is None)):
        return _unknown_diag(
            key,
            host,
            (path, "/proc/pressure"),
            "%s pressure (PSI) was not reported." % res_name.upper(),
            sources,
            settings=settings,
        )
    if some_pct is None:
        return _unknown_diag(
            key,
            host,
            (path, "/proc/pressure"),
            "%s pressure 'some_pct' was not reported." % res_name.upper(),
            sources,
            settings=settings,
        )
    numbers = [health._number_item("some_pct", "Some stalled (window)", some_pct, "%")]
    if some_avg10 is not None:
        numbers.append(health._number_item("some_avg10", "Some stalled (avg10)", some_avg10, "%"))
    if full_pct is not None:
        numbers.append(health._number_item("full_pct", "All non-idle stalled (full, window)", full_pct, "%"))
    if full_avg10 is not None:
        numbers.append(health._number_item("full_avg10", "All non-idle stalled (full, avg10)", full_avg10, "%"))
    if full_pct is not None:
        headline = "%.1f%% some, %.1f%% full" % (some_pct, full_pct)
        verdict = "%s PSI was %.1f%% 'some' and %.1f%% 'full' over the window." % (
            res_name.capitalize() if res_name != "io" else "I/O",
            some_pct,
            full_pct,
        )
    else:
        headline = "%.1f%% some" % some_pct
        verdict = "%s PSI was %.1f%% 'some' over the window." % (res_name.upper(), some_pct)
    return _diag_from_rule(
        key, "info", headline, verdict, value=some_pct, unit="%", numbers=numbers, settings=settings, sources=sources
    )


def _check_run_queue(host):
    key = "run_queue"
    h = _dict(_dict(host).get("host"))
    cpu = _dict(_dict(host).get("cpu"))
    cpus = _num(h.get("cpus"))
    running = _num(cpu.get("procs_running"))
    blocked = _num(cpu.get("procs_blocked"))
    loadavg = cpu.get("loadavg")
    sources = ("cpu.procs_running", "host.cpus", "/proc/stat")
    if running is None or cpus is None or cpus <= 0:
        return _unknown_diag(key, host, ("/proc/stat", "/proc/cpuinfo"), "Runnable tasks or CPU count was not reported.", sources)
    ratio = float(running) / float(cpus)
    numbers = [
        health._number_item("procs_running", "Runnable tasks (procs_running)", running, ""),
        health._number_item("cpus", "Logical CPUs", cpus, ""),
        health._number_item("per_cpu", "Runnable tasks per CPU", ratio, "x"),
    ]
    if blocked is not None:
        numbers.append(health._number_item("procs_blocked", "Tasks blocked on I/O (procs_blocked)", blocked, ""))
    if isinstance(loadavg, list) and len(loadavg) >= 3:
        vals = [_num(x) for x in loadavg[:3]]
        if all(v is not None for v in vals):
            numbers.append(
                health._number_item("loadavg", "Load average (1m / 5m / 15m)", vals[0], "", "%.2f / %.2f / %.2f" % tuple(vals))
            )
    if running > cpus:
        status = "watch"
        headline = "%s runnable on %s CPUs" % (_count_text(running), _count_text(cpus))
        verdict = "%s runnable tasks exceed the %s logical CPUs (%.2fx): tasks wait in the run queue for CPU time." % (
            _count_text(running),
            _count_text(cpus),
            ratio,
        )
        rec = {
            "text": "Check CPU PSI, CPU-heavy threads, and whether mysqld or co-located processes are saturating CPU.",
            "caveat": "procs_running is a point-in-time read; check CPU pressure (PSI) to confirm sustained queueing.",
        }
    else:
        status = "ok"
        headline = "%s runnable on %s CPUs" % (_count_text(running), _count_text(cpus))
        verdict = "%s runnable tasks fit within the %s logical CPUs (%.2fx)." % (
            _count_text(running),
            _count_text(cpus),
            ratio,
        )
        rec = None
    return _diag_from_rule(key, status, headline, verdict, value=running, unit="", numbers=numbers, recommendation=rec, sources=sources)


def _check_memory_available(host):
    key = "memory_available"
    mem = _dict(_dict(host).get("memory"))
    avail = _num(mem.get("available_bytes"))
    total = _num(mem.get("total_bytes"))
    settings = [_kernel_setting(host, "vm.overcommit_memory"), _kernel_setting(host, "vm.overcommit_ratio")]
    sources = ("memory.available_bytes", "memory.total_bytes", "/proc/meminfo")
    if avail is None or total is None or total <= 0:
        return _unknown_diag(
            key, host, ("/proc/meminfo",), "MemAvailable or total host memory was not reported.", sources, settings=settings
        )
    pct = 100.0 * avail / total
    numbers = [
        health._number_item("available_bytes", "Available memory", avail, "B"),
        health._number_item("total_bytes", "Total physical RAM", total, "B"),
        health._number_item("available_pct", "Share of RAM available", pct, "%"),
    ]
    headline = "%s available (%.1f%%)" % (_bytes_text(avail), pct)
    verdict = "%s of %s host RAM is available without swapping (%.1f%%)." % (_bytes_text(avail), _bytes_text(total), pct)
    return _diag_from_rule(
        key, "info", headline, verdict, value=avail, unit="B", numbers=numbers, settings=settings, sources=sources
    )


def _fxa_mysqld_rss_total(mysqld):
    """Return (total_bytes, from_vmrss) per proc_pid_status(5) VmRSS rules."""
    vm_rss = _num(mysqld.get("vm_rss_bytes"))
    if vm_rss is not None:
        return vm_rss, True
    anon = _num(mysqld.get("rss_anon_bytes"))
    file_rss = _num(mysqld.get("rss_file_bytes"))
    shmem = _num(mysqld.get("rss_shmem_bytes"))
    if anon is not None and file_rss is not None and shmem is not None:
        return anon + file_rss + shmem, False
    return None, False


def _fxa_format_path_list(paths, max_items=4):
    """Deduplicate and sanitize untrusted cgroup paths for diagnostic text."""
    cleaned = []
    for p in paths or ():
        txt = _safe_text(p)
        if txt and txt not in cleaned:
            cleaned.append(txt)
    if not cleaned:
        return ""
    if len(cleaned) <= max_items:
        return ", ".join(cleaned)
    return "%s (+%d more)" % (", ".join(cleaned[:max_items]), len(cleaned) - max_items)


def _fxa_limit_source_note(source, cg_path):
    """Describe which cgroup sets an effective limit, noting ancestors."""
    if source and cg_path and source != cg_path:
        return "set by ancestor cgroup %s" % source
    if source:
        return "at %s" % source
    return ""


def _fxa_cgroup_limit_state(cg_mem, prefix, host, file_name):
    """Resolve (bytes, state, source, unknown_levels) for memory.max or memory.high."""
    val = _num(cg_mem.get(prefix + "_bytes"))
    raw_state = cg_mem.get(prefix + "_state")
    source = _safe_text(cg_mem.get(prefix + "_source") or "")
    unknown_levels = []
    for p in cg_mem.get(prefix + "_unknown_levels") or ():
        txt = _safe_text(p)
        if txt and txt not in unknown_levels:
            unknown_levels.append(txt)
    if raw_state in ("limit", "unlimited", "unknown"):
        state = raw_state
    else:
        state = "limit" if val is not None else "unknown"
    if state == "limit" and val is None:
        state = "unknown"
    unreadable = _unreadable_entries(host, (file_name,))
    if unreadable and state == "unlimited":
        state = "unknown"
    if unreadable:
        for entry in unreadable:
            p = _safe_text(entry.get("path") or "")
            if p and p not in unknown_levels:
                unknown_levels.append(p)
    return val, state, source, unknown_levels


def _check_swap_activity(host):
    key = "swap_activity"
    mem = _dict(_dict(host).get("memory"))
    swap_in = _num(mem.get("swap_in_per_s"))
    swap_out = _num(mem.get("swap_out_per_s"))
    raw_in = _num(mem.get("swap_in_pages"))
    raw_out = _num(mem.get("swap_out_pages"))
    swap_total = _num(mem.get("swap_total_bytes"))
    swap_free = _num(mem.get("swap_free_bytes"))
    faults = _num(mem.get("major_faults_per_s"))
    settings = [_kernel_setting(host, "vm.swappiness")]
    sources = (
        "memory.swap_in_pages",
        "memory.swap_out_pages",
        "memory.swap_in_per_s",
        "memory.swap_out_per_s",
        "/proc/vmstat",
        "/proc/meminfo",
    )
    if raw_in != 0 or raw_out != 0:
        if not ((raw_in is not None and raw_in > 0) or (raw_out is not None and raw_out > 0)):
            missing = []
            if raw_in is None or raw_in < 0:
                missing.append("swap_in_pages")
            if raw_out is None or raw_out < 0:
                missing.append("swap_out_pages")
            numbers = []
            if swap_in is not None:
                numbers.append(health._number_item("swap_in_per_s", "Pages swapped in", swap_in, "/s"))
            if swap_out is not None:
                numbers.append(health._number_item("swap_out_per_s", "Pages swapped out", swap_out, "/s"))
            unreadable = _unreadable_text(host, ("/proc/vmstat",), "", exact=())
            verdict = "Swap page delta (%s) was not reported (unknown)." % ", ".join(missing)
            if unreadable:
                verdict += " " + unreadable
            return health._diagnostic(
                key,
                RULES[key]["title"],
                "unknown",
                "Unknown (%s missing)" % ", ".join(missing),
                verdict,
                RULES[key]["why"] + " " + RULES[key]["caveat"],
                "Not judged: missing raw swap delta (%s)." % ", ".join(missing),
                numbers=numbers,
                settings=settings,
                sources=sources,
            )
    numbers = []
    if swap_in is not None:
        numbers.append(health._number_item("swap_in_per_s", "Pages swapped in", swap_in, "/s"))
    if swap_out is not None:
        numbers.append(health._number_item("swap_out_per_s", "Pages swapped out", swap_out, "/s"))
    if swap_total is not None:
        numbers.append(health._number_item("swap_total_bytes", "Configured swap", swap_total, "B"))
    if swap_free is not None and swap_total:
        used_swap = max(0, swap_total - swap_free)
        numbers.append(health._number_item("swap_used_bytes", "Swap space in use", used_swap, "B"))
    if faults is not None:
        numbers.append(health._number_item("major_faults_per_s", "Major page faults", faults, "/s"))
    total_rate = (swap_in + swap_out) if (swap_in is not None and swap_out is not None) else None
    in_disp = _count_text(_round(swap_in, 2)) if swap_in is not None else "unknown"
    out_disp = _count_text(_round(swap_out, 2)) if swap_out is not None else "unknown"
    in_active = raw_in is not None and raw_in > 0
    out_active = raw_out is not None and raw_out > 0
    if in_active and out_active:
        status = "watch"
        headline = "%s in/s, %s out/s" % (in_disp, out_disp)
        verdict = "Swapping in and out during the window (%s page%s in, %s page%s out; %s pages/s in, %s pages/s out)." % (
            _count_text(raw_in),
            "" if raw_in == 1 else "s",
            _count_text(raw_out),
            "" if raw_out == 1 else "s",
            in_disp,
            out_disp,
        )
        rec = {
            "text": "Check the memory budget cross-check, mysqld VmSwap, and memory PSI; lower innodb_buffer_pool_size or "
                    "per-session limits if memory pressure persists.",
            "caveat": "Short bursts of swapping in and out during the window can be harmless; sustained bidirectional "
                      "paging indicates memory pressure. Disabling swap completely removes the buffer before OOM; "
                      "prefer sizing memory budgets inside RAM and keeping vm.swappiness low (for example 1).",
        }
    elif out_active:
        status = "watch"
        headline = "%s in/s, %s out/s" % (in_disp, out_disp)
        extra = "; swap_in_pages unknown" if raw_in is None else ""
        verdict = "Swap-out activity observed (%s page%s out in window%s; %s pages/s in, %s pages/s out)." % (
            _count_text(raw_out),
            "" if raw_out == 1 else "s",
            extra,
            in_disp,
            out_disp,
        )
        rec = {
            "text": "Monitor mysqld VmSwap and memory PSI; consider lowering vm.swappiness (for example to 1) if cold "
                    "anonymous pages are being evicted in favor of page cache.",
            "caveat": "A low swap-out rate alone may reflect idle pages rather than active database stalls.",
        }
    elif in_active:
        status = "info"
        headline = "%s in/s, %s out/s" % (in_disp, out_disp)
        verdict = (
            "Swap-in activity only during the window (%s page%s in; %s pages/s in, %s pages/s out); previously "
            "swapped pages are returning to RAM without new swap-out."
        ) % (
            _count_text(raw_in),
            "" if raw_in == 1 else "s",
            in_disp,
            out_disp,
        )
        if raw_out is None or raw_out < 0:
            # Swap-out is unknown, and swap-out decides watch: do not let "info" hide it.
            status = "unknown"
            verdict = ("Swap-in activity observed (%s page%s in), but the swap-out count was not reported, so "
                       "new swapping cannot be ruled out.") % (_count_text(raw_in), "" if raw_in == 1 else "s")
        rec = None
    else:
        status = "ok"
        headline = "0 pages/s"
        verdict = "No swap-in or swap-out paging occurred over the window."
        if swap_total == 0:
            verdict += " Swap is disabled on this host (swap_total_bytes = 0)."
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=total_rate, unit="/s", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_mysqld_rss(host):
    key = "mysqld_rss"
    mysqld = _dict(_dict(host).get("mysqld"))
    vm_rss = _num(mysqld.get("vm_rss_bytes"))
    anon = _num(mysqld.get("rss_anon_bytes"))
    file_rss = _num(mysqld.get("rss_file_bytes"))
    shmem = _num(mysqld.get("rss_shmem_bytes"))
    swap = _num(mysqld.get("swap_bytes"))
    oom_adj = _num(mysqld.get("oom_score_adj"))
    pid = mysqld.get("pid")
    prefix = "/proc/%s/status" % pid if pid is not None else "/status"
    settings = [_kernel_setting(host, "vm.swappiness")]
    sources = (
        "mysqld.vm_rss_bytes",
        "mysqld.rss_anon_bytes",
        "mysqld.rss_file_bytes",
        "mysqld.rss_shmem_bytes",
        "mysqld.swap_bytes",
        "/proc/<pid>/status",
    )
    if vm_rss is None and anon is None and file_rss is None and shmem is None:
        if swap is None or swap == 0:
            return _unknown_diag(
                key,
                host,
                (prefix,),
                "mysqld resident memory (VmRSS / RssAnon / RssFile / RssShmem) was not reported.",
                sources,
                settings=settings,
            )
    rss_total, from_vmrss = _fxa_mysqld_rss_total(mysqld)
    numbers = []
    if anon is not None:
        numbers.append(health._number_item("rss_anon_bytes", "Anonymous RSS (RssAnon)", anon, "B"))
    if file_rss is not None:
        numbers.append(health._number_item("rss_file_bytes", "File-backed RSS (RssFile)", file_rss, "B"))
    if shmem is not None:
        numbers.append(health._number_item("rss_shmem_bytes", "Shared memory RSS (RssShmem)", shmem, "B"))
    if rss_total is not None:
        rss_label = "Total RSS (VmRSS)" if from_vmrss else "Total RSS (anon + file + shmem)"
        numbers.append(health._number_item("rss_total_bytes", rss_label, rss_total, "B"))
    if swap is not None:
        numbers.append(health._number_item("swap_bytes", "mysqld swapped out (VmSwap)", swap, "B"))
    if oom_adj is not None:
        numbers.append(health._number_item("oom_score_adj", "oom_score_adj", oom_adj, ""))
    anon_txt = _bytes_text(anon) if anon is not None else "unknown"
    file_txt = _bytes_text(file_rss) if file_rss is not None else "unknown"
    shmem_txt = _bytes_text(shmem) if shmem is not None else "unknown"
    if rss_total is None:
        missing = ["VmRSS"]
        for label_name, val in (("RssAnon", anon), ("RssFile", file_rss), ("RssShmem", shmem)):
            if val is None:
                missing.append(label_name)
        missing_txt = ", ".join(missing)
        if swap is not None and swap > 0:
            headline = "Unknown RSS (%s in swap)" % _bytes_text(swap)
            verdict = (
                "mysqld total RSS is unknown (%s anonymous, %s file-backed, %s shared memory; %s missing) with %s "
                "paged out to swap (VmSwap)."
            ) % (anon_txt, file_txt, shmem_txt, missing_txt, _bytes_text(swap))
            rec = {
                "text": "Investigate why mysqld anonymous pages were swapped out; verify total memory budget against RAM "
                        "and cgroup limits.",
                "caveat": "Pages in VmSwap may be cold allocations from startup; check swap_in_per_s to see if mysqld is "
                          "actively faulting them back.",
            }
            return _diag_from_rule(
                key, "watch", headline, verdict, value=None, unit="B", numbers=numbers, settings=settings,
                recommendation=rec, sources=sources
            )
        swap_note = "; 0 B swapped out" if swap == 0 else "; VmSwap not reported"
        verdict = "mysqld total RSS is unknown (%s anonymous, %s file-backed, %s shared memory; %s not reported)%s." % (
            anon_txt,
            file_txt,
            shmem_txt,
            missing_txt,
            swap_note,
        )
        unreadable = _unreadable_text(host, (prefix,), "", exact=())
        if unreadable:
            verdict += " " + unreadable
        return health._diagnostic(
            key,
            RULES[key]["title"],
            "unknown",
            "Unknown total RSS",
            verdict,
            RULES[key]["why"] + " " + RULES[key]["caveat"],
            "Not judged: total mysqld RSS is unknown (missing %s)." % missing_txt,
            value=None,
            unit="B",
            numbers=numbers,
            settings=settings,
            sources=sources,
        )
    if swap is not None and swap > 0:
        status = "watch"
        headline = "%s RSS (%s in swap)" % (_bytes_text(rss_total), _bytes_text(swap))
        verdict = (
            "mysqld holds %s resident (%s anonymous, %s file-backed, %s shared memory) with %s paged out to swap (VmSwap)."
        ) % (
            _bytes_text(rss_total),
            anon_txt,
            file_txt,
            shmem_txt,
            _bytes_text(swap),
        )
        rec = {
            "text": "Investigate why mysqld anonymous pages were swapped out; verify total memory budget against RAM "
                    "and cgroup limits.",
            "caveat": "Pages in VmSwap may be cold allocations from startup; check swap_in_per_s to see if mysqld is "
                      "actively faulting them back.",
        }
    else:
        status = "info" if swap is None else "ok"
        headline = "%s RSS" % _bytes_text(rss_total)
        verdict = "mysqld resident memory is %s (%s anonymous, %s file-backed, %s shared memory)%s." % (
            _bytes_text(rss_total),
            anon_txt,
            file_txt,
            shmem_txt,
            "; 0 B swapped out" if swap == 0 else "; VmSwap not reported",
        )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=rss_total, unit="B", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _fxc_levels(cg, cpu):
    """Include every implied ancestor; cpu.stat bandwidth counters are local.

    Linux cgroup v2 documentation, CPU interface files: nr_throttled and
    throttled_usec exclude throttling inherited from ancestor cgroups.
    """
    path = cg.get("path")
    path_known = isinstance(path, str) and path.startswith("/")
    if path == "/":
        # The root cgroup has no cpu.max, but only when cgroup v2 was actually
        # read there does that mean "no quota" (the collector says so).
        state = "unlimited" if cpu.get("leaf_max_state") == "unlimited" else "unknown"
        return [("/", state, None, None, False)]
    levels = [(path if path_known else "leaf (cgroup.path unknown)", cpu.get("leaf_max_state"),
               _num(cpu.get("throttled_periods")), _num(cpu.get("throttled_usec")), False)]
    ancestors = cpu.get("ancestors")
    ancestors = [a for a in ancestors if isinstance(a, dict)] if isinstance(ancestors, list) else []
    for anc in ancestors:
        levels.append((anc.get("path") or "ancestor (path unknown)", anc.get("max_state"),
                       _num(anc.get("throttled_periods")), _num(anc.get("throttled_usec")), False))
    if not path_known:
        levels.append(("cgroup.path", "unknown", None, None, True))
        return levels
    present = {a.get("path") for a in ancestors if isinstance(a.get("path"), str)}
    parts = path.strip("/").split("/")
    for i in range(len(parts) - 1, 0, -1):
        parent = "/" + "/".join(parts[:i])
        if parent not in present:
            levels.append((parent, "unknown", None, None, True))
    return levels


def _check_cgroup_cpu_throttling(host):
    key = "cgroup_cpu_throttling"
    cg = _dict(_dict(host).get("cgroup"))
    cpu = _dict(cg.get("cpu"))
    path = _safe_text(cg.get("path") or "")
    levels = _fxc_levels(cg, cpu)
    throttled = []
    unknown = []
    for level_path, state, periods, usec, missing_level in levels:
        name = _safe_text(level_path)
        if (periods is not None and periods > 0) or (usec is not None and usec > 0):
            throttled.append((name, periods, usec))
        elif missing_level:
            unknown.append("%s (level or cgroup.path missing)" % name)
        elif state != "unlimited" and (periods is None or usec is None):
            reason = "cpu.stat counters missing"
            if state != "limit":
                reason += "; cpu.max unreadable or unknown"
            unknown.append("%s (%s)" % (name, reason))

    rate_periods = _num(cpu.get("throttled_periods_per_s"))
    rate_ms = _num(cpu.get("throttled_ms_per_s"))
    periods_rate = _num(cpu.get("periods_per_s"))
    numbers = []
    for metric, label, value, unit in (
        ("throttled_periods_per_s", "Throttled periods", rate_periods, "/s"),
        ("throttled_ms_per_s", "Throttled CPU time", rate_ms, "ms/s"),
        ("periods_per_s", "CFS quota periods", periods_rate, "/s"),
    ):
        if value is not None:
            numbers.append(health._number_item(metric, label, value, unit))
    cpu_max = _dict(cpu.get("max"))
    cpus = _num(cpu_max.get("cpus"))
    source = _safe_text(cpu.get("max_source") or "")
    if cpus is not None:
        numbers.append(health._number_item(
            "cpu_max", "CPU quota (cpu.max)", cpus, "CPUs",
            "%s CPUs (%s of every %s microseconds)" % (
                _count_text(_round(cpus, 2)), _count_text(_num(cpu_max.get("quota_us"))),
                _count_text(_num(cpu_max.get("period_us"))))))
        src_note = _fxa_limit_source_note(source, path)
        quota_note = " Effective CPU quota (%s CPUs) is %s." % (_count_text(_round(cpus, 2)), src_note) if src_note else " Effective CPU quota is %s CPUs." % _count_text(_round(cpus, 2))
    elif (cpu.get("max_state") == "unlimited" and not unknown
          and all(state == "unlimited" for _, state, _, _, _ in levels)):
        quota_note = " No CPU quota (cpu.max) is active."
    elif cpu.get("max_state") == "unlimited":
        quota_note = " No CPU quota was found, but some cgroup levels could not be checked."
    else:
        quota_note = " The CPU quota (cpu.max) could not be read."
    unknown_max = cpu.get("unknown_levels")
    if isinstance(unknown_max, list) and unknown_max:
        quota_note += " Could not read cpu.max at: %s." % _fxa_format_path_list(unknown_max)
    sources = ("cgroup.path", "cgroup.cpu.leaf_max_state", "cgroup.cpu.throttled_periods",
               "cgroup.cpu.throttled_usec", "cgroup.cpu.throttled_periods_per_s",
               "cgroup.cpu.throttled_ms_per_s", "cgroup.cpu.max", "cgroup.cpu.max_state",
               "cgroup.cpu.ancestors", "cpu.stat")
    if throttled:
        details = ["%s (%s periods, %s us)" % (name, _count_text(p) if p is not None else "unknown",
                   _count_text(u) if u is not None else "unknown") for name, p, u in throttled]
        verdict = "CPU quota throttling occurred in the window at %s." % "; ".join(details)
        leaf_path, _, leaf_p, leaf_u, _ = levels[0]
        if not any(name == _safe_text(leaf_path) for name, _, _ in throttled):
            if leaf_p == 0 and leaf_u == 0:
                verdict += " The leaf cpu.stat reports 0 throttling; leaf counters do not include inherited throttling."
            else:
                verdict += " The leaf's throttling is unknown from its cpu.stat counters; leaf counters do not include inherited throttling."
        if unknown:
            verdict += " Other levels unknown: %s." % "; ".join(unknown)
        verdict += quota_note
        return _diag_from_rule(key, "watch", "CPU quota throttled", verdict, value=rate_ms, unit="ms/s",
            numbers=numbers, sources=sources, recommendation={
                "text": "Raise the cgroup CPU quota (cpu.max / container CPU limit) or reduce concurrent query CPU load.",
                "caveat": "CPU throttling adds tail latency spikes across all threads in the cgroup whenever the quota bucket empties within a period."})
    if unknown:
        detail = "; ".join(unknown)
        return health._diagnostic(key, RULES[key]["title"], "unknown", "Unknown (cgroup levels)",
            "Could not confirm zero cgroup CPU throttling: %s.%s" % (detail, quota_note),
            RULES[key]["why"] + " " + RULES[key]["caveat"], "Not judged: %s." % detail,
            value=rate_ms, unit="ms/s", numbers=numbers, sources=sources)
    if all(state == "unlimited" for _, state, _, _, _ in levels):
        verdict = "No CPU quota (cpu.max) is set on mysqld's cgroup or any parent, so it cannot be CPU-throttled."
    else:
        verdict = "No CPU quota throttling in the window." + quota_note
    return _diag_from_rule(key, "ok", "No CPU quota throttling", verdict, value=rate_ms, unit="ms/s",
                           numbers=numbers, sources=sources)


def _check_cgroup_memory_limit(host):
    key = "cgroup_memory_limit"
    cg = _dict(_dict(host).get("cgroup"))
    mem = _dict(cg.get("memory"))
    cg_path = _safe_text(cg.get("path") or "")
    current = _num(mem.get("current_bytes"))
    max_b, max_state, max_source, max_unknown = _fxa_cgroup_limit_state(mem, "max", host, "memory.max")
    high_b, high_state, high_source, high_unknown = _fxa_cgroup_limit_state(mem, "high", host, "memory.high")
    events = _dict(mem.get("events"))
    ev_max = _num(events.get("max"))
    ev_high = _num(events.get("high"))
    sources = (
        "cgroup.memory.current_bytes",
        "cgroup.memory.max_bytes",
        "cgroup.memory.max_state",
        "cgroup.memory.max_source",
        "cgroup.memory.high_bytes",
        "cgroup.memory.high_state",
        "cgroup.memory.high_source",
        "cgroup.memory.events",
        "memory.max",
        "memory.high",
        "memory.events",
    )
    if current is None or _unreadable_entries(host, ("memory.current",)):
        return _unknown_diag(
            key, host, ("memory.current", "memory.max", "memory.high", "memory.events"),
            "cgroup memory usage or limit files could not be read.", sources
        )
    numbers = [health._number_item("current_bytes", "cgroup current memory", current, "B")]
    if max_b is not None:
        numbers.append(health._number_item("max_bytes", "cgroup memory.max", max_b, "B"))
        if max_b > 0:
            numbers.append(health._number_item("used_of_max_pct", "Share of memory.max used", 100.0 * current / max_b, "%"))
    if high_b is not None:
        numbers.append(health._number_item("high_bytes", "cgroup memory.high", high_b, "B"))
    if ev_max is not None:
        numbers.append(health._number_item("events_max", "memory.events max (cumulative)", ev_max, ""))
    if ev_high is not None:
        numbers.append(health._number_item("events_high", "memory.events high (cumulative)", ev_high, ""))

    hit_max = (ev_max is not None and ev_max > 0) or (max_b is not None and current >= max_b)
    hit_high = (ev_high is not None and ev_high > 0) or (high_b is not None and current >= high_b)
    if hit_max:
        status = "problem"
        headline = "%s of %s limit" % (_bytes_text(current), _bytes_text(max_b) if max_b is not None else "max")
        src_note = _fxa_limit_source_note(max_source, cg_path)
        ev_note = "; memory.events max=%s" % _count_text(ev_max) if ev_max else (
            "; memory.events max is unknown" if ev_max is None else ""
        )
        verdict = "cgroup memory reached memory.max (%s%s%s)." % (
            _bytes_text(current),
            " (%s)" % src_note if src_note else "",
            ev_note,
        )
        rec = {
            "text": "Raise the cgroup memory.max limit or reduce mysqld's memory configuration so global and active "
                    "session memory fit comfortably below memory.max.",
            "caveat": "memory.events max is cumulative since cgroup creation; check oom_kills and current usage.",
        }
        return _diag_from_rule(
            key, status, headline, verdict, value=current, unit="B", numbers=numbers, recommendation=rec, sources=sources
        )
    if hit_high:
        status = "watch"
        headline = "%s (memory.high reached)" % _bytes_text(current)
        src_note = _fxa_limit_source_note(high_source, cg_path)
        ev_note = "; memory.events high=%s" % _count_text(ev_high) if ev_high else (
            "; memory.events high is unknown" if ev_high is None else ""
        )
        extra_unk = ""
        if max_state == "unknown" or max_unknown:
            levels_txt = _fxa_format_path_list(max_unknown)
            extra_unk += " Effective memory.max could not be read%s." % (
                " (unknown at: %s)" % levels_txt if levels_txt else ""
            )
        if ev_max is None:
            extra_unk += " memory.events max is unknown."
        verdict = "cgroup memory exceeded memory.high (%s%s%s): kernel throttles allocations with direct reclaim.%s" % (
            _bytes_text(current),
            " (%s)" % src_note if src_note else "",
            ev_note,
            extra_unk,
        )
        rec = {
            "text": "Review memory.high against mysqld's buffer pool and working set to stop reclaim throttling.",
            "caveat": "memory.events high is cumulative since cgroup creation.",
        }
        return _diag_from_rule(
            key, status, headline, verdict, value=current, unit="B", numbers=numbers, recommendation=rec, sources=sources
        )

    if max_state == "unknown" or high_state == "unknown" or max_unknown or high_unknown:
        unknown_parts = []
        if max_state == "unknown" or max_unknown:
            unknown_parts.append("memory.max")
        if high_state == "unknown" or high_unknown:
            unknown_parts.append("memory.high")
        levels_txt = _fxa_format_path_list(max_unknown + high_unknown)
        verdict = "Effective cgroup %s limit could not be read%s; current cgroup usage is %s." % (
            " and ".join(unknown_parts),
            " (unknown at: %s)" % levels_txt if levels_txt else "",
            _bytes_text(current),
        )
        unreadable = _unreadable_text(host, ("memory.max", "memory.high"), "", exact=())
        if unreadable:
            verdict += " " + unreadable
        return health._diagnostic(
            key,
            RULES[key]["title"],
            "unknown",
            "Unknown (%s unreadable)" % ", ".join(unknown_parts),
            verdict,
            RULES[key]["why"] + " " + RULES[key]["caveat"],
            "Not judged: cgroup %s limit could not be read." % ", ".join(unknown_parts),
            value=current,
            unit="B",
            numbers=numbers,
            sources=sources,
        )

    if ev_max is None or ev_high is None:
        missing_ev = []
        if ev_max is None:
            missing_ev.append("max")
        if ev_high is None:
            missing_ev.append("high")
        verdict = "cgroup memory usage is %s, but memory.events (%s) could not be read (unknown)." % (
            _bytes_text(current),
            ", ".join(missing_ev),
        )
        unreadable = _unreadable_text(host, ("memory.events",), "", exact=())
        if unreadable:
            verdict += " " + unreadable
        return health._diagnostic(
            key,
            RULES[key]["title"],
            "unknown",
            "Unknown (memory.events missing)",
            verdict,
            RULES[key]["why"] + " " + RULES[key]["caveat"],
            "Not judged: cgroup memory.events counter (%s) is unknown." % ", ".join(missing_ev),
            value=current,
            unit="B",
            numbers=numbers,
            sources=sources,
        )

    if max_state == "unlimited" and high_state == "unlimited":
        status = "ok"
        headline = "No cgroup limit (%s used)" % _bytes_text(current)
        verdict = "No cgroup memory.max or memory.high limit is set; current cgroup usage is %s with zero limit events." % _bytes_text(current)
    else:
        candidates = []
        if max_state == "limit" and max_b is not None:
            candidates.append((max_b, 0, "memory.max", max_source))
        if high_state == "limit" and high_b is not None:
            candidates.append((high_b, 1, "memory.high", high_source))
        cap, _, cap_kind, cap_source = min(candidates)
        pct = 100.0 * current / cap if cap else 0.0
        src_note = _fxa_limit_source_note(cap_source, cg_path)
        status = "ok"
        headline = "%.1f%% of %s limit" % (pct, _bytes_text(cap))
        verdict = "cgroup memory usage is %s (%.1f%% of %s %s limit%s) with zero limit events." % (
            _bytes_text(current),
            pct,
            cap_kind,
            _bytes_text(cap),
            ", %s" % src_note if src_note else "",
        )
    return _diag_from_rule(
        key, status, headline, verdict, value=current, unit="B", numbers=numbers, recommendation=None, sources=sources
    )


def _check_oom_kills(host):
    key = "oom_kills"
    cg = _dict(_dict(host).get("cgroup"))
    mem = _dict(cg.get("memory"))
    events = _dict(mem.get("events"))
    oom = _num(events.get("oom"))
    oom_kill = _num(events.get("oom_kill"))
    oom_adj = _num(_dict(_dict(host).get("mysqld")).get("oom_score_adj"))
    sources = ("cgroup.memory.events.oom_kill", "cgroup.memory.events.oom", "memory.events")
    if oom_kill is None and oom is None:
        return _unknown_diag(
            key, host, ("memory.events",), "cgroup OOM counters (memory.events) were not reported.", sources
        )
    numbers = []
    if oom_kill is not None:
        numbers.append(health._number_item("oom_kill", "OOM kills in cgroup (cumulative)", oom_kill, ""))
    if oom is not None:
        numbers.append(health._number_item("oom", "OOM events in cgroup (cumulative)", oom, ""))
    if oom_adj is not None:
        numbers.append(health._number_item("oom_score_adj", "mysqld oom_score_adj", oom_adj, ""))
    if oom_kill is not None and oom_kill > 0:
        status = "problem"
        headline = "%s OOM kill%s" % (_count_text(oom_kill), "" if oom_kill == 1 else "s")
        verdict = "%s process%s in mysqld's cgroup was killed by the OOM killer (cumulative memory.events oom_kill)." % (
            _count_text(oom_kill),
            "" if oom_kill == 1 else "es",
        )
        if oom is None:
            verdict += " memory.events oom was not reported (unknown)."
        rec = {
            "text": "Inspect the kernel log (dmesg / journalctl) for the killed PID and bring mysqld's memory budget "
                    "below host RAM and cgroup memory.max.",
            "caveat": "memory.events counters are cumulative over the cgroup lifetime, not only the current window.",
        }
    elif oom is not None and oom > 0:
        # A known OOM count is judged even when oom_kill is missing.
        kills = "0" if oom_kill == 0 else "unknown"
        status = "watch"
        headline = "%s OOM event%s (%s kills)" % (_count_text(oom), "" if oom == 1 else "s", kills)
        verdict = "The cgroup hit OOM conditions %s time%s (oom=%s, oom_kill=%s)." % (
            _count_text(oom),
            "" if oom == 1 else "s",
            _count_text(oom),
            kills,
        )
        rec = {
            "text": "Review cgroup memory usage and memory budget before a future spike triggers an OOM kill.",
            "caveat": "memory.events counters are cumulative over the cgroup lifetime.",
        }
    elif oom_kill is None or oom is None:
        missing = []
        known = []
        if oom is None:
            missing.append("oom")
        else:
            known.append("oom=%s" % _count_text(oom))
        if oom_kill is None:
            missing.append("oom_kill")
        else:
            known.append("oom_kill=%s" % _count_text(oom_kill))
        unreadable = _unreadable_text(host, ("memory.events",), "", exact=())
        verdict = "Known %s; %s was not reported (unknown)." % (", ".join(known), ", ".join(missing))
        if unreadable:
            verdict += " " + unreadable
        return health._diagnostic(
            key,
            RULES[key]["title"],
            "unknown",
            "Unknown (%s missing)" % ", ".join(missing),
            verdict,
            RULES[key]["why"] + " " + RULES[key]["caveat"],
            "Not judged: missing cgroup memory.events counter (%s)." % ", ".join(missing),
            numbers=numbers,
            sources=sources,
        )
    else:
        status = "ok"
        headline = "0 OOM kills"
        verdict = "Zero OOM events or OOM kills recorded in mysqld's cgroup."
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=oom_kill, unit="",
        numbers=numbers, recommendation=rec, sources=sources
    )


def _fxb_filesystem_reason(disk):
    view = disk.get("filesystem_view")
    if view == "same":
        return ""
    if view == "other":
        return "Free space could not be read: mysqld sees a different filesystem at %s than the SSH login." % _disk_label(disk)
    return "Free space could not be read: the filesystem at %s could not be compared with the SSH login's mount table." % _disk_label(disk)


def _fxb_net_namespace(host):
    """The report's network.namespace: "same", "other", or None (null, absent or unrecognized)."""
    value = _dict(_dict(host).get("network")).get("namespace")
    return value if value in ("same", "other") else None


_FXB_NETNS_OTHER = (
    "mysqld runs in another network namespace, whose net.core.somaxconn Host cannot read "
    "(somaxconn is per network namespace)."
)
_FXB_NETNS_UNCONFIRMED = (
    "mysqld's network namespace could not be confirmed to be the reader's, so net.core.somaxconn may belong "
    "to another namespace."
)
_FXB_NETNS_COUNTER_CAVEAT = (
    "Counters are in mysqld's network namespace, which could not be confirmed to match the SSH reader's namespace."
)
_FXB_NETNS_COUNTER_OTHER = (
    "Counters are in mysqld's network namespace, which differs from the SSH reader's namespace."
)


def _fxb_await_state(disk, await_key, rate_key):
    """("value", ms), ("none", None) when no request of that kind completed, or ("unknown", None).

    The collector reports a null await when no request of that kind completed
    in the window (iostats.rst fields 1 and 5 count completed requests). A null
    await is read as "no completion" only when the matching raw completion
    delta is 0. Rounded per-second rates can be 0.0 when I/O did complete.
    """
    ms = _num(disk.get(await_key))
    if ms is not None:
        return "value", ms
    completion_key = "reads" if rate_key == "reads_per_s" else "writes"
    if type(disk.get(completion_key)) is int and disk[completion_key] == 0:
        return "none", None
    return "unknown", None


def _fxb_await_text(state, ms, kind):
    if state == "value":
        return "%s ms %s" % (_count_text(_round(ms, 2)), kind)
    if state == "none":
        return "no %ss completed" % kind
    return "%s not measured" % kind


def _fxb_first_temp_file(spec):
    """First file name of one innodb_temp_data_file_path entry, or "".

    mysql-server 5.7.44 storage/innobase/fsp/fsp0sysspace.cc SysTablespace::
    parse_params: the name runs to the first ':' not followed by '\\', '/' or
    ':', and files are separated by ';'.
    """
    text = str(spec or "").strip()
    i = 0
    while i < len(text):
        if text[i] == ":" and not (i + 1 < len(text) and text[i + 1] in "\\/:"):
            break
        i += 1
    if i >= len(text):
        return ""
    return text[:i].strip()


def _fxb_temp_file_names(spec):
    """Parse every semicolon-separated MySQL 5.7 InnoDB datafile name."""
    import re

    def size_mib(digits, unit):
        if digits is None or len(digits) > 18:
            return None
        amount = int(digits)
        if unit in ("G", "g"):
            amount *= 1024
        elif unit in ("K", "k"):
            amount //= 1024
        elif unit not in ("M", "m"):
            amount //= 1024 * 1024
        return amount if amount > 0 else None

    text = str(spec or "").strip()
    if not text:
        return None
    entries = text.split(";")
    names = []
    for index, entry in enumerate(entries):
        name = _fxb_first_temp_file(entry)
        delimiter = -1
        for pos, char in enumerate(entry):
            if char == ":" and not (pos + 1 < len(entry) and entry[pos + 1] in "\\/:"):
                delimiter = pos
                break
        if not name or delimiter < 0:
            return None
        options = entry[delimiter + 1:].strip()
        match = re.fullmatch(
            r"([0-9]+)([kKmMgG])?(?::autoextend(?::max:([0-9]+)([kKmMgG])?)?)?(?:newraw|raw|new)?",
            options,
        )
        initial_mib = size_mib(match.group(1), match.group(2)) if match else None
        max_mib = size_mib(match.group(3), match.group(4)) if match and match.group(3) else None
        if (not match or initial_mib is None or (":max:" in options and
                (max_mib is None or max_mib < initial_mib))):
            return None
        if ":autoextend" in options and index != len(entries) - 1:
            return None
        names.append(name)
    return names


def _fxb_mysql_temp_target(host, variables, vt):
    """MySQL on-disk temp location, adding the pre-8.0.16 and pre-8.0.13 rules to _f2_mysql_temp_target.

    Returns the same (role, label, disk, description, error) tuple.
    """
    import posixpath

    if vt >= (8, 0, 16):
        return _f2_mysql_temp_target(host, variables, vt)
    raw_engine = variables.get("internal_tmp_disk_storage_engine")
    disk_engine = str(raw_engine or "").strip().upper()
    if not disk_engine:
        # mysql-server 5.7.44 sql/sys_vars.cc:4411-4416 (MyISAM or InnoDB,
        # default InnoDB); MyISAM tables go to tmpdir (sql/sql_tmp_table.cc:730).
        return (
            "unknown", "temp storage", None, "",
            "internal_tmp_disk_storage_engine was not reported, so it is unknown whether on-disk internal "
            "temporary tables go to tmpdir (MyISAM) or to the InnoDB temporary tablespace.",
        )
    if disk_engine != "INNODB" or vt >= (8, 0, 13):
        return _f2_mysql_temp_target(host, variables, vt)
    # Before 8.0.13 InnoDB internal temp tables live in the shared temporary
    # tablespace: srv_data_home (innodb_data_home_dir, or the datadir when it is
    # unset) joined with the file name from innodb_temp_data_file_path.
    # mysql-server 5.7.44 storage/innobase/handler/ha_innodb.cc:3677-3678,
    # 3723-3738, fsp/fsp0sysspace.cc:299-301 and fil/fil0fil.cc:3186-3254
    # (fil_make_filepath appends the name without special-casing an absolute
    # one); 8.0.12 ha_innodb.cc:3718-3720,4027-4035 is the same. Session
    # temporary tablespaces (#innodb_temp) arrive in 8.0.13 (srv/srv0tmp.cc).
    if variables.get("innodb_temp_data_file_path") is None or variables.get("innodb_data_home_dir") is None:
        missing = [n for n in ("innodb_data_home_dir", "innodb_temp_data_file_path") if variables.get(n) is None]
        return (
            "unknown", "InnoDB temporary tablespace", None, "",
            "%s was not reported, so the InnoDB temporary tablespace location is unknown." % " and ".join(missing),
        )
    raw_spec = variables.get("innodb_temp_data_file_path")
    names = _fxb_temp_file_names(raw_spec)
    if not names:
        return (
            "unknown", "InnoDB temporary tablespace", None, "",
            "innodb_temp_data_file_path (%s) could not be parsed, so the InnoDB temporary tablespace location is "
            "unknown." % _safe_text(raw_spec),
        )
    home = str(variables.get("innodb_data_home_dir") or "").strip()
    datadir_var = str(variables.get("datadir") or "").strip()
    data_disks = _disks_with_role(host, "datadir")
    if not home and any(name.startswith("/") for name in names):
        # SHOW VARIABLES reports an unset innodb_data_home_dir and an explicit
        # empty one the same way. Unset, the home is "./" and "/tmp/ibtmp1"
        # becomes ".//tmp/ibtmp1" under the datadir; explicitly empty, the name
        # is used as is (mysql-server 5.7.44 ha_innodb.cc:3677-3678 and
        # fil/fil0fil.cc:3206-3253).
        return (
            "unknown", "InnoDB temporary tablespace", None, "",
            "innodb_temp_data_file_path names an absolute file and innodb_data_home_dir is empty, which reads the "
            "same whether it is unset (the file is under the datadir) or set to an empty value (the file is at "
            "that path), so the InnoDB temporary tablespace location is unknown.",
        )
    if home.startswith("/"):
        base = home
    elif datadir_var.startswith("/"):
        # mysqld runs with the datadir as its working directory, so an empty or
        # relative innodb_data_home_dir is the datadir or a path under it.
        base = posixpath.join(datadir_var, home)
    else:
        return (
            "unknown", "InnoDB temporary tablespace", None, "",
            "datadir was not reported, so the InnoDB temporary tablespace files cannot be resolved.",
        )
    norm_dd = posixpath.normpath(datadir_var) if datadir_var.startswith("/") else ""
    resolved, descriptions = [], []
    for name in names:
        # fil_make_filepath concatenates the file name to its home even when
        # that name begins with '/', then normalizes the resulting path.
        full = posixpath.normpath(base.rstrip("/") + "/" + name.lstrip("/"))
        descriptions.append(_safe_text(full))
        matched = _f2_match_nonroot_disk(host, full)
        if matched is None and norm_dd and (full == norm_dd or full.startswith(norm_dd.rstrip("/") + "/")):
            matched = data_disks[0] if data_disks else None
        if matched is None:
            return (
                "unknown", "InnoDB temporary tablespace", None, "",
                "Filesystem statistics for InnoDB temporary tablespace file (%s) were not reported."
                % _safe_text(full),
            )
        if not any(existing.get("mount") == matched.get("mount") for existing in resolved):
            resolved.append(matched)
    data_mounts = set(disk.get("mount") for disk in data_disks)
    all_data = bool(resolved) and all(disk.get("mount") in data_mounts for disk in resolved)
    if all_data:
        target_role, target_label = "datadir", "datadir"
    else:
        target_role, target_label = "innodb_temp_data_file_path", "InnoDB temporary tablespace"
    desc = "InnoDB internal temp tables use files %s (innodb_data_home_dir joined with innodb_temp_data_file_path)" % (
        ", ".join(descriptions),
    )
    return target_role, target_label, resolved, desc, None


def _check_disk_free_space(host):
    key = "disk_free_space"
    db_mounts = _db_disks(host)
    sources = ("disks[].free_bytes", "disks[].total_bytes", "disks[].free_inodes", "disks[].total_inodes",
               "statvfs", "disks[].filesystem_view")
    if not db_mounts:
        return _unknown_diag(
            key, host, ("statvfs", "mountinfo"), "No filesystem statistics were reported for database paths.", sources
        )
    # A disk whose filesystem differs between mysqld's view and the SSH
    # login's (a private /tmp, a container) has no free space and is listed as
    # unknown below; the other disks are still judged.
    reasons = [_fxb_filesystem_reason(d) for d, _ in db_mounts if _fxb_filesystem_reason(d)]
    numbers = []
    full_mounts = []
    missing_mounts = []
    missing_paths = []
    known_inodes = []
    min_free_pct = None
    min_mount_label = None
    for d, roles in db_mounts:
        free_b = _num(d.get("free_bytes"))
        total_b = _num(d.get("total_bytes"))
        free_inodes = _num(d.get("free_inodes"))
        total_inodes = _num(d.get("total_inodes"))
        if d.get("filesystem_view") != "same":
            # Numbers read in the SSH login's view would describe another filesystem.
            free_b = total_b = free_inodes = total_inodes = None
        # statfs(2): "Fields that are undefined for a particular filesystem
        # are set to 0"; btrfs allocates inodes dynamically and never sets
        # f_files or f_ffree (fs/btrfs/super.c btrfs_statfs after the zeroing
        # in fs/statfs.c). Zero total inodes means there is no inode limit to
        # judge, not that inodes ran out.
        no_inode_table = total_inodes == 0
        if no_inode_table:
            free_inodes = None
        label = _disk_label(d)
        role_text = ", ".join(roles)
        mount = str(d.get("mount") or "")
        bytes_ok = free_b is not None and total_b is not None and total_b > 0
        if bytes_ok:
            pct = 100.0 * free_b / total_b
            if min_free_pct is None or pct < min_free_pct:
                min_free_pct = pct
                min_mount_label = "%s (%s)" % (label, role_text)
            numbers.append(
                health._number_item(
                    "free_%s" % "_".join(roles),
                    "%s [%s]" % (label, role_text),
                    pct,
                    "%",
                    "%s free of %s (%.1f%%), %s" % (
                        _bytes_text(free_b),
                        _bytes_text(total_b),
                        pct,
                        "no fixed inode limit" if no_inode_table else "free_inodes unknown" if free_inodes is None
                        else "%s free inodes" % _count_text(free_inodes),
                    ),
                )
            )
        elif free_inodes is not None:
            numbers.append(
                health._number_item(
                    "free_inodes_%s" % "_".join(roles),
                    "%s [%s] free inodes" % (label, role_text),
                    free_inodes,
                    "",
                )
            )
        if free_inodes is not None:
            known_inodes.append("%s: %s free inodes" % (label, _count_text(free_inodes)))
        missing_fields = []
        if free_b is None:
            missing_fields.append("free_bytes")
        if total_b is None or total_b <= 0:
            missing_fields.append("total_bytes")
        if free_inodes is None and not no_inode_table:
            missing_fields.append("free_inodes")
        if missing_fields:
            missing_mounts.append((label, role_text, missing_fields))
            if mount:
                missing_paths.append(mount)
        if free_b == 0 or (free_inodes is not None and free_inodes == 0):
            full_mounts.append((label, role_text, free_b, free_inodes))
    if full_mounts:
        status = "problem"
        first = full_mounts[0]
        headline = "0 free %s on %s" % ("bytes" if first[2] == 0 else "inodes", first[0])
        verdict = "Database filesystem %s (%s) has no available %s for mysqld (ENOSPC)." % (
            first[0],
            first[1],
            "space" if first[2] == 0 else "inodes",
        )
        rec = {
            "text": "Free space or purge old binary logs (PURGE BINARY LOGS) immediately, or expand the filesystem.",
            "caveat": "On ext4, statvfs f_bavail hits zero while 5% root-reserved blocks remain; mysqld still fails with ENOSPC.",
        }
    elif missing_mounts:
        missing_kinds = []
        for _, _, mfields in missing_mounts:
            for field in mfields:
                if field not in missing_kinds:
                    missing_kinds.append(field)
        known_parts = []
        if min_free_pct is not None:
            known_parts.append("tightest space %.1f%% free on %s" % (min_free_pct, min_mount_label))
        elif known_inodes:
            known_parts.extend(known_inodes)
        missing_desc = "; ".join("%s (%s) missing %s" % (lbl, rtxt, ", ".join(mf)) for lbl, rtxt, mf in missing_mounts)
        unreadable = _unreadable_text(host, ("statvfs",), "", exact=tuple(missing_paths))
        if known_parts:
            verdict = "Known %s; %s (unknown)." % ("; ".join(known_parts), missing_desc)
        else:
            verdict = "Missing filesystem counters: %s (unknown)." % missing_desc
        if unreadable:
            verdict += " " + unreadable
        if reasons:
            verdict += " " + " ".join(reasons)
        if min_free_pct is not None:
            headline = "Unknown (%.1f%% free, %s unknown)" % (min_free_pct, ", ".join(missing_kinds))
        else:
            headline = "Unknown (missing %s)" % ", ".join(missing_kinds)
        return health._diagnostic(
            key,
            RULES[key]["title"],
            "unknown",
            headline,
            verdict,
            RULES[key]["why"] + " " + RULES[key]["caveat"],
            "Not judged: missing %s." % ", ".join(missing_kinds),
            value=min_free_pct,
            unit="%" if min_free_pct is not None else "",
            numbers=numbers,
            sources=sources,
        )
    else:
        status = "ok"
        headline = "%.1f%% min free (%s)" % (min_free_pct, min_mount_label)
        verdict = "All database paths have free space and inodes; tightest mount is %s at %.1f%% free." % (
            min_mount_label,
            min_free_pct,
        )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=min_free_pct, unit="%", numbers=numbers, recommendation=rec, sources=sources
    )


def _check_disk_latency(host):
    key = "disk_latency"
    datadir_disks = _disks_with_role(host, "datadir")
    sources = ("disks[].read_await_ms", "disks[].write_await_ms", "/proc/diskstats")
    if not datadir_disks:
        return _unknown_diag(key, host, ("/proc/diskstats", "diskstats"), "No block device was reported for datadir.", sources)
    d = datadir_disks[0]
    r_state, read_ms = _fxb_await_state(d, "read_await_ms", "reads_per_s")
    w_state, write_ms = _fxb_await_state(d, "write_await_ms", "writes_per_s")
    in_flight = _num(d.get("in_flight"))
    qdepth = _num(d.get("queue_depth"))
    rotational = d.get("rotational")
    sources = sources + ("disks[].in_flight",)
    if read_ms is None and write_ms is None:
        if r_state == "none" and w_state == "none" and in_flight is not None:
            # iostats.rst:71-73: field 9 counts requests given to the queue and
            # not yet finished.
            flight_num = [health._number_item("in_flight", "Requests in flight at the end of the window", in_flight, "")]
            meta = RULES[key]
            if in_flight > 0:
                status, headline = "watch", "%s in flight, none completed" % _count_text(in_flight)
                verdict = (
                    "datadir device %s completed no reads or writes in the window while %s request%s %s still in "
                    "flight at its end: requests were outstanding and none finished, so no latency was measured."
                    % (_disk_label(d), _count_text(in_flight), "" if in_flight == 1 else "s",
                       "was" if in_flight == 1 else "were")
                )
                rule = "watch when requests were in flight and none completed in the window"
            else:
                status, headline = "ok", "No I/O completed in the window"
                verdict = ("datadir device %s had no I/O completed in the window and nothing in flight, so there "
                           "was no latency to measure." % _disk_label(d))
                rule = "ok when no request completed in the window and none was in flight"
            return health._diagnostic(
                key, meta["title"], status, headline, verdict, meta["why"] + " " + meta["caveat"], rule,
                value=in_flight, unit="", numbers=flight_num, sources=sources,
            )
        dev = str(d.get("device") or "")
        if r_state == "none" and w_state == "none":
            msg = ("No request completed on the datadir device (%s) in the window and in_flight was not reported, "
                   "so requests left outstanding cannot be ruled out." % _disk_label(d))
        else:
            msg = "Device await latency for datadir (%s) was not reported." % _disk_label(d)
        return _unknown_diag(
            key, host, ("/proc/diskstats", "diskstats") + (("/sys/block/" + dev,) if dev else ()),
            msg, sources
        )
    numbers = []
    if read_ms is not None:
        numbers.append(health._number_item("read_await_ms", "Read await (%s)" % _disk_label(d), read_ms, "ms"))
    if write_ms is not None:
        numbers.append(health._number_item("write_await_ms", "Write await (%s)" % _disk_label(d), write_ms, "ms"))
    if in_flight is not None:
        numbers.append(health._number_item("in_flight", "Requests in flight at the end of the window", in_flight, ""))
    if qdepth is not None:
        numbers.append(health._number_item("queue_depth", "Average queue depth", qdepth, ""))
    if rotational is not None:
        numbers.append(health._number_item("rotational", "Device kind", None, "", "HDD (rotational)" if rotational else "SSD / NVMe (non-rotational)"))
    for role in ("redo", "binlog", "tmpdir"):
        for other in _disks_with_role(host, role):
            if other is not d and (other.get("device") != d.get("device")):
                o_w = _num(other.get("write_await_ms"))
                if o_w is not None:
                    numbers.append(health._number_item("%s_write_await_ms" % role, "%s write await (%s)" % (role, _disk_label(other)), o_w, "ms"))
    worst_ms = max(x for x in (read_ms, write_ms) if x is not None)
    headline = "%s, %s" % (_fxb_await_text(r_state, read_ms, "read"), _fxb_await_text(w_state, write_ms, "write"))
    verdict = "datadir device %s: %s, %s%s." % (
        _disk_label(d),
        _fxb_await_text(r_state, read_ms, "read"),
        _fxb_await_text(w_state, write_ms, "write"),
        "; %s request%s in flight at the end of the window" % (_count_text(in_flight), "" if in_flight == 1 else "s")
        if in_flight else "",
    )
    return _diag_from_rule(key, "info", headline, verdict, value=worst_ms, unit="ms", numbers=numbers, sources=sources)


def _check_disk_utilization(host):
    key = "disk_utilization"
    datadir_disks = _disks_with_role(host, "datadir")
    sources = ("disks[].util_pct", "disks[].queue_depth", "/proc/diskstats")
    if not datadir_disks:
        return _unknown_diag(key, host, ("/proc/diskstats", "diskstats"), "No block device was reported for datadir.", sources)
    d = datadir_disks[0]
    util = _num(d.get("util_pct"))
    qdepth = _num(d.get("queue_depth"))
    scheduler = _safe_text(d.get("scheduler") or "")
    read_ahead = _num(d.get("read_ahead_kb"))
    write_cache = _safe_text(d.get("write_cache") or "")
    rotational = d.get("rotational")
    if util is None:
        dev = str(d.get("device") or "")
        return _unknown_diag(
            key, host, ("/proc/diskstats", "diskstats") + (("/sys/block/" + dev,) if dev else ()),
            "Device utilization for datadir (%s) was not reported." % _disk_label(d), sources
        )
    numbers = [health._number_item("util_pct", "Device utilization (%s)" % _disk_label(d), util, "%")]
    if qdepth is not None:
        numbers.append(health._number_item("queue_depth", "Average queue depth", qdepth, ""))
    if scheduler:
        numbers.append(health._number_item("scheduler", "I/O scheduler", None, "", scheduler))
    if read_ahead is not None:
        numbers.append(health._number_item("read_ahead_kb", "Read-ahead", read_ahead, "KiB"))
    if write_cache:
        numbers.append(health._number_item("write_cache", "Device write cache", None, "", write_cache))
    if rotational is not None:
        numbers.append(health._number_item("rotational", "Device kind", None, "", "HDD (rotational)" if rotational else "SSD / NVMe (non-rotational)"))
    headline = "About %.1f%% busy (%s)" % (util, _disk_label(d))
    verdict = "datadir device %s had about %.1f%% kernel-accounted busy time in the window%s." % (
        _disk_label(d),
        util,
        " (queue depth %.2f)" % qdepth if qdepth is not None else "",
    )
    return _diag_from_rule(key, "info", headline, verdict, value=util, unit="%", numbers=numbers, sources=sources)


def _check_listen_overflows(host):
    key = "listen_overflows"
    net = _dict(_dict(host).get("network"))
    overflows = _num(net.get("listen_overflows"))
    drops = _num(net.get("listen_drops"))
    listen = _dict(net.get("listen"))
    queue = _num(listen.get("queue"))
    port = _num(listen.get("port"))
    ns = _fxb_net_namespace(host)
    settings = [_kernel_setting(host, "net.core.somaxconn") if ns != "other" else None]
    sources = ("network.listen_overflows", "network.listen_drops", "/proc/net/netstat")
    if overflows is None and drops is None:
        return _unknown_diag(
            key,
            host,
            ("/proc/net/netstat", "netstat"),
            "ListenOverflows and ListenDrops were not reported.",
            sources,
            settings=settings,
        )
    numbers = []
    if overflows is not None:
        numbers.append(health._number_item("listen_overflows", "Listen queue overflows", overflows, ""))
    if drops is not None:
        numbers.append(health._number_item("listen_drops", "Listen socket drops", drops, ""))
    if queue is not None:
        numbers.append(
            health._number_item("listen_queue", "Current accept queue%s" % (" (port %d)" % int(port) if port else ""), queue, "")
        )
    if overflows is not None and overflows > 0:
        status = "problem"
        headline = "%s listen overflow%s" % (_count_text(overflows), "" if overflows == 1 else "s")
        verdict = "%s TCP listen-queue overflow%s occurred: the accept queue was full and new connections were refused or delayed." % (
            _count_text(overflows),
            "" if overflows == 1 else "s",
        )
        if drops is None:
            verdict += " listen_drops was not reported (unknown)."
        rec = {
            "text": "Raise net.core.somaxconn and mysqld's back_log (requires mysqld restart), and check why accept() "
                    "stalled (for example thread creation or authentication).",
            "caveat": "ListenOverflows covers all listening sockets in mysqld's network namespace.",
        }
    elif drops is not None and drops > 0:
        # Known drops are judged even when ListenOverflows is missing.
        over = "0" if overflows == 0 else "unknown"
        status = "watch"
        headline = "%s overflows, %s drop%s" % (over, _count_text(drops), "" if drops == 1 else "s")
        verdict = "ListenOverflows %s, and %s ListenDrop%s occurred on listening sockets." % (
            over,
            _count_text(drops),
            "" if drops == 1 else "s",
        )
        rec = {
            "text": "Check host memory pressure and TCP listener settings; ListenDrops without ListenOverflows occurs "
                    "on allocation failures or socket-state drops.",
            "caveat": "ListenDrops covers all listening sockets in mysqld's network namespace.",
        }
    elif overflows is None or drops is None:
        missing = []
        known = []
        if overflows is None:
            missing.append("listen_overflows")
        else:
            known.append("listen_overflows=%s" % _count_text(overflows))
        if drops is None:
            missing.append("listen_drops")
        else:
            known.append("listen_drops=%s" % _count_text(drops))
        unreadable = _unreadable_text(host, ("/proc/net/netstat", "netstat"), "", exact=())
        verdict = "Known %s; %s was not reported (unknown)." % (", ".join(known), ", ".join(missing))
        if unreadable:
            verdict += " " + unreadable
        return health._diagnostic(
            key,
            RULES[key]["title"],
            "unknown",
            "Unknown (%s missing)" % ", ".join(missing),
            verdict,
            RULES[key]["why"] + " " + RULES[key]["caveat"],
            "Not judged: missing %s." % ", ".join(missing),
            numbers=numbers,
            settings=settings,
            sources=sources,
        )
    else:
        status = "ok"
        headline = "0 overflows"
        verdict = "Zero TCP listen overflows or listening-socket drops occurred."
        rec = None
    if ns != "same":
        verdict += " " + (_FXB_NETNS_OTHER if ns == "other" else _FXB_NETNS_UNCONFIRMED)
    return _diag_from_rule(
        key, status, headline, verdict, value=overflows, unit="", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_tcp_retransmits(host):
    key = "tcp_retransmits"
    net = _dict(_dict(host).get("network"))
    ns = _fxb_net_namespace(host)
    retrans = _num(net.get("retrans_segs_per_s"))
    out_segs = _num(net.get("out_segs_per_s"))
    retrans_pct = _num(net.get("retrans_pct"))
    settings = [_kernel_setting(host, "net.ipv4.tcp_keepalive_time") if ns != "other" else None]
    sources = ("network.retrans_segs_per_s", "network.out_segs_per_s", "network.retrans_pct",
               "/proc/<pid>/net/snmp")
    if retrans is None or (retrans_pct is None and out_segs is None):
        reason = "TCP retransmission counters (/proc/<pid>/net/snmp) were not reported."
        if ns != "same":
            reason += " " + (_FXB_NETNS_COUNTER_OTHER if ns == "other" else _FXB_NETNS_COUNTER_CAVEAT)
        return _unknown_diag(
            key, host, ("snmp",), reason, sources, settings=settings
        )
    if retrans_pct is None:
        retrans_pct = (100.0 * retrans / out_segs) if out_segs else 0.0
    numbers = [
        health._number_item("retrans_pct", "Retransmitted share", retrans_pct, "%"),
        health._number_item("retrans_segs_per_s", "Retransmitted segments", retrans, "/s"),
    ]
    if out_segs is not None:
        numbers.append(health._number_item("out_segs_per_s", "Outgoing TCP segments", out_segs, "/s"))
    headline = "%.2f%% (%s/s)" % (retrans_pct, _count_text(_round(retrans, 2)))
    verdict = "TCP retransmission rate in mysqld's network namespace was %.2f%% (%s retransmitted segments/s)." % (
        retrans_pct,
        _count_text(_round(retrans, 2)),
    )
    if ns != "same":
        verdict += " " + (_FXB_NETNS_COUNTER_OTHER if ns == "other" else _FXB_NETNS_COUNTER_CAVEAT)
    return _diag_from_rule(
        key, "info", headline, verdict, value=retrans_pct, unit="%", numbers=numbers, settings=settings, sources=sources
    )


# ---- cross-checks (host + sql) -----------------------------------------------


def _engine_identity(variables):
    variables = variables or {}
    version = str(variables.get("version") or "")
    comment = variables.get("version_comment")
    vsql = variables.get("villagesql_server_version")
    ident = product_identity(version, comment, vsql)
    return ident["engine"], version, _version_tuple(version)


def _check_memory_budget_vs_host(host, sql):
    key = "memory_budget_vs_host"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    status_map = _dict(s.get("status"))
    engine, version, vt = _engine_identity(variables)
    mem = _dict(_dict(host).get("memory"))
    cg = _dict(_dict(host).get("cgroup"))
    cg_mem = _dict(cg.get("memory"))
    cg_path = _safe_text(cg.get("path") or "")
    host_ram = _num(mem.get("total_bytes"))
    cg_max, max_state, max_source, max_unknown = _fxa_cgroup_limit_state(cg_mem, "max", host, "memory.max")
    cg_high, high_state, high_source, high_unknown = _fxa_cgroup_limit_state(cg_mem, "high", host, "memory.high")
    mysqld = _dict(_dict(host).get("mysqld"))
    rss_total, _ = _fxa_mysqld_rss_total(mysqld)
    sources = (
        "memory.total_bytes",
        "cgroup.memory.max_bytes",
        "cgroup.memory.max_state",
        "cgroup.memory.max_source",
        "cgroup.memory.high_bytes",
        "cgroup.memory.high_state",
        "cgroup.memory.high_source",
        "innodb_buffer_pool_size",
        "max_connections",
        "sort_buffer_size",
        "join_buffer_size",
        "read_buffer_size",
        "read_rnd_buffer_size",
        "thread_stack",
        "net_buffer_length",
    )
    setting_names = [
        "innodb_buffer_pool_size",
        "innodb_log_buffer_size",
        "key_buffer_size",
        "temptable_max_ram",
        "internal_tmp_mem_storage_engine",
        "sort_buffer_size",
        "join_buffer_size",
        "read_buffer_size",
        "read_rnd_buffer_size",
        "thread_stack",
        "net_buffer_length",
        "log_bin",
        "binlog_cache_size",
        "binlog_stmt_cache_size",
        "tmp_table_size",
        "max_heap_table_size",
        "max_connections",
    ]
    if engine == "mariadb":
        setting_names += ["query_cache_size", "aria_pagecache_buffer_size"]
    # MariaDB exposes the variable when the plugin is loaded; AliSQL also
    # exposes it with the engine disabled (ha_duckdb.cc:1524-1528,1650;
    # AliSQL sql/sys_vars_ext.cc:46-57).
    flavor = product_identity(version, variables.get("version_comment"),
                              variables.get("villagesql_server_version"))["flavor"]
    duckdb_active = ((engine == "mariadb" and ("duckdb_memory_limit" in variables or
                      any(str(k).lower().startswith("duckdb_") for k in status_map))) or
                     (flavor == "alisql" and str(variables.get("duckdb_mode") or "").strip().upper() == "ON"))
    if duckdb_active:
        setting_names.append("duckdb_memory_limit")
        sources += ("duckdb_memory_limit",)
    settings = [_sql_setting(variables, n, engine, version) for n in setting_names]

    # Effective cgroup memory ceiling: tightest of memory.max and memory.high.
    cg_candidates = []
    if max_state == "limit" and cg_max is not None:
        cg_candidates.append((cg_max, 0, "cgroup memory.max", max_source))
    if high_state == "limit" and cg_high is not None:
        cg_candidates.append((cg_high, 1, "cgroup memory.high", high_source))
    if cg_candidates:
        cg_limit, _, cg_kind, cg_source = min(cg_candidates)
        cg_src_note = _fxa_limit_source_note(cg_source, cg_path)
        cg_label = "%s (%s)" % (cg_kind, cg_src_note) if cg_src_note else cg_kind
    else:
        cg_limit, cg_label = None, ""

    unknown_parts = []
    if max_state == "unknown" or max_unknown:
        unknown_parts.append("memory.max")
    if high_state == "unknown" or high_unknown:
        unknown_parts.append("memory.high")
    unknown_levels = _fxa_format_path_list(max_unknown + high_unknown)
    cg_has_unknown = bool(unknown_parts) or bool(_unreadable_entries(host, ("memory.max", "memory.high")))

    if host_ram is not None and host_ram > 0 and cg_limit is not None:
        if cg_limit <= host_ram:
            ceiling = cg_limit
            ceiling_label = cg_label
        else:
            ceiling = host_ram
            ceiling_label = "host RAM"
    elif cg_limit is not None:
        ceiling = cg_limit
        ceiling_label = cg_label
    elif host_ram is not None and host_ram > 0:
        ceiling = host_ram
        ceiling_label = "host RAM"
    else:
        return _unknown_diag(
            key, host, ("/proc/meminfo", "memory.max", "memory.high"),
            "Neither host RAM nor cgroup memory limits were reported.",
            sources, settings=settings
        )

    missing = []

    def _read_nonneg(name, required=True):
        val = _num(variables.get(name))
        if val is None or val < 0:
            if required:
                missing.append(name)
            return None
        return val

    bp = _read_nonneg("innodb_buffer_pool_size")
    log_buf = _read_nonneg("innodb_log_buffer_size")
    key_buf = _read_nonneg("key_buffer_size")
    global_bytes = (bp or 0) + (log_buf or 0) + (key_buf or 0)
    if engine == "mariadb":
        # Non-mmap MariaDB allocates two redo buffers (buf and flush_buf) of innodb_log_buffer_size.
        log_mmap = str(variables.get("innodb_log_file_mmap") or "").upper()
        if log_buf is not None and log_mmap not in ("ON", "1", "TRUE"):
            global_bytes += log_buf
        qc = _read_nonneg("query_cache_size", required=False)
        aria = _read_nonneg("aria_pagecache_buffer_size", required=False)
        global_bytes += (qc or 0) + (aria or 0)
    else:
        qc = _read_nonneg("query_cache_size", required=False)
        if qc:
            global_bytes += qc

    duckdb_limit = None
    duckdb_counted = False
    if duckdb_active:
        duckdb_limit = _read_nonneg("duckdb_memory_limit")
        if duckdb_limit == 0:
            # Zero selects an automatic limit, not zero usage: MariaDB
            # ha_duckdb.cc:1524-1528 and runtime/duckdb_config.cc:84-94;
            # AliSQL sql/sys_vars_ext.cc:53-57.
            missing.append("duckdb_memory_limit (automatic limit is unknown)")
        elif duckdb_limit is not None:
            global_bytes += duckdb_limit
            duckdb_counted = True

    session_names = ("sort_buffer_size", "join_buffer_size", "read_buffer_size", "read_rnd_buffer_size", "thread_stack")
    session_bytes = 0
    for name in session_names:
        v = _read_nonneg(name)
        if v is not None:
            session_bytes += v
    net_buf = _read_nonneg("net_buffer_length")
    if net_buf is not None:
        # Network buffer and result buffer are both allocated per connection.
        session_bytes += net_buf * 2

    log_bin = str(variables.get("log_bin") or "").upper()
    if log_bin in ("ON", "1", "YES"):
        for name in ("binlog_cache_size", "binlog_stmt_cache_size"):
            v = _read_nonneg(name)
            if v is not None:
                session_bytes += v
    elif log_bin not in ("OFF", "0", "NO"):
        missing.append("log_bin")

    temp_engine = str(variables.get("internal_tmp_mem_storage_engine") or "").upper()
    is_mysql57 = engine == "mysql" and any(vt) and vt < (8, 0, 0)
    if not temp_engine and is_mysql57:
        temp_engine = "MEMORY"
    if engine == "mariadb" or temp_engine == "MEMORY":
        tmp_sz = _read_nonneg("tmp_table_size")
        if tmp_sz is None and engine == "mariadb":
            tmp_sz = _read_nonneg("tmp_memory_table_size", required=False)
            if tmp_sz is not None and "tmp_table_size" in missing:
                missing.remove("tmp_table_size")
        heap_sz = _read_nonneg("max_heap_table_size")
        if tmp_sz is not None and heap_sz is not None:
            session_bytes += min(tmp_sz, heap_sz)
    elif temp_engine == "TEMPTABLE" and "temptable_max_ram" in variables:
        tt_ram = _read_nonneg("temptable_max_ram")
        if tt_ram is not None:
            global_bytes += tt_ram
    else:
        missing.append("internal_tmp_mem_storage_engine")

    max_conn = _read_nonneg("max_connections")
    budget_max = (global_bytes + session_bytes * max_conn) if max_conn is not None else None

    connected = _num(status_map.get("Threads_connected"))
    peak_conn = _num(status_map.get("Max_used_connections"))
    ceil_desc = "%s; cgroup limit unreadable" % ceiling_label if cg_has_unknown else ceiling_label
    numbers = [
        health._number_item("ceiling_bytes", "Effective memory ceiling (%s)" % ceil_desc, ceiling, "B"),
        health._number_item("buffer_pool_bytes", "innodb_buffer_pool_size", bp, "B") if bp is not None else None,
        health._number_item("global_bytes", "Configured global buffers and DuckDB limit" if duckdb_counted else "Configured global buffers", global_bytes, "B"),
        health._number_item("session_bytes", "Per-connection sizing estimate", session_bytes, "B", estimate=True),
        health._number_item("max_connections", "max_connections", max_conn, "") if max_conn is not None else None,
        health._number_item(
            "budget_max_bytes",
            "Sizing estimate at max_connections",
            budget_max,
            "B",
            estimate=True,
        ) if budget_max is not None else None,
    ]
    if duckdb_active and duckdb_limit is not None:
        numbers.append(health._number_item("duckdb_memory_limit", "duckdb_memory_limit (configured limit)",
                                           duckdb_limit, "B", text="0 (automatic)" if duckdb_limit == 0 else None))
    if connected is not None:
        numbers.append(
            health._number_item(
                "budget_connected_bytes",
                "Sizing estimate at current Threads_connected (%s)" % _count_text(connected),
                global_bytes + session_bytes * connected,
                "B",
                estimate=True,
            )
        )
    if peak_conn is not None:
        numbers.append(
            health._number_item(
                "budget_peak_bytes",
                "Sizing estimate at Max_used_connections (%s)" % _count_text(peak_conn),
                global_bytes + session_bytes * peak_conn,
                "B",
                estimate=True,
            )
        )
    if rss_total is not None:
        numbers.append(
            health._number_item("mysqld_rss_bytes", "Measured mysqld RSS", rss_total, "B")
        )
    if cg_max is not None and cg_max > 0:
        numbers.append(health._number_item("cgroup_max_bytes", "cgroup memory.max", cg_max, "B"))
    if cg_high is not None and cg_high > 0:
        numbers.append(health._number_item("cgroup_high_bytes", "cgroup memory.high", cg_high, "B"))

    cg_unknown_note = ""
    if cg_has_unknown:
        which = " and ".join(unknown_parts) if unknown_parts else "memory.max / memory.high"
        cg_unknown_note = " Effective cgroup %s limit could not be read%s." % (
            which,
            " (unknown at: %s)" % unknown_levels if unknown_levels else "",
        )
        unreadable = _unreadable_text(host, ("memory.max", "memory.high"), "", exact=())
        if unreadable:
            cg_unknown_note += " " + unreadable

    # Configured sizing inputs exceeding the known ceiling are a warning, not an OOM prediction.
    global_label = "global buffers and DuckDB limit" if duckdb_counted else "global buffers"
    if bp is not None and global_bytes > ceiling:
        pct = (100.0 * global_bytes / ceiling) if ceiling > 0 else 100.0
        return _diag_from_rule(
            key,
            "watch",
            "%s sizing estimate %s > %s" % ("Global buffers and DuckDB limit" if duckdb_counted else "Global-buffer",
                                           _bytes_text(global_bytes), _bytes_text(ceiling)),
            "Configured %s (%s, %.0f%% of %s %s) exceed the memory ceiling; this sizing estimate "
            "does not establish that the server will run out of memory%s.%s" % (
                global_label,
                _bytes_text(global_bytes),
                pct,
                ceiling_label,
                _bytes_text(ceiling),
                " (partial inputs: %s)" % ", ".join(missing) if missing else "",
                cg_unknown_note,
            ),
            value=pct,
            unit="%",
            numbers=numbers,
            settings=settings,
            recommendation={
                "text": ("Review %s or raise %s." % (global_label, ceiling_label) if duckdb_counted else
                         "Lower innodb_buffer_pool_size (or the other global buffers) or raise %s." % ceiling_label),
                "caveat": "The buffer pool fills as data is read, so a warm server can reach this size; shrinking "
                          "it can increase disk reads.",
            },
            sources=sources,
        )

    if missing or budget_max is None:
        verdict = "Memory budget cannot be fully computed; missing or unresolved SQL inputs: %s.%s" % (
            ", ".join(missing),
            cg_unknown_note,
        )
        return health._diagnostic(
            key,
            RULES[key]["title"],
            "unknown",
            "Unknown (partial %s)" % _bytes_text(global_bytes),
            verdict,
            RULES[key]["why"] + " " + RULES[key]["caveat"],
            "Not judged: missing or unresolved SQL inputs (%s)." % ", ".join(missing),
            numbers=numbers,
            settings=settings,
            sources=sources,
        )

    pct_max = (100.0 * budget_max / ceiling) if ceiling > 0 else (100.0 if budget_max > 0 else 0.0)
    if budget_max > ceiling:
        status = "watch"
        headline = "%s sizing estimate (%.0f%% of %s)" % (_bytes_text(budget_max), pct_max, _bytes_text(ceiling))
        verdict = (
            "Sizing estimate at max_connections (%s, %.0f%% of %s %s) exceeds the limit; "
            "configured %s (%s) fit.%s" % (
                _bytes_text(budget_max),
                pct_max,
                ceiling_label,
                _bytes_text(ceiling),
                global_label,
                _bytes_text(global_bytes),
                cg_unknown_note,
            )
        )
        rec = {
            "text": "Check Max_used_connections, measured mysqld RSS, and memory PSI before changing settings; lower "
                    "max_connections or oversized per-session buffers if connections burst together.",
            "caveat": "This sizing estimate is not an upper bound and does not prove the server will run out of memory.",
        }
    elif cg_has_unknown:
        headline = "Unknown (%s vs %s %s; cgroup limit unreadable)" % (
            _bytes_text(budget_max),
            _bytes_text(ceiling),
            ceiling_label,
        )
        verdict = (
            "Sizing estimate at max_connections is %s (%.0f%% of %s %s; %s %s), but the effective "
            "cgroup memory limit could not be read and could be lower.%s" % (
                _bytes_text(budget_max),
                pct_max,
                ceiling_label,
                _bytes_text(ceiling),
                global_label,
                _bytes_text(global_bytes),
                cg_unknown_note,
            )
        )
        return health._diagnostic(
            key,
            RULES[key]["title"],
            "unknown",
            headline,
            verdict,
            RULES[key]["why"] + " " + RULES[key]["caveat"],
            "Not judged: cgroup memory limit could not be read (compared with %s only)." % ceiling_label,
            value=pct_max,
            unit="%",
            numbers=numbers,
            settings=settings,
            sources=sources,
        )
    else:
        status = "ok"
        headline = "%s sizing estimate (%.0f%% of %s)" % (_bytes_text(budget_max), pct_max, _bytes_text(ceiling))
        verdict = (
            "Sizing estimate at max_connections (%s, %.0f%% of %s %s) is below the ceiling "
            "(%s %s)." % (
                _bytes_text(budget_max),
                pct_max,
                ceiling_label,
                _bytes_text(ceiling),
                global_label,
                _bytes_text(global_bytes),
            )
        )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=pct_max, unit="%", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _f1_engine_identity(variables):
    """The engine as Health names it (product_identity), or None without a
    version string. Distribution builds are MySQL too: Ubuntu's
    version_comment is "(Ubuntu)" and RHEL's "Source distribution"."""
    engine, version, vt = _engine_identity(variables)
    if not version:
        engine = None
    return engine, version, vt


def _check_open_files_limit_vs_os(host, sql):
    key = "open_files_limit_vs_os"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    status_map = _dict(s.get("status"))
    engine, version, vt = _f1_engine_identity(variables)
    mysqld = _dict(_dict(host).get("mysqld"))
    limits = _dict(mysqld.get("limits"))
    of = _dict(limits.get("open_files"))
    soft = _num(of.get("soft"))
    hard = _num(of.get("hard"))
    pid = mysqld.get("pid")
    prefix = "/proc/%s/limits" % pid if pid is not None else "/limits"

    var_limit = _num(variables.get("open_files_limit"))
    max_conn = _num(variables.get("max_connections"))
    table_cache = _num(variables.get("table_open_cache"))
    settings = [
        _sql_setting(variables, "open_files_limit", engine, version),
        _sql_setting(variables, "max_connections", engine, version),
        _sql_setting(variables, "table_open_cache", engine, version),
    ]
    sources = ("open_files_limit", "mysqld.limits.open_files", "/proc/<pid>/limits")
    if soft is None or hard is None:
        return _unknown_diag(
            key, host, (prefix,),
            "/proc/<pid>/limits Max open files was not reported.",
            sources, settings=settings
        )
    if var_limit is None:
        return _unknown_diag(
            key, host, (),
            "SQL open_files_limit was not reported.",
            sources, settings=settings
        )
    # Current values cannot reconstruct the original startup request: both engines
    # can reduce connection/cache settings and replace open_files_limit at startup.
    # Base formulas: mysql-server 9.7.0 sql/mysqld.cc:10751-10763;
    # mariadb-server 13.0.1 sql/mysqld.cc:4170-4196 (optional pool FDs excluded).
    target = None
    missing = []
    if engine is None:
        missing.append("engine identity (version/version_comment)")
    if vt == (0, 0, 0):
        missing.append("readable version")
    for name, value in (("max_connections", max_conn), ("table_open_cache", table_cache)):
        if value is None:
            missing.append(name)
    if engine == "mariadb":
        extra = _num(variables.get("extra_max_connections"))
        instances = _num(variables.get("table_open_cache_instances"))
        for name, value in (("extra_max_connections", extra), ("table_open_cache_instances", instances)):
            settings.append(_sql_setting(variables, name, engine, version))
            if value is None:
                missing.append(name)
        if not missing:
            target = max(30 + max_conn + extra + table_cache * 2 * instances,
                         (max_conn + extra) * 5, var_limit)
    elif engine == "mysql" and not missing:
        target = max(10 + max_conn + table_cache * 2, max_conn * 5, var_limit or 5000)

    open_files_cur = _num(status_map.get("Open_files"))
    innodb_files = _num(status_map.get("Innodb_num_open_files"))
    connected = _num(status_map.get("Threads_connected"))
    numbers = [
        health._number_item("open_files_limit", "SQL open_files_limit", var_limit, ""),
        health._number_item("os_soft", "OS RLIMIT_NOFILE soft", soft, ""),
        health._number_item("os_hard", "OS RLIMIT_NOFILE hard", hard, ""),
    ]
    if target is not None:
        numbers.append(health._number_item("server_target", "Calculated base file target from current SQL values", target, ""))
    if open_files_cur is not None:
        accounted = open_files_cur + (innodb_files or 0) + (connected or 0)
        numbers.append(health._number_item("accounted_fds", "SQL-accounted open descriptors", accounted, ""))

    if var_limit > soft:
        status = "problem"
        headline = "%s > OS soft %s" % (_count_text(var_limit), _count_text(soft))
        verdict = "SQL open_files_limit (%s) exceeds the process soft RLIMIT_NOFILE (%s, hard %s)." % (
            _count_text(var_limit),
            _count_text(soft),
            _count_text(hard),
        )
        rec = {
            "text": "Raise LimitNOFILE in the systemd unit (or limits.conf) and restart mysqld so RLIMIT_NOFILE covers open_files_limit.",
            "caveat": "Requires a server restart for mysqld to open with the new process limit.",
        }
    elif target is None:
        status = "unknown"
        headline = "File target unknown"
        verdict = "SQL open_files_limit (%s) fits within OS soft RLIMIT_NOFILE (%s), but the target is unknown." % (
            _count_text(var_limit), _count_text(soft),
        )
        rec = None
    elif var_limit < target:
        status = "watch"
        headline = "%s below calculated target %s" % (_count_text(var_limit), _count_text(target))
        verdict = "Effective open_files_limit (%s) is below the calculated base target (%s); OS soft %s, hard %s." % (
            _count_text(var_limit), _count_text(target), _count_text(soft), _count_text(hard),
        )
        if target > hard:
            verdict += " If a request above the hard limit fails, the server keeps its original soft limit."
        rec = {
            "text": "Review LimitNOFILE in the systemd unit (or limits.conf) so it covers at least %s, then restart mysqld."
                    % _count_text(target),
            "caveat": "Requires a server restart; max_connections or table_open_cache may also have been downsized at startup.",
        }
    else:
        status = "ok"
        headline = "%s within OS soft %s" % (_count_text(var_limit), _count_text(soft))
        verdict = "SQL open_files_limit (%s) fits within OS RLIMIT_NOFILE (soft %s, hard %s) and meets the calculated base target (%s)." % (
            _count_text(var_limit),
            _count_text(soft),
            _count_text(hard),
            _count_text(target),
        )
        rec = None
    if missing:
        verdict += " Target unknown: missing " + ", ".join(missing) + "."
    return _diag_from_rule(
        key, status, headline, verdict, value=var_limit, unit="", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_back_log_vs_somaxconn(host, sql):
    key = "back_log_vs_somaxconn"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    engine, version, vt = _f1_engine_identity(variables)
    back_log = _num(variables.get("back_log"))
    somaxconn = _num(_dict(_dict(host).get("kernel")).get("net.core.somaxconn"))
    net = _dict(_dict(host).get("network"))
    overflows = _num(net.get("listen_overflows"))
    listen = _dict(net.get("listen"))
    queue = _num(listen.get("queue"))
    settings = [_sql_setting(variables, "back_log", engine, version), _kernel_setting(host, "net.core.somaxconn")]
    sources = ("back_log", "kernel.net.core.somaxconn", "network.listen_overflows", "/proc/<pid>/net/netstat")
    ns = _fxb_net_namespace(host)
    if ns == "other":
        settings[1] = None
        return _unknown_diag(key, host, (), _FXB_NETNS_OTHER, sources, settings=settings)
    if somaxconn is None or overflows is None:
        reason = "Host net.core.somaxconn or ListenOverflows was not reported."
        if ns is None:
            reason += " " + _FXB_NETNS_COUNTER_CAVEAT
        return _unknown_diag(
            key, host, ("somaxconn", "netstat"), reason,
            sources, settings=settings
        )
    if back_log is None:
        reason = "SQL back_log was not reported."
        if ns is None:
            reason += " " + _FXB_NETNS_COUNTER_CAVEAT
        return _unknown_diag(
            key, host, (), reason,
            sources, settings=settings
        )
    # mysql-server 5.7.44/8.0.2 use the capped /5 formula; 8.0.3 changes
    # autosizing to max_connections. DEFAULT(10000) first appears in 9.4.0.
    # A positive runtime value can be compared even if its default is unknown.
    max_conn = _num(variables.get("max_connections"))
    default = None
    autosized = None
    default_reason = "engine identity or readable supported version is missing"
    if engine == "mariadb" and vt >= (10, 11, 0):
        if max_conn is not None:
            autosized = min(900, 50 + int(max_conn) // 5)
            default = autosized
        else:
            default_reason = "max_connections was not reported"
    elif engine == "mysql" and (vt[:2] == (5, 7) or vt >= (8, 0, 0)):
        if max_conn is not None:
            autosized = (min(900, 50 + int(max_conn) // 5) if vt < (8, 0, 3)
                         else min(max_conn, 65535))
        if vt >= (9, 4, 0):
            default = 10000
        else:
            default = autosized
        if max_conn is None:
            default_reason = "max_connections was not reported"
    raw_back_log = back_log
    if back_log == 0:
        if autosized is None:
            reason = "Cannot resolve back_log=0: " + default_reason + "."
            if ns is None:
                reason += " " + _FXB_NETNS_COUNTER_CAVEAT
            return _unknown_diag(
                key, host, (), reason, sources, settings=settings
            )
        back_log = autosized
    # The shared setting catalog is not sufficiently version-specific here.
    settings[0]["default"] = str(int(default)) if default is not None else None
    if default is None:
        default_note = " The version's back_log default is unknown: " + default_reason + "."
    elif back_log == default:
        default_note = " back_log matches the %s %s default (%s)." % (
            "MariaDB" if engine == "mariadb" else "MySQL", _safe_text(version), _count_text(default),
        )
        if back_log > somaxconn and overflows == 0:
            default_note += " This is a default-versus-kernel configuration fact; raise net.core.somaxconn to use the full backlog."
    else:
        default_note = " The %s %s default back_log is %s; this value differs." % (
            "MariaDB" if engine == "mariadb" else "MySQL", _safe_text(version), _count_text(default),
        )
    if raw_back_log == 0:
        default_note += " Reported back_log=0 autosizes to %s." % _count_text(back_log)
    effective = min(back_log, somaxconn)
    numbers = [
        health._number_item("back_log", "SQL back_log", raw_back_log, ""),
        health._number_item("somaxconn", "OS net.core.somaxconn", somaxconn, ""),
        health._number_item("effective_backlog", "Effective listen backlog min(back_log, somaxconn)", effective, ""),
        health._number_item("listen_overflows", "ListenOverflows", overflows, ""),
    ]
    if default is not None:
        numbers.append(health._number_item("default_back_log", "Version default backlog after autosizing", default, ""))
    if raw_back_log == 0:
        numbers.append(health._number_item("autosized_back_log", "Autosized backlog", back_log, ""))
    if queue is not None:
        numbers.append(health._number_item("listen_queue", "Current listen queue", queue, ""))
    if overflows > 0:
        status = "problem"
        headline = "%s overflow%s (effective %s)" % (_count_text(overflows), "" if overflows == 1 else "s", _count_text(effective))
        if back_log > somaxconn:
            verdict = (
                "net.core.somaxconn (%s) silently truncates back_log (%s) to %s, and %s listen overflow%s occurred." % (
                    _count_text(somaxconn),
                    _count_text(back_log),
                    _count_text(effective),
                    _count_text(overflows),
                    "" if overflows == 1 else "s",
                )
            )
        else:
            verdict = "%s listen overflow%s occurred with effective backlog %s (back_log=%s, somaxconn=%s)." % (
                _count_text(overflows),
                "" if overflows == 1 else "s",
                _count_text(effective),
                _count_text(back_log),
                _count_text(somaxconn),
            )
        rec = {
            "text": "Set net.core.somaxconn >= back_log and raise back_log if connection bursts exceed %s (requires mysqld restart)."
                    % _count_text(effective),
            "caveat": "Raising somaxconn only takes effect on mysqld's listening socket after mysqld restarts; "
                      "ListenOverflows counts listening sockets in mysqld's network namespace.",
        }
    elif back_log > somaxconn:
        status = "watch"
        headline = "back_log %s capped by somaxconn %s" % (_count_text(back_log), _count_text(somaxconn))
        verdict = "net.core.somaxconn (%s) silently truncates back_log (%s) to %s per listen(2); 0 overflows in this window." % (
            _count_text(somaxconn),
            _count_text(back_log),
            _count_text(effective),
        )
        rec = {
            "text": "Raise net.core.somaxconn to at least %s and restart mysqld so the socket uses the full back_log."
                    % _count_text(back_log),
            "caveat": "No listen overflows were observed in this window; that alone does not establish connection health.",
        }
    else:
        status = "ok"
        headline = "Effective backlog %s (0 overflows)" % _count_text(effective)
        verdict = "back_log (%s) fits within net.core.somaxconn (%s) with 0 listen overflows." % (
            _count_text(back_log),
            _count_text(somaxconn),
        )
        rec = None
    verdict += default_note
    if ns is None:
        verdict += " " + _FXB_NETNS_UNCONFIRMED
    return _diag_from_rule(
        key, status, headline, verdict, value=effective, unit="", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_threads_running_vs_cpus(host, sql):
    key = "threads_running_vs_cpus"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    status_map = _dict(s.get("status"))
    engine, version, vt = _f1_engine_identity(variables)
    threads = _num(status_map.get("Threads_running"))
    cpus = _num(_dict(_dict(host).get("host")).get("cpus"))
    procs_running = _num(_dict(_dict(host).get("cpu")).get("procs_running"))
    settings = [_sql_setting(variables, "slave_parallel_threads", engine, version)]
    sources = ("Threads_running", "Slaves_running", "slave_parallel_threads", "host.cpus", "cpu.procs_running", "/proc/stat")
    if cpus is None or cpus <= 0 or procs_running is None:
        return _unknown_diag(
            key, host, ("/proc/stat", "/proc/cpuinfo"),
            "Host logical CPUs or procs_running was not reported.",
            sources, settings=settings
        )
    if threads is None:
        return _unknown_diag(
            key, host, (),
            "SQL Threads_running was not reported.",
            sources, settings=settings
        )
    if engine is None or vt == (0, 0, 0):
        return _unknown_diag(
            key, host, (), "Thread accounting is unknown: engine identity or readable version is missing.",
            sources, settings=settings
        )
    workers = 0
    slaves_running = None
    if engine == "mariadb":
        configured_workers = _num(variables.get("slave_parallel_threads"))
        slaves_running = _num(status_map.get("Slaves_running"))
        # mariadb-server 13.0.1 sql/slave.cc:5225-5226 and
        # sql/rpl_parallel.cc:1960-1964: pool lifetime follows replica SQL threads.
        if slaves_running != 0 and configured_workers != 0:
            missing = []
            if slaves_running is None:
                missing.append("Slaves_running")
            if configured_workers is None:
                missing.append("slave_parallel_threads")
            if missing:
                return _unknown_diag(
                    key, host, (), "MariaDB worker adjustment is unknown: missing " + ", ".join(missing) + ".",
                    sources, settings=settings
                )
            if slaves_running > 0:
                workers = configured_workers
    if workers > threads:
        return _unknown_diag(
            key, host, (), "MariaDB slave_parallel_threads exceeds sampled Threads_running; the worker adjustment is unknown.",
            sources, settings=settings
        )
    effective_threads = threads - workers
    numbers = [
        health._number_item("threads_running", "Threads_running", threads, ""),
        health._number_item("procs_running", "Host procs_running", procs_running, ""),
        health._number_item("cpus", "Logical CPUs", cpus, ""),
    ]
    if slaves_running is not None:
        numbers.append(health._number_item("slaves_running", "MariaDB Slaves_running", slaves_running, ""))
    if workers:
        numbers.append(health._number_item("slave_parallel_threads", "MariaDB configured parallel workers (Slaves_running > 0)", workers, ""))
        numbers.append(health._number_item("effective_threads", "Threads_running minus parallel workers (estimate)", effective_threads, ""))

    db_high = effective_threads > cpus
    os_high = procs_running > cpus
    status = "watch" if db_high or os_high else "ok"
    headline = "%s DB counted / %s host runnable on %s CPUs" % (
        _count_text(effective_threads), _count_text(procs_running), _count_text(cpus),
    )
    label = "Threads_running minus parallel workers (estimate)" if workers else "Threads_running"
    verdict = (
        "Single-sample comparison: %s (%s) %s %s logical CPUs; host procs_running (%s) %s that CPU count. "
        "Threads_running includes waiting sessions, and host runnable tasks include other processes. "
        "This sample does not establish sustained CPU pressure or attribute it to database threads." % (
            label, _count_text(effective_threads), "exceeds" if db_high else "does not exceed", _count_text(cpus),
            _count_text(procs_running), "exceeds" if os_high else "does not exceed",
        )
    )
    if workers:
        verdict += " Subtracted %s configured parallel workers because Slaves_running is %s; replica I/O and SQL threads remain counted." % (
            _count_text(workers), _count_text(slaves_running),
        )
    elif engine == "mariadb" and slaves_running == 0:
        verdict += " Slaves_running is 0, so no parallel workers were subtracted."
    rec = None
    if status == "watch":
        rec = {
            "text": "Repeat the samples and compare host CPU PSI and per-thread CPU measurements before diagnosing CPU pressure.",
            "caveat": "SQL and host counters are separate point-in-time reads; Threads_running also includes Health's own session.",
        }
    return _diag_from_rule(
        key, status, headline, verdict, value=effective_threads, unit="", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_fsyncs_vs_device_latency(host, sql):
    key = "fsyncs_vs_device_latency"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    status_map = _dict(s.get("status"))
    rates = _dict(s.get("status_rates"))
    engine, _, _ = _engine_identity(variables)

    data_rate = _num(rates.get("Innodb_data_fsyncs"))
    redo_rate = _num(rates.get("Innodb_os_log_fsyncs")) if engine != "mariadb" else None
    log_writes_rate = _num(rates.get("Innodb_log_writes"))
    pending_data = _num(status_map.get("Innodb_data_pending_fsyncs"))
    pending_redo = _num(status_map.get("Innodb_os_log_pending_fsyncs")) if engine != "mariadb" else None

    datadir_disks = _disks_with_role(host, "datadir")
    redo_disks = _disks_with_role(host, "redo") or datadir_disks
    data_disk = datadir_disks[0] if datadir_disks else None
    redo_disk = redo_disks[0] if redo_disks else None
    data_await = _num(data_disk.get("write_await_ms")) if data_disk else None
    redo_await = _num(redo_disk.get("write_await_ms")) if redo_disk else None

    sources = (
        ("Innodb_os_log_fsyncs", "Innodb_data_fsyncs", "disks[].write_await_ms", "/proc/diskstats")
        if engine != "mariadb" else
        ("Innodb_data_fsyncs", "Innodb_log_writes", "disks[].write_await_ms", "/proc/diskstats")
    )
    if data_rate is None and redo_rate is None:
        return _unknown_diag(
            key, host, ("/proc/diskstats",),
            "Innodb_data_fsyncs%s rate was not reported." % (" / Innodb_os_log_fsyncs" if engine != "mariadb" else ""),
            sources,
        )
    if data_await is None and redo_await is None:
        return _unknown_diag(
            key, host, ("/proc/diskstats",),
            "Device write_await_ms behind datadir/redo was not reported.",
            sources,
        )

    numbers = []
    if engine == "mariadb":
        numbers.append(
            health._number_item(
                "redo_fsyncs",
                "Innodb_os_log_fsyncs (MariaDB)",
                None,
                "",
                "Not exposed by MariaDB (included in Innodb_data_fsyncs unless log write-through is on)",
            )
        )
    elif redo_rate is not None:
        numbers.append(health._number_item("redo_fsync_per_s", "Redo fsyncs (Innodb_os_log_fsyncs)", redo_rate, "/s"))
        if redo_await is not None:
            est_redo_ms_s = redo_rate * redo_await
            numbers.append(
                health._number_item(
                    "est_redo_fsync_ms_per_s",
                    "Estimated serial redo fsync time (rate x write await)",
                    est_redo_ms_s,
                    "ms/s",
                    estimate=True,
                )
            )
    if data_rate is not None:
        numbers.append(health._number_item("data_fsync_per_s", "Total InnoDB fsyncs (Innodb_data_fsyncs)", data_rate, "/s"))
    if data_await is not None:
        numbers.append(health._number_item("datadir_write_await_ms", "datadir write await (%s)" % _disk_label(data_disk), data_await, "ms"))
    if redo_disk and redo_disk is not data_disk and redo_await is not None:
        numbers.append(health._number_item("redo_write_await_ms", "redo write await (%s)" % _disk_label(redo_disk), redo_await, "ms"))
    if log_writes_rate is not None:
        numbers.append(health._number_item("log_writes_per_s", "Redo log writes (Innodb_log_writes)", log_writes_rate, "/s"))
    if pending_redo is not None:
        numbers.append(health._number_item("pending_redo_fsyncs", "Pending redo fsyncs now", pending_redo, ""))
    if pending_data is not None:
        numbers.append(health._number_item("pending_data_fsyncs", "Pending data fsyncs now", pending_data, ""))

    primary_rate = redo_rate if redo_rate is not None else data_rate
    primary_await = redo_await if redo_await is not None else data_await
    if engine == "mariadb":
        headline = "%s fsyncs/s at %s ms await" % (_count_text(_round(data_rate, 2)), _count_text(_round(primary_await, 2)))
        verdict = (
            "MariaDB performed %s Innodb_data_fsyncs/s at %s ms device write await (MariaDB lacks a separate "
            "Innodb_os_log_fsyncs counter; Innodb_data_fsyncs includes non-write-through redo flushes)." % (
                _count_text(_round(data_rate, 2)),
                _count_text(_round(primary_await, 2)),
            )
        )
    else:
        headline = "%s redo, %s total fsyncs/s at %s ms" % (
            _count_text(_round(redo_rate, 2)) if redo_rate is not None else "?",
            _count_text(_round(data_rate, 2)) if data_rate is not None else "?",
            _count_text(_round(primary_await, 2)),
        )
        verdict = (
            "MySQL ran %s redo fsyncs/s and %s total InnoDB fsyncs/s while device write await averaged %s ms%s." % (
                _count_text(_round(redo_rate, 2)) if redo_rate is not None else "?",
                _count_text(_round(data_rate, 2)) if data_rate is not None else "?",
                _count_text(_round(primary_await, 2)),
                " (approx %.0f ms/s serial redo flush time)" % (redo_rate * primary_await)
                if redo_rate is not None and redo_await is not None and primary_await == redo_await else "",
            )
        )
    if redo_disk is not data_disk and redo_await is None and data_await is not None:
        verdict += " Redo device write latency was not measured; the reported await is for datadir."
    if data_disk is not redo_disk and data_await is None and redo_await is not None:
        verdict += " Datadir device write latency was not measured; the reported await is for redo."
    return _diag_from_rule(
        key, "info", headline, verdict, value=primary_rate, unit="/s", numbers=numbers, sources=sources
    )


def _f2_bool(value):
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    text = str(value).strip().upper()
    if text in ("ON", "1", "TRUE", "YES"):
        return True
    if text in ("OFF", "0", "FALSE", "NO"):
        return False
    return None


def _f2_match_nonroot_disk(host, path):
    disks = _dict(host).get("disks")
    if not isinstance(disks, list) or not path:
        return None
    best = None
    best_len = 0
    norm_path = path.rstrip("/") or "/"
    for d in disks:
        if not isinstance(d, dict):
            continue
        mount = str(d.get("mount") or "").strip()
        if not mount or mount == "/":
            continue
        norm_mount = mount.rstrip("/")
        if norm_path == norm_mount or norm_path.startswith(norm_mount + "/"):
            if len(norm_mount) > best_len:
                best = d
                best_len = len(norm_mount)
    return best


def _f2_mysql_temp_target(host, variables, vt):
    data_disks = _disks_with_role(host, "datadir")
    tmp_disks = _disks_with_role(host, "tmpdir")
    disk_engine = str(variables.get("internal_tmp_disk_storage_engine") or "").strip().upper()
    if vt < (8, 0, 16) and disk_engine:
        if disk_engine == "MYISAM":
            return (
                "tmpdir",
                "tmpdir",
                tmp_disks or None,  # Every mount of a colon-separated tmpdir.
                "internal_tmp_disk_storage_engine=MYISAM uses tmpdir",
                None,
            )
        if disk_engine != "INNODB":
            return (
                "unknown",
                "temp storage",
                None,
                "",
                "Unrecognized internal_tmp_disk_storage_engine=%s." % _safe_text(disk_engine),
            )
    if vt < (8, 0, 13):
        assumed = "" if disk_engine == "INNODB" else " (internal_tmp_disk_storage_engine defaults to InnoDB)"
        return (
            "datadir",
            "datadir",
            data_disks[0] if data_disks else None,
            "InnoDB internal temp tables use ibtmp1 under datadir" + assumed,
            None,
        )
    raw_temp_dir = str(variables.get("innodb_temp_tablespaces_dir") or "").strip()
    norm = raw_temp_dir.rstrip("/")
    if not norm or norm in (".", "#innodb_temp", "./#innodb_temp"):
        return (
            "datadir",
            "datadir",
            data_disks[0] if data_disks else None,
            "InnoDB internal temp tables default to #innodb_temp under datadir",
            None,
        )
    datadir_var = str(variables.get("datadir") or "").strip().rstrip("/")
    if datadir_var and (norm == datadir_var or norm.startswith(datadir_var + "/")):
        return (
            "datadir",
            "datadir",
            data_disks[0] if data_disks else None,
            "innodb_temp_tablespaces_dir (%s) sits under datadir" % _safe_text(raw_temp_dir),
            None,
        )
    explicit = _disks_with_role(host, "innodb_temp_tablespaces_dir")
    if explicit:
        return (
            "innodb_temp_tablespaces_dir",
            "innodb_temp_tablespaces_dir",
            explicit[0],
            "innodb_temp_tablespaces_dir (%s)" % _safe_text(raw_temp_dir),
            None,
        )
    matched = _f2_match_nonroot_disk(host, norm)
    if matched is not None:
        return (
            "innodb_temp_tablespaces_dir",
            "innodb_temp_tablespaces_dir",
            matched,
            "innodb_temp_tablespaces_dir (%s)" % _safe_text(raw_temp_dir),
            None,
        )
    return (
        "unknown",
        "innodb_temp_tablespaces_dir",
        None,
        "",
        "Filesystem statistics for custom innodb_temp_tablespaces_dir (%s) were not reported."
        % _safe_text(raw_temp_dir),
    )


def _check_tmp_disk_tables_vs_tmpdir(host, sql):
    key = "tmp_disk_tables_vs_tmpdir"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    rates = _dict(s.get("status_rates"))
    engine, version, vt = _engine_identity(variables)
    rate = _num(rates.get("Created_tmp_disk_tables"))
    tmp_disks = _disks_with_role(host, "tmpdir")
    data_disks = _disks_with_role(host, "datadir")
    settings = [_sql_setting(variables, n, engine, version) for n in RULES[key]["settings"]]
    base_sources = ("Created_tmp_disk_tables", "statvfs")
    if rate is None:
        return _unknown_diag(
            key, host, ("statvfs",),
            "Created_tmp_disk_tables rate was not reported.",
            base_sources, settings=settings
        )
    if not any(vt) or engine not in ("mysql", "mariadb"):
        return _unknown_diag(
            key, host, (),
            "Database engine version was not reported, so the on-disk temporary table directory cannot be determined.",
            base_sources, settings=settings
        )

    if engine == "mysql":
        target_role, target_label, td, location_desc, err_msg = _fxb_mysql_temp_target(host, variables, vt)
        if err_msg:
            return _unknown_diag(key, host, ("statvfs", "mountinfo"), err_msg, base_sources, settings=settings)
        uses_datadir = target_role != "tmpdir"
    else:
        target_role = "tmpdir"
        target_label = "tmpdir"
        td = tmp_disks or None  # Every mount of a colon-separated tmpdir.
        uses_datadir = False
        binlog_note = (
            "binlog cache spills use #binlog_cache_files next to the binary log in MariaDB 11.7.1+"
            if vt >= (11, 7, 1) else
            "binlog cache spills also use tmpdir in MariaDB up to 11.6"
        )
        location_desc = "MariaDB internal on-disk temp tables use tmpdir (%s)" % binlog_note

    if uses_datadir:
        sources = (
            "Created_tmp_disk_tables",
            "disks[datadir].free_bytes",
            "disks[datadir].fs_type",
            "statvfs",
        )
        if target_role == "innodb_temp_tablespaces_dir":
            sources = sources + ("innodb_temp_tablespaces_dir",)
        elif vt < (8, 0, 16) and "internal_tmp_disk_storage_engine" in variables:
            sources = sources + ("internal_tmp_disk_storage_engine",)
    else:
        sources = ("Created_tmp_disk_tables", "disks[tmpdir].free_bytes", "disks[tmpdir].fs_type", "statvfs")

    if td is None:
        return _unknown_diag(
            key, host, ("statvfs", target_role),
            "Disk statistics for %s were not reported." % target_label,
            sources, settings=settings
        )
    target_disks = td if isinstance(td, list) else [td]
    judged = []
    for disk in target_disks:
        view_reason = _fxb_filesystem_reason(disk)
        if view_reason:
            return _unknown_diag(key, host, (), view_reason, sources + ("disks[].filesystem_view",),
                                 settings=settings)
        free_bytes = _num(disk.get("free_bytes"))
        total_bytes = _num(disk.get("total_bytes"))
        free_inodes = _num(disk.get("free_inodes"))
        if _num(disk.get("total_inodes")) == 0:
            # No fixed inode table (btrfs): zero free inodes is no limit, not full.
            free_inodes = None
        if free_bytes is None or total_bytes is None or total_bytes <= 0:
            mount = str(disk.get("mount") or "")
            return _unknown_diag(
                key, host, ("statvfs",),
                "%s free space on %s was not reported." % (target_label, _disk_label(disk)),
                sources, settings=settings, exact=(mount,) if mount else ()
            )
        judged.append({"disk": disk, "free_bytes": free_bytes, "total_bytes": total_bytes,
                       "free_inodes": free_inodes, "fs_type": _safe_text(disk.get("fs_type") or "").lower(),
                       "free_pct": 100.0 * free_bytes / total_bytes})
    full = next((entry for entry in judged if entry["free_bytes"] == 0 or
                 (entry["free_inodes"] is not None and entry["free_inodes"] == 0)), None)
    if full is not None:
        selected = full
    else:
        risky_tmpfs = rate > 0 and any(entry["fs_type"] == "tmpfs" for entry in judged)
        selected = (next(entry for entry in judged if entry["fs_type"] == "tmpfs") if risky_tmpfs else
                    min(judged, key=lambda entry: entry["free_pct"]))
    td = selected["disk"]
    free_b, total_b, free_inodes = selected["free_bytes"], selected["total_bytes"], selected["free_inodes"]
    fs_type, free_pct = selected["fs_type"], selected["free_pct"]
    prefix = "datadir" if target_role == "datadir" else target_role
    numbers = [health._number_item("tmp_disk_per_s", "Created_tmp_disk_tables rate", rate, "/s")]
    for index, entry in enumerate(judged):
        disk = entry["disk"]
        suffix = "_%d" % (index + 1) if len(judged) > 1 else ""
        label = "%s (%s)" % (target_label, _disk_label(disk))
        numbers.append(health._number_item("%s_free_bytes%s" % (prefix, suffix),
                                           "%s free space" % label, entry["free_bytes"], "B"))
        numbers.append(health._number_item("%s_free_pct%s" % (prefix, suffix),
                                           "%s free share" % label, entry["free_pct"], "%"))
        if entry["fs_type"]:
            numbers.append(health._number_item("%s_fs_type%s" % (prefix, suffix),
                                               "%s filesystem" % label, None, "", entry["fs_type"]))
        if entry["free_inodes"] is not None:
            numbers.append(health._number_item("%s_free_inodes%s" % (prefix, suffix),
                                               "%s free inodes" % label, entry["free_inodes"], ""))
    if not uses_datadir and data_disks and data_disks[0] is not td and data_disks[0].get("mount") != td.get("mount"):
        dd = data_disks[0]
        dd_free = _num(dd.get("free_bytes"))
        if dd_free is not None and dd.get("filesystem_view") == "same":
            numbers.append(health._number_item("datadir_free_bytes", "datadir free space (%s)" % _disk_label(dd), dd_free, "B"))
    elif uses_datadir and tmp_disks and tmp_disks[0] is not td and tmp_disks[0].get("mount") != td.get("mount"):
        tmd = tmp_disks[0]
        tmd_free = _num(tmd.get("free_bytes"))
        if tmd_free is not None and tmd.get("filesystem_view") == "same":
            numbers.append(health._number_item("tmpdir_free_bytes", "tmpdir free space (%s)" % _disk_label(tmd), tmd_free, "B"))

    if free_b == 0 or (free_inodes is not None and free_inodes == 0):
        status = "problem"
        headline = "%s full (%s/s spilling)" % (target_label, _count_text(_round(rate, 2)))
        verdict = "%s %s has 0 free %s while Created_tmp_disk_tables is %s/s (%s)." % (
            target_label,
            _disk_label(td),
            "bytes" if free_b == 0 else "inodes",
            _count_text(_round(rate, 2)),
            location_desc,
        )
        rec = {
            "text": (
                "Free space on %s or move %s to a larger filesystem; tune queries spilling to disk." % (
                    target_label,
                    "InnoDB temporary tablespaces" if uses_datadir else "tmpdir",
                )
            ),
            "caveat": (
                "Changing datadir or innodb_temp_tablespaces_dir requires a server restart."
                if uses_datadir else
                "Changing tmpdir requires a server restart."
            ),
        }
    elif fs_type == "tmpfs" and rate > 0 and engine == "mariadb":
        status = "watch"
        headline = "%s/s on tmpfs (%s free)" % (_count_text(_round(rate, 2)), _bytes_text(free_b))
        verdict = (
            "Created_tmp_disk_tables is %s/s and tmpdir %s is on tmpfs (%s free): spills onto tmpfs consume RAM and swap (%s)." % (
                _count_text(_round(rate, 2)),
                _disk_label(td),
                _bytes_text(free_b),
                location_desc,
            )
        )
        rec = {
            "text": "Keep tmpdir size bounded and verify memory headroom, or move tmpdir to disk if large sorts or "
                    "temporary tables spill.",
            "caveat": "tmpfs lives in kernel page cache and swap (Documentation/filesystems/tmpfs.rst).",
        }
    elif fs_type == "tmpfs" and rate > 0 and engine == "mysql" and not uses_datadir:
        # MySQL 5.7 (or <8.0.16) with internal_tmp_disk_storage_engine=MYISAM on tmpdir tmpfs.
        status = "watch"
        headline = "%s/s on tmpdir tmpfs (%s free)" % (_count_text(_round(rate, 2)), _bytes_text(free_b))
        verdict = (
            "Created_tmp_disk_tables is %s/s and tmpdir %s is on tmpfs (%s free) with %s." % (
                _count_text(_round(rate, 2)),
                _disk_label(td),
                _bytes_text(free_b),
                location_desc,
            )
        )
        rec = {
            "text": "Move tmpdir to persistent disk or switch internal_tmp_disk_storage_engine to InnoDB under datadir.",
            "caveat": "Changing tmpdir requires a server restart; tmpfs is volatile across unmount or reboot.",
        }
    elif fs_type == "tmpfs" and rate > 0 and uses_datadir:
        status = "watch"
        headline = "%s/s with %s on tmpfs (%s free)" % (_count_text(_round(rate, 2)), target_label, _bytes_text(free_b))
        verdict = (
            "Created_tmp_disk_tables is %s/s while %s %s is on tmpfs (%s free; %s): %s is a volatile filesystem." % (
                _count_text(_round(rate, 2)),
                target_label,
                _disk_label(td),
                _bytes_text(free_b),
                location_desc,
                target_label,
            )
        )
        rec = {
            "text": "Move %s to a persistent block filesystem such as ext4 or xfs." % target_label,
            "caveat": "Data on tmpfs is lost on unmount or reboot (see flush_method_vs_filesystem).",
        }
    else:
        status = "ok"
        headline = "%s/s, %s free (%s)" % (_count_text(_round(rate, 2)), _bytes_text(free_b), target_label)
        verdict = "%s %s (%s) has %s free (%.1f%%) with Created_tmp_disk_tables at %s/s (%s)." % (
            target_label,
            _disk_label(td),
            fs_type or "unknown fs",
            _bytes_text(free_b),
            free_pct,
            _count_text(_round(rate, 2)),
            location_desc,
        )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=rate, unit="/s", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_flush_method_vs_filesystem(host, sql):
    key = "flush_method_vs_filesystem"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    engine, version, vt = _engine_identity(variables)
    data_disks = _disks_with_role(host, "datadir")
    settings = [_sql_setting(variables, n, engine, version) for n in RULES[key]["settings"]]
    is_mariadb11_plus = engine == "mariadb" and any(vt) and vt >= (11, 0, 1)
    sources = (
        ("innodb_data_file_buffering", "innodb_data_file_write_through",
         "innodb_log_file_buffering", "innodb_log_file_write_through", "disks[datadir].fs_type", "mountinfo")
        if is_mariadb11_plus else
        ("innodb_flush_method", "disks[datadir].fs_type", "mountinfo")
    )
    if not data_disks or not (data_disks[0].get("fs_type") or "").strip():
        return _unknown_diag(
            key, host, ("mountinfo",), "datadir filesystem type (fs_type) was not reported.", sources, settings=settings
        )
    if not any(vt) or engine not in ("mysql", "mariadb"):
        return _unknown_diag(
            key, host, (),
            "Database engine version was not reported, so InnoDB flush-method rules cannot be applied.",
            sources, settings=settings
        )
    dd = data_disks[0]
    fs_type = _safe_text(dd.get("fs_type")).lower()
    mount_opts = _safe_text(dd.get("mount_options") or "")

    has_flush_var = "innodb_flush_method" in variables and variables.get("innodb_flush_method") is not None
    raw_flush = str(variables.get("innodb_flush_method") or "").strip()
    raw_upper = raw_flush.upper()
    data_buf = variables.get("innodb_data_file_buffering")
    log_buf = variables.get("innodb_log_file_buffering")
    data_wt_raw = variables.get("innodb_data_file_write_through")
    log_wt_raw = variables.get("innodb_log_file_write_through")
    trx_commit = str(variables.get("innodb_flush_log_at_trx_commit") or "").strip()
    dedicated = _f2_bool(variables.get("innodb_dedicated_server"))
    is_mysql57 = engine == "mysql" and vt < (8, 0, 0)
    is_mysql80_83 = engine == "mysql" and (8, 0, 0) <= vt < (8, 4, 0)

    unsafe_no_fsync = False
    o_direct_no_fsync = False
    verdict_note = ""

    if is_mariadb11_plus:
        data_buf_bool = _f2_bool(data_buf)
        if data_buf_bool is None:
            return _unknown_diag(
                key, host, (),
                "innodb_data_file_buffering was not reported for MariaDB 11.0.1+ "
                "(innodb_flush_method is deprecated and read-only).",
                sources, settings=settings
            )
        data_wt = _f2_bool(data_wt_raw)
        log_wt = _f2_bool(log_wt_raw)
        uses_o_direct = not data_buf_bool
        if uses_o_direct and data_wt:
            effective_mode = "O_DIRECT + write-through (innodb_data_file_buffering=OFF, innodb_data_file_write_through=ON)"
        elif uses_o_direct:
            effective_mode = "O_DIRECT (innodb_data_file_buffering=OFF)"
        elif data_wt:
            effective_mode = "buffered + write-through (innodb_data_file_buffering=ON, innodb_data_file_write_through=ON)"
        else:
            effective_mode = "buffered (innodb_data_file_buffering=ON)"
        if has_flush_var and raw_upper in ("NOSYNC", "LITTLESYNC"):
            verdict_note = (
                " (on MariaDB 11.0.1+, deprecated innodb_flush_method=%s maps to buffered fsync at startup and does "
                "not skip fsync(); live data I/O follows innodb_data_file_buffering=%s)"
                % (_safe_text(raw_flush), "ON" if data_buf_bool else "OFF")
            )
        elif has_flush_var and (
            (raw_upper in ("FSYNC", "NORMAL") and uses_o_direct)
            or (raw_upper in ("O_DIRECT", "O_DIRECT_NO_FSYNC", "O_DSYNC") and not uses_o_direct)
        ):
            verdict_note = (
                " (deprecated read-only innodb_flush_method=%s does not override live innodb_data_file_buffering=%s)"
                % (_safe_text(raw_flush), "ON" if data_buf_bool else "OFF")
            )
        if log_wt:
            verdict_note += " (redo write-through ON)"
    elif engine == "mariadb":
        if not has_flush_var or not raw_flush:
            return _unknown_diag(
                key, host, (),
                "innodb_flush_method was not reported for MariaDB.",
                sources, settings=settings
            )
        if raw_upper in ("NOSYNC", "LITTLESYNC"):
            effective_mode = raw_flush
            uses_o_direct = False
            unsafe_no_fsync = True
        elif raw_upper == "O_DSYNC":
            effective_mode = "O_DSYNC (O_DIRECT data, O_DSYNC redo)"
            uses_o_direct = True
            verdict_note = " (MariaDB O_DSYNC opens data files with O_DIRECT, avoiding page-cache double buffering)"
        elif raw_upper == "O_DIRECT":
            effective_mode = raw_flush
            uses_o_direct = True
        elif raw_upper == "O_DIRECT_NO_FSYNC":
            effective_mode = raw_flush
            uses_o_direct = True
            o_direct_no_fsync = True
        elif raw_upper in ("FSYNC", "NORMAL"):
            effective_mode = raw_flush
            uses_o_direct = False
        elif raw_upper in ("UNBUFFERED", "ASYNC_UNBUFFERED"):
            effective_mode = raw_flush
            uses_o_direct = True
        else:
            return _unknown_diag(
                key, host, (),
                "Unrecognized MariaDB innodb_flush_method=%s." % _safe_text(raw_flush),
                sources, settings=settings
            )
    else:
        if not has_flush_var:
            return _unknown_diag(
                key, host, (),
                "innodb_flush_method was not reported.",
                sources, settings=settings
            )
        if raw_flush == "" and is_mysql57:
            effective_mode = "fsync (MySQL 5.7 unset default)"
            uses_o_direct = False
        elif raw_flush == "" and is_mysql80_83:
            if dedicated is False:
                effective_mode = "fsync (MySQL 8.0-8.3 default)"
                uses_o_direct = False
            else:
                return _unknown_diag(
                    key, host, (),
                    "innodb_flush_method was empty on MySQL 8.0-8.3; cannot determine startup flush method "
                    "(defaults to fsync, or O_DIRECT_NO_FSYNC when innodb_dedicated_server=ON and supported).",
                    sources, settings=settings
                )
        elif raw_flush == "":
            return _unknown_diag(
                key, host, (),
                "innodb_flush_method was empty on MySQL 8.4+; cannot tell whether startup probe picked O_DIRECT or fsync.",
                sources, settings=settings
            )
        elif raw_upper in ("NOSYNC", "LITTLESYNC"):
            effective_mode = raw_flush
            uses_o_direct = False
            unsafe_no_fsync = True
        elif raw_upper == "O_DIRECT":
            effective_mode = raw_flush
            uses_o_direct = True
        elif raw_upper == "O_DIRECT_NO_FSYNC":
            effective_mode = raw_flush
            uses_o_direct = True
            o_direct_no_fsync = True
        elif raw_upper in ("FSYNC", "O_DSYNC", "NORMAL"):
            effective_mode = raw_flush
            uses_o_direct = False
        elif raw_upper in ("UNBUFFERED", "ASYNC_UNBUFFERED"):
            effective_mode = raw_flush
            uses_o_direct = True
        else:
            return _unknown_diag(
                key, host, (),
                "Unrecognized MySQL innodb_flush_method=%s." % _safe_text(raw_flush),
                sources, settings=settings
            )

    numbers = [
        health._number_item("effective_mode", "Effective InnoDB data flush mode", None, "", effective_mode),
        health._number_item("datadir_fs", "datadir filesystem (%s)" % _disk_label(dd), None, "", fs_type),
    ]
    if mount_opts:
        numbers.append(health._number_item("mount_options", "Mount options", None, "", mount_opts))
    if is_mariadb11_plus:
        if data_wt_raw is not None:
            numbers.append(health._number_item("data_file_write_through", "innodb_data_file_write_through", None, "", _safe_text(data_wt_raw)))
        if log_wt_raw is not None:
            numbers.append(health._number_item("log_file_write_through", "innodb_log_file_write_through", None, "", _safe_text(log_wt_raw)))
    if log_buf is not None:
        log_buf_note = _safe_text(log_buf)
        if engine == "mariadb" and _f2_bool(log_buf) is True and trx_commit == "2":
            log_buf_note = "%s (buffered under innodb_flush_log_at_trx_commit=2)" % log_buf_note
        numbers.append(health._number_item("log_file_buffering", "innodb_log_file_buffering", None, "", log_buf_note))
    if engine == "mariadb" and _f2_bool(log_buf) is True and trx_commit == "2":
        verdict_note += "; MariaDB redo log stays buffered with innodb_flush_log_at_trx_commit=2"

    local_direct_fs = ("ext4", "xfs", "btrfs", "ext3", "f2fs")
    mem_fs = ("tmpfs", "ramfs")
    remote_or_cow_fs = ("nfs", "nfs4", "cifs", "smb3", "zfs", "vboxsf", "fuse", "fuseblk", "9p", "overlay")

    if unsafe_no_fsync:
        status = "problem"
        headline = "%s on %s (unsafe)" % (effective_mode, fs_type)
        verdict = "innodb_flush_method=%s skips fsync() durability on %s, risking data loss on crash or power loss." % (
            effective_mode,
            fs_type,
        )
        rec = {
            "text": "Use O_DIRECT instead of %s." % effective_mode,
            "caveat": "On MySQL and MariaDB <11.0.1, changing innodb_flush_method requires a server restart.",
        }
    elif fs_type in mem_fs:
        status = "problem"
        headline = "datadir on %s" % fs_type
        verdict = (
            "datadir (%s) is on %s, which is volatile RAM/swap storage and does not support O_DIRECT (open(2) returns EINVAL)." % (
                _disk_label(dd),
                fs_type,
            )
        )
        rec = {
            "text": "Move datadir to a persistent block filesystem such as ext4 or xfs.",
            "caveat": "Data on %s is lost on unmount or reboot." % fs_type,
        }
    elif not uses_o_direct and fs_type in local_direct_fs:
        status = "watch"
        headline = "%s on %s (double buffering)" % (effective_mode, fs_type)
        verdict = (
            "%s uses the OS page cache on %s, double-buffering data pages already cached in the InnoDB buffer pool%s." % (
                effective_mode,
                fs_type,
                verdict_note,
            )
        )
        rec = {
            "text": (
                "Set innodb_data_file_buffering=OFF (dynamic in MariaDB 11.0.1+)."
                if is_mariadb11_plus else
                "Set innodb_flush_method=O_DIRECT on %s (requires a restart)." % fs_type
            ),
            "caveat": (
                "Bypassing the OS page cache works best when innodb_buffer_pool_size holds the working set."
            ),
        }
    elif fs_type in remote_or_cow_fs and uses_o_direct:
        status = "watch"
        headline = "%s on %s" % (effective_mode, fs_type)
        verdict = (
            "datadir uses %s on %s: check O_DIRECT behavior (%s)%s." % (
                effective_mode,
                fs_type,
                "NFS server still buffers unless localio_O_DIRECT_semantics is enabled"
                if fs_type.startswith("nfs") else
                "some COW/virtual/FUSE filesystems fall back to buffered I/O or need alignment tuning",
                verdict_note,
            )
        )
        rec = {
            "text": "Verify O_DIRECT support and block alignment on %s, or place datadir on local ext4 or xfs." % fs_type,
            "caveat": (
                "MariaDB silently falls back to buffered I/O if open(..., O_DIRECT) returns EINVAL."
                if engine == "mariadb" else
                "On Linux, MySQL logs an EINVAL warning and continues buffered when O_DIRECT is unsupported."
            ),
        }
    elif fs_type in remote_or_cow_fs:
        status = "watch" if fs_type.startswith("nfs") else "ok"
        headline = "%s on %s" % (effective_mode, fs_type)
        verdict = (
            "datadir uses %s (buffered I/O) on %s%s%s." % (
                effective_mode,
                fs_type,
                "; client page cache double-buffers InnoDB pages" if fs_type.startswith("nfs") else
                "; buffered I/O avoids O_DIRECT EINVAL on filesystems without direct I/O",
                verdict_note,
            )
        )
        rec = (
            {
                "text": "Move datadir to local block storage (ext4 or xfs with O_DIRECT) if double buffering causes memory pressure.",
                "caveat": "NFS client O_DIRECT still relies on server-side caching unless configured otherwise.",
            }
            if fs_type.startswith("nfs") else None
        )
    else:
        status = "ok"
        headline = "%s on %s" % (effective_mode, fs_type)
        verdict = "%s matches datadir filesystem %s%s%s." % (
            effective_mode,
            fs_type,
            " (caveat: O_DIRECT_NO_FSYNC skips fsync after flushing data; verify filesystem metadata guarantees)"
            if o_direct_no_fsync else "",
            verdict_note,
        )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=None, unit="", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


# ---- summary metrics + public entry points -----------------------------------


def _host_metrics_list(host, diagnostics):
    """Scalar metric dicts (health-1.0 metric shape) for host values."""
    diag_by_key = dict((d["key"], d) for d in diagnostics)
    h = _dict(host)
    cpu = _dict(h.get("cpu"))
    pressure = _dict(h.get("pressure"))
    mem = _dict(h.get("memory"))
    mysqld = _dict(h.get("mysqld"))
    cg_cpu = _dict(_dict(h.get("cgroup")).get("cpu"))
    cg_mem = _dict(_dict(h.get("cgroup")).get("memory"))
    net = _dict(h.get("network"))
    dd = (_disks_with_role(host, "datadir") or [{}])[0]

    def _make(mkey, label, unit, val, rule_key, rate=None, detail=""):
        d = diag_by_key.get(rule_key) or {}
        status = d.get("status", "unknown")
        meta = RULES[rule_key]
        m = health._metric(
            mkey,
            "host",
            label,
            meta["why"],
            unit,
            d.get("sources") or (),
            value=val,
            rate=rate,
            status=status,
            observation=d.get("verdict") or "",
            rule="none",
            detail=detail,
        )
        if meta["rule"] != _NO_THRESHOLD:
            m["rule"] = meta["rule"]
            m["why"] = (d.get("verdict") or "") + " Rule: " + meta["rule"] + "."
        return m

    rss, _from_vmrss = _fxa_mysqld_rss_total(mysqld)  # VmRSS, or anon + file + shmem when all are known

    dd_await = None
    r_ms, w_ms = _num(dd.get("read_await_ms")), _num(dd.get("write_await_ms"))
    if r_ms is not None or w_ms is not None:
        dd_await = max(x for x in (r_ms, w_ms) if x is not None)

    free_diag = diag_by_key.get("disk_free_space") or {}
    oom_diag = diag_by_key.get("oom_kills") or {}
    retrans_diag = diag_by_key.get("tcp_retransmits") or {}

    return [
        _make("host_cpu_steal", "CPU steal", "%", _num(cpu.get("steal_pct")), "cpu_steal"),
        _make("host_cpu_iowait", "CPU iowait", "%", _num(cpu.get("iowait_pct")), "cpu_iowait"),
        _make("host_cpu_pressure", "CPU pressure (some)", "%", _num(_dict(pressure.get("cpu")).get("some_pct")), "cpu_pressure"),
        _make("host_memory_pressure", "Memory pressure (some)", "%", _num(_dict(pressure.get("memory")).get("some_pct")), "memory_pressure"),
        _make("host_io_pressure", "I/O pressure (some)", "%", _num(_dict(pressure.get("io")).get("some_pct")), "io_pressure"),
        _make("host_run_queue", "Runnable tasks", "", _num(cpu.get("procs_running")), "run_queue"),
        _make("host_memory_available", "Available memory", "B", _num(mem.get("available_bytes")), "memory_available"),
        _make("host_swap_in", "Swap in", "/s", _num(mem.get("swap_in_per_s")), "swap_activity", rate=_num(mem.get("swap_in_per_s"))),
        _make("host_swap_out", "Swap out", "/s", _num(mem.get("swap_out_per_s")), "swap_activity", rate=_num(mem.get("swap_out_per_s"))),
        _make("host_mysqld_rss", "mysqld RSS", "B", rss, "mysqld_rss"),
        _make("host_cgroup_throttled", "cgroup CPU throttled", "ms/s", _num(cg_cpu.get("throttled_ms_per_s")), "cgroup_cpu_throttling", rate=_num(cg_cpu.get("throttled_ms_per_s"))),
        _make("host_cgroup_memory", "cgroup memory current", "B", _num(cg_mem.get("current_bytes")), "cgroup_memory_limit"),
        _make("host_oom_kills", "cgroup OOM kills", "", oom_diag.get("value"), "oom_kills"),
        _make("host_disk_free_min", "Minimum DB disk free", "%", free_diag.get("value"), "disk_free_space"),
        _make("host_datadir_await", "datadir max await", "ms", dd_await, "disk_latency"),
        _make("host_datadir_util", "datadir utilization", "%", _num(dd.get("util_pct")), "disk_utilization"),
        _make("host_listen_overflows", "TCP listen overflows", "", _num(net.get("listen_overflows")), "listen_overflows"),
        _make("host_retrans_pct", "TCP retransmits", "%", retrans_diag.get("value"), "tcp_retransmits"),
    ]


def cross_checks(host, sql):
    """Evaluate SQL-to-host cross-check diagnostics using health._diagnostic."""
    return [
        _check_memory_budget_vs_host(host, sql),
        _check_open_files_limit_vs_os(host, sql),
        _check_back_log_vs_somaxconn(host, sql),
        _check_threads_running_vs_cpus(host, sql),
        _check_fsyncs_vs_device_latency(host, sql),
        _check_tmp_disk_tables_vs_tmpdir(host, sql),
        _check_flush_method_vs_filesystem(host, sql),
    ]


def host_family(host, sql=None):
    """Health Host family from a host-1.0 report and optional SQL snapshot."""
    diagnostics = [
        _check_cpu_steal(host),
        _check_cpu_iowait(host),
        _check_psi(host, "cpu_pressure", "cpu", "/proc/pressure/cpu", require_full=False),
        _check_psi(host, "memory_pressure", "memory", "/proc/pressure/memory", require_full=False),
        _check_psi(host, "io_pressure", "io", "/proc/pressure/io", require_full=False),
        _check_run_queue(host),
        _check_memory_available(host),
        _check_swap_activity(host),
        _check_mysqld_rss(host),
        _check_cgroup_cpu_throttling(host),
        _check_cgroup_memory_limit(host),
        _check_oom_kills(host),
        _check_disk_free_space(host),
        _check_disk_latency(host),
        _check_disk_utilization(host),
        _check_listen_overflows(host),
        _check_tcp_retransmits(host),
    ]
    if sql is not None:
        diagnostics.extend(cross_checks(host, sql))
    metrics = _host_metrics_list(host, diagnostics)
    return {
        "family": "host",
        "status": _worst_status(diagnostics),
        "diagnostics": diagnostics,
        "metrics": metrics,
    }
