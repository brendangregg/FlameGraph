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
    "slave_parallel_threads",
    "innodb_flush_method",
    "innodb_data_file_buffering",
    "innodb_log_file_buffering",
    "innodb_data_file_write_through",
    "innodb_log_file_write_through",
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
        "rule": "ok at 0 pages/s; watch when swap_in_per_s > 0 or swap_out_per_s > 0; problem when both swap_in_per_s > 0 and swap_out_per_s > 0",
        "why": (
            "Paging anonymous database memory to swap (pswpout) and faulting it back in from disk (pswpin) adds disk "
            "latency to memory accesses and can stall InnoDB threads."
        ),
        "caveat": (
            "Cold anonymous pages can be paged out under vm.swappiness > 0 without active thrashing; bidirectional "
            "paging (swap-in and swap-out together) indicates active memory pressure. If swap is disabled "
            "(swap_total_bytes = 0), rates are 0/s but the host has no swap buffer before OOM."
        ),
        "source": (
            "Linux kernel Documentation/filesystems/proc.rst (/proc/vmstat pswpin/pswpout), "
            "Documentation/admin-guide/sysctl/vm.rst (swappiness), and MySQL 8.4 Reference Manual (Memory Use / InnoDB Buffer Pool)."
        ),
        "settings": ["vm.swappiness"],
    },
    "mysqld_rss": {
        "title": "mysqld resident memory and swap",
        "rule": "watch when mysqld VmSwap > 0; no threshold on RSS itself",
        "why": (
            "RssAnon tracks anonymous heap and buffer allocations resident in RAM, RssFile tracks file-backed pages, "
            "and VmSwap shows anonymous mysqld pages currently paged out to swap."
        ),
        "caveat": (
            "RSS accounting in /proc/<pid>/status is updated asynchronously for scalability (proc.rst), and "
            "VmSwap may be omitted if swap is disabled in the kernel. Compare RSS against RAM or cgroup limits in "
            "the memory budget cross-check."
        ),
        "source": "Linux kernel Documentation/filesystems/proc.rst and proc_pid_status(5) (RssAnon, RssFile, VmSwap, oom_score_adj).",
        "settings": ["vm.swappiness"],
    },
    "cgroup_cpu_throttling": {
        "title": "cgroup CPU throttling",
        "rule": "ok when throttled periods/s == 0; watch when throttled_periods_per_s > 0 or throttled_ms_per_s > 0",
        "why": (
            "When mysqld runs inside a cgroup with a CPU bandwidth quota (cpu.max), exhausting the quota pauses all "
            "threads in the cgroup until the next period."
        ),
        "caveat": (
            "cpu.max is often absent or set to 'max' when no CPU quota is enforced; cpu.stat still records zero "
            "throttling. Kernel cgroup v2 documentation defines no separate problem cutoff above zero throttling."
        ),
        "source": "Linux kernel Documentation/admin-guide/cgroup-v2.rst (cpu.stat nr_throttled, throttled_usec, cpu.max).",
        "settings": [],
    },
    "cgroup_memory_limit": {
        "title": "cgroup memory limit",
        "rule": (
            "ok when below limits (or no cgroup limit set); watch when memory.events high > 0 or usage >= memory.high; "
            "problem when memory.events max > 0 or usage >= memory.max"
        ),
        "why": (
            "cgroup v2 memory.high throttles processes with direct memory reclaim; reaching memory.max stops "
            "allocations and triggers the cgroup OOM killer."
        ),
        "caveat": (
            "memory.events counters ('high' and 'max') are cumulative since the cgroup was created, not per window. "
            "When memory.max and memory.high are 'max' (null), host RAM is the only limit."
        ),
        "source": "Linux kernel Documentation/admin-guide/cgroup-v2.rst (memory.current, memory.high, memory.max, memory.events).",
        "settings": [],
    },
    "oom_kills": {
        "title": "OOM kills",
        "rule": "ok when oom == 0 and oom_kill == 0; watch when oom > 0; problem when oom_kill > 0",
        "why": (
            "memory.events oom counts times the cgroup hit its memory limit and invoked OOM handling; oom_kill counts "
            "processes in the cgroup terminated by any OOM killer."
        ),
        "caveat": (
            "memory.events counts are cumulative for the cgroup lifetime, not only the sample window, and exclude "
            "system-wide OOM kills outside mysqld's cgroup (recorded in the kernel log)."
        ),
        "source": "Linux kernel Documentation/admin-guide/cgroup-v2.rst (memory.events oom and oom_kill); proc(5) (oom_score_adj).",
        "settings": [],
    },
    "disk_free_space": {
        "title": "Free space for datadir, binlog, redo and tmpdir",
        "rule": "ok when free_bytes > 0 and free_inodes > 0; problem when free_bytes == 0 or free_inodes == 0 (ENOSPC)",
        "why": (
            "Running out of space or inodes on datadir, redo, binlog, or tmpdir stops writes with ENOSPC, stalls "
            "binary logging and InnoDB checkpoints, and fails temporary table or DDL operations."
        ),
        "caveat": (
            "statvfs f_bavail reports blocks available to unprivileged users (excluding root-reserved blocks, e.g. 5% "
            "default in mkfs.ext4(8)). No universal percentage threshold exists above zero; plan headroom against "
            "table growth, redo capacity, and binary log retention."
        ),
        "source": "POSIX statvfs(3), mkfs.ext4(8) (-m reserved blocks), and MySQL 8.4 Reference Manual (Disk Full Errors).",
        "settings": [],
    },
    "disk_latency": {
        "title": "Device latency behind datadir",
        "rule": _NO_THRESHOLD,
        "why": (
            "read_await_ms and write_await_ms measure average kernel-observed time per I/O request (queue time plus "
            "device service time) for the block device backing datadir."
        ),
        "caveat": (
            "Acceptable latency differs by orders of magnitude across NVMe, local SATA SSD, cloud block volumes, and "
            "rotational HDDs, so kernel iostats documentation defines no universal threshold. Also inspect separate "
            "redo or binlog devices if mounted separately."
        ),
        "source": "Linux kernel Documentation/admin-guide/iostats.rst and Documentation/ABI/testing/sysfs-block.",
        "settings": [],
    },
    "disk_utilization": {
        "title": "Device utilization behind datadir",
        "rule": _NO_THRESHOLD,
        "why": (
            "Utilization is the percentage of the window during which the device had at least one I/O in flight "
            "(/proc/diskstats field 13), reported alongside queue depth and queue settings."
        ),
        "caveat": (
            "For parallel SSD, NVMe, and RAID devices, field 13 counts any non-zero in-flight request, so utilization "
            "can approach 100% long before hardware queue saturation; judge saturation together with await and queue_depth."
        ),
        "source": "Linux kernel Documentation/admin-guide/iostats.rst (field 11 weighted ms and field 13 ms doing I/O).",
        "settings": [],
    },
    "listen_overflows": {
        "title": "Listen queue overflows",
        "rule": "ok when listen_overflows == 0 and listen_drops == 0; watch when listen_drops > 0 alone; problem when listen_overflows > 0",
        "why": (
            "TcpExtListenOverflows increments when incoming SYN packets arrive for a listening socket whose accept "
            "queue is full, causing the kernel to drop connections."
        ),
        "caveat": (
            "TcpExtListenDrops increments alongside ListenOverflows and also on other listening-socket drops such "
            "as memory allocation failures. Both counters come from host-wide /proc/net/netstat, not per port."
        ),
        "source": "Linux kernel Documentation/networking/snmp_counter.rst (TcpExtListenOverflows, TcpExtListenDrops).",
        "settings": ["net.core.somaxconn"],
    },
    "tcp_retransmits": {
        "title": "TCP retransmissions",
        "rule": _NO_THRESHOLD,
        "why": (
            "RetransSegs / OutSegs from /proc/net/snmp measures the share of outgoing TCP segments retransmitted due "
            "to packet loss, congestion, or loss-recovery probes."
        ),
        "caveat": (
            "Kernel SNMP documentation defines no universal retransmission percentage threshold; WAN/cross-AZ links, "
            "Tail Loss Probes, and SACK retransmits differ from local LAN traffic. Counters are host-wide."
        ),
        "source": "Linux kernel Documentation/networking/snmp_counter.rst and /proc/net/snmp (Tcp RetransSegs, OutSegs).",
        "settings": ["net.ipv4.tcp_keepalive_time"],
    },
    # ---- cross-checks (host + sql) ----
    "memory_budget_vs_host": {
        "title": "Buffer pool and memory budget vs host limit",
        "rule": (
            "ok when pessimistic upper-bound budget <= host limit; watch when global + per-session x max_connections "
            "> host limit; problem when global buffers alone > host limit"
        ),
        "why": (
            "Sums configured global buffers (InnoDB buffer pool, redo log buffer, key buffer, plus MariaDB Aria/query "
            "cache or MySQL TempTable RAM cap) and per-session buffers times max_connections as a pessimistic upper "
            "bound, then compares against host RAM or cgroup memory.max."
        ),
        "caveat": (
            "This is a pessimistic upper bound, not measured usage or a prediction that mysqld will run out of memory: "
            "most per-session buffers allocate on demand and rarely reach maximum across all max_connections at once, "
            "while multi-buffer queries, TempTable thread blocks, allocator overhead, and the OS page cache are excluded."
        ),
        "source": (
            "server_checks._memory_budget; MySQL 8.4 Manual (How MySQL Uses Memory); M/sql-common/net_serv.cc:159, "
            "M/sql/binlog.cc:1158-1160, M/sql/sys_vars.cc:5188-5215; Ma/storage/innobase/log/log0log.cc:358-368; "
            "Linux Documentation/admin-guide/cgroup-v2.rst (memory.max)."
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
            "ok when open_files_limit <= soft RLIMIT_NOFILE and meets server target; watch when OS hard RLIMIT_NOFILE "
            "caps open_files_limit below server target; problem when open_files_limit > soft RLIMIT_NOFILE"
        ),
        "why": (
            "At startup mysqld requests max(10 + max_connections + table_open_cache * 2, max_connections * 5, "
            "open_files_limit) file descriptors via setrlimit(RLIMIT_NOFILE), capped by the OS hard limit."
        ),
        "caveat": (
            "Changing systemd LimitNOFILE or limits.conf requires a server restart. Runtime prlimit changes or soft "
            "caps below effective open_files_limit cause EMFILE ('Too many open files')."
        ),
        "source": (
            "M/sql/mysqld.cc:10737-10782 (adjust_open_files_limit); Ma/sql/mysqld.cc:4194-4202; "
            "Linux proc_pid_limits(5) (/proc/<pid>/limits Max open files)."
        ),
        "settings": ["open_files_limit", "max_connections", "table_open_cache"],
    },
    "back_log_vs_somaxconn": {
        "title": "back_log against somaxconn and listen overflows",
        "rule": (
            "ok when back_log <= somaxconn and listen_overflows == 0; watch when back_log > somaxconn alone; "
            "problem when listen_overflows > 0"
        ),
        "why": (
            "Linux listen(2) silently truncates mysqld's back_log to net.core.somaxconn. If connection bursts fill "
            "the effective accept queue faster than mysqld accepts, the kernel drops SYNs and increments ListenOverflows."
        ),
        "caveat": (
            "ListenOverflows is host-wide across all listening sockets in /proc/net/netstat. MySQL 8.0/8.4 sets "
            "back_log=0 to size from max_connections (up to 65535) and 9.x defaults to 10000; MariaDB auto-sizes to "
            "min(900, 50 + max_connections / 5)."
        ),
        "source": (
            "Linux listen(2) and Documentation/networking/snmp_counter.rst; M/sql/sys_vars.cc:1144-1150, "
            "M/sql/mysqld.cc:6959-6960; Ma/sql/sys_vars.cc:526-531, Ma/sql/mysqld.cc:4263-4270."
        ),
        "settings": ["back_log", "net.core.somaxconn"],
    },
    "threads_running_vs_cpus": {
        "title": "Threads_running against CPUs and the run queue",
        "rule": (
            "ok when both active Threads_running and host procs_running <= CPUs; watch when only one exceeds CPUs; "
            "problem when both exceed CPUs"
        ),
        "why": (
            "Compares database Threads_running with OS runnable tasks (procs_running) and logical CPUs. High "
            "Threads_running with low procs_running points to lock, mutex, or I/O waits; both above CPUs means CPU contention."
        ),
        "caveat": (
            "MySQL Threads_running counts queries waiting on locks or I/O and Health's own session; MariaDB counts "
            "all non-Sleep threads including idle slave_parallel_threads workers (subtracted here when reported). "
            "Both values are point-in-time reads."
        ),
        "source": (
            "M/sql/mysqld.cc:12049, M/sql/sql_parse.cc:1835,2512; Ma/sql/mysqld.cc:8062, Ma/sql/sql_show.cc:4119-4130, "
            "Ma/sql/rpl_parallel.cc:1291; Linux proc_stat(5) (procs_running)."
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
            "writes, not fsync cache flushes alone, and data fsyncs can run concurrently."
        ),
        "source": (
            "M/storage/innobase/handler/ha_innodb.cc:1206,1255, log/log0files_io.cc:307, os/os0file.cc:2821; "
            "Ma/storage/innobase/handler/ha_innodb.cc:977 (no os_log_fsyncs), include/log0log.h:132, log/log0log.cc:1120; "
            "Linux Documentation/admin-guide/iostats.rst."
        ),
        "settings": [],
    },
    "tmp_disk_tables_vs_tmpdir": {
        "title": "Created_tmp_disk_tables against tmpdir free space",
        "rule": (
            "ok when tmpdir has free space and is disk-backed (or no disk temp spill); watch when spilling onto tmpfs; "
            "problem when tmpdir has 0 free bytes or inodes (ENOSPC)"
        ),
        "why": (
            "Disk-spilled temporary tables, filesort merge files, and binary log cache spills consume tmpdir "
            "capacity (or RAM/swap when tmpdir is mounted on tmpfs)."
        ),
        "caveat": (
            "In MySQL 8.0.16+, InnoDB internal on-disk temp tables default to innodb_temp_tablespaces_dir (#innodb_temp "
            "under datadir), while filesort, TempTable mmap, and binlog spills use tmpdir. MariaDB writes internal "
            "Aria/MyISAM temp tables directly in tmpdir and counts heap-to-disk moves twice in Created_tmp_tables."
        ),
        "source": (
            "M/sql/sql_tmp_table.cc:2334-2336,2607-2652, M/storage/innobase/handler/ha_innodb.cc:4695-4703; "
            "Ma/sql/sql_select.cc:22092; Linux Documentation/filesystems/tmpfs.rst and POSIX statvfs(3)."
        ),
        "settings": ["tmp_table_size", "max_heap_table_size", "temptable_max_ram", "temptable_max_mmap"],
    },
    "flush_method_vs_filesystem": {
        "title": "innodb_flush_method against the filesystem",
        "rule": (
            "ok when O_DIRECT matches block filesystem (ext4/xfs/btrfs); watch on double buffering (fsync/buffered on "
            "ext4/xfs) or remote/COW caveats (nfs/zfs/fuse); problem on nosync/littlesync or datadir on tmpfs/ramfs"
        ),
        "why": (
            "O_DIRECT bypasses the Linux page cache for InnoDB data files so pages are not cached twice alongside "
            "the InnoDB buffer pool, provided the datadir filesystem supports O_DIRECT."
        ),
        "caveat": (
            "MariaDB 11.0.1+ deprecates innodb_flush_method in favor of innodb_data_file_buffering and "
            "innodb_log_file_buffering (default OFF = O_DIRECT, falling back to buffered on EINVAL). MySQL 8.0+ "
            "probes O_DIRECT at startup and defaults to O_DIRECT when supported (5.7 defaults to fsync)."
        ),
        "source": (
            "M/storage/innobase/handler/ha_innodb.cc:4889-4899, os/os0file.cc:132-196; "
            "Ma/storage/innobase/handler/ha_innodb.cc:3980-4015,19271-19274,19649-19669, os/os0file.cc:1137-1186; "
            "Linux open(2) (O_DIRECT EINVAL), Documentation/filesystems/tmpfs.rst, Documentation/filesystems/nfs/."
        ),
        "settings": [
            "innodb_flush_method",
            "innodb_data_file_buffering",
            "innodb_log_file_buffering",
            "innodb_data_file_write_through",
            "innodb_log_file_write_through",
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


def _check_swap_activity(host):
    key = "swap_activity"
    mem = _dict(_dict(host).get("memory"))
    swap_in = _num(mem.get("swap_in_per_s"))
    swap_out = _num(mem.get("swap_out_per_s"))
    swap_total = _num(mem.get("swap_total_bytes"))
    swap_free = _num(mem.get("swap_free_bytes"))
    faults = _num(mem.get("major_faults_per_s"))
    settings = [_kernel_setting(host, "vm.swappiness")]
    sources = ("memory.swap_in_per_s", "memory.swap_out_per_s", "/proc/vmstat", "/proc/meminfo")
    if swap_in is None or swap_out is None:
        return _unknown_diag(
            key, host, ("/proc/vmstat", "/proc/meminfo"), "Swap in/out page rates were not reported.", sources, settings=settings
        )
    numbers = [
        health._number_item("swap_in_per_s", "Pages swapped in", swap_in, "/s"),
        health._number_item("swap_out_per_s", "Pages swapped out", swap_out, "/s"),
    ]
    if swap_total is not None:
        numbers.append(health._number_item("swap_total_bytes", "Configured swap", swap_total, "B"))
    if swap_free is not None and swap_total:
        used_swap = max(0, swap_total - swap_free)
        numbers.append(health._number_item("swap_used_bytes", "Swap space in use", used_swap, "B"))
    if faults is not None:
        numbers.append(health._number_item("major_faults_per_s", "Major page faults", faults, "/s"))
    total_rate = swap_in + swap_out
    if swap_in > 0 and swap_out > 0:
        status = "problem"
        headline = "%s in/s, %s out/s" % (_count_text(_round(swap_in, 2)), _count_text(_round(swap_out, 2)))
        verdict = "Active bidirectional swapping (%s pages/s in, %s pages/s out): memory pressure is thrashing swap." % (
            _count_text(_round(swap_in, 2)),
            _count_text(_round(swap_out, 2)),
        )
        rec = {
            "text": "Check the memory budget cross-check and memory PSI; lower innodb_buffer_pool_size or per-session "
                    "limits, or move non-DB workloads off the host.",
            "caveat": "Disabling swap completely removes the buffer before OOM; prefer sizing memory budgets inside RAM "
                      "and keeping vm.swappiness low (for example 1).",
        }
    elif swap_in > 0 or swap_out > 0:
        status = "watch"
        headline = "%s in/s, %s out/s" % (_count_text(_round(swap_in, 2)), _count_text(_round(swap_out, 2)))
        verdict = "Swap activity observed (%s pages/s in, %s pages/s out)." % (
            _count_text(_round(swap_in, 2)),
            _count_text(_round(swap_out, 2)),
        )
        rec = {
            "text": "Monitor mysqld VmSwap and memory PSI; consider lowering vm.swappiness (for example to 1) if cold "
                    "anonymous pages are being evicted in favor of page cache.",
            "caveat": "A low swap-out rate alone may reflect idle pages rather than active database stalls.",
        }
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
    anon = _num(mysqld.get("rss_anon_bytes"))
    file_rss = _num(mysqld.get("rss_file_bytes"))
    swap = _num(mysqld.get("swap_bytes"))
    oom_adj = _num(mysqld.get("oom_score_adj"))
    pid = mysqld.get("pid")
    prefix = "/proc/%s/status" % pid if pid is not None else "/status"
    settings = [_kernel_setting(host, "vm.swappiness")]
    sources = ("mysqld.rss_anon_bytes", "mysqld.rss_file_bytes", "mysqld.swap_bytes", "/proc/<pid>/status")
    if anon is None and file_rss is None:
        return _unknown_diag(
            key, host, (prefix,), "mysqld resident memory (RssAnon / RssFile) was not reported.", sources, settings=settings
        )
    rss_total = (anon or 0) + (file_rss or 0)
    numbers = []
    if anon is not None:
        numbers.append(health._number_item("rss_anon_bytes", "Anonymous RSS (RssAnon)", anon, "B"))
    if file_rss is not None:
        numbers.append(health._number_item("rss_file_bytes", "File-backed RSS (RssFile)", file_rss, "B"))
    numbers.append(health._number_item("rss_total_bytes", "RSS subtotal (anon + file)", rss_total, "B"))
    if swap is not None:
        numbers.append(health._number_item("swap_bytes", "mysqld swapped out (VmSwap)", swap, "B"))
    if oom_adj is not None:
        numbers.append(health._number_item("oom_score_adj", "oom_score_adj", oom_adj, ""))
    if swap is not None and swap > 0:
        status = "watch"
        headline = "%s RSS (%s in swap)" % (_bytes_text(rss_total), _bytes_text(swap))
        verdict = "mysqld holds %s resident (%s anonymous, %s file-backed) with %s paged out to swap (VmSwap)." % (
            _bytes_text(rss_total),
            _bytes_text(anon) if anon is not None else "?",
            _bytes_text(file_rss) if file_rss is not None else "?",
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
        verdict = "mysqld resident memory is %s (%s anonymous, %s file-backed)%s." % (
            _bytes_text(rss_total),
            _bytes_text(anon) if anon is not None else "?",
            _bytes_text(file_rss) if file_rss is not None else "?",
            "; 0 B swapped out" if swap == 0 else "; VmSwap not reported",
        )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=rss_total, unit="B", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_cgroup_cpu_throttling(host):
    key = "cgroup_cpu_throttling"
    cg = _dict(_dict(host).get("cgroup"))
    cpu = _dict(cg.get("cpu"))
    periods = _num(cpu.get("periods_per_s"))
    throttled_periods = _num(cpu.get("throttled_periods_per_s"))
    throttled_ms = _num(cpu.get("throttled_ms_per_s"))
    cpu_max = cpu.get("max")
    sources = ("cgroup.cpu.throttled_periods_per_s", "cgroup.cpu.throttled_ms_per_s", "cpu.stat")
    if throttled_periods is None or throttled_ms is None:
        return _unknown_diag(
            key, host, ("cpu.stat",), "cgroup CPU throttling counters (cpu.stat) were not reported.", sources
        )
    numbers = [
        health._number_item("throttled_periods_per_s", "Throttled periods", throttled_periods, "/s"),
        health._number_item("throttled_ms_per_s", "Throttled CPU time", throttled_ms, "ms/s"),
    ]
    if periods is not None:
        numbers.append(health._number_item("periods_per_s", "CFS quota periods", periods, "/s"))
    if cpu_max is not None:
        numbers.append(health._number_item("cpu_max", "cpu.max", None, "", _safe_text(cpu_max)))
    if throttled_periods > 0 or throttled_ms > 0:
        status = "watch"
        headline = "%s ms/s throttled" % _count_text(_round(throttled_ms, 2))
        verdict = "mysqld's cgroup was CPU-throttled %.1f periods/s (%s ms/s) in the window." % (
            throttled_periods,
            _count_text(_round(throttled_ms, 2)),
        )
        rec = {
            "text": "Raise the cgroup CPU quota (cpu.max / container CPU limit) or reduce concurrent query CPU load.",
            "caveat": "CPU throttling adds tail latency spikes across all threads in the cgroup whenever the quota "
                      "bucket empties within a period.",
        }
    else:
        status = "ok"
        headline = "0 ms/s throttled"
        verdict = "No cgroup CPU quota throttling occurred in the window."
        if cpu_max is None:
            verdict += " No cpu.max quota is active (absent or unlimited)."
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=throttled_ms, unit="ms/s", numbers=numbers, recommendation=rec, sources=sources
    )


def _check_cgroup_memory_limit(host):
    key = "cgroup_memory_limit"
    cg = _dict(_dict(host).get("cgroup"))
    mem = _dict(cg.get("memory"))
    current = _num(mem.get("current_bytes"))
    max_b = _num(mem.get("max_bytes"))
    high_b = _num(mem.get("high_bytes"))
    events = _dict(mem.get("events"))
    ev_max = _num(events.get("max"))
    ev_high = _num(events.get("high"))
    sources = ("cgroup.memory.current_bytes", "cgroup.memory.max_bytes", "cgroup.memory.events", "memory.max", "memory.events")
    # If memory.max itself is listed in unreadable, we cannot claim "no limit".
    if current is None or _unreadable_entries(host, ("memory.current", "memory.max")):
        return _unknown_diag(
            key, host, ("memory.current", "memory.max", "memory.events"),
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
    hit_max = (ev_max is not None and ev_max > 0) or (max_b is not None and max_b > 0 and current >= max_b)
    hit_high = (ev_high is not None and ev_high > 0) or (high_b is not None and high_b > 0 and current >= high_b)
    if hit_max:
        status = "problem"
        headline = "%s of %s limit" % (_bytes_text(current), _bytes_text(max_b) if max_b is not None else "max")
        verdict = "cgroup memory reached memory.max (%s%s)." % (
            _bytes_text(current),
            "; memory.events max=%s" % _count_text(ev_max) if ev_max else "",
        )
        rec = {
            "text": "Raise the cgroup memory.max limit or reduce mysqld's memory configuration so global and active "
                    "session memory fit comfortably below memory.max.",
            "caveat": "memory.events max is cumulative since cgroup creation; check oom_kills and current usage.",
        }
    elif hit_high:
        status = "watch"
        headline = "%s (memory.high reached)" % _bytes_text(current)
        verdict = "cgroup memory exceeded memory.high (%s%s): kernel throttles allocations with direct reclaim." % (
            _bytes_text(current),
            "; memory.events high=%s" % _count_text(ev_high) if ev_high else "",
        )
        rec = {
            "text": "Review memory.high against mysqld's buffer pool and working set to stop reclaim throttling.",
            "caveat": "memory.events high is cumulative since cgroup creation.",
        }
    else:
        status = "ok"
        if max_b is None and high_b is None:
            headline = "No cgroup limit (%s used)" % _bytes_text(current)
            verdict = "No cgroup memory.max or memory.high limit is set; current cgroup usage is %s." % _bytes_text(current)
        else:
            cap = max_b if max_b is not None else high_b
            pct = 100.0 * current / cap if cap else 0.0
            headline = "%.1f%% of %s limit" % (pct, _bytes_text(cap))
            verdict = "cgroup memory usage is %s (%.1f%% of %s limit) with zero limit events." % (
                _bytes_text(current),
                pct,
                _bytes_text(cap),
            )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=current, unit="B", numbers=numbers, recommendation=rec, sources=sources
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
        rec = {
            "text": "Inspect the kernel log (dmesg / journalctl) for the killed PID and bring mysqld's memory budget "
                    "below host RAM and cgroup memory.max.",
            "caveat": "memory.events counters are cumulative over the cgroup lifetime, not only the current window.",
        }
    elif oom is not None and oom > 0:
        status = "watch"
        headline = "%s OOM event%s (0 kills)" % (_count_text(oom), "" if oom == 1 else "s")
        verdict = "The cgroup hit OOM conditions %s time%s (oom=%s, oom_kill=0)." % (
            _count_text(oom),
            "" if oom == 1 else "s",
            _count_text(oom),
        )
        rec = {
            "text": "Review cgroup memory usage and memory budget before a future spike triggers an OOM kill.",
            "caveat": "memory.events counters are cumulative over the cgroup lifetime.",
        }
    else:
        status = "ok"
        headline = "0 OOM kills"
        verdict = "Zero OOM events or OOM kills recorded in mysqld's cgroup."
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=oom_kill if oom_kill is not None else oom, unit="",
        numbers=numbers, recommendation=rec, sources=sources
    )


def _check_disk_free_space(host):
    key = "disk_free_space"
    db_mounts = _db_disks(host)
    sources = ("disks[].free_bytes", "disks[].total_bytes", "disks[].free_inodes", "statvfs")
    if not db_mounts:
        return _unknown_diag(
            key, host, ("statvfs", "mountinfo"), "No filesystem statistics were reported for database paths.", sources
        )
    numbers = []
    full_mounts = []
    min_free_pct = None
    min_mount_label = None
    for d, roles in db_mounts:
        free_b = _num(d.get("free_bytes"))
        total_b = _num(d.get("total_bytes"))
        free_inodes = _num(d.get("free_inodes"))
        label = _disk_label(d)
        role_text = ", ".join(roles)
        if free_b is None or total_b is None or total_b <= 0:
            mount = str(d.get("mount") or "")
            return _unknown_diag(
                key,
                host,
                ("statvfs",),
                "Free space for %s (%s) was not reported." % (label, role_text),
                sources,
                exact=(mount,) if mount else (),
            )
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
                "%s free of %s (%.1f%%)%s" % (
                    _bytes_text(free_b),
                    _bytes_text(total_b),
                    pct,
                    "" if free_inodes is None else ", %s free inodes" % _count_text(free_inodes),
                ),
            )
        )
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
    read_ms = _num(d.get("read_await_ms"))
    write_ms = _num(d.get("write_await_ms"))
    qdepth = _num(d.get("queue_depth"))
    rotational = d.get("rotational")
    if read_ms is None and write_ms is None:
        dev = str(d.get("device") or "")
        return _unknown_diag(
            key, host, ("/proc/diskstats", "diskstats") + (("/sys/block/" + dev,) if dev else ()),
            "Device await latency for datadir (%s) was not reported." % _disk_label(d), sources
        )
    numbers = []
    if read_ms is not None:
        numbers.append(health._number_item("read_await_ms", "Read await (%s)" % _disk_label(d), read_ms, "ms"))
    if write_ms is not None:
        numbers.append(health._number_item("write_await_ms", "Write await (%s)" % _disk_label(d), write_ms, "ms"))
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
    headline = "%s ms read, %s ms write" % (
        _count_text(_round(read_ms, 2)) if read_ms is not None else "?",
        _count_text(_round(write_ms, 2)) if write_ms is not None else "?",
    )
    verdict = "datadir device %s averaged %s ms read await and %s ms write await." % (
        _disk_label(d),
        _count_text(_round(read_ms, 2)) if read_ms is not None else "?",
        _count_text(_round(write_ms, 2)) if write_ms is not None else "?",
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
    headline = "%.1f%% busy (%s)" % (util, _disk_label(d))
    verdict = "datadir device %s had I/O in flight %.1f%% of the window%s." % (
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
    settings = [_kernel_setting(host, "net.core.somaxconn")]
    sources = ("network.listen_overflows", "network.listen_drops", "/proc/net/netstat")
    if overflows is None:
        return _unknown_diag(
            key, host, ("/proc/net/netstat", "netstat"), "ListenOverflows was not reported.", sources, settings=settings
        )
    numbers = [health._number_item("listen_overflows", "Listen queue overflows", overflows, "")]
    if drops is not None:
        numbers.append(health._number_item("listen_drops", "Listen socket drops", drops, ""))
    if queue is not None:
        numbers.append(
            health._number_item("listen_queue", "Current accept queue%s" % (" (port %d)" % int(port) if port else ""), queue, "")
        )
    if overflows > 0:
        status = "problem"
        headline = "%s listen overflow%s" % (_count_text(overflows), "" if overflows == 1 else "s")
        verdict = "%s TCP listen-queue overflow%s occurred (accept queue full; incoming SYN packets dropped)." % (
            _count_text(overflows),
            "" if overflows == 1 else "s",
        )
        rec = {
            "text": "Raise net.core.somaxconn and mysqld's back_log (requires mysqld restart), and check why accept() "
                    "stalled (for example thread creation or authentication).",
            "caveat": "ListenOverflows is host-wide across all listening sockets on the host.",
        }
    elif drops is not None and drops > 0:
        status = "watch"
        headline = "0 overflows, %s drop%s" % (_count_text(drops), "" if drops == 1 else "s")
        verdict = "Zero ListenOverflows, but %s ListenDrop%s occurred on listening sockets." % (
            _count_text(drops),
            "" if drops == 1 else "s",
        )
        rec = {
            "text": "Check host memory pressure and TCP listener settings; ListenDrops without ListenOverflows occurs "
                    "on allocation failures or socket-state drops.",
            "caveat": "ListenDrops is host-wide across all listening sockets.",
        }
    else:
        status = "ok"
        headline = "0 overflows"
        verdict = "Zero TCP listen overflows or listening-socket drops occurred."
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=overflows, unit="", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_tcp_retransmits(host):
    key = "tcp_retransmits"
    net = _dict(_dict(host).get("network"))
    retrans = _num(net.get("retrans_segs_per_s"))
    out_segs = _num(net.get("out_segs_per_s"))
    retrans_pct = _num(net.get("retrans_pct"))
    settings = [_kernel_setting(host, "net.ipv4.tcp_keepalive_time")]
    sources = ("network.retrans_segs_per_s", "network.out_segs_per_s", "network.retrans_pct", "/proc/net/snmp")
    if retrans is None or (retrans_pct is None and out_segs is None):
        return _unknown_diag(
            key, host, ("/proc/net/snmp", "snmp"), "TCP retransmission counters (/proc/net/snmp) were not reported.",
            sources, settings=settings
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
    verdict = "Host TCP retransmission rate was %.2f%% (%s retransmitted segments/s)." % (
        retrans_pct,
        _count_text(_round(retrans, 2)),
    )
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
    cg_mem = _dict(_dict(_dict(host).get("cgroup")).get("memory"))
    host_ram = _num(mem.get("total_bytes"))
    cg_max = _num(cg_mem.get("max_bytes"))
    cg_high = _num(cg_mem.get("high_bytes"))
    mysqld = _dict(_dict(host).get("mysqld"))
    rss_anon = _num(mysqld.get("rss_anon_bytes"))
    rss_file = _num(mysqld.get("rss_file_bytes"))
    sources = (
        "memory.total_bytes",
        "cgroup.memory.max_bytes",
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
    settings = [_sql_setting(variables, n, engine, version) for n in setting_names]

    # Determine effective memory ceiling: cgroup memory.max if stricter than RAM.
    if _unreadable_entries(host, ("memory.max",)):
        return _unknown_diag(
            key, host, ("memory.max",), "cgroup memory.max could not be read to establish the memory ceiling.",
            sources, settings=settings
        )
    if host_ram is not None and host_ram > 0 and cg_max is not None and cg_max > 0:
        ceiling = min(host_ram, cg_max)
        ceiling_label = "cgroup memory.max" if cg_max < host_ram else "host RAM"
    elif cg_max is not None and cg_max > 0:
        ceiling = cg_max
        ceiling_label = "cgroup memory.max"
    elif host_ram is not None and host_ram > 0:
        ceiling = host_ram
        ceiling_label = "host RAM"
    else:
        return _unknown_diag(
            key, host, ("/proc/meminfo", "memory.max"), "Neither host RAM nor cgroup memory.max was reported.",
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
    elif temp_engine == "TEMPTABLE" and (not any(vt) or vt >= (8, 0, 16)):
        tt_ram = _read_nonneg("temptable_max_ram")
        if tt_ram is not None:
            global_bytes += tt_ram
    else:
        missing.append("internal_tmp_mem_storage_engine")

    max_conn = _read_nonneg("max_connections")
    budget_max = (global_bytes + session_bytes * max_conn) if max_conn is not None else None

    connected = _num(status_map.get("Threads_connected"))
    peak_conn = _num(status_map.get("Max_used_connections"))
    numbers = [
        health._number_item("ceiling_bytes", "Effective memory ceiling (%s)" % ceiling_label, ceiling, "B"),
        health._number_item("buffer_pool_bytes", "innodb_buffer_pool_size", bp, "B") if bp is not None else None,
        health._number_item("global_bytes", "Configured global buffers", global_bytes, "B"),
        health._number_item("session_bytes", "Per-connection upper-bound scenario", session_bytes, "B", estimate=True),
        health._number_item("max_connections", "max_connections", max_conn, "") if max_conn is not None else None,
        health._number_item(
            "budget_max_bytes",
            "Pessimistic upper bound at max_connections",
            budget_max,
            "B",
            estimate=True,
        ) if budget_max is not None else None,
    ]
    if connected is not None:
        numbers.append(
            health._number_item(
                "budget_connected_bytes",
                "Scenario at current Threads_connected (%s)" % _count_text(connected),
                global_bytes + session_bytes * connected,
                "B",
                estimate=True,
            )
        )
    if peak_conn is not None:
        numbers.append(
            health._number_item(
                "budget_peak_bytes",
                "Scenario at Max_used_connections (%s)" % _count_text(peak_conn),
                global_bytes + session_bytes * peak_conn,
                "B",
                estimate=True,
            )
        )
    if rss_anon is not None:
        numbers.append(
            health._number_item("mysqld_rss_bytes", "Measured mysqld RSS (anon + file)", rss_anon + (rss_file or 0), "B")
        )
    if cg_high is not None and cg_high > 0:
        numbers.append(health._number_item("cgroup_high_bytes", "cgroup memory.high", cg_high, "B"))

    # Even with incomplete session vars, if global buffers alone exceed the ceiling, flag problem.
    if bp is not None and global_bytes > ceiling:
        pct = 100.0 * global_bytes / ceiling
        return _diag_from_rule(
            key,
            "problem",
            "Global buffers %s > %s" % (_bytes_text(global_bytes), _bytes_text(ceiling)),
            "Configured global buffers alone (%s, %.0f%% of %s %s) exceed the memory ceiling%s." % (
                _bytes_text(global_bytes),
                pct,
                ceiling_label,
                _bytes_text(ceiling),
                " (partial inputs: %s)" % ", ".join(missing) if missing else "",
            ),
            value=pct,
            unit="%",
            numbers=numbers,
            settings=settings,
            recommendation={
                "text": "Lower innodb_buffer_pool_size (or global caches) or increase %s." % ceiling_label,
                "caveat": "Shrinking the buffer pool can increase disk reads.",
            },
            sources=sources,
        )

    if missing or budget_max is None:
        return health._diagnostic(
            key,
            RULES[key]["title"],
            "unknown",
            "Unknown (partial %s)" % _bytes_text(global_bytes),
            "Memory budget cannot be fully computed; missing SQL variables: %s." % ", ".join(missing),
            RULES[key]["why"] + " " + RULES[key]["caveat"],
            "Not judged: missing SQL variables (%s)." % ", ".join(missing),
            numbers=numbers,
            settings=settings,
            sources=sources,
        )

    pct_max = 100.0 * budget_max / ceiling
    if budget_max > ceiling:
        status = "watch"
        headline = "%s upper bound (%.0f%% of %s)" % (_bytes_text(budget_max), pct_max, _bytes_text(ceiling))
        verdict = (
            "Pessimistic upper bound (memory budget at max_connections: %s, %.0f%% of %s %s) exceeds the limit; "
            "configured global buffers alone (%s) fit." % (
                _bytes_text(budget_max),
                pct_max,
                ceiling_label,
                _bytes_text(ceiling),
                _bytes_text(global_bytes),
            )
        )
        rec = {
            "text": "Check Max_used_connections, measured mysqld RSS, and memory PSI before changing settings; lower "
                    "max_connections or oversized per-session buffers if connections burst together.",
            "caveat": "This pessimistic upper bound assumes all max_connections hold per-session buffers simultaneously and does "
                      "not prove the host will run out of memory.",
        }
    else:
        status = "ok"
        headline = "%s upper bound (%.0f%% of %s)" % (_bytes_text(budget_max), pct_max, _bytes_text(ceiling))
        verdict = (
            "Pessimistic upper bound (memory budget at max_connections: %s, %.0f%% of %s %s) fits inside the ceiling "
            "(global buffers %s)." % (
                _bytes_text(budget_max),
                pct_max,
                ceiling_label,
                _bytes_text(ceiling),
                _bytes_text(global_bytes),
            )
        )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=pct_max, unit="%", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_open_files_limit_vs_os(host, sql):
    key = "open_files_limit_vs_os"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    status_map = _dict(s.get("status"))
    engine, version, _ = _engine_identity(variables)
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
    # Server target formula from M/sql/mysqld.cc:10751-10763 and Ma/sql/mysqld.cc:4194-4196.
    target = None
    if max_conn is not None and table_cache is not None:
        target = max(10 + max_conn + table_cache * 2, max_conn * 5, 5000 if engine == "mysql" else 0)
    elif max_conn is not None:
        target = max(max_conn * 5, 5000 if engine == "mysql" else 0)

    open_files_cur = _num(status_map.get("Open_files"))
    innodb_files = _num(status_map.get("Innodb_num_open_files"))
    connected = _num(status_map.get("Threads_connected"))
    numbers = [
        health._number_item("open_files_limit", "SQL open_files_limit", var_limit, ""),
        health._number_item("os_soft", "OS RLIMIT_NOFILE soft", soft, ""),
        health._number_item("os_hard", "OS RLIMIT_NOFILE hard", hard, ""),
    ]
    if target is not None:
        numbers.append(health._number_item("server_target", "Calculated server file target", target, ""))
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
    elif hard > 0 and ((target is not None and var_limit < target and soft >= hard) or (soft <= 1024 and hard <= 1024)):
        status = "watch"
        headline = "Capped at OS hard limit %s" % _count_text(hard)
        verdict = "OS hard RLIMIT_NOFILE (%s) capped open_files_limit (%s)%s." % (
            _count_text(hard),
            _count_text(var_limit),
            " below the server's calculated target (%s)" % _count_text(target) if target is not None and var_limit < target else "",
        )
        rec = {
            "text": "Raise LimitNOFILE in the systemd unit drop-in above %s and restart mysqld." % (
                _count_text(target) if target is not None else "1024"
            ),
            "caveat": "Requires a server restart; max_connections or table_open_cache may also have been downsized at startup.",
        }
    else:
        status = "ok"
        headline = "%s matches OS soft %s" % (_count_text(var_limit), _count_text(soft))
        verdict = "SQL open_files_limit (%s) fits within OS RLIMIT_NOFILE (soft %s, hard %s)." % (
            _count_text(var_limit),
            _count_text(soft),
            _count_text(hard),
        )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=var_limit, unit="", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_back_log_vs_somaxconn(host, sql):
    key = "back_log_vs_somaxconn"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    engine, version, _ = _engine_identity(variables)
    back_log = _num(variables.get("back_log"))
    somaxconn = _num(_dict(_dict(host).get("kernel")).get("net.core.somaxconn"))
    net = _dict(_dict(host).get("network"))
    overflows = _num(net.get("listen_overflows"))
    listen = _dict(net.get("listen"))
    queue = _num(listen.get("queue"))
    settings = [_sql_setting(variables, "back_log", engine, version), _kernel_setting(host, "net.core.somaxconn")]
    sources = ("back_log", "kernel.net.core.somaxconn", "network.listen_overflows", "/proc/net/netstat")
    if somaxconn is None or overflows is None:
        return _unknown_diag(
            key, host, ("somaxconn", "/proc/net/netstat"),
            "Host net.core.somaxconn or ListenOverflows was not reported.",
            sources, settings=settings
        )
    if back_log is None:
        return _unknown_diag(
            key, host, (),
            "SQL back_log was not reported.",
            sources, settings=settings
        )
    effective = min(back_log, somaxconn)
    numbers = [
        health._number_item("back_log", "SQL back_log", back_log, ""),
        health._number_item("somaxconn", "OS net.core.somaxconn", somaxconn, ""),
        health._number_item("effective_backlog", "Effective listen backlog min(back_log, somaxconn)", effective, ""),
        health._number_item("listen_overflows", "ListenOverflows", overflows, ""),
    ]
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
                      "ListenOverflows is host-wide.",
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
            "caveat": "With 0 listen overflows today, the cap has not dropped connections in this window.",
        }
    else:
        status = "ok"
        headline = "Effective backlog %s (0 overflows)" % _count_text(effective)
        verdict = "back_log (%s) fits within net.core.somaxconn (%s) with 0 listen overflows." % (
            _count_text(back_log),
            _count_text(somaxconn),
        )
        rec = None
    return _diag_from_rule(
        key, status, headline, verdict, value=effective, unit="", numbers=numbers, settings=settings,
        recommendation=rec, sources=sources
    )


def _check_threads_running_vs_cpus(host, sql):
    key = "threads_running_vs_cpus"
    s = _dict(sql)
    variables = _dict(s.get("variables"))
    status_map = _dict(s.get("status"))
    engine, version, _ = _engine_identity(variables)
    threads = _num(status_map.get("Threads_running"))
    workers = (_num(variables.get("slave_parallel_threads")) or 0) if engine == "mariadb" else 0
    cpus = _num(_dict(_dict(host).get("host")).get("cpus"))
    procs_running = _num(_dict(_dict(host).get("cpu")).get("procs_running"))
    settings = [_sql_setting(variables, "slave_parallel_threads", engine, version)]
    sources = ("Threads_running", "host.cpus", "cpu.procs_running", "/proc/stat")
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
    effective_threads = max(0, threads - workers) if workers else threads
    numbers = [
        health._number_item("threads_running", "Threads_running", threads, ""),
        health._number_item("procs_running", "Host procs_running", procs_running, ""),
        health._number_item("cpus", "Logical CPUs", cpus, ""),
    ]
    if workers:
        numbers.append(health._number_item("slave_parallel_threads", "MariaDB slave_parallel_threads (always counted)", workers, ""))
        numbers.append(health._number_item("effective_threads", "Threads_running minus parallel workers", effective_threads, ""))

    db_high = effective_threads > cpus
    os_high = procs_running > cpus
    if db_high and os_high:
        status = "problem"
        headline = "%s DB / %s OS runnable on %s CPUs" % (_count_text(effective_threads), _count_text(procs_running), _count_text(cpus))
        verdict = (
            "Both active Threads_running (%s) and OS procs_running (%s) exceed %s logical CPUs: threads are contending for CPU." % (
                _count_text(effective_threads),
                _count_text(procs_running),
                _count_text(cpus),
            )
        )
        rec = {
            "text": "Inspect Running queries and Top statements (or record a CPU profile) to find expensive queries "
                    "or connection bursts.",
            "caveat": "Both Threads_running and procs_running are point-in-time snapshots (Threads_running includes Health's session).",
        }
    elif db_high:
        status = "watch"
        headline = "%s DB running, %s OS runnable on %s CPUs" % (_count_text(effective_threads), _count_text(procs_running), _count_text(cpus))
        verdict = (
            "Threads_running (%s) exceeds %s CPUs while OS procs_running (%s) fits in CPUs: sessions are mostly waiting "
            "(locks, I/O, or network) rather than saturating CPU." % (
                _count_text(effective_threads),
                _count_text(cpus),
                _count_text(procs_running),
            )
        )
        rec = {
            "text": "Open Locks, InnoDB, or I/O views to see what active sessions are waiting on.",
            "caveat": "MySQL/MariaDB count lock-waiting and I/O-waiting threads as Threads_running.",
        }
    elif os_high:
        status = "watch"
        headline = "%s DB running, %s OS runnable on %s CPUs" % (_count_text(effective_threads), _count_text(procs_running), _count_text(cpus))
        verdict = (
            "OS procs_running (%s) exceeds %s CPUs while DB Threads_running (%s) does not: background DB work or other "
            "processes are queueing for CPU." % (
                _count_text(procs_running),
                _count_text(cpus),
                _count_text(effective_threads),
            )
        )
        rec = {
            "text": "Check host CPU PSI and per-thread CPU breakdown to identify what is keeping the run queue above %s CPUs."
                    % _count_text(cpus),
            "caveat": "procs_running is a point-in-time sample across all processes on the host.",
        }
    else:
        status = "ok"
        headline = "%s DB / %s OS on %s CPUs" % (_count_text(effective_threads), _count_text(procs_running), _count_text(cpus))
        verdict = "Both DB Threads_running (%s) and OS procs_running (%s) fit within %s logical CPUs." % (
            _count_text(effective_threads),
            _count_text(procs_running),
            _count_text(cpus),
        )
        rec = None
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
                if redo_rate is not None and primary_await is not None else "",
            )
        )
    return _diag_from_rule(
        key, "info", headline, verdict, value=primary_rate, unit="/s", numbers=numbers, sources=sources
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
    sources = ("Created_tmp_disk_tables", "disks[tmpdir].free_bytes", "disks[tmpdir].fs_type", "statvfs")
    if rate is None or not tmp_disks:
        return _unknown_diag(
            key, host, ("statvfs", "tmpdir"),
            "Created_tmp_disk_tables rate or tmpdir disk statistics were not reported.",
            sources, settings=settings
        )
    td = tmp_disks[0]
    free_b = _num(td.get("free_bytes"))
    total_b = _num(td.get("total_bytes"))
    free_inodes = _num(td.get("free_inodes"))
    fs_type = _safe_text(td.get("fs_type") or "").lower()
    if free_b is None or total_b is None or total_b <= 0:
        mount = str(td.get("mount") or "")
        return _unknown_diag(
            key, host, ("statvfs",),
            "tmpdir free space on %s was not reported." % _disk_label(td),
            sources, settings=settings, exact=(mount,) if mount else ()
        )
    free_pct = 100.0 * free_b / total_b
    numbers = [
        health._number_item("tmp_disk_per_s", "Created_tmp_disk_tables rate", rate, "/s"),
        health._number_item("tmpdir_free_bytes", "tmpdir free space (%s)" % _disk_label(td), free_b, "B"),
        health._number_item("tmpdir_free_pct", "tmpdir free share", free_pct, "%"),
    ]
    if fs_type:
        numbers.append(health._number_item("tmpdir_fs_type", "tmpdir filesystem", None, "", fs_type))
    if free_inodes is not None:
        numbers.append(health._number_item("tmpdir_free_inodes", "tmpdir free inodes", free_inodes, ""))
    if data_disks and data_disks[0] is not td and data_disks[0].get("mount") != td.get("mount"):
        dd = data_disks[0]
        dd_free = _num(dd.get("free_bytes"))
        if dd_free is not None:
            numbers.append(health._number_item("datadir_free_bytes", "datadir free space (%s)" % _disk_label(dd), dd_free, "B"))

    is_mysql57 = engine == "mysql" and any(vt) and vt < (8, 0, 0)
    uses_innodb_tmp_under_datadir = engine == "mysql" and not is_mysql57
    location_note = (
        " (on MySQL 8.0+, InnoDB internal temp tables default to #innodb_temp under datadir while filesort, "
        "TempTable mmap, and binlog spills still use tmpdir)"
        if uses_innodb_tmp_under_datadir else ""
    )

    if free_b == 0 or (free_inodes is not None and free_inodes == 0):
        status = "problem"
        headline = "tmpdir full (%s/s spilling)" % _count_text(_round(rate, 2))
        verdict = "tmpdir %s has 0 free %s while Created_tmp_disk_tables is %s/s%s." % (
            _disk_label(td),
            "bytes" if free_b == 0 else "inodes",
            _count_text(_round(rate, 2)),
            location_note,
        )
        rec = {
            "text": "Free space on tmpdir or move tmpdir to a larger filesystem; tune queries spilling to disk.",
            "caveat": "Changing tmpdir requires a server restart.",
        }
    elif fs_type == "tmpfs" and rate > 0:
        status = "watch"
        headline = "%s/s on tmpfs (%s free)" % (_count_text(_round(rate, 2)), _bytes_text(free_b))
        verdict = (
            "Created_tmp_disk_tables is %s/s and tmpdir %s is on tmpfs (%s free): spills onto tmpfs consume RAM and swap%s." % (
                _count_text(_round(rate, 2)),
                _disk_label(td),
                _bytes_text(free_b),
                location_note,
            )
        )
        rec = {
            "text": "Keep tmpdir size bounded and verify memory headroom, or move tmpdir to disk if large sorts or "
                    "temporary tables spill.",
            "caveat": "tmpfs lives in kernel page cache and swap (Documentation/filesystems/tmpfs.rst).",
        }
    else:
        status = "ok"
        headline = "%s/s, %s free" % (_count_text(_round(rate, 2)), _bytes_text(free_b))
        verdict = "tmpdir %s has %s free (%.1f%%) with Created_tmp_disk_tables at %s/s%s." % (
            _disk_label(td),
            _bytes_text(free_b),
            free_pct,
            _count_text(_round(rate, 2)),
            location_note,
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
    sources = (
        "innodb_flush_method",
        "innodb_data_file_buffering",
        "disks[datadir].fs_type",
        "mountinfo",
    )
    if not data_disks or not (data_disks[0].get("fs_type") or "").strip():
        return _unknown_diag(
            key, host, ("mountinfo",), "datadir filesystem type (fs_type) was not reported.", sources, settings=settings
        )
    dd = data_disks[0]
    fs_type = _safe_text(dd.get("fs_type")).lower()
    mount_opts = _safe_text(dd.get("mount_options") or "")

    has_flush_var = "innodb_flush_method" in variables and variables.get("innodb_flush_method") is not None
    raw_flush = str(variables.get("innodb_flush_method") or "")
    data_buf = variables.get("innodb_data_file_buffering")
    log_buf = variables.get("innodb_log_file_buffering")
    is_mariadb11_plus = engine == "mariadb" and any(vt) and vt >= (11, 0, 1)
    is_mysql57 = engine == "mysql" and any(vt) and vt < (8, 0, 0)

    if is_mariadb11_plus:
        if data_buf is None and not has_flush_var:
            return _unknown_diag(
                key, host, ("mountinfo",),
                "Neither innodb_data_file_buffering nor innodb_flush_method was reported for MariaDB.",
                sources, settings=settings
            )
        # In MariaDB 11.0.1+, innodb_flush_method is deprecated; buffering=OFF implies O_DIRECT unless flush_method=fsync/nosync.
        raw_upper = raw_flush.upper()
        if raw_upper in ("NOSYNC", "LITTLESYNC"):
            effective_mode = raw_flush
            uses_o_direct = False
        elif raw_upper == "FSYNC" or str(data_buf or "").upper() in ("ON", "1", "TRUE"):
            effective_mode = "buffered (innodb_data_file_buffering=ON)" if str(data_buf or "").upper() in ("ON", "1", "TRUE") else "fsync"
            uses_o_direct = False
        elif raw_upper == "O_DSYNC":
            effective_mode = "O_DSYNC"
            uses_o_direct = False
        else:
            effective_mode = "O_DIRECT (innodb_data_file_buffering=OFF)"
            uses_o_direct = True
    else:
        if not has_flush_var:
            return _unknown_diag(
                key, host, ("mountinfo",),
                "innodb_flush_method was not reported.",
                sources, settings=settings
            )
        if raw_flush == "" and is_mysql57:
            effective_mode = "fsync (MySQL 5.7 unset default)"
            uses_o_direct = False
        elif raw_flush == "":
            effective_mode = "fsync"
            uses_o_direct = False
        else:
            effective_mode = raw_flush
            uses_o_direct = raw_flush.upper() in ("O_DIRECT", "O_DIRECT_NO_FSYNC")

    numbers = [
        health._number_item("effective_mode", "Effective InnoDB data flush mode", None, "", effective_mode),
        health._number_item("datadir_fs", "datadir filesystem (%s)" % _disk_label(dd), None, "", fs_type),
    ]
    if mount_opts:
        numbers.append(health._number_item("mount_options", "Mount options", None, "", mount_opts))
    if log_buf is not None:
        numbers.append(health._number_item("log_file_buffering", "innodb_log_file_buffering", None, "", _safe_text(log_buf)))

    local_direct_fs = ("ext4", "xfs", "btrfs", "ext3", "f2fs")
    mem_fs = ("tmpfs", "ramfs")
    remote_or_cow_fs = ("nfs", "nfs4", "cifs", "smb3", "zfs", "vboxsf", "fuse", "fuseblk", "9p", "overlay")

    if raw_flush.upper() in ("NOSYNC", "LITTLESYNC"):
        status = "problem"
        headline = "%s on %s (unsafe)" % (effective_mode, fs_type)
        verdict = "innodb_flush_method=%s skips fsync() durability on %s, risking data loss on crash or power loss." % (
            effective_mode,
            fs_type,
        )
        rec = {
            "text": "Use %s instead of %s." % (
                "innodb_data_file_buffering=OFF" if is_mariadb11_plus else "O_DIRECT",
                effective_mode,
            ),
            "caveat": "On MySQL and MariaDB <11.0, changing innodb_flush_method requires a server restart.",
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
            "%s uses the OS page cache on %s, double-buffering data pages already cached in the InnoDB buffer pool." % (
                effective_mode,
                fs_type,
            )
        )
        rec = {
            "text": (
                "Set innodb_data_file_buffering=OFF (dynamic in MariaDB 11.0+)."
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
            "datadir uses %s on %s: check O_DIRECT behavior (%s)." % (
                effective_mode,
                fs_type,
                "NFS server still buffers unless localio_O_DIRECT_semantics is enabled"
                if fs_type.startswith("nfs") else
                "some COW/virtual/FUSE filesystems fall back to buffered I/O or need alignment tuning",
            )
        )
        rec = {
            "text": "Verify O_DIRECT support and block alignment on %s, or place datadir on local ext4 or xfs." % fs_type,
            "caveat": "MariaDB silently falls back to buffered I/O if open(..., O_DIRECT) returns EINVAL.",
        }
    elif fs_type in remote_or_cow_fs:
        status = "watch" if fs_type.startswith("nfs") else "ok"
        headline = "%s on %s" % (effective_mode, fs_type)
        verdict = (
            "datadir uses %s (buffered I/O) on %s%s." % (
                effective_mode,
                fs_type,
                "; client page cache double-buffers InnoDB pages" if fs_type.startswith("nfs") else
                "; buffered I/O avoids O_DIRECT EINVAL on filesystems without direct I/O",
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
        verdict = "%s matches datadir filesystem %s%s." % (
            effective_mode,
            fs_type,
            " (caveat: O_DIRECT_NO_FSYNC skips fsync after flushing data; verify filesystem metadata guarantees)"
            if raw_flush.upper() == "O_DIRECT_NO_FSYNC" else "",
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

    rss = None
    if _num(mysqld.get("rss_anon_bytes")) is not None or _num(mysqld.get("rss_file_bytes")) is not None:
        rss = (_num(mysqld.get("rss_anon_bytes")) or 0) + (_num(mysqld.get("rss_file_bytes")) or 0)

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
