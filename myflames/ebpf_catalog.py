"""eBPF recording catalog: programs, readiness entries, kill budgets, and parsing.

Defines the ten Tier B eBPF recordings for MySQL and MariaDB hosts,
version-aware bpftrace program templates (0.14 through 0.26+), exit-time
symbol resolution kill budgets, OS thread-name and Performance Schema thread
mappings sourced from the MySQL and MariaDB server trees, and result parsers
built on ``myflames.ebpf_output``.

Primary reference sources cited throughout:
- bpftrace docs and JSON emitters at v0.14.0, v0.17.0, v0.20.2, and v0.26.0:
  https://github.com/bpftrace/bpftrace
- Linux kernel tracepoint headers and sync implementation:
  https://github.com/torvalds/linux (include/trace/events/{sched,block,sock,tcp,skb,syscalls,oom}.h,
  fs/sync.c, net/ipv4/tcp_ipv4.c)
- MySQL server thread names and Performance Schema registration:
  https://github.com/mysql/mysql-server
- MariaDB server thread names and Performance Schema registration:
  https://github.com/MariaDB/server
"""

import re
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Tuple

from . import ebpf_output


class Entry(NamedTuple):
    """Metadata and option constraints for one cataloged eBPF recording."""

    id: str
    title: str
    question: str
    kind: str
    overhead: str
    options: Dict[str, Tuple[int, int, int]]
    min_version: Optional[str]
    needs: Tuple[str, ...]


# Linux PID_MAX_LIMIT (2^22 = 4194304 on 64-bit).
_MAX_LINUX_PID = 4194304

# Maximum stack entries kept in one parsed stacks result to bound payload size.
_MAX_STACK_ROWS = 500

# Maximum event entries kept in one parsed events result to bound payload size.
_MAX_EVENT_ROWS = 1000
# At most this many bpftrace warning or stderr lines kept with a result.
_MAX_TEXT_NOTES = 10

# Supported bpftrace floor verified in Phase 0 (v0.14.0 supports -f json and stdin '-').
MIN_BPFTRACE_VERSION = (0, 14)

#: Ten Tier B eBPF recordings for MySQL and MariaDB diagnostics.
CATALOG: Tuple[Entry, ...] = (
    Entry(
        id="cpu_profile",
        title="CPU profile",
        question="Where does mysqld spend CPU, per thread kind?",
        kind="stacks",
        overhead="low",
        options={"seconds": (5, 120, 30)},
        min_version=None,
        needs=(),
    ),
    Entry(
        id="off_cpu",
        title="Off-CPU time",
        question="Why do threads wait (I/O, fsync, futex contention, network)?",
        kind="stacks",
        overhead="medium",
        options={"seconds": (5, 120, 30)},
        min_version=None,
        needs=(),
    ),
    Entry(
        id="run_queue_latency",
        title="Run queue latency",
        question="Do MySQL and MariaDB threads wait for a CPU? The first wakeup before a thread has run is missed.",
        kind="histogram",
        overhead="medium",
        options={"seconds": (5, 120, 30)},
        min_version=None,
        needs=(),
    ),
    Entry(
        id="block_io_latency",
        title="Block I/O latency",
        question="What is block device latency per operation and issuing thread?",
        kind="histogram",
        overhead="low",
        options={"seconds": (5, 120, 30)},
        min_version=None,
        needs=(),
    ),
    Entry(
        id="fsync_by_file",
        title="fsync by file kind",
        question=(
            "How long do redo, binary log, data, and doublewrite fsync and fdatasync calls take? "
            "Calls whose file name cannot be read from the file descriptor are grouped under other."
        ),
        kind="histogram",
        overhead="low",
        options={"seconds": (5, 120, 30)},
        min_version=None,
        needs=("btf",),
    ),
    Entry(
        id="slow_fs_ops",
        title="Slow filesystem ops",
        question=(
            "Which synchronous VFS read, write, and fsync calls exceed N ms? "
            "Covers vfs_read, vfs_write, and vfs_fsync_range only; misses InnoDB native AIO "
            "(io_submit), io_uring I/O, and kernels that inline vfs_fsync_range."
        ),
        kind="events",
        overhead="medium",
        options={"seconds": (5, 120, 30), "min_ms": (1, 5000, 10)},
        min_version=None,
        needs=("btf",),
    ),
    Entry(
        id="tcp_sessions",
        title="TCP sessions on the MySQL port",
        question="How much inbound and outbound connection churn occurs per client?",
        kind="table",
        overhead="low",
        options={"seconds": (5, 120, 30), "port": (1, 65535, 3306)},
        min_version=None,
        needs=(),
    ),
    Entry(
        id="tcp_retransmits_drops",
        title="TCP retransmits and drops",
        question="Are there TCP retransmits or server-context packet drops? Drop reason labels are unavailable.",
        kind="table",
        overhead="low",
        options={"seconds": (5, 120, 30), "port": (1, 65535, 3306)},
        min_version=None,
        needs=(),
    ),
    Entry(
        id="syscalls",
        title="Syscall summary",
        question="Which syscalls do mysqld threads make, and how slow are they?",
        kind="table",
        overhead="high",
        options={"seconds": (5, 30, 10)},
        min_version=None,
        needs=("acknowledge_overhead",),
    ),
    Entry(
        id="page_faults_oom",
        title="Page faults and OOM",
        question="Is mysqld hitting major page faults or OOM kills? Victims not observed running as mysqld are reported as unclassified host victims.",
        kind="events",
        overhead="low",
        options={"seconds": (5, 120, 30)},
        min_version=None,
        needs=(),
    ),
)

_BY_ID: Dict[str, Entry] = {entry.id: entry for entry in CATALOG}

# Canonical thread kinds and their source-verified OS thread name mappings.
#
# MySQL 8.0.27+ (WL#14587) calls my_thread_self_setname(pfs->m_os_name) from
# storage/perfschema/pfs.cc:2259, truncating to TASK_COMM_LEN (15 chars) and
# appending "-<N>" via pfs_instr_class.cc:1691 when neither PSI_FLAG_SINGLETON
# nor PSI_FLAG_NO_SEQNUM is set (pfs_instr_class.h:293-295).
#
# Sources (mysql-server):
# - sql/mysqld.cc:14240-14258 (all_server_threads[])
# - sql/rpl_replica.cc:452-460 (all_slave_threads[])
# - sql/events.cc:1041-1045 (all_events_threads[])
# - storage/innobase/handler/ha_innodb.cc:832-900 (all_innodb_threads[])
# - plugin/x/src/xpl_performance_schema.cc:35-40 (all_x_threads[])
# - plugin/semisync/semisync_source_plugin.cc:472-474 (all_semisync_threads[])
# - plugin/clone/src/clone_plugin.cc:114-117 (clone_threads[])
# - plugin/group_replication/src/plugin_psi.cc:506-545 (all_group_replication_psi_thread_keys[])
# - plugin/group_replication/libmysqlgcs/src/interface/gcs_psi.cc:37-52 (all_gcs_psi_thread_keys_info[])
#
# MariaDB 11.6.1+ (MDEV-32537) calls my_thread_set_name() defined in
# mysys/my_thread_name.cc:73 (requiring name <= 15 chars matching PSI class tail).
#
# Sources (mariadb-server):
# - sql/sql_connect.cc:1410 ("one_connection")
# - sql/threadpool_generic.cc:562 ("timer_thread"), 1546 ("worker_thread")
# - sql/threadpool_win.cc:247 ("worker_thread")
# - sql/mysqld.cc:1199-1208 (all_server_threads[]), 3253 ("signal_handler")
# - sql/sql_manager.cc:78 ("manager")
# - sql/slave.cc:4504 ("slave_io"), 5173 ("slave_sql")
# - sql/rpl_parallel.cc:1250 ("rpl_parallel")
# - sql/semisync_master_ack_receiver.cc:36 ("Ack_receiver")
# - sql/log.cc:13345 ("binlog_bg")
# - sql/event_scheduler.cc:228 ("event_scheduler"), 265 ("event_worker")
# - sql/wsrep_mysqld.cc:252-260 (wsrep_threads[])
# - storage/innobase/buf/buf0flu.cc:2491 ("page_cleaner")
# - storage/innobase/srv/srv0srv.cc:529 ("ib_tpool_worker")
# - storage/innobase/handler/ha_innodb.cc:610-615 (all_innodb_threads[])
# - storage/maria/ma_checkpoint.c:620 ("checkpoint_bg")
# - tpool/aio_liburing.cc:158 ("io_uring_wait")
# - tpool/aio_libaio.cc:98 ("my_getevents")
# - mysys/thr_timer.c:309 ("statement_timer")
THREAD_KINDS: Tuple[str, ...] = (
    "connection",
    "InnoDB I/O",
    "InnoDB log",
    "InnoDB buffer pool",
    "InnoDB purge",
    "InnoDB background",
    "replication",
    "event scheduler",
    "clone",
    "server",
)

OS_THREAD_KINDS: Dict[str, str] = {
    # Client connections (MySQL + MariaDB)
    "connection": "connection",
    "con_admin": "connection",
    "xpl_accept": "connection",
    "xpl_worker": "connection",
    "one_connection": "connection",
    "worker_thread": "connection",
    # InnoDB I/O and async I/O workers
    "ib_io_rd": "InnoDB I/O",
    "ib_io_wr": "InnoDB I/O",
    "ib_io_ibuf": "InnoDB I/O",
    "ib_tpool_worker": "InnoDB I/O",
    "io_uring_wait": "InnoDB I/O",
    "my_getevents": "InnoDB I/O",
    "iou-wrk": "InnoDB I/O",
    # InnoDB redo log writer, flusher, checkpointer, archiver
    "ib_log_writer": "InnoDB log",
    "ib_log_flush": "InnoDB log",
    "ib_log_checkpt": "InnoDB log",
    "ib_log_wr_notif": "InnoDB log",
    "ib_log_fl_notif": "InnoDB log",
    "ib_log_files_g": "InnoDB log",
    "ib_log_arch": "InnoDB log",
    "ib_meb_rl": "InnoDB log",
    # InnoDB buffer pool flushing, resizing, dumping
    "ib_pg_flush": "InnoDB buffer pool",
    "ib_pg_flush_co": "InnoDB buffer pool",
    "ib_bl_flush": "InnoDB buffer pool",
    "ib_buf_resize": "InnoDB buffer pool",
    "ib_buf_create": "InnoDB buffer pool",
    "ib_buf_dump": "InnoDB buffer pool",
    "ib_page_arch": "InnoDB buffer pool",
    "page_cleaner": "InnoDB buffer pool",
    # InnoDB purge coordinator and workers
    "ib_srv_purge": "InnoDB purge",
    "ib_srv_wkr": "InnoDB purge",
    # Other InnoDB / Aria background threads
    # Note: MySQL upstream ha_innodb.cc:872 registers srv_master_thread with os_name "ib_src_main".
    "ib_src_main": "InnoDB background",
    "ib_srv_main": "InnoDB background",
    "ib_srv_mon": "InnoDB background",
    "ib_srv_err_mon": "InnoDB background",
    "ib_srv_lock_to": "InnoDB background",
    "ib_dict_stats": "InnoDB background",
    "ib_ddl": "InnoDB background",
    "ib_tx_recov": "InnoDB background",
    "ib_fts_opt": "InnoDB background",
    "ib_fts_merge": "InnoDB background",
    "ib_fts_token": "InnoDB background",
    "ib_ts_encrypt": "InnoDB background",
    "ib_par_rd": "InnoDB background",
    "ib_par_rseg": "InnoDB background",
    "ib_recv_write": "InnoDB background",
    "ib_clone_ddl": "InnoDB background",
    "ib_clone_gtid": "InnoDB background",
    "ib_bl_alloc": "InnoDB background",
    "trx_rollback": "InnoDB background",
    "page_encrypt": "InnoDB background",
    "checkpoint_bg": "InnoDB background",
    # Replication, semisync, Group Replication, GCS, and Galera wsrep
    "rpl_rca_io": "replication",
    "rpl_rca_sql": "replication",
    "rpl_rca_wkr": "replication",
    "rpl_rca_mon": "replication",
    "rpl_opt_tracker": "replication",
    "gtid_zip": "replication",
    "ss_ack": "replication",
    "slave_io": "replication",
    "slave_sql": "replication",
    "rpl_parallel": "replication",
    "Ack_receiver": "replication",
    "binlog_bg": "replication",
    "gr_apply": "replication",
    "gr_certif": "replication",
    "gr_clone": "replication",
    "gr_delayed": "replication",
    "gr_coord": "replication",
    "gr_version": "replication",
    "gr_pri_elect": "replication",
    "gr_sec_elect": "replication",
    "gr_partition": "replication",
    "gr_recover": "replication",
    "gr_rejoin": "replication",
    "gr_trx_mon": "replication",
    "gr_msg": "replication",
    "gr_mysql": "replication",
    "gr_handler": "replication",
    "gr_handler_rom": "replication",
    "gcs_ext_log": "replication",
    "gcs_engine": "replication",
    "gcs_xcom": "replication",
    "gcs_suspect": "replication",
    "gcs_xcom_comm": "replication",
    "wsrep_sst_joine": "replication",
    "wsrep_sst_donor": "replication",
    "wsrep_rollbacke": "replication",
    "wsrep_applier_t": "replication",
    # Event scheduler
    "evt_sched": "event scheduler",
    "evt_wkr": "event scheduler",
    "event_scheduler": "event scheduler",
    "event_worker": "event scheduler",
    # Clone plugin
    "clone_local": "clone",
    "clone_client": "clone",
    # Server core / main / fallback executable comm
    "main": "server",
    "boot": "server",
    "bootstrap": "server",
    "handle_mgr": "server",
    "manager": "server",
    "sig_handler": "server",
    "signal_handler": "server",
    "parser_srv": "server",
    "timer_thread": "server",
    "timer_notifier": "server",
    "statement_timer": "server",
    "delayed_insert": "server",
    "mysqld": "server",
    "mariadbd": "server",
}

# Performance Schema threads.NAME values (MySQL 5.7+, MariaDB 10.11/11.4+ where OS
# threads stay named "mysqld"/"mariadbd").
# Verified against:
# - mysql-server: sql/mysqld.cc:14240-14258, sql/rpl_replica.cc:452-460,
#   sql/events.cc:1041-1045, storage/innobase/handler/ha_innodb.cc:832-899,
#   plugin/x/src/xpl_performance_schema.cc:35-40, plugin/clone/src/clone_plugin.cc:114-117,
#   mysys/my_init.cc:573-575 (thread_timer_notifier)
# - mariadb-server: sql/mysqld.cc:1199-1209, sql/slave.cc:260-264,
#   sql/events.cc:1025-1029, sql/threadpool_generic.cc:80-88 (category "threadpool"),
#   sql/log.cc:13519-13522 (binlog_bg), sql/wsrep_mysqld.cc:252-260,
#   storage/innobase/handler/ha_innodb.cc:610-615 (ib_tpool_worker),
#   storage/maria/ha_maria.cc:337-342,361 (category "aria"),
#   mysys/my_init.c:525-528 (statement_timer)
PSI_THREAD_KINDS: Dict[str, str] = {
    "thread/sql/one_connection": "connection",
    "thread/sql/admin_interface": "connection",
    "thread/threadpool/worker_thread": "connection",
    "thread/mysqlx/worker": "connection",
    "thread/mysqlx/acceptor_network": "connection",
    "thread/innodb/io_read_thread": "InnoDB I/O",
    "thread/innodb/io_write_thread": "InnoDB I/O",
    "thread/innodb/io_ibuf_thread": "InnoDB I/O",
    "thread/innodb/ib_tpool_worker": "InnoDB I/O",
    "thread/innodb/log_writer_thread": "InnoDB log",
    "thread/innodb/log_flusher_thread": "InnoDB log",
    "thread/innodb/log_checkpointer_thread": "InnoDB log",
    "thread/innodb/log_write_notifier_thread": "InnoDB log",
    "thread/innodb/log_flush_notifier_thread": "InnoDB log",
    "thread/innodb/log_files_governor_thread": "InnoDB log",
    "thread/innodb/log_archiver_thread": "InnoDB log",
    "thread/innodb/meb::redo_log_archive_consumer_thread": "InnoDB log",
    "thread/innodb/page_flush_thread": "InnoDB buffer pool",
    "thread/innodb/page_flush_coordinator_thread": "InnoDB buffer pool",
    "thread/innodb/bulk_flusher_thread": "InnoDB buffer pool",
    "thread/innodb/page_cleaner": "InnoDB buffer pool",
    "thread/innodb/buf_resize_thread": "InnoDB buffer pool",
    "thread/innodb/buf_pool_create_thread": "InnoDB buffer pool",
    "thread/innodb/buf_dump_thread": "InnoDB buffer pool",
    "thread/innodb/page_archiver_thread": "InnoDB buffer pool",
    "thread/innodb/srv_purge_thread": "InnoDB purge",
    "thread/innodb/srv_worker_thread": "InnoDB purge",
    "thread/innodb/srv_master_thread": "InnoDB background",
    "thread/innodb/srv_monitor_thread": "InnoDB background",
    "thread/innodb/srv_error_monitor_thread": "InnoDB background",
    "thread/innodb/srv_lock_timeout_thread": "InnoDB background",
    "thread/innodb/dict_stats_thread": "InnoDB background",
    "thread/innodb/ddl_thread": "InnoDB background",
    "thread/innodb/trx_recovery_rollback_thread": "InnoDB background",
    "thread/innodb/recv_writer_thread": "InnoDB background",
    "thread/innodb/clone_ddl_thread": "InnoDB background",
    "thread/innodb/clone_gtid_thread": "InnoDB background",
    "thread/innodb/fts_optimize_thread": "InnoDB background",
    "thread/innodb/fts_parallel_merge_thread": "InnoDB background",
    "thread/innodb/fts_parallel_tokenization_thread": "InnoDB background",
    "thread/innodb/bulk_alloc_thread": "InnoDB background",
    "thread/innodb/trx_rollback": "InnoDB background",
    "thread/innodb/page_encrypt": "InnoDB background",
    "thread/innodb/parallel_read_thread": "InnoDB background",
    "thread/innodb/parallel_rseg_init_thread": "InnoDB background",
    "thread/aria/checkpoint_bg": "InnoDB background",
    "thread/aria/soft_sync_bg": "InnoDB background",
    "thread/sql/replica_io": "replication",
    "thread/sql/replica_sql": "replication",
    "thread/sql/replica_worker": "replication",
    "thread/sql/replica_monitor": "replication",
    "thread/sql/slave_io": "replication",
    "thread/sql/slave_sql": "replication",
    "thread/sql/slave_deadlock_handler": "replication",
    "thread/sql/rpl_parallel": "replication",
    "thread/sql/rpl_opt_tracker": "replication",
    "thread/sql/compress_gtid_table": "replication",
    "thread/sql/binlog_bg": "replication",
    "thread/sql/Ack_receiver": "replication",
    "thread/sql/wsrep_sst_joiner_thread": "replication",
    "thread/sql/wsrep_sst_donor_thread": "replication",
    "thread/sql/wsrep_rollbacker_thread": "replication",
    "thread/sql/wsrep_applier_thread": "replication",
    "thread/sql/wsrep_sst_joiner_monitor": "replication",
    "thread/sql/wsrep_sst_donor_monitor": "replication",
    "thread/sql/event_scheduler": "event scheduler",
    "thread/sql/event_worker": "event scheduler",
    "thread/clone/local-task": "clone",
    "thread/clone/client-task": "clone",
    "thread/sql/main": "server",
    "thread/sql/bootstrap": "server",
    "thread/sql/manager": "server",
    "thread/sql/signal_handler": "server",
    "thread/sql/parser_service": "server",
    "thread/threadpool/timer_thread": "server",
    "thread/mysys/statement_timer": "server",
    "thread/mysys/thread_timer_notifier": "server",
    "thread/sql/delayed_insert": "server",
}

# Known MySQL and MariaDB thread entrypoints passed to ebpf_output.early_stop_ratio
# so frame-pointer loss detection looks past libc's thread start (start_thread / clone3).
# Sources and version ranges:
# - sql/main.cc:26 (both): main
# - sql/mysqld.cc:10451 (MySQL), sql/mysqld.cc:5952 (MariaDB): mysqld_main
# - storage/perfschema/pfs.cc:3024 (MySQL), storage/perfschema/pfs.cc:2153 (MariaDB): pfs_spawn_thread
# - sql/conn_handler/connection_handler_per_thread.cc:246 (MySQL 5.7+): handle_connection
# - sql/sql_connect.cc:1405,1455 (MariaDB): handle_one_connection, do_handle_one_connection
# - storage/innobase/include/os0thread-create.h:151,180,306 (MySQL 8.0+): Runnable::operator(),
#   Detached_thread::operator(), and std::thread (execute_native_thread_routine in libstdc++,
#   also used by MariaDB 10.11+ tpool/tpool_generic.cc:716)
# - storage/innobase/log/log0write.cc:2230,2495,2632,2754 (MySQL 8.0+): log_writer, log_flusher,
#   log_write_notifier, log_flush_notifier
# - storage/innobase/log/log0log.cc:1205 (MariaDB 10.11/11.4+): log_writer
# - storage/innobase/log/log0chkp.cc:904 (MySQL 8.0+): log_checkpointer
# - storage/innobase/log/log0files_governor.cc:1362 (MySQL 8.0.30+): log_files_governor
# - storage/innobase/os/os0file.cc:6177 (MySQL 5.7+): io_handler_thread
# - storage/innobase/srv/srv0srv.cc:2690,2789,3032 (MySQL 5.7+): srv_master_thread,
#   srv_worker_thread, srv_purge_coordinator_thread
# - storage/innobase/buf/buf0flu.cc:2875,3298 (MySQL 5.7+): buf_flush_page_coordinator_thread,
#   buf_flush_page_cleaner_thread
# - storage/innobase/buf/buf0flu.cc:2485 (MariaDB 10.11/11.4+): buf_flush_page_cleaner
# - sql/rpl_replica.cc:5409,7074 (MySQL), sql/slave.cc:4490,5154 (MariaDB): handle_slave_io, handle_slave_sql
# - sql/event_scheduler.cc:252 (MySQL), sql/event_scheduler.cc:220 (MariaDB): event_scheduler_thread
# - sql/mysqld.cc:3820 (MySQL), sql/mysqld.cc:3248 (MariaDB): signal_hand
# - sql/sql_manager.cc:63 (MySQL), sql/sql_manager.cc:72 (MariaDB): handle_manager
# - sql/threadpool_generic.cc:556,1540 (MariaDB), tpool/tpool_generic.cc:520 (MariaDB 10.11/11.4+):
#   worker_main, tpool::thread_pool_generic::worker_main, timer_thread
THREAD_ENTRIES: Tuple[str, ...] = (
    "main",
    "mysqld_main",
    "pfs_spawn_thread",
    "handle_connection",
    "handle_one_connection",
    "do_handle_one_connection",
    "Detached_thread::operator()",
    "Runnable::operator()",
    "execute_native_thread_routine",
    "log_flusher",
    "log_writer",
    "log_checkpointer",
    "log_write_notifier",
    "log_flush_notifier",
    "log_files_governor",
    "io_handler_thread",
    "srv_purge_coordinator_thread",
    "srv_worker_thread",
    "srv_master_thread",
    "buf_flush_page_coordinator_thread",
    "buf_flush_page_cleaner_thread",
    "buf_flush_page_cleaner",
    "handle_slave_io",
    "handle_slave_sql",
    "event_scheduler_thread",
    "signal_hand",
    "handle_manager",
    "worker_main",
    "tpool::thread_pool_generic::worker_main",
    "timer_thread",
)

# Common x86_64 Linux syscall numbers (arch/x86/entry/syscalls/syscall_64.tbl).
_SYSCALL_NAMES_X86_64: Dict[int, str] = {
    0: "read",
    1: "write",
    2: "open",
    3: "close",
    4: "stat",
    5: "fstat",
    6: "lstat",
    7: "poll",
    8: "lseek",
    9: "mmap",
    10: "mprotect",
    11: "munmap",
    12: "brk",
    16: "ioctl",
    17: "pread64",
    18: "pwrite64",
    19: "readv",
    20: "writev",
    23: "select",
    24: "sched_yield",
    28: "madvise",
    35: "nanosleep",
    42: "connect",
    43: "accept",
    44: "sendto",
    45: "recvfrom",
    46: "sendmsg",
    47: "recvmsg",
    54: "setsockopt",
    55: "getsockopt",
    72: "fcntl",
    73: "flock",
    74: "fsync",
    75: "fdatasync",
    77: "ftruncate",
    87: "unlink",
    202: "futex",
    208: "io_getevents",
    209: "io_submit",
    210: "io_cancel",
    217: "getdents64",
    221: "fadvise64",
    230: "clock_nanosleep",
    232: "epoll_wait",
    233: "epoll_ctl",
    257: "openat",
    262: "newfstatat",
    271: "ppoll",
    277: "sync_file_range",
    279: "move_pages",
    281: "epoll_pwait",
    285: "fallocate",
    288: "accept4",
    293: "pipe2",
    302: "prlimit64",
    318: "getrandom",
    332: "statx",
    425: "io_uring_setup",
    426: "io_uring_enter",
    427: "io_uring_register",
}

# Common Linux skb drop reasons (include/net/dropreason-core.h).
_SKB_DROP_REASONS: Dict[int, str] = {
    0: "NOT_DROPPED_YET",
    1: "CONSUMED",
    2: "NOT_SPECIFIED",
    3: "NO_SOCKET",
    4: "PKT_TOO_SMALL",
    5: "TCP_CSUM",
    6: "SOCKET_FILTER",
    7: "UDP_CSUM",
    8: "NETFILTER_DROP",
    9: "OTHERHOST",
    10: "IP_CSUM",
    11: "IP_INHDR",
    12: "IP_RPFILTER",
    13: "UNICAST_IN_L2_MULTICAST",
    14: "XFRM_POLICY",
    15: "IP_NOPROTO",
    16: "SOCKET_RCVBUFF",
    17: "PROTO_MEM",
    18: "TCP_MD5NOTFOUND",
    19: "TCP_MD5UNEXPECTED",
    20: "TCP_MD5FAILURE",
    21: "SOCKET_BACKLOG",
    22: "TCP_FLAGS",
    23: "TCP_ZEROWINDOW",
    24: "TCP_OLD_DATA",
    25: "TCP_OVERWINDOW",
    26: "TCP_OFOMERGE",
    27: "TCP_RFC7323_PAWS",
    28: "TCP_OLD_SEQUENCE",
    29: "TCP_INVALID_SEQUENCE",
    30: "TCP_RESET",
    31: "TCP_INVALID_SYN",
    32: "TCP_CLOSE",
    33: "TCP_FASTOPEN",
    34: "TCP_OLD_ACK",
    35: "TCP_TOO_OLD_ACK",
    36: "TCP_ACK_UNSENT_DATA",
    37: "TCP_OFO_QUEUE_PRUNE",
    38: "TCP_OFO_DROP",
    39: "IP_OUTNOROUTES",
    40: "BPF_CGROUP_EGRESS",
}

_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SEQ_SUFFIX_RE = re.compile(r"-\d+$")
_TID_COMM_RE = re.compile(r"^(\d+),([^,\n]*)$")


def _clean_text(value: Any, max_len: int = 512) -> str:
    """Strip ASCII control characters from untrusted host or server text."""
    if value is None:
        return ""
    text = str(value)
    cleaned = _CTRL_RE.sub("", text).strip()
    if len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


def parse_version(version: Optional[str]) -> Tuple[int, int, int]:
    """Parse a bpftrace version string into (major, minor, patch)."""
    if not isinstance(version, str) or not version.strip():
        raise ValueError("Missing bpftrace version.")
    match = _VERSION_RE.match(version.strip())
    if not match:
        raise ValueError("Invalid bpftrace version: %r." % (version,))
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) is not None else 0
    return (major, minor, patch)


def get_entry(entry_id: str) -> Entry:
    """Return the catalog Entry for entry_id or raise ValueError."""
    if not isinstance(entry_id, str):
        raise ValueError("Unknown eBPF recording: %r." % (entry_id,))
    entry = _BY_ID.get(entry_id)
    if entry is None:
        raise ValueError("Unknown eBPF recording: %r." % (entry_id,))
    return entry


def _validate_int(name: str, value: Any, minimum: int, maximum: int) -> int:
    """Validate that value is a non-boolean int within [minimum, maximum]."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Option %s must be an integer." % (name,))
    if value < minimum or value > maximum:
        raise ValueError(
            "Option %s (%d) must be between %d and %d." % (name, value, minimum, maximum)
        )
    return int(value)


def _validate_options(
    entry: Entry,
    options: Optional[Dict[str, Any]],
    require_ack: bool = True,
) -> Dict[str, Any]:
    """Validate options against an Entry definition and return normalized values."""
    if options is None:
        opts: Dict[str, Any] = {}
    elif isinstance(options, dict):
        opts = options
    else:
        raise ValueError("Options must be a mapping.")

    allowed_keys = set(entry.options.keys())
    if "acknowledge_overhead" in entry.needs:
        allowed_keys.add("acknowledge_overhead")

    for key in opts:
        if key not in allowed_keys:
            raise ValueError("Unknown option %r for %s." % (key, entry.id))

    resolved: Dict[str, Any] = {}
    for key, bounds in entry.options.items():
        mn, mx, default = bounds
        if key in opts:
            resolved[key] = _validate_int(key, opts[key], mn, mx)
        else:
            resolved[key] = default

    if "acknowledge_overhead" in entry.needs:
        ack = opts.get("acknowledge_overhead")
        if require_ack and ack is not True:
            raise ValueError(
                "%s has high overhead and requires acknowledge_overhead=True." % (entry.title,)
            )
        if not require_ack and "acknowledge_overhead" in opts and not isinstance(ack, bool):
            raise ValueError("Option acknowledge_overhead must be a boolean.")
        resolved["acknowledge_overhead"] = bool(ack)

    return resolved


def _validate_pid(pid: Any) -> int:
    """Validate that pid is a positive Linux PID integer."""
    if isinstance(pid, bool) or not isinstance(pid, int):
        raise ValueError("PID must be an integer.")
    if pid <= 0 or pid > _MAX_LINUX_PID:
        raise ValueError("PID (%d) must be between 1 and %d." % (pid, _MAX_LINUX_PID))
    return int(pid)


def _extract_readiness_flags(
    version: Optional[str], readiness: Optional[Dict[str, Any]]
) -> Tuple[Optional[str], Optional[bool], Optional[bool], Optional[bool]]:
    """Extract (version_str, btf, sudo_ok, proof_ok) from readiness shapes."""
    if readiness is None:
        return (version, None, None, None)
    if not isinstance(readiness, dict):
        return (version, None, None, None)

    ebpf = readiness.get("ebpf")
    if not isinstance(ebpf, dict):
        ebpf = readiness

    ver = version
    if not ver and isinstance(ebpf.get("bpftrace"), dict):
        ver = ebpf["bpftrace"].get("version")

    btf_val = ebpf.get("btf")
    btf: Optional[bool] = btf_val if isinstance(btf_val, bool) else None

    sudo_ok: Optional[bool] = None
    root_login = ebpf.get("root_login")
    ssh = readiness.get("ssh")
    ssh_root = isinstance(ssh, dict) and ssh.get("root") is True
    if root_login is True or ssh_root:
        sudo_ok = True
    elif isinstance(ebpf.get("sudo"), dict):
        status = ebpf["sudo"].get("status")
        if isinstance(status, str):
            sudo_ok = status == "allowed"

    proof_ok: Optional[bool] = None
    proof = readiness.get("proof")
    if isinstance(proof, dict) and "status" in proof:
        proof_ok = proof.get("status") == "proved"

    return (ver, btf, sudo_ok, proof_ok)


def _uses_tracepoint_args(entry_id: str) -> bool:
    """Return True if the recording reads tracepoint `args` (needs BTF on 0.25+)."""
    return entry_id not in ("cpu_profile",)


def entries(
    version: Optional[str], readiness: Optional[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    """Return catalog entries annotated with enabled state, why_not, and options."""
    ver_str, btf, sudo_ok, proof_ok = _extract_readiness_flags(version, readiness)

    parsed_ver: Optional[Tuple[int, int, int]] = None
    ver_error: Optional[str] = None
    if not ver_str:
        ver_error = "bpftrace is not available on this host."
    else:
        try:
            parsed_ver = parse_version(ver_str)
            if parsed_ver[:2] < MIN_BPFTRACE_VERSION:
                ver_error = (
                    "bpftrace %s is too old; 0.14.0 or newer is required." % _clean_text(ver_str, 32)
                )
        except ValueError:
            ver_error = "bpftrace version could not be read (%s)." % _clean_text(ver_str, 32)

    # Below bpftrace 0.20 under sudo, the settings for stack maps and symbol
    # caching reach bpftrace only through a sudoers env_keep line (readiness
    # reports it); without them a stack recording loses stacks or runs out of
    # time while resolving symbols (lab: 0.17 off_cpu over 170 s for 10 s).
    env_keep_missing = False
    if isinstance(readiness, dict) and parsed_ver is not None and parsed_ver[:2] < (0, 20):
        ebpf_view = readiness.get("ebpf") if isinstance(readiness.get("ebpf"), dict) else readiness
        sudo_view = ebpf_view.get("sudo") if isinstance(ebpf_view.get("sudo"), dict) else {}
        ssh_view = readiness.get("ssh") if isinstance(readiness.get("ssh"), dict) else {}
        root = ebpf_view.get("root_login") is True or ssh_view.get("root") is True
        env_keep_missing = not root and sudo_view.get("env_keep") in ("missing", "unknown")

    out: List[Dict[str, Any]] = []
    for entry in CATALOG:
        why_not: Optional[str] = None
        if proof_ok is False:
            why_not = "Target mysqld process is not proved for this SSH host."
        elif sudo_ok is False:
            why_not = "Passwordless sudo for bpftrace is not configured on this host."
        elif ver_error is not None:
            why_not = ver_error
        elif entry.min_version is not None and parsed_ver is not None:
            min_v = parse_version(entry.min_version)
            if parsed_ver < min_v:
                why_not = "%s requires bpftrace %s or newer (found %s)." % (
                    entry.title,
                    entry.min_version,
                    _clean_text(ver_str, 32),
                )
        if why_not is None and env_keep_missing and entry.kind == "stacks":
            why_not = (
                "%s on bpftrace %s needs the sudoers Defaults line shown above, so its settings "
                "for stack maps and symbol caching reach bpftrace through sudo."
                % (entry.title, _clean_text(ver_str, 32))
            )
        if why_not is None and btf is False:
            if "btf" in entry.needs:
                why_not = (
                    "%s requires kernel BTF (/sys/kernel/btf/vmlinux), which is absent on this host."
                    % (entry.title,)
                )
            elif parsed_ver is not None and parsed_ver[:2] >= (0, 25) and _uses_tracepoint_args(entry.id):
                why_not = (
                    "%s requires kernel BTF for tracepoint args on bpftrace %s."
                    % (entry.title, _clean_text(ver_str, 32))
                )

        opts_dict: Dict[str, Any] = {
            name: {"min": mn, "max": mx, "default": df}
            for name, (mn, mx, df) in entry.options.items()
        }
        if "acknowledge_overhead" in entry.needs:
            opts_dict["acknowledge_overhead"] = {"type": "bool", "required": True}

        out.append(
            {
                "id": entry.id,
                "title": entry.title,
                "question": entry.question,
                "kind": entry.kind,
                "overhead": entry.overhead,
                "enabled": why_not is None,
                "why_not": why_not,
                "options": opts_dict,
            }
        )
    return out


class _Syntax:
    """Version-specific bpftrace syntax helpers across 0.14 through 0.26+."""

    def __init__(self, ver: Tuple[int, int, int]) -> None:
        self.ver = ver
        # 0.14 rejects vmlinux: prefix and lacks fentry; 0.17 added vmlinux:;
        # 0.26 made fentry/fexit canonical (SPEC section 4, R1-facts.md item 9).
        if ver[:2] < (0, 17):
            self.fn_entry = "kfunc"
            self.fn_exit = "kretfunc"
            self.fn_mod = ""
        elif ver[:2] < (0, 26):
            self.fn_entry = "kfunc"
            self.fn_exit = "kretfunc"
            self.fn_mod = "vmlinux:"
        else:
            self.fn_entry = "fentry"
            self.fn_exit = "fexit"
            self.fn_mod = "vmlinux:"

        # 0.14/0.17 use args->field; 0.20+ document args.field; 0.26 uses '.' on pointers.
        self.args = "args->" if ver[:2] < (0, 20) else "args."
        self.ptr = "->" if ver[:2] < (0, 26) else "."
        # 0.22+ replaced delete(@m[k]) with delete(@m, k) (docs/migration_guide.md).
        self.new_delete = ver[:2] >= (0, 22)
        # 0.25+ warns "Return value discarded." unless delete() is discarded with `_ = delete(...)`
        # (v0.25.0 PR #4836 / v0.26.0 TypeChecker::visit(ExprStatement)).
        self.discard_delete = ver[:2] >= (0, 25)

    def probe_entry(self, name: str) -> str:
        return "%s:%s%s" % (self.fn_entry, self.fn_mod, name)

    def probe_exit(self, name: str) -> str:
        return "%s:%s%s" % (self.fn_exit, self.fn_mod, name)

    def delete(self, map_name: str, *keys: str) -> str:
        if self.new_delete:
            if len(keys) == 1:
                call = "delete(%s, %s);" % (map_name, keys[0])
            else:
                call = "delete(%s, (%s));" % (map_name, ", ".join(keys))
            if self.discard_delete:
                return "_ = " + call
            return call
        return "delete(%s[%s]);" % (map_name, ", ".join(keys))


def _prog_cpu_profile(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    # 0.26 src/output/json.cpp:111 erases spaces in tuple keys, making
    # perf's address/symbol boundary ambiguous. get_stack() at
    # src/bpftrace.cpp:1104 emits only the symbol in bpftrace mode.
    mode = "bpftrace" if syn.ver[:2] >= (0, 26) else "perf"
    return "\n".join(
        [
            "profile:hz:49 /pid == %d/ {" % pid,
            "  @samples[tid, comm, ustack(%s, 64), kstack(%s, 32)] = count();" % (mode, mode),
            "}",
            "interval:s:%d {" % seconds,
            "  exit();",
            "}",
        ]
    )


def _prog_off_cpu(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    mode = "bpftrace" if syn.ver[:2] >= (0, 26) else "perf"
    a = syn.args
    del_st = syn.delete("@off_ts", "$t")
    del_cm = syn.delete("@off_comm", "$t")
    del_u = syn.delete("@off_u", "$t")
    del_k = syn.delete("@off_k", "$t")
    del_exit_ts = syn.delete("@off_ts", "$tid")
    del_exit_cm = syn.delete("@off_comm", "$tid")
    del_exit_u = syn.delete("@off_u", "$tid")
    del_exit_k = syn.delete("@off_k", "$tid")
    return "\n".join(
        [
            "tracepoint:sched:sched_switch {",
            "  $tid = (uint64)tid;",
            # Linux v6.1 kernel/exit.c:763-821: exit_files and other work
            # can sleep after sched_process_exit. Do not use a one-switch
            # flag. The tracepoint reports EXIT_DEAD (16)/EXIT_ZOMBIE (32)
            # via __task_state_index, not the raw TASK_DEAD state (128):
            # include/trace/events/sched.h:178-205, include/linux/sched.h.
            # Intermediate cleanup sleeps are measurable; terminal switches
            # cannot leave a timestamp to be consumed by a reused TID.
            "  if (pid == %d && (%sprev_state & 48) == 0) {" % (pid, a),
            "    @off_ts[$tid] = nsecs;",
            "    @off_comm[$tid] = comm;",
            "    @off_u[$tid] = ustack(%s, 64);" % mode,
            "    @off_k[$tid] = kstack(%s, 32);" % mode,
            "  }",
            "  $t = (uint64)%snext_pid;" % a,
            "  $st = @off_ts[$t];",
            "  if ($st > 0) {",
            "    $now = nsecs;",
            "    $us = $now > $st ? (uint64)((int64)$now - (int64)$st) / (uint64)1000 : (uint64)0;",
            "    @offcpu[$t, @off_comm[$t], @off_u[$t], @off_k[$t]] = sum($us);",
            "    " + del_st,
            "    " + del_cm,
            "    " + del_u,
            "    " + del_k,
            "  }",
            "}",
            "tracepoint:sched:sched_process_exit /pid == %d/ {" % pid,
            "  $tid = (uint64)tid;",
            "  if (@off_ts[$tid] > 0) {",
            "    " + del_exit_ts,
            "    " + del_exit_cm,
            "    " + del_exit_u,
            "    " + del_exit_k,
            "  }",
            "}",
            "interval:s:%d {" % seconds,
            "  clear(@off_ts);",
            "  clear(@off_comm);",
            "  clear(@off_u);",
            "  clear(@off_k);",
            "  exit();",
            "}",
        ]
    )


def _prog_run_queue_latency(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    a = syn.args
    del_qtime_next = syn.delete("@qtime", "$next_t")
    del_qtime_tid = syn.delete("@qtime", "$tid")
    del_mysqld_tid = syn.delete("@mysqld", "$tid")
    lines = [
        "tracepoint:sched:sched_wakeup, tracepoint:sched:sched_wakeup_new {",
        "  $wp = (uint64)%spid;" % a,
        "  if (@mysqld[$wp] > 0 && @qtime[$wp] == 0) {",
        "    @qtime[$wp] = nsecs;",
        "  }",
        "}",
        "tracepoint:sched:sched_switch {",
        "  $tid = (uint64)tid;",
        # include/trace/events/sched.h:190-213 reports EXIT_DEAD/ZOMBIE.
        "  if (pid == %d && (%sprev_state & 48) == 0) {" % (pid, a),
        "    @mysqld[$tid] = 1;",
        "    if ((%sprev_state & 255) == 0) {" % a,
        "      @qtime[$tid] = nsecs;",
        "    }",
        "  } else if (pid == %d) {" % pid,
        "    if (@qtime[$tid] > 0) { " + del_qtime_tid + " }",
        "    if (@mysqld[$tid] > 0) { " + del_mysqld_tid + " }",
        "  }",
        "  $next_t = (uint64)%snext_pid;" % a,
        "  $qt = @qtime[$next_t];",
        "  if ($qt > 0) {",
        "    $now = nsecs;",
        "    $us = $now > $qt ? (uint64)((int64)$now - (int64)$qt) / (uint64)1000 : (uint64)0;",
        "    " + del_qtime_next,
        "    if (@mysqld[$next_t] > 0) {",
        "      @runq_us[$next_t, %snext_comm] = hist($us);" % a,
        "    }",
        "  }",
        "}",
        "tracepoint:sched:sched_process_exit /pid == %d/ {" % pid,
        "  $tid = (uint64)tid;",
        "  if (@qtime[$tid] > 0) { " + del_qtime_tid + " }",
        "  if (@mysqld[$tid] > 0) { " + del_mysqld_tid + " }",
        "}",
        "interval:s:%d {" % seconds,
        "  clear(@qtime);",
        "  clear(@mysqld);",
        "  exit();",
        "}",
    ]
    if a == "args.":
        return "config = {\n  max_map_keys=4096\n}\n" + "\n".join(lines)
    return "\n".join(lines)


def _prog_block_io_latency(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    a = syn.args
    del_ts = syn.delete("@rq_ts", "$dev", "$sec")
    del_tid = syn.delete("@rq_tid", "$dev", "$sec")
    del_comm = syn.delete("@rq_comm", "$dev", "$sec")
    # Copy args.dev and args.sector (include/trace/events/block.h:125-126,197-198)
    # into locals before branching or map lookups so LLVM on bpftrace 0.14-0.20
    # does not hoist ctx+8/ctx+16 pointer arithmetic into a modified ctx deref.
    return "\n".join(
        [
            "tracepoint:block:block_rq_insert /pid == %d/ {" % pid,
            "  $dev = %sdev;" % a,
            "  $sec = %ssector;" % a,
            "  @rq_ts[$dev, $sec] = nsecs;",
            "  @rq_tid[$dev, $sec] = tid;",
            "  @rq_comm[$dev, $sec] = comm;",
            "}",
            "tracepoint:block:block_rq_issue {",
            "  $dev = %sdev;" % a,
            "  $sec = %ssector;" % a,
            "  if (pid == %d || @rq_ts[$dev, $sec] > 0) {" % pid,
            "    @rq_ts[$dev, $sec] = nsecs;",
            "    if (pid == %d && @rq_tid[$dev, $sec] == 0) {" % pid,
            "      @rq_tid[$dev, $sec] = tid;",
            "      @rq_comm[$dev, $sec] = comm;",
            "    }",
            "  }",
            "}",
            "tracepoint:block:block_rq_complete {",
            "  $dev = %sdev;" % a,
            "  $sec = %ssector;" % a,
            "  $ts = @rq_ts[$dev, $sec];",
            "  if ($ts > 0) {",
            "    $now = nsecs;",
            "    $us = $now > $ts ? (uint64)((int64)$now - (int64)$ts) / (uint64)1000 : (uint64)0;",
            "    @io_us[$dev >> 20, $dev & 1048575, %srwbs, @rq_tid[$dev, $sec], @rq_comm[$dev, $sec]] = hist($us);"
            % a,
            "    " + del_ts,
            "    " + del_tid,
            "    " + del_comm,
            "  }",
            "}",
            "interval:s:%d {" % seconds,
            "  clear(@rq_ts);",
            "  clear(@rq_tid);",
            "  clear(@rq_comm);",
            "  exit();",
            "}",
        ]
    )


def _prog_fsync_by_file(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    a = syn.args
    p = syn.ptr
    del_ts = syn.delete("@ts", "tid")
    del_file = syn.delete("@file", "tid")
    # vfs_fsync_range is inlined by modern kernels (fs/sync.c:178-222), so probe
    # the fsync and fdatasync syscall tracepoints instead (SYSCALL_DEFINE1 gives
    # tracepoint:syscalls:sys_enter_{fsync,fdatasync} with field `fd`).
    # The file is found on syscall entry, before another thread can close the
    # descriptor and reuse it, through the kernel BTF struct walk:
    # struct task_struct.files -> struct files_struct.fdt -> struct fdtable.{max_fds,fd}.
    # Only its address is kept (integer maps @ts, @file: no string scratch map
    # can remain at exit). ksys_fsync holds the file through fdget, and the last
    # fput is task work that runs after the sys_exit tracepoint, so on exit the
    # names are read from that same file: struct file.f_path.dentry ->
    # struct dentry.{d_parent,d_name.name}.
    enter_body = [
        "  @ts[tid] = nsecs;",
        "  $fd = (uint64)%sfd;" % a,
        "  $kfd = kptr($fd);",
        "  $faddr = (uint64)0;",
        "  $task = kptr((struct task_struct *)curtask);",
        "  $files = $task%sfiles;" % p,
        "  if ($files != 0) {",
        "    $fdt = $files%sfdt;" % p,
        "    if ($fdt != 0) {",
        "      if ($kfd < (uint64)$fdt%smax_fds) {" % p,
    ] + (
        # 0.14-0.16 read 0 through a `uint64 *` cast built from the table address
        # (lab, bpftrace 0.14.0 on 5.15: every key came out empty); typed pointer
        # arithmetic on struct fdtable.fd (struct file **) reads the entry there.
        [
            "        $farr = $fdt%sfd;" % p,
            "        if ($farr != 0) {",
            "          $faddr = (uint64)*($farr + $kfd);",
            "        }",
        ]
        if syn.ver[:2] < (0, 17)
        else [
            "        $farr = (uint64)$fdt%sfd;" % p,
            "        if ($farr != 0) {",
            "          $fp = kptr((uint64 *)($farr + $kfd * (uint64)8));",
            "          $faddr = *$fp;",
            "        }",
        ]
    ) + [
        "      }",
        "    }",
        "  }",
        "  @file[tid] = $faddr;",
    ]
    exit_body = [
        "  $ts = @ts[tid];",
        "  $faddr = @file[tid];",
        "  " + del_ts,
        "  " + del_file,
        "  $now = nsecs;",
        "  $us = $now > $ts ? (uint64)((int64)$now - (int64)$ts) / (uint64)1000 : (uint64)0;",
        "  $recorded = 0;",
        "  if ($faddr != 0) {",
        "    $file = kptr((struct file *)$faddr);",
        "    $d = $file%sf_path.dentry;" % p,
        "    if ($d != 0) {",
        "      $dp = $d%sd_parent;" % p,
        "      if ($dp != 0) {",
        "        @fsync_us[str($dp%sd_name.name, 64), str($d%sd_name.name, 64)] = hist($us);" % (p, p),
        "      } else {",
        '        @fsync_us["", str($d%sd_name.name, 64)] = hist($us);' % p,
        "      }",
        "      $recorded = 1;",
        "    }",
        "  }",
        "  if ($recorded == 0) {",
        '    @fsync_us["", ""] = hist($us);',
        "  }",
    ]
    lines = [
        "tracepoint:syscalls:sys_enter_fsync /pid == %d/ {" % pid,
    ]
    lines.extend(enter_body)
    lines.append("}")
    lines.append("tracepoint:syscalls:sys_enter_fdatasync /pid == %d/ {" % pid)
    lines.extend(enter_body)
    lines.append("}")
    lines.append("tracepoint:syscalls:sys_exit_fsync /pid == %d && @ts[tid] > 0/ {" % pid)
    lines.extend(exit_body)
    lines.append("}")
    lines.append("tracepoint:syscalls:sys_exit_fdatasync /pid == %d && @ts[tid] > 0/ {" % pid)
    lines.extend(exit_body)
    lines.extend(
        [
            "}",
            "interval:s:%d {" % seconds,
            "  clear(@ts);",
            "  clear(@file);",
            "  exit();",
            "}",
        ]
    )
    return "\n".join(lines)


def _prog_slow_fs_ops(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    min_us = opts["min_ms"] * 1000
    a = syn.args
    p = syn.ptr
    blocks: List[str] = []
    # kretfunc/fexit retains entry args (args.file), so read dentry names only on
    # slow completions and never allocate per-thread string scratch maps that could
    # remain non-empty at exit. Delete @ts_<tag> unconditionally before the min_us
    # branch so both slow and not-slow completions clean up immediately.
    for tag, fn_name, op_label in (
        ("r", "vfs_read", "read"),
        ("w", "vfs_write", "write"),
        ("f", "vfs_fsync_range", "fsync"),
    ):
        del_ts = syn.delete("@ts_" + tag, "tid")
        blocks.extend(
            [
                "%s /pid == %d/ {" % (syn.probe_entry(fn_name), pid),
                "  @ts_%s[tid] = nsecs;" % tag,
                "}",
                "%s /pid == %d && @ts_%s[tid] > 0/ {" % (syn.probe_exit(fn_name), pid, tag),
                "  $ts = @ts_%s[tid];" % tag,
                "  " + del_ts,
                "  $now = nsecs;",
                "  $us = $now > $ts ? (uint64)((int64)$now - (int64)$ts) / (uint64)1000 : (uint64)0;",
                "  if ($us >= %d) {" % min_us,
                "    $file = %sfile;" % a,
                "    if ($file != 0) {",
                "      $d = $file%sf_path.dentry;" % p,
                "      if ($d != 0) {",
                "        $dp = $d%sd_parent;" % p,
                "        if ($dp != 0) {",
                '          printf("fs\\t%llu\\t%d\\t%s\\t%s\\t%llu\\t%s/%s\\n", elapsed / (uint64)1000000, tid, comm, "'
                + op_label
                + '", $us, str($dp'
                + p
                + "d_name.name, 64), str($d"
                + p
                + "d_name.name, 64));",
                "        } else {",
                '          printf("fs\\t%llu\\t%d\\t%s\\t%s\\t%llu\\t/%s\\n", elapsed / (uint64)1000000, tid, comm, "'
                + op_label
                + '", $us, str($d'
                + p
                + "d_name.name, 64));",
                "        }",
                "      }",
                "    }",
                "  }",
                "}",
            ]
        )
    blocks.extend(
        [
            "interval:s:%d {" % seconds,
            "  clear(@ts_r);",
            "  clear(@ts_w);",
            "  clear(@ts_f);",
            "  exit();",
            "}",
        ]
    )
    return "\n".join(blocks)


def _prog_tcp_sessions(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    port = opts["port"]
    a = syn.args
    del_conn = syn.delete("@conn_ts", "%sskaddr" % a)
    del_owned = syn.delete("@owned", "%sskaddr" % a)
    # include/net/tcp_states.h: TCP_ESTABLISHED=1, TCP_CLOSE=7; IPPROTO_TCP=6; AF_INET=2, AF_INET6=10.
    lines = [
            "tracepoint:sock:inet_sock_set_state /((pid == %d && %ssport != %d && %soldstate == 7 && %snewstate == 2) || %ssport == %d || @owned[%sskaddr] > 0) && %sprotocol == 6/ {"
            % (pid, a, port, a, a, a, port, a, a),
            "  if (pid == %d && %ssport != %d && %soldstate == 7 && %snewstate == 2) {" % (pid, a, port, a, a),
            "    @owned[%sskaddr] = 1;" % a,
            "  }",
            "  if (%snewstate == 1) {" % a,
            "    @conn_ts[%sskaddr] = nsecs;" % a,
            "    if (%sfamily == 2) {" % a,
            '      @opens[ntop(2, %sdaddr), %ssport == %d ? "inbound" : "outbound"] = count();'
            % (a, a, port),
            "    } else if (%sfamily == 10) {" % a,
            '      @opens[ntop(10, %sdaddr_v6), %ssport == %d ? "inbound" : "outbound"] = count();'
            % (a, a, port),
            "    }",
            "  } else if (%snewstate == 7) {" % a,
            "    $st = @conn_ts[%sskaddr];" % a,
            "    if ($st > 0) {",
            "      $now = nsecs;",
            "      $ms = $now > $st ? (uint64)((int64)$now - (int64)$st) / (uint64)1000000 : (uint64)0;",
            "      if (%sfamily == 2) {" % a,
            '        @closes[ntop(2, %sdaddr), %ssport == %d ? "inbound" : "outbound"] = count();'
            % (a, a, port),
            '        @duration_ms[ntop(2, %sdaddr), %ssport == %d ? "inbound" : "outbound"] = sum($ms);'
            % (a, a, port),
            '        @duration_count[ntop(2, %sdaddr), %ssport == %d ? "inbound" : "outbound"] = count();'
            % (a, a, port),
            "      } else if (%sfamily == 10) {" % a,
            '        @closes[ntop(10, %sdaddr_v6), %ssport == %d ? "inbound" : "outbound"] = count();'
            % (a, a, port),
            '        @duration_ms[ntop(10, %sdaddr_v6), %ssport == %d ? "inbound" : "outbound"] = sum($ms);'
            % (a, a, port),
            '        @duration_count[ntop(10, %sdaddr_v6), %ssport == %d ? "inbound" : "outbound"] = count();'
            % (a, a, port),
            "      }",
            "      " + del_conn,
            # A session open before the recording started has no start time:
            # count its close without a duration. Failed connects (SYN_SENT=2),
            # SYN_RECV=3 and listener closes (LISTEN=10) were never sessions.
            "    } else if (%soldstate != 2 && %soldstate != 3 && %soldstate != 10) {" % (a, a, a),
            "      if (%sfamily == 2) {" % a,
            '        @closes[ntop(2, %sdaddr), %ssport == %d ? "inbound" : "outbound"] = count();'
            % (a, a, port),
            "      } else if (%sfamily == 10) {" % a,
            '        @closes[ntop(10, %sdaddr_v6), %ssport == %d ? "inbound" : "outbound"] = count();'
            % (a, a, port),
            "      }",
            "    }",
            "    if (@owned[%sskaddr] > 0) {" % a,
            "      " + del_owned,
            "    }",
            "  }",
            "}",
            "interval:s:%d {" % seconds,
            "  clear(@owned);",
            "  clear(@conn_ts);",
            "  exit();",
            "}",
        ]
    if a == "args.":
        return "config = {\n  max_map_keys=4096\n}\n" + "\n".join(lines)
    return "\n".join(lines)


def _prog_tcp_retransmits_drops(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    port = opts["port"]
    a = syn.args
    del_mysock = syn.delete("@mysock", "%sskaddr" % a)
    # Keep sockets seen by the proved process so their softirq transitions
    # and retransmits remain attributable after pid and ephemeral port change.
    # Avoid optional kfree_skb fields because stable kernels backport them.
    lines = [
            "tracepoint:sock:inet_sock_set_state /((pid == %d && %ssport != %d && %soldstate == 7 && %snewstate == 2) || %ssport == %d || @mysock[%sskaddr] > 0) && %sprotocol == 6/ {"
            % (pid, a, port, a, a, a, port, a, a),
            "  if (%snewstate == 7) {" % a,
            "    if (@mysock[%sskaddr] > 0) {" % a,
            "      " + del_mysock,
            "    }",
            "  } else {",
            "    if (%ssport == %d || (pid == %d && %ssport != %d && %soldstate == 7 && %snewstate == 2)) {" % (a, port, pid, a, port, a, a),
            "      @mysock[%sskaddr] = 1;" % a,
            "    }",
            "  }",
            "}",
            "tracepoint:tcp:tcp_retransmit_skb /@mysock[%sskaddr] > 0 || pid == %d || %ssport == %d || %sdport == %d/ {"
            % (a, pid, a, port, a, port),
            "  if (%sfamily == 2) {" % a,
            "    @retransmits[ntop(2, %sdaddr), %sdport] = count();" % (a, a),
            "  } else if (%sfamily == 10) {" % a,
            "    @retransmits[ntop(10, %sdaddr_v6), %sdport] = count();" % (a, a),
            "  }",
            "}",
            "tracepoint:skb:kfree_skb /pid == %d && (%sprotocol == 2048 || %sprotocol == 34525)/ {"
            % (pid, a, a),
            "  @drops[ksym(%slocation)] = count();" % a,
            "}",
            "interval:s:%d {" % seconds,
            "  clear(@mysock);",
            "  exit();",
            "}",
        ]
    if a == "args.":
        return "config = {\n  max_map_keys=4096\n}\n" + "\n".join(lines)
    return "\n".join(lines)


def _prog_syscalls(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    a = syn.args
    del_ts = syn.delete("@ts", "tid")
    return "\n".join(
        [
            "tracepoint:raw_syscalls:sys_enter /pid == %d/ {" % pid,
            "  @ts[tid] = nsecs;",
            "}",
            "tracepoint:raw_syscalls:sys_exit /pid == %d && @ts[tid] > 0/ {" % pid,
            "  $ts = @ts[tid];",
            "  " + del_ts,
            "  $now = nsecs;",
            "  $us = $now > $ts ? (uint64)((int64)$now - (int64)$ts) / (uint64)1000 : (uint64)0;",
            "  @calls[tid, comm, %sid] = count();" % a,
            "  @total_us[tid, comm, %sid] = sum($us);" % a,
            "  if (%sret < 0) {" % a,
            "    @errors[tid, comm, %sid] = count();" % a,
            "  }",
            "}",
            "interval:s:%d {" % seconds,
            "  clear(@ts);",
            "  exit();",
            "}",
        ]
    )


def _prog_page_faults_oom(opts: Dict[str, Any], pid: int, syn: _Syntax) -> str:
    seconds = opts["seconds"]
    a = syn.args
    # tracepoint:oom:mark_victim had only __field(int, pid) prior to Linux 6.9
    # (commit 72ba14deb40a added comm, total_vm, anon_rss, file_rss, oom_score_adj;
    # RHEL 9 5.14 lacks them). Use only args.pid so the probe compiles on every
    # supported kernel. Major faults are aggregated in @major_faults rather than
    # printed per fault so output stays bounded during a fault storm.
    return "\n".join(
        [
            "software:major-faults:1 /pid == %d/ {" % pid,
            "  @major_faults[tid, comm] = count();",
            "}",
            # The tracepoint exposes a TID, not its TGID. Only threads seen
            # switching out under the proved process can be identified.
            "tracepoint:sched:sched_switch /pid == %d/ {" % pid,
            "  $tid = (uint64)tid;",
            "  if ((%sprev_state & 48) == 0) {" % a,
            "    @target_threads[$tid] = 1;",
            "  } else if (@target_threads[$tid] > 0) {",
            "    " + syn.delete("@target_threads", "$tid"),
            "  }",
            "}",
            "tracepoint:sched:sched_process_exit /pid == %d/ {" % pid,
            "  $tid = (uint64)tid;",
            "  if (@target_threads[$tid] > 0) { " + syn.delete("@target_threads", "$tid") + " }",
            "}",
            "tracepoint:oom:mark_victim {",
            "  if (%spid == %d || @target_threads[(uint64)%spid] > 0) {" % (a, pid, a),
            '    printf("oom_kill\\t%%llu\\t%%d\\n", elapsed / (uint64)1000000, %spid);' % a,
            "  } else {",
            '    printf("oom_unclassified\\t%llu\\n", elapsed / (uint64)1000000);',
            "  }",
            "}",
            "interval:s:%d {" % seconds,
            "  clear(@target_threads);",
            "  exit();",
            "}",
        ]
    )


_PROGRAM_BUILDERS: Dict[str, Callable[[Dict[str, Any], int, _Syntax], str]] = {
    "cpu_profile": _prog_cpu_profile,
    "off_cpu": _prog_off_cpu,
    "run_queue_latency": _prog_run_queue_latency,
    "block_io_latency": _prog_block_io_latency,
    "fsync_by_file": _prog_fsync_by_file,
    "slow_fs_ops": _prog_slow_fs_ops,
    "tcp_sessions": _prog_tcp_sessions,
    "tcp_retransmits_drops": _prog_tcp_retransmits_drops,
    "syscalls": _prog_syscalls,
    "page_faults_oom": _prog_page_faults_oom,
}


def program(
    entry_id: str,
    options: Optional[Dict[str, Any]],
    version: str,
    pid: int,
) -> str:
    """Render a validated, self-ending bpftrace program for entry_id."""
    entry = get_entry(entry_id)
    ver = parse_version(version)
    if ver[:2] < MIN_BPFTRACE_VERSION:
        raise ValueError("bpftrace %s is unsupported; 0.14.0 or newer is required." % version)
    if entry.min_version is not None and ver < parse_version(entry.min_version):
        raise ValueError("%s requires bpftrace %s or newer." % (entry.title, entry.min_version))
    valid_pid = _validate_pid(pid)
    valid_opts = _validate_options(entry, options, require_ack=True)
    builder = _PROGRAM_BUILDERS[entry.id]
    return builder(valid_opts, valid_pid, _Syntax(ver))


def kill_budget(
    entry_id: str,
    options: Optional[Dict[str, Any]],
    version: str,
) -> int:
    """Return timeout budget in seconds: duration + exit-time resolution + margin, bounded.

    Sized from the Linux VM lab fixture headers (10 s requested_seconds across all
    seven VMs; test/fixtures/ebpf/live/<version>/<entry>-<vm>.json):
    - Non-stack entries: observed runtime 11-13 s (+1 to +3 s overhead across 0.14-0.26).
      Margins: +20 s for tcp_retransmits_drops (ksym() at exit), +15 s for all others.
    - cpu_profile: observed +15 s on 0.14.0 (u2204-ma1011, 25 s), +56 s on 0.17.0
      (deb12-ps84, 66 s), +7 s on 0.20.2 (u2404-my80d/my84, 17 s), +3 to +8 s on 0.26.0
      (r9-ma114 13 s, fed-ma118 14 s, r9-my97 18 s).
      Margins: +140 s (<0.17), +95 s (0.17-0.19), +45 s (0.20-0.25), +35 s (0.26+).
    - off_cpu: observed +103 s on 0.14.0 (u2204-ma1011, 113 s), killed at 86 s (+76 s,
      exit 124) on 0.17.0 (deb12-ps84, 75 s kill budget) before symbol resolution finished,
      +7 to +12 s on 0.20.2 (u2404-my84 17 s, u2404-my80d 22 s), +7 to +25 s on 0.26.0
      (fed-ma118/r9-ma114 17 s, r9-my97 35 s).
      Margins: +160 s (<0.17), +150 s (0.17-0.19), +50 s (0.20-0.25), +55 s (0.26+).
    - Below 0.20 stack recordings run only with the sudoers env_keep line
      (BPFTRACE_MAP_KEYS_MAX, and BPFTRACE_CACHE_USER_SYMBOLS=1 before 0.19,
      CHANGELOG #2386; v0.17.0 man_adoc_bpftrace.adoc:211-218). 120 s runs with
      it: LIVE3 (seven VMs recording at once) 0.14 off_cpu 188 s, cpu_profile
      205 s; 0.17 off_cpu 290 s, cpu_profile 224 s; LIVE4 (one VM at a time)
      121-127 s on 0.14 to 0.20.2 and 135 s on 0.26 off_cpu. Exit-time symbol
      work grows with the number of distinct stacks, so on 0.17-0.19 the margin
      also grows with the duration: off_cpu max(150, 20 + 1.8 * s), cpu_profile
      max(95, 15 + 1.4 * s) (356 s and 303 s at 120 s).
    - Total budget is capped at 600 s (matching remote_trace.plan's upper bound).
    """
    entry = get_entry(entry_id)
    ver = parse_version(version)
    if ver[:2] < MIN_BPFTRACE_VERSION:
        raise ValueError("bpftrace %s is unsupported; 0.14.0 or newer is required." % version)
    valid_opts = _validate_options(entry, options, require_ack=False)
    duration = int(valid_opts["seconds"])

    if entry.kind == "stacks":
        if entry.id == "off_cpu":
            if ver[:2] < (0, 17):
                resolution_margin = 160
            elif ver[:2] < (0, 20):
                resolution_margin = max(150, 20 + (duration * 9 + 4) // 5)
            elif ver[:2] < (0, 26):
                resolution_margin = 50
            else:
                resolution_margin = 55
        else:
            if ver[:2] < (0, 17):
                resolution_margin = 140
            elif ver[:2] < (0, 20):
                resolution_margin = max(95, 15 + (duration * 7 + 4) // 5)
            elif ver[:2] < (0, 26):
                resolution_margin = 45
            else:
                resolution_margin = 35
        return min(duration + resolution_margin, 600)

    if entry.id == "tcp_retransmits_drops":
        # Uses ksym() resolution for kfree_skb locations at exit.
        return min(duration + 20, 600)

    return min(duration + 15, 600)


def _lookup_os_thread_kind(comm: str) -> Optional[str]:
    """Map an OS thread comm (possibly with -<N> suffix or 15-char truncation) to kind."""
    clean = _clean_text(comm, 64)
    if not clean:
        return None
    if clean in OS_THREAD_KINDS:
        return OS_THREAD_KINDS[clean]
    base = _SEQ_SUFFIX_RE.sub("", clean)
    if base in OS_THREAD_KINDS:
        return OS_THREAD_KINDS[base]
    # Linux io_uring worker threads created inside mysqld/mariadbd appear as iou-wrk-<tid>.
    if clean.startswith("iou-wrk-"):
        return "InnoDB I/O"
    # Match 15-char TASK_COMM_LEN truncations such as wsrep_sst_joine*.
    for prefix, kind in OS_THREAD_KINDS.items():
        if len(clean) == 15 and prefix.startswith(clean):
            return kind
    return None


def _lookup_psi_thread_kind(name_or_info: Any) -> Optional[str]:
    """Map a Performance Schema thread record or NAME string to thread kind."""
    if isinstance(name_or_info, str):
        clean = _clean_text(name_or_info, 128)
        if clean in PSI_THREAD_KINDS:
            return PSI_THREAD_KINDS[clean]
        if clean in THREAD_KINDS:
            return clean
        if clean.startswith("thread/group_rpl/"):
            return "replication"
        if clean.startswith("thread/semisync/"):
            return "replication"
        if clean.startswith("thread/mysqlx/"):
            return "connection"
        return _lookup_os_thread_kind(clean)

    if isinstance(name_or_info, dict):
        lower = {str(k).lower(): v for k, v in name_or_info.items()}
        kind_val = lower.get("kind")
        if isinstance(kind_val, str) and kind_val in THREAD_KINDS:
            return kind_val
        name_val = lower.get("name")
        if isinstance(name_val, str):
            mapped = _lookup_psi_thread_kind(name_val)
            if mapped:
                return mapped
        type_val = lower.get("type")
        if isinstance(type_val, str) and type_val.upper() == "FOREGROUND":
            return "connection"
        if lower.get("processlist_user") or lower.get("processlist_id") is not None:
            return "connection"
    return None


def _index_threads(threads: Optional[Any]) -> Dict[str, Any]:
    """Normalize a threads map or list of Performance Schema rows by THREAD_OS_ID."""
    indexed: Dict[str, Any] = {}
    if threads is None:
        return indexed
    if isinstance(threads, dict):
        for tid_key, val in threads.items():
            key_str = str(tid_key).strip()
            if key_str:
                indexed[key_str] = val
        return indexed
    if isinstance(threads, (list, tuple)):
        for row in threads:
            if not isinstance(row, dict):
                continue
            lower = {str(k).lower(): v for k, v in row.items()}
            os_id = lower.get("thread_os_id")
            if os_id is not None:
                indexed[str(os_id).strip()] = row
    return indexed


def thread_kind(
    comm: Optional[str] = None,
    tid: Optional[Any] = None,
    threads: Optional[Any] = None,
) -> str:
    """Resolve an OS thread comm and optional TID/Performance Schema info to a thread kind."""
    if tid is not None and threads:
        tid_key = str(tid).strip()
        # A dict keyed by THREAD_OS_ID is looked up directly: parsers call
        # this once per stack or event, and rebuilding a 4096-row index on
        # every call made parsing quadratic. Lists are indexed per call.
        if isinstance(threads, dict):
            row = threads.get(tid_key)
            if row is None:
                if isinstance(tid, str):
                    try:
                        row = threads.get(int(tid_key))
                    except ValueError:
                        pass
                else:
                    row = threads.get(tid)
        else:
            row = _index_threads(threads).get(tid_key)
        if row is not None:
            psi_kind = _lookup_psi_thread_kind(row)
            if psi_kind:
                return psi_kind
    if comm:
        os_kind = _lookup_os_thread_kind(comm)
        if os_kind:
            return os_kind
        return "other"
    return "server"


def _classify_mysql_file(dir_name: str, file_name: str) -> str:
    """Classify a MySQL/MariaDB file path into redo log, binary log, doublewrite, data, etc."""
    d_low = _clean_text(dir_name, 256).lower()
    f_low = _clean_text(file_name, 256).lower()
    if not f_low and "/" in d_low:
        d_low, _, f_low = d_low.rpartition("/")
    if "/" in f_low:
        parent, _, leaf = f_low.rpartition("/")
        if parent:
            d_low = parent
        f_low = leaf

    if (
        d_low == "#innodb_redo"
        or f_low == "#innodb_redo"
        or f_low.startswith("#ib_redo")
        or f_low.startswith("ib_logfile")
    ):
        return "redo log"
    if "relay" in f_low:
        return "relay log"
    if (
        "binlog" in f_low
        or "-bin." in f_low
        or f_low.endswith("-bin")
        or f_low.startswith("mysql-bin")
        or f_low.startswith("mariadb-bin")
    ):
        return "binary log"
    if f_low.endswith(".dblwr") or "doublewrite" in f_low:
        return "doublewrite"
    if (
        "ibtmp" in f_low
        or d_low == "#innodb_temp"
        or f_low.startswith("#sql")
    ):
        return "temp"
    if (
        f_low.endswith(".ibd")
        or f_low.startswith("ibdata")
        or f_low.startswith("undo_")
        or d_low == "#innodb_undo"
        or f_low.endswith((".myd", ".myi", ".mad", ".mai", ".frm", ".sdi"))
    ):
        return "data"
    return "other"


def _get_ebpf_output() -> Any:
    """Return the ebpf_output module (tests patch this module attribute)."""
    return ebpf_output


def _parse_tid_comm_prefix(head: str) -> Tuple[Optional[int], str]:
    """Extract optional (tid, comm) from the prefix before a stack trace."""
    stripped = head.rstrip(",")
    if not stripped:
        return (None, "")
    m = _TID_COMM_RE.match(stripped)
    if m:
        return (int(m.group(1)), _clean_text(m.group(2), 64))
    parts = [p.strip() for p in stripped.split(",")]
    if len(parts) >= 2 and parts[0].isdigit():
        return (int(parts[0]), _clean_text(parts[1], 64))
    return (None, _clean_text(parts[0], 64))


def _split_stack_key(key_text: str) -> Tuple[Optional[int], str, str, str]:
    """Split a bpftrace map key into (tid, comm, ustack_text, kstack_text)."""
    if "\n" not in key_text:
        if key_text.endswith(",,"):
            tid, comm = _parse_tid_comm_prefix(key_text[:-2])
            return (tid, comm, "", "")
        m = _TID_COMM_RE.match(key_text.rstrip(","))
        if m:
            return (int(m.group(1)), _clean_text(m.group(2), 64), "", "")
        return (None, "", key_text, "")

    head, rest = key_text.split("\n", 1)
    if "\t" in head or head == "":
        # Key started directly with stack text (no tid/comm prefix).
        tid, comm = (None, "")
        stack_blob = key_text
        has_empty_ustack = False
    else:
        tid, comm = _parse_tid_comm_prefix(head)
        has_empty_ustack = head.endswith(",,")
        stack_blob = "\n" + rest

    if has_empty_ustack:
        return (tid, comm, "", stack_blob)

    if "\n,\n" in stack_blob:
        ustack_text, kstack_text = stack_blob.split("\n,\n", 1)
        return (tid, comm, ustack_text, "\n" + kstack_text)
    if stack_blob.endswith("\n,"):
        return (tid, comm, stack_blob[:-1], "")
    return (tid, comm, stack_blob, "")


def _format_early_stop_note(ratio: Optional[float], total: int) -> str:
    if total <= 0:
        return "No stack samples captured."
    if ratio is None:
        return "Could not tell whether stacks stop before the thread entry."
    if ratio <= 0.0:
        return "All samples reached a known thread entry."
    pct = ratio * 100.0
    if pct >= 1.0 and abs(pct - round(pct)) < 0.05:
        pct_text = "%d%%" % int(round(pct))
    else:
        pct_text = "%.1f%%" % pct
    return (
        "%s of samples stop before reaching the thread entry. Missing symbols, frame pointers, or the stack depth limit can cause this."
        % pct_text
    )


def _parse_stacks(
    entry: Entry,
    events: List[Dict[str, Any]],
    threads: Optional[Any],
    output_mod: Any,
) -> Dict[str, Any]:
    grouped: Dict[Tuple[str, Tuple[str, ...]], int] = {}
    total = 0

    for ev in events:
        if ev.get("type") != "map" or ev.get("name") != ("@samples" if entry.id == "cpu_profile" else "@offcpu"):
            continue
        data = ev.get("data")
        if not isinstance(data, dict):
            continue
        for key_text, raw_val in data.items():
            if not isinstance(key_text, str):
                continue
            try:
                if isinstance(raw_val, bool) or not isinstance(raw_val, (int, str)):
                    raise ValueError()
                count = int(raw_val)
            except (TypeError, ValueError):
                raise ValueError("bpftrace stack sample count must be an integer.")
            if count <= 0:
                continue
            tid, comm, ustack_text, kstack_text = _split_stack_key(key_text)
            frames: List[str] = []
            if ustack_text.strip():
                frames.extend(output_mod.stack_frames(ustack_text))
            if kstack_text.strip():
                frames.extend(output_mod.stack_frames(kstack_text))
            clean_frames = tuple(_clean_text(f, 256) for f in frames if _clean_text(f, 256))
            if not clean_frames:
                clean_frames = ("[unknown]",)
            kind = thread_kind(comm=comm, tid=tid, threads=threads)
            grouped[(kind, clean_frames)] = grouped.get((kind, clean_frames), 0) + count
            total += count

    sorted_items = sorted(grouped.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1]))
    all_stacks = [
        {"thread": kind, "count": count, "frames": list(frames)}
        for (kind, frames), count in sorted_items
    ]
    # None (unknown) without stacks or thread entries; never a guessed 0.
    raw_ratio = output_mod.early_stop_ratio(all_stacks, THREAD_ENTRIES) if all_stacks else None
    ratio = float(raw_ratio) if raw_ratio is not None else None
    truncated = len(all_stacks) > _MAX_STACK_ROWS
    stacks_out = all_stacks[:_MAX_STACK_ROWS]
    note = _format_early_stop_note(ratio, total)
    if any(frame.startswith("[ambiguous perf frame]") for stack in all_stacks for frame in stack["frames"]):
        note = ("Stack completeness is unknown: this recording has ambiguous address/symbol boundaries "
                "from bpftrace 0.26 perf output. Record again using address-free stacks.")
    elif any(frame == "[frame too long]" for stack in all_stacks for frame in stack["frames"]):
        note = "Stack completeness is unknown: an oversized stack frame was omitted."
    return {
        "kind": "stacks",
        "total": total,
        "truncated": truncated,
        "early_stop_ratio": round(ratio, 4) if ratio is not None else None,
        "early_stop_note": note,
        "stacks": stacks_out,
    }


def _merge_buckets(
    target: Dict[Tuple[Optional[int], Optional[int]], int],
    buckets: List[Dict[str, Any]],
) -> None:
    for bucket in buckets:
        if not isinstance(bucket, dict):
            continue
        low = bucket.get("min")
        high = bucket.get("max")
        try:
            cnt = int(bucket.get("count", 0))
        except (TypeError, ValueError):
            continue
        if cnt <= 0:
            continue
        key = (int(low) if low is not None else None, int(high) if high is not None else None)
        target[key] = target.get(key, 0) + cnt


def _buckets_dict_to_list(
    merged: Dict[Tuple[Optional[int], Optional[int]], int],
) -> List[Dict[str, Any]]:
    def _sort_key(item: Tuple[Tuple[Optional[int], Optional[int]], int]) -> Tuple[int, int]:
        mn, mx = item[0]
        return (
            mn if mn is not None else -1,
            mx if mx is not None else (1 << 62),
        )

    out: List[Dict[str, Any]] = []
    for (mn, mx), cnt in sorted(merged.items(), key=_sort_key):
        out.append({"min": mn, "max": mx, "count": cnt})
    return out


def _block_op_label(rwbs: str) -> str:
    clean = _clean_text(rwbs, 16).upper()
    if clean.startswith("R"):
        return "read"
    if clean.startswith("W"):
        return "write"
    if clean.startswith("D"):
        return "discard"
    if clean.startswith("F"):
        return "flush"
    return clean or "io"


def _histogram_series_label(entry_id: str, raw_key: str, threads: Optional[Any]) -> str:
    if entry_id == "fsync_by_file":
        if "," in raw_key:
            dir_name, file_name = raw_key.split(",", 1)
        else:
            dir_name, file_name = ("", raw_key)
        return _classify_mysql_file(dir_name, file_name)

    if entry_id == "run_queue_latency":
        if "," in raw_key:
            tid_part, comm = raw_key.split(",", 1)
            tid = int(tid_part) if tid_part.strip().isdigit() else None
        else:
            tid = None
            comm = raw_key
        return thread_kind(comm=comm, tid=tid, threads=threads)

    if entry_id == "block_io_latency":
        parts = raw_key.split(",", 4)
        if len(parts) == 5:
            major, minor, rwbs, tid_part, comm = parts
            tid = int(tid_part) if tid_part.strip().isdigit() else None
            kind = thread_kind(comm=comm, tid=tid, threads=threads)
            dev = "%s:%s" % (_clean_text(major, 8), _clean_text(minor, 8))
            op = _block_op_label(rwbs)
            return "%s %s (%s)" % (dev, op, kind)
        return _clean_text(raw_key, 128) or "block"

    return _clean_text(raw_key, 128) or "all"


def _parse_histogram(
    entry: Entry,
    events: List[Dict[str, Any]],
    threads: Optional[Any],
    output_mod: Any,
) -> Dict[str, Any]:
    grouped: Dict[str, Dict[Tuple[Optional[int], Optional[int]], int]] = {}

    for ev in events:
        if ev.get("type") != "hist":
            continue
        data = ev.get("data")
        if isinstance(data, list):
            bucket_map = grouped.setdefault("all", {})
            _merge_buckets(bucket_map, data)
        elif isinstance(data, dict):
            for raw_key, buckets in data.items():
                if not isinstance(buckets, list):
                    continue
                label = _histogram_series_label(entry.id, str(raw_key), threads)
                bucket_map = grouped.setdefault(label, {})
                _merge_buckets(bucket_map, buckets)

    series: List[Dict[str, Any]] = []
    for label, merged in grouped.items():
        bucket_list = _buckets_dict_to_list(merged)
        if not bucket_list:
            continue
        summary = dict(output_mod.histogram(bucket_list, "us"))
        summary["label"] = label
        series.append(summary)

    series.sort(key=lambda item: (-int(item.get("count", 0)), str(item.get("label", ""))))
    return {
        "kind": "histogram",
        "unit": "us",
        "series": series,
    }


def _is_x86_64_arch(arch: Optional[str]) -> bool:
    if not isinstance(arch, str):
        return False
    return arch.strip().lower() in ("x86_64", "amd64", "x64", "x86-64")


def _syscall_label(raw_id: str, arch: Optional[str] = None) -> str:
    try:
        num = int(raw_id)
    except (TypeError, ValueError):
        return _clean_text(raw_id, 64)
    if _is_x86_64_arch(arch):
        return _SYSCALL_NAMES_X86_64.get(num, "syscall %d" % num)
    return "syscall %d" % num


def _drop_reason_label(raw_reason: str) -> str:
    try:
        num = int(raw_reason)
    except (TypeError, ValueError):
        label = _clean_text(raw_reason, 64)
        if label.startswith("SKB_DROP_REASON_"):
            return label[len("SKB_DROP_REASON_") :]
        return label or "unavailable"
    return _SKB_DROP_REASONS.get(num, "reason_%d" % num)


def _parse_tcp_sessions_table(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    opens: Dict[Tuple[str, str], int] = {}
    closes: Dict[Tuple[str, str], int] = {}
    duration_ms: Dict[Tuple[str, str], int] = {}
    duration_count: Dict[Tuple[str, str], int] = {}

    for ev in events:
        if ev.get("type") != "map":
            continue
        name = ev.get("name")
        data = ev.get("data")
        if not isinstance(data, dict):
            continue
        for raw_key, raw_val in data.items():
            try:
                val = int(raw_val)
            except (TypeError, ValueError):
                continue
            parts = str(raw_key).split(",", 1)
            peer = _clean_text(parts[0], 128)
            direction = _clean_text(parts[1], 32) if len(parts) > 1 else "unknown"
            key = (peer, direction)
            if name == "@opens":
                opens[key] = opens.get(key, 0) + val
            elif name == "@closes":
                closes[key] = closes.get(key, 0) + val
            elif name == "@duration_ms":
                duration_ms[key] = duration_ms.get(key, 0) + val
            elif name == "@duration_count":
                duration_count[key] = duration_count.get(key, 0) + val

    all_keys = (
        set(opens.keys())
        | set(closes.keys())
        | set(duration_ms.keys())
        | set(duration_count.keys())
    )
    rows: List[Dict[str, Any]] = []
    for peer, direction in all_keys:
        op_n = opens.get((peer, direction), 0)
        cl_n = closes.get((peer, direction), 0)
        dur = duration_ms.get((peer, direction), 0)
        measured = duration_count.get((peer, direction), 0)
        avg_ms = round(dur / measured, 2) if measured > 0 else None
        rows.append(
            {
                "peer": peer,
                "direction": direction,
                "opens": op_n,
                "closes": cl_n,
                "avg_duration_ms": avg_ms,
            }
        )
    rows.sort(key=lambda r: (-(r["opens"] + r["closes"]), r["peer"], r["direction"]))
    return {
        "kind": "table",
        "columns": [
            {"key": "peer", "label": "Peer", "unit": ""},
            {"key": "direction", "label": "Direction", "unit": ""},
            {"key": "opens", "label": "Opens", "unit": "count"},
            {"key": "closes", "label": "Closes", "unit": "count"},
            {"key": "avg_duration_ms", "label": "Avg duration", "unit": "ms"},
        ],
        "rows": rows,
    }


def _parse_tcp_retransmits_table(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    retrans: Dict[Tuple[str, str], int] = {}
    drops: Dict[Tuple[str, str], int] = {}
    saw_reason = False

    for ev in events:
        if ev.get("type") != "map":
            continue
        name = ev.get("name")
        data = ev.get("data")
        if not isinstance(data, dict):
            continue
        for raw_key, raw_val in data.items():
            try:
                cnt = int(raw_val)
            except (TypeError, ValueError):
                continue
            parts = str(raw_key).split(",", 1)
            if name == "@retransmits":
                peer = _clean_text(parts[0], 128)
                port = _clean_text(parts[1], 16) if len(parts) > 1 else ""
                retrans[(peer, port)] = retrans.get((peer, port), 0) + cnt
            elif name == "@drops":
                if len(parts) > 1:
                    saw_reason = True
                    reason = _drop_reason_label(parts[0])
                    loc = _clean_text(parts[1], 128)
                else:
                    reason = _drop_reason_label("unavailable")
                    loc = _clean_text(parts[0], 128)
                drops[(loc, reason)] = drops.get((loc, reason), 0) + cnt

    rows: List[Dict[str, Any]] = []
    for (peer, port), cnt in retrans.items():
        rows.append(
            {
                "event": "retransmit",
                "peer": peer,
                "port": int(port) if port.isdigit() else port,
                "reason": "",
                "count": cnt,
            }
        )
    for (loc, reason), cnt in drops.items():
        rows.append(
            {
                "event": "drop",
                "peer": loc,
                "port": "",
                "reason": reason,
                "count": cnt,
            }
        )
    rows.sort(key=lambda r: (-int(r["count"]), r["event"], str(r["peer"])))
    return {
        "kind": "table",
        "notes": [] if saw_reason else [
            "Drop reason labels are unavailable; packet drops are grouped by kernel location."
        ],
        "columns": [
            {"key": "event", "label": "Event", "unit": ""},
            {"key": "peer", "label": "Peer / Location", "unit": ""},
            {"key": "port", "label": "Port", "unit": ""},
            {"key": "reason", "label": "Reason", "unit": ""},
            {"key": "count", "label": "Count", "unit": "count"},
        ],
        "rows": rows,
    }


def _parse_syscalls_table(
    events: List[Dict[str, Any]],
    threads: Optional[Any],
    arch: Optional[str] = None,
) -> Dict[str, Any]:
    calls: Dict[Tuple[str, str], int] = {}
    total_us: Dict[Tuple[str, str], int] = {}
    errors: Dict[Tuple[str, str], int] = {}

    for ev in events:
        if ev.get("type") != "map":
            continue
        name = ev.get("name")
        data = ev.get("data")
        if not isinstance(data, dict):
            continue
        for raw_key, raw_val in data.items():
            try:
                val = int(raw_val)
            except (TypeError, ValueError):
                continue
            parts = str(raw_key).split(",", 2)
            if len(parts) == 3 and parts[0].strip().isdigit():
                tid: Optional[int] = int(parts[0].strip())
                comm = parts[1]
                sc_name = _syscall_label(parts[2].strip(), arch=arch)
            elif len(parts) == 2:
                tid = None
                comm = parts[0]
                sc_name = _syscall_label(parts[1].strip(), arch=arch)
            else:
                tid = None
                comm = ""
                sc_name = _syscall_label(str(raw_key).strip(), arch=arch)
            kind = thread_kind(comm=comm, tid=tid, threads=threads)
            key = (kind, sc_name)
            if name == "@calls":
                calls[key] = calls.get(key, 0) + val
            elif name == "@total_us":
                total_us[key] = total_us.get(key, 0) + val
            elif name == "@errors":
                errors[key] = errors.get(key, 0) + val

    all_keys = set(calls.keys()) | set(total_us.keys()) | set(errors.keys())
    rows: List[Dict[str, Any]] = []
    for kind, sc_name in all_keys:
        c = calls.get((kind, sc_name), 0)
        us = total_us.get((kind, sc_name), 0)
        err = errors.get((kind, sc_name), 0)
        avg_us = round(us / c, 2) if c > 0 else 0.0
        rows.append(
            {
                "thread": kind,
                "syscall": sc_name,
                "calls": c,
                "total_ms": round(us / 1000.0, 3),
                "avg_us": avg_us,
                "errors": err,
            }
        )
    rows.sort(key=lambda r: (-float(r["total_ms"]), -int(r["calls"]), r["thread"], r["syscall"]))
    out: Dict[str, Any] = {
        "kind": "table",
        "columns": [
            {"key": "thread", "label": "Thread kind", "unit": ""},
            {"key": "syscall", "label": "Syscall", "unit": ""},
            {"key": "calls", "label": "Calls", "unit": "count"},
            {"key": "total_ms", "label": "Total time", "unit": "ms"},
            {"key": "avg_us", "label": "Avg latency", "unit": "us"},
            {"key": "errors", "label": "Errors", "unit": "count"},
        ],
        "rows": rows,
    }
    if not _is_x86_64_arch(arch):
        out["notes"] = ["Syscall names are shown only for x86_64."]
    return out


def _parse_table(
    entry: Entry,
    events: List[Dict[str, Any]],
    threads: Optional[Any],
    arch: Optional[str] = None,
) -> Dict[str, Any]:
    if entry.id == "tcp_sessions":
        return _parse_tcp_sessions_table(events)
    if entry.id == "tcp_retransmits_drops":
        return _parse_tcp_retransmits_table(events)
    return _parse_syscalls_table(events, threads, arch=arch)


def _parse_slow_fs_line(line: str, threads: Optional[Any]) -> Optional[Dict[str, Any]]:
    parts = line.split("\t", 6)
    if len(parts) < 7 or parts[0] != "fs":
        return None
    try:
        ms = int(parts[1])
        tid = int(parts[2])
        us = int(parts[5])
    except ValueError:
        return None
    comm = _clean_text(parts[3], 64)
    op = _clean_text(parts[4], 16)
    path_raw = _clean_text(parts[6], 256)
    dir_part, _, file_part = path_raw.rpartition("/")
    file_kind = _classify_mysql_file(dir_part, file_part)
    kind = thread_kind(comm=comm, tid=tid, threads=threads)
    return {
        "at_s": round(ms / 1000.0, 3),
        "fields": {
            "op": op,
            "duration_ms": round(us / 1000.0, 3),
            "duration_us": us,
            "file": path_raw,
            "file_kind": file_kind,
            "thread": kind,
            "comm": comm,
            "tid": tid,
        },
    }


def _parse_fault_oom_line(line: str, threads: Optional[Any]) -> Optional[Dict[str, Any]]:
    parts = line.split("\t")
    if parts[0] == "major_fault" and len(parts) >= 4:
        try:
            ms = int(parts[1])
            tid = int(parts[2])
        except ValueError:
            return None
        comm = _clean_text(parts[3], 64)
        kind = thread_kind(comm=comm, tid=tid, threads=threads)
        return {
            "at_s": round(ms / 1000.0, 3),
            "fields": {
                "event": "major_fault",
                "thread": kind,
                "comm": comm,
                "tid": tid,
            },
        }
    if parts[0] == "oom_unclassified" and len(parts) >= 2:
        try:
            ms = int(parts[1])
        except ValueError:
            return None
        return {"at_s": round(ms / 1000.0, 3),
                "fields": {"event": "oom_unclassified"}}
    if parts[0] == "oom_kill" and len(parts) >= 3:
        try:
            ms = int(parts[1])
            victim_pid = int(parts[2])
        except ValueError:
            return None
        return {
            "at_s": round(ms / 1000.0, 3),
            "fields": {
                "event": "oom_kill",
                "victim_pid": victim_pid,
            },
        }
    return None


def _parse_events(
    entry: Entry, events: List[Dict[str, Any]], threads: Optional[Any]
) -> Dict[str, Any]:
    parsed_events: List[Dict[str, Any]] = []
    dropped = 0
    saw_major_fault_printf = False
    fault_summary: List[Dict[str, Any]] = []

    for ev in events:
        ev_type = ev.get("type")
        if ev_type == "lost_events":
            data = ev.get("data")
            if isinstance(data, dict):
                try:
                    dropped += max(0, int(data.get("events", 0)))
                except (TypeError, ValueError):
                    pass
            elif isinstance(data, int):
                dropped += max(0, data)
        elif ev_type == "printf":
            raw = ev.get("data")
            if not isinstance(raw, str):
                continue
            for line in raw.splitlines():
                if not line:
                    continue
                if entry.id == "slow_fs_ops":
                    item = _parse_slow_fs_line(line, threads)
                else:
                    item = _parse_fault_oom_line(line, threads)
                    if item is not None and item["fields"].get("event") == "major_fault":
                        saw_major_fault_printf = True
                if item is not None:
                    parsed_events.append(item)

    # Map counts span the recording window and have no event timestamp.
    if entry.id == "page_faults_oom" and not saw_major_fault_printf:
        for ev in events:
            if ev.get("type") != "map" or ev.get("name") != "@major_faults":
                continue
            data = ev.get("data")
            if not isinstance(data, dict):
                continue
            for raw_key, raw_val in data.items():
                try:
                    cnt = int(raw_val)
                except (TypeError, ValueError):
                    continue
                if cnt <= 0:
                    continue
                parts = str(raw_key).split(",", 1)
                tid = int(parts[0]) if len(parts) == 2 and parts[0].strip().isdigit() else None
                comm = _clean_text(parts[1] if len(parts) == 2 else parts[0], 64)
                kind = thread_kind(comm=comm, tid=tid, threads=threads)
                fault_summary.append(
                    {
                            "event": "major_fault",
                            "thread": kind,
                            "comm": comm,
                            "tid": tid,
                            "count": cnt,
                    }
                )

    if len(parsed_events) > _MAX_EVENT_ROWS:
        dropped += len(parsed_events) - _MAX_EVENT_ROWS
        parsed_events = parsed_events[:_MAX_EVENT_ROWS]

    result = {"kind": "events", "events": parsed_events, "dropped": dropped}
    if entry.id == "page_faults_oom":
        result["fault_summary"] = fault_summary[:_MAX_EVENT_ROWS]
        result["dropped"] += max(0, len(fault_summary) - _MAX_EVENT_ROWS)
    return result


def _extract_error_message(event: Dict[str, Any]) -> str:
    data = event.get("data")
    if isinstance(data, dict):
        msg = data.get("msg")
        if not (isinstance(msg, str) and msg.strip()):
            msg = data.get("message")
        if not (isinstance(msg, str) and msg.strip()):
            msg = "" if set(data) <= {"msg", "message"} else str(data)
    else:
        msg = data
    return _clean_text(msg, 400)


def parse(
    entry_id: str,
    output_text: str,
    version: str,
    threads: Optional[Any] = None,
    arch: Optional[str] = None,
    hide: Iterable[str] = (),
) -> Dict[str, Any]:
    """Parse bpftrace -f json output for entry_id into a SPEC result dict."""
    entry = get_entry(entry_id)
    ver = parse_version(version)
    if ver[:2] < MIN_BPFTRACE_VERSION:
        return {
            "error": "bpftrace %s is unsupported; 0.14.0 or newer is required." % _clean_text(version, 32),
            "retryable": False,
        }

    output_mod = _get_ebpf_output()
    output_err_cls = getattr(output_mod, "EbpfOutputError", ValueError)

    try:
        if hide:
            events = output_mod.read_events(output_text, version, hide=hide)
        else:
            events = output_mod.read_events(output_text, version)
    except output_err_cls as exc:
        return {
            "error": _clean_text(str(exc), 400) or "Failed to parse bpftrace output.",
            "retryable": bool(getattr(exc, "retryable", False)),
        }
    except ValueError as exc:
        return {
            "error": _clean_text(str(exc), 400) or "Failed to parse bpftrace output.",
            "retryable": bool(getattr(exc, "retryable", False)),
        }

    if not isinstance(events, list):
        return {"error": "Unexpected bpftrace event stream.", "retryable": False}

    error_msgs: List[str] = []
    # Warnings are notes even for an empty recording. Explicit errors remain
    # errors even if some samples arrived; unknown stderr alone is a failure.
    text_msgs: List[str] = []
    warning_msgs: List[str] = []
    fatal_text = False
    has_data = False
    attached = False
    for ev in events:
        if not isinstance(ev, dict):
            continue
        ev_type = ev.get("type")
        if ev_type in ("stderr", "warning"):
            line = _clean_text(ev.get("data"), 400)
            if ev_type == "stderr":
                is_error = ev.get("severity") == "error" or bool(re.search(r"(?:^[ \t]*|: |[ \t])ERROR: ", line))
                if is_error and not fatal_text and line:
                    text_msgs.insert(0, line)
                elif line and len(text_msgs) < _MAX_TEXT_NOTES:
                    text_msgs.append(line)
                fatal_text = fatal_text or is_error
            elif line:
                # Counted sample-loss diagnostics must survive a flood of
                # compiler warning context lines.
                if ev.get("name") in ("stack", "files"):
                    warning_msgs.insert(0, line)
                elif len(warning_msgs) < _MAX_TEXT_NOTES:
                    warning_msgs.append(line)
            continue
        if ev_type == "error":
            msg = _extract_error_message(ev) or "bpftrace reported an error."
            error_msgs.append(msg)
        elif ev_type == "attached_probes":
            attached = True
        elif ev_type in ("map", "hist", "stats", "printf"):
            has_data = True

    if error_msgs and not has_data:
        return {"error": error_msgs[0], "retryable": False}
    if error_msgs:
        # A helper or runtime error after data arrived (a full map, a failed
        # read) drops some events but keeps what was recorded: say so.
        warning_msgs.insert(0, "bpftrace reported an error during the recording, so the result may be incomplete: "
                         + _clean_text(error_msgs[0], 300))
    if fatal_text or (text_msgs and not has_data and not attached):
        detail = " ".join(text_msgs[:3])
        return {"error": ("bpftrace stopped: " + detail) if detail else "bpftrace reported an error.", "retryable": False}

    try:
        result = None
        if entry.kind == "stacks":
            result = _parse_stacks(entry, events, threads, output_mod)
        elif entry.kind == "histogram":
            result = _parse_histogram(entry, events, threads, output_mod)
        elif entry.kind == "table":
            result = _parse_table(entry, events, threads, arch=arch)
        elif entry.kind == "events":
            result = _parse_events(entry, events, threads)
        if result is not None:
            if warning_msgs or text_msgs:
                result["notes"] = (list(result.get("notes", [])) + warning_msgs + text_msgs)[:_MAX_TEXT_NOTES]
            return result
    except output_err_cls as exc:
        return {
            "error": _clean_text(str(exc), 400) or "Failed to parse bpftrace output.",
            "retryable": bool(getattr(exc, "retryable", False)),
        }
    except ValueError as exc:
        return {
            "error": _clean_text(str(exc), 400) or "Failed to parse bpftrace output.",
            "retryable": bool(getattr(exc, "retryable", False)),
        }

    return {"error": "Unsupported recording kind: %s." % entry.kind, "retryable": False}
