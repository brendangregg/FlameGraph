# eBPF parser fixtures

Versioned directories (`0.14.0`, `0.17.0`, `0.20.2`, `0.26.0`) hold synthetic per-event JSON fixtures, and `live/<version>/` holds one `<entry>-<vm>.json` header plus raw output per entry and VM pair.

- `deb12-offcpu-rerun.txt.gz`: LIVE2 `off_cpu` rerun on `deb12-ps84` (bpftrace 0.17.0, Percona Server 8.4.13-13, kernel 6.1.0-59-amd64, exit 0) stored here because `live/0.17.0/` accepts only one capture per entry/VM header and `live/0.17.0/off_cpu-deb12-ps84.txt` remains a truncated known error; contains 842 `ERROR: failed to look up stack id N (pid P): -E` diagnostics interrupting `@offcpu` JSON.
