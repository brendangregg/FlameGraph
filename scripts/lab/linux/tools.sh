#!/usr/bin/env bash
# scripts/lab/linux/tools.sh
#
# Diagnostic tools every lab guest gets: bpftrace, sysbench, perf (linux-tools
# or linux-perf or perf, whichever the distribution packages), jq and python3.
# jq and python3 are required; the others are installed when the distribution
# packages them and skipped with a warning otherwise. Rerun safe.
#
# Usage: tools.sh
set -euo pipefail

# shellcheck source=lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

detect_os
ensure_prereqs
pkg_update

case "$PKG" in
  apt)
    pkg_install jq python3 >&2
    pkg_try bpftrace sysbench
    case "$OS_ID" in
      ubuntu)
        pkg_install "linux-tools-$(uname -r)" >&2 2>/dev/null || pkg_try linux-tools-generic ;;
      *) pkg_try linux-perf ;;
    esac
    ;;
  dnf)
    case "$OS_ID" in
      rocky|almalinux|rhel|centos)
        # sysbench lives in EPEL, which needs the CRB repository.
        pkg_install epel-release dnf-plugins-core >&2
        $SUDO dnf config-manager --set-enabled crb > /dev/null 2>&1 || log "warning: could not enable crb"
        ;;
    esac
    pkg_install jq python3 >&2
    pkg_try bpftrace sysbench perf
    ;;
esac

for t in bpftrace sysbench perf jq python3; do
  if command -v "$t" > /dev/null 2>&1; then log "tool ready: $t"; else log "tool missing: $t"; fi
done
