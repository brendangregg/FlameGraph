# Linux lab guest provisioning

Host-agnostic scripts that turn a fresh cloud-image VM into a myflames test host: a database host, a desktop host or a runner. They run inside the guest, over SSH, as a sudo user. They do not create VMs: the hypervisor side (VirtualBox, libvirt, a cloud) lives outside this repository.

Supported guests (x86_64): Ubuntu 24.04 and 22.04, Debian 12, Rocky 9, Fedora (current). `provision.sh` reads `/etc/os-release` and uses apt or dnf.

## Files

| File | Purpose |
|---|---|
| `images.lock.json` | Pinned cloud images (url, format, vendor checksum, kernel note) |
| `cloud-init/user-data.tmpl` | NoCloud user-data: user `lab`, key-only SSH, no updates at first boot |
| `provision.sh` | Entry point, by role |
| `accounts.sh` | `ops`, `nosudo` (and `tester` for the desktop role) |
| `tools.sh` | bpftrace, sysbench, perf, jq, python3 |
| `engines/{mysql,percona,mariadb}.sh` | Database install and lab configuration |
| `scenarios/ebpf-probe.sh` | eBPF Phase 0 capability and visibility report |
| `scenarios/linux-app.sh` | Desktop app package: install, sandbox, smoke, remove |
| `lib.sh`, `engines/common.sh` | Shared helpers (not run directly) |

## Boot a guest

1. Pick an image from `images.lock.json`, download `url` and check it against `sha256` (or `sha512` for Debian) or the file at `checksum_url`.
2. Render `cloud-init/user-data.tmpl`: replace `@@HOSTNAME@@` and `@@SSH_PUBKEY@@` (one public key line). Add a `meta-data` file with `instance-id` and `local-hostname`, and attach both as a NoCloud seed (an ISO labelled `cidata`).
3. Boot. Networking is DHCP. SSH in as `lab` with the key; password logins are off.

## Provision

Copy this folder to the guest (for example `scp -r scripts/lab/linux lab@GUEST:`), then run as `lab`:

```bash
# Database host (the password files hold one line each, characters A-Za-z0-9 _ . @ % + = : , / -)
./provision.sh --role db --engine mysql   --version 8.4  --root-password-file ~/root.pw --monitor-password-file ~/monitor.pw
./provision.sh --role db --engine mysql   --version distro ...      # Ubuntu mysql-server, Rocky mysql-server, Fedora community-mysql-server
./provision.sh --role db --engine percona --version 8.4  ...
./provision.sh --role db --engine mariadb --version 11.4 [--pfs on] ...

./provision.sh --role desktop      # then reboot
./provision.sh --role runner
```

Every run is rerun safe. For `--role db` the last stdout line is `UNIT=<systemd unit>` (`mysql`, `mysqld` or `mariadb`); progress messages go to stderr. Passwords are read from files only and never printed.

### Roles

- **db**: tools, one engine, then accounts. The engine gets `bind-address=0.0.0.0`, `innodb_buffer_pool_size=256M`, `performance_schema=ON` (MySQL and Percona; MariaDB keeps its default OFF unless `--pfs on`), a root password from `--root-password-file`, and a `monitor` user (`'%'` and `localhost`) with `PROCESS` on `*.*` and `SELECT` on `performance_schema.*`. Port 3306 is opened in firewalld when it runs. After the restart the script checks that the config drop-in took effect.
- **desktop**: tools, a desktop with a display manager and auto-login for `tester`, then accounts including `tester`. Ubuntu: `ubuntu-desktop-minimal` (GDM) plus zenity, libsecret-tools, gnome-keyring. Debian: `gnome-core` plus the same extras. Rocky: the "Server with GUI" group (GDM), zenity, libsecret, gnome-keyring. Fedora: `plasma-desktop` with SDDM, kdialog, kwallet and libsecret. Every desktop also gets the distribution's `nodejs` (Ubuntu 24.04 ships 18.19; on Rocky 9 the `nodejs:20` module stream is enabled first) so `scenarios/linux-app.sh` can run the desktop smoke. Auto-login does not unlock the keyring: a test that stores secrets must create or unlock the keyring itself.
- **runner**: tools, git, python3 (and python3-venv on apt), nodejs and npm where packaged, and Xvfb.

## eBPF Phase 0 probe

On a provisioned **db** guest, as `lab`, run the scenario after copying the Linux lab folder:

```bash
./scenarios/ebpf-probe.sh > ebpf-probe.json
```

The script writes one JSON document to stdout and progress to stderr. It completes in under three minutes. Each probe is bounded and failures are recorded under `errors`, so unavailable kernel features remain reportable data. It tests the current host, bpftrace output and probe support, kernel security settings, tracepoints and `vfs_fsync_range`/`vfs_read` hooks, the `ops` sudo relay and `nosudo` access, the running database, and `/proc`/cgroup visibility.

The `frame_pointers` section prepares a disposable `lab_probe` schema with sysbench, runs `oltp_read_only` for 15 seconds while sampling the server for 10 seconds, then drops the schema. The sample ends itself with `interval:s:10 { exit(); }` because on Ubuntu 22.04 (sudo 1.9.9) the SIGINT that `timeout` sends never reached bpftrace through sudo, so a signal-ended bpftrace 0.14 never printed its map. bpftrace prints the map, and resolves every user address, only when it exits; on the stripped server binaries and one vCPU that took 35 s to about 120 s (bpftrace 0.17 and 0.14), so the outer `timeout` allows `LAB_BPF_GRACE` seconds (default 240) after the 10 seconds before SIGKILL. `LAB_BPF_GRACE` takes whole seconds (1 to 4 digits); any other value falls back to 240. A killed or empty sample is reported in `errors.frame_pointers.sample` with the seconds spent and the start of bpftrace's output. bpftrace 0.20.2 (Ubuntu 24.04) fails about one run in seven with `failed to look up stack id -17` (-17 is EEXIST, most likely a stack-map hash collision); rerun the scenario in that case. The outermost frame of a sampled stack is an address inside libc's code, most likely the unexported thread entry of `clone3`, so `share_outermost_unresolved_address` is close to 1.0 on bpftrace 0.14 to 0.20.2 (0.26 resolves it) and `share_outermost_mysqld_mariadbd_symbol` is 0; that is real, not a parser error. If the exact `lab_probe` line is returned by the schema query, it is left untouched and the sample is skipped. Database query results used by the script, including the schema name, version, socket path and service PID, are read from stdout so client notices on stderr cannot be mistaken for data. The script first tries the root password from `~/.lab-secrets/root.pw`; the file must have mode `0600`. If that login fails or the file is unavailable, it tries socket authentication as OS root with passwordless sudo. `db.login` is `password`, `sudo_socket`, or `null` if neither login works. The selected login is used for database queries and cleanup, including the exit trap.

After creating `lab_probe`, the script creates `'lab_probe_sb'@'localhost'` with a random 24-character password containing lower-case, upper-case, numeric and special characters, then grants it access to the temporary schema. The password is passed directly to sysbench with the selected server socket and is never written to progress or error output. Both the account and schema are dropped by the same cleanup path, including the exit trap. `frame_pointers.sysbench_user` is true only when the temporary account was created and successfully dropped. The root option file and sysbench logs are temporary and removed when the script exits.

`bpftrace.stdin_program` and `bpftrace.json_output` use an interval-triggered stdin program, while `bpftrace.begin_probe` separately reports whether a `BEGIN` probe runs; its failure is recorded as `errors.bpftrace.begin_probe`. `sudo_relay.ended_by` is `program` when the 30-second interval ends the relay, `sigint` when the relay ends after timeout's interrupt, or `kill` when it requires SIGKILL (exit code 137). The relay also reports its exit code and elapsed seconds, including long or forced shutdowns.

Each function probe (`probes.vfs_fsync_range` and `probes.vfs_read`) includes `listed_as`, the exact matched spelling such as `kfunc:vmlinux:vfs_read` or `fentry:vfs_read`, or `null` when unavailable. `listing_command` records the narrow command that found it, and `commands_tried` records the `kfunc:*NAME` lookup followed by the `fentry:*NAME` lookup when needed.

The JSON fields are `host`, `bpftrace`, `kernel_security`, `probes`, `sudo_relay`, `db`, `frame_pointers`, `non_root`, and `errors`. `frame_pointers` contains only sample counts, distinct stack count, median stack depth, early-stop share, the two outermost-frame shares and `sysbench_user`; it does not include stack contents.

### Engines

| Engine | Versions | Source and key check |
|---|---|---|
| mysql | 8.0, 8.4, 9.x, `distro` | `repo.mysql.com` APT or YUM repository; key fingerprint `BCA4 3417 C3B4 85DD 128E C6D4 B7B3 B788 A8D3 785C` is checked before use |
| percona | 8.0, 8.4, 9.x | `percona-release` over HTTPS, then `percona-release setup ps-80`, `ps-84-lts` or `ps-9x-innovation` |
| mariadb | 10.11, 11.4, 11.8 | `deb.mariadb.org` or `rpm.mariadb.org`; key fingerprint `177F 4010 FE56 CA33 3630 0305 F165 6F24 C74C D1D8` is checked before use |

Fedora is newer than the vendor repositories at times: the scripts use the newest Fedora path the vendor serves (the running release, then 44, then 43).

## Desktop app scenario

On a provisioned **desktop** guest, with `tester` logged in to its graphical session (GNOME on Wayland under GDM, or KDE Plasma on Wayland under SDDM; X display `:0` only when there is no Wayland socket), copy one package and `apps/desktop` (at least `scripts/smoke.cjs`, `scripts/smoke-output.cjs`, `backend.cjs` and `mysql-client.lock.json`) to the guest, then run as `lab`:

```bash
LINUX_APP_PACKAGE=~/myflames-X.Y.Z-linux-x64.deb LINUX_APP_SMOKE=~/desktop ./scenarios/linux-app.sh > linux-app.json
```

`LINUX_APP_PACKAGE` is a `.deb`, `.rpm` or `.AppImage`. The script writes one JSON document to stdout and progress to stderr; exit 0 when every required check passed, 1 when one failed, 2 when it could not run (missing input, no passwordless sudo, no `tester` session, no `node` for a deb or rpm). App processes run as `tester` inside the session (`sudo -u tester env -i ...` with `XDG_RUNTIME_DIR`, `WAYLAND_DISPLAY` and the session bus).

Steps: `package` (kind, file, size, sha256); `install` (`apt-get install -y ./file.deb` or `dnf install -y ./file.rpm`: exit code, version, `/opt/myflames`, `chrome-sandbox` owner, mode and the mode electron-builder's after-install script should have chosen, desktop entry and its `Exec` line, and on Ubuntu the AppArmor profile file and whether `aa-status` lists it; an AppImage is copied to `/home/tester/Applications/myflames.AppImage`, mode 0755, owned by `tester`); `refusal` (AppImage on Ubuntu only: the first start must exit 1 within 20 s naming the Chromium sandbox; a zenity dialog is closed so AppRun prints the text; the offered `sudo tee /etc/apparmor.d/NAME <<'PROFILE'` block and `sudo apparmor_parser -r` line are checked for that exact shape and applied); `smoke` (`node smoke.cjs /opt/myflames`, or the AppImage itself with `--smoke` and the same environment and success criteria smoke.cjs uses for a packaged app, including the bundled mysql client run from `--appimage-mount`; the last 20 output lines, URLs hidden, on failure); `sandbox` (the app started without `--smoke` for up to 30 s, then SIGTERM: per renderer `Seccomp` and whether its user and pid namespaces differ from the browser process, and any app process with `--no-sandbox`); `remove` (`apt-get remove -y` or `dnf remove -y`: `/opt/myflames`, the desktop entry and the Ubuntu profile gone; for an AppImage the file and the profile the scenario applied are removed so the snapshot stays reusable).

Required checks (`checks`, failures listed in `failed`): install ok; `chrome-sandbox` root-owned with the mode after-install chooses (4755 only where `unshare --user` fails as root, 0755 otherwise) for deb and rpm; no `--no-sandbox` in the desktop entry; on Ubuntu the deb's AppArmor profile installed and loaded; on Ubuntu the AppImage refused, offered and applied the profile, then passed the smoke; smoke pass; at least one renderer, every renderer `Seccomp: 2`; no app process with `--no-sandbox`; removal clean.

## Accounts

| Account | SSH | sudo |
|---|---|---|
| `lab` | key only | `ALL` without a password (cloud-init) |
| `ops` | key only, the `lab` key | without a password for `systemctl restart`, `start`, `stop` and `start --no-block` of the database unit, and for the `bpftrace` binary (the path `command -v bpftrace` prints) |
| `nosudo` | key only, the `lab` key | none |
| `tester` | key only, the `lab` key (desktop role) | none |

The rules live in `/etc/sudoers.d/ops` and are checked with `visudo` before they are installed. `bpftrace` can run arbitrary commands, so `ops` is effectively root on a host that has it: this is a lab-only setup, never use these accounts or this sudoers file on a shared or production machine. Password logins are off for every account (`/etc/ssh/sshd_config.d/10-lab.conf`).

## Verified and not verified

The scripts were syntax-checked (`bash -n`) and linted (`shellcheck`) and the lock file parses as JSON. They were not run on a guest yet; the repository URLs, key fingerprints and image checksums were read from the vendor sites on 2026-12-18. First runs on each distribution are expected to need small fixes, in particular the MySQL and Percona root login on a fresh install (socket or temporary password) and the Fedora desktop package names.
