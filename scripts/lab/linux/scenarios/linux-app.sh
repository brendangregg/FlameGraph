#!/usr/bin/env bash
# linux-app: install, sandbox, smoke and remove one myflames Linux package.
#
# Runs inside a provisioned desktop guest as user lab (passwordless sudo), with
# the test user tester logged in to a graphical session by auto-login. Writes
# ONE JSON document to stdout and progress to stderr. Exit 0 when it ran and
# every required check passed, 1 when a required check failed, 2 when the test
# itself cannot run. Never prints a password (it reads none).
#
# Inputs (environment):
#   LINUX_APP_PACKAGE=/path/myflames-X.Y.Z-linux-x64.{deb,rpm,AppImage}
#   LINUX_APP_SMOKE=/path/to/apps/desktop  (scripts/smoke.cjs, scripts/smoke-output.cjs,
#                                           backend.cjs, mysql-client.lock.json)
#
# Steps: package, install, sandbox refusal (AppImage on Ubuntu), smoke, renderer
# sandbox evidence, remove. Removal runs even when an earlier step failed, so
# the guest snapshot stays reusable. The only text taken from the app and run
# is the AppArmor profile the AppImage prints on Ubuntu, after a strict check of
# its shape (one `sudo tee /etc/apparmor.d/NAME <<'PROFILE'` block and the
# matching `sudo apparmor_parser -r` line); nothing is passed to eval.
#
# Output files of sudo commands live in a lab-owned work folder on purpose:
# the redirects run as lab.
# shellcheck disable=SC2024
set -euo pipefail

say() { printf '[linux-app] %s\n' "$*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }
cant() { say "cannot run: $*"; exit 2; }

have python3 || cant "python3 is missing"
sudo -n true 2>/dev/null || cant "user $(id -un) has no passwordless sudo"

PKG_FILE="${LINUX_APP_PACKAGE:-}"
SMOKE_DIR="${LINUX_APP_SMOKE:-}"
[ -n "$PKG_FILE" ] && [ -f "$PKG_FILE" ] || cant "LINUX_APP_PACKAGE must name a .deb, .rpm or .AppImage file"
[ -n "$SMOKE_DIR" ] && [ -d "$SMOKE_DIR" ] || cant "LINUX_APP_SMOKE must name a copy of apps/desktop"
for f in scripts/smoke.cjs scripts/smoke-output.cjs backend.cjs mysql-client.lock.json; do
  [ -f "$SMOKE_DIR/$f" ] || cant "LINUX_APP_SMOKE has no $f"
done
PKG_FILE="$(readlink -f "$PKG_FILE")"
case "$PKG_FILE" in
  *.deb) KIND=deb ;;
  *.rpm) KIND=rpm ;;
  *.AppImage) KIND=appimage ;;
  *) cant "unknown package type: ${PKG_FILE##*/}" ;;
esac

# shellcheck source=/dev/null
OS_ID="$( . /etc/os-release; printf '%s' "${ID:-}")"
# shellcheck source=/dev/null
OS_VERSION="$( . /etc/os-release; printf '%s' "${VERSION_ID:-}")"
case "$KIND" in
  deb) have apt-get || cant "a .deb needs apt-get" ;;
  rpm) have dnf || cant "a .rpm needs dnf" ;;
esac

TESTER_UID="$(id -u tester 2>/dev/null)" || cant "user tester does not exist (provision with --role desktop)"
TESTER_HOME="$(getent passwd tester | cut -d: -f6)"
RUNTIME_DIR="/run/user/$TESTER_UID"
DISPLAY_VARS=()
if sudo test -S "$RUNTIME_DIR/wayland-0"; then
  DISPLAY_VARS=(WAYLAND_DISPLAY=wayland-0)
  SESSION_DISPLAY=wayland-0
elif [ -S /tmp/.X11-unix/X0 ]; then
  DISPLAY_VARS=(DISPLAY=:0)
  SESSION_DISPLAY=:0
else
  cant "tester has no graphical session (no $RUNTIME_DIR/wayland-0 and no X display :0)"
fi
sudo test -S "$RUNTIME_DIR/bus" || cant "tester has no session bus at $RUNTIME_DIR/bus"
# No DRM device means the compositor has no output and Chromium waits for one
# forever (desk-fed with VBoxSVGA: Fedora kernels ship no vboxvideo).
compgen -G '/dev/dri/card*' >/dev/null || cant "no DRM device (/dev/dri/card*): wrong graphics controller for this guest kernel"
# A desktop launch inherits the session's variables (XDG_SESSION_TYPE, DISPLAY
# and XAUTHORITY for Xwayland, ...); Electron picks Wayland or X11 from them.
# Copy an allowlisted set from tester's systemd user manager, which GNOME and
# Plasma fill for their clients (a compositor's own environment does not name
# the socket it serves: Fedora KDE serves wayland-1).
SESSION_ENV="$(sudo -n -u tester env -i XDG_RUNTIME_DIR="$RUNTIME_DIR" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=$RUNTIME_DIR/bus" systemctl --user show-environment 2>/dev/null \
  | python3 -c 'import re, sys
keep = ("XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP", "DESKTOP_SESSION",
        "WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "XDG_DATA_DIRS")
found = {}
for line in sys.stdin:
    key, sep, value = line.rstrip("\n").partition("=")
    if sep and key in keep and re.fullmatch(r"[A-Za-z0-9_.:/@,+-]{1,512}", value):
        found[key] = value
if found.get("XDG_SESSION_TYPE"):
    for key in keep:
        if key in found:
            print("%s=%s" % (key, found[key]))')" || SESSION_ENV=""
if [ -n "$SESSION_ENV" ]; then
  DISPLAY_VARS=()
  while IFS= read -r line; do [ -n "$line" ] && DISPLAY_VARS+=("$line"); done <<<"$SESSION_ENV"
  say "session environment: $(printf '%s ' "${DISPLAY_VARS[@]%%=*}")"
fi
SMOKE_VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$SMOKE_DIR/mysql-client.lock.json")" \
  || cant "mysql-client.lock.json has no version"
if [ "$KIND" != appimage ]; then have node || cant "node is missing (provision.sh --role desktop installs nodejs)"; fi

APP_PATH=""        # what step 5 starts: /opt/myflames/myflames or the AppImage
APPIMAGE_DEST="$TESTER_HOME/Applications/myflames.AppImage"
PROFILE_PATH=""    # AppArmor profile the scenario installed for the AppImage
DATA=""
PACKAGE_INSTALL_ATTEMPTED=false
APPIMAGE_CREATED=false
PROFILE_CREATED=false
REMOVE_COMPLETED=false

# Refuse existing installations: removal must only touch this run's files.
if [ "$KIND" = appimage ]; then
  if sudo test -e "$APPIMAGE_DEST" || sudo test -L "$APPIMAGE_DEST"; then
    cant "AppImage destination already exists: $APPIMAGE_DEST"
  fi
else
  if { [ "$KIND" = deb ] && dpkg-query -W myflames >/dev/null 2>&1; } \
     || { [ "$KIND" = rpm ] && rpm -q myflames >/dev/null 2>&1; }; then
    cant "myflames package already exists"
  fi
  for path in /opt/myflames /usr/share/applications/myflames.desktop /etc/apparmor.d/myflames; do
    if sudo test -e "$path" || sudo test -L "$path"; then
      cant "installation path already exists: $path"
    fi
  done
fi

WORK="$(mktemp -d /tmp/myflames-linux-app.XXXXXX)"
chmod 0755 "$WORK"
RES="$WORK/results.jsonl"
: > "$RES"

# put KEY TYPE VALUE: one result, KEY dotted (install.exit_code), TYPE s|i|b|file.
put() {
  python3 - "$1" "$2" "$3" >> "$RES" <<'PY'
import json, re, sys
key, kind, value = sys.argv[1:4]
if kind == 'i':
    value = int(value) if re.fullmatch(r'-?[0-9]+', value) else None
elif kind == 'b':
    value = value == 'true'
elif kind == 'file':
    # Last 20 lines of an output file, URLs hidden as smoke.cjs does.
    try:
        with open(value, encoding='utf-8', errors='replace') as handle:
            lines = handle.read().splitlines()[-20:]
    except OSError:
        lines = []
    value = [re.sub(r'https?://\S+', '[private URL]', line) for line in lines]
print(json.dumps([key, value]))
PY
}

# The scan reads /proc of tester's processes through sudo (namespaces and the
# exe link need it). Modes: list (JSON array) and kill SIGNAL.
cat > "$WORK/procscan.py" <<'PY'
import json, os, signal, sys
uid = int(sys.argv[1]); mode = sys.argv[2]; appimage = sys.argv[3]
def read(path, binary=False):
    try:
        with open(path, 'rb') as handle:
            data = handle.read()
        return data if binary else data.decode('utf-8', 'replace')
    except OSError:
        return None
def link(path):
    try:
        return os.readlink(path)
    except OSError:
        return None
def app_path(value):
    return bool(value) and (value.startswith('/opt/myflames/') or '/.mount_myfl' in value or value == appimage)
procs = []
for entry in os.listdir('/proc'):
    if not entry.isdigit():
        continue
    pid = int(entry)
    try:
        if os.stat('/proc/%d' % pid).st_uid != uid:
            continue
    except OSError:
        continue
    raw = read('/proc/%d/cmdline' % pid, True)
    if not raw:
        continue
    argv = [part.decode('utf-8', 'replace') for part in raw.split(b'\0') if part]
    if not argv:
        continue
    # Chromium rewrites a child's process title into one space-separated string
    # (no NULs), so --type= and any sandbox switch are found only after a split.
    if len(argv) == 1 and ' ' in argv[0]:
        argv = argv[0].split()
    exe = link('/proc/%d/exe' % pid) or ''
    if exe.endswith(' (deleted)'):
        exe = exe[:-10]
    if not (app_path(exe) or app_path(argv[0])):
        continue
    status = read('/proc/%d/status' % pid) or ''
    fields = dict(line.split(':', 1) for line in status.splitlines() if ':' in line)
    kind = None
    for arg in argv[1:]:
        if arg.startswith('--type='):
            kind = arg[7:]
    procs.append({'pid': pid, 'ppid': int(fields.get('PPid', '0').strip() or 0), 'argv0': argv[0], 'exe': exe,
                  'main_executable': os.path.basename(exe) == 'myflames' or os.path.basename(argv[0]) == 'myflames',
                  'type': kind, 'seccomp': fields.get('Seccomp', '').strip() or None,
                  'ns_user': link('/proc/%d/ns/user' % pid), 'ns_pid': link('/proc/%d/ns/pid' % pid),
                  'no_sandbox': any(arg == '--no-sandbox' or arg.startswith('--no-sandbox=') for arg in argv)})
if mode == 'list':
    json.dump(procs, sys.stdout)
else:
    number = getattr(signal, 'SIG' + sys.argv[4])
    only_browser = len(sys.argv) > 5 and sys.argv[5] == 'browser'
    for proc in procs:
        if only_browser and not (proc['main_executable'] and proc['type'] is None):
            continue
        try:
            os.kill(proc['pid'], number)
        except OSError:
            pass
PY
app_procs() { sudo python3 "$WORK/procscan.py" "$TESTER_UID" list "$APPIMAGE_DEST"; }
kill_app() { sudo python3 "$WORK/procscan.py" "$TESTER_UID" kill "$APPIMAGE_DEST" "$@" || true; }

# run_session [VAR=value...] -- COMMAND...: as tester inside the graphical session.
run_session() {
  local extra=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do extra+=("$1"); shift; done
  shift
  sudo -n -u tester env -i HOME="$TESTER_HOME" USER=tester LOGNAME=tester LANG="${LANG:-C.UTF-8}" \
    PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR="$RUNTIME_DIR" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=$RUNTIME_DIR/bus" "${DISPLAY_VARS[@]}" \
    ${extra[@]+"${extra[@]}"} "$@"
}

# alive PID: the process (a root-owned sudo) still exists.
alive() { [ -d "/proc/$1" ] && ! grep -q '^State:[[:space:]]*Z' "/proc/$1/status" 2>/dev/null; }

# AppRun shows its sandbox refusal in a zenity dialog when it can; closing the
# dialog makes AppRun print the same text to stderr, where it is read.
DIALOG_PATTERN='zenity --error --no-markup --title=myflames'
close_dialog() {
  pgrep -u tester -f "$DIALOG_PATTERN" >/dev/null 2>&1 || return 1
  sleep 2
  sudo pkill -u tester -f "$DIALOG_PATTERN" >/dev/null 2>&1 || true
}

# wait_app PID LIMIT: wait for an app started in the background, closing a
# refusal dialog and stopping everything after LIMIT seconds. Sets WAIT_CODE,
# WAIT_SECONDS, WAIT_DIALOG and WAIT_TIMED_OUT.
wait_app() {
  local pid="$1" limit="$2" start=$SECONDS
  WAIT_DIALOG=false WAIT_TIMED_OUT=false
  while alive "$pid"; do
    if [ $((SECONDS - start)) -ge "$limit" ]; then
      WAIT_TIMED_OUT=true
      kill_app KILL
      sudo pkill -KILL -u tester -f "$DIALOG_PATTERN" >/dev/null 2>&1 || true
      sudo pkill -KILL -u tester -f "$WORK/" >/dev/null 2>&1 || true
      break
    fi
    if close_dialog; then WAIT_DIALOG=true; fi
    sleep 0.5
  done
  set +e; wait "$pid"; WAIT_CODE=$?; set -e
  WAIT_SECONDS=$((SECONDS - start))
}

cleanup() {
  local status=$?
  kill_app KILL || true
  pkill -P $$ >/dev/null 2>&1 || true
  if [ "$REMOVE_COMPLETED" != true ]; then
    if [ "$PACKAGE_INSTALL_ATTEMPTED" = true ]; then
      if [ "$KIND" = deb ]; then
        sudo env DEBIAN_FRONTEND=noninteractive apt-get remove -y myflames > "$WORK/remove.out" 2>&1 || true
      else
        sudo dnf remove -y myflames > "$WORK/remove.out" 2>&1 || true
      fi
    fi
    if [ "$APPIMAGE_CREATED" = true ]; then
      sudo rm -f "$APPIMAGE_DEST" 2>/dev/null || true
    fi
    if [ "$PROFILE_CREATED" = true ]; then
      sudo apparmor_parser -R "$PROFILE_PATH" >/dev/null 2>&1 || true
      sudo rm -f "$PROFILE_PATH" 2>/dev/null || true
    fi
  fi
  if [ -n "$DATA" ]; then sudo rm -rf "$DATA" 2>/dev/null || true; fi
  sudo rm -rf "$WORK" 2>/dev/null || true
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

put os.id s "$OS_ID"
put os.version s "$OS_VERSION"
put os.kernel s "$(uname -r)"
put os.userns_restricted s "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || true)"
put session.display s "$SESSION_DISPLAY"
put session.uid i "$TESTER_UID"

# 1. package --------------------------------------------------------------------
say "package: $KIND ${PKG_FILE##*/}"
put package.kind s "$KIND"
put package.file s "${PKG_FILE##*/}"
put package.size i "$(stat -c %s "$PKG_FILE")"
put package.sha256 s "$(sha256sum "$PKG_FILE" | cut -d' ' -f1)"

# 2. install --------------------------------------------------------------------
INSTALL_OK=false
if [ "$KIND" = appimage ]; then
  # The AppImage runtime refuses a file the user cannot read; copy into a
  # private ~/Applications as the user would, owned by tester.
  # Mark before copying so a partial install is also removed on failure.
  APPIMAGE_CREATED=true
  if sudo -n -u tester mkdir -p "$TESTER_HOME/Applications" \
     && sudo -n -u tester chmod 0755 "$TESTER_HOME/Applications" \
     && sudo install -o tester -g "$(id -gn tester)" -m 0755 "$PKG_FILE" "$APPIMAGE_DEST"; then
    INSTALL_OK=true
  fi
  put install.path s "$APPIMAGE_DEST"
  put install.owner s "$(sudo stat -c %U "$APPIMAGE_DEST" 2>/dev/null || true)"
  put install.mode s "$(sudo stat -c %a "$APPIMAGE_DEST" 2>/dev/null || true)"
  put install.folder_mode s "$(sudo stat -c %a "$TESTER_HOME/Applications" 2>/dev/null || true)"
  APP_PATH="$APPIMAGE_DEST"
else
  cp "$PKG_FILE" "$WORK/"
  chmod 0644 "$WORK/${PKG_FILE##*/}"
  # apt's _apt sandbox user reads the file from WORK (0755).
  PACKAGE_INSTALL_ATTEMPTED=true
  set +e
  if [ "$KIND" = deb ]; then
    sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y "$WORK/${PKG_FILE##*/}" > "$WORK/install.out" 2>&1
  else
    sudo dnf install -y "$WORK/${PKG_FILE##*/}" > "$WORK/install.out" 2>&1
  fi
  code=$?
  set -e
  put install.exit_code i "$code"
  [ "$code" -eq 0 ] || put install.output_tail file "$WORK/install.out"
  if [ "$KIND" = deb ]; then
    version="$(dpkg-query -W -f '${Version}' myflames 2>/dev/null || true)"
    files="$(dpkg -L myflames 2>/dev/null || true)"
  else
    version="$(rpm -q --qf '%{VERSION}-%{RELEASE}' myflames 2>/dev/null || true)"
    files="$(rpm -ql myflames 2>/dev/null || true)"
  fi
  put install.version s "$version"
  put install.folder s /opt/myflames
  put install.folder_exists b "$([ -x /opt/myflames/myflames ] && echo true || echo false)"
  put install.chrome_sandbox.owner s "$(stat -c %U /opt/myflames/chrome-sandbox 2>/dev/null || true)"
  put install.chrome_sandbox.mode s "$(stat -c %a /opt/myflames/chrome-sandbox 2>/dev/null || true)"
  # electron-builder's after-install sets 4755 only when `unshare --user true`
  # fails as root, 0755 otherwise: record which one it should have chosen.
  if sudo unshare --user true >/dev/null 2>&1; then put install.chrome_sandbox.expected s 755
  else put install.chrome_sandbox.expected s 4755; fi
  DESKTOP_ENTRY="$(printf '%s\n' "$files" | grep -E '^/usr/share/applications/[^/]+\.desktop$' | head -1 || true)"
  put install.desktop_entry s "$DESKTOP_ENTRY"
  if [ -n "$DESKTOP_ENTRY" ] && [ -f "$DESKTOP_ENTRY" ]; then
    put install.desktop_exec s "$(grep -m1 '^Exec=' "$DESKTOP_ENTRY" | cut -d= -f2- || true)"
  fi
  if [ "$OS_ID" = ubuntu ]; then
    profiles="$(find /etc/apparmor.d -maxdepth 1 -type f -name '*myflames*' -printf '%f\n' 2>/dev/null | sort | paste -sd, - || true)"
    put install.apparmor_profile_files s "$profiles"
    loaded=false
    if sudo aa-status 2>/dev/null | grep -Eq '^[[:space:]]+myflames$'; then loaded=true; fi
    put install.apparmor_profile_loaded b "$loaded"
  fi
  [ "$code" -eq 0 ] && [ -n "$version" ] && INSTALL_OK=true
  APP_PATH=/opt/myflames/myflames
fi
put install.ok b "$INSTALL_OK"
say "install: ok=$INSTALL_OK"

# 3. sandbox refusal (AppImage on Ubuntu) ---------------------------------------
REFUSAL_TEXT='myflames runs only with the Chromium sandbox'
if [ "$INSTALL_OK" = true ] && [ "$KIND" = appimage ] && [ "$OS_ID" = ubuntu ]; then
  say "refusal: starting the AppImage, expecting the sandbox refusal"
  run_session -- "$APPIMAGE_DEST" > "$WORK/refusal.out" 2>&1 &
  wait_app $! 20
  put refusal.exit_code i "$WAIT_CODE"
  put refusal.seconds i "$WAIT_SECONDS"
  put refusal.timed_out b "$WAIT_TIMED_OUT"
  put refusal.dialog_shown b "$WAIT_DIALOG"
  put refusal.names_sandbox b "$(grep -qF "$REFUSAL_TEXT" "$WORK/refusal.out" && echo true || echo false)"
  # Parse the offered commands; refuse anything but the expected shape.
  if python3 - "$WORK/refusal.out" "$WORK/profile.body" "$WORK/profile.name" "$APPIMAGE_DEST" <<'PY'
import re, sys
lines = open(sys.argv[1], encoding='utf-8', errors='replace').read().splitlines()
starts = [i for i, line in enumerate(lines) if line.startswith('sudo tee ')]
if len(starts) != 1:
    sys.exit(1)
i = starts[0]
match = re.fullmatch(r"sudo tee /etc/apparmor\.d/([A-Za-z0-9._-]+) <<'PROFILE'", lines[i])
if not match:
    sys.exit(1)
name = match.group(1)
try:
    end = lines.index('PROFILE', i + 1)
except ValueError:
    sys.exit(1)
if end + 1 >= len(lines) or lines[end + 1] != 'sudo apparmor_parser -r /etc/apparmor.d/' + name:
    sys.exit(1)
body = lines[i + 1:end]
if not any(line.strip().startswith('profile %s "%s"' % (name, sys.argv[4])) for line in body):
    sys.exit(1)
open(sys.argv[2], 'w').write('\n'.join(body) + '\n')
open(sys.argv[3], 'w').write(name)
PY
  then
    put refusal.profile_commands_offered b true
    name="$(cat "$WORK/profile.name")"
    PROFILE_PATH="/etc/apparmor.d/$name"
    if sudo test -e "$PROFILE_PATH" || sudo test -L "$PROFILE_PATH"; then
      cant "AppArmor profile already exists: $PROFILE_PATH"
    fi
    put refusal.profile_path s "$PROFILE_PATH"
    applied=false
    PROFILE_CREATED=true
    if sudo tee "$PROFILE_PATH" < "$WORK/profile.body" >/dev/null && sudo apparmor_parser -r "$PROFILE_PATH" >&2; then
      applied=true
    fi
    put refusal.profile_applied b "$applied"
    say "refusal: profile $PROFILE_PATH applied=$applied"
  else
    put refusal.profile_commands_offered b false
    put refusal.output_tail file "$WORK/refusal.out"
  fi
fi

# 4. smoke ------------------------------------------------------------------------
if [ "$INSTALL_OK" = true ]; then
  if [ "$KIND" = appimage ]; then
    # What smoke.cjs does for a packaged app, with the AppImage itself as the
    # executable so its runtime and AppRun are under test.
    say "smoke: AppImage --smoke (up to 165 s)"
    DATA="$(sudo -n -u tester mktemp -d /tmp/myflames-desktop-smoke-XXXXXX)"
    run_session MYFLAMES_DESKTOP_DATA="$DATA" PATH=/usr/bin:/bin:/usr/sbin:/sbin \
      MYFLAMES_DESKTOP_PYTHON=/missing/python-must-not-be-used MYFLAMES_DESKTOP_SMOKE=1 -- \
      timeout -k 10 165 "$APPIMAGE_DEST" --smoke > "$WORK/smoke.out" 2>&1 &
    wait_app $! 185
    code=$WAIT_CODE
    put smoke.exit_code i "$code"
    put smoke.refusal_dialog b "$WAIT_DIALOG"
    put smoke.refused b "$(grep -qF "$REFUSAL_TEXT" "$WORK/smoke.out" && echo true || echo false)"
    sudo cat "$DATA/smoke.json" > "$WORK/smoke.json" 2>/dev/null || : > "$WORK/smoke.json"
    shot=false; sudo test -s "$DATA/smoke.png" && shot=true
    # The bundled client, as smoke.cjs runs it, from the mounted image.
    client_out=""
    sudo -n -u tester "$APPIMAGE_DEST" --appimage-mount > "$WORK/mount.out" 2>/dev/null &
    mpid=$!
    for _ in $(seq 1 20); do [ -s "$WORK/mount.out" ] && break; sleep 0.5; done
    mnt="$(head -1 "$WORK/mount.out" 2>/dev/null || true)"
    case "$mnt" in
      /*) client_out="$(sudo -n -u tester env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin timeout 20 \
             "$mnt/resources/mysql-client/bin/mysql" --version 2>&1 || true)" ;;
    esac
    sudo pkill -u tester -f -- "--appimage-mount" >/dev/null 2>&1 || true
    set +e; wait "$mpid" 2>/dev/null; set -e
    put smoke.bundled_client s "$client_out"
    if python3 - "$WORK/smoke.json" "$code" "$shot" "$client_out" "$SMOKE_VERSION" > "$WORK/smoke.check" <<'PY'
import json, os, re, sys
path, code, shot, client, version = sys.argv[1:6]
problems = []
try:
    report = json.load(open(path))
except (OSError, ValueError):
    report = None
if code != '0':
    problems.append('exit %s' % code)
if not isinstance(report, dict):
    problems.append('no smoke.json')
    report = {}
for key in ('ready', 'shellNavigation', 'completion', 'undoRedo', 'authenticated', 'reloadAuthenticated', 'preload', 'sandbox'):
    if not report.get(key):
        problems.append(key + ' false')
if report.get('nodeIntegration'):
    problems.append('nodeIntegration true')
backend = str(report.get('backendExecutable') or '')
if not report.get('packaged') or not re.fullmatch(r'/.+/\.mount_[^/]+/resources/backend/myflames-backend', backend):
    problems.append('not the bundled backend: ' + backend)
if not (report.get('mysqlClient') or {}).get('available'):
    problems.append('backend found no mysql client')
if ('Ver %s ' % version) not in client:
    problems.append('bundled mysql client did not start')
pid = report.get('backendPid')
if isinstance(pid, int) and os.path.exists('/proc/%d' % pid):
    problems.append('owned backend alive after exit')
if shot != 'true':
    problems.append('no screenshot')
print('; '.join(problems))
sys.exit(1 if problems else 0)
PY
    then SMOKE_PASS=true; else SMOKE_PASS=false; fi
    put smoke.problems s "$(cat "$WORK/smoke.check")"
    sudo rm -rf "$DATA"
    DATA=""
  else
    say "smoke: node smoke.cjs /opt/myflames (up to 180 s)"
    # smoke.cjs writes ../smoke-results next to itself: give tester its own copy.
    S="$WORK/desktop"
    sudo install -d -o tester -m 0755 "$S" "$S/scripts"
    for f in scripts/smoke.cjs scripts/smoke-output.cjs backend.cjs mysql-client.lock.json; do
      sudo install -o tester -m 0644 "$SMOKE_DIR/$f" "$S/$f"
    done
    run_session -- timeout -k 10 180 node "$S/scripts/smoke.cjs" /opt/myflames > "$WORK/smoke.out" 2>&1 &
    wait_app $! 200
    code=$WAIT_CODE
    put smoke.exit_code i "$code"
    put smoke.node s "$(node --version 2>/dev/null || true)"
    SMOKE_PASS=false; [ "$code" -eq 0 ] && SMOKE_PASS=true
  fi
  put smoke.pass b "$SMOKE_PASS"
  [ "$SMOKE_PASS" = true ] || put smoke.output_tail file "$WORK/smoke.out"
  say "smoke: pass=$SMOKE_PASS"
  kill_app KILL
fi

# 5. sandbox evidence while the app runs ----------------------------------------
if [ "$INSTALL_OK" = true ]; then
  say "sandbox: starting $APP_PATH, waiting up to 30 s for a renderer"
  DATA="$(sudo -n -u tester mktemp -d /tmp/myflames-desktop-run-XXXXXX)"
  run_session MYFLAMES_DESKTOP_DATA="$DATA" -- "$APP_PATH" > "$WORK/run.out" 2>&1 &
  pid=$!
  start=$SECONDS
  echo '[]' > "$WORK/procs.json"
  while [ $((SECONDS - start)) -lt 30 ] && alive "$pid"; do
    app_procs > "$WORK/procs.now" 2>/dev/null || echo '[]' > "$WORK/procs.now"
    if grep -q '"type": "renderer"' "$WORK/procs.now"; then
      sleep 3   # let the renderers finish starting, then take the snapshot
      app_procs > "$WORK/procs.json" 2>/dev/null || true
      break
    fi
    cp "$WORK/procs.now" "$WORK/procs.json"
    close_dialog || true
    sleep 1
  done
  put sandbox.wait_seconds i "$((SECONDS - start))"
  kill_app TERM browser
  for _ in $(seq 1 30); do alive "$pid" || break; sleep 0.5; done
  put sandbox.quit_by_sigterm b "$(alive "$pid" && echo false || echo true)"
  kill_app KILL
  set +e; wait "$pid"; set -e
  python3 - "$WORK/procs.json" >> "$RES" <<'PY'
import json, sys
procs = json.load(open(sys.argv[1]))
main = [p for p in procs if p['main_executable']]
browser = next((p for p in main if p['type'] is None), None)
renderers = [p for p in main if p['type'] == 'renderer']
rows = [{'pid': p['pid'], 'seccomp': p['seccomp'],
         'user_ns_differs': bool(browser) and p['ns_user'] != browser['ns_user'],
         'pid_ns_differs': bool(browser) and p['ns_pid'] != browser['ns_pid']} for p in renderers]
print(json.dumps(['sandbox.browser_found', browser is not None]))
print(json.dumps(['sandbox.renderers', rows]))
print(json.dumps(['sandbox.process_count', len(procs)]))
print(json.dumps(['sandbox.process_types', sorted({p['type'] or 'browser' for p in main})]))
print(json.dumps(['sandbox.no_sandbox_processes', [p['pid'] for p in procs if p['no_sandbox']]]))
PY
  sudo rm -rf "$DATA"
  DATA=""
fi

# 6. remove -----------------------------------------------------------------------
say "remove"
if [ "$KIND" = appimage ]; then
  sudo rm -f "$APPIMAGE_DEST"
  put remove.appimage_gone b "$(sudo test -e "$APPIMAGE_DEST" && echo false || echo true)"
  if [ "$PROFILE_CREATED" = true ]; then
    sudo apparmor_parser -R "$PROFILE_PATH" >/dev/null 2>&1 || true
    sudo rm -f "$PROFILE_PATH"
    put remove.profile_gone b "$({ [ -e "$PROFILE_PATH" ] || sudo aa-status 2>/dev/null | grep -Eq "^[[:space:]]+${PROFILE_PATH##*/}\$"; } && echo false || echo true)"
  fi
  REMOVE_COMPLETED=true
else
  set +e
  if [ "$KIND" = deb ]; then
    sudo env DEBIAN_FRONTEND=noninteractive apt-get remove -y myflames > "$WORK/remove.out" 2>&1
  else
    sudo dnf remove -y myflames > "$WORK/remove.out" 2>&1
  fi
  code=$?
  set -e
  put remove.exit_code i "$code"
  [ "$code" -eq 0 ] || put remove.output_tail file "$WORK/remove.out"
  put remove.folder_gone b "$([ -e /opt/myflames ] && echo false || echo true)"
  if [ -n "${DESKTOP_ENTRY:-}" ]; then
    put remove.desktop_entry_gone b "$([ -e "$DESKTOP_ENTRY" ] && echo false || echo true)"
  else
    put remove.desktop_entry_gone b "$([ -e /usr/share/applications/myflames.desktop ] && echo false || echo true)"
  fi
  if [ "$OS_ID" = ubuntu ]; then
    put remove.apparmor_profile_gone b "$({ [ -e /etc/apparmor.d/myflames ] || sudo aa-status 2>/dev/null | grep -Eq '^[[:space:]]+myflames$'; } && echo false || echo true)"
  fi
  [ "$code" -ne 0 ] || REMOVE_COMPLETED=true
fi

# 7. pass ---------------------------------------------------------------------------
set +e
python3 - "$RES" <<'PY'
import json, sys
doc = {'scenario': 'linux-app'}
for line in open(sys.argv[1]):
    key, value = json.loads(line)
    node = doc
    parts = key.split('.')
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value
kind = doc['package']['kind']
ubuntu = doc['os']['id'] == 'ubuntu'
install = doc.get('install', {})
smoke = doc.get('smoke', {})
sandbox = doc.get('sandbox', {})
remove = doc.get('remove', {})
refusal = doc.get('refusal', {})
checks = {'install_ok': install.get('ok') is True}
if kind == 'appimage':
    checks['appimage_owned_by_tester_0755'] = install.get('owner') == 'tester' and install.get('mode') == '755'
else:
    helper = install.get('chrome_sandbox', {})
    checks['sandbox_helper_root_and_expected_mode'] = helper.get('owner') == 'root' and helper.get('mode') == helper.get('expected')
    checks['desktop_entry_without_no_sandbox'] = bool(install.get('desktop_exec')) and '--no-sandbox' not in install.get('desktop_exec', '')
    if ubuntu:
        checks['apparmor_profile_installed_and_loaded'] = 'myflames' in (install.get('apparmor_profile_files') or '').split(',') and install.get('apparmor_profile_loaded') is True
if kind == 'appimage' and ubuntu:
    checks['appimage_refused_without_profile'] = (refusal.get('exit_code') == 1 and refusal.get('timed_out') is False
                                                  and refusal.get('names_sandbox') is True)
    checks['appimage_profile_offered_and_applied'] = refusal.get('profile_commands_offered') is True and refusal.get('profile_applied') is True
    checks['appimage_started_after_profile'] = smoke.get('pass') is True and smoke.get('refused') is False
checks['smoke_pass'] = smoke.get('pass') is True
renderers = sandbox.get('renderers') or []
checks['renderer_running'] = len(renderers) >= 1
checks['renderer_seccomp_2'] = bool(renderers) and all(r.get('seccomp') == '2' for r in renderers)
checks['renderer_pid_ns_isolated'] = bool(renderers) and all(r.get('pid_ns_differs') is True for r in renderers)
# The packaged SUID sandbox isolates PIDs without creating a user namespace.
if not (kind in ('deb', 'rpm') and install.get('chrome_sandbox', {}).get('mode') == '4755'):
    checks['renderer_user_ns_isolated'] = bool(renderers) and all(r.get('user_ns_differs') is True for r in renderers)
checks['no_no_sandbox_process'] = 'no_sandbox_processes' in sandbox and not sandbox['no_sandbox_processes']
if kind == 'appimage':
    checks['removal_clean'] = remove.get('appimage_gone') is True and remove.get('profile_gone', True) is True
else:
    checks['removal_clean'] = (remove.get('exit_code') == 0 and remove.get('folder_gone') is True
                               and remove.get('desktop_entry_gone') is True and remove.get('apparmor_profile_gone', True) is True)
doc['checks'] = checks
doc['failed'] = sorted(name for name, ok in checks.items() if not ok)
doc['pass'] = all(checks.values())
json.dump(doc, sys.stdout, indent=2)
sys.stdout.write('\n')
sys.exit(0 if doc['pass'] else 1)
PY
status=$?
set -e
say "done: exit $status"
exit "$status"
