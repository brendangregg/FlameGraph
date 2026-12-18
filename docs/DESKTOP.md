# Desktop app

The desktop app uses Electron to host the existing React and TypeScript
workspace, with Python providing the same engine. Download size is
secondary to consistent rendering and reliable native integration.

The workspace ships as this macOS app (Apple Silicon, signed with a
Developer ID and notarized by Apple) and Windows x64, in the
[Microsoft Store](https://apps.microsoft.com/detail/9NS0NZGL63LF) (Store ID
`9NS0NZGL63LF`, Windows 10 version 1809 / build 17763 or later, signed by
Microsoft) and as an unsigned GitHub installer for PCs without the Store. There
is no browser version; the app starts the backend (`myflames/backend.py`, its
`ui` mode) internally. Linux x86_64 ships as GPG-signed `.deb`, `.rpm` and
AppImage packages built and smoke-tested in CI
([Linux build](../apps/desktop/README.md#build-the-linux-packages)). The Windows installer is
built and smoke-tested in CI and attached to releases unsigned
([Windows build](../apps/desktop/README.md#build-the-windows-installer)),
and the Store `.appx` package is built beside it for Store submission
([Microsoft Store package](../apps/desktop/README.md#build-the-microsoft-store-package)).

## Install and first launch

Download `myflames-3.7.2-macos-arm64.dmg` from the GitHub release, open it and
drag `myflames.app` to Applications. The app is signed with a Developer ID and
notarized by Apple, so it opens from Finder like any other downloaded app.
Releases before 3.3.0 were unsigned zips: Control-click those and choose Open
the first time. App data lives
under `~/Library/Application Support/myflames-desktop`, separate from a
source-checkout backend's `~/.myflames`. The minimum window size is 720 by 520 pixels.

On Linux x86_64 (glibc 2.34 or newer: Ubuntu 22.04+, Debian 12+, RHEL, Rocky
Linux or AlmaLinux 9+, and current Fedora), download the GPG-signed `.deb`,
`.rpm` or AppImage from GitHub Releases: install with
`sudo apt install ./myflames-<version>-linux-x64.deb` or
`sudo dnf install ./myflames-<version>-linux-x64.rpm`, or make the AppImage
executable and run it (`chmod +x myflames-<version>-linux-x64.AppImage && ./myflames-<version>-linux-x64.AppImage`).
An AppImage updates itself in place (verifying the release SHA-256 and replacing
itself on restart); `.deb` and `.rpm` copies check for new versions and show an
update notice with a link to the release page. myflames runs only with the
Chromium sandbox enabled and refuses sandbox-disabling switches: on systems
where AppArmor restricts unprivileged user namespaces (Ubuntu 24.04 and later),
the `.deb` and `.rpm` install script adds an AppArmor profile during
installation, and an AppImage prints the profile commands for an accepted path
(or asks to move it to a private folder such as `~/Applications`). Configuration
and workspace data follow XDG under `$XDG_CONFIG_HOME/myflames-desktop` (default
`~/.config/myflames-desktop`), while updates, downloaded tools and runtime files
use a trusted absolute `$XDG_DATA_HOME/myflames-desktop`, then a trusted
`~/.local/share/myflames-desktop`, and finally the app's data folder, unless
`MYFLAMES_DESKTOP_DATA` overrides the data root.

`apps/desktop` is the development foundation. It opens the real workspace.
The working workspace now uses this design direction: compact neutral
navigation, links to open queries, a command palette and full-width Server
details. The preview remains a synthetic reference, not live application data.

Run the development app with `npm --prefix apps/desktop start` after installing
its dependencies. See [desktop setup](../apps/desktop/README.md) for prerequisites,
tests and platform limitations.

## Design direction

The installed myflames version appears beside the name at the top of the sidebar.
Choose it for **Settings > Updates and news**, which holds update status,
**Check for updates** and **View releases**. With **Check for updates automatically**
on in that section (the default on macOS and the Windows GitHub installer), the
app checks at start and once a day; a Microsoft Store copy does not check GitHub
automatically (Settings shows the switch disabled with the Store reason: "The
Microsoft Store installs updates for this copy of myflames.").
**Check for updates** there and in About myflames checks on demand, and the result and its time are kept
in the app's own workspace store. Update status reads **Not checked yet** before
the first check. When a newer release is found, a badge beside the logo follows
its download. When the wide sidebar is hidden, its toggle shows an update dot
and names the state; screen readers announce a new update and when it is ready.
**Update** downloads the release's update file, verifies it
against the release's SHA-256 and stages it, and **Restart to update** installs
it in place (on macOS only while the app sits in an Applications folder; on
Windows, Microsoft Store copies update through the Store with the in-app updater
and automatic GitHub checks off and without **Download…**, while the GitHub
installer runs silently after the app quits). On non-Store copies, **Download…**
still saves the release file in your Downloads folder for you to install by hand. SQL editing and plan analysis share
the **SQL workspace** navigation group. Home also opens Server and the diagram
canvas, including Mermaid ER imports. The app mark uses saturated flame colors
on white, while the interface retains system light and dark appearances.

The interface uses a compact navigator and document tabs, then gives the selected
task the rest of the window. Opening a statement replaces the list with its
details; Back restores the list and filters. Small windows show one work area
at a time. Consequential operations still open a focused SQL review and
confirmation dialog.

Use a quiet neutral palette, clear selection, compact rows and consistent
spacing. Put actions beside their object. Hide extended explanations until
requested, while keeping connection identity, write policy and failures
visible. The command palette should help experienced users move quickly
without becoming a requirement for finding features.

The preview demonstrates navigation, document tabs, full-width statement
details, filtering, sample query results, a schema view, appearance switching
and a keyboard command palette. Database diagram is a place of its own in the
SQL workspace group of the working product (after Query digest); its preview
shortcut represents an open document.

## Current implementation and next features

SQL completion and the first reviewed table editor are implemented in the
shared workspace. Completion suggests catalog names and simple aliases while
retaining the native editor input. Table data is a separate view of an explicit
table; arbitrary query results remain read-only. See
[the query guide](QUERY_WORKSPACE.md#sql-completion-and-table-data) for limits.
SSH connections and schema comparison have shipped too: a saved connection
can go through an SSH tunnel (see below), and Schema versions compares saved
or live schemas with a sync script myflames never runs. Parameter snapshots
compare configuration between servers or over time. The remaining rows below
are proposed extensions. Existing dump/restore, SQL/Mermaid diagram
import/export, result export, reports and Users and roles remain available.

| Order | Extension | First useful scope | Boundary |
| --- | --- | --- | --- |
| 1 | SQL completion | Suggest schemas, tables, columns and aliases from the selected connection. | Preserve editor undo and input methods; bound metadata reads. |
| 2 | Editable table data | Stage inserts, updates and deletes, then review the exact SQL together. | Begin with explicit tables and verified row keys; reject stale rows. Arbitrary result sets are not automatically editable. |
| 3 | Data import and full-result export | CSV/TSV column mapping, NULL handling, preview and rejected-row reporting. | Distinguish loaded rows from an export that runs another query. Specify batch and partial-failure behavior. |
| 4 | SSH connections (shipped) | Managed tunnels using keys or an agent, with host-key verification. | Keep ownership and cleanup explicit; never silently accept a changed host key. |
| 5 | Server history | Save snapshots and compare findings, configuration and measured workload (parameter snapshots and comparison have shipped). | Label sampling windows and server restarts. Start with manual snapshots before scheduled collection. |
| 6 | Schema comparison (shipped as Schema versions) | Compare saved metadata with a live schema, review changes and export a sync script. | Preserve unsupported clauses; do not infer renames or execute destructive synchronization automatically. |
| 7 | Object editing | Explore routines, triggers and events; design columns, indexes and relationships. | Show original definitions and review exact SQL before changes. |
| 8 | Incident collection | Collect a bounded diagnostics bundle and reopen it as an investigation. | Preview included data, distinguish query execution from collection, and redact exported secrets. |

Reference capabilities were checked in the local DBeaver, MySQL Shell,
Workbench and MySQLTuner source trees. Implementations must be original and
must not copy GPL code or text. Public references:
[DBeaver completion](https://dbeaver.com/docs/dbeaver/SQL-Editor/),
[data editing](https://dbeaver.com/docs/dbeaver/Data-Editor/),
[Workbench schema comparison](https://dev.mysql.com/doc/workbench/en/wb-design-schema.html),
[Shell diagnostics](https://dev.mysql.com/doc/mysql-shell/26.7/en/mysql-shell-utilities-debug-diagnostics.html),
and [MySQLTuner](https://github.com/major/MySQLTuner-perl).

## Distribution

All feature source remains public. The community build should enable all
features and have documented build instructions. Official free and paid builds
can differ in enabled features, with paid value in convenient installation,
signed releases, updates and support. Pricing and the free/paid feature matrix
are not defined by this development foundation. No payment or entitlement
checks have been added.

Bundle the Python engine with PyInstaller on the target operating system (macOS,
and Windows x64 for the Store package and the GitHub installer).
The Apple Silicon `.app` bundles Python and opens directly from Finder.
Releases are signed with a Developer ID under the hardened runtime, notarized
and stapled, and ship in a DMG that is signed, notarized and stapled too (see
the [signed release build](../apps/desktop/README.md#build-the-signed-release));
local builds stay unsigned
([build instructions](../apps/desktop/README.md#build-an-unsigned-macos-app)).
Before distributing official builds more widely, complete native packaging
tests and dependency notices.

Client distribution policy: the app bundles the official MySQL command-line
client, `mysql` and `mysqldump` from one MySQL 8.4 LTS release (pinned with its
download URL, size and SHA-256 in `apps/desktop/mysql-client.lock.json`), so a
computer with no MySQL or MariaDB client installed can still connect. Discovery
includes PATH, standard installation folders and the bundle. Automatic selection
uses each server's engine and major.minor series first, then the nearest newer
series, then the newest older series with a warning. Within that series,
authentication plugins come first, then the newest patch, then installed before
bundled; the included client can therefore beat an installed client from another
series. **Settings > Client tools…** shows the programs for the connection in use
and lets you choose an installation per engine or keep **Automatic (best match
for each server)**. A broken choice is reported without a silent fallback. The bundled client is unmodified
Oracle code under GPLv2 with the Universal FOSS Exception, run as a separate
program; its license ships in the app and NOTICE says where its source is. It
connects to MySQL servers and to MariaDB accounts that use
`mysql_native_password`, but not to MariaDB accounts that use `ed25519` or
`parsec` (the MySQL client has no such plugin), or to servers that require
Kerberos, LDAP SASL, OCI or WebAuthn authentication: those need an installed
client. MariaDB dumps keep using `mariadb-dump`, which is not bundled. On
Windows, the client's Visual C++ runtime DLLs ship beside it, so it runs without
the Visual C++ Redistributable. The DMG, the installer and the Store package
grow by the client's size; see the [developer reference](DEVELOPER_REFERENCE.md#local-ui) for the
build, verification and update steps.

Electron renderer code must stay sandboxed, with context isolation and no Node
integration. The main process owns its Python child and launch secret; it must
not expose a generic filesystem or process bridge. Its session refuses every
permission request except one: the Fullscreen API for the workspace's own
origin, which Learn's **Full screen** uses (`fullscreenOnly` in `main.cjs`). Quitting also stops the
backend's dump, restore and clone tools, which run in their own process groups.
The backend stops them first and audits each interrupted operation as
cancelled with outcome unknown. It lists their groups in a private file so the
main process can stop them when it has to kill the backend. Quitting waits at
most 7 seconds and reports processes it could not confirm stopped.

SSH tunnels (`myflames/ssh_tunnel.py`) run the system `ssh` in their own
process groups too, and the backend lists them in the same private file as
service groups: its own shutdown leaves them to their owner while the editor
and lifecycle cleanup that may need them runs (a job's KILL QUERY can still
go through its tunnel); 3 seconds after shutdown starts at the latest, a timer
starts closing them even when that cleanup is still running or fails (stopping
each ssh then waits up to 2 seconds for SIGTERM and 2 more after SIGKILL); the main process
kills them with the tools when it has to kill the backend. On macOS and other
POSIX systems each ssh starts under a small watchdog that leads its process
group and stops it when the process that opened the tunnel ends, even by
SIGKILL or a crash; the packaged backend runs it as `myflames-backend
__myflames_ssh_watchdog`. If the desktop app dies and the backend's own
shutdown hangs for 5 seconds, `backend-entry.py` SIGKILLs every tool and
tunnel group the backend owns before its own group. The file holds at most 16
groups (`MAX_TOOL_GROUPS` in `backend.cjs`, the same number as the backend's
`ToolGroups.MAX_GROUPS`, which refuses a 17th tool or tunnel before starting
it), and at most 8 tunnels are open at once. A group that holds only zombie
processes counts as stopped. ssh needs the user's own SSH
configuration, keys and agent, while the backend's HOME stays isolated:
`backendEnvironment` in `backend.cjs` passes `MYFLAMES_SSH_HOME` (the real
home, which `main.cjs` sets from `os.homedir()`) and, on macOS and other POSIX
systems, `MYFLAMES_SSH_AUTH_SOCK` (the inherited agent socket). The backend
gives them to ssh alone; database clients never see either. On Windows, ssh is
`%SystemRoot%\System32\OpenSSH\ssh.exe` (or `Sysnative`), else `ssh.exe` in an
absolute PATH folder (never the current folder or another PATHEXT name), and it
uses the OpenSSH agent's named pipe. Each ssh.exe starts suspended, joins the
backend's single job object (`myflames/win_job.py`, created with kill on job
close, its handle never inherited and never closed by myflames) and only then
runs, so Windows ends it, with anything it started, whenever the backend ends:
a normal exit, a crash, `taskkill /F`, or an Electron crash (libuv's
kill-on-close job ends the backend, whose job then ends ssh). The desktop's
normal Windows stop (`taskkill /PID backend /T /F`) is unchanged, and Windows
tunnels are not listed in the private groups file. If Windows cannot create
the job, assign ssh to it or resume it, ssh is stopped before it connects and
the tunnel is refused with a plain message. Dump, restore and clone tools are
not in that job yet, so on Windows they still outlive a backend that crashed
or was killed. Windows ssh.exe reads `~/.ssh/config`, keys and `known_hosts`
from the account's profile folder whatever HOME and USERPROFILE say. Tunnels
were checked on Windows 11 (OpenSSH_for_Windows 9.5p2) through the command
line, not yet through the packaged app. Existing API authentication,
write policy, privilege checks and audit remain enforced. Desktop development
uses a separate data directory and must not open the user's own workspace data.
