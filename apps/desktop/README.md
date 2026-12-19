# myflames desktop development

This launcher opens the existing React/TypeScript workspace in Electron and
starts its own Python backend. The workspace ships only as this desktop app; there
is no browser version. The launcher starts the backend (`myflames/backend.py`,
its `ui` mode) itself.

The primary macOS target is Apple Silicon. The
`.app` bundles Electron, Python and the workspace, and opens directly from
Finder. Releases are signed with a Developer ID and notarized; local builds are
not. Windows x64 ships in the Microsoft Store (signed by Microsoft;
[Build the Microsoft Store package](#build-the-microsoft-store-package)) and as
an unsigned GitHub installer for PCs without the Store
([Build the Windows installer](#build-the-windows-installer)). Linux x86_64 ships
as `AppImage`, `.deb`, and `.rpm` packages
([Build the Linux packages](#build-the-linux-packages)).
The window opens at 1440 by 960 pixels and cannot be smaller than 720 by 520.

Inspired by [Brendan Gregg's FlameGraph](https://github.com/brendangregg/FlameGraph)
and [Tanel Poder's SQL Plan FlameGraphs](https://tanelpoder.com/posts/visualizing-sql-plan-execution-time-with-flamegraphs/).

## Run

Use Node.js 22.12 or newer and Python 3.14. Build the workspace first if
its bundled assets are missing or stale:

```sh
cd apps/workspace
npm ci
npm run build
cd ../desktop
npm ci
npm start
```

The launcher runs `python3 -m myflames ui --port 0 --no-browser` from the repository
root (`python` on Windows). Set `MYFLAMES_DESKTOP_PYTHON` to a Python executable
path if needed. It must be an executable path, without extra arguments.

Development data lives in the platform application data folder under
`myflames-desktop-development`. The Python HOME and USERPROFILE are set to its
`backend-home` subfolder. The desktop uses the vault backend and keeps its own
connections, passwords and workspace. `MYFLAMES_DESKTOP_DATA` can select
another directory. Paths resolving into the real `~/.myflames` are rejected,
including symlink aliases. Do not share the desktop data directory between users.

The launch URL is captured privately from the owned Python process. Its one-use
secret becomes the existing HttpOnly session cookie and origin-bound proof.
Reload keeps that session; restarting launches a new backend and authenticates
again. The window starts with no renderer Node integration, a sandbox, context
isolation and no preload bridge beyond the updater's narrow one: `preload.cjs`
exposes `window.myflamesDesktop.update` (`support()`, `prepare()` and
`restart()` over the IPC channels `myflames:update-support`,
`myflames:update-prepare` and `myflames:update-restart`, with no arguments),
and the main process answers only the workspace origin's top frame. Network requests stay on the
owned loopback origin. External HTTPS links to the supported documentation,
download and inspiration sites open in the normal browser. Other navigation,
popups and permission requests are denied, for every page the app creates, not
only the workspace window (`web-contents-guard.cjs`). WebRTC and WebTransport,
which the request filter cannot see, are turned off. Native Edit menu copy/paste remains
available; clipboard permissions and additional desktop integrations need
separate review before release.

Closing the final window quits this development app. On macOS/Linux, quitting
sends SIGINT to the backend's own process group. The backend first stops its
dump, restore and clone tools, which run in process groups of their own:
SIGTERM, then SIGKILL after one second, with `KILL QUERY` for their server
sessions started at the same time. Each interrupted operation is audited as
cancelled with outcome unknown, as for Cancel; slower cleanup follows. The
backend lists those tool groups in a fresh owner-only file in the data
directory's `runtime` folder (`MYFLAMES_TOOL_GROUPS_FILE`, `tool-groups-1.0`);
a tool whose group it cannot record is stopped at once. If the backend has not
exited after 5 seconds, the launcher kills the listed groups, kills the
backend's process group, then kills any group in the backend's last list that
it has not already seen gone. Quitting finishes only when the backend and every
listed tool group are gone, within 7 seconds. Otherwise, or when the list is
missing or unreadable, a dialog says that owned processes may remain. Lists
from an earlier launch are deleted, never used. On
Windows it uses `taskkill` for the owned process tree, checks the child exited,
and reports cleanup failures. **Windows crash cleanup is incomplete:** once the
backend parent has already exited, descendants may survive. A Windows Job Object
supervisor and native Windows validation are release prerequisites. Force-killing
the Electron main process bypasses normal cleanup; on macOS the packaged backend
notices within about a second that its parent is gone, stops like Ctrl+C and then
removes its own process group, including database clients still running
(`scripts/backend-entry.py`; only when the desktop started it and named its pid in
`MYFLAMES_DESKTOP_PARENT`). Tools started in their own session, such as a dump,
are not in that group. The development
`python3 -m myflames ui` child has no such watch. Do not use this foundation
for unattended production operations.

## Verify

```sh
npm test
npm run smoke
```

The Node tests cover launch parsing, origin checks, link restrictions, isolated
environments, symlink rejection, startup failure/timeout, owned shutdown
(including the tool process groups of a backend that has to be killed, also with
real processes) and the backend entry stopping after its parent is killed.
The smoke opens a real Electron window using a temporary data directory, checks
an authenticated API request, renderer isolation, command navigation and SQL
keyword completion, captures the window, quits,
and verifies the owned Python process stopped. The temporary data is removed;
the screenshot remains at `smoke-results/desktop.png`. It requires a graphical
session. It performs no database operations.

## Packaging foundation

Electron 44.8.0 and electron-builder 26.15.3 are pinned in the lock file. Their
versions were checked against the npm registry. The security settings follow the
[Electron security guide](https://www.electronjs.org/docs/latest/tutorial/security/)
and [sandbox documentation](https://www.electronjs.org/docs/latest/tutorial/sandbox).

The included PyInstaller script builds a backend directory on the target OS.
Use a disposable virtual environment and install PyInstaller there, then run:

```sh
npm run build:backend
npm run package:dir
```

`build-backend.py` collects myflames Python modules and package assets. The builder
copies that directory into the app resources, and a packaged app uses that
backend rather than a system Python. Build on each target OS and architecture.
The package directory is scaffolding; the signed, notarized DMG comes from
`package:mac:release` ([Build the signed release](#build-the-signed-release)).
Platform icons, dependency licensing, Windows process supervision
and packaged platform validation remain release work.
On macOS the launcher appends standard Homebrew (including keg-only versioned
formulae such as `mysql-client@8.4`), Oracle MySQL, MacPorts, Laravel Herd and
MySQL Workbench client locations to the backend PATH so Finder launches can
discover installed tools without reading shell startup files. On Windows it
appends the folders the MySQL and MariaDB installers create under Program Files
(`MySQL\MySQL Server 8.4\bin`, `MariaDB 11.8\bin`, `MySQL\MySQL Shell 8.4\bin`
and other versions, newest first, then a MySQL Workbench folder that holds
`mysql.exe`), which they do not add to PATH. This is discovery order; the backend
selects tools per server as described below.

### Bundled MySQL client

A packaged app also bundles the official MySQL command-line client (`mysql` and
`mysqldump` from the MySQL 8.4 LTS release pinned in `mysql-client.lock.json`)
in `Contents/Resources/mysql-client` (Windows and Linux: `resources/mysql-client`), so a
computer with no client installed can connect. `main.cjs` passes the resources
folder to `backendEnvironment` only when packaged, which appends
`mysql-client/bin` as the very last PATH entry and names it in
`MYFLAMES_BUNDLED_CLIENT_DIR`. The backend inventories all copies and selects
per server: its engine and major.minor series first, then the nearest newer
series, then the newest older series with a warning. Within that series,
authentication plugins come first, then the newest patch, then installed before
bundled. The bundled client can therefore be selected ahead of an installed
client from another series. **Settings > Client tools…** shows the programs used
and stores a choice separately for MySQL and MariaDB, or **Automatic (best match
for each server)**. A broken choice never silently falls back.
Development runs (`npm start`) add nothing. MariaDB accounts that use `ed25519`
or `parsec` authentication need an installed MariaDB client.

`npm run fetch:mysql-client` (`scripts/fetch-mysql-client.py`, standard library
only) downloads the pinned archive from cdn.mysql.com into
`build/mysql-client-cache`, refuses it unless its size and SHA-256 match the
lock, and writes `build/mysql-client`: the two programs, exactly the shared
libraries they load (read from their Mach-O load commands, ELF dynamic entries,
or PE import tables;
anything outside the archive and the operating system is refused), the
archive's `LICENSE` and `README`, and `manifest.json` with every file's size,
SHA-256 and origin. On Windows it also copies the Visual C++ runtime DLLs the
programs import (`msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`)
from Visual Studio's `VC\Redist\MSVC\<version>\x64\Microsoft.VC*.CRT` folder
(found with `vswhere`; pass `--vc-runtime <folder>` otherwise), so the client
runs without the Visual C++ Redistributable installed. It runs the bundled
`mysql --version` with nothing else on PATH when the build machine can.
`package:mac`, `package:mac:release`, and `package:linux` run it first; the Windows workflow runs
it before `package:win`. electron-builder copies the folder to `mysql-client`
and its license to `licenses/MySQL-Client-LICENSE`.

To move to another MySQL release, download the new archives with their `.md5`
and `.asc` files from cdn.mysql.com, check the MD5 and the signature
(`gpg --status-fd 1 --verify`) with the MySQL Release Engineering key from the
MySQL manual (fingerprint `BCA4 3417 C3B4 85DD 128E C6D4 B7B3 B788 A8D3 785C`,
refreshed from a keyserver first, or a successor key the manual announces):
require both `GOODSIG` and `VALIDSIG` with that fingerprint, since `VALIDSIG`
alone also appears for an expired or revoked key. The MD5 comes from the same
CDN as the archive; the signature is the real check. Compute the size and
SHA-256 from the same file gpg verified, then record the version, URLs, sizes,
MD5 and SHA-256 together in the lock, say how you checked them in its
`comment`, update the release named in NOTICE, and have a reviewer repeat the
signature check. Do not widen the script's system library lists or Visual C++
runtime pattern without reviewing the new library.

In-place application updates are enabled: with **Check for updates
automatically** on (the default), the workspace checks at start and once a day;
**Update** stages the release's update file into the app's private updates
folder after checking it against the release's SHA-256, and **Restart to
update** installs it (macOS: through Squirrel.Mac, in place only while the app
sits in an Applications folder; Windows: the installer runs silently after the
app quits; Linux: an AppImage replaces itself in place, while `.deb` and `.rpm`
installs show an update notice linking to GitHub Releases).

## Build an unsigned macOS app

Use a disposable build environment with a supported Python version (the current
Apple Silicon build was verified with Python 3.14). From the repository root:

```sh
python3 -m venv local/desktop-build-venv
local/desktop-build-venv/bin/python -m pip install --require-hashes -r apps/desktop/requirements-build.txt
npm --prefix apps/workspace run build
local/desktop-build-venv/bin/python apps/desktop/scripts/build-backend.py
CSC_IDENTITY_AUTO_DISCOVERY=false npm --prefix apps/desktop run package:mac
node apps/desktop/scripts/smoke.cjs apps/desktop/dist/mac-arm64/myflames.app
```

`npm run build:backend` runs the same `scripts/build-backend.py` with `python3`;
use the virtual environment's Python as shown so PyInstaller is available.
`package:mac` produces the unsigned Apple Silicon `.app` only, for local use.
Releases attach the signed DMG instead ([Build the signed release](#build-the-signed-release)).

Copy `apps/desktop/dist/mac-arm64/myflames.app` to your Applications folder and
double-click it (Control-click and Open the first time, because the app is
unsigned; or `xattr -dr com.apple.quarantine` on the copy). No terminal, Node.js
or separately installed Python is required to run the bundle. Its data lives under `~/Library/Application Support/myflames-desktop`,
separate from development data. Connections must be added
there independently.

The macOS configuration explicitly disables Developer ID signing and
notarization for local builds; only the release script below turns them on.
Apple Silicon executables retain local ad-hoc signatures required
to run; these do not certify a publisher. The app includes the project's LICENSE
and NOTICE under `Contents/Resources/licenses`, with the Electron, Chromium,
bundled Python and bundled MySQL client license notices beside them, and the original inspiration credit
retained in About. Electron fuses turn off `ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS`
and `--inspect`, load the app only from its asar archive and validate that
archive's integrity. `build-backend.py` collects the myflames modules and package
data but not distribution metadata, so a leftover development `myflames.egg-info`
cannot ship. Run with the system `python3`, it hands over to
`local/desktop-build-venv` when that venv exists.

The packaged smoke uses a temporary app-data directory, a minimal Finder-style
PATH and an invalid system Python override. Run it after every build and before
attaching the zip to a release. It verifies the bundled backend,
authentication, reload, renderer isolation, command search, keyword completion
and owned-process shutdown, that the bundled `mysql --version` runs with only
the system folders on PATH, and that the backend found a usable `mysql` (it
prints which one discovery reports without server facts; this does not validate
the per-server choice).
It does not connect to a database. Packaged test mode
requires both `--smoke` and `MYFLAMES_DESKTOP_SMOKE=1`; normal Finder launches do
not enter it.

A packaged build refuses to start with Chromium's remote debugging switches
(`--remote-debugging-port`, `--remote-debugging-pipe`): they open an
unauthenticated loopback DevTools endpoint. The editor-settings and
preferences smokes attach through that endpoint, so they set
`MYFLAMES_DESKTOP_AUTOMATION=1` as the explicit opt-in; any other packaged
launch with the switch quits instead. The variable has no effect on a
development run.

## Build the signed release

Releases ship `myflames-<version>-macos-arm64.dmg` and the update zip
`myflames-<version>-macos-arm64.zip`, signed with a Developer ID
and notarized by Apple, so it opens from Finder without Control-click or
`xattr`. The first release with in-place updates must be installed by hand
once. Packaging tests keep the desktop `package.json` version equal to
`myflames.__version__` and `pyproject.toml`. You need a Developer ID Application certificate in the login keychain
(`security find-identity -v -p codesigning` lists it) and a notarytool profile:

```sh
xcrun notarytool store-credentials myflames-notary --apple-id <Apple ID> --team-id <Team ID>
```

It asks for an app-specific password created at account.apple.com (Sign-In and
Security), not the Apple Account password. `release:mac` builds the untracked
workspace assets (`myflames/ui_assets`) from source before bundling the
backend; from the repository root, run:

```sh
MYFLAMES_MAC_IDENTITY=<certificate SHA-1 hash> APPLE_KEYCHAIN_PROFILE=myflames-notary \
  npm --prefix apps/desktop run release:mac -- $(git rev-parse HEAD)
```

`release:mac` (`scripts/release-mac.sh`, Apple Silicon only) is the release
entry point: it requires the named full commit SHA to equal a clean HEAD,
preflights the build tools, DNS and free disk
(`scripts/release_state.py preflight`) and the signing identity and notary
sign-in (`scripts/package-mac-release.sh --preflight`), then runs `npm ci` in
`apps/desktop` followed by `PUPPETEER_SKIP_DOWNLOAD=true npm ci` and
`npm run build` in `apps/workspace` on every invocation, including `--resume`.
Both dependency sets are installed from their committed lockfiles and the
workspace assets are built before any backend build or resume decision. The
workspace dependencies let the settings smokes attach to Electron without downloading a browser. It provisions the build venv
(`MYFLAMES_DESKTOP_BUILD_VENV`, default `local/desktop-build-venv`), builds
the backend and its build manifest, re-checks the commit and the clean tree,
and then runs the packager (`scripts/package-mac-release.sh`, also reached
directly as `package:mac:release`). The packager works as ordered stages
recorded with artifact hashes in `build/release-state.json`; a failed or
interrupted run resumes with `--resume`, which rechecks the hashes and
restarts at the first incomplete stage, or at the earliest stage whose
recorded artifacts no longer match. While Apple
notarizes the DMG, the editor-settings and preferences smokes run against the
signed app, and both must pass before the final verification. Notarization
retries only transport failures (three attempts); an unsigned developer
agreement, refused credentials and a rejected submission stop the build at
once.

`MYFLAMES_MAC_IDENTITY` may also be the certificate's name without the
`Developer ID Application: ` prefix; the script refuses unless exactly one
Developer ID Application identity matches and the profile signs in, and after
signing it refuses a build whose app or backend carries another certificate
(electron-builder passes the signer the certificate's name, and the signer takes
the first certificate with that name, so remove a renewed certificate's
predecessor from the keychain). It overrides
the unsigned configuration for this build only: electron-builder signs every
binary, the PyInstaller backend included, under the hardened runtime with
`entitlements.mac.plist` (only `com.apple.security.cs.allow-jit`), notarizes and
staples the app, and builds the DMG and the update zip
(`electron-builder --mac dmg zip --arm64`; `mac.artifactName`
`myflames-${version}-macos-${arch}.${ext}`). It fetches the bundled MySQL client
first; electron-builder re-signs it and its libraries with the same Developer ID,
and the script refuses a build whose client was signed by another certificate or
no longer starts (library validation). The script then runs the packaged smoke,
signs, notarizes and staples the DMG, checks that Gatekeeper accepts the app,
the DMG and the app inside the mounted DMG as notarized, extracts the zip and
checks the app inside it the same way (`codesign --verify --deep --strict`,
Gatekeeper source Notarized Developer ID, stapler validate), refuses a DMG or a
zip over the 200 MiB in-app update download limit (`myflames/app_update.py`;
3.3.3 and older stop at 150 MiB), and writes `<name>.sha256` beside both in
`dist/`. Attach the DMG, the zip and both `.sha256` files to the GitHub release,
uploading the DMG before the zip: 3.3.3 and older pick the first matching `.zip`
or `.dmg` in the release's asset order for Download (AGENTS.md "Release sync" has
the full steps).

Notarization uploads the build to Apple and usually takes a few minutes per
submission. When Apple rejects one, `xcrun notarytool log <id> --keychain-profile
myflames-notary` names the files.

macOS does not hand out a notarytool profile while the screen is locked
(`notarytool` then reports that no Keychain item was found), so a build that
uses `APPLE_KEYCHAIN_PROFILE` needs the Mac unlocked until it ends; the script
keeps the display awake, but a manual lock still stops it. For a build that may
run unattended, create an App Store Connect API key (Users and Access >
Integrations > Team Keys, with Developer access; Apple lets you download the
`AuthKey_<id>.p8` file once), keep that file readable only by you, and pass
the key instead of `APPLE_KEYCHAIN_PROFILE`:

```sh
MYFLAMES_MAC_IDENTITY=<certificate SHA-1 hash> APPLE_API_KEY=/absolute/path/AuthKey_<id>.p8 \
  APPLE_API_KEY_ID=<key ID> APPLE_API_ISSUER=<issuer ID> \
  npm --prefix apps/desktop run release:mac -- $(git rev-parse HEAD)
```

A signature made before the certificate
expires keeps verifying afterwards because it carries Apple's timestamp; new
builds need a valid certificate. The repository names no certificate or profile;
both come from the environment.

## Build the Windows installer

The `Windows desktop` workflow (`.github/workflows/windows-desktop.yml`) builds
`myflames-<version>-windows-x64-setup.exe` on a GitHub-hosted Windows runner for
each pull request and push to master that touches `apps/desktop`, `apps/workspace`
or `myflames`, and on demand (Actions > Windows desktop > Run workflow). It
builds the workspace, builds the backend with PyInstaller in a fresh venv, runs
`npm test`, fetches the bundled MySQL
client (the archive cached by its SHA-256, the Visual C++ runtime DLLs from the
runner's Visual Studio), packages the NSIS installer with `package:win`, runs the packaged smoke against `dist/win-unpacked` with a
PATH of only the Windows system folders, and uploads the installer and its
`.sha256` as the `myflames-windows-x64` artifact on the run's summary page.
It also installs the built installer silently on the runner, checks the
installed executable, the uninstaller and the Start menu shortcut, runs the
packaged smoke against the installed app, then uninstalls silently and checks
that the install folder and the shortcut are gone.
`windows-install-evidence.json` (commit, installer name, SHA-256 and each
step's outcome) uploads with the installer, and the run fails when any of
those steps did not pass.

To build on a Windows x64 machine instead (Python 3.14, Node.js 22.12 or newer),
run from the repository root in Git Bash:

```sh
python -m venv local/desktop-build-venv
local/desktop-build-venv/Scripts/python.exe -m pip install --require-hashes -r apps/desktop/requirements-build.txt
npm --prefix apps/workspace ci
npm --prefix apps/workspace run build
local/desktop-build-venv/Scripts/python.exe apps/desktop/scripts/build-backend.py
python apps/desktop/scripts/fetch-mysql-client.py --platform win32-x64
cd apps/desktop
npm ci
npm run package:win
npm run smoke -- dist/win-unpacked
```

PyInstaller does not cross-compile, so this cannot be built on a Mac. The
installer is unsigned: SmartScreen says "Windows protected your PC" until you
choose More info, then Run anyway. It installs for the current user without an
administrator prompt, under `%LOCALAPPDATA%\Programs\myflames-desktop`, with Start menu
and desktop shortcuts and an uninstaller in Settings > Apps. Its data lives in
`%APPDATA%\myflames-desktop`, separate from development data.

Releases attach this installer (not code signed) and its `.sha256` from the workflow run of the release commit. In-place updates stage that installer after checking it against the release's SHA-256; when the app quits, after the backend stopped, it runs the installer from the updates folder detached, without a shell (`<setup>.exe --updated /S`, silent, keeping the app's data, plus `--force-run` after **Restart to update** so the new version opens). The update is verified through HTTPS from GitHub's release hosts and the SHA-256 published in the same release. The GitHub installer and the app it installs are not code signed; the Microsoft Store package below is signed by the Store.

## Build the Microsoft Store package

Windows signing goes through the Microsoft Store: the Store signs every
package it certifies, so the package is built unsigned and no certificate is
needed. The app is live in Partner Center as an "MSIX or PWA app" (Store ID
`9NS0NZGL63LF`, Windows 10 version 1809 / build 17763 or later, Package Family
Name `ViniciusGrippa.myflames_y4hxs55rx2ny4`); `electron-builder.json` holds its
identity in the `appx` block (`ViniciusGrippa.myflames`, publisher
`CN=35BCFD17-431E-4B7E-96F0-26EA1AB52B4E`), and the Store rejects an upload
with any other identity.

After the installer steps, the `Windows desktop` workflow runs
`npm run package:win:store` (electron-builder's `appx` target), checks the
package (identity, publisher, version `<version>.0`, the `runFullTrust`
capability, no signature, and tile images identical to `build/appx`) and
uploads `myflames-<version>-windows-x64-store.appx` with its `.sha256` as the
`myflames-windows-x64-store` artifact. On `push` to `master` and
`workflow_dispatch` (never on `pull_request`), a separate `store-wack` job
downloads that artifact, signs a copy with a throwaway self-signed code-signing
EKU certificate matching the Publisher CN, installs it, runs `appcert.exe`,
passes only when `OVERALL_RESULT` is `PASS` or `WARNING` (failing the job on
`FAIL`, missing, `UNKNOWN` or any other value), uploads
`windows-store-wack-report` with `if: always()` (without uploading the signed
copy), and removes the package (if the hosted runner cannot run `appcert.exe`,
the job prints one clear line). The job sets `continue-on-error: true`, so WACK
is advisory in CI (keeping the `Windows desktop` run green for GitHub releases
and `fetch_store_package.py`) and instead gates Store submission through
`scripts/store_submit.py`. The package needs `makeappx.exe`,
so it builds only on Windows, after the same steps as the installer. It is for
Store submission and lab sideloading only: releases never attach it
(`check_release_assets.py` refuses `.appx` and `.msix`).

The tile images in `build/appx` (the one tracked folder under `build/`) are
rendered from `docs/brand/myflames-app-icon.svg` on a transparent background.
A missing tile would fall back to electron-builder's sample placeholder, which
the Store rejects; `test/packaging.test.cjs` checks every name and size.

A copy installed from the Store differs from the NSIS install:

- Updates come from the Store. Electron sets `process.windowsStore`, in-place
  updates are off, and Software update shows "The Microsoft Store installs
  updates for this copy of myflames." without **Download update** (the GitHub
  installer would add a second, separate copy).
- A Store copy keeps its data in its own folder, `myflames-desktop-store`
  (under `%APPDATA%` and, for updates, tools and runtime files,
  `%LOCALAPPDATA%`), and Windows creates both in the package's private
  `LocalCache` (user data sits at
  `%LOCALAPPDATA%\Packages\ViniciusGrippa.myflames_y4hxs55rx2ny4\LocalCache\Roaming\myflames-desktop-store`).
  It never opens an NSIS install's `myflames-desktop` folder:
  Windows would change existing files there in place but put new ones (a
  SQLite journal, the vault's temporary file) in the package folder. So a
  Store copy does not share saved connections with an NSIS install, and
  uninstalling it removes its data.
- The app resolves each data folder's real path after creating it
  (`createDataFolder` in `backend.cjs`). Resolved before, the path pointed
  outside the package folder and the backend's isolation check refused to
  start ("Desktop backend data must remain inside its isolated application
  directory", seen in the lab on 2026-12-01).

To test the package before a submission, on a Windows machine with Developer
Mode on (Settings > System > For developers), in PowerShell:

```powershell
Rename-Item myflames-<version>-windows-x64-store.appx store.zip
Expand-Archive store.zip store
Add-AppxPackage -Register .\store\AppxManifest.xml
# Open myflames from Start; when done:
Get-AppxPackage ViniciusGrippa.myflames | Remove-AppxPackage
```

Check that the backend starts, saved connections and bundled clients work, an
SSH tunnel connects, a dump, restore and clone run and stop on quit, a
downloaded tool runs, and Software update offers no download.

The Store signs whatever is uploaded, so a release submits the package built
for the release commit itself, never one from a pull request run or another
commit. When the GitHub release `v<version>` is published, `docs-sync.yml`'s
`store` job dispatches the `Microsoft Store` workflow
(`.github/workflows/store-submit.yml`) on `master` with publish mode
`immediate`; it can also be run by hand (`dry_run: true` runs `rehearse`
without secrets and writes `plan.json`; `dry_run: false` runs in the
`microsoft-store` environment, deployable only from `master`). The workflow invokes `scripts/store_submit.py`, which
reuses `scripts/fetch_store_package.py` to download and verify the package from
the release commit's successful `master` push run of `Windows desktop`,
downloads `windows-store-wack-report` from that same run and refuses to submit
unless `wack-report.xml` reports `PASS` or `WARNING` (so WACK is advisory in CI
and gates submission through `store_submit.py`), builds
release notes from `docs/release-notes/<version>.md` and certification notes
from `apps/desktop/store/notes-for-certification.txt`, fetches the Store listing
text, screenshots and icon from `apps/desktop/store/listing.json` at the
validated release commit as data through the GitHub contents API (so a listing
change merged to `master` later does not block submitting that release when the
live `store` job checks out `master`, and validated before package download or
Store requests), uploads the `.appx` and the listing images
inside a zip via Azure Blob REST, commits the submission with `Manual` or
`Immediate` publish mode, and polls status. The workflow's `listing` action
submits only the listing (text, screenshots and icon committed at a given
commit on `master`), sets What's new from `docs/release-notes/<version>.md` at
that commit (its `version` input names the page), and keeps the published
package and certification notes. API-created submissions must be
updated and committed through the API rather than Partner Center, and each
package submission needs a higher `<version>.0` than the last; see
[Microsoft Store submission](../../docs/DEVELOPER_REFERENCE.md#microsoft-store-submission)
for the full CLI, workflow, redaction and refusal contract. To download and
verify the Store package manually instead:

```sh
python3 scripts/fetch_store_package.py <release commit, full SHA> local/store-<version>
```

It picks the successful push run of `Windows desktop` on master for that
commit, downloads its `myflames-windows-x64-store` artifact into the new
folder and checks the package against its `.sha256`, the identity above and
the commit's version; when any check fails it deletes the download.

## Build the Linux packages

The `Linux desktop` workflow (`.github/workflows/linux-desktop.yml`) builds
`myflames-<version>-linux-x64.AppImage`, `myflames-<version>-linux-x64.deb`,
and `myflames-<version>-linux-x64.rpm` on a GitHub-hosted Ubuntu 22.04 runner
for each pull request and push to master that touches `apps/desktop`,
`apps/workspace`, or `myflames`, and on demand (Actions > Linux desktop > Run
workflow). It builds the workspace UI, compiles the Python 3.14 backend inside
a Rocky Linux 9 container (`glibc 2.34` floor) with a pinned standalone CPython
3.14 build and `--require-hashes`, runs `npm test`, fetches the `linux-x64`
MySQL client (cached by its SHA-256), packages with `package:linux` using the
static type 2 AppImage runtime (`toolsets.appimage=1.0.3`, which does not need
host `libfuse2`), runs the unpacked smoke under `xvfb-run`, installs, verifies,
smoke-tests, and removes the `.deb`, verifies the AppImage runtime, checks that
neither `AppRun` nor the `.desktop` entry passes `--no-sandbox`, smoke-tests
the extracted AppImage, validates `.rpm` metadata and `Recommends`, and uploads
all three packages, their `.sha256` files, and `linux-install-evidence.json` as
the `myflames-linux-x64` artifact.

To build on a Linux x86_64 host instead (glibc 2.34+, Python 3.14, Node.js
22.12 or newer, `rpm` and `xvfb` installed), run from the repository root:

```sh
python3 -m venv local/desktop-build-venv
local/desktop-build-venv/bin/python -m pip install --require-hashes -r apps/desktop/requirements-build.txt
npm --prefix apps/workspace ci
npm --prefix apps/workspace run build
local/desktop-build-venv/bin/python apps/desktop/scripts/build-backend.py
cd apps/desktop
npm ci
npm run package:linux
xvfb-run -a npm run smoke -- dist/linux-unpacked
```

`package:linux` fetches the pinned `linux-x64` MySQL 8.4 LTS client
(`mysql-8.4.13-linux-glibc2.28-x86_64-minimal.tar.xz`), copies
`build-resources/linux/AppRun` to `build/AppRun` (mode `0755`), and runs
`electron-builder --linux --x64 --publish never` to produce all three formats
in `apps/desktop/dist/`.

Each package contains Electron, the PyInstaller Python 3.14 backend
(`resources/backend/myflames-backend`), the built workspace assets, the bundled
MySQL 8.4 client (`resources/mysql-client/bin` with shared libraries in
`lib/private`), `install-kind.cjs` (runtime detection of `appimage` vs
`package`), the `myflames.desktop` entry (`StartupWMClass=myflames`), and the
license files under `resources/licenses`. The custom `AppRun` launcher is used
by the AppImage (it never passes `--no-sandbox`, and when unprivileged user
namespaces are restricted it prints the AppArmor profile commands only for an
accepted path, otherwise asking the user to move or rename the AppImage to a
private folder such as `~/Applications`); `.deb` and `.rpm` include `AppRun`
root-owned, but their desktop entries do not use it.
The `.deb` and `.rpm` packages recommend only `zenity` for file dialogs (saved
passwords stay in myflames' own encrypted vault on every platform, so neither
needs libsecret). Both keep electron-builder's
default `afterInstall` hook for sandbox setup, which adds an AppArmor profile
only where AppArmor is enabled and its parser accepts the profile. Packaged
configuration and workspace data live in `$XDG_CONFIG_HOME/myflames-desktop`
(default `~/.config/myflames-desktop`), unless `MYFLAMES_DESKTOP_DATA` overrides
the data root; otherwise updates, downloaded tools and runtime files use a
trusted absolute `$XDG_DATA_HOME/myflames-desktop`, then a trusted
`~/.local/share/myflames-desktop`, and finally the app's data folder.
