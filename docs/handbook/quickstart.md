# Installation & first steps

myflames is a desktop performance workspace for MySQL, MariaDB, Percona Server for MySQL, VillageSQL and AliSQL (including DuckDB tables on MariaDB with `mariadb-plugin-duckdb` and on AliSQL with `duckdb_mode`). You can start with the built-in sample plan or an exported JSON execution plan before connecting to a server.

## Install and update

### macOS, Apple Silicon

Download `myflames-3.8.0-macos-arm64.dmg` from [official downloads](https://github.com/vgrippa/myflames/releases/latest), open it, and drag `myflames.app` to Applications. Open `myflames.app` from Applications; it is signed with a Developer ID and notarized by Apple.

A macOS Intel binary is not advertised in this release. Application data lives under `~/Library/Application Support/myflames-desktop`.

### Windows x64

Install [myflames from the Microsoft Store](https://apps.microsoft.com/detail/9NS0NZGL63LF) (Store ID `9NS0NZGL63LF`) on Windows 10 version 1809 (build 17763) or later. Microsoft signs the Store copy, so there is no SmartScreen prompt, and the Store installs its updates (the app's own updater is off and Settings shows "The Microsoft Store installs updates for this copy of myflames."). It keeps its data in `myflames-desktop-store` inside the package at `%LOCALAPPDATA%\Packages\ViniciusGrippa.myflames_y4hxs55rx2ny4\LocalCache\Roaming\myflames-desktop-store`; uninstalling the Store copy deletes it, and saved connections, history and settings do not move between the Store copy and the GitHub installer copy.

For PCs without the Store (such as Windows Server or PCs where the Store is blocked), download `myflames-3.8.0-windows-x64-setup.exe` from [official downloads](https://github.com/vgrippa/myflames/releases/latest) and run it. The installer is not code signed yet, so when Windows SmartScreen shows "Windows protected your PC", choose **More info**, then **Run anyway**. It installs for the current user without an administrator prompt and keeps its data in `%APPDATA%\myflames-desktop`.

Both Windows copies are tested on Windows 11 x64, and SSH tunnels stop with the app. Read [Server diagnostics & operations](server.md) and the [desktop reference](../DESKTOP.md) before running maintenance jobs.

### Linux x86_64

Linux x86_64 builds require glibc 2.34 or newer (RHEL, Rocky Linux, or AlmaLinux 9+, Ubuntu 22.04+, Debian 12+, and current Fedora). Download the format for your distribution from [official downloads](https://github.com/vgrippa/myflames/releases/latest):

- **Ubuntu and Debian (`.deb`)**: install with `sudo apt install ./myflames-<version>-linux-x64.deb` and remove with `sudo apt remove myflames`.
- **Fedora and RHEL-family (`.rpm`)**: install with `sudo dnf install ./myflames-<version>-linux-x64.rpm` and remove with `sudo dnf remove myflames`.
- **AppImage**: for other x86_64 distributions or installing without root. Make it executable and start it: `chmod +x myflames-<version>-linux-x64.AppImage && ./myflames-<version>-linux-x64.AppImage`.

To verify a Linux download, download `apps/desktop/build-resources/linux/myflames-release-key.asc` at the release tag, check its fingerprint (`B65445DB4B3F668BC48CD0AAD8EAB77993B2C0D8`), and import it with `gpg --import myflames-release-key.asc`. Verify the checksum list with `gpg --verify myflames-*-linux-x64-SHA256SUMS.asc myflames-*-linux-x64-SHA256SUMS`, then check your downloaded `.deb`, `.rpm`, or AppImage with `sha256sum --check --ignore-missing myflames-*-linux-x64-SHA256SUMS`. For the AppImage, you can also verify its detached signature with `gpg --verify myflames-*-linux-x64.AppImage.asc myflames-*-linux-x64.AppImage`; for the `.rpm`, import the key with `sudo rpm --import myflames-release-key.asc` and run `rpm --checksig myflames-*-linux-x64.rpm`.

myflames runs only with the Chromium sandbox enabled and refuses to start with `--no-sandbox` or other sandbox-disabling switches. Where AppArmor is enabled and its parser accepts the profile (such as Ubuntu 24.04, which restricts unprivileged user namespaces by default), the `.deb` and `.rpm` install script adds an AppArmor profile during installation. If you use the AppImage on such a system, myflames prints the AppArmor profile commands only for an accepted path (plain characters, owned by you or root, with no folder above it that other users can write); otherwise it asks you to move or rename the AppImage to a private folder such as `~/Applications`.

Configuration and workspace data live under `$XDG_CONFIG_HOME/myflames-desktop` (default `~/.config/myflames-desktop`), unless `MYFLAMES_DESKTOP_DATA` overrides the data root. Saved connection passwords use `credentials.vault` and `vault.key` (mode `0600`) in `backend-home/.myflames` under that data folder, the same encrypted vault the macOS and Windows apps use. Native file dialogs use `zenity` (`kdialog` is also supported for Save as); the `.deb` and `.rpm` packages recommend `zenity`. Updates, downloaded tools and runtime files use a trusted absolute `$XDG_DATA_HOME/myflames-desktop`, then a trusted `~/.local/share/myflames-desktop`, and finally the app's data folder.

### Updates and news

myflames checks GitHub for a newer release when it opens and once a day while **Settings** > **Updates and news** > **Check for updates automatically** is on (the default); on Windows, a Microsoft Store copy does not check GitHub automatically. Choose **Check for updates** in **Settings** > **Updates and news** (the version beside the myflames name at the top of the sidebar opens it) or in **Settings** > **About myflames** to check on demand.

When a newer release is available, a badge beside the logo at the top of the sidebar (or **Update…** beside the update status, or **Update available…**, in **Settings** > **Updates and news**) opens **Software update**. Choose **Update** to download and verify the release against its published SHA-256, then **Restart to update**, or let it install the next time you quit. On macOS, keep `myflames.app` in Applications so it can update in place; otherwise **Download update** saves the installer to your Downloads folder. On Windows, a Microsoft Store copy is updated by the Store (it does not check GitHub automatically and the app's own updater is off); for a GitHub installer copy, the staged installer runs silently after the app quits. On Linux, an AppImage updates itself in place (keep it in a private writable folder such as `~/Applications`), while `.deb` and `.rpm` installs show an update notice that links to `https://github.com/vgrippa/myflames/releases/latest`.

While **Home** is open, the **News** pane reads MySQL and MariaDB headlines from Planet MySQL and the MariaDB Foundation over HTTPS and caches them for six hours. Choose **Refresh news** to fetch them again, or turn off **Settings** > **Updates and news** > **Show MySQL and MariaDB news on Home** to stop news requests.

## Connect to a server

The packaged app bundles the official MySQL 8.4 LTS client (`mysql` and `mysqldump`) and discovers installed MySQL, MariaDB and MySQL Shell tools on your computer. For each server it prefers tools of the same engine and major.minor series, then the nearest newer series, then the newest older series with a warning; within a series, authentication-plugin support comes first, then the newest patch, then installed tools ahead of the bundled client. MariaDB accounts using `ed25519` or `parsec` authentication and MariaDB dumps (`mariadb-dump`) require an installed MariaDB client.

Open **Settings** > **Client tools** > **Client tools…** to inspect which programs handle queries, dumps, restores and MySQL Shell jobs for the connection in use. MySQL and MariaDB each default to **Automatic (best match for each server)** or let you pin an installation; a pinned path that stops working stays selected with its error instead of switching silently. When no usable MySQL Shell is on this computer, the dialog's **MySQL Shell** section offers **Get MySQL Shell** (or **Get MySQL Shell 9.7.0** when an installed copy is older than 9.7.0) to download Oracle's pinned MySQL Shell 9.7.0 archive into myflames's data folder and verify its SHA-256 checksum before anything runs (see [Get MySQL Shell](howto-server.md#get-mysql-shell)). When a read fails for a missing client or authentication plugin, **Choose client tools…** opens the same dialog.

On **Home** in **Connections**, choose **Add connection** (or open the **Connection in use** picker in the top bar and choose **New connection…**):

1. Enter **Host**, **Port**, **User**, **Password** and an optional **Default database** (pasting a `host:port` value or `mysql://` URL into **Host** fills the matching fields).
2. Choose a connection **Type**: **Production** (the default, which asks before every change) or **Development** (which asks before risky changes). Turn on **Read-only** to refuse every change on this connection.
3. Expand **TLS settings** to set **TLS mode** (`PREFERRED`, `REQUIRED`, `VERIFY_CA`, `VERIFY_IDENTITY` or `DISABLED`) and an optional **CA file path**. Only `VERIFY_CA` and `VERIFY_IDENTITY` check the server, so only they protect the password from an active network attacker; `PREFERRED` and `REQUIRED` encrypt the connection without checking who answers. Expand **Connect through SSH** when the database is reached through an SSH host; myflames uses your system `ssh`, `~/.ssh/config` aliases, keys and agent.
4. Set an optional **Topology** name (up to 80 characters) when this server belongs to a replication pair, cluster, ProxySQL tier or Readyset tier that you want topology views to read together. myflames never logs in to a saved connection outside the **Topology** of the connection in use (see [Connection policies & write safety](safety.md)).
5. Choose **Test connection** to verify connectivity and load the database list, then choose **Save connection** (which asks **Also save the password?**: **Save with password** stores it encrypted on this computer, and **Settings only** saves the connection without a password) or **Use without saving**.

**Home**'s **Connections** table shows each saved connection's **Type**, `user@host:port` target, **Database** (tooltip "Default database") and **Server** readiness facts (product, version, replication or cluster role, read-only state and Performance Schema state), kept across restarts and marked stale while offline. Choose **Check now** from a connection row's menu, run **Test connection**, or pick the connection in **Connection in use** to refresh those facts.

### Import saved connections

To bring existing connections over from MySQL Workbench or DBeaver, go to **Home** > **Connections**, open the **Connections menu** (`⋯` beside **Add connection**), and choose **Import from MySQL Workbench or DBeaver…**.

In **Import connections**, pick **MySQL Workbench** (`connections.xml`) or **DBeaver** (`data-sources.json`) in **From**. If your connection file is not in its default folder, choose **Choose file…** to select it. Review the preview rows, where duplicate names and endpoints are unchecked with the reason shown, then choose **Import** (for example **Import 3 connections**). Password stores and SSH keys are never read: imported connections are saved as **Production** with TLS mode `PREFERRED`, an empty **Topology**, and no saved password, so review their TLS and SSH settings and run **Test connection** before using them.

## Inspect your first plan

To try myflames before connecting to a database, go to **Home** and choose **Explore sample plan** under **Recent work**, or choose **Import plan** in the top bar (you can also drag a `.json` file onto **Home** or **Plans**). In **Import an execution plan**, choose a file or paste `EXPLAIN ANALYZE FORMAT=JSON`, `EXPLAIN FORMAT=JSON`, MariaDB `ANALYZE FORMAT=JSON` or a myflames capture `.json`, then choose **Analyze plan**.

In **Plans**, switch between **Visual Explain**, **Flame graph**, **Execution tree**, **Bar chart** and **Stats**. Select an operator in a chart (or a table or operator row in **Stats**) to inspect its timings, row estimates and advisor findings, or switch from **Explore** to **Compare** in the top bar to compare two plans side by side.

To share a plan, open **Export** in **Plans** and choose **HTML report** or **JSON**. **Hide literal values** replaces SQL and condition literals with `?` while keeping object names, counts and timings; inspect the file before sharing it.

## Run your first query

1. Open **Query editor** in the sidebar (or choose **Write SQL** on **Home**).
2. Check the **Connection in use** pill in the top bar and pick a **Database** in the editor toolbar.
3. Enter a `SELECT` statement and choose **Run** (`⌘Return` on macOS, `Ctrl+Enter` on Windows and Linux) to inspect the result rows below the editor.
4. Choose **Explain** (`⌘E` on macOS, `Ctrl+E` on Windows and Linux) to run the server's `EXPLAIN` in **Table**, **Tree** (MySQL 8.0.16+) or **JSON** format, then choose **Explore** in the Explain result to open the visual plan in **Plans**.
5. On MySQL 8.4+ and MariaDB 10.11+, choose **Run analysis** (`⇧⌘E` on macOS, `Ctrl+Shift+E` on Windows and Linux) to execute the `SELECT` inside a read-only transaction and capture measured operator timings.

## Navigate the workspace

### Command palette

Choose **Search…** in the top bar or press `⌘K` on macOS (`Ctrl+K` on Windows and Linux) to open the **Command palette** (`Search or jump to…`).

- When the search field is empty, **Recent** lists the last places and views you visited.
- Typing filters every sidebar place (**Places**, including **Topology · Cluster**), **Server** and **Workload** view, **Compare** (**Plans**), **Full analysis** (**Tuning**), **Theme:** option (**Appearance**), workspace action (**Import plan**, **Audit log**, **Account and privileges**, **New connection**, **Settings**), and **Query editor** tab action (**Rename query tab**, **Format SQL**, **Find**, **Find and replace**, **Go to line**, **Save query…**).
- When a server is connected, typing two or more characters also searches databases, tables, views, sequences, procedures, functions, triggers and events on the connection in use. Choosing a database, table, view or sequence reveals it in the **Query editor**'s **Schemas** browser; choosing a routine, trigger or event opens its `SHOW CREATE` statement in a new **Query editor** tab without running it.

Use **Back** and **Forward** (`⌘[` and `⌘]` on macOS, `Alt+Left` and `Alt+Right` on Windows and Linux) to step through visited places, **Server** and **Workload** views, **Topology** tabs, query tabs and open plans.

### Appearance

Open **Settings** from the gear at the bottom of the sidebar (`⌘,` on macOS, `Ctrl+,` on Windows and Linux) and choose **Appearance**, or open **Search…** and type `Theme:`. Available themes are System, Light, Dark, Fire, Digital Rain, Neon Grid, Dracula, Nord, Solarized Light, Solarized Dark, Tokyo Night, Gruvbox Dark, Catppuccin Mocha, Catppuccin Latte, GitHub Light, GitHub Dark and One Dark. System follows your operating system's light or dark appearance, and your choice is saved on this computer across navigation, tables, dialogs, the **Query editor** and charts.

Editor palettes keep readable text and selection contrast. Chart operator colors, status indicators, and **Production** (purple) and **Development** (teal) connection colors keep their meaning in every theme. Each theme card in **Settings** > **Appearance** names its palette credit; application license and inspiration credits appear in **Settings** > **About myflames** at the bottom of the **Settings** list, and full third-party notices ship in the `NOTICE` file in the repository and app bundle.

In the **Text** group of **Appearance**, choose **Interface font** and **Interface text size** (**Smaller**, **Default**, **Large**, **Larger** or **Largest**, 12 to 16 px) for workspace text, and **Code font** and **Code text size** (**11 px** to **20 px**) for the **Query editor** and SQL or code blocks; **Restore default text settings** resets them to **System default**, **Default** and **13 px**. **Inter (included)** and **JetBrains Mono (included)** ship with the app; other supported fonts appear when they are installed on this computer. Steps are in [Settings and themes](howto.md#settings-and-themes).

### Sidebar and status bar

Drag the sidebar's right edge to resize it, or focus the edge and press Left or Right (hold Shift for larger steps). Double-clicking the edge or pressing Home or End restores the default width; narrow windows switch to a compact navigation rail. Sidebar and **Server** inspector widths, the **Server** view list mode, **Health** auto-refresh choices, the **Query editor** Explain format, and **File transfer** hidden-file and **Transfers**-panel choices persist across restarts.

Every screen shares one bottom status bar with the current connection's write-safety state, session facts and refresh status; narrow windows shorten these facts. The installed version sits beside the myflames name at the top of the sidebar; choose it for **Settings** > **Updates and news**, with the update status, **Check for updates** and **View releases**. On the compact rail the version text hides and the logo's tooltip names the version.

## Where to go next

Step-by-step how-to guides:

- [Query editor](howto.md): multiple cursors, suggestions, find and replace, themes, layout, and running and explaining SQL
- [Plans and schemas](howto-plans.md): exploring and comparing execution plans, and comparing or exporting schemas
- [Server and workload](howto-server.md): inspecting live health, sessions, locks, parameters and query digests
- [Connections and files](howto-connections.md): managing saved connections, topologies, Remote management and SSH/SFTP file transfer
- [Replication, clusters and proxies](howto-topology.md): inspecting Topology (clusters, maps and drift), Replication, ProxySQL and Readyset

Workflows and reference:

- [Execution plans & comparison](plans.md)
- [Query editor & slow queries](queries.md)
- [Server diagnostics & operations](server.md)
- [File transfer and SSH](files.md)
- [Connection policies & write safety](safety.md)
- [Engine & platform compatibility](compatibility.md)
