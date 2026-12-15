# Connections and files

Task guides for saved connections, topologies and moving files over SSH. A saved connection is logged in to only when it is the connection in use or is in the same topology as the connection in use; the topology is your consent.

- [See all your connections](howto-connections.md#see-all-your-connections)
- [Group saved connections for topology reads](howto-connections.md#group-saved-connections-for-topology-reads)
- [Open a topology and work on any server](howto-connections.md#open-a-topology-and-work-on-any-server)
- [Edit a topology](howto-connections.md#edit-a-topology)
- [Move files between your computer and a server](howto-connections.md#move-files-between-your-computer-and-a-server)
- [Set up Remote management](howto-connections.md#set-up-remote-management)
- [Control a database service over SSH](howto-connections.md#control-a-database-service-over-ssh)
- [Import saved connections from MySQL Workbench or DBeaver](howto-connections.md#import-saved-connections-from-mysql-workbench-or-dbeaver)

## See all your connections

Use **Home** to view, organize and edit your **Topologies**, **Server connections**, **Database connections** and **SSH connections** in one place without opening any server session.

1. Open **Home** in the sidebar. Connections are grouped without mixing kinds: **Topologies**, **Server connections** (Remote management links), **Database connections** and **SSH connections**.
2. Switch between **Grid** (the default), **Stack** and **List** in the Connections header (which holds only the view switch and the **⋯** menu); myflames remembers your choice on this computer.
   - **Grid** shows one collapsible group per topology (in alphabetical order), followed by **Not in a topology** for connections outside any topology. Each group header has **Stack** (to open that topology in **Stack**), **Cluster actions** (on cluster topologies, to open **Topology** > **Cluster actions**, using the topology first when it is not in use), **Use topology** (to connect to every member as one connection on **Home**, or **Open Topology place** when in use), and Remote management readiness on cluster topologies (`Remote management on N of M members` or `Remote management on all N members`). Inside each group, **Database connections** and **SSH connections** appear as same-size tiles in separate rows; a **Server connection** appears as a **Remote management** chip on its database tile rather than a separate card. Any SSH connection that provides Remote management to a database connection in the same group is folded behind **Show N linked hosts** by default (the SSH row keeps routers and unlinked hosts; folded hosts expand automatically while a search is active or when a linked host is selected elsewhere, and the fold resets on restart).
   - **Stack** displays one topology at a time (or **Not in a topology**) from top to bottom by recorded role: **Routers** at the top when present, then **Primary** and **Secondaries** (InnoDB Cluster, Group Replication, ClusterSet), **Source**, **Source and replica** and **Replicas** (replication), **Nodes** (Galera and PXC), or **Database connections** (with **Role not read yet** for members whose role was not read yet), and **Other SSH connections** (or **SSH connections**) at the bottom. Each database tile tucks its linked SSH host directly beneath it as one unit (or offers **Link SSH host…** when unlinked). The banner at the top repeats the topology's kind, safety tags, readiness, **Cluster actions** and **Use topology** (or **Open Topology place**).
   - **Topology and member details from saved reads**: when every member of a topology has a matching saved identity from an earlier read, the topology header, **Stack** banner and inspector show its cluster kind and name (**Galera**, **Percona XtraDB Cluster**, **InnoDB Cluster**, **Group Replication**, **InnoDB ClusterSet**, or **Replication**); when nothing has been read yet or members disagree, they show **Kind not read yet**. Each database member tile shows only its last known role (`Primary`, `Secondary`, `Source`, `Replica`, `Source and replica`, or `Node`), while only the inspector shows **Last read `<time>`** when recorded. In an **InnoDB Cluster** or **InnoDB ClusterSet** topology, SSH members on a host listed in the cluster's saved router metadata are labelled **Router host** (other SSH members are labelled **SSH host**).
   - **Cluster topology suggestions**: when saved database connections share a cluster identity from earlier reads but are not in one topology together, **Grid** and **Stack** show a suggestion banner above the view (when any connection of that cluster is in the current scope) and the inspector shows a **Same cluster** section, each with **Create topology from this cluster**, which opens the topology editor pre-filled with those connections and the cluster's name. Each server reports its own cluster, so the editor shows what each one reported; the name is filled in only when they all report the same one. Check the members before you create the topology.
   - **List** stacks the four areas (**Topologies**, **Server connections**, **Database connections** and **SSH connections**) as separate sections, each with its heading, count and add button.
3. Narrow what is shown with the filter bar under the Connections header:
   - Use the **Show** picker to focus on **All connections** (the default in **Grid** and **List**), a single topology, or **Not in a topology** in **Grid** and **List**; in **Stack**, **Show** offers each topology and **Not in a topology** (defaulting to the topology in use, else the first topology by name, else **Not in a topology**). myflames remembers your last **Show** choice separately for **Grid**, **Stack** and **List**. Under a topology scope, the chosen topology always stays visible.
   - Type in **Search connections** to filter by name, target or service unit. In **List**, when the search hides items, counts show **N of M** (for example, `2 of 7`), where `M` counts what the chosen scope holds before the search (**Grid** and **Stack** show a plain count). In **Grid**, active searches also show folded linked SSH hosts so matching hosts stay visible. The **No connections yet** empty screen appears only when nothing is saved.
   - Selecting an item hidden only by the search keeps your current **Show** choice and clears the search (`Search cleared to show <name>.`). Saving or selecting an item outside the current scope switches **Show** to include it and displays a note (`Showing <scope> to include <name>.`).
4. Click any tile, topology header, **Stack** host plate or list row (plain click above 1040 px in the list) to open it in the inspector with its details, clickable related items and actions:
   - **Database connection**: **Use**, **Edit…**, **Link SSH connection…**, **Topology…** and **Delete…**.
   - **SSH connection**: **Edit…**, **Open in File transfer**, **Topology…** and **Delete…**.
   - **Server connection** (a database connection linked to an SSH connection on the same host): **Use**, **Edit database connection…**, **Edit SSH connection…**, **Link SSH connection…** (when stale, missing or Galera-only), **Remove link…**, and **Service actions** (**Check service**, **Restart…**, **Stop…** and **Start…**).
   - **Topology**: **Open**, **Edit topology…** and **Delete topology…**, plus on cluster topologies a **Cluster actions** section with **Open Cluster actions** (which uses the topology first if it is not in use and opens **Topology** > **Cluster actions**, where rolling restarts, recovery and per-member host commands run). **Cluster actions** on **Home** opens the topology even when its nodes are stopped, and the status line then says no member answered.
5. Double-click a database tile, **Stack** host plate or server row (or press Enter on its list row) to use it, double-click a topology header or row to open it in **Topology**, or double-click an SSH tile or row to edit it.
6. In **Grid** and **Stack**, use **Add** in the filter bar (**Database connection…**, **SSH connection…**, **Link SSH to a database connection…**, **Topology…**). In **List**, use each area's own add button: **New topology…** under **Topologies**, **Link SSH connection…** under **Server connections**, **Add connection** under **Database connections**, and **Add SSH connection…** under **SSH connections**.

![On Home, the Connections Grid shows the galera topology with its database tiles (carrying Remote management chips) and SSH connections; select the galera topology to see its Open Cluster actions button in the inspector, select galera-2's server connection to see its Service actions, press Esc, switch Show to mf-ic and then to Not in a topology, switch to List to see the four areas as sections, and type galera in Search connections to narrow every area.](../screenshots/howto-connections-overview.gif)

What you see: in **Grid**, topologies group their database and SSH tiles (with linked SSH hosts folded until needed); in **Stack**, one topology stacks top to bottom by role with each linked SSH host tucked under its database tile; and selecting an SSH tile in **Grid** outlines the database tiles it serves with a dashed accent border (a database tile names its linked host in a chip).

Good to know:

- The Connections area uses saved metadata only. It never opens a database or SSH connection to draw the views or list your connections.
- A **Server connection** is not stored separately: it represents a database connection's **Remote management** link to a saved SSH connection (at most one per database connection; one SSH connection may serve several database connections on the same host), or Galera node SSH settings configured in **Topology**'s **Cluster** view. When Galera node SSH settings and **Remote management** differ for a node, the inspector explains which one applies and provides a link to fix it.
- **SSH connections** shown here are the same saved SSH logins managed in **File transfer**.

Related: [Group saved connections for topology reads](howto-connections.md#group-saved-connections-for-topology-reads), [Set up Remote management](howto-connections.md#set-up-remote-management) and [Move files between your computer and a server](howto-connections.md#move-files-between-your-computer-and-a-server).

## Group saved connections for topology reads

Use this when **Topology** (including its **Cluster** view), **Replication**, **ProxySQL** or **Readyset** should draw the whole environment, not only the server you connected to: myflames may read other saved connections, but only ones in the same topology as the connection in use.

1. Open **Topology** (on a single server or its **Cluster** tab), **Replication**, **ProxySQL** or **Readyset**. The topology bar sits above the diagram (**Overview** in **Topology**'s **Cluster** view, or **Topology** in the other places) and says how cross-server reads are scoped.
2. When the bar says "No topology: myflames reads only this connection.", click **Create a topology…**. When it says saved connections are part of this topology, click **Review…** to see them, pre-ticked, with the evidence for each.
3. In the **Create a topology** sheet, name the **Topology**: the connection in use joins it (marked "This connection"). To add other saved connections, open **Review…** from the bar instead and tick the ones that belong to this environment.
4. Click **Add N to <topology>**.

![Open Topology on a connection with no topology, click Create a topology… in the topology bar, name the topology shop-pipeline, and click Add 1 to shop-pipeline so the topology bar displays the new topology.](../screenshots/howto-connection-group.gif)

What you see: the place re-reads and draws the full topology, and the topology bar lists which topology members were read, which were not reached and which failed. When the connection you opened belongs to another topology, the bar instead offers **Add to <topology>** and **Not now**.

Good to know:

- The topology is the consent. myflames logs in with saved passwords only to saved connections in the same topology as the connection in use, never to the connection in use itself, and to nothing when the connection in use is unsaved or has no topology. Removing a connection from the topology stops those reads.
- A topology needs at least one database connection and can also hold **SSH connections** (up to 16 database connections and up to 16 SSH connections; a connection belongs to at most one topology). The topology editor keeps database connections and SSH connections in separate lists, and a server connection belongs to a topology through its database connection. Opening a topology reads database members only; SSH members are listed and drawn, never read.
- Suggestions are found without logging in to other servers, from identities remembered when you opened a connection and from addresses the open server reports.
- You can also manage a topology's database and SSH members from **Home** using **New topology…**, **Edit topology…**, or **Topology…** in a connection's inspector (or edit a database connection's **Topology** field and click **Save connection**).

Related: [Topologies and consent](safety.md#topologies-and-consent).

## Open a topology and work on any server

Use this when your saved connections belong to one cluster or replication group and you want to open the topology once, then pick which server each view or query tab works on.

1. Open the **Connection in use** picker in the top bar.
2. Under **Topologies**, click the topology you want to open (each row shows its server count and write-safety tags). You can also connect to or open a topology directly from **Home** (**Use topology**, **Open Topology place** or **Open** in the topology inspector or **List** view, which switches straight to the **Topology** place), or start a new topology there with **Add** > **Topology…** (**New topology…** in **List**; see [Create a topology from Home](howto-topology.md#create-a-topology-from-home)).
3. Open a single-server place such as **Server**, **Workload**, **Tuning**, **Database diagram** or **Query editor**.
4. In the **Server:** picker in the view header or the **Query editor** tab bar, keep the default server (it starts on the primary or replication source, or the first member when none is marked primary or source) or choose another member of the topology.
5. In **Query editor**, click **+** (**New query tab**) to open a tab bound to the member chosen in **Server:**; each tab shows ` · <connection>` after its name and keeps running on that server even if you later change **Server:** for new tabs.

![Open the Connection in use picker, choose a topology under Topologies to open it as one connection, open a single-server place or Query editor, and use the Server: picker and New query tab to work on individual members of the topology.](../screenshots/howto-group-open.gif)

What you see: the top bar and window status bar show `Topology <topology> · <N> servers` under the strictest write safety of the topology's members, and every single-server view header shows **Server:** alongside the member it reads (`<connection> · <host>:<port> · <ROLE>` when the role is known). **Server** views and **Query editor** keep their own **Server:** choice while the topology stays open.

Good to know:

- The strictest write safety wins across the topology: if any member in the topology is **Production**, the whole topology is **Production** and asks for confirmation before every change, even when you work on a **Development** member. The topology is **Development** only when every member is **Development**. A member with **Read-only** turned on still refuses every change on that server, and the topology row shows **Read-only** when every member is read-only.
- Only saved connections that belong to the topology appear in **Server:**. Other servers seen in the cluster or replication environment are never listed or logged in to until you save them and add them to the topology.
- An open topology lives in memory for the current window. If you switch to a single connection or reopen the app (which restores the active member as a plain connection), a **Query editor** tab that was bound to a topology member shows `This tab ran on <member>, which is not open now.` and refuses **Run**, **Run all**, **Explain** and **Run analysis** until you open the topology again or click **Use this connection** to run the tab on the connection in use.

Related: [Edit a topology](howto-connections.md#edit-a-topology), [Topologies](server.md#topologies) and [Topologies and consent](safety.md#topologies-and-consent).

## Edit a topology

Use this to rename a topology, add or remove saved connections, or delete the topology without deleting its saved connections.

1. Open the topology editor from any of three places: click **Edit topology…** beside the topology under **Topologies** in the **Connection in use** picker, click **Edit topology…** in the window status bar while a topology is open, or open **Home** and select the topology to click **Edit topology…** in its inspector (or beside it under **Topologies** in **List** view).
2. In **Edit topology `<topology>`**, edit **Topology name** if you want to rename the topology.
3. Check or uncheck saved connections in the list to add or remove members (a connection that belongs to another topology notes `Moves it from topology <other>`), then click **Save topology**. To add topology suggestions with the matching servers pre-ticked and their evidence shown, open **Topology** (its **Cluster** view), **Replication**, **ProxySQL** or **Readyset**, click **Review…** in the topology bar, and click **Add `<N>` to `<topology>`**.
4. To remove the topology itself, click **Delete topology…** at the bottom of **Edit topology `<topology>`**, then click **Delete topology** in **Delete topology `<topology>`?**.

![Open Edit topology… from Topologies in the Connection in use picker, the window status bar or Home, update Topology name or check and uncheck saved connections in the list, and choose Save topology or Delete topology….](../screenshots/howto-group-edit.gif)

What you see: saving updates the topology at once across the picker, **Home** and any open topology. Deleting the topology removes only the topology; its saved connections and their saved passwords stay on this computer, and if the topology was open, its active member stays in use as a plain connection.

Good to know:

- A topology must contain between 1 and 16 saved connections: unchecking every connection (`A topology needs at least one saved connection.`), checking more than 16 (`A topology can contain at most 16 saved connections. Uncheck <N> to save.`), or leaving **Topology name** empty keeps **Save topology** disabled, and a name already used by another topology is refused.
- When you remove a member that **Server**, **Workload**, **Tuning** or **Database diagram** was viewing, those open views move to the topology's primary or source and show `<member> is not in this topology any more; its views moved to <primary>.` in the header. If you remove the active member of the open topology, the topology moves to the remaining primary or first member.
- In **Query editor**, a tab bound to a removed member does not switch servers on its own: it shows `<member> is not in this topology any more. Pick a server for this tab to run it.` and refuses **Run**, **Run all**, **Explain** and **Run analysis** until you choose a remaining member in **Pick a server…** (if the tab already had an open session, **Stop** and **Roll back** still work so you can release an open transaction).

Related: [Open a topology and work on any server](howto-connections.md#open-a-topology-and-work-on-any-server), [Group saved connections for topology reads](howto-connections.md#group-saved-connections-for-topology-reads) and [Topologies and consent](safety.md#topologies-and-consent).

## Move files between your computer and a server

Use this to copy logs, dumps or configuration files between this computer and a server over SSH, without giving myflames any new credentials.

1. Open **File transfer** in the sidebar.
2. Click **New SSH connection** (or **New** above the **SSH connections** list when you already have some).
3. Fill **Host**, **Port** and **User**, or pick a **Start from** entry: a saved database connection copies its host (and its SSH port and user when it uses an SSH tunnel), and a ~/.ssh/config alias fills **Host** with the alias, whose settings apply when connecting. Choose the sign-in under **Authentication**.
4. Click **Test connection**. On the first connection to a server, compare the fingerprint in the **Trust <host>?** sheet and click **Trust and connect**.
5. Click **Save**, then select the connection in the list.
6. Select files in **This computer** or in the server pane and click **Upload** or **Download**, or drag rows from one pane to the other.
7. Watch progress in the **Transfers** panel below the panes.

![Open File transfer, click New SSH connection, copy Host from a saved database connection with Start from, type the User and keep the SSH agent sign-in, click Test connection, compare the fingerprint under Trust dev.example? and click Trust and connect, click Save, select mysql-error.log in the server pane and click Download, then watch the transfer finish in the Transfers panel.](../screenshots/howto-file-transfer.gif)

What you see: the two panes show this computer and the server side by side; each transfer lists its progress, rate and time left when known, with **Cancel** while it runs and **Retry** after a failure.

Good to know:

- **File transfer** never opens an SSH connection by itself: on a first visit with nothing remembered, or after the remembered connection is deleted (including from **Home**), choose one from the list by clicking it, pressing Enter or opening its menu and choosing **Open** (a remembered connection that still exists reopens when you return).
- File transfer uses your own SSH config, keys and agent; it does not use the database connection in use.
- On Windows, uploads and downloads are not available yet.

Related: [File transfer and SSH](files.md).

## Set up Remote management

Use this to pair a saved MySQL or MariaDB connection with a saved SSH login to the same Linux `systemd` host, so **Server** > **Setup** > **Service**, **Topology** > **Cluster actions** and **Home** > **Connections** can inspect the database service, verify same-server proof and run reviewed service or cluster host actions.

1. Add and test the host's SSH connection in **File transfer** first so its host key is trusted in `~/.myflames/ssh_known_hosts` (see [Move files between your computer and a server](howto-connections.md#move-files-between-your-computer-and-a-server)). Remote management never trusts an unknown host key automatically and refuses `@cert-authority` entries or SSH proxy and local-command overrides. Use an SSH user name other than `ALL` (any case), because `ALL` conflicts with the `sudoers` `ALL` keyword.
2. Open **Home**, select the database connection and click **Edit…** (or fill in a new connection and click **Save connection** first; until the connection is saved, **Remote management** shows `Save the connection first.`).
3. Expand **Remote management** below **Connect through SSH**.
4. Under **SSH connection**, keep the suggested SSH connection if one matches the database host (`Suggested: Same host as this connection. Not saved until you click Save link.`) or SSH tunnel host (`Suggested: The SSH tunnel's host. Not saved until you click Save link.`), or pick another saved SSH connection. Click **Open File transfer** at the bottom of the section if you need to add or trust an SSH connection first.
5. Leave **Service unit** empty to auto-detect (`mysqld.service`, `mysql.service`, `mariadb.service`), or enter a specific unit name ending in `.service` (such as `mysqld.service`). Always enter the normal database unit, never `mysql@bootstrap.service` (which is a Percona XtraDB Cluster bootstrap unit and cannot be managed with normal **Restart…**, **Stop…** or **Start…** actions).
6. Click **Save link** to store the link locally (**Check** stays disabled until a link is saved, and always tests the saved link).
7. Click **Check** while SQL is running to read the host once over SQL and SSH, establish live same-server proof, save `last_proved` locally and check per-verb passwordless `sudo` readiness. Saving `last_proved` while the server is healthy is required before you can run **Start…**, **Start / Rejoin…** or **Bootstrap Primary…** later while SQL is stopped. If the host uses a custom unit or multiple units are installed, pick a detected unit in **Service unit**, then click **Save link** and **Check** again.
8. Add passwordless `sudo` (`NOPASSWD:`) on the host for the verbs you want to run, using the exact `sudoers` line shown when unavailable (non-lowercase SSH usernames such as `"DBA"` are quoted automatically):
   - **Normal service units** (**Restart…**, **Stop…**, **Start…**, **Start / Rejoin…**, **Rolling restart…** and **Recovery advisor** normal starts):
     `<user> ALL=(root) NOPASSWD: /usr/bin/systemctl restart <unit>, /usr/bin/systemctl start <unit>, /usr/bin/systemctl stop <unit>, /usr/bin/systemctl start --no-block <unit>` (using `/bin/systemctl` if the host reports `/bin/systemctl`).
   - **MariaDB Galera bootstrap** (**Bootstrap Primary…** on `mariadb.service`):
     `<user> ALL=(root) NOPASSWD: /usr/bin/galera_new_cluster` (or `/bin/galera_new_cluster`).
   - **Percona XtraDB Cluster bootstrap** (**Bootstrap Primary…** via `mysql@bootstrap.service`):
     `<user> ALL=(root) NOPASSWD: /usr/bin/systemctl start mysql@bootstrap.service, /usr/bin/systemctl stop mysql@bootstrap.service` (using `/bin/systemctl` if reported). Also ensure `mysql@bootstrap.service` is disabled (`systemctl disable -- mysql@bootstrap.service`) so `systemctl is-enabled -- mysql@bootstrap.service` (run without `sudo`) reports `disabled`.

![On Home, select Dev MySQL in the List and click Edit…, expand Remote management to find the suggested SSH connection dev host (Same host as this connection), click Save link, then click Check to read Same server: Proved and Sudo ready.](../screenshots/howto-remote-management-link.gif)

What you see: the form shows **Same server: Proved** (or **Same server: Warning**, **Same server: Failed** or **Same server: Unknown**) with the unit name and reason, plus **Sudo ready**, **Sudo denied**, **sudo missing** or **Sudo unknown** (or **SSH error**, **Not systemd**, **Link needs review** or **Not linked**). Opening **Server** > **Setup** > **Service** or clicking **Check service** under **Server connections** on **Home** shows the service details, **Same-server checks**, per-verb `sudo` readiness (`restart`, `start`, `stop`), and the exact `sudoers` line with **Copy** whenever passwordless `sudo` is unavailable.

Good to know:

- If you change the SSH connection's host or port in **File transfer**, the link shows as stale with the reason **The SSH connection's host or port changed. Link it again.** The link form then starts with no SSH connection chosen: choose one and click **Save link** (and, for a Galera node, save its node SSH settings again in **Topology**'s **Cluster** view) before the next check. Changing only the SSH user keeps the link but turns off **Use sudo -n**.
- As a second way to link, click **Link SSH connection…** in the **Server connections** area on **Home** (or in a database connection's inspector): choose the database connection, the SSH connection and an optional `systemd` unit, then click **Save** (if the database connection already has a link, saving replaces it). Saved links appear under **Server connections** on **Home**.
- Remote management supports Linux hosts running `systemd` only. **Save link** and **Remove link** change only local metadata (never opening SQL or SSH), are permitted on **Read-only** connections and are recorded in the **Audit log** without secrets; host service actions (**Restart…**, **Stop…**, **Start…**, cluster actions) require a writable connection (`Read-only` off) and live or saved same-machine proof.
- If Performance Schema is off and `Same server` reports **Warning**, add the SSH user to the group that can read `@@pid_file` on the host and run **Check** (or **Refresh** in **Service**) again so `Same server` reaches **Proved** and saves `last_proved`.
- Editing the saved connection's host, port, user, TLS or SSH tunnel settings invalidates the link (`needs review`), clears saved `last_proved` and bumps the link revision until you review it and click **Save link** again. Deleting the linked SSH connection clears the link and `last_proved`; deleting the database connection removes the link.
- **Remote management** and Galera's Node access share the same saved SSH link.

Related: [Control a database service over SSH](howto-connections.md#control-a-database-service-over-ssh), [Service](server.md#service), [Move files between your computer and a server](howto-connections.md#move-files-between-your-computer-and-a-server), [File transfer and SSH](files.md) and [Remote management over SSH](safety.md#remote-management-over-ssh).

## Control a database service over SSH

Use this to restart, stop or start a linked Linux `systemd` database service from **Server** > **Setup** > **Service** or **Home** > **Connections** with exact command review, quorum protection and verification.

1. Open **Server** > **Setup** > **Service** for the connection in use, or select a server connection in **Home** > **Connections** (in **Stack** via its host plate, in **List** under **Server connections**, or from a database tile's inspector under **Server connection**); for cluster members, you can also use **Topology** > **Cluster actions** or the member's **Node actions** in **Topology** > **Map** or **Members**.
2. In **Service actions**, click **Restart…**, **Stop…** or **Start…**. myflames checks the database, `systemd` state, same-server proof, passwordless `sudo` for that verb and Galera or Group Replication quorum before opening the review sheet; if anything blocks the action, an inline message explains why, how to fix it and any `sudoers` line to copy.
3. In the review sheet, verify **Exact host command to run** (`sudo -n -- systemctl restart|stop|start <unit>`), **SSH target**, **Host key fingerprint**, **Unit** and **Unit file (FragmentPath)**, **Sudo rule matched**, **Systemd timeouts**, **Same-server proof** (**Proved (live)** for **Restart…** and **Stop…**, or **Last proved (stopped)** for **Start…**) and **Cluster impact** when the server belongs to a Galera or Group Replication cluster.
4. On a **Production** connection, type the exact connection name under **Type `<connection>` to confirm**, then click **Restart service**, **Stop service** or **Start service**.
5. Follow progress in the sheet (**Cancel** revokes the review token before SSH starts, or kills the local SSH client if already running) and read the **Before and after verification** table, step exit code and **Audit log** link when it finishes.

![Open Server > Setup > Service on galera-2 to see mariadb.service Active (running) with its same-server proof, click Restart…, review the exact host command, SSH target and host key fingerprint, the Same-server proof Proved (live) and the Cluster impact with quorum before and after, type galera-2 to confirm, then click Cancel so nothing runs.](../screenshots/howto-service-restart-review.gif)

What you see: after **Restart service** or **Start service** exits 0, myflames polls `systemd`, SQL `SELECT 1`, same-server proof (updating `last_proved`) and cluster membership until the service is verified (`Done`), fails (`Failed`, for example when the service ends `failed`) or reaches the verification timeout (`Done (not fully verified)` or `Done (still syncing)` while Galera is Joining or Joined). After **Stop service** exits 0, myflames confirms `inactive` or `failed` state with `MainPID` 0 and SQL no longer answering.

Good to know:

- **Outcome unknown**: if SSH times out, drops with status 255, exceeds the 1 MiB output limit, is cancelled after SSH starts, or loses contact with the backend after the command spawned, the command may have run on the host. myflames marks the result **Outcome unknown** (and records it in **Settings** > **Audit log**) and never retries automatically. Check `systemctl status` on the host, SQL status and the **Audit log** before running another action.
- **Pending host claim**: while a host command is running or left `pending` after an interrupted run (including when myflames quit while it ran: the command can go on on the host), new actions on that node and its cluster refuse with a pending-claim notice. If an abandoned command timed out without finishing its audit record, wait out the timeout window (about 36 minutes after the command started, 39 minutes for Galera, plus the pre-spawn margin if SSH never spawned) and click **Acknowledge unknown outcome** to clear the claim and record **Outcome unknown** in the Audit log. When the claim belongs to another member of the same cluster, the notice names that member and its audit entry, and you can acknowledge it from either member.

Related: [Set up Remote management](howto-connections.md#set-up-remote-management), [Restart, rejoin or bootstrap cluster nodes over SSH](howto-topology.md#restart-rejoin-or-bootstrap-cluster-nodes-over-ssh), [Service](server.md#service) and [Remote management over SSH](safety.md#remote-management-over-ssh).

## Import saved connections from MySQL Workbench or DBeaver

Use this to bring connections you already keep in another client into myflames, instead of typing them again.

1. Open **Home** in the sidebar.
2. In the Connections header, open the menu (the ⋯ button) and choose **Import from MySQL Workbench or DBeaver…**.
3. In **From**, choose **MySQL Workbench** or **DBeaver**.
4. Review the preview: each connection's name, endpoint, default database and SSH settings, with a note where something needs attention.
5. Tick the connections to import and click **Import N connections**.

![Open Home, open the Connections menu, choose Import from MySQL Workbench or DBeaver…, review the preview showing Reports MariaDB, click Import 2 connections, and click Done to list the imported connections.](../screenshots/howto-import-connections.gif)

What you see: the imported connections appear in the Connections table, ready to open; passwords are asked when you first connect.

Good to know:

- The import reads only Workbench's connections.xml or DBeaver's data-sources.json from their standard locations. Password stores and SSH keys are never read, so review TLS and SSH settings before connecting.
- Imported connections start with no topology: nothing logs in to them until you open one yourself or group it deliberately.
