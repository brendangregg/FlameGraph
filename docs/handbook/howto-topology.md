# Replication, clusters and proxies

Task guides for the Topology, Replication, ProxySQL and Readyset places. Cluster work lives in Topology (as its Cluster and Cluster actions tabs on an open topology, or as the whole Topology place on a single server). Reads in these places never change a server; the changes below show the exact statements, ask first and are recorded in the Audit log.

- [Create a topology from Home](howto-topology.md#create-a-topology-from-home)
- [Read a whole topology](howto-topology.md#read-a-whole-topology)
- [Work with a cluster topology](howto-topology.md#work-with-a-cluster-topology)
- [Open one server from the Topology map](howto-topology.md#open-one-server-from-the-topology-map)
- [Change a parameter on every server](howto-topology.md#change-a-parameter-on-every-server)
- [Skip a failing replication transaction](howto-topology.md#skip-a-failing-replication-transaction)
- [Switch the primary or mode of a cluster](howto-topology.md#switch-the-primary-or-mode-of-a-cluster)
- [Manage an InnoDB ClusterSet](howto-topology.md#manage-an-innodb-clusterset)
- [Run a cluster action on another member](howto-topology.md#run-a-cluster-action-on-another-member)
- [Restart, rejoin or bootstrap cluster nodes over SSH](howto-topology.md#restart-rejoin-or-bootstrap-cluster-nodes-over-ssh)
- [Give an account a missing privilege for a cluster action](howto-topology.md#give-an-account-a-missing-privilege-for-a-cluster-action)
- [Take a ProxySQL backend out of traffic](howto-topology.md#take-a-proxysql-backend-out-of-traffic)
- [Create a Readyset cache for a query](howto-topology.md#create-a-readyset-cache-for-a-query)

## Create a topology from Home

Use this when you already have saved connections for the servers in a cluster or replication topology and want to group them together on **Home**.

1. Open **Home** in the sidebar.
2. Click **Add** > **Topology…** in the filter bar (**Grid** or **Stack**), or **New topology…** in the **Topologies** heading in **List**. Alternatively, in **List**, tick the connections you want in the **Database connections** table and click **Topology (N)…** next to its heading.
3. In **New topology**, enter a **Topology name** (up to 80 characters, distinct from any existing topology).
4. Check or uncheck connections in the **Database connections** list (1 to 16 connections; a connection already in another topology notes `Moves it from topology <other>`).
5. Click **Create topology**.

![On Home, click New topology… in the Topologies heading, type mf-ic as the Topology name, tick db-1, db-2 and db-3 in the Database connections list, click Create topology, and see mf-ic appear under Topologies with its server count, member names and Open and Edit topology… buttons.](../screenshots/howto-topology-new-group.gif)

What you see: the new topology appears on **Home** (and under **Topologies** in the **Connection in use** picker). In **Grid** and **Stack**, its header or banner shows its database and SSH counts and strictest write-safety tags, along with **Use topology** (or **Open Topology place** when active) and **Cluster actions** on cluster topologies; in **List**, it shows its server count, member names and strictest write-safety tags, along with **Open** (or **Refresh** and **In use** when active) and **Edit topology…**.

Good to know:

- **Add** > **Topology…** (**New topology…** in **List**) pre-ticks the saved connection in use when there is one; **Topology (N)…** pre-ticks the saved connections you selected in the table (unsaved connections cannot join a topology).
- If creating or saving a topology moves a member out of the topology currently in use, that active topology refreshes automatically when members remain; if every member moved out, its active server stays open as a plain connection and you can open the new topology explicitly.
- Click **Use topology** on **Home** to connect as one connection, or **Open Topology place** (or **Open** in the topology inspector or **List** view) to open it as one connection and go straight to the **Topology** place.

Related: [Open a topology and work on any server](howto-connections.md#open-a-topology-and-work-on-any-server), [Edit a topology](howto-connections.md#edit-a-topology) and [Read a whole topology](howto-topology.md#read-a-whole-topology).

## Read a whole topology

Use this to inspect every member of a topology together (map, member states, lag and configuration drift) without background polling.

1. Open a topology: click **Open Topology place** (or **Open** in the topology inspector or **List** view) on **Home**, pick one under **Topologies** in **Connection in use**, or switch to the **Topology** place while a saved connection in a topology is in use and click **Use topology `<topology>`**.
2. On **Map** (the opening tab for unread, replication and proxy topologies; clusters open on **Cluster**), review the **Topology diagram** (organized into **ProxySQL routing**, **Readyset caches**, **Database servers** and **Replicas · level N** tiers with cluster boxes and a legend for **Solid: verified**, **Dashed: not verified (address or server ID match)** and **Dotted: same server (alias)**; the diagram draws at most 600 links with any cap note sitting above it) and the text lists beneath it: **Servers** (saved members with address, role, state and read outcome, plus outside peers under **Not in this topology** showing who reported them; lists stay complete up to 500 entries and page by 200 with **Show 200 more** above that), **Links** (`from → to`, kind, state, verification and any route reason; includes every link, paged by 200 with **Show 200 more**), **Clusters** and **Notes**. Select any server or peer card to inspect its **Member**, **Channels**, **Links** (**State and verification** and **Evidence**), **Node actions** (for cluster members) or **Reported peer** details.
3. Switch to **Members** for the summary line (which highlights version drift when members run different versions and counts read, failed and not-reached servers) and the table showing **Server**, **Role**, **State**, **Engine and version**, **Read only**, **Lag**, **Behind** and **Read**. Select any row to inspect channels and **Node actions**, choose that member for your next visit to **Server** with **Use in Server views** (which keeps you on **Topology**), or jump with **Open in the Cluster tab** or **Open in Replication**.
4. Switch to **Parameters**, **Accounts** or **Plugins** to compare global settings, user accounts and roles, or plugins and MySQL components across the read members. Use **Show** (**Differences** or **All**) and the search box (`Search parameters…`, `Search accounts…` or `Search plugins…`) to filter rows. Select a row in **Parameters** to inspect values per member and start **Change on every member…**, or select a row in **Accounts** to inspect **Differences** and jump with **Open in Users and roles on `<member>`**.
5. Click **Refresh** in the toolbar whenever you want a fresh read of the tab on screen (or **Load** / **Retry** if a tab has not loaded yet).

![Open the mf-ic card on Home to open it as a topology, review the Map tab's Topology diagram and its Servers, Links and Clusters lists, switch to Parameters and select max_connections to compare its value per member, switch to Accounts and select 'app'@'%' to read its differences, switch to Plugins, and click Refresh for a fresh read.](../screenshots/howto-topology-read-group.gif)

What you see: each tab sends one bounded read across the saved members only when it first comes on screen for that open topology and when you click **Refresh** (at most 4 logins at once, 30 s per query (2 s for the replication, cluster, ProxySQL and Readyset queries that **Map** shares with those places' topology bars), 120 s per tab request on **Map**, **Members**, **Parameters** and **Plugins**, and 300 s on **Accounts**, where accounts are read one at a time). Returning to a tab that already read keeps its report without logging in again.

Good to know:

- **`Alias of <member>`**: when several saved MySQL connections in the topology reach the same `server_uuid` (for example a direct connection and a router or proxy port), myflames keeps all of them in **Servers** and **Members** and chooses one canonical connection (preferring a saved connection matching the server's reported port and host, or its reported port, or falling back across all aliases with a port-forwarding note when none uses the reported port; within each step preferring direct connections over MySQL Router sessions, then oldest saved connection). Every other alias gets **`Alias of <member>`** and a dotted **`Same server (alias)`** link to the canonical connection. Drift tables (**Parameters**, **Accounts** and **Plugins**) list all of them; a rolling parameter change refuses an alias when `<member>` is also selected.
- **`server ID match, not verified`**: on MariaDB replication channels without a source UUID, if `source_server_id` matches a single read MariaDB member in the topology without matching its saved endpoint address, myflames labels the link **`server ID match, not verified`** (and draws it dashed) because server IDs can collide (for example the default `1`). A link matched by `server_uuid`, or by `server_id` confirmed with a matching address, is labeled **`verified`** (solid); an address-only match is **`address match, not verified`** (dashed).
- **Per server** settings: on **Parameters**, **Differences** hides settings that match across members and hides expected per-node settings (`server_id`, `server_uuid`, `server_uid`, addresses, paths, `wsrep_provider_pc_weight`, `wsrep_provider_gmcast_segment`, role-driven `read_only` / `super_read_only` only when both source and replica roles are present, sources are writable, replicas are read-only and values agree within each role, so Galera nodes are not folded, and `auto_increment_offset` when every compared member is observed in an active multi-primary Group Replication or Galera cluster with `wsrep_auto_increment_control` ON). Choose **All** to show every row, with **Per server** pills marking those per-node settings.
- **Not compared**: beneath **Parameters**, **Accounts** and **Plugins**, **Not compared** lists saved members omitted from that comparison along with the reason: for example ProxySQL Admin or Readyset members (read for identity only), failed logins or unreachable members, members not started before the request budget closed (120 s, or 300 s on **Accounts**), or incomplete inventories (such as more than 1,000 accounts or denied system tables). On **Accounts**, individual unreadable accounts (including accounts with a grant line over 1,048,576 characters, which cannot be compared, exported or changed) are named in the affected member's **Not compared** entry and dropped from every member's rows so they cannot appear as absent drift while readable accounts still compare. Truncated values (including values at source length limits in characters or UTF-8 bytes, or over 65,536 characters) and secret or credential-bearing parameter values (`wsrep_sst_auth`, `file_key_management_filekey`, telemetry headers or credential URLs) show as **Missing** with a reason rather than comparing as equal.
- Saving topology membership changes or reopening the topology updates its snapshot and clears stale reports for the previous membership without starting a read on its own. After editing a non-active saved member's host or port on **Home**, click **Refresh** on the **Topology** place tab or reopen the topology.
- **ProxySQL backend routes on Map**: a ProxySQL backend in a monitor's offline hostgroup, `OFFLINE_SOFT`, or `OFFLINE_HARD` is drawn as offline with its short `hostgroup N` label on the diagram; the reason (offline hostgroup, `OFFLINE_SOFT`, `OFFLINE_HARD`, shunned for replication lag, or no `ONLINE` member in the hostgroup) appears in the **Links** list, the link tooltip, and the card inspector.

Related: [Create a topology from Home](howto-topology.md#create-a-topology-from-home), [Work with a cluster topology](howto-topology.md#work-with-a-cluster-topology), [Open a topology and work on any server](howto-connections.md#open-a-topology-and-work-on-any-server) and [Topologies and consent](safety.md#topologies-and-consent).

## Work with a cluster topology

Use this when you manage a MariaDB Galera Cluster, Galera Cluster for MySQL, Percona XtraDB Cluster, MySQL InnoDB Cluster, Group Replication or InnoDB ClusterSet topology and want to inspect its health, switch across **Topology** tabs, and run or prepare SSH host actions.

1. Open the topology: click **Open Topology place** (or **Open** in the topology inspector or **List** view) on **Home**, pick it under **Topologies** in **Connection in use**, or open **Topology** in the sidebar while connected to one of its saved servers and click **Use topology `<name>`** in the line above the cluster view.
2. On the **Cluster** tab (which opens first for a known cluster), review the summary line, findings, tiles and the **Last 5 s** health window (on Galera and PXC). Switch between **Overview** (the cluster diagram, or the ClusterSet map with zoom into a member cluster), **Nodes** (**Members** on Group Replication and InnoDB Cluster) and **Routers** (on InnoDB Cluster). Select any node or member to open its inspector for SQL changes; on an open topology, its **Service commands** section (like **Service commands · the whole cluster** on **Overview**) offers **Cluster actions…** to switch to the **Cluster actions** tab for SSH host commands.
3. Switch to **Cluster actions** to review and start SSH host commands without reading from the servers (the tab reads saved SSH connections and **Remote management** links only):
   - Check the head line for the cluster kind, cluster name, node count and readiness (`Remote management on N of M members`). If any cluster member still needs an SSH link, click **Link SSH hosts in Connections** to open **Home** > **Connections** and link it.
   - If the head line says some members are **not read yet**, click **Read the Map**. A ProxySQL or Readyset member and a node that was never read look the same until a read, so the **Map** read tells which members are cluster nodes. Until it does, those members have no buttons and the whole-cluster commands stay disabled with the reason.
   - Under **Whole cluster** (Galera and PXC), start **Rolling restart…** or **Bootstrap Primary…**.
   - Under **Recovery** (Galera and PXC), click **Recover a stopped cluster…** to open the **Recovery advisor**, which finds the most advanced node (`wsrep_last_committed` while `mysqld` runs, `grastate.dat` or `wsrep-recover` while it is down) and bootstraps from that node only, showing each host command first and requiring a review before running one over SSH.
   - Under **Members**, check each member's role, **Active member** mark, address and linked SSH host, and run per-member **Restart…**, **Stop…** or **Start…** (**Start / Rejoin…** on Galera and PXC). A member without a **Remote management** link keeps its buttons visible and disabled with the reason. A member the **Map** read found outside the cluster (ProxySQL, Readyset, a replica or a standalone server) reads **Not a cluster node**, and cluster actions skip it. A node whose cluster is stopped (a Group Replication member that is OFFLINE, or a Galera node outside the Primary component) still counts as a node, so you can start it again from here. Another saved connection to the same server reads **Same server as** the first one and gets no buttons of its own.
4. Switch to **Map**, **Members**, **Parameters**, **Accounts** or **Plugins** whenever you want the whole-topology diagram, version and lag table, or drift matrices. Selecting a cluster member on **Map** or **Members** shows the same **Node actions** in its inspector, and clicking its card on **Map** (or **Open in the Cluster tab** in the inspector) opens the **Cluster** tab reading that member; **Back** returns to **Topology · Map** and focuses that card.

![Open the galera topology, which opens on Topology > Cluster: read the summary, findings and the Last 5 s health window, switch to Nodes, then switch to the Cluster actions tab to see the head line, Rolling restart… and Bootstrap Primary… under Whole cluster, Recover a stopped cluster… under Recovery and each member's Restart…, Stop… and Start / Rejoin… under Members, and switch back to Cluster to see the last read without reading again.](../screenshots/howto-topology-cluster-tabs.gif)

What you see: every command on **Cluster actions** opens a plan to review first, nothing runs on a server until you confirm it, and each plan runs on the member's own saved connection with the topology's name and its strictest write safety. If the member's saved connection (its address, TLS, SSH tunnel or write safety) or the topology's members change while a plan is open, the plan's command button (such as **Restart service**) stays disabled: close the plan and plan again. The **Cluster** tab reads when it first comes on screen and on **Refresh**; switching to another **Topology** tab and back keeps the last read without reading again.

Good to know:

- **How the tabs change with the kind of topology**: myflames determines the kind from the members' saved evidence of earlier reads first, then from the last cluster read of the topology, then from the **Map** read (members without cluster evidence, such as ProxySQL, Readyset or an async replica, do not change the kind):
  - **Cluster** (MariaDB Galera Cluster, Galera Cluster for MySQL, Percona XtraDB Cluster, MySQL InnoDB Cluster, Group Replication, InnoDB ClusterSet): opens on **Cluster**, with **Cluster**, **Map**, **Members**, **Cluster actions**, **Parameters**, **Accounts** and **Plugins**.
  - **Kind not known yet** (never read): opens on **Map**, with **Map**, **Members**, **Cluster**, **Parameters**, **Accounts** and **Plugins**, so **Cluster** is one click away before any read.
  - **Replication, or servers with ProxySQL or Readyset and no cluster**: opens on **Map**, with **Map**, **Members**, **Parameters**, **Accounts** and **Plugins**.
  The opening tab is chosen when the topology first comes on screen; a kind learned later from the **Map** read never moves you off the tab you are reading.
- **On a single server** (not an open topology): **Topology** shows the cluster this server belongs to as this server sees it (or **Not part of a cluster**), reading once when **Topology** first comes on screen. A line above it names the saved topology with **Use topology `<name>`**, or says the connection is not saved; a saved server in no topology shows the cluster view's topology bar to create one.
- **Sidebar status marker and shortcuts**: **Topology** in the sidebar carries the cluster's status marker (problem count or "to watch") from the last cluster read (opening **Cluster**, or **Server**'s **Refresh every view**), shows nothing before a read or outside a cluster, and is never greyed. You can jump straight to the cluster view from **Search…** (`⌘K` / `Ctrl+K`) with **Topology · Cluster**, **Back** and **Forward** (and the link-back chip and **Recent** in **Search…**) record **Topology** tabs as stops (**Topology · Cluster**, **Topology · Map**, and so on; a **Cluster** stop names the member it was reading, such as **Topology · Cluster · db-2**, and returns to it while the window is still on that topology and that member is still in it), and a window saved on the cluster view reopens on **Topology**'s **Cluster** tab.

Related: [Read a whole topology](howto-topology.md#read-a-whole-topology), [Switch the primary or mode of a cluster](howto-topology.md#switch-the-primary-or-mode-of-a-cluster), [Restart, rejoin or bootstrap cluster nodes over SSH](howto-topology.md#restart-rejoin-or-bootstrap-cluster-nodes-over-ssh) and [Set up Remote management](howto-connections.md#set-up-remote-management).

## Open one server from the Topology map

Use this when you want to look at one server of the topology on its own page instead of the whole-topology map.

1. On **Topology** > **Map**, click the server's card. myflames opens that server on its own saved connection: a cluster member opens **Topology**'s **Cluster** tab reading that member, an async replica opens **Replication**, another database server opens **Server**, a ProxySQL card opens **ProxySQL**, and a Readyset card opens **Readyset**.
2. When the view reads a member other than the topology's active member, look for `Using <server> from topology <topology>.` (in the view header beside **Server:** in **Server**, or in the top bar in **Topology**'s **Cluster** tab, **Replication**, **ProxySQL** and **Readyset**); no note is shown when the view already reads the topology's active member.
3. Click **Back** (or the **Back to Topology · Map** chip in the top bar) to return to the map as you left it, with your tab and card selection focused.

![On Topology > Map, click the db-1 card to open it on Topology's Cluster tab with Using db-1 from topology mf-ic. in the top bar, then click Back to return to the map with the db-1 card still selected.](../screenshots/howto-topology-open-server.gif)

What you see: the place reads that server directly, so its views, numbers and actions belong to that server alone. If a **Server** view already showed another member from an earlier visit, it keeps that previous report greyed until you click **Refresh**. A card marked **Not in this topology** is a reported peer: clicking it opens its details, not a place, because you have no saved connection for it.

Good to know:

- **Details**: every card that opens a place also has a **Details** button. Click it to inspect the card on the map (member facts, channels and links) without leaving the page.
- **The Readyset line**: a solid line from a Readyset card to a database server names the upstream Readyset sends its work to. `Upstream` means the same server also feeds Readyset's base-table replication; `Upstream (queries)` means only the query upstream was confirmed. A note such as `Also registered on <source> as a replica` says the source itself lists this Readyset as a follower; when myflames could only guess the match it says `(estimate)`.
- **Replica without a reported address**: shown when a source reports a replica without a host and myflames cannot tie it to a saved member in the topology or to a Readyset member. Save a connection for it and add it to the topology to read it; before that it stays outside the topology and is never logged in to.

Related: [Read a whole topology](howto-topology.md#read-a-whole-topology) and [Open a topology and work on any server](howto-connections.md#open-a-topology-and-work-on-any-server).

## Change a parameter on every server

Use this from **Topology** > **Parameters** when you want to roll one global server variable value across 1 to 16 members of a topology in a safe order under one review.

1. Open **Topology** > **Parameters** on an open topology and select the parameter row you want to change.
2. In the inspector, click **Change on every member…**. When the change cannot run (the topology is **Read-only**, the setting is **Per server**, or any compared member's value is redacted, truncated or unavailable), the button stays visible and focusable while off: point at it for the reason, or click it (or press **Enter** or **Space**) to open a message with the reason.
3. In **Change `<parameter>` on every member?**, enter **New value** (prefilled with the most common current value), choose **When it applies** (**This server now (SET GLOBAL)**, **Now and after restart (SET PERSIST)** or **After restart only (SET PERSIST_ONLY)**), tick or untick **Members** (ProxySQL Admin, Readyset and **Not compared** members stay unticked and disabled with their reason) and click **Review**. When every changeable member is MariaDB, only **This server now (SET GLOBAL)** is shown; in mixed MySQL and MariaDB topologies, MariaDB members plan `SET GLOBAL` plus the `[mysqld]` option-file line to copy.
4. Check the reviewed order and each member's pill (**Planned**, **Unchanged** or **Refused**), exact SQL statement, statement kind badge, scope changes (**Global**, **Persisted**), effect and caveats. If any selected member is **Refused**, **Apply** stays disabled (`Untick the refused servers and review again.`): click **Back** to adjust your selection.
5. On a **Production** topology, type the exact topology name under **Type `<topology>` to confirm**. If any topology member is excluded (not changeable or unticked), tick **I understand `<names>` will not be changed.**. Click **Apply** to start (or **Cancel**; cancelling a reviewed plan records a declined attempt in the **Audit log** when at least one member has a planned SQL statement, while cancelling an all-**Unchanged** or all-**Refused** plan records no attempt).

![Open Topology > Parameters on an open topology, select the max_connections row, click Change on every member… in the inspector, set New value to 400, choose Now and after restart (SET PERSIST), click Review, check the planned order (the secondaries db-1 and db-3, then the primary db-2) with each member's exact SET PERSIST statement, type the topology name mf-ic to confirm, click Apply, watch each member change in turn, and read the per-server Applied outcome.](../screenshots/howto-topology-change-every-member.gif)

What you see: myflames runs the reviewed statements sequentially, one server at a time, re-checking each server before sending and stopping on the first failure, mismatch, refusal, warning-only no-op or adjusted value.

Good to know:

- **Plan refusals**: myflames refuses before any login if the variable is a secret variable (such as `wsrep_sst_auth` or `file_key_management_filekey`), if **New value** is bare `DEFAULT`, or if any member in the topology is **Read-only** (even an unselected one). During **Review** (member planning, after server reads start), myflames also refuses `DEFAULT` tokens inside `SET` or `FLAGSET` running-value assignments (including MariaDB `SET GLOBAL` fallbacks), requested values over 4,096 characters, current values at a server source length cap (characters or UTF-8 bytes), proxies or caches, a duplicate server selected beside its canonical connection (for example a router alias), MariaDB servers without `server_uid` (requires MariaDB 10.11.9 or 11.4.3 or later), or a changed topology or active endpoint.
- **Rolling order**: the review explains the order it builds from live topology facts: asynchronous replication runs deepest replicas first and the root source last (and names `MariaDB sources matched by server ID` when matched by server ID; confirmed ProxySQL Admin and Readyset members are excluded from topology ordering dependencies, while an unreadable database member still refuses all selected members whenever cluster or replication ordering applies), Group Replication and InnoDB Cluster secondaries run before their primary, Galera and PXC ties use `wsrep_node_name` order, and remaining ties use saved connection name order.
- **Pre-write checks and unchanged members**: before each member (including **Unchanged** members, which receive no statement), myflames re-checks topology membership and generation, write policy, replication or cluster dependencies, live role, server identity in the same packet as the write (`server_uid` and version on MariaDB), and the current variable value. The single-use review expires once a run starts, so replaying it returns **Stale review** (**Review again**) with no per-member results.
- **The run banner**: a running change belongs to the workspace rather than the dialog. Closing the sheet (with **Close** or `Escape` once available) or switching connections keeps it going under a banner at the top of the **Topology** place: **`Rolling change running: <parameter>, server <k> of <n>.`** (or **`Rolling change finished: <parameter>.`**) with **Show** to reopen the sheet on that run, or **`Rolling change running in topology <other>.`** (without **Show**) when viewing another topology or an edited membership. If the reply to **Apply** is lost over the network, the sheet keeps polling progress (from 1 s up to 10 s), keeps **Stop** available and notes when progress stops answering without ending the run; if progress reports unknown, polling and **Stop** stay active for up to 30 s before reporting that the server no longer reports the change and linking to the **Audit log**.
- **Stop**: **Stop** prevents the next member from starting without interrupting a statement already sent (`Stop requested. No later server will start; a statement already sent is not interrupted.`); if the stop request fails to reach the server, it shows the error and stays enabled so you can retry.
- **Outcomes and the Audit log**: the final summary shows overall **Applied**, **Partially applied**, **Refused**, **Stopped** or **Stale review** and per-member **Applied**, **Unchanged**, **Refused** (including login failures such as MariaDB error 1698, where nothing was sent), **Not sent** or **Outcome unknown** (an interrupted or timed-out sent statement that may have run; check that server before reviewing another change). Every member writes one `Rolling parameter change` record under the shared change set ID in **Settings** > **Audit log** (and in that parameter's audit history in **Server** > **Parameters**), via **Open the Audit log**. Afterwards, **Parameters** prompts you to **Refresh** rather than re-reading automatically.

Related: [Read a whole topology](howto-topology.md#read-a-whole-topology), [Change server parameters and compare two servers](howto-server.md#change-server-parameters-and-compare-two-servers) and [Reviewed changes](safety.md#reviewed-changes).

## Skip a failing replication transaction

Use this when a replica's applier stopped on one transaction you can safely skip, for example a row that already exists.

1. Open **Replication** in the sidebar. **Topology** shows the sources and this replica; **Channels** (**Connections** on MariaDB) lists the thread states and the last error; **Lag** and **GTID** give the positions.
2. Switch to **Recovery** and select the stopped channel to inspect the failing GTID or event and its error message.
3. Click **Skip this transaction…** to skip the one failing transaction, or **Skip until stopped…** to keep skipping each failure until you stop the loop.
4. Check the exact statements in the sheet, then click **Skip transaction** (or **Start skipping**).

![Open Replication, switch to Recovery, select the stopped channel showing error 1062, click Skip this transaction…, review the skip statement in the sheet, and click Skip transaction.](../screenshots/howto-replication-skip.gif)

What you see: the sheet re-reads the failure before it opens and is planned again when the server or the statements changed, so what you confirm is what runs. Afterwards the channel's applier starts again and the view shows it catching up.

Good to know:

- A skipped transaction is missing on the replica: skip only when the data is already there or no longer wanted.
- On MySQL 8.0 the skip uses SET GTID_NEXT and needs SUPER, SYSTEM_VARIABLES_ADMIN, SESSION_VARIABLES_ADMIN or REPLICATION_APPLIER; on MySQL 5.7 and on the counter method, SET GLOBAL sql_slave_skip_counter needs SUPER; on MariaDB, START SLAVE needs REPLICATION SLAVE ADMIN.

## Switch the primary or mode of a cluster

Use this for a planned switchover before maintenance, or to change between single-primary and multi-primary.

1. Open **Topology** in the sidebar (on an open cluster topology it opens on the **Cluster** tab; on a single server, **Topology** shows the cluster directly; or choose **Topology · Cluster** in **Search…**). In a ClusterSet, click the cluster card you want to inspect first to zoom in; **Overview** shows the members and their states, **Members** (**Nodes** on Galera and PXC) lists each one, and **Routers** appears for InnoDB Cluster. Below the summary line, a sentence says which server this connection reaches (`You are connected to <member>…`), and that server is marked **This connection** on its card, in the table and in its inspector.
2. To move the primary to another server, select an `ONLINE` secondary member on **Overview** or in **Members** to open its inspector, click **Make primary…**, check the statement or MySQL Shell call in the sheet, and click **Make `<member>` primary**. The current primary becomes a read-only secondary once its running transactions finish.
3. To change the mode of a standalone cluster or Group Replication group, scroll to **Changes · the whole cluster** below the section content, click **Switch to multi-primary…** or **Switch to single-primary…**, type the requested name when the review requires one, and click **Switch to multi-primary** or **Switch to single-primary**. (For ClusterSet actions, stay on the ClusterSet map; see [Manage an InnoDB ClusterSet](howto-topology.md#manage-an-innodb-clusterset).)

![Open Topology > Cluster, switch to Members, select an ONLINE secondary member, click Make primary… in the inspector, review the group_replication_set_as_primary statement, confirm, and close the result sheet.](../screenshots/howto-cluster-primary.gif)

![In Topology > Cluster, view cluster-wide actions under Changes · the whole cluster on the overview and member actions in a member's inspector, and click a disabled action to open its reason and fix in plain words.](../screenshots/howto-cluster-reasons.gif)

What you see: every action for the cluster kind stays visible under **Changes · the whole cluster** (and **Changes · the ClusterSet** at the ClusterSet level) or in each member's or node's inspector (**Make primary…**, **Stop Group Replication…**, **Start Group Replication…** and **Rejoin to the cluster…**, or on MariaDB Galera, PXC and Galera Cluster for MySQL 8.0+ **Desync this node…**, **Resync this node…** and **Bootstrap a Primary component…**, plus **Start maintenance…** and **End maintenance…** on PXC). Any action that cannot run now stays visible and disabled; click it to open a message with the reason and the fix in plain words. After a confirmed change runs, the **What changed** table shows the state before and after, explaining in plain words why any value was not reported instead of saying "Not readable".

Good to know:

- InnoDB Cluster mode switches and member rejoin (**Rejoin to the cluster…**) run through MySQL Shell installed on this computer (use **Get MySQL Shell** in **Settings** > **Client tools** > **Client tools…** if needed; see [Get MySQL Shell](howto-server.md#get-mysql-shell)) and stay disabled over an SSH connection, because MySQL Shell connects to the other members directly outside the tunnel.
- Mode switches are refused inside an InnoDB ClusterSet, on an InnoDB Cluster unless every member is `ONLINE`, on a read replica, or for **Switch to multi-primary…** while `group_replication_preemptive_garbage_collection` is `ON`. On MariaDB Galera, PXC and Galera Cluster for MySQL there is no primary to switch. Use the node actions described below; Galera Cluster for MySQL outside 8.0 and 8.4 keeps a read-only view with actions listed disabled.

Related: [Manage an InnoDB ClusterSet](howto-topology.md#manage-an-innodb-clusterset), [Run a cluster action on another member](howto-topology.md#run-a-cluster-action-on-another-member), [Cluster](server.md#cluster) and [Reviewed changes](safety.md#reviewed-changes).

## Manage an InnoDB ClusterSet

Use this to inspect every cluster in an InnoDB ClusterSet, zoom into a cluster's members and routers, or run ClusterSet switchovers, failovers, repairs, removals, routing changes, replica creation, dissolution and Shell status checks.

1. Open **Topology** in the sidebar on a member of the ClusterSet (ideally an open topology containing direct saved connections for each cluster's members and any standalone spare; it opens on the **Cluster** tab). The **Cluster** view opens on the ClusterSet map, leading with the set status (**Healthy**, **Available**, **Unavailable** including when the primary is fenced or `super_read_only`, or **Unknown**), **Changes · the ClusterSet**, and one card per cluster showing its role (**Primary cluster**, **Replica cluster** or **Invalidated**), status (**OK**, **Misconfigured**, **Connecting**, **Not replicating**, **Writes fenced**, **Not OK**, **Invalidated** or **Not read**) and how it was read. SQL reads do not check GTID consistency; use **Check with MySQL Shell (connects to every member)** for MySQL Shell's consistency view.
2. Click a cluster card's **Open** button (or double-click or press `Enter` / `Space` on the card) to zoom into that cluster's **Overview**, **Members**, **Routers** and **Changes · the whole cluster**. When another cluster has a saved member connection in the active topology, the **Cluster** view routes to that member and shows `Using <server> from topology <topology>.` in the top bar; without a saved route, it shows **Metadata only** with actions disabled and **Use `<connection>`** or **Edit topology…** to add one.
3. Click **Zoom out** in the breadcrumb (or press `⌘↑` on macOS, `Ctrl+↑` elsewhere) to return to the ClusterSet map on **Overview** with your scroll position and card selection preserved.
4. To run a ClusterSet change from the map, click an action under **Changes · the ClusterSet**:
   - **Make `<cluster>` the primary cluster…**: controlled switchover to an **OK** replica cluster while the primary is available and confirmed unfenced (standard review; if another non-invalidated replica is unreachable, a setup sheet opens first so you can choose whether to invalidate it).
   - **Fail over to `<cluster>`…**: emergency failover to a reachable non-invalidated replica after every primary-cluster member is confirmed unreachable through connection or host-resolution failures (`2002`, `2003` or `2005`; timeouts and authentication errors stay unknown and block failover). If another non-invalidated replica is unreachable, a setup sheet offers to invalidate it before review. Type the target cluster name to confirm.
   - **Rejoin `<cluster>` to the ClusterSet…** / **Repair replication on `<cluster>`…**: rejoin an invalidated cluster, or repair a non-invalidated replica whose replication channel has trouble, while the primary is available and confirmed unfenced (standard review).
   - **Remove `<cluster>` from the ClusterSet…**: choose **Remove and dissolve the cluster** (MySQL Shell 8.0.32 or later; adds a **Force** checkbox only when the target is unreachable) or **Remove, keep the cluster running** (MySQL Shell 9.0.0 or later; requires a reachable cluster with quorum, an `ONLINE` primary and healthy replication; force is not supported). Review affected Router targets first, and type the cluster name.
   - **Change ClusterSet routing defaults…** / **Change routing for `<router>`…**: pick `target_cluster` (`primary` or a cluster name, mapping stored Group Replication UUIDs back to names when matched), `invalidated_cluster_policy` (`drop_all` or `accept_ro`), `stats_updates_frequency` (seconds `0` to `2147483647`), `use_replica_primary_as_rw` (checkbox to send writes to a replica cluster's primary), or `read_only_targets` (`all`, `read_replicas`, `secondaries`, MySQL Shell 8.1.0 or later).
   - **Create replica cluster on `<connection>`…**: pick a direct, non-**Read-only** saved connection in the active topology outside cluster metadata whose reported address (`report_host`/`report_port`) matches its saved endpoint, enter a new cluster name, and choose **Clone** or **Incremental** recovery. Review opens and checks the direct spare before opening the confirmation sheet, the Shell script checks its UUID immediately before creation, and you type the new cluster name.
   - **Dissolve ClusterSet…**: dissolve the set while keeping user data (MySQL Shell 9.0.0 or later; opens a **Force** setup sheet first only when a cluster is unreachable; type the ClusterSet name).
   - **Check with MySQL Shell (connects to every member)**: read-only extended status check (permitted on **Read-only** connections).
5. In the review sheet, inspect both the exact MySQL Shell call and the **Identity check** script (checking route UUID, ClusterSet status facts, metadata address and `view_id`, plus the target UUID check for replica creation). While MySQL Shell runs, follow live **MySQL Shell progress** lines in the sheet (click **Jump to latest** if you scroll up). When it finishes, check the outcome (**Verified**, **Done, not fully verified**, **Failed, nothing changed**, or **Unknown or partial**), open the collapsible **SQL verification** table (**Verified**, **Not read**, **Mismatch** per server), inspect the **Check with MySQL Shell** summary table (when checking status and stdout fits within the 1 MiB retention limit), and open the collapsible **MySQL Shell output** block (which says **(retained tail)** with **Copy retained tail** if earlier output exceeded 1 MiB). On Windows, the first MySQL Shell line about the PROGRAMDATA folder stays in that output with a note that it is expected and does not affect the action.

![Open Topology > Cluster on an open topology, read the ClusterSet map with the set status Healthy and one card per cluster, open the mfcluster card to zoom into its members, zoom out to the map, click Make drcluster the primary cluster… under Changes · the ClusterSet, review the MySQL Shell call and the Identity check script, confirm, follow the live MySQL Shell progress lines, read the Verified by SQL outcome with the SQL verification table and the MySQL Shell output, close the sheet, and see drcluster as the primary cluster on the re-read map.](../screenshots/howto-clusterset-manage.gif)

What you see: disabled ClusterSet actions (and disabled removal choices) stay visible and open a message anchored to the button on click with the reason and fix. Any cluster marked **Writes fenced** meets MySQL Shell's rule (`super_read_only` on with `mysql_disable_super_read_only_if_primary` disabled on its primary) and makes the ClusterSet **Unavailable**; **Not OK** means no quorum, no unique `ONLINE` primary, or a primary reporting `super_read_only` on without confirmed write fencing; **Misconfigured** means an unexpected active or errored `clusterset_replication` channel on the primary or a replica channel replicating from the wrong source UUID.

Good to know:

- For a ClusterSet, keep direct saved connections to the cluster primaries in the active topology (no load balancer or statement-routing proxy such as ProxySQL or Readyset). If a read first reaches a secondary, myflames tries the primary through the topology. When it cannot read the primary, it keeps the secondary's member state and quorum and explains which fencing or replication facts are missing. A metadata copy warning stays shown unless metadata was read on the primary cluster's `ONLINE` primary with quorum.
- Core ClusterSet actions require MySQL Shell 8.0.32 or later (metadata 2.1.0 or later); `read_only_targets` requires 8.1.0 or later; keeping a removed cluster running and dissolving a ClusterSet require 9.0.0 or later (`tags` and `guideline` routing options stay in MySQL Shell). Every MySQL Shell action is disabled over SSH tunnels and when TLS mode is `VERIFY_IDENTITY` or `REQUIRED` (use `VERIFY_CA` or run in MySQL Shell). Mutating ClusterSet actions other than **Dissolve ClusterSet…** and confirmed **Fail over to `<cluster>`…** stay disabled when primary write fencing is on or cannot be confirmed.
- Once cloning starts during **Create replica cluster on `<connection>`…**, **Stop** is unavailable because interrupting the client cannot undo a server clone. **Clone** stops the client after 60 minutes without output or 24 hours overall (even a healthy silent stage can reach that limit); if you quit the workspace while MySQL Shell runs, myflames stops the client and records **Outcome unknown** with what to check before retrying.
- After **Fail over to `<cluster>`…**, an isolated old primary and Routers that only see it can still take writes until fenced. After **Dissolve ClusterSet…**, check every reachable instance because MySQL Shell skips its primary-last cleanup step and MySQL Shell 9.7.1 can leave `clusterset_replication` managed failover rows on former replica members (flagged in **SQL verification**). Any MySQL Shell error after starting reports **Unknown or partial** because Shell can acquire locks (installing persistent locking-service UDFs without binary logging) before failing.
- Direct addresses matter for safety: AdminAPI opens internal member and metadata sessions whose UUID and view Shell does not expose, SQL reads send their server UUID check and query in separate packets, and Shell opens its own target connection after the replica-creation UUID check. For switchover, failover, removal and routing reviews, myflames hashes active Routing Guideline content (not only stored IDs) and rechecks routing options and active guideline hashes inside the MySQL Shell identity check right before the change, but a replicated metadata copy can still lag behind the primary cluster.

Related: [Switch the primary or mode of a cluster](howto-topology.md#switch-the-primary-or-mode-of-a-cluster), [Cluster](server.md#cluster) and [Reviewed changes](safety.md#reviewed-changes).

## Run a cluster action on another member

Use this when you want to stop or start Group Replication, desync or resync a Galera node, or run another member action on a server other than the one you first connected to.

1. Open **Topology** in the sidebar (on its **Cluster** tab when a topology is open) and select the other member or node on **Overview** or in **Members** (**Nodes** on Galera) to open its inspector.
2. When a topology is open (see [Open a topology and work on any server](howto-connections.md#open-a-topology-and-work-on-any-server)), the line under the summary says `Each member's actions run through its own saved connection in <topology>.`. Click the action in the member's inspector (such as **Stop Group Replication…**, **Start Group Replication…**, **Desync this node…** or **Resync this node…**). If the member was matched only by its `host:port` address, a note under the button says `Review checks that <connection> (<host:port>) is this member.`; on a remote MariaDB Galera or PXC node, **Desync this node…** and **Resync this node…** note `Review checks wsrep_desync and the state on this node's own connection.`.
3. In the review sheet, verify **Target** and **Runs on** (which name the member's saved connection `<connection> (<host:port>)`), **Server UUID** or **Galera node UUID**, and **Listed in the cluster as**. Type the saved connection's name if the action asks for confirmation, then confirm.
4. When you are using a single connection instead of an open topology, local member actions on other servers stay disabled because they run on the server they change (`<Action> runs on the server/node it changes, <member>; this connection is to <current>.`). When a saved connection on this computer matches that member's address, click the disabled action in the inspector and then **Use `<connection>`** in the message that opens (or **Use `<connection>`** on the member's card in **Overview**) to switch to that server and run the action there.

![Open Topology > Cluster on an open topology whose identity line says each member's actions run through its own saved connection, select the other member db-1 on Overview, click Stop Group Replication… in its inspector, review the sheet whose Runs on names db-1's own saved connection together with the Server UUID and the Listed in the cluster as lines, click Stop Group Replication, and close the outcome sheet.](../screenshots/howto-cluster-action-other-member.gif)

What you see: in an open topology, clicking the action logs in to that member's saved connection in the topology, verifies that its live `server_uuid` (or `wsrep_gcomm_uuid` on Galera) matches the selected member and that the member is local to that session, and opens the review sheet bound to that saved connection. Without an open topology, **Use `<connection>`** switches the active connection to that server and reloads the **Cluster** view from it.

Good to know:

- In an open topology, **Rejoin to the cluster…** on a `MISSING`, `OFFLINE` or `ERROR` InnoDB Cluster member is the exception: it runs through the active `ONLINE` member with quorum (using MySQL Shell) and names the missing member in **Instance**, so it does not need a saved connection for the missing server.
- A member action in an open topology stays disabled when no saved connection in the topology can run it safely: if no saved connection in the topology matches the member, it says `Add a saved connection for <member> to this topology.` and offers **Edit topology…**; if unconfirmed connections exist in the topology, it asks you to open the one that reaches that member on its own and view **Topology**'s **Cluster** view once to confirm it; if the matching connection has no saved password, it asks you to save its password first; and if two saved connections in the topology reach the same member (for example a direct connection and a MySQL Router or ProxySQL connection), it names both and offers **Use `<connection>`**.
- If the member's saved connection reaches a different server when planning starts, or if the connection leaves the topology before you confirm, myflames refuses the action with nothing sent.

Related: [Open a topology and work on any server](howto-connections.md#open-a-topology-and-work-on-any-server), [Edit a topology](howto-connections.md#edit-a-topology) and [Cluster](server.md#cluster).

## Inspect a Galera or PXC cluster

Use this to compare nodes and check whether flow control or conflicts are happening now.

1. Save each node's database connection with its password and add the connections to one topology. Open that topology; **Topology** opens on its **Cluster** tab (or switch to **Cluster** if the topology's kind has not been read yet).
2. Read **Findings**, then select **Nodes**. Each saved node is read through its own connection. Select a row or topology card to inspect its state, queues, flow control and versions. An unread node shows why it could not be read.
3. Read the connected node's health window, shown as **Last 5 s** by default. It shows current flow control and write rates. **How this is estimated** explains the write-set cache estimate for incremental transfer.
4. Open a configuration finding's details to see the setting behind it. The same checks appear in **Tuning > Full analysis**.
5. Use the **Cluster** tab's **Refresh** to read the nodes and measure another window.

![Open the galera topology on Topology > Cluster, read the findings (galera-2 is desynced, flow control, certification failures), select Nodes and select galera-2's row to inspect its state, queues, flow control and version in its inspector, go Back, read the Last 5 s health window with its flow control and write rates and open How this is estimated for the write-set cache estimate, open the configuration finding's Details to see the setting behind it, and click Refresh to read the nodes and measure another window.](../screenshots/howto-galera-inspect.gif)

What you see: findings can flag different histories, changing membership, mixed versions or several desynced nodes. The health window replaces older flow-control or conflict judgments only when it could measure them. The transfer estimate depends on the current write rate and cache contents; it does not guarantee that incremental transfer will be possible.

Good to know:

- These reads do not change the servers. **Refresh all** does not start the peer read or health window, and the window does not run on a timer.
- A single connection can measure its own health window. Use a topology to inspect the other nodes.

Related: [Cluster](server.md#cluster) and [Open a topology and work on any server](howto-connections.md#open-a-topology-and-work-on-any-server).

## Desync, resync or maintain a Galera node

Use this before a backup or maintenance task on MariaDB Galera, Galera Cluster for MySQL (8.0 and 8.4; Desync, Resync and Bootstrap only) or PXC.

1. In **Topology** (on its **Cluster** tab, or the whole place on a single server), select the node in **Nodes** or **Overview** to open its inspector.
2. Choose **Desync this node…** to let the cluster keep committing if this node falls behind. Check the target and statement, then confirm. The node keeps receiving and applying writes, but its reads can be stale. A proxy that routes by state can take it out of traffic.
3. When the task is finished, choose **Resync this node…** and review the change. The statement returns after the node asks to rejoin flow control. It can show **Joined** while catching up, then **Synced**. A backup or state transfer can keep it **Donor/Desynced**.
4. On PXC, choose **Start maintenance…** when a monitoring ProxySQL should stop sending new traffic. Review the transition period and confirm. Use **End maintenance…** when the node can take new traffic again.

![On the galera topology in Topology > Cluster, select galera-1 on Overview to open its inspector, click Desync this node…, review the sheet with the exact SET GLOBAL wsrep_desync = ON statement, the galera-1 target and the Runs on, Server, Cluster and Privilege facts, confirm with Desync this node, read the Done outcome whose effect table shows wsrep_desync OFF to ON and State Synced to Donor/Desynced, close the sheet and see galera-1 Donor/Desynced after the follow-up read, then click Resync this node…, review SET GLOBAL wsrep_desync = OFF, confirm, and read the outcome as the effect table shows the node back to Synced.](../screenshots/howto-galera-node-actions.gif)

What you see: the result shows the state before and after. A completed Desync or Resync also reads the topology nodes again. Maintenance does not prove existing work has drained. If the server's transition period cannot be used, the disabled action explains how to change it. During a PXC upgrade across major versions, the server can keep maintenance on until the versions agree.

**Bootstrap a Primary component…** is for recovery after losing the Primary component. In a topology, the review compares saved peers before you confirm. Read its refusals and unread-node warnings first. Nodes outside the component without a saved connection were not checked. On MariaDB servers that load the wsrep_provider plugin, it sets `wsrep_provider_pc_bootstrap = ON` instead of changing provider options. For a stopped cluster, use the advisor below.

Related: [Run a cluster action on another member](#run-a-cluster-action-on-another-member) and [Reviewed changes](safety.md#reviewed-changes).

## Recover a Galera or PXC cluster

Use this after a cluster outage when you need to compare nodes before choosing how to recover.

1. Open a topology that includes a saved database connection for every node. In **Topology**, switch to **Cluster actions** and click **Recover a stopped cluster…** under **Recovery** (clicking **Recovery advisor…** or, when the read fails, **Recover a stopped cluster…** on the **Cluster** tab switches to **Cluster actions** when that tab is shown and opens the advisor).
2. Choose **Collect evidence**. In **Node access**, link each node to its saved SSH connection. Check any **Path to provider files over SSH** shown when the SSH path differs from the node's own provider directory. Trust the host key in **Files > SSH connections** after comparing its fingerprint. Collect again after changing access.
3. Read each node's evidence and missing facts. Running nodes supply SQL evidence. For a stopped node, confirm **Mark stopped**, then use **Read files over SSH** to collect `grastate.dat` and `gvwstate.dat`, or **Paste…** to supply their contents. A failed database login alone does not prove that a node stopped.
4. If a position needs recovery, choose **Show commands** on that node. Copy the recovery command with its output envelope, run it on that stopped instance, then paste the complete **Recovery output (with the envelope)** back. Supply the installation facts the advisor asks for before following any startup command.
5. Confirm **These are all the nodes of this cluster** only after including every node, including unreachable ones. Read the recommendation and every reason. The advisor may name the most advanced node, advise starting every node normally, or refuse until evidence is complete. A refusal needs to be resolved before continuing.
6. Before a recommended Bootstrap, acknowledge that no node or partition was bootstrapped separately and that quorum overrides remained off since the last shared Primary view. Follow commands for the selected node only. If the advisor asks for a provider-file edit, make that edit yourself and read the file again.
7. For a command you want myflames to run, choose **Run over SSH after review** in the mode chooser or **Settings > Clusters > Host commands**. Check the command, target, host key and account. Type the node name and confirm. Every command needs its own review, even if you remember the mode.
8. Check the result and **Audit**, then read the nodes again before the next step. After an interruption, the outcome is unknown: check what happened on the node before retrying.

![Open a topology with a saved connection for every node, open Topology > Cluster on the non-Primary component and click Recovery advisor… (which switches to Cluster actions and opens the Recovery advisor), collecting the nodes' evidence; paste grastate.dat and then gvwstate.dat for the node that did not answer, confirm These are all the nodes of this cluster, read the comparison that names galera-2 the most advanced, open Show commands on galera-2 for the recommended recovery commands, and acknowledge that no node was bootstrapped separately.](../screenshots/howto-galera-recovery.gif)

What you see: each node has its own evidence, position and reason. The advisor compares positions and explains whether the evidence supports a recovery path. Resolve the reasons it shows before acting. A recovered position can survive another collection while the node stays stopped and its saved files still match.

Good to know:

- **Show commands** is the default. Recovery requires a topology; a single connection cannot compare the full inventory.
- To run recovery over SSH, use the server account or opt into **Use sudo -n** for that node. The opt-in uses non-interactive sudo and never asks for a sudo password; on `systemd` hosts, `sudoers` must list `/usr/bin/systemctl start --no-block <unit>` explicitly (without `--`) for normal `restart_all` starts.
- If a provider file reports permission denied, add the SSH user to the group that owns the data directory, often `mysql`, then read again. The sudo opt-in applies to host commands, not SFTP reads.
- A clean shutdown can remove the saved Primary view. The review then warns that host identity is proved only by the saved history and still asks for the node name.
- Foreground server starts and manual file edits remain steps to do yourself. If you quit myflames cleanly while an SSH recovery command runs, myflames marks the run **Outcome unknown** at once and keeps blocking new commands on that node after restart until you check the node and confirm (no time-limit wait; an abrupt crash still keeps the time-limit wait). Run mode is verified on MariaDB 10.11 systemd hosts (normal starts use `systemctl start --no-block <unit>` so starting one node does not wait on the other stopped nodes); PXC systemd hosts remain unproved.
- PXC 5.7 (Galera 3) actions are checked against the server side only. Galera Cluster for MySQL outside 8.0 and 8.4 stays read-only, and Recovery advisor host commands are not yet supported for Galera Cluster for MySQL.

Related: [Cluster](server.md#cluster), [File transfer](files.md) and [Reviewed changes](safety.md#reviewed-changes).

## Restart, rejoin or bootstrap cluster nodes over SSH

Use this when every node in a Galera, Percona XtraDB Cluster or InnoDB Cluster topology has a saved **Remote management** SSH link (see [Set up Remote management](howto-connections.md#set-up-remote-management)) and you want to restart, stop, rejoin or bootstrap nodes over SSH with quorum, proof and `grastate.dat` checks.

1. Open the cluster's topology in **Topology** and switch to **Cluster actions**. Cluster actions reads nothing from the servers: it works from saved SSH connections and **Remote management** links, so it opens and runs even when every node is stopped (**Cluster actions** on **Home** or **Cluster actions…** in the **Cluster** tab's **Service commands** section opens this tab directly, and **Topology** > **Map** and **Members** show per-member **Node actions** in their inspectors). From **Home**, the topology opens even when its nodes are stopped, and the status line then says no member answered.
2. To run an action on one member, use its row under **Members** in **Topology** > **Cluster actions** (or **Node actions** in **Topology** > **Map** or **Members**):
   - **Galera / PXC**: **Restart…** (`systemctl restart <unit>`), **Stop…** (`systemctl stop <unit>`), or **Start / Rejoin…** (`systemctl start --no-block <unit>` on a stopped node after checking saved `last_proved`, `grastate.dat` / `gvwstate.dat` cluster UUID and at least one Primary Synced peer of the node's own cluster; members of another Galera cluster in the topology, such as an async DR cluster, are listed in the review and left alone. The start does not wait for the state transfer, and myflames then waits up to 300 seconds for the node to reach Synced: a longer state transfer keeps running on the host, but the action ends as **Done (not fully verified)** and the cluster lock is released, so check the node before the next action). **Start / Rejoin…** needs the node's topology: on a connection that is not opened as a topology it is shown disabled with the reason.
   - **InnoDB Cluster / Group Replication / ClusterSet**: **Restart…** (`systemctl restart <unit>`), **Stop…** (`systemctl stop <unit>`), or **Start…** (`systemctl start <unit>`). Stopping or restarting checks `group_replication_bootstrap_group` OFF at runtime and not persisted ON (refusing when the persisted value cannot be read; check your option file yourself, since it cannot be read over SQL), majority quorum across `ONLINE` members and `group_replication_start_on_boot` ON (for restarts), and warns when restarting a single-primary `PRIMARY` triggers a primary failover. **Start…** of a member is verified only when it comes back `ONLINE` with another member, so a member that starts alone in a new group is never reported as verified; check that `group_replication_bootstrap_group` is not set `ON` in `mysqld-auto.cnf` or `my.cnf` first, since a stopped server cannot be read over SQL. Any action refuses when the member's cluster state cannot be read, rather than treating it as a standalone server.
3. To restart every node of a Galera or PXC cluster one at a time, click **Rolling restart…** under **Whole cluster** in **Topology** > **Cluster actions**. Members that are not Galera nodes of this cluster (an async replica, ProxySQL, Readyset, or a proxy that forwards to a node) are listed in the review and left alone; every other member must answer, and a member whose Galera state cannot be read refuses the rolling restart rather than being left out. myflames requires at least two writable, linked members covering a strict majority weight at every step, verifies live same-server proof and `Primary` `Synced` state on all members before starting (restarting non-active members in alphabetical order first and the active member last), re-checks cluster state and drift before each node, and waits up to 300 seconds per node for `Primary` `Synced` before advancing.
4. To bootstrap a stopped Galera or PXC cluster, click **Bootstrap Primary…** under **Whole cluster** in **Topology** > **Cluster actions** after collecting node facts (`state_dir`) in **Recovery advisor**. Every topology member must be linked, stopped over SQL and `systemd` (plus `mysql@bootstrap.service` inactive and `systemctl is-enabled -- mysql@bootstrap.service` reporting `disabled` on PXC), with reconciled `grastate.dat` (`seqno` not `-1`), no `restart_all` Primary view, saved `last_proved` matching the target, host proof for every other member (its saved `last_proved` matching the host key and `/etc/hostname`, or a `gvwstate.dat` naming its saved communication UUID), and the target holding the highest `seqno` and `safe_to_bootstrap: 1`. Galera deletes `gvwstate.dat` on a clean shutdown, so run **Check** in **Remote management** on each member while it runs to save its proof; a member that was never proved refuses (`proof_missing`, naming it), and you bootstrap on the host yourself.
5. In the review sheet, verify the exact host commands, SSH targets, pinned host-key fingerprints, same-server proof and **Cluster impact** (including the **Cluster node positions (`grastate.dat`)** table for bootstrap). For **Bootstrap Primary…**, tick the acknowledgement checkbox confirming no node or partition was bootstrapped separately and `pc.ignore_sb` and `pc.ignore_quorum` remained OFF. On **Production** connections, type the connection name (or topology name for **Rolling restart…**) to confirm.

![On the galera topology in Topology > Cluster, click Cluster actions… under Service commands · the whole cluster, then on the Cluster actions tab click Restart… for galera-3, review the host command, same-server proof and Cluster impact, click Cancel, then click Rolling restart… under Whole cluster, review the three nodes' commands in order with galera-1, the node in use, last, type galera to confirm and click Cancel so nothing runs.](../screenshots/howto-cluster-host-actions.gif)

What you see: each command runs through `sudo -n --`, followed by post-command verification (`Verified`, `Joining`, `Timed out`, `Cancelled` or `Failed`) and a **Before and after verification** table. On PXC, bootstrapping runs `systemctl start mysql@bootstrap.service` and notes that once peers rejoin and reach `Synced`, you should run a separate reviewed transition to stop `mysql@bootstrap.service` and start the normal service unit.

Good to know:

- **MariaDB vs PXC bootstrap `sudoers`**: MariaDB Galera bootstrap requires passwordless `sudo` for `galera_new_cluster` on `mariadb.service`; PXC bootstrap requires passwordless `sudo` for `systemctl start mysql@bootstrap.service` and `systemctl stop mysql@bootstrap.service` (and live PXC `systemd` lab verification is still pending).
- **Bootstrap refusals**: **Bootstrap Primary…** refuses when a `Primary` or running node still exists, when `grastate.dat` has `seqno: -1` (run position recovery in **Recovery advisor** first), when `safe_to_bootstrap` is `0` (edit `grastate.dat` on the host manually only after confirming no peer is ahead), when another node has a higher `seqno`, when a complete `gvwstate.dat` Primary view with `pc.recovery` calls for normal `restart_all`, or when `wsrep_cluster_address` is empty (`gcomm://`) or persistent `--wsrep-new-cluster` is set.
- **Partial rolling restart and Outcome unknown**: if a node fails verification or is cancelled between steps during **Rolling restart…**, later nodes stay **Not sent** and the outcome reads **Partial**. If myflames quits while an SSH command runs on the host, the result reads **Outcome unknown** and blocks new actions on that node and its cluster until you clear it with **Acknowledge unknown outcome** after the timeout. If the command times out, drops or is cancelled after it started, the result also reads **Outcome unknown**, but new actions are not blocked: the command may still be running on the host, so check the node before the next action.

Related: [Control a database service over SSH](howto-connections.md#control-a-database-service-over-ssh), [Recover a Galera or PXC cluster](howto-topology.md#recover-a-galera-or-pxc-cluster), [Service](server.md#service) and [Remote management over SSH](safety.md#remote-management-over-ssh).

## Give an account a missing privilege for a cluster action

Use this when a cluster action is disabled because the connected account (or the target member's saved connection in a topology) lacks a required MySQL or MariaDB privilege.

1. Open **Topology** in the sidebar (on its **Cluster** tab when a topology is open) and find the disabled action under **Changes · the whole cluster** on the overview or in the selected member's inspector.
2. Click the disabled button: a message anchored to it names the missing privilege (for example `Needs GROUP_REPLICATION_ADMIN or SUPER.` on MySQL or `Needs SUPER.` on MariaDB Galera) and says `Run the statement below as an administrator, then Refresh.`.
3. Click **Copy** beside the `GRANT` statement box in the message to copy the exact `GRANT` built for that session's `CURRENT_USER()` account.
4. Grant the privilege as an administrator on that server: either switch to an administrator connection and run the copied `GRANT` in **Query editor** (or grant the privilege in **Server** > **Users and roles** under **Grants** and click **Review changes**), or run it in another SQL client.
5. Return to **Topology**'s **Cluster** view on the original connection and click **Refresh** in the toolbar.

![In Topology > Cluster, find a disabled action under Changes · the whole cluster or in a member's inspector whose reason names a missing privilege, and click Copy beside its GRANT statement to copy the statement to run as an administrator before clicking Refresh.](../screenshots/howto-cluster-grant.gif)

What you see: after **Refresh**, myflames re-reads `SHOW GRANTS` for the account that runs the action; once the required privileges are present, the action button becomes enabled so you can click it to review and confirm the change.

Good to know:

- myflames never runs the suggested `GRANT` statement as part of a cluster action. For InnoDB Cluster mode switches and replica-cluster switchover through MySQL Shell, the suggestion includes both the global privileges and the `mysql` and `mysql_innodb_cluster_metadata*` schema privileges with `WITH GRANT OPTION`, escaping `_` and `%` in schema names when `partial_revokes` is `OFF`.
- When `SHOW GRANTS` or `CURRENT_USER()` could not be read or verified, myflames does not disable an otherwise eligible action. Instead, the action's reason (click a disabled action to open it) and the review sheet's warnings carry `Privileges could not be read; the server refuses the change if one is missing.`, and the server itself enforces the privilege check when the statement runs.
- For MySQL Shell actions whose privileges MySQL Shell checks only at runtime (**Rejoin to the cluster…** and ClusterSet actions under **Changes · the ClusterSet**), the action notes `MySQL Shell checks the privileges it needs when it runs.`. If a schema-scoped `GRANT` needs wildcard escaping and `partial_revokes` could not be read in the session, myflames omits the `GRANT` box and asks you to **Refresh** and try again.

Related: [Create a database user and edit its grants](howto-server.md#create-a-database-user-and-edit-its-grants), [Users and roles](server.md#users-and-roles) and [Cluster](server.md#cluster).

## Take a ProxySQL backend out of traffic

Use this to drain a backend before restarting it, or to check where the query rules send each statement.

1. Open **ProxySQL** in the sidebar, connected to the ProxySQL Admin interface (port 6032 by default).
2. Check **Topology**, **Servers**, **Hostgroups**, **Query rules** and **Query digests**.
3. In **Servers**, select the backend and click **Set OFFLINE_SOFT…** in the inspector; **Change weight…** shifts traffic gradually instead.
4. Review the statements and confirm: the change edits the memory copy and loads it to runtime in one reviewed step.
5. On the **Configuration of servers** line, click **Save servers to disk…** so the change survives a ProxySQL restart.
6. Open **Query digests** to see which rule evaluated each statement and where it was routed.

![Open ProxySQL, switch to Servers, select a backend, click Set OFFLINE_SOFT… in the inspector, review the ProxySQL statements, confirm, and close the outcome sheet.](../screenshots/howto-proxysql-offline.gif)

What you see: an OFFLINE_SOFT backend gets no new traffic while queries and transactions already on it finish; the Servers list shows it out of the runtime pool.

Good to know:

- ProxySQL keeps three copies of its configuration (memory, runtime and disk). Save to disk is a separate, separately reviewed change; the result of a change offers it as the next step.
- **Set OFFLINE_SOFT…** is not offered for a server a monitor manages (for example the Galera monitor), because the monitor would put it back in traffic within seconds.

## Create a Readyset cache for a query

Use this when a frequent proxied query should be served from Readyset instead of the upstream database.

1. Open **Readyset** in the sidebar and select **Proxied** to see the uncached queries observed passing through Readyset.
2. Select a query and click **Create cache…** in the inspector.
3. In the **Configure Readyset cache** sheet the support check runs as soon as the sheet opens with the query pre-filled; the **Check support (EXPLAIN)** button re-runs it after you edit the query. Read the **Shallow** and **Deep** verdicts with their reasons.
4. Choose the **Cache type**: **Shallow cache (TTL & refresh)** or **Deep cache (streaming dataflow)**. For a shallow cache, set **TTL (seconds)** and optional refresh and coalesce values.
5. Click **Review CREATE CACHE…**, check the exact statement and confirm.

![Open Readyset, switch to Proxied, select a proxied query, click Create cache…, wait for Check support (EXPLAIN) to show Shallow: Supported, click Review CREATE CACHE…, confirm Create shallow cache, and close the outcome sheet.](../screenshots/howto-readyset-cache.gif)

What you see: the cache is created and appears on the **Caches** tab with its type and status; matching queries stop being proxied to the upstream for reads the cache serves.

Good to know:

- The support check runs EXPLAIN CREATE CACHE as a dry run; when one cache type is unsupported the sheet says why and pre-selects the other.
- A new cache whose query collides with an existing cache replaces it; the sheet names the collision before you confirm. The **Caches** tab's **Export SQL** exports the cache definitions as DDL; exports start with a `charset utf8mb4` line when runnable SQL or an emitted `USE` statement contains a non-ASCII character immediately before a backtick or backslash, so import them with the `mysql` or `mariadb` client.
