# Changelog

The release notes for every published version are in [docs/release-notes](docs/release-notes/index.md).

This file lists the changes merged since the last release. Add an entry under [Unreleased] in the same pull request as the change, under the heading of the section it belongs to: `### New features`, `### Improvements`, `### Bug fixes`, `### Security fixes`, `### Deprecations and removals` or `### Packaging notes`. Write it for people who use myflames, the way the release notes are written (docs/DEVELOPER_REFERENCE.md, "Release notes"). When a version ships, its entries move into `docs/release-notes/X.Y.Z.md` and this section starts empty again.

## [Unreleased]

### New features

- Adds a **Cluster actions** tab to **Topology** for cluster topologies with per-node **Restart…**, **Stop…** and **Start…** (or **Start / Rejoin…**) over SSH, whole-cluster **Rolling restart…** and **Bootstrap Primary…** on Galera and Percona XtraDB Cluster, and **Recovery** (**Recover a stopped cluster…**). Every command opens a plan to review first. Members that the **Map** read finds outside the cluster (ProxySQL, Readyset, replicas) are skipped, and members not read yet wait for **Read the Map** before any whole-cluster command runs. A **Rolling restart…** stopped part way names each node's outcome on the **Cluster actions** tab. If the saved connection a command runs on, or the topology's members or their addresses, change while its plan is open, the plan's command button (such as **Restart service**) stays disabled with a note to plan again.

### Improvements

- Replaces the **Map** view in **Home** > **Connections** with **Grid** (default) and **Stack** views beside **List**, and shows cluster topology suggestions as a banner above **Grid** and **Stack**. **Grid** groups tiles by topology with linked SSH hosts folded under their database connections behind a toggle, while **Stack** arranges one topology by role with each linked SSH host tucked directly under its database tile.
- Runs cluster host commands from **Topology**'s **Cluster actions** tab (and **Node actions** in **Topology** > **Map** and **Members**) only, removing rolling restart, bootstrap and per-member host command buttons from **Home**'s topology inspector. **Cluster actions** buttons in **Home**'s **Grid**, **Stack** and topology inspector use the topology first when needed (even opening a fully stopped Galera or Percona XtraDB Cluster so **Bootstrap Primary…** and the **Recovery advisor** stay reachable) and open **Topology** on **Cluster actions**, while individual **Server connections** keep their **Service actions** in **Home**.
- Moves service command buttons and recovery triggers out of **Topology**'s **Cluster** tab into **Cluster actions**. On an open topology, **Service commands · the whole cluster**, each member's **Service commands** section, **Recovery advisor…** and **Recover a stopped cluster…** switch to **Cluster actions** when that tab is shown (and open the **Recovery advisor** for recovery), while SQL cluster changes remain in the **Cluster** tab.
- Moves the **Cluster** place into **Topology** as its **Cluster** tab. **Topology** now adapts its tabs to the kind of topology, opening clusters on **Cluster** and other topologies on **Map**, and shows a single server's cluster directly. Links that went to **Cluster**, including **Open in Topology** and **Topology · Cluster** in the command palette, now open **Topology** on **Cluster**.
- The Windows app is no longer a preview. The Microsoft Store copy is signed by Microsoft and installs and updates through the Store; the GitHub installer stays available for PCs without the Store.

### Bug fixes

- Fixed an issue where Back and Forward returned to the **Cluster** tab of a topology but showed another member than the one that stop was reading. Each **Cluster** stop now remembers its member and restores it while the window is still on that topology and the member is still in it; otherwise the current member stays and a notice says so. A **Cluster** stop is labelled with its member's name, and **Recent** lists each **Topology** tab and each **Cluster** member as a separate destination.
