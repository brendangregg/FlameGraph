# Changelog

The release notes for every published version are in [docs/release-notes](docs/release-notes/index.md).

This file lists the changes merged since the last release. Add an entry under [Unreleased] in the same pull request as the change, under the heading of the section it belongs to: `### New features`, `### Improvements`, `### Bug fixes`, `### Security fixes`, `### Deprecations and removals` or `### Packaging notes`. Write it for people who use myflames, the way the release notes are written (docs/DEVELOPER_REFERENCE.md, "Release notes"). When a version ships, its entries move into `docs/release-notes/X.Y.Z.md` and this section starts empty again.

## [Unreleased]

### New features

- Adds the Linux x86_64 desktop app in `.deb`, `.rpm`, and `AppImage` formats (glibc 2.34 or newer), with the Chromium sandbox kept enabled, in-place updates for `AppImage` installs (update notices linking to GitHub Releases for `.deb` and `.rpm`), and the bundled MySQL 8.4 client.
- Linux packages are GPG-signed and come with a signed checksum list; each release is checked against the published release key before it ships.
- Adds **Workload > Host** and **Workload > Recordings** for Linux database hosts paired through **Remote management**. **Host** samples CPU, pressure, memory, swap, `mysqld` threads, disk latency, filesystem free space, and network counters over SFTP on **Read host**, while **Recordings** runs ten reviewed, self-ending `bpftrace` traces with flame graphs, latency histograms, tables, and event lists. A recording lists bpftrace's warnings under its result, and when the database server restarted or the link changed since the last check, **Check host again** checks the host on your click.
- Adds AliSQL support (validated on AliSQL 8.0.44-3): myflames recognizes AliSQL servers, labels them with their release (such as **AliSQL 8.0.44-3**), applies MySQL rules across the workspace, shows a **DuckDB** chip on connection tests when `duckdb_mode` is enabled, and withholds upstream MySQL upgrade targets in **Maintenance** and Oracle MySQL end-of-life dates in **Full analysis**.
- Adds DuckDB storage engine support for MariaDB 11.4.14+/11.8.10+ (`mariadb-plugin-duckdb`) and AliSQL (`duckdb_mode=ON`): opens DuckDB query profiles across every plan view with widths showing CPU time summed over DuckDB's threads beside wall time and literal hiding for DuckDB filters, conditions and SQL; adds **Show DuckDB's plan** on MariaDB fallback plans and AliSQL `FORMAT=JSON` capture errors to check the query and open the profiling statement (`run_in_duckdb` or `CALL dbms_duckdb.query`) in the Query editor for reviewed execution, with **Open as plan** on the result (the button is disabled from the start, with the `GRANT` to copy, when the account is known to lack `SUPER`); suppresses InnoDB, index and buffer-pool advice for DuckDB tables; details product-specific blockers and changes in `ALTER TABLE ... ENGINE=DuckDB` reviews; updates **Health**, **Parameters**, **Indexes**, **Tables** and **Replication** for DuckDB counters, variables, placeholder table sizes and replica requirements; and counts `duckdb_memory_limit` in the **Full analysis** memory estimate.

### Improvements

- **Server > Health** and **Tuning > Full analysis** now include a **Host** family of 17 host checks and 7 SQL-to-host cross-checks whenever the connection's linked **Remote management** SSH session is already open. Neither view opens an SSH connection on its own.

### Bug fixes

- Fixed an issue where the window status bar cut the engine version and the connection short at narrow window widths ("AliSQL 8...."). They now stay whole, and the facts that do not fit move behind a **+N** button that lists them.
- Fixed an issue where file choosers, **Files** transfers, dumps, restores, connection imports and SSH key fields accepted folders that belong to the desktop app itself. They now refuse those folders, and app updates are checked against the release they come from.
- Fixed an issue where a section's page in **Tuning** > **Full analysis** listed its findings as unstyled buttons, with each finding's status, title and value run together; the findings are now rows with the status, title and value apart, across the page's full width.
- Fixes the **Server > Health** tile **Buffer pool hit ratio**, which showed a cut-off sentence instead of a value when the sampled window had no page requests; it now shows a dash, and the tile's details still say why.
- Fixes MariaDB plans that failed to open with "Cannot parse as JSON" when the query had a double quote or backslash inside a string, or ran under `sql_mode` `ANSI_QUOTES`: MariaDB writes that SQL text into its JSON plan without escaping it, and myflames now repairs those values when it reads the plan, in the Query editor, in captured plans and in plans imported from a file or pasted in **Plans** or **Investigations**.
