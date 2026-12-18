# Changelog

The release notes for every published version are in [docs/release-notes](docs/release-notes/index.md).

This file lists the changes merged since the last release. Add an entry under [Unreleased] in the same pull request as the change, under the heading of the section it belongs to: `### New features`, `### Improvements`, `### Bug fixes`, `### Security fixes`, `### Deprecations and removals` or `### Packaging notes`. Write it for people who use myflames, the way the release notes are written (docs/DEVELOPER_REFERENCE.md, "Release notes"). When a version ships, its entries move into `docs/release-notes/X.Y.Z.md` and this section starts empty again.

## [Unreleased]

### New features

- Adds the Linux x86_64 desktop app in `.deb`, `.rpm`, and `AppImage` formats (glibc 2.34 or newer), with the Chromium sandbox kept enabled, in-place updates for `AppImage` installs (update notices linking to GitHub Releases for `.deb` and `.rpm`), and the bundled MySQL 8.4 client.
- Linux packages are GPG-signed and come with a signed checksum list; each release is checked against the published release key before it ships.
- Adds **Workload > Host** and **Workload > Recordings** for Linux database hosts paired through **Remote management**. **Host** samples CPU, pressure, memory, swap, `mysqld` threads, disk latency, filesystem free space, and network counters over SFTP on **Read host**, while **Recordings** runs ten reviewed, self-ending `bpftrace` traces with flame graphs, latency histograms, tables, and event lists. A recording lists bpftrace's warnings under its result, and when the database server restarted or the link changed since the last check, **Check host again** checks the host on your click.

### Improvements

- **Server > Health** and **Tuning > Full analysis** now include a **Host** family of 17 host checks and 7 SQL-to-host cross-checks whenever the connection's linked **Remote management** SSH session is already open. Neither view opens an SSH connection on its own.
