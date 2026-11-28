# Network Bridge

Lightweight, portable terminal application for robot network access.

Product scope: DDS Access, TCP Access, Internet Access, Remote Shell and File Transfer.
Runtime targets: Ubuntu 22.04 / 24.04, amd64 / arm64, Python 3.10 / 3.12,
system OpenSSH, Textual 8.2.8 and the approved native backends.

## Design and implementation

Notion is the authoritative design and implementation plan:

- [System Architecture & UX Design](https://app.notion.com/p/426da2b2a80f81609f9eda430d93ef82)
- [Detailed Design](https://app.notion.com/p/426da2b2a80f817db7f0cc3c703df5d2)
- [Development Plan](https://app.notion.com/p/426da2b2a80f81a4ad92fbe39c47309b)

Baselines: NB-ARCH-20261128-R7, NB-DD-20261128-D4,
NB-DEV-20261128-R2, NB-UI-20261128-R1.

## Development

Read [Coding Standards](docs/coding-standards.md) and [AGENTS.md](AGENTS.md).
Run `bash scripts/check.sh` after installing the development-only tools
listed in the standards. A missing tool is a failed check, not a pass.

Repository initialized; production implementation and qualification are not
yet complete. No runtime installation, network operation or release is provided
by this initial repository.
