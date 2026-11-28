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

Baselines: NB-ARCH-20261128-R9, NB-DD-20261128-D6,
NB-DEV-20261128-R5, NB-UI-20261128-R1.

## Development

Use uv to manage Python and project dependencies. The default development
interpreter is Python 3.10; Python 3.12 compatibility remains required.

```bash
uv sync --locked
uv run --locked python -m network_bridge --help
uv run --locked python -m network_bridge --version
./scripts/check.sh
```

Read [Coding Standards](docs/coding-standards.md) and [AGENTS.md](AGENTS.md).
Backend implementation is in progress. The configuration, process, SSH, TTY,
resource ownership, DDS Router, native SSH mapping, HTTP proxy and SFTP modules
are exercised by focused tests. The normal application entry remains deliberately
unavailable until the backend gate S6-00 passes; there is no production TUI or
release artifact yet. Transparent sshuttle mode requires the real ordinary-user
privilege/reentry qualification before implementation can proceed.

```bash
python3.10 -m unittest discover -s tests -v
python3.12 -m unittest discover -s tests -v
./scripts/check.sh
```

The opt-in integration scripts in `tests/integration_*.py` are for isolated lab
containers only, not live robot networks. They use the existing fixed lab
fixtures described in the development evidence in Notion. Do not run them
against production systems.

## Packaging

The repository does not contain vendored dependencies, native binaries,
third-party license copies, or generated releases. Native backends are
acquired as needed for their implementation tasks. S7 assembles the
portable release from the approved inputs and collects applicable licenses.
The target machines do not need uv to run the eventual portable release.
