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
The application is not yet implemented. Develop backend modules first;
add focused tests when actual code or a specific mechanism needs validation.
Formal TUI development follows the backend integration gate S6-00.

## Packaging

The repository does not contain vendored dependencies, native binaries,
third-party license copies, or generated releases. Native backends are
acquired as needed for their implementation tasks. S7 assembles the
portable release from the approved inputs and collects applicable licenses.
The target machines do not need uv to run the eventual portable release.
