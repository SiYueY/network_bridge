# Network Bridge

Lightweight, portable terminal application for robot network access.

**PS-03 implementation checkpoint — not a qualified release.** The current
source tree has completed the core simplification for YAML configuration,
native Shell/SFTP, the direct Session ownership model, SSH/TTY handling, and
remote DDS Router EOF/lease cleanup. Full DDS, Port Mapping, Internet, and
configuration-dialog integration belongs to PS-04.

Transparent TCP (sshuttle) remains deliberately unavailable. Ordinary-user
sudo/NAT, DNAT/REDIRECT behavior, and firewall-rule recovery have not been
qualified and must not be treated as verified. This limitation does not block
native Shell/SFTP or the independent PS-04 work that does not require
transparent NAT.

## Development

Authoritative documents:
[Product Requirements](https://app.notion.com/p/425da2b2a80f81ac8676ccb3d7075c32),
[Technical Research](https://app.notion.com/p/426da2b2a80f818f805fdafab5186821),
[Architecture & UX](https://app.notion.com/p/426da2b2a80f81609f9eda430d93ef82),
[Detailed Design](https://app.notion.com/p/426da2b2a80f817db7f0cc3c703df5d2),
and [Development Plan](https://app.notion.com/p/426da2b2a80f81a4ad92fbe39c47309b).

Current baselines: NB-PR-20261201-R8, NB-TR-20261201-R6,
NB-ARCH-20261201-R10, NB-DD-20261201-D7, NB-DEV-20261201-R6,
Main R7 / Unified Dialog R4.

In the source repository:

```bash
uv sync --locked
uv run --locked python -m network_bridge
uv run --locked python -m unittest discover -s tests -p 'test_*.py' -v
./scripts/check.sh
```

The supported interpreter range is Python 3.10 through 3.12. Development uses
`uv.lock`; target packaging is a later PS-05 concern.

## Configuration

Network Bridge now has one YAML configuration model. The default path is
`$XDG_CONFIG_HOME/network-bridge/config.yaml` or, when XDG_CONFIG_HOME is
unset, `~/.config/network-bridge/config.yaml`.

An explicit configuration is loaded with:

```bash
uv run --locked python -m network_bridge --config /absolute/path/config.yaml
```

An explicitly supplied file must already exist and pass validation. If the
default file is absent, the application starts with an empty in-memory Direct
configuration. The PS-03 TUI supports `/config reload`; configuration forms,
Save/Save As, and the complete General/Network/Bridge settings flow are PS-04
work. There is no Profile or JSON user-configuration compatibility path.

No access is started automatically. Use `/help` for the current command set
and `/status` to inspect actual owned resources.

## Current operation boundary

At this checkpoint:

- `/shell TARGET` opens native OpenSSH for a configured target.
- `/files TARGET` opens native SFTP for a configured target.
- `/dds status|stop` exposes current DDS state/stop; start and Preview UI
  integration resume in PS-04.
- `/internet status|stop` exposes current Internet state/stop; start UI
  integration resumes in PS-04.
- `/tcp status` reports the current boundary. Transparent TCP remains
  unavailable until the ordinary-user sudo/NAT qualification gate passes;
  independent Port Mapping integration resumes in PS-04.
- `/disconnect` stops resources owned by the current session and `/exit`
  performs controlled shutdown.

Credentials remain owned by native OpenSSH and are not stored by Network
Bridge. Host-key verification remains an OpenSSH trust decision. The
application does not maintain a persistent Risk Journal; concrete startup
owners that fail cleanup are retained in the running Session for retry.

## Tests and retained evidence

The active unit/targeted test set covers YAML configuration, DDS generation and
directory behavior, process/network helpers, Session ownership and cancellation,
SSH cleanup, terminal handoff, transparent-scope validation, and the current
TUI geometry/commands. Historical integration scripts for superseded Profile,
managed-transfer, and request-transaction contracts are no longer active tests;
Git history remains the source of record, with local ignored copies retained
only as migration evidence.

For source-mode DDS, place independently verified DDS Router AppImages under
`network_bridge/tools/ddsrouter/` (ignored by Git) when running the relevant
DDS work. Do not run integration experiments against a live robot network
without an isolated and explicitly authorized test scope.

## Qualification and release

There is no current qualified portable release. ARM64 hardware qualification,
robot-network qualification, the ordinary-user sudo/NAT gate, full PS-04 TUI
integration, and final packaging remain pending.

The existing release-assembly code is not part of this PS-03 checkpoint
acceptance and will be reconciled with the final locked dependency closure in
PS-05. Do not treat a locally assembled candidate as a qualified release.

## License

Network Bridge is licensed under the [Apache License 2.0](LICENSE).
