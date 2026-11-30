# Network Bridge

Lightweight, portable terminal application for robot network access.

**Development candidate — not a qualified release.** DDS access, SSH TCP
mapping, HTTP proxy, native Shell and SFTP are integrated with the real TUI.
Transparent TCP (sshuttle) is disabled until its privilege and recovery gate
passes. ARM64 hardware, robot-network qualification and original DDS build
provenance remain pending.

## Run the portable directory

A portable release has not yet been published. See Development below for
source-mode usage and the candidate assembly instructions.

On Ubuntu with system Python 3.10–3.12, OpenSSH client and iproute2, extract
the ZIP or copy the complete directory. No pip, uv or system installation
is required on the target. Keep the files together.

```bash
cd network-bridge
sha256sum -c SHA256SUMS
./network-bridge
```

Use `./network-bridge --debug` for additional first-party diagnostics.
Logs are private, rotated files under the XDG state directory (default `~/.local/state/network-bridge/logs/`).
Use a real interactive terminal. Do not run the application as root merely
to enable transparent access. Start with `/config save` to define the profile
and topology, then `/connect` to select it. No access is started automatically.
Use `/help` for the available commands and `/status` to inspect actual state.
The feature rows open their corresponding operation forms.

For SSH first use, verify the native host fingerprint using an independent
trusted source. Credentials are handled by native OpenSSH, not stored in the
profile. DDS Preview observes the configured LAN without forwarding; select
exact Topic/Type pairs and explicitly confirm Access. `/disconnect` stops
the session and `/exit` requests controlled shutdown. A cleanup warning is
not a successful disconnect; keep the recovery evidence.

## Development

Authoritative documents:
[Architecture & UX](https://app.notion.com/p/426da2b2a80f81609f9eda430d93ef82),
[Detailed Design](https://app.notion.com/p/426da2b2a80f817db7f0cc3c703df5d2),
[Development Plan](https://app.notion.com/p/426da2b2a80f81a4ad92fbe39c47309b).

Baselines: NB-ARCH-20261128-R9, NB-DD-20261128-D6,
NB-DEV-20261128-R5, Main R7 / Unified Dialog R4.

In the source repository:

```bash
uv sync --locked
uv run --locked python -m network_bridge
uv run --locked python -m unittest discover -s tests -v
./scripts/check.sh
```

For source-mode DDS, place the two independently verified AppImages under
`network_bridge/tools/ddsrouter/` (ignored by Git). Follow AGENTS.md and
docs/coding-standards.md. Opt-in integration scripts require isolated lab
fixtures; do not run them against live robot networks.

## Configuration and TUI

The network button opens basic profile configuration. For advanced DDS QoS,
WAN ports, complex rules, SSH identities or multiple Remotes, edit the actual
JSON configuration file (its path is shown in /help and the profile menu).
Load the profile explicitly to read changes; active resources are not
reconfigured implicitly. The TUI preserves advanced values when saving basic
fields and refuses to overwrite a file changed since its last read.

The production layout requires at least 80×24 terminal cells; larger terminals
keep the same centered layout. Run focused UI checks with:

```bash
uv run --locked python -m unittest discover -s tests -p 'test_tui.py' -v
```

## Build a portable candidate

Commit reviewed first-party changes locally before assembling. The build
uses uv.lock, accepts the independently reviewed DDS and license input
directories, and optionally uses a locked wheel cache for offline assembly:

```bash
python3 scripts/build_release.py --output dist/candidate \
  --routers /absolute/path/ddsrouter --licenses /absolute/path/licenses \
  --wheels /absolute/path/wheels
```

Output contains the portable directory and ZIP, the 11 locked pure-Python
runtime dependencies, both DDS AppImages, license notices, manifest and
SHA256SUMS. No third-party binaries or generated releases belong in Git.
The manifest describes the source commit and candidate limitations; a
successful assembly or checksum verification is not production qualification.

## License

Network Bridge is licensed under the [Apache License 2.0](LICENSE).
