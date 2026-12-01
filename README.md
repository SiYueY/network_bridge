# Network Bridge

Lightweight, portable terminal application for robot network access.

The current source tree implements the PS-04 integration baseline for DDS,
native SSH port mapping, Internet access, Shell, Files, and the production
Textual configuration/operation flow. It is still a development build rather
than a qualified portable release.

Transparent TCP through sshuttle remains deliberately unavailable. The
ordinary-user sudo/NAT, DNAT/REDIRECT, parent-loss, and firewall-rule recovery
gate has not been qualified, so the application refuses to enable that path.
Independent OpenSSH port mapping and all non-NAT capabilities remain available.

## Development baseline

Authoritative documents:

- Product Requirements: NB-PR-20261201-R8
- Technical Research: NB-TR-20261201-R6
- Architecture & UX: NB-ARCH-20261201-R10
- Detailed Design: NB-DD-20261201-D7
- Development Plan: NB-DEV-20261202-R7
- UI geometry: Main R7 / Unified Dialog R4

The source repository uses Python 3.10-3.12 and `uv.lock`. Runtime dependencies
are Textual 8.2.8, sshuttle 2.0.0, proxy.py 2.4.10, and ruamel.yaml 0.19.1.
Formal dependency provenance, licenses, portable assembly, and platform
qualification are PS-05 work.

```bash
UV_DEFAULT_INDEX=https://pypi.org/simple uv lock --check
uv sync --frozen
uv run --frozen python -m network_bridge
uv run --frozen python -m unittest discover -s tests -p 'test_*.py' -v
./scripts/check.sh
```

The committed lock is canonicalized against standard PyPI. A developer may
still configure a local mirror in the environment; routine development uses
the reviewed lock with `--frozen`, while the lock check and release assembly
explicitly use the canonical registry so machine-local mirror policy cannot
rewrite project provenance.

## Configuration

Network Bridge uses one YAML configuration. There is no Profile or JSON
compatibility path.

Default file:

```text
$XDG_CONFIG_HOME/network-bridge/config.yaml
```

or, when `XDG_CONFIG_HOME` is unset:

```text
~/.config/network-bridge/config.yaml
```

The first Save creates the default private directory when necessary. An
explicit configuration must already exist:

```bash
uv run --locked python -m network_bridge --config /absolute/path/config.yaml
```

The Settings dialog contains three groups:

- **General** — configuration path, Load, Reload, Save, and Save As.
- **Network** — Direct/Bridged topology, Bridge SSH endpoint, and Remote entries.
- **Bridge** — DDS, TCP mappings/ranges, Internet, Files, and the common feature
  parameters.

Fields not expanded into the common form, such as explicit DDS Built-in Topic
QoS, remain in the same Config and are preserved by YAML round-trip Save/Save
As. Saving never starts a capability. A scope-changing Save is rejected while
the affected native resource is active.

## Main operation flow

The main screen keeps the Main R7 layout:

```text
Header
Network: Local / optional Bridge / Remote
Bridge: DDS / TCP / Internet / Shell / Files
Command
```

Feature rows open task-specific dialogs. Slash commands call the same Session
operations.

### DDS

DDS supports Preview and Access with one concrete owner at a time.

```text
/dds status
/dds preview confirm [trust]
/dds start confirm [trust]
/dds stop
/dds env humble
/dds env jazzy
/dds shell humble
/dds shell jazzy
```

`confirm` explicitly confirms the selected source/network isolation and traffic
budget. `trust` allows native OpenSSH to ask about a previously unknown Host
Key on a Bridged path; it never disables Host Key verification.

Preview creates only the source-side LAN participant and Echo discovery. It
does not create the Local/WAN data path. Access uses the saved All/Allowlist/
Blocklist policy, including Allowlist + Blocklist precedence, and exposes a
private Local Loopback DDS environment. The generated `env.sh` and Fast DDS XML
are removed with the owned DDS access.

DDS Router AppImages are not committed to the source repository. Source-mode
DDS expects independently verified artifacts under:

```text
network_bridge/tools/ddsrouter/
```

PS-05 assembles the final portable artifacts.

### TCP

Transparent TCP remains unavailable until the sudo/NAT qualification gate
passes. Saved OpenSSH mappings are independent of that gate:

```text
/tcp status
/tcp start INDEX [confirm-reverse] [trust]
/tcp stop MAPPING_UUID
```

Each mapping owns an independent SSH transport. Local and reverse listeners are
verified as loopback listeners. Reverse mapping requires explicit confirmation
of the trusted remote loopback policy.

### Internet

```text
/internet status
/internet start confirm [trust]
/internet stop
```

Direct mode owns a loopback proxy.py process and an independent SSH reverse
mapping. Proxy mode reuses the explicitly configured existing HTTP/Mixed proxy
and owns only the reverse transport. Network Bridge does not change global proxy
settings.

### Shell and Files

```text
/shell TARGET [trust]
/files TARGET [trust]
```

Both use the native controlling terminal and system OpenSSH. `trust` means
`StrictHostKeyChecking=ask` for that first-use interaction. Normal connections
use strict checking against Network Bridge's private `known_hosts`. Passwords,
key passphrases, and Host Key confirmation remain owned by OpenSSH.

Files is native SFTP: browsing, directory transfer, `put/get`, `reget/reput`,
progress, cancellation, and rate limiting remain upstream SFTP behavior rather
than application-managed transfer transactions.

## Session and cleanup

`/status` reports concrete Session owners. `/disconnect` stops resources owned
by the current process. `/exit` performs the same cleanup before leaving.

The implementation keeps one withdrawal task per concrete owner. Concurrent
stop/disconnect callers join that task; canceled startup cannot lose a known
cleanup owner; and closing the Session prevents a terminal operation from
becoming active after shutdown has begun. Unknown cleanup remains visible as
Cleanup Pending and is not guessed away.

The application does not maintain a persistent Risk Journal. The only currently
unresolved high-risk gate is the ordinary-user transparent NAT path; it remains
disabled rather than being simulated as qualified.

## Current qualification boundary

Implemented source behavior and targeted tests do **not** constitute the final
portable release qualification. PS-05 still owns:

- dependency source/provenance and license closure;
- portable directory and launcher assembly;
- the fixed amd64/arm64 DDS Router artifacts; the fixed source declares Fast
  DDS 2.14.7, which is the current supported 2.14 LTS patch as of the
  2026-12-02 security review. DDS Router 2.3.0 itself is EOL, so final DDS
  distribution requires explicit EOL risk acceptance or an approved supported
  replacement;
- Ubuntu 22.04/24.04 platform checks;
- real ARM64 qualification;
- representative Ethernet/Wi-Fi/mixed-path checks;
- real ordinary-user sudo/NAT validation;
- representative real robot/network qualification;
- final manifest, SHA256SUMS, package size, and release documentation.

Any condition that cannot be exercised on available hardware remains explicitly
Qualification Pending rather than being inferred from unit tests or QEMU.

## License

Network Bridge is licensed under the [Apache License 2.0](LICENSE).
