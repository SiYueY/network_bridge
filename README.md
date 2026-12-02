# Network Bridge

Lightweight, portable terminal application for robot network access.

The current source tree contains the PS-04 integration implementation and the
Final Code & Documentation Closure Correction completed on 2026-12-02 against
the frozen R8/R10/D7 contracts. This source build is not a qualified portable
release.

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
The portable development candidate has been assembled with dependency and
license closure. Real-platform qualification and the DDS Router EOL/security
decision remain PS-05 release gates.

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
uv run --frozen python -m network_bridge --config /absolute/path/config.yaml
```

The Settings dialog contains three groups:

- **General** — configuration path, Load, Reload, Save, and Save As.
- **Network** — Direct/Bridged topology plus Local (read-only), Bridge SSH, and
  Remote target navigation. Host details are opened in focused detail dialogs;
  Remote entries are not edited as a pipe-delimited text file.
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
/dds env
/dds shell
```

`confirm` explicitly confirms the selected source/network isolation and traffic
budget. `trust` allows native OpenSSH to ask about a previously unknown Host
Key on a Bridged path; it never disables Host Key verification.

Preview creates only the source-side LAN participant and Echo discovery. It
does not create the Local/WAN data path. The Topics view lists discovered
Topic/Type pairs; selecting them explicitly replaces the current rules with an
exact Allowlist before Preview is withdrawn and Access starts. Saved
All/Allowlist/Blocklist policy can start Access directly when reclaim is
disabled; when both lists are present, Blocklist exclusions take precedence.

Reclaim requires a Preview preflight that observes every selected source Topic
with explicit SET VOLATILE durability. During Access, discovery of a related
endpoint with unknown or non-VOLATILE durability, or loss of discovery integrity,
withdraws the reclaim-enabled Access.

The Router binary is selected only by CPU architecture; ROS 2 Humble/Jazzy are
not Router build profiles. The Local DDS participant always includes loopback.
In Direct topology it is loopback-only unless `dds.local_interface` is set. In
Bridged topology a blank `dds.local_interface` reuses `dds.local_wan_ip`,
matching the normal PC-side Router configuration; setting it explicitly to
`127.0.0.1` requests loopback-only isolation.

`/dds env` and `/dds shell` use one ROS-distribution-neutral tool environment.
When Local DDS is loopback-only, Network Bridge generates a private Fast DDS XML
profile. When a physical Local interface is present, no private Fast DDS profile
is needed. Existing ROS distribution/workspace setup remains the user's
environment rather than a Network Bridge Humble/Jazzy profile. For mixed ROS 2
distributions, incompatible ROS graph metadata such as `ros_discovery_info`
must be handled explicitly in the saved DDS blocklist when applicable; Network
Bridge does not hide that site policy inside the Router binary.

DDS Router AppImages are not committed to the source repository. Source-mode
DDS expects independently verified artifacts under:

```text
network_bridge/tools/ddsrouter/
```

The current development candidate contains the fixed amd64/arm64 Router
artifacts. Final DDS distribution remains blocked by the Router EOL/security
decision described under Current qualification boundary.

### TCP

Transparent TCP remains unavailable until the sudo/NAT qualification gate
passes. Saved and temporary OpenSSH mappings are independent of that gate.
Temporary mappings are not written to the YAML configuration:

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
/internet uri
/internet shell
/internet apt
/internet stop
```

Direct mode owns a loopback proxy.py process and an independent SSH reverse
mapping. Proxy mode reuses the explicitly configured existing HTTP/Mixed proxy
and owns only the reverse transport. The active URI can be copied, Proxy Shell
exports proxy variables only to that native shell, and the APT example is an
explicit per-command option string. Network Bridge does not change global proxy
settings.

### Shell and Files

```text
/shell TARGET [trust]
/shell TARGET command
/files TARGET [trust]
```

Both use the native controlling terminal and system OpenSSH. `/shell TARGET
command` copies an independent OpenSSH command for use outside the application.
`trust` means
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

The application does not maintain a persistent Risk Journal. Transparent NAT
remains disabled pending ordinary-user sudo/NAT qualification. DDS distribution
is separately blocked by the pinned DDS Router 2.3.0 EOL risk; this is a
release decision, not a reason to silently change the reproducible Router source.

## Current qualification boundary

Implemented source behavior and targeted tests do **not** constitute the final
portable release qualification. The current development candidate has already
completed dependency closure, license collection, portable directory/launcher
assembly, fixed Router artifact hashing, manifest generation, and SHA256SUMS.
PS-05 still owns:

- Ubuntu 22.04/24.04 platform checks;
- real ARM64 qualification;
- representative Ethernet/Wi-Fi/mixed-path checks;
- real ordinary-user sudo/NAT validation;
- representative real robot/network qualification;
- original DDS Router CI provenance;
- explicit acceptance of DDS Router 2.3.0 EOL risk, or migration to a
  supported Router followed by Humble/Jazzy compatibility and behavior
  qualification;
- final release decision and release documentation.

At the 2026-12-02 security review, the fixed Router source declares Fast DDS
2.14.7, which is the current latest 2.14 LTS patch and includes published security
fixes. DDS Router 2.3.0 is nevertheless the EOL final 2.x release and receives no
further bugfixes or security updates. DDS Router 3.5.4 is available and declares
Fast DDS 3.6.2, but it is not yet qualified against this application's ROS 2
Humble/Jazzy and platform matrix. The fixed 2.3.0/2.14.7 pair is retained only
for reproducibility; distributing an EOL Router still requires explicit risk
acceptance or a qualified migration.

Any condition that cannot be exercised on available hardware remains explicitly
Qualification Pending rather than being inferred from unit tests or QEMU.

## License

Network Bridge is licensed under the [Apache License 2.0](LICENSE).
