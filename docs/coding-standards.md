# Coding Standards

## 1. Scope and conventions

Applies to first-party Python, Bash, configuration, and tests. Upstream vendored
sources are not reformatted; their original license and provenance are preserved.
Notion Detailed Design is the authority for architecture and behavioral contracts.
These standards do not introduce runtime dependencies or new product features.

| Topic | Python | Bash |
| --- | --- | --- |
| Baseline | Python 3.10 syntax/API; test on 3.10 and 3.12 | Bash 5.1-compatible on Ubuntu 22.04/24.04 |
| Style reference | PEP 8 / PEP 257 | Google Shell Style Guide (project subset) |
| Indentation | 4 spaces | 2 spaces |
| Line length | 88 preferred, formatter-managed | 88 preferred; do not break literal data |
| Encoding | UTF-8, LF, final newline | UTF-8, LF, final newline |
| Format | Ruff format, double quotes | shfmt -ln bash -i 2 -ci |
| Lint | Ruff E4/E7/E9/F/I/B/UP/ANN/LOG/G/RUF100 (ANN excludes tests) | ShellCheck, bash -n |

English identifiers, comments, docstrings, UI strings, log messages and commit
subjects are the default. Documentation may use Chinese. Comments explain
decisions, constraints, ownership and non-obvious behavior, not obvious syntax.
Do not add boilerplate comments or speculative abstractions.

## 2. Python

### 2.1 Naming, modules and formatting

- Modules, packages, functions, methods and variables: snake_case.
- Classes and enums: PascalCase; constants and enum members: UPPER_SNAKE_CASE.
- Internal names use a leading underscore. Use domain vocabulary from the
  design (Local, Bridge, Remote, Target, Session, LAN/WAN/Loopback).
- Prefer explicit imports: standard library, third party, then project.
  No wildcard imports; no unnecessary aliases or circular imports.
- Use pathlib, f-strings, dataclasses, Enum and built-in generics where appropriate.
  Use X | None for optional values; do not use 3.11+ syntax/API unguarded.
- Use double quotes as normalized by Ruff. Avoid manual alignment and
  semicolon-separated statements. Long URLs, literal protocol data and exact
  command fixtures may exceed 88 columns.
- Use PEP 257 docstrings on public modules, types and nontrivial public
  functions: summarize behavior, ownership, failure, side effects and cancellation
  when relevant. Do not repeat type annotations in prose.

### 2.2 API, configuration and architecture

- Annotate public interfaces, cross-module boundaries and nontrivial return types.
  Avoid Any unless native/untyped integration requires it; narrow it at the boundary.
- Prefer small cohesive functions, explicit dependencies, immutable intent/value
  objects where designed, and direct composition. Avoid premature managers,
  registries, DI, event buses, deep inheritance and arbitrary LOC limits.
- Validate untrusted configuration at the boundary: exact schema, address/port,
  scope, unknown keys, non-finite numbers and other DD constraints. Use existing
  atomic write and permissions contract; no silent fallback or hidden defaults.
- Session owns business coordination; backend modules own native resources;
  TUI owns presentation and user input. No network/process side effects on import.
- Follow the designed result/error types. Catch only expected exceptions at the
  appropriate boundary; preserve causes with raise ... from exc. No bare except,
  swallowed failures, or broad catch-and-continue. Use finally/context managers
  for owned resource cleanup.

### 2.3 Native processes, concurrency and security

- Use explicit argv with subprocess/asyncio subprocess; shell=False.
  Never interpolate untrusted data into shell commands or use eval/exec as a parser.
  Native SSH remote command encoding follows its separate DD contract.
- Bound waits, output/log buffers, retries and concurrent operations; use
  monotonic time for elapsed/deadline logic. Do not block the Textual event loop.
- Preserve generation/request identity and cancellation semantics. Release
  only owned resources, drain pipes and reap children; propagate cancellation
  after cleanup. No broad pkill, killall, global firewall restoration or unsafe
  retries; enforce DD's exact resource and TTY contracts.
- Use standard logging and existing bounded/redacted event paths; no password,
  token, private key, business payload or sensitive argv in logs. Do not print
  diagnostics directly over the active TUI. Credentials stay in native SSH
  authentication, not config, process argv or repository.
- No new dependency merely for convenience. Keep Python business logic
  testable without network side effects.

### 2.4 Ownership, states and error boundaries

- Persisted intent, prepared scope, live owner and immutable snapshot are distinct.
  Session coordinates authorization and ownership; each native module verifies
  and releases its own resources. UI code must not create native SSH configuration
  or manage native processes. Do not introduce generic managers or protocols to
  hide concrete ownership.
- Use closed string-valued types for operation, unit, session, commit and
  verification states. Keep serialized values compatible with the design.
  Never infer cleanup success from business success, leader exit or a vanished
  UI row. A late or failed startup must retain its concrete owner until actual
  withdrawal is confirmed.
- One owner completes each withdrawal. Concurrent stop/disconnect callers join
  that task; canceling a waiter does not cancel resource cleanup. Transfer a
  prepared management handle before awaiting the next owner. A finite task
  publishes its final result only after its owned transport is retired.
- A prepared request retains one owner across preparation, confirmation, startup
  and retirement. Use the actual completion Task for finite work rather than a
  parallel notification Future. Derive withdrawal state from its active task.
- An SSH management handle owns only the private workspace it created; do not
  infer directory ownership from an externally supplied ControlPath. Distinguish
  retained in-memory owners from unknown historical risk. Discard a verified
  local download stage locally; only upload-stage removal needs remote access.
- Native startup failures with a known owner must carry that actual owner to
  Session, including failures inside composite DDS or Internet startup. Never
  substitute an anonymous Pending result for a known, retryable owner.
- Persist the exact risky deployment intent before creation; intent is not
  ownership. Historical records and uncertain journal writes block new
  operations at the Session boundary. Only verified current owners may retire
  their records; do not attempt general cross-process recovery.
- Treat file publication, content verification and transport/stage cleanup as
  independent facts. Do not report a committed file as uncommitted when a
  cancellation or diagnostic failure occurs after its publication point.
  Preserve uncertain stages and their evidence; never retry an unknown commit.
- Validate actual destination and the content of a pinned SSH configuration,
  not just the Host descriptor. Use one static validation rule at configuration
  and runtime boundaries, then add separately observed dynamic facts.
- Normalize expected native and input failures to OperationError. At Session
  boundaries, return OpResult for expected business failure; an unexpected
  exception must retain uncertain ownership and produce INTERNAL_ERROR or
  CLEANUP_PENDING. Broad Exception catches are allowed at explicit cleanup and
  reporting boundaries, not as generic control flow. Cancellation must remain
  distinguishable from ordinary failure.
- Name timeouts and limits where their units or semantics are otherwise unclear.
  Prefer short cohesive functions and local domain names to mechanical LOC limits.
  Document non-obvious ownership, locking, cancellation and commit points;
  avoid repeating annotations or syntax in comments.

### 2.5 Application diagnostics

Use Python standard logging; no additional runtime dependency. Each module uses
logging.getLogger(__name__). Configure only the network_bridge logger in the
application entry point, under the instance lock. Default INFO; --debug enables
DEBUG. Do not configure logging in a business module.

| Level | Use |
| --- | --- |
| DEBUG | Bounded diagnostic details and request lifecycle |
| INFO | Meaningful operation, unit, and application transitions |
| WARNING | Expected failures, timeouts, incomplete evidence |
| ERROR | Internal failure, failed or unconfirmed cleanup |
| CRITICAL | A critical safety invariant cannot be maintained |

Use lazy formatting with a stable English message and named correlation fields
(session, request, unit, code, cleanup) where available. Report exception types
and known error codes, not arbitrary exception text or raw argv. Never persist
credentials, private key contents, SSH authentication streams, DDS business
payloads, file contents or unrestricted native stdout/stderr. Native output
buffers and the recovery journal have separate contracts; neither is a log.
Do not log every poll, discovery sample or file chunk.

The private XDG state directory contains logs/network-bridge.log and at most
two rotated backups (2 MiB each, 0600 files, 0700 directory). Do not place logs
inside the portable package or print diagnostics over the active TUI. A logging
write failure must not emit a traceback over the native terminal; report the
diagnostic storage problem after terminal restoration. Logs are diagnostic
evidence, not authority to recover or signal a resource.

## 3. Bash

### 3.1 Scope and style

Bash is for launch, build, packaging and focused test orchestration, not an
alternative implementation of Session, DDS, NAT, SSH or file transfer contracts.
Use #!/bin/bash for shipped Bash scripts on supported Ubuntu systems.
Standalone developer scripts also use Bash. Source-only environment snippets
must be explicitly marked; they must not exit or change caller shell options.

- Functions and local variables use snake_case; constants and exported
  environment variables use UPPER_SNAKE_CASE. Use local in functions and
  readonly for true constants. Declare and assign command substitutions
  separately when exit status matters.
- Use main "$@" for nontrivial executable scripts; quote expansions,
  use "$@" (not $*), arrays for argv, [[ ... ]] for Bash tests,
  $(...) for substitutions and printf for predictable output.
- Use -- before path operands where supported. Resolve resources relative
  to the script, not caller cwd; support paths containing spaces.
- Prefer clear early errors and explicit return codes. For standalone scripts
  use set -euo pipefail when appropriate; explicitly handle expected nonzero
  exits and pipeline status. Errexit does not replace error handling.
- Do not use eval, unquoted expansions, parsing ls, unchecked globbing,
  or command strings assembled from user input. Avoid unnecessary subshells
  and external processes.

### 3.2 Resource ownership and failure handling

- Use mktemp and ownership-aware trap cleanup for temporary resources;
  preserve exit status and signal semantics. No deletion of guessed paths,
  shared state, unrelated processes or entire system rulesets.
- No automatic sudo, package installation or permanent system configuration.
  The approved native sshuttle privilege path and DD-specific TTY lifecycle
  remain authoritative; never put passwords in shell files or commands.
- Use exec for thin launchers where the child must receive signals directly.
  Sourced snippets and native wrappers must respect their exact contracts.
- ShellCheck warnings are fixed or narrowly suppressed with a local reason;
  no global disable. Use shfmt for deterministic formatting.

## 4. Testing, review and Git

- Prefer unittest and standard library facilities; use existing test tools
  only where justified. Test success, relevant failure/cancellation and
  resource isolation. No real robot commands or network modifications by default.
- Run focused tests for changed code, plus syntax/lint/format checks.
  Test actual runtime compatibility on both Python 3.10 and 3.12 as required;
  Ruff's py310 target is not proof of API compatibility.
- UI changes require actual rendering review at relevant terminal sizes.
  Do not replace visual review or actual qualification with unit test success.
- Review the diff; no secrets, active profiles, caches, build output, or
  mock production state. Preserve the approved uv.lock.
  Use concise imperative English commit subjects. No automatic commit/push.
- Developer tools are separate from the portable runtime. Ruff, ShellCheck
  and shfmt are not shipped or required to launch the application.
  Record actual tool versions for repeatable checks; lock dev versions before CI.

## 5. Local checks

### Development tool baseline

Recorded on Ubuntu 22.04 amd64, 2026-11-28. These tools are development-only.

| Tool | Version / provenance |
| --- | --- |
| Ruff | 0.17.6, uv project development dependency |
| ShellCheck | 0.8.0, existing system executable |
| shfmt | Ubuntu Jammy package 3.4.3-1, SHA256 checked against APT metadata; binary reports (devel) |
| Python | 3.10.12 and 3.12.12 |

Run `uv sync --locked` to prepare Python dependencies and Ruff.
For shfmt, the recorded Jammy package is the version baseline; it may be
installed by the package manager or extracted into a user-local binary
directory after verifying the package against trusted APT metadata.
Other platforms should use compatible upstream builds, recording their
actual versions. Do not add these tools to the runtime vendor directory.

### Run checks

Required developer tools: uv, ShellCheck, shfmt, Bash, Python 3.10 and 3.12.
Ruff is managed in the uv dev group. None is a portable runtime dependency.

```bash
bash scripts/check.sh
```

Manual formatting: uv run --locked ruff check --fix (review changes),
uv run --locked ruff format, and
shfmt -ln bash -i 2 -ci -w on changed first-party shell files.
The check script is read-only with respect to source; missing tools fail
explicitly. Test fixture data and upstream code are excluded from formatting.

References: [PEP 8](https://peps.python.org/pep-0008/),
[PEP 257](https://peps.python.org/pep-0257/),
[Google Shell Style Guide](https://google.github.io/styleguide/shellguide.html),
[Ruff](https://docs.astral.sh/ruff/),
[ShellCheck](https://www.shellcheck.net/),
[shfmt](https://github.com/mvdan/sh).
