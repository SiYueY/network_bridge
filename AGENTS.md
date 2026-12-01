# Network Bridge development instructions

- Follow the authoritative Notion PR R8 / TR R6 / ARCH R10 / DD D7 contracts and
  the current Development Plan linked in README.md.
- Current sequence is PS-03 Closure Correction -> PS-04 Integration & TUI ->
  PS-05 Release & Qualification. Historical S0-S7 plans are evidence only.
- Apply docs/coding-standards.md and the root tooling configuration to all new code.
- Use Python 3.10-compatible syntax and APIs; also verify Python 3.12.
- Keep Bash as thin launch/build/test glue; business state belongs to Python.
- Manage Python dependencies using uv and uv.lock; do not vendor third-party files.
- Acquire native backends on demand; defer formal release assembly to PS-05.
- Do not restore Profile/JSON compatibility, request/prepare/commit transactions,
  generic operation/resource registries, managed file transfer, a default recovery
  journal, remote agents, or other superseded architecture.
- Add tests only for implemented behavior or necessary targeted mechanism checks.
- Use approved dependencies only; no new runtime dependency, backend, abstraction
  layer, service, or protocol without an explicit design decision.
- TUI reads real Session state and requests concrete operations through Session.
  Never copy mock backends, fabricated success, or test addresses into production.
- Protect credentials and system/network state; use native authentication, bounded
  subprocesses, ownership-aware cleanup, and explicit authorization.
- Follow current PS task IDs and gates; run focused tests and retain actual evidence.
  Do not run broad/long tests or real robot operations without authorization.
- Do not push, switch branches, or modify unrelated resources unless requested.
  Create only the checkpoint commits explicitly required by the active plan, and
  never mark a task verified without actual evidence.
