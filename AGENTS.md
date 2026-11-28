# Network Bridge development instructions

- Follow the authoritative Notion design and Development Plan linked in README.md.
- Apply docs/coding-standards.md and the root tooling configuration to all new code.
- Use Python 3.10-compatible syntax and APIs; also verify Python 3.12.
- Keep Bash as thin launch/build/test glue; business state belongs to Python.
- Manage Python dependencies using uv and uv.lock; do not vendor third-party files.
- Add tests only for implemented behavior or necessary targeted mechanism checks.
- Acquire native backends on demand; defer release assembly to S7.
- Use the approved dependencies only; no new runtime dependency, backend,
  abstraction layer, service, or protocol without an explicit design decision.
- TUI reads real Session state and requests operations through Session.
  Never copy mock backends, fabricated success, or test addresses into production.
- Protect credentials and system/network state; use native authentication,
  bounded subprocesses, ownership-aware cleanup, and explicit authorization.
- Follow existing task IDs and gates; run focused tests and retain actual evidence.
  Do not run broad/long tests or real robot operations without authorization.
- Do not commit, push, switch branches, or modify unrelated resources unless
  requested. Do not mark a task verified without actual evidence.
