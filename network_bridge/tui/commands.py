"""Documented slash commands; input is never executed as a shell."""

import shlex

COMMANDS = {
    "/connect": "Show available capabilities",
    "/config": "reload",
    "/dds": "status / stop (start integration follows in PS-04)",
    "/tcp": "status (transparent remains unavailable until qualification)",
    "/internet": "status / stop (start integration follows in PS-04)",
    "/shell": "Open native SSH for a configured target",
    "/files": "Open native SFTP for a configured target",
    "/status": "Actual session state",
    "/disconnect": "Stop owned resources",
    "/help": "Commands and current prerequisites",
    "/exit": "Disconnect and exit",
}


def parse(text: str) -> tuple[str, ...]:
    args = tuple(shlex.split(text))
    if not args or args[0] not in COMMANDS:
        raise ValueError("Use /help for supported commands; input is not a shell.")
    command, rest = args[0], args[1:]
    if command == "/config":
        if rest not in {(), ("reload",)}:
            raise ValueError("Use /config reload.")
    elif command in {"/dds", "/internet"}:
        if len(rest) > 1 or (rest and rest[0] not in {"status", "stop"}):
            raise ValueError(f"Unsupported {command} action during PS-03.")
    elif command == "/tcp":
        if rest not in {(), ("status",)}:
            raise ValueError("Transparent TCP is not qualified; use status only.")
    elif command in {"/shell", "/files"}:
        if len(rest) != 1:
            raise ValueError(f"{command} requires one configured target.")
    elif rest:
        raise ValueError(f"Unexpected arguments for {command}.")
    return args


def suggestions(text: str, targets: tuple[str, ...]) -> tuple[str, ...]:
    if not text.startswith("/"):
        return ()
    candidates = list(COMMANDS)
    candidates += ["/config reload", "/dds status", "/dds stop", "/tcp status"]
    candidates += ["/internet status", "/internet stop"]
    for command in ("/shell", "/files"):
        candidates.extend(f"{command} {shlex.quote(target)}" for target in targets)
    matches = tuple(item for item in candidates if item.startswith(text))
    if text in candidates and not any(item.startswith(text + " ") for item in matches):
        return ()
    return matches
