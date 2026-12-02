"""Documented slash commands; input is never executed as a shell."""

import shlex

COMMANDS = {
    "/connect": "Show current capabilities and open feature controls",
    "/config": "status / load / reload / save / save-as",
    "/dds": "status / preview / start / stop / env / shell",
    "/tcp": "status / start configured mapping / stop mapping",
    "/internet": "status / start / stop / uri / shell / apt",
    "/shell": "Open native SSH; append command to copy an independent OpenSSH command",
    "/files": "Open native SFTP for a configured target",
    "/status": "Actual session state",
    "/disconnect": "Stop owned resources",
    "/help": "Commands and current prerequisites",
    "/exit": "Disconnect and exit",
}


def _tokens(rest: tuple[str, ...], allowed: set[str]) -> None:
    unknown = set(rest) - allowed
    if unknown:
        raise ValueError("Unsupported option: " + ", ".join(sorted(unknown)))


def parse(text: str) -> tuple[str, ...]:
    args = tuple(shlex.split(text))
    if not args or args[0] not in COMMANDS:
        raise ValueError("Use /help for supported commands; input is not a shell.")
    command, rest = args[0], args[1:]
    if command == "/config":
        if not rest:
            return args
        action = rest[0]
        if action in {"reload", "save", "status"} and len(rest) == 1:
            return args
        if action == "load" and len(rest) == 2:
            return args
        if action == "save-as" and len(rest) in {2, 3}:
            if len(rest) == 3 and rest[2] != "replace":
                raise ValueError("Use /config save-as PATH [replace].")
            return args
        raise ValueError(
            "Use /config status|reload|load PATH|save|save-as PATH [replace]."
        )
    if command == "/dds":
        if not rest or rest == ("status",) or rest == ("stop",):
            return args
        action = rest[0]
        if action in {"preview", "start"}:
            _tokens(rest[1:], {"confirm", "trust"})
            if "confirm" not in rest[1:]:
                raise ValueError(f"{command} {action} requires explicit confirm.")
            return args
        if (
            action in {"env", "shell"}
            and len(rest) == 2
            and rest[1] in {"humble", "jazzy"}
        ):
            return args
        raise ValueError(
            "Use /dds status|preview confirm [trust]|start confirm [trust]|stop|"
            "env humble|jazzy|shell humble|jazzy."
        )
    if command == "/tcp":
        if not rest or rest == ("status",):
            return args
        action = rest[0]
        if action == "start" and len(rest) >= 2:
            try:
                index = int(rest[1])
            except ValueError as exc:
                raise ValueError(
                    "/tcp start requires a configured mapping index."
                ) from exc
            if index < 1:
                raise ValueError("/tcp mapping index starts at 1.")
            _tokens(rest[2:], {"confirm-reverse", "trust"})
            return args
        if action == "stop" and len(rest) == 2:
            return args
        raise ValueError(
            "Use /tcp status|start INDEX [confirm-reverse] [trust]|stop UUID."
        )
    if command == "/internet":
        if not rest or rest in {("status",), ("stop",), ("uri",), ("shell",), ("apt",)}:
            return args
        if rest[0] == "start":
            _tokens(rest[1:], {"confirm", "trust"})
            if "confirm" not in rest[1:]:
                raise ValueError("/internet start requires explicit confirm.")
            return args
        raise ValueError(
            "Use /internet status|start confirm [trust]|stop|uri|shell|apt."
        )

    if command in {"/shell", "/files"}:
        if not rest:
            raise ValueError(f"{command} requires TARGET.")
        if command == "/shell" and len(rest) == 2 and rest[1] == "command":
            return args
        if len(rest) > 2:
            raise ValueError(f"{command} requires TARGET [trust].")
        if len(rest) == 2 and rest[1] != "trust":
            raise ValueError(f"{command} accepts only the optional trust flag.")
        return args
    if rest:
        raise ValueError(f"Unexpected arguments for {command}.")
    return args


def suggestions(text: str, targets: tuple[str, ...]) -> tuple[str, ...]:
    if not text.startswith("/"):
        return ()
    candidates = list(COMMANDS)
    candidates += [
        "/config status",
        "/config reload",
        "/config save",
        "/dds status",
        "/dds preview confirm",
        "/dds start confirm",
        "/dds stop",
        "/dds env humble",
        "/dds env jazzy",
        "/dds shell humble",
        "/dds shell jazzy",
        "/tcp status",
        "/internet status",
        "/internet start confirm",
        "/internet stop",
        "/internet uri",
        "/internet shell",
        "/internet apt",
    ]
    for command in ("/shell", "/files"):
        for target in targets:
            quoted = shlex.quote(target)
            candidates.extend((f"{command} {quoted}", f"{command} {quoted} trust"))
            if command == "/shell":
                candidates.append(f"{command} {quoted} command")
    matches = tuple(item for item in candidates if item.startswith(text))
    if text in candidates and not any(item.startswith(text + " ") for item in matches):
        return ()
    return matches
