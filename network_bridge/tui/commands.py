"""Parse only documented commands. No arbitrary shell execution."""

import shlex

COMMANDS = {
    "/connect": "Select a saved profile",
    "/config": "list / save / load / delete",
    "/dds": "preview / start / stop / topics / env / config",
    "/tcp": "add / remove / list; transparent unavailable",
    "/internet": "start / stop / uri",
    "/shell": "target / local / external",
    "/files": "target",
    "/upload": "Verified single file upload",
    "/download": "Verified single file download",
    "/status": "Actual session state",
    "/disconnect": "Stop owned resources",
    "/help": "Commands and prerequisites",
    "/exit": "Disconnect and exit",
}


def parse(text: str) -> tuple[str, ...]:
    args = tuple(shlex.split(text))
    if not args or args[0] not in COMMANDS:
        raise ValueError("Use /help for supported commands; input is not a shell.")
    command, rest = args[0], args[1:]
    choices = {
        "/config": {"list": 0, "save": 1, "load": 1, "delete": 1},
        "/dds": {
            "preview": 0,
            "start": 0,
            "stop": 0,
            "topics": 0,
            "env": 0,
            "config": 0,
        },
        "/tcp": {"add": 0, "remove": 1, "stop": 1, "list": 0, "start": 0},
        "/internet": {"start": 0, "stop": 0, "uri": 0},
    }
    if command in choices and rest:
        maximum = choices[command].get(rest[0])
        if maximum is None or len(rest) - 1 > maximum:
            raise ValueError(f"Invalid subcommand or arguments for {command}")
    elif command not in choices:
        maximum = 1 if command in {"/connect", "/shell", "/files"} else 0
        if len(rest) > maximum:
            raise ValueError(f"Unexpected arguments for {command}")
    return args


def suggestions(
    text: str, profiles: tuple[str, ...], targets: tuple[str, ...]
) -> tuple[str, ...]:
    """Suggest only existing command tokens and configured names."""
    if not text.startswith("/"):
        return ()
    subcommands = {
        "/config": ("list", "load", "save", "delete"),
        "/dds": ("preview", "start", "stop", "topics", "env", "config"),
        "/tcp": ("add", "remove", "list", "start", "stop"),
        "/internet": ("start", "stop", "uri"),
        "/connect": profiles,
        "/shell": ("local", "external", *targets),
        "/files": targets,
    }
    candidates = list(COMMANDS)
    for command, words in subcommands.items():
        candidates.extend(f"{command} {shlex.quote(word)}" for word in words)
    candidates.extend(
        f"/config {action} {shlex.quote(name)}"
        for action in ("load", "save", "delete")
        for name in profiles
    )
    if text in candidates:
        return ()
    return tuple(c for c in candidates if c.startswith(text))
