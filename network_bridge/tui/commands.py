"""Parse only documented commands. No arbitrary shell execution."""

import shlex

COMMANDS = {
    "/connect": "Select a saved profile",
    "/config": "list / save / load / delete",
    "/dds": "preview / start / stop / topics / env",
    "/tcp": "add / remove / list; transparent unavailable",
    "/internet": "start / stop / uri",
    "/shell": "target / local",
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
    return args


def complete(text: str) -> str | None:
    matches = [cmd for cmd in COMMANDS if cmd.startswith(text)]
    return matches[0] + " " if len(matches) == 1 else None
