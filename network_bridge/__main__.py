"""Minimal development entry point."""

import argparse

from network_bridge import __version__


def main(argv: list[str] | None = None) -> int:
    """Expose the development entry without starting an unfinished application."""
    parser = argparse.ArgumentParser(prog="network-bridge")
    parser.add_argument("--version", action="version", version=__version__)
    parser.parse_args(argv)
    parser.exit(1, "Application not implemented.\n")


if __name__ == "__main__":
    raise SystemExit(main())
