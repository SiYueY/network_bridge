"""Portable and development application entry."""

import argparse
import asyncio
import logging
import os
import platform
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from network_bridge import __version__
from network_bridge.diagnostics import configure_logging
from network_bridge.model import Cleanup, OperationError
from network_bridge.recovery import InstanceLock, RiskJournal, private_directory

if TYPE_CHECKING:
    from network_bridge.tui.app import BridgeApp


async def _run_app(app: "BridgeApp") -> None:
    """Keep the Session event loop alive until owned resources are withdrawn."""
    try:
        await app.run_async()
    finally:
        if app.exit_cleanup is not Cleanup.CONFIRMED:
            result = await app.session.disconnect()
            app.exit_cleanup = result.cleanup


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="network-bridge")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument(
        "--profile", help="Select a saved profile; no access starts automatically"
    )
    parser.add_argument(
        "--debug", action="store_true", help="Enable private diagnostic logs"
    )
    args = parser.parse_args(argv)
    if (
        platform.system() != "Linux"
        or platform.machine() not in {"x86_64", "aarch64"}
        or not (3, 10) <= sys.version_info[:2] <= (3, 12)
    ):
        parser.exit(1, "Unsupported platform or interpreter.\n")
    if not all(os.isatty(i) for i in (0, 1, 2)):
        parser.exit(1, "Interactive terminal required.\n")
    config = (
        Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
        / "network-bridge"
    )
    state = (
        Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state")))
        / "network-bridge"
    )
    artifact_dir = Path(__file__).resolve().parent / "tools/ddsrouter"
    try:
        from network_bridge.tui.app import BridgeApp

        private_directory(config)
        with InstanceLock(state):
            handler = configure_logging(state, debug=args.debug)
            logger = logging.getLogger("network_bridge")
            logger.info("Application started")
            journal = RiskJournal(state)
            runtime = Path(tempfile.mkdtemp(prefix="nb-"))
            try:
                app = BridgeApp(
                    config / "profiles.json",
                    runtime,
                    journal,
                    artifact_dir,
                    args.profile,
                )
            except (OSError, OperationError):
                runtime.rmdir()
                raise
            status = 0
            try:
                asyncio.run(_run_app(app))
                status = app.return_code or 0
            except Exception as exc:
                logger.error("Application execution failed: %s", type(exc).__name__)
                status = 1
            finally:
                logger.info("Application exited cleanup=%s", app.exit_cleanup.value)
                logger.removeHandler(handler)
                handler.close()
            if handler.failed:
                print(
                    "Diagnostic log write failed; check private state storage.",
                    file=sys.stderr,
                )
            if app.exit_cleanup is Cleanup.CONFIRMED and not journal.records:
                for file in runtime.glob("*.conf"):
                    if file.is_file() and not file.is_symlink():
                        file.unlink()
                runtime.rmdir()
                return status
            print(
                f"Cleanup not confirmed; retained {runtime}. See {journal.path}",
                file=sys.stderr,
            )
            return 1
    except (OperationError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
