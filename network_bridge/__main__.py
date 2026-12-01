"""Portable and development application entry."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from network_bridge import __version__
from network_bridge.config import default_path, load
from network_bridge.diagnostics import configure_logging
from network_bridge.model import (
    Cleanup,
    Config,
    ErrorCode,
    NetworkConfig,
    OperationError,
)
from network_bridge.runtime import InstanceLock, private_directory

if TYPE_CHECKING:
    from network_bridge.tui.app import BridgeApp


async def _run_app(app: BridgeApp) -> None:
    """Keep cleanup tied to the application lifetime."""

    try:
        await app.run_async()
    finally:
        result = await app.session.close()
        app.exit_cleanup = result.cleanup


def _configuration(path: Path, *, explicit: bool) -> tuple[Config, object | None]:
    if path.exists():
        return load(path)
    if explicit:
        raise OperationError(
            code=ErrorCode.INVALID_CONFIG,
            message=f"Configuration does not exist: {path}",
            phase="config",
        )
    return Config(1, NetworkConfig("direct", ())), None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="network-bridge")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--config", type=Path, help="Load one Network Bridge YAML file")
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
    if not all(os.isatty(fd) for fd in (0, 1, 2)):
        parser.exit(1, "Interactive terminal required.\n")

    config_path = (args.config or default_path()).expanduser().absolute()
    state = (
        Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state")))
        / "network-bridge"
    )
    runtime_root = Path(os.environ.get("XDG_RUNTIME_DIR", tempfile.gettempdir()))
    artifact_dir = Path(__file__).resolve().parent / "tools/ddsrouter"

    try:
        config, stamp = _configuration(config_path, explicit=args.config is not None)
        from network_bridge.tui.app import BridgeApp

        with InstanceLock(state):
            handler = configure_logging(state, debug=args.debug)
            logger = logging.getLogger("network_bridge")
            logger.info("Application started")
            runtime = Path(
                tempfile.mkdtemp(prefix="network-bridge-", dir=runtime_root)
            ).absolute()
            private_directory(runtime)
            app = BridgeApp(
                config_path,
                config,
                stamp,
                runtime,
                artifact_dir,
                private_directory(state) / "known_hosts",
            )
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
            if app.exit_cleanup is Cleanup.CONFIRMED:
                shutil.rmtree(runtime, ignore_errors=True)
                return status
            print(
                f"Cleanup not confirmed; retained runtime directory: {runtime}",
                file=sys.stderr,
            )
            return 1
    except (OperationError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
