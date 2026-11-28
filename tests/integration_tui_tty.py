"""Opt-in actual Textual suspend and native foreground TTY validation."""

import asyncio
import fcntl
import os
import pty
import select
import signal
import struct
import termios
import time
from pathlib import Path

from integration_native import echo, exchange, start

from network_bridge.config import save
from network_bridge.model import Cleanup, Config, Host, Profile, Remote
from network_bridge.recovery import InstanceLock, RiskJournal
from network_bridge.session import LocalShellRequest, MappingSpec, NativeFileRequest
from network_bridge.tcp import ForwardSpec
from network_bridge.tui.app import BridgeApp


class TtyFixture(BridgeApp):
    """Only orchestrate real UI methods in the isolated test environment."""

    async def on_mount(self):
        await super().on_mount()
        self.run_worker(self.exercise(), exit_on_error=True)

    async def exercise(self):
        work = self.runtime
        path, entry = await self.paths("robot")
        assert entry is None
        server = await asyncio.start_server(echo, "127.0.0.1", 19000)
        background = None
        try:
            uid = await start(
                self.session,
                MappingSpec(
                    path, ForwardSpec("local", 19001, "127.0.0.1", 19000), "robot"
                ),
            )

            async def probe():
                await asyncio.sleep(0.2)
                _, writer = await exchange(19001)
                writer.close()
                await writer.wait_closed()

            background = asyncio.create_task(probe())
            result = await self.operate(LocalShellRequest(Path("/bin/sh")), tty=True)
            assert result.state == "Exited", result
            assert os.tcgetpgrp(0) == os.getpgrp()
            await background
            assert self.session.snapshot().units[0].unit_id == uid
            (work / "native-source").write_bytes(b"TUI native sftp")
            result = await self.operate(
                NativeFileRequest(path, "robot", 4096), tty=True
            )
            assert result.state == "Exited", result
            assert os.tcgetpgrp(0) == os.getpgrp()
            assert (work / "native-copy").read_bytes() == b"TUI native sftp"
            _, writer = await exchange(19001)
            writer.close()
            await writer.wait_closed()

            async def fail():
                raise ValueError("expected suspend exception")

            try:
                await self.native(fail)
            except ValueError as exc:
                assert str(exc) == "expected suspend exception"
            else:
                raise AssertionError("Native exception not propagated")
            self.refresh_snapshot()
        finally:
            if background is not None:
                await asyncio.gather(background, return_exceptions=True)
            server.close()
            await server.wait_closed()
            result = await self.session.disconnect()
            assert result.cleanup is Cleanup.CONFIRMED, result
            self.exit_cleanup = result.cleanup
        self.exit()


def main():
    work = Path(os.environ["WORK"])
    pid, fd = pty.fork()
    if pid == 0:
        try:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            os.environ["TERM"] = "xterm-256color"
            os.environ["PS1"] = "NB-PTY> "
            host = Host("127.0.0.1", "root", 2222, str(work / "key"))
            save(
                work / "profiles.json",
                Config(
                    1,
                    (
                        (
                            "lab",
                            Profile("direct", (("robot", Remote("127.0.0.1", host)),)),
                        ),
                    ),
                    "lab",
                ),
            )
            with InstanceLock(work / "state"):
                journal = RiskJournal(work / "state")
                app = TtyFixture(
                    work / "profiles.json", work, journal, Path("/router"), "lab"
                )
                app.run()
                assert app.exit_cleanup is Cleanup.CONFIRMED and not journal.records
                assert not app.session.snapshot().units
            print("REAL-TUI-TTY-CLEANUP-OK", flush=True)
            os._exit(0)
        except BaseException:
            import traceback

            traceback.print_exc()
            os._exit(1)
    output = b""
    sent = 0
    steps = (
        (b"NB-PTY> ", b"printf 'NATIVE-SHELL-OK\\n'; exit\n"),
        (
            b"sftp>",
            f"put {work}/native-source {work}/native-target\nget {work}/native-target {work}/native-copy\nbye\n".encode(),
        ),
    )
    deadline = time.monotonic() + 22
    try:
        while time.monotonic() < deadline:
            if select.select([fd], [], [], 0.1)[0]:
                try:
                    data = os.read(fd, 8192)
                except OSError:
                    break
                if not data:
                    break
                output += data
                if sent < len(steps) and steps[sent][0] in output:
                    time.sleep(0.35)
                    os.write(fd, steps[sent][1])
                    sent += 1
        found, status = os.waitpid(pid, os.WNOHANG)
        if not found:
            raise AssertionError(f"Real TTY timed out: {output[-12000:]!r}")
        pid = 0
        assert (
            os.waitstatus_to_exitcode(status) == 0
            and sent == 2
            and b"REAL-TUI-TTY-CLEANUP-OK" in output
        ), output[-12000:]
        print(
            "Real Textual foreground Shell, SFTP, suspend exception, background TCP and cleanup: PASS"
        )
    finally:
        os.close(fd)
        if pid:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


if __name__ == "__main__":
    main()
