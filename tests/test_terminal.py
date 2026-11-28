import asyncio
import os
import pty
import select
import signal
import sys
import time
import unittest

from network_bridge.terminal import Terminal


class TerminalTests(unittest.TestCase):
    def test_native_handoff_and_interrupt(self):
        pid, fd = pty.fork()
        if pid == 0:

            async def exercise():
                terminal = Terminal()
                ticker = asyncio.create_task(asyncio.sleep(0.02))
                status = await terminal.run(
                    (sys.executable, "-c", "print('CHILD READY',flush=True); input()")
                )
                await ticker
                print("RESULT", status, os.tcgetpgrp(0) == os.getpgrp(), flush=True)
                status = await terminal.run(
                    (sys.executable, "-c", "print('CHILD STOP',flush=True); input()")
                )
                print("STOP", status, os.tcgetpgrp(0) == os.getpgrp(), flush=True)

            try:
                asyncio.run(exercise())
            except BaseException as exc:
                print(repr(exc), flush=True)
                os._exit(1)
            os._exit(0)
        output = b""
        sent_int = sent_stop = False
        deadline = time.monotonic() + 10
        status = None
        try:
            while time.monotonic() < deadline:
                readable, _, _ = select.select([fd], [], [], 0.1)
                if readable:
                    try:
                        output += os.read(fd, 4096)
                    except OSError:
                        break
                if b"CHILD READY" in output and not sent_int:
                    os.write(fd, b"\x03")
                    sent_int = True
                if b"CHILD STOP" in output and not sent_stop:
                    os.write(fd, b"\x1a")
                    sent_stop = True
                found, value = os.waitpid(pid, os.WNOHANG)
                if found:
                    status = value
                    break
            if status is None:
                found, value = os.waitpid(pid, os.WNOHANG)
                if found:
                    status = value
            self.assertIsNotNone(status, output)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0, output)
            self.assertIn(b"RESULT -2 True", output)
            self.assertIn(b"STOP -20 True", output)
        finally:
            os.close(fd)
            if status is None:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)

    def test_normal_and_cancel(self):
        pid, fd = pty.fork()
        if pid == 0:

            async def exercise():
                terminal = Terminal()
                assert (
                    await terminal.run((sys.executable, "-c", "print('normal')")) == 0
                )
                task = asyncio.create_task(
                    terminal.run((sys.executable, "-c", "import time;time.sleep(30)"))
                )
                await asyncio.sleep(0.1)
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                else:
                    raise AssertionError("cancel not propagated")
                assert os.tcgetpgrp(0) == os.getpgrp()
                print("CANCEL OK", flush=True)

            try:
                asyncio.run(exercise())
            except BaseException as exc:
                print(repr(exc), flush=True)
                os._exit(1)
            os._exit(0)
        output = b""
        status = None
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if select.select([fd], [], [], 0.1)[0]:
                    try:
                        output += os.read(fd, 4096)
                    except OSError:
                        pass
                found, value = os.waitpid(pid, os.WNOHANG)
                if found:
                    status = value
                    break
            self.assertIsNotNone(status, output)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0, output)
            self.assertIn(b"CANCEL OK", output)
        finally:
            os.close(fd)
            if status is None:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
