"""Focused request and cancellation contracts, using real readonly facts."""

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from network_bridge.model import Cleanup, ErrorCode, Host, OpResult, Profile, Remote
from network_bridge.session import (
    Confirmation,
    LocalShellRequest,
    MappingSpec,
    PreparedOperation,
    Session,
)
from network_bridge.ssh import write_config
from network_bridge.tcp import ForwardSpec


class SessionTests(unittest.IsolatedAsyncioTestCase):
    async def test_confirmation_and_cancel(self):
        session = Session()
        host = Host("127.0.0.1", "developer")
        await session.select(Profile("direct", (("robot", Remote("127.0.0.1", host)),)))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = write_config(
                root / "ssh.conf",
                "nb-test",
                Host("127.0.0.1", "developer"),
                "127.0.0.1",
                root / "known_hosts",
            )
            (root / "known_hosts").write_text("fixture")
            (root / "known_hosts").chmod(0o600)
            spec = MappingSpec(
                path, ForwardSpec("local", 19001, "127.0.0.1", 9000), "robot"
            )
            prepared = await session.prepare(spec)
            self.assertIsInstance(prepared, PreparedOperation)
            self.assertEqual(session.snapshot().state, "Idle")
            self.assertEqual((await session.prepare(spec)).error_code, ErrorCode.BUSY)
            confirmation = Confirmation(
                prepared.request_id, prepared.session_id, prepared.scope
            )
            await session.cancel(prepared.request_id)
            self.assertEqual(
                (await session.start(prepared.request_id, confirmation)).error_code,
                ErrorCode.CONFIRMATION_REQUIRED,
            )
            prepared = await session.prepare(spec)
            confirmation = Confirmation(
                prepared.request_id, prepared.session_id, prepared.scope
            )
            # A finite delayed native-owner fixture only checks the coordinator's commit step.
            started = asyncio.Event()
            release = asyncio.Event()

            class Owner:
                stopped = False

                async def stop(self):
                    self.stopped = True
                    return OpResult("Stopped")

            owner = Owner()

            async def delayed(*_args):
                started.set()
                await release.wait()
                return owner

            with patch("network_bridge.session.start_forward", delayed):
                task = asyncio.create_task(
                    session.start(prepared.request_id, confirmation)
                )
                await started.wait()
                await session.cancel(prepared.request_id)
                release.set()
                result = await task
            self.assertEqual(result.error_code, ErrorCode.CANCELED)
            self.assertTrue(owner.stopped)
            self.assertFalse(session.snapshot().units)
            self.assertEqual((await session.disconnect()).cleanup, Cleanup.CONFIRMED)

    async def test_repeat_stop_retains_pending_until_verified(self):
        session = Session()
        host = Host("127.0.0.1", "developer")
        await session.select(Profile("direct", (("robot", Remote("127.0.0.1", host)),)))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            known = root / "known_hosts"
            known.write_text("fixture")
            known.chmod(0o600)
            path = write_config(root / "ssh.conf", "nb-test", host, "127.0.0.1", known)
            spec = MappingSpec(
                path, ForwardSpec("local", 19001, "127.0.0.1", 9000), "robot"
            )

            class Owner:
                child = SimpleNamespace(
                    process=SimpleNamespace(returncode=None), output_failed=False
                )
                calls = 0

                async def stop(self):
                    self.calls += 1
                    if self.calls <= 2:
                        return OpResult(
                            "Unknown",
                            error_code=ErrorCode.CLEANUP_PENDING,
                            cleanup=Cleanup.PENDING,
                        )
                    return OpResult("Stopped")

            owner = Owner()

            async def start_owner(*_args):
                return owner

            with patch("network_bridge.session.start_forward", start_owner):
                prepared = await session.prepare(spec)
                result = await session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
            uid = result.unit_id
            for _ in range(2):
                stop = await session.stop(uid)
                self.assertEqual(stop.cleanup, Cleanup.PENDING)
                self.assertEqual(len(session.snapshot().pending), 1)
                self.assertEqual(session.snapshot().units[0].state, "Unknown")
            self.assertEqual((await session.stop(uid)).cleanup, Cleanup.CONFIRMED)
            self.assertFalse(session.snapshot().pending)
            self.assertEqual((await session.stop(uid)).state, "Stopped")
            self.assertEqual(owner.calls, 3)
            self.assertEqual((await session.disconnect()).cleanup, Cleanup.CONFIRMED)

    async def test_stop_task_waits_only_for_operation_completion(self):
        session = Session()
        await session.select(Profile("direct", ()))
        began = asyncio.Event()
        release = asyncio.Event()

        async def execute(*_args):
            began.set()
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                await asyncio.sleep(0.01)
                return OpResult("Canceled", error_code=ErrorCode.CANCELED)

        async def caller():
            prepared = await session.prepare(LocalShellRequest(Path("/bin/sh")))
            result = await session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
            await release.wait()
            return result

        with patch.object(session, "_execute_task", execute):
            owner = asyncio.create_task(caller())
            try:
                await began.wait()
                uid = session.snapshot().units[0].unit_id
                first, second = await asyncio.wait_for(
                    asyncio.gather(session.stop(uid), session.stop(uid)), 2
                )
                self.assertEqual(first.error_code, ErrorCode.CANCELED)
                self.assertEqual(second.error_code, ErrorCode.CANCELED)
                self.assertFalse(owner.done())
                self.assertFalse(session.snapshot().units)
                self.assertEqual(
                    (await session.disconnect()).cleanup, Cleanup.CONFIRMED
                )
            finally:
                release.set()
                await owner

    async def test_disconnect_during_prepare_does_not_wait_for_caller(self):
        session = Session()
        await session.select(Profile("direct", ()))
        entered = asyncio.Event()
        facts_ready = asyncio.Event()
        caller_release = asyncio.Event()

        async def facts(_spec, _actual_path=None):
            entered.set()
            await facts_ready.wait()
            return ("fixture",)

        async def caller():
            result = await session.prepare(LocalShellRequest(Path("/bin/sh")))
            await caller_release.wait()
            return result

        with patch.object(session, "_facts", facts):
            owner = asyncio.create_task(caller())
            try:
                await asyncio.wait_for(entered.wait(), 2)
                disconnect = asyncio.create_task(session.disconnect())
                await asyncio.sleep(0)
                facts_ready.set()
                self.assertEqual(
                    (await asyncio.wait_for(disconnect, 2)).cleanup, Cleanup.CONFIRMED
                )
                self.assertFalse(owner.done())
            finally:
                caller_release.set()
                self.assertEqual((await owner).error_code, ErrorCode.CANCELED)
