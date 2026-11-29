"""Regression tests for ownership, target identity and diagnostic contracts."""

import asyncio
import logging
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from network_bridge.config import validate
from network_bridge.dds.bridge import start_bridged
from network_bridge.diagnostics import configure_logging
from network_bridge.files import (
    PartialTransfer,
    ResumeSlot,
    TransferSpec,
    _batch,
    _observe,
    discard_managed_partial,
    download,
    run_managed_transfer,
)
from network_bridge.model import (
    Cleanup,
    Config,
    DdsIntent,
    ErrorCode,
    Host,
    OperationError,
    OpResult,
    Profile,
    Range,
    Remote,
    StartupCleanupError,
    TcpIntent,
    TopicRule,
)
from network_bridge.process import spawn, terminate
from network_bridge.recovery import RiskJournal
from network_bridge.session import (
    Confirmation,
    LocalShellRequest,
    ManagedFileRequest,
    MappingSpec,
    PreparedOperation,
    Session,
)
from network_bridge.ssh import (
    ManagementHandle,
    build_argv,
    release_management,
    write_config,
)
from network_bridge.tcp import ForwardSpec
from network_bridge.tui.commands import parse
from network_bridge.tui.screens import (
    dds_candidate,
    dds_fields,
    profile_candidate,
    profile_fields,
)


class QualityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.host = Host("127.0.0.1", "dev")
        self.session = Session()
        await self.session.select(
            Profile("direct", (("robot", Remote("127.0.0.1", self.host)),))
        )
        self.known = self.root / "known_hosts"
        self.known.write_text("")
        self.known.chmod(0o600)
        self.path = write_config(
            self.root / "ssh.conf", "nb-test", self.host, "127.0.0.1", self.known
        )
        self.spec = MappingSpec(
            self.path, ForwardSpec("local", 19001, "127.0.0.1", 9000), "robot"
        )

    async def test_selected_target_and_config_content(self):
        wrong = write_config(
            self.root / "wrong.conf", "nb-wrong", self.host, "192.0.2.99", self.known
        )
        result = await self.session.prepare(replace(self.spec, path=wrong))
        self.assertEqual(result.error_code, ErrorCode.IDENTITY_MISMATCH)
        self.path.config.write_text(
            self.path.config.read_text().replace(
                "HostName 127.0.0.1", "HostName 192.0.2.99"
            )
        )
        with self.assertRaises(OperationError) as ctx:
            build_argv(self.path)
        self.assertEqual(ctx.exception.code, ErrorCode.IDENTITY_MISMATCH)
        result = await self.session.prepare(self.spec)
        self.assertEqual(result.error_code, ErrorCode.IDENTITY_MISMATCH)

    async def test_rollback_failure_keeps_owner_and_allows_retry(self):
        owner = SimpleNamespace(
            is_alive=lambda: True,
            stop=AsyncMock(side_effect=[RuntimeError("fixture"), OpResult("Stopped")]),
        )
        prepared = await self.session.prepare(self.spec)
        self.assertIsInstance(prepared, PreparedOperation)

        async def late(*args):
            await self.session.cancel(prepared.request_id)
            return owner

        with (
            patch("network_bridge.session.start_forward", side_effect=late),
            self.assertLogs("network_bridge.session", level="ERROR"),
        ):
            result = await self.session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
        self.assertEqual(result.cleanup, Cleanup.PENDING)
        self.assertEqual(self.session.snapshot().units[0].state, "Unknown")
        self.assertEqual(len(self.session.snapshot().pending), 1)
        self.assertEqual(
            (await self.session.prepare(self.spec)).error_code, ErrorCode.BUSY
        )
        self.assertEqual(
            (await self.session.stop(result.unit_id)).cleanup, Cleanup.CONFIRMED
        )
        self.assertFalse(self.session.snapshot().pending)

    async def test_unexpected_start_failure_is_not_success(self):
        prepared = await self.session.prepare(self.spec)
        with (
            patch(
                "network_bridge.session.start_forward",
                side_effect=RuntimeError("fixture"),
            ),
            self.assertLogs("network_bridge.session", level="ERROR"),
        ):
            result = await self.session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
        self.assertEqual(result.error_code, ErrorCode.INTERNAL_ERROR)
        self.assertEqual(result.cleanup, Cleanup.PENDING)
        self.assertEqual(
            (await self.session.prepare(self.spec)).error_code, ErrorCode.BUSY
        )

    async def test_preparation_cancel_invalidates_late_scope(self):
        entered, release = asyncio.Event(), asyncio.Event()

        async def facts(*args):
            entered.set()
            await release.wait()
            return ("fixture",)

        with patch.object(self.session, "_facts", side_effect=facts):
            operation = asyncio.create_task(self.session.prepare(self.spec))
            await asyncio.wait_for(entered.wait(), 2)
            request_id = self.session.preparing_request_id
            self.assertIsNotNone(request_id)
            await self.session.cancel(request_id)
            release.set()
            result = await asyncio.wait_for(operation, 2)
        self.assertEqual(result.error_code, ErrorCode.CANCELED)
        self.assertIsNone(self.session.preparing_request_id)
        self.assertIsInstance(await self.session.prepare(self.spec), PreparedOperation)
        self.assertEqual((await self.session.disconnect()).cleanup, Cleanup.CONFIRMED)

    async def test_drain_consumer_failure_does_not_break_cleanup(self):
        def fail(_chunk):
            raise RuntimeError("fixture payload must not appear in log")

        with self.assertLogs("network_bridge.process", level="ERROR") as log:
            child = await spawn(("/bin/echo", "fixture"), stdout_consumer=fail)
            await child.process.wait()
            result = await terminate(child, asyncio.get_running_loop().time() + 2)
        self.assertTrue(child.output_failed)
        self.assertEqual(result.cleanup, Cleanup.CONFIRMED)
        self.assertNotIn("fixture payload", "\n".join(log.output))

    async def test_disconnect_continues_other_owners(self):
        first = SimpleNamespace(
            is_alive=lambda: True,
            stop=AsyncMock(side_effect=[RuntimeError("fixture"), OpResult("Stopped")]),
        )
        second = SimpleNamespace(
            is_alive=lambda: True,
            stop=AsyncMock(return_value=OpResult("Stopped")),
        )
        with patch("network_bridge.session.start_forward", side_effect=[first, second]):
            for port in (19001, 19002):
                spec = replace(
                    self.spec, forward=replace(self.spec.forward, listen_port=port)
                )
                prepared = await self.session.prepare(spec)
                result = await self.session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
                self.assertEqual(result.state, "Ready")
        with self.assertLogs("network_bridge.session", level="ERROR"):
            result = await self.session.disconnect()
        self.assertEqual(result.cleanup, Cleanup.PENDING)
        second.stop.assert_awaited_once()
        self.assertEqual(len(self.session.snapshot().units), 1)
        self.assertEqual((await self.session.disconnect()).cleanup, Cleanup.CONFIRMED)

    async def test_concurrent_stop_survives_waiter_cancellation(self):
        entered, release = asyncio.Event(), asyncio.Event()

        async def stop():
            entered.set()
            await release.wait()
            return OpResult("Stopped")

        owner = SimpleNamespace(
            is_alive=lambda: True,
            stop=AsyncMock(side_effect=stop),
        )
        prepared = await self.session.prepare(self.spec)
        with patch("network_bridge.session.start_forward", return_value=owner):
            result = await self.session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
        first = asyncio.create_task(self.session.stop(result.unit_id))
        await asyncio.wait_for(entered.wait(), 2)
        second = asyncio.create_task(self.session.stop(result.unit_id))
        await asyncio.sleep(0)
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        self.assertEqual(self.session.snapshot().units[0].state, "Stopping")
        self.assertEqual(
            (await self.session.prepare(self.spec)).error_code, ErrorCode.BUSY
        )
        release.set()
        self.assertEqual((await asyncio.wait_for(second, 2)).cleanup, Cleanup.CONFIRMED)
        owner.stop.assert_awaited_once()
        self.assertFalse(self.session.snapshot().pending)

    async def test_repeated_start_waiter_cancel_keeps_late_owner(self):
        entered, release, stopped = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def stop():
            stopped.set()
            return OpResult("Stopped")

        owner = SimpleNamespace(
            is_alive=lambda: True,
            stop=AsyncMock(side_effect=stop),
        )

        async def start(*_args):
            entered.set()
            await release.wait()
            return owner

        prepared = await self.session.prepare(self.spec)
        with patch("network_bridge.session.start_forward", side_effect=start):
            waiter = asyncio.create_task(
                self.session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
            )
            await asyncio.wait_for(entered.wait(), 2)
            waiter.cancel()
            await asyncio.sleep(0)
            waiter.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await waiter
            self.assertEqual(
                (await self.session.prepare(self.spec)).error_code, ErrorCode.BUSY
            )
            release.set()
            await asyncio.wait_for(stopped.wait(), 2)
            self.assertEqual(
                (await asyncio.wait_for(self.session.disconnect(), 2)).cleanup,
                Cleanup.CONFIRMED,
            )
            owner.stop.assert_awaited_once()
            self.assertFalse(self.session.snapshot().units)

    async def test_disconnect_waiter_cancellation_does_not_reopen_session(self):
        entered, release = asyncio.Event(), asyncio.Event()

        async def stop():
            entered.set()
            await release.wait()
            return OpResult("Stopped")

        owner = SimpleNamespace(
            is_alive=lambda: True,
            stop=AsyncMock(side_effect=stop),
        )
        prepared = await self.session.prepare(self.spec)
        with patch("network_bridge.session.start_forward", return_value=owner):
            await self.session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
        first = asyncio.create_task(self.session.disconnect())
        await asyncio.wait_for(entered.wait(), 2)
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        self.assertEqual(self.session.snapshot().state, "Stopping")
        self.assertEqual(
            (await self.session.prepare(self.spec)).error_code, ErrorCode.BUSY
        )
        second = asyncio.create_task(self.session.disconnect())
        release.set()
        self.assertEqual((await asyncio.wait_for(second, 2)).cleanup, Cleanup.CONFIRMED)
        owner.stop.assert_awaited_once()
        self.assertEqual(self.session.snapshot().state, "Idle")

    async def test_repeated_task_waiter_cancel_keeps_finalizer(self):
        entered, cleaning, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def execute(*_args):
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cleaning.set()
                await release.wait()
                return OpResult("Canceled", error_code=ErrorCode.CANCELED)

        prepared = await self.session.prepare(LocalShellRequest(Path("/bin/sh")))
        with patch.object(self.session, "_execute_task", execute):
            waiter = asyncio.create_task(
                self.session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
            )
            await asyncio.wait_for(entered.wait(), 2)
            uid = self.session.snapshot().units[0].unit_id
            waiter.cancel()
            await asyncio.wait_for(cleaning.wait(), 2)
            waiter.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await waiter
            stopping = asyncio.create_task(self.session.stop(uid))
            release.set()
            self.assertEqual(
                (await asyncio.wait_for(stopping, 2)).error_code, ErrorCode.CANCELED
            )
            self.assertFalse(self.session.snapshot().units)
            self.assertFalse(self.session.snapshot().pending)

    async def test_transport_cancel_after_commit_preserves_result(self):
        entered, release = asyncio.Event(), asyncio.Event()
        spec = TransferSpec(
            self.root / "source",
            "/tmp/target",
            4096,
            1,
            10,
            True,
            hardlink_confirmed=True,
        )

        async def close(_owner):
            entered.set()
            await release.wait()
            return OpResult("Stopped")

        owner = SimpleNamespace(path=self.path)
        committed = OpResult("Committed", commit="committed", verification="verified")
        with (
            patch("network_bridge.files.acquire_management", return_value=owner),
            patch("network_bridge.files.upload", return_value=committed),
            patch("network_bridge.files.release_management", side_effect=close),
        ):
            waiter = asyncio.create_task(
                run_managed_transfer(
                    self.path,
                    spec,
                    "upload",
                    journal=SimpleNamespace(),
                    unit_id="fixture",
                    resume_slot=None,
                    terminal=None,
                )
            )
            await asyncio.wait_for(entered.wait(), 2)
            waiter.cancel()
            await asyncio.sleep(0)
            release.set()
            result, cleanup, retained = await asyncio.wait_for(waiter, 2)
        self.assertFalse(retained)
        self.assertEqual(result.commit, "committed")
        self.assertEqual(result.verification, "verified")
        self.assertEqual(cleanup, Cleanup.CONFIRMED)
        self.assertFalse(list(self.root.glob("m-*")))

    async def test_owned_ssh_workspace_is_removed_only_by_owner(self):
        work = self.root / "m-owned"
        work.mkdir(mode=0o700)
        config = work / "remote.conf"
        config.write_text("fixture")
        config.chmod(0o600)
        child = await spawn(("/bin/true",))
        await child.process.wait()
        handle = ManagementHandle(replace(self.path, control=work / "ctl"), child, work)
        self.assertEqual((await release_management(handle)).cleanup, Cleanup.CONFIRMED)
        self.assertFalse(work.exists())
        self.assertTrue(self.known.exists())
        self.assertTrue(self.path.config.exists())
        self.assertEqual((await release_management(handle)).cleanup, Cleanup.CONFIRMED)

    async def test_preparation_entry_owner_survives_failed_withdrawal(self):
        work = self.root / "m-owned"
        work.mkdir(mode=0o700)
        owner = ManagementHandle(replace(self.path, control=work / "ctl"), None, work)
        pending = OpResult(
            "Unknown", error_code=ErrorCode.CLEANUP_PENDING, cleanup=Cleanup.PENDING
        )
        with (
            patch.object(self.session, "_preparation_entry", return_value=self.path),
            patch("network_bridge.session.acquire_management", return_value=owner),
            patch.object(
                self.session,
                "_facts",
                side_effect=OperationError(ErrorCode.PATH_UNKNOWN, "fixture"),
            ),
            patch(
                "network_bridge.session.release_management",
                side_effect=[pending, OpResult("Stopped")],
            ) as close,
        ):
            result = await self.session.prepare(self.spec)
            self.assertEqual(result.cleanup, Cleanup.PENDING)
            self.assertEqual(len(self.session.snapshot().pending), 1)
            self.assertIn(owner, self.session._pending_entries.values())
            self.assertEqual(
                (await self.session.prepare(self.spec)).error_code, ErrorCode.BUSY
            )
            self.assertEqual(
                (await self.session.disconnect()).cleanup, Cleanup.CONFIRMED
            )
            self.assertEqual(close.await_count, 2)
            self.assertFalse(self.session.snapshot().pending)

    async def test_repeated_prepared_cancel_joins_one_withdrawal(self):
        owner = ManagementHandle(self.path, None)
        entered, release = asyncio.Event(), asyncio.Event()

        async def close(_owner):
            entered.set()
            await release.wait()
            return OpResult("Stopped")

        with (
            patch.object(self.session, "_preparation_entry", return_value=self.path),
            patch("network_bridge.session.acquire_management", return_value=owner),
            patch.object(self.session, "_facts", return_value=("fixture",)),
            patch(
                "network_bridge.session.release_management", side_effect=close
            ) as stop,
        ):
            prepared = await self.session.prepare(self.spec)
            first = asyncio.create_task(self.session.cancel(prepared.request_id))
            await asyncio.wait_for(entered.wait(), 2)
            second = asyncio.create_task(self.session.cancel(prepared.request_id))
            await asyncio.sleep(0)
            self.assertFalse(second.done())
            release.set()
            for result in await asyncio.gather(first, second):
                self.assertEqual(result.state, "Canceled")
                self.assertEqual(result.cleanup, Cleanup.CONFIRMED)
            stop.assert_awaited_once()

    async def test_download_discard_needs_no_remote_connection(self):
        stage = self.root / "stage"
        stage.mkdir(mode=0o700)
        (stage / "stage").write_bytes(b"partial")
        info = stage.stat()
        spec = TransferSpec(
            self.root / "target", "/tmp/source", 4096, 10, 10, True, resume=True
        )
        partial = PartialTransfer(
            "download",
            spec,
            (),
            str(stage),
            "fixture",
            local_directory=(info.st_dev, info.st_ino),
        )
        slot = ResumeSlot(partial)
        with patch(
            "network_bridge.files.acquire_management",
            side_effect=AssertionError("offline"),
        ) as connect:
            result, cleanup, retained = await discard_managed_partial(
                self.path, self.path, slot, None
            )
        connect.assert_not_called()
        self.assertEqual(result.cleanup, Cleanup.CONFIRMED)
        self.assertEqual(cleanup, Cleanup.CONFIRMED)
        self.assertFalse(retained)
        self.assertIsNone(slot.partial)
        self.assertFalse(stage.exists())

    async def test_resume_preflight_failure_retains_old_partial(self):
        stage = self.root / "stage"
        stage.mkdir(mode=0o700)
        info = stage.stat()
        spec = TransferSpec(
            self.root / "target", "/tmp/source", 4096, 10, 10, True, resume=True
        )
        request = ManagedFileRequest(self.path, "robot", "download", spec)
        partial = PartialTransfer(
            "download",
            spec,
            (),
            str(stage),
            "fixture",
            local_directory=(info.st_dev, info.st_ino),
        )
        self.session._resume = (request, partial)
        self.session._set_pending(
            "fixture", OpResult("Failed", unit_id="fixture", cleanup=Cleanup.PENDING)
        )
        prepared = await self.session.prepare(request)
        self.assertIsInstance(prepared, PreparedOperation)
        with patch.object(
            self.session,
            "_execute_task",
            return_value=OpResult("Failed", error_code=ErrorCode.VERIFY_FAILED),
        ):
            result = await self.session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
        self.assertEqual(result.cleanup, Cleanup.PENDING)
        self.assertEqual(self.session._resume, (request, partial))
        self.assertIn(str(stage), result.retained_artifacts)
        with patch(
            "network_bridge.files.acquire_management",
            side_effect=AssertionError("offline"),
        ):
            self.assertEqual(
                (await self.session.disconnect()).cleanup, Cleanup.CONFIRMED
            )
        self.assertFalse(stage.exists())

    async def test_digest_cancellation_waits_for_actual_worker(self):
        entered, release = threading.Event(), threading.Event()

        def digest(*args):
            entered.set()
            release.wait(2)
            return "fixture", ()

        with patch("network_bridge.files._digest", side_effect=digest):
            task = asyncio.create_task(_observe(self.root / "fixture", 0))
            try:
                while not entered.is_set():
                    await asyncio.sleep(0.01)
                task.cancel()
                await asyncio.sleep(0)
                self.assertFalse(task.done())
            finally:
                release.set()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, 2)

    async def test_native_startup_retains_owner_after_nested_rollback_failure(self):
        owner = SimpleNamespace(
            is_alive=lambda: False,
            stop=AsyncMock(
                side_effect=[
                    OpResult(
                        "Unknown",
                        cleanup=Cleanup.PENDING,
                        error_code=ErrorCode.CLEANUP_PENDING,
                    ),
                    OpResult("Stopped"),
                ]
            ),
        )
        prepared = await self.session.prepare(self.spec)
        with patch(
            "network_bridge.session.start_forward",
            side_effect=StartupCleanupError(owner),
        ):
            result = await self.session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
        self.assertEqual(result.cleanup, Cleanup.PENDING)
        self.assertEqual(len(self.session.snapshot().units), 1)
        self.assertEqual(self.session.snapshot().units[0].state, "Unknown")
        self.assertEqual(
            (await self.session.prepare(self.spec)).error_code, ErrorCode.BUSY
        )
        self.assertEqual((await self.session.disconnect()).cleanup, Cleanup.CONFIRMED)
        self.assertEqual(owner.stop.await_count, 2)

    async def test_remote_deployment_intent_survives_lost_creation_ack(self):
        journal = RiskJournal(self.root)
        path = replace(self.path, control=self.root / "ctl", host_key="SHA256:fixture")
        policy = DdsIntent(
            90, "127.0.0.1", bridge_wan_ip="192.0.2.1", local_wan_ip="192.0.2.2"
        )

        async def deploy(_path, _artifact, _config, _runtime, work):
            record = journal.records[("fixture", "remote_router")]
            self.assertEqual(record["phase"], "intent")
            self.assertEqual(record["identity"]["work"], work)
            self.assertEqual(record["identity"]["boot_id"], "fixture-boot")
            raise OperationError(
                ErrorCode.CLEANUP_PENDING, "lost mkdir acknowledgement"
            )

        with (
            patch("network_bridge.dds.bridge.inspect_dds_path", return_value=()),
            patch("network_bridge.dds.bridge._remote", return_value=b"fixture-boot"),
            patch("network_bridge.dds.bridge._deploy", side_effect=deploy),
        ):
            with self.assertRaises(OperationError) as ctx:
                await start_bridged(
                    policy,
                    path,
                    self.root / "local",
                    self.root / "bridge",
                    self.root,
                    preview=True,
                    source_isolated=True,
                    budget_confirmed=True,
                    journal=journal,
                    unit_id="fixture",
                )
        self.assertEqual(ctx.exception.code, ErrorCode.CLEANUP_PENDING)
        historical = RiskJournal(self.root)
        self.assertTrue(historical.historical)
        self.assertRegex(
            historical.records[("fixture", "remote_router")]["identity"]["work"],
            r"^/tmp/nb-[0-9a-f]{32}$",
        )

    async def test_historical_risk_blocks_backend_and_survives_disconnect(self):
        original = RiskJournal(self.root)
        original.begin("historical", "process", {"work": "/tmp/fixture"}, "Local")
        before = original.path.read_bytes()
        session = Session(RiskJournal(self.root))
        self.assertEqual(
            (await session.select(Profile("direct", ()))).error_code, ErrorCode.BUSY
        )
        self.assertEqual((await session.prepare(self.spec)).error_code, ErrorCode.BUSY)
        self.assertEqual((await session.disconnect()).cleanup, Cleanup.PENDING)
        self.assertEqual(original.path.read_bytes(), before)

    async def test_committed_download_survives_journal_failure(self):
        journal = RiskJournal(self.root)
        path = replace(self.path, host_key="SHA256:fixture")
        target = self.root / "download"
        spec = TransferSpec(target, "/remote/source", 1024, 3, 10, True)
        real_owned = journal.owned

        def owned(unit_id, kind, identity):
            if identity.get("commit") == "committed":
                raise OSError("fixture journal write failure")
            return real_owned(unit_id, kind, identity)

        async def readback(_path, _spec, _source, destination, _deadline):
            destination.write_bytes(b"abc")

        with (
            patch.object(journal, "owned", side_effect=owned),
            patch("network_bridge.files._readback", side_effect=readback),
        ):
            result = await download(path, spec, journal=journal, unit_id="fixture")
        self.assertEqual(target.read_bytes(), b"abc")
        self.assertEqual(result.commit, "committed")
        self.assertEqual(result.verification, "not_verified")
        self.assertEqual(result.cleanup, Cleanup.CONFIRMED)
        self.assertFalse(journal.records)

    async def test_batch_budget_failure_preserves_native_cleanup_error(self):
        # The observation and native task finish in the same scheduling turn.
        stage = self.root / "stage"
        stage.write_bytes(b"oversize")
        spec = TransferSpec(self.root / "target", "/remote/source", 1024, 1, 10, True)
        path = replace(self.path, control=self.root / "ctl")

        async def native(*args, **kwargs):
            raise OperationError(ErrorCode.CLEANUP_PENDING, "fixture withdrawal failed")

        with patch("network_bridge.files.run", side_effect=native):
            with self.assertRaises(OperationError) as ctx:
                await _batch(path, spec, "fixture", observe=stage)
        self.assertEqual(ctx.exception.code, ErrorCode.CLEANUP_PENDING)

    async def test_journal_write_failure_blocks_new_risk_until_known_retry(self):
        journal = RiskJournal(self.root)
        journal.begin("fixture", "process", {"work": "/tmp/fixture"}, "Local")
        with (
            patch.object(journal, "_save", wraps=journal._save),
            patch(
                "network_bridge.recovery.write_risk_records",
                side_effect=OSError("fixture write failure"),
            ),
        ):
            with self.assertRaises(OSError):
                journal.finish("fixture", "process")
        self.assertTrue(journal.faulted)
        self.assertIn(("fixture", "process"), journal.records)
        with self.assertRaises(OperationError):
            journal.begin("other", "process", {}, "Local")
        journal.finish("fixture", "process")
        self.assertFalse(journal.faulted)
        self.assertFalse(journal.records)


class BoundaryTests(unittest.TestCase):
    def test_static_scope_and_command_contract(self):
        profile = Profile("direct", (), tcp=TcpIntent(ranges=(Range("127.0.0.0/8"),)))
        with self.assertRaises(OperationError):
            validate(Config(1, (("lab", profile),)))
        for command in (
            "/exit extra",
            "/dds nonsense extra",
            "/tcp invalid",
            "/internet start extra",
        ):
            with self.subTest(command=command), self.assertRaises(ValueError):
                parse(command)
        self.assertEqual(parse("/tcp remove unit-id"), ("/tcp", "remove", "unit-id"))

    def test_profile_edit_preserves_ssh_identity(self):
        profile = Profile(
            "bridged",
            (
                (
                    "robot",
                    Remote(
                        "192.0.2.9",
                        Host("robot.example.test", "dev", 2222, "/tmp/a key"),
                    ),
                ),
            ),
            bridge=Host("bridge.example.test", "dev"),
        )
        config = Config(1, (("lab", profile),), "lab")
        fields = {key: value for key, _, value in profile_fields("lab", profile)}
        self.assertEqual(profile_candidate(config, profile, fields), config)
        fields["port"] = "invalid"
        with self.assertRaises(ValueError):
            profile_candidate(config, profile, fields)

    def test_dds_filter_edit_preserves_both_rule_sets(self):
        policy = DdsIntent(
            90,
            "127.0.0.1",
            filtering="allowlist",
            allowlist=(TopicRule("rt/*"),),
            blocklist=(TopicRule("rt/unsafe"),),
        )
        fields = {key: value for key, _, value in dds_fields(policy, False)}
        fields["isolated"] = "yes"
        self.assertEqual(
            dds_candidate(policy, fields, preview=False, bridged=False), policy
        )
        fields["filter"] = "all"
        with self.assertRaises(OperationError):
            dds_candidate(policy, fields, preview=False, bridged=False)

    def test_private_bounded_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            logger = logging.getLogger("network_bridge")
            old_level, old_propagate = logger.level, logger.propagate
            with patch("network_bridge.diagnostics.LOG_BYTES", 256):
                handler = configure_logging(root)
            try:
                for _ in range(30):
                    logger.info(
                        "Fixed diagnostic event code=%s", ErrorCode.INTERNAL_ERROR.value
                    )
                logs = list((root / "logs").iterdir())
                self.assertEqual(len(logs), 3)
                self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in logs))
                self.assertTrue(all(p.stat().st_size <= 256 for p in logs))
                self.assertFalse(handler.failed)
            finally:
                logger.removeHandler(handler)
                handler.close()
                logger.setLevel(old_level)
                logger.propagate = old_propagate
            current = root / "logs/network-bridge.log"
            current.unlink()
            other = root / "outside"
            other.write_text("untouched")
            current.symlink_to(other)
            with self.assertRaises(OperationError):
                configure_logging(root)
            self.assertEqual(other.read_text(), "untouched")
