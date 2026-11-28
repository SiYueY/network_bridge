"""Opt-in native integration: execute only inside the isolated SSH lab."""

import asyncio
import os
import pty
import select
import shlex
import signal
import sys
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from network_bridge.files import TransferSpec, download, open_native, upload
from network_bridge.internet import InternetSpec, start_internet
from network_bridge.model import (
    Cleanup,
    ErrorCode,
    Host,
    OperationError,
    Profile,
    Remote,
)
from network_bridge.process import CommandResult
from network_bridge.session import (
    Confirmation,
    InternetRequest,
    ManagedFileRequest,
    MappingSpec,
    PreparedOperation,
    RemoteShellRequest,
    Session,
)
from network_bridge.shell import open_local, open_remote, proxy_apt_example
from network_bridge.ssh import (
    acquire_management,
    external_shell_command,
    release_management,
    run_checked,
    write_config,
)
from network_bridge.tcp import ForwardSpec, start_forward
from network_bridge.terminal import Terminal


async def refused(operation):
    try:
        await operation
    except OperationError:
        return
    raise AssertionError("Unsafe operation was accepted")


async def echo(reader, writer):
    try:
        while data := await reader.read(4096):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


async def http(reader, writer):
    try:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nNB-OK!"
        )
        await writer.drain()
    except asyncio.IncompleteReadError:
        pass
    finally:
        writer.close()
        await writer.wait_closed()


async def exchange(port):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"native data")
    await writer.drain()
    assert await asyncio.wait_for(reader.readexactly(11), 3) == b"native data"
    return reader, writer


async def request(port):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(
            b"GET http://127.0.0.1:19000/ HTTP/1.1\r\nHost: 127.0.0.1:19000\r\nConnection: close\r\n\r\n"
        )
        await writer.drain()
        assert b"NB-OK!" in await asyncio.wait_for(reader.read(), 5)
    finally:
        writer.close()
        await writer.wait_closed()


async def start(session, spec):
    prepared = await session.prepare(spec)
    assert isinstance(prepared, PreparedOperation), prepared
    result = await session.start(
        prepared.request_id,
        Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
    )
    assert result.state == "Ready", result
    return result.unit_id


async def main(work, path, file_path, known):
    original = known.read_text()
    known.write_text("")
    await refused(
        run_checked(path, ("/bin/true",), asyncio.get_running_loop().time() + 4)
    )
    known.write_text(original)
    wrong = write_config(
        work / "wrong.conf",
        "nb-wrong",
        replace(path.host, identity_file=str(work / "wrong")),
        "127.0.0.1",
        known,
    )
    await refused(
        run_checked(wrong, ("/bin/true",), asyncio.get_running_loop().time() + 4)
    )
    handle = await acquire_management(replace(path, control=work / "ctl"))
    try:
        assert handle.path.host_key.startswith("SHA256:")
        jumped = write_config(
            work / "jump.conf", "nb-jump", path.host, "127.0.0.1", known, handle.path
        )
        result = await run_checked(
            jumped, ("/bin/echo", "jump-ok"), asyncio.get_running_loop().time() + 5
        )
        assert result.stdout.strip() == b"jump-ok"
    finally:
        assert (await release_management(handle)).cleanup is Cleanup.CONFIRMED
    await refused(
        run_checked(jumped, ("/bin/true",), asyncio.get_running_loop().time() + 5)
    )
    print("SSH trust, authentication, native jump and no fallback: PASS", flush=True)

    session = Session()
    assert (
        await session.select(
            Profile("direct", (("robot", Remote("127.0.0.1", path.host)),))
        )
    ).state == "Selected"
    server = await asyncio.start_server(echo, "127.0.0.1", 19000)
    try:
        await refused(
            start_forward(path, ForwardSpec("reverse", 19002, "127.0.0.1", 19000))
        )
        left = await start(
            session,
            MappingSpec(path, ForwardSpec("local", 19001, "127.0.0.1", 19000), "robot"),
        )
        right = await start(
            session,
            MappingSpec(
                path, ForwardSpec("reverse", 19002, "127.0.0.1", 19000, True), "robot"
            ),
        )
        ra, wa = await exchange(19001)
        rb, wb = await exchange(19002)
        try:
            assert (await session.stop(left)).cleanup is Cleanup.CONFIRMED
            assert await asyncio.wait_for(ra.read(), 3) == b""
            wb.write(b"still alive")
            await wb.drain()
            assert await asyncio.wait_for(rb.readexactly(11), 3) == b"still alive"
            assert (await session.stop(right)).cleanup is Cleanup.CONFIRMED
            assert await asyncio.wait_for(rb.read(), 3) == b""
        finally:
            wa.close()
            wb.close()
            await asyncio.gather(wa.wait_closed(), wb.wait_closed())
    finally:
        await session.disconnect()
        server.close()
        await server.wait_closed()
    print("Session mapping, independent stop, active-channel close: PASS", flush=True)

    server = await asyncio.start_server(http, "127.0.0.1", 19000)
    direct = None
    external = None
    try:
        direct = await start_internet(
            path,
            InternetSpec(
                "direct",
                19003,
                19004,
                reverse_policy_confirmed=True,
                scope_confirmed=True,
            ),
        )
        await request(19004)
        reader, writer = await asyncio.open_connection("127.0.0.1", 19004)
        writer.write(
            b"CONNECT 127.0.0.1:19000 HTTP/1.1\r\nHost: 127.0.0.1:19000\r\n\r\n"
        )
        await writer.drain()
        assert b"200" in await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        writer.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        await writer.drain()
        assert b"NB-OK!" in await asyncio.wait_for(reader.read(), 5)
        writer.close()
        await writer.wait_closed()
        external = await start_internet(
            path,
            InternetSpec(
                "proxy",
                19003,
                19005,
                reverse_policy_confirmed=True,
                scope_confirmed=True,
            ),
        )
        await request(19005)
        assert external.proxy is None
        reader, writer = await asyncio.open_connection("127.0.0.1", 19005)
        writer.write(
            b"CONNECT 127.0.0.1:19000 HTTP/1.1\r\nHost: 127.0.0.1:19000\r\n\r\n"
        )
        await writer.drain()
        assert b"200" in await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        assert (await external.stop()).cleanup is Cleanup.CONFIRMED
        assert await asyncio.wait_for(reader.read(), 3) == b""
        writer.close()
        await writer.wait_closed()
        external = None
        await request(19004)
        assert (await direct.stop()).cleanup is Cleanup.CONFIRMED
        direct = None
    finally:
        if external:
            await external.stop()
        if direct:
            await direct.stop()
        server.close()
        await server.wait_closed()
    print("HTTP, CONNECT, external proxy ownership: PASS", flush=True)

    handle = await acquire_management(replace(file_path, control=work / "sftpctl"))
    try:
        source = work / "source"
        data = b"native verified file\n" * 100
        source.write_bytes(data)
        dest = work / "remote"
        spec = TransferSpec(
            source,
            str(dest),
            4096,
            len(data),
            10_000_000,
            True,
            hardlink_confirmed=True,
            same_object_confirmed=True,
        )
        result = await upload(handle.path, spec)
        assert (result.commit, result.verification, result.cleanup) == (
            "committed",
            "verified",
            Cleanup.CONFIRMED,
        ), result
        assert dest.read_bytes() == data
        result = await upload(handle.path, spec)
        assert (
            result.commit == "not_committed" and result.cleanup is Cleanup.CONFIRMED
        ), result
        target = work / "download"
        result = await download(handle.path, replace(spec, local_path=target))
        assert (result.commit, result.verification) == ("committed", "verified"), result
        assert target.read_bytes() == data
        target.write_bytes(b"existing")
        result = await download(handle.path, replace(spec, local_path=target))
        assert (
            result.commit == "not_committed" and target.read_bytes() == b"existing"
        ), result
        result = await download(
            handle.path, replace(spec, local_path=target, overwrite=True)
        )
        assert result.commit == "committed" and target.read_bytes() == data, result
        await refused(upload(handle.path, replace(spec, expected_size=len(data) + 1)))
        await refused(upload(handle.path, replace(spec, target_space=0)))
        await refused(upload(handle.path, replace(spec, hardlink_confirmed=False)))
        await refused(
            download(
                handle.path,
                replace(spec, local_path=work / "large", expected_size=10**15),
            )
        )
        three_pass = work / "remote-three-pass"
        result = await upload(
            handle.path,
            replace(spec, target_path=str(three_pass), same_object_confirmed=False),
        )
        assert (
            result.commit == "committed"
            and result.verification == "verified"
            and three_pass.read_bytes() == data
        )

        await refused(
            upload(handle.path, replace(spec, target_path=str(work / "bad*name")))
        )
        await refused(upload(handle.path, replace(spec, stable_trusted=False)))
        # Real native commit, with its successful response discarded at the client boundary.
        # No production code is replaced and no second ln may be issued.
        from network_bridge import files

        native_batch = files._batch
        issued = []
        lost = work / "lost-ack"

        async def lose_ack(*args, **kwargs):
            command = args[2]
            outcome = await native_batch(*args, **kwargs)
            if command.startswith("ln "):
                issued.append(command)
                assert outcome.returncode == 0
                return CommandResult(255, b"", b"connection lost", timeout=True)
            return outcome

        with patch.object(files, "_batch", lose_ack):
            result = await upload(handle.path, replace(spec, target_path=str(lost)))
        assert result.commit == "unknown" and result.verification == "not_verified", (
            result
        )
        assert (
            result.error_code is ErrorCode.COMMIT_UNKNOWN
            and result.cleanup is Cleanup.PENDING
        ), result
        assert len(issued) == 1 and lost.read_bytes() == data
        retained = Path(result.retained_artifacts[0])
        assert (retained / "payload").read_bytes() == data
        print(
            "Real hardlink + discarded ACK: CommitUnknown, retained stage, no retry: PASS",
            flush=True,
        )
        # The isolated fixture owns these files, and has observed actual inode identity.
        assert (retained / "payload").stat().st_ino == lost.stat().st_ino
        (retained / "payload").unlink()
        retained.rmdir()
        symlink = work / "link"
        symlink.symlink_to(source)
        await refused(upload(handle.path, replace(spec, local_path=symlink)))
        large = work / "cancel-source"
        large.write_bytes(b"x" * (1024 * 1024))
        final = work / "cancel-target"
        limited = replace(
            spec,
            local_path=large,
            target_path=str(final),
            expected_size=large.stat().st_size,
            rate_kbit=128,
        )
        task = asyncio.create_task(upload(handle.path, limited))
        deadline = asyncio.get_running_loop().time() + 8
        try:
            while asyncio.get_running_loop().time() < deadline:
                partials = [
                    p
                    for p in work.glob(".nb-*/payload")
                    if 0 < p.stat().st_size < large.stat().st_size
                ]
                if partials:
                    break
                await asyncio.sleep(0.05)
            else:
                raise AssertionError("Expected actual partial at native rate limit")
            started = asyncio.get_running_loop().time()
            task.cancel()
            outcome = await asyncio.wait_for(task, 15)
            assert (
                outcome.error_code is ErrorCode.CANCELED
                and outcome.commit == "not_committed"
            ), outcome
            assert outcome.cleanup is Cleanup.CONFIRMED and not final.exists(), outcome
            assert not list(work.glob(".nb-*/payload"))
            print(
                "Rate-limited native partial cancellation: PASS",
                round(asyncio.get_running_loop().time() - started, 3),
                flush=True,
            )
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    finally:
        assert (await release_management(handle)).cleanup is Cleanup.CONFIRMED
    print(
        "SFTP-only managed upload/download, no-clobber, overwrite, size mismatch: PASS",
        flush=True,
    )
    from network_bridge.recovery import InstanceLock, RiskJournal

    with InstanceLock(work / "state"):
        journal = RiskJournal(work / "state")
        session = Session(journal)
        assert (
            await session.select(
                Profile("direct", (("files", Remote("127.0.0.1", file_path.host)),))
            )
        ).state == "Selected"
        destination = work / "session-upload"
        file_request = ManagedFileRequest(
            file_path, "files", "upload", replace(spec, target_path=str(destination))
        )
        prepared = await session.prepare(file_request)
        assert isinstance(prepared, PreparedOperation), prepared
        result = await session.start(
            prepared.request_id,
            Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
        )
        assert result.commit == "committed" and result.verification == "verified", (
            result
        )
        assert destination.read_bytes() == data and not journal.records
        assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED
    print("Session managed task and durable stage cleanup: PASS", flush=True)

    await resume_cases(work, file_path)
    await denied_hardlink(work, path, file_path, known)


async def resume_cases(work, file_path):
    """Use one real Session; resume only after a verified partial cancellation."""
    from network_bridge.recovery import InstanceLock, RiskJournal

    source = work / "resume-source"
    source.write_bytes(bytes(range(256)) * 1024)
    target = work / "resume-upload"
    base = TransferSpec(
        source,
        str(target),
        512,
        source.stat().st_size,
        10_000_000,
        True,
        hardlink_confirmed=True,
        same_object_confirmed=True,
        resume=True,
    )
    with InstanceLock(work / "resume-state"):
        journal = RiskJournal(work / "resume-state")
        session = Session(journal)
        assert (
            await session.select(
                Profile("direct", (("files", Remote("127.0.0.1", file_path.host)),))
            )
        ).state == "Selected"

        async def prepare(request):
            prepared = await session.prepare(request)
            assert isinstance(prepared, PreparedOperation), prepared
            return prepared

        async def complete(request):
            prepared = await prepare(request)
            return await session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )

        async def partial(request, pattern):
            prepared = await prepare(request)
            task = asyncio.create_task(
                session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
            )
            try:
                deadline = asyncio.get_running_loop().time() + 8
                while asyncio.get_running_loop().time() < deadline:
                    matches = [
                        p
                        for p in work.glob(pattern)
                        if 0 < p.stat().st_size < request.transfer.expected_size
                    ]
                    if matches:
                        break
                    if task.done():
                        raise AssertionError(await task)
                    await asyncio.sleep(0.02)
                else:
                    raise AssertionError("Native partial not observed")
                await session.cancel(prepared.request_id)
                result = await asyncio.wait_for(task, 15)
                assert (
                    result.commit == "not_committed"
                    and result.error_code is ErrorCode.CANCELED
                ), result
                assert (
                    result.cleanup is Cleanup.PENDING and len(journal.records) == 1
                ), result
                assert (
                    session._resume.partial is not None
                    and session._resume.partial.unit_id == result.unit_id
                )
                return result, matches[0]
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)

        try:
            req = ManagedFileRequest(file_path, "files", "upload", base)
            # Observe actual native transfer and full readback timing, not a fake rate counter.
            from network_bridge import files

            real_batch = files._batch
            timings = []

            async def timed_batch(path, spec, command, *args, **kwargs):
                start = time.monotonic()
                result = await real_batch(path, spec, command, *args, **kwargs)
                timings.append((command.split()[0], time.monotonic() - start))
                return result

            with patch.object(files, "_batch", timed_batch):
                measured = await complete(
                    replace(
                        req,
                        transfer=replace(
                            base,
                            target_path=str(work / "rate-measure"),
                            resume=False,
                            expected_size=base.expected_size,
                            rate_kbit=256,
                        ),
                    )
                )
            assert (
                measured.commit == "committed" and measured.verification == "verified"
            ), measured
            assert not journal.records
            for verb in ("put", "get"):
                elapsed = next(seconds for name, seconds in timings if name == verb)
                print(
                    f"NATIVE {verb.upper()} 256 KiB at 256 kbit/s: {elapsed:.2f}s",
                    flush=True,
                )
                # OpenSSH permits a bounded burst; require materially throttled transfer.
                assert elapsed >= 3.0, (verb, elapsed)
            canceled, stage = await partial(req, ".nb-*/payload")
            assert not target.exists()
            unrelated = replace(
                req, transfer=replace(base, target_path=str(work / "different"))
            )
            assert (await session.prepare(unrelated)).error_code is ErrorCode.BUSY
            result = await complete(req)
            assert (
                result.unit_id == canceled.unit_id
                and result.commit == "committed"
                and result.verification == "verified"
            ), result
            assert (
                result.cleanup is Cleanup.CONFIRMED
                and target.read_bytes() == source.read_bytes()
            )
            assert (
                not stage.exists()
                and not journal.records
                and not session.snapshot().pending
            )
            print(
                "SESSION UPLOAD RESUME: prefix verified, actual reput, full digest and cleanup: PASS",
                flush=True,
            )

            out = work / "resume-download"
            remote_large = work / "resume-download-source"
            remote_large.write_bytes(bytes(range(256)) * 16384)
            down = replace(
                base,
                local_path=out,
                target_path=str(remote_large),
                expected_size=remote_large.stat().st_size,
                rate_kbit=8192,
            )
            req = ManagedFileRequest(file_path, "files", "download", down)
            canceled, stage = await partial(req, ".nb-download-*/stage")
            assert not out.exists()
            result = await complete(req)
            assert (
                result.unit_id == canceled.unit_id
                and result.commit == "committed"
                and result.verification == "verified"
            ), result
            assert (
                result.cleanup is Cleanup.CONFIRMED
                and out.read_bytes() == remote_large.read_bytes()
            )
            assert (
                not stage.exists()
                and not journal.records
                and not session.snapshot().pending
            )
            print(
                "SESSION DOWNLOAD RESUME: actual reget and double observation: PASS",
                flush=True,
            )

            bad = work / "resume-bad"
            req = ManagedFileRequest(
                file_path, "files", "upload", replace(base, target_path=str(bad))
            )
            _, stage = await partial(req, ".nb-*/payload")
            with stage.open("r+b") as stream:
                stream.write(b"bad-prefix")
            result = await complete(req)
            assert (
                result.error_code is ErrorCode.VERIFY_FAILED
                and result.commit == "not_committed"
            ), result
            assert result.cleanup is Cleanup.CONFIRMED and not bad.exists()
            assert (
                not stage.exists()
                and not journal.records
                and not session.snapshot().pending
            )
            print(
                "CORRUPTED PREFIX: reput refused, old owned partial removed, final absent: PASS",
                flush=True,
            )

            abandoned = work / "resume-abandoned"
            req = ManagedFileRequest(
                file_path, "files", "upload", replace(base, target_path=str(abandoned))
            )
            _, stage = await partial(req, ".nb-*/payload")
            assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED
            assert not stage.exists() and not abandoned.exists() and not journal.records
            print(
                "SESSION DISCONNECT: owned partial discarded, no final mutation: PASS",
                flush=True,
            )
        finally:
            assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


async def denied_hardlink(work, path, file_path, known):
    source = work / "source"
    spec = TransferSpec(
        source,
        str(work / "remote"),
        4096,
        source.stat().st_size,
        10_000_000,
        True,
        hardlink_confirmed=True,
        same_object_confirmed=True,
    )
    # A real SFTP-only server with hardlink requests disabled, not a mocked capability.
    deny_path = write_config(
        work / "deny.conf", "nb-deny", replace(path.host, port=2224), "127.0.0.1", known
    )
    denied = await acquire_management(replace(deny_path, control=work / "denyctl"))
    try:
        final = work / "no-extension"

        result = await upload(denied.path, replace(spec, target_path=str(final)))
        assert (
            result.commit == "not_committed"
            and result.error_code is ErrorCode.COMMIT_UNSUPPORTED
        ), result
        assert not final.exists() and result.cleanup is Cleanup.CONFIRMED, result
        print(
            "Native server disallows hardlink: no commit and verified cleanup: PASS",
            flush=True,
        )
    finally:
        assert (await release_management(denied)).cleanup is Cleanup.CONFIRMED


async def proxy_shell(path):
    session = Session()
    assert (
        await session.select(
            Profile("direct", (("robot", Remote("127.0.0.1", path.host)),))
        )
    ).state == "Selected"
    uid = await start(
        session,
        InternetRequest(
            path,
            InternetSpec(
                "direct",
                19003,
                19004,
                reverse_policy_confirmed=True,
                scope_confirmed=True,
            ),
            "robot",
        ),
    )
    try:
        spec = RemoteShellRequest(path, "robot", uid)
        prepared = await session.prepare(spec)
        assert isinstance(prepared, PreparedOperation), prepared
        result = await session.start(
            prepared.request_id,
            Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
        )
        assert result.state == "Exited", result
        assert session.snapshot().units[0].unit_id == uid
        assert (await session.stop(uid)).cleanup is Cleanup.CONFIRMED
        assert (await session.prepare(spec)).error_code is ErrorCode.INVALID_SCOPE
        return 0
    finally:
        assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


async def key_master_handoff(work, path):
    """Native key-authenticated Master keeps running after the TTY handoff."""
    terminal = Terminal()
    handle = await acquire_management(
        replace(path, control=work / "handoffctl"), terminal
    )
    try:
        assert os.tcgetpgrp(0) == os.getpgrp()
        assert handle.child.process.returncode is None
        assert handle.path.host_key.startswith("SHA256:")
        result = await run_checked(
            handle.path,
            ("/bin/echo", "MASTER-HANDOFF-OK"),
            asyncio.get_running_loop().time() + 4,
        )
        assert result.stdout.strip() == b"MASTER-HANDOFF-OK"
        print(result.stdout.decode().strip(), flush=True)
    finally:
        assert (await release_management(handle)).cleanup is Cleanup.CONFIRMED
    return 0


def tty_test(operation, prompt, command, expected):
    pid, fd = pty.fork()
    if pid == 0:
        try:
            result = asyncio.run(operation())
            assert result == 0 and os.tcgetpgrp(0) == os.getpgrp(), result
            os._exit(0)
        except BaseException:
            import traceback

            traceback.print_exc()
            os._exit(1)
    output = b""
    sent = False
    deadline = time.monotonic() + 15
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
                if not sent and prompt in output:
                    os.write(fd, command)
                    sent = True
        found, status = os.waitpid(pid, os.WNOHANG)
        if not found:
            raise AssertionError(f"TTY timed out: {output!r}")
        pid = 0
        assert os.waitstatus_to_exitcode(status) == 0 and expected in output, output
    finally:
        os.close(fd)
        if pid:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


async def managed_auth_handoff(work, path):
    from network_bridge.recovery import InstanceLock, RiskJournal

    local = work / "auth-source"
    local.write_bytes(b"native auth handoff")
    target = work / "auth-dest"
    with InstanceLock(work / "auth-state"):
        journal = RiskJournal(work / "auth-state")
        session = Session(journal)
        assert (
            await session.select(
                Profile("direct", (("files", Remote("127.0.0.1", path.host)),))
            )
        ).state == "Selected"
        spec = TransferSpec(
            local,
            str(target),
            4096,
            local.stat().st_size,
            100000,
            True,
            hardlink_confirmed=True,
            same_object_confirmed=True,
        )
        prepared = await session.prepare(
            ManagedFileRequest(path, "files", "upload", spec, interactive_auth=True)
        )
        assert isinstance(prepared, PreparedOperation), prepared
        result = await session.start(
            prepared.request_id,
            Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
        )
        assert result.commit == "committed" and result.verification == "verified", (
            result
        )
        assert result.cleanup is Cleanup.CONFIRMED and not journal.records
        assert target.read_bytes() == local.read_bytes()
        assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED
        print("SESSION-AUTH-HANDOFF-OK", flush=True)
        return 0


async def mapping_auth_handoff(path):
    session = Session()
    host = path.host
    assert (
        await session.select(Profile("direct", (("robot", Remote("127.0.0.1", host)),)))
    ).state == "Selected"
    server = await asyncio.start_server(echo, "127.0.0.1", 19000)

    async def activate(spec):
        prepared = await session.prepare(spec)
        assert isinstance(prepared, PreparedOperation), prepared
        result = await session.start(
            prepared.request_id,
            Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
        )
        assert result.state == "Ready", result
        assert os.tcgetpgrp(0) == os.getpgrp()
        return result.unit_id

    try:
        left = await activate(
            MappingSpec(
                path,
                ForwardSpec("local", 19001, "127.0.0.1", 19000),
                "robot",
                interactive_auth=True,
            )
        )
        right = await activate(
            MappingSpec(
                path,
                ForwardSpec("reverse", 19002, "127.0.0.1", 19000, True),
                "robot",
                interactive_auth=True,
            )
        )
        r1, w1 = await exchange(19001)
        r2, w2 = await exchange(19002)
        try:
            assert (await session.stop(right)).cleanup is Cleanup.CONFIRMED
            assert await asyncio.wait_for(r2.read(1), 3) == b""
            w1.write(b"still live")
            await w1.drain()
            assert await asyncio.wait_for(r1.readexactly(10), 3) == b"still live"
            assert (await session.stop(left)).cleanup is Cleanup.CONFIRMED
            assert await asyncio.wait_for(r1.read(1), 3) == b""
        finally:
            for writer in (w1, w2):
                writer.close()
                await writer.wait_closed()
        print("MAPPING-AUTH-HANDOFF-OK", flush=True)
        return 0
    finally:
        server.close()
        await server.wait_closed()
        assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


async def external_shell_handoff(path):
    argv = tuple(shlex.split(external_shell_command(path)))
    assert "ControlPath=none" in argv and str(path.config) not in argv
    assert "-S" not in argv and "-J" not in argv
    return await Terminal().run(argv)


if __name__ == "__main__":
    work = Path(os.environ["WORK"])
    known = work / "known_hosts"
    host = Host("127.0.0.1", "root", 2222, str(work / "key"))
    path = write_config(work / "ssh.conf", "nb-native", host, "127.0.0.1", known)
    file_path = write_config(
        work / "files.conf", "nb-files", replace(host, port=2223), "127.0.0.1", known
    )
    if os.environ.get("NB_AUTH_ONLY") == "1":
        tty_test(
            lambda: managed_auth_handoff(work, file_path),
            b"not-a-prompt",
            b"",
            b"SESSION-AUTH-HANDOFF-OK",
        )
        tty_test(
            lambda: mapping_auth_handoff(path),
            b"not-a-prompt",
            b"",
            b"MAPPING-AUTH-HANDOFF-OK",
        )
        tty_test(
            lambda: external_shell_handoff(path),
            b"#",
            b"printf 'EXT-%s\\n' OK; exit\n",
            b"EXT-OK",
        )
        assert "Acquire::http::Proxy=http://127.0.0.1:19004" in proxy_apt_example(19004)
        print(
            "SESSION managed native TTY authentication; independent external SSH; copy-only apt example: PASS",
            flush=True,
        )
        sys.exit(0)
    asyncio.run(main(work, path, file_path, known))
    tty_test(
        lambda: open_remote(Terminal(), path),
        b"#",
        b"printf 'NB-SHELL-%s\\n' OK; exit\n",
        b"NB-SHELL-OK",
    )
    tty_test(
        lambda: open_native(Terminal(), file_path, 4096),
        b"sftp>",
        f"put {work}/source {work}/native\nget {work}/native {work}/native-copy\nbye\n".encode(),
        b"Fetching",
    )
    assert (work / "native-copy").read_bytes() == (work / "source").read_bytes()
    tty_test(
        lambda: open_local(
            Terminal(), Path("/bin/sh"), {"NB_TEST": "child-only", "PS1": "NB-PROMPT> "}
        ),
        b"NB-PROMPT>",
        b"printf 'ENV-%s\\n' \"$NB_TEST\"; exit\n",
        b"ENV-child-only",
    )
    tty_test(
        lambda: proxy_shell(path),
        b"#",
        b'test "$http_proxy" = http://127.0.0.1:19004 && test "$HTTPS_PROXY" = "$http_proxy" && printf "PROXY-%s\\n" OK; exit\n',
        b"PROXY-OK",
    )
    tty_test(
        lambda: key_master_handoff(work, path),
        b"not-a-prompt",
        b"",
        b"MASTER-HANDOFF-OK",
    )
    print("Native SSH and SFTP PTY, local child environment: PASS", flush=True)
