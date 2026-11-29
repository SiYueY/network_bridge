"""Opt-in real DDS integration, run only in an isolated lab container."""

import asyncio
import os
import shlex
import ssl
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

from network_bridge.model import DdsIntent, Host, Remote, TopicRule
from network_bridge.network import route_to
from network_bridge.process import run
from network_bridge.ssh import (
    build_argv,
    write_config,
)


async def main():
    from network_bridge.model import Profile
    from network_bridge.recovery import InstanceLock, RiskJournal
    from network_bridge.session import (
        Confirmation,
        DdsSpec,
        MappingSpec,
        PreparedOperation,
        Session,
    )
    from network_bridge.tcp import ForwardSpec

    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        bwan, blan = os.environ["BWAN"], os.environ["BLAN"]
        lwan = (await route_to(bwan)).source
        known = work / "known_hosts"
        known.write_text(f"[{bwan}]:2222 " + Path("/keys/host.pub").read_text())
        known.chmod(0o600)
        host = Host(bwan, "root", 2222, "/keys/key")
        path = write_config(work / "ssh.conf", "nb-bridge", host, bwan, known)
        policy = DdsIntent(
            90,
            blan,
            bridge_wan_ip=bwan,
            local_wan_ip=lwan,
            filtering="allowlist",
            allowlist=(
                TopicRule("rt/nb_lab/low_state", "h10_w::msg::dds_::LowState_"),
                TopicRule("rt/nb_lab/low_cmd", "h10_w::msg::dds_::LowCmd_"),
            ),
        )
        artifact = Path("/router/ddsrouter-2.3.0-humble-amd64.AppImage")
        with InstanceLock(work / "state"):
            journal = RiskJournal(work / "state")
            session = Session(journal)
            assert (
                await session.select(Profile("bridged", (), bridge=host, dds=policy))
            ).state == "Selected"
            for preview, current in (
                (False, policy),
                (True, policy),
                (False, replace(policy, reclaim=True)),
            ):
                spec = DdsSpec(
                    current,
                    artifact,
                    work,
                    preview,
                    True,
                    True,
                    path,
                    artifact,
                    stable_volatile=current.reclaim,
                )
                prepared = await session.prepare(spec)
                assert isinstance(prepared, PreparedOperation), prepared
                result = await session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
                assert result.state == "Ready", result
                assert len(journal.records) == (1 if preview else 2)
                environment = None
                if not preview:
                    environment = session.local_environment(result.unit_id, "humble")
                    assert (
                        environment.exists()
                        and (environment.parent / "udp.xml").exists()
                    )
                try:
                    loop = asyncio.get_running_loop()
                    if (
                        not preview
                        and not current.reclaim
                        and "REMOTE_IP" in os.environ
                    ):
                        # Real Local->Bridge->LAN Remote, plus TLS validation without changing identity.
                        original_id = session.snapshot().session_id
                        profile = session.snapshot().profile
                        selected = await session.select(
                            replace(
                                profile,
                                remotes=(("robot", Remote(os.environ["REMOTE_IP"])),),
                            )
                        )
                        assert (
                            selected.state == "Selected"
                            and session.snapshot().session_id == original_id
                        )
                        mapping = MappingSpec(
                            path,
                            ForwardSpec("local", 19443, os.environ["REMOTE_IP"], 9443),
                            "bridge",
                        )
                        p = await session.prepare(mapping)
                        assert isinstance(p, PreparedOperation), p
                        mapped = await session.start(
                            p.request_id,
                            Confirmation(p.request_id, p.session_id, p.scope),
                        )
                        assert mapped.state == "Ready", mapped
                        context = ssl.create_default_context(cafile="/keys/tls.crt")
                        reader, writer = await asyncio.open_connection(
                            "127.0.0.1",
                            19443,
                            ssl=context,
                            server_hostname="nb-fixture",
                        )
                        writer.write(b"GET / HTTP/1.0\r\n\r\n")
                        await writer.drain()
                        response = await asyncio.wait_for(reader.read(4096), 5)
                        assert b"200 ok" in response.lower(), response
                        writer.close()
                        await writer.wait_closed()
                        assert (
                            await session.stop(mapped.unit_id)
                        ).cleanup.value == "Confirmed"
                        assert session.snapshot().units[0].unit_id == result.unit_id
                        print(
                            "THREE-HOST MAPPING: TLS identity preserved, DDS unaffected",
                            flush=True,
                        )
                    command = shlex.join(
                        (
                            "/usr/bin/env",
                            "LD_LIBRARY_PATH=/exact/lib",
                            "/probe/native",
                            "A",
                            "90",
                            blan,
                            "100",
                            "4",
                        )
                    )
                    a = asyncio.create_task(
                        run(build_argv(path) + (path.alias, command), loop.time() + 8)
                    )
                    b = asyncio.create_task(
                        run(
                            ("/probe/native", "B", "42", "127.0.0.1", "100", "4"),
                            loop.time() + 8,
                            {**os.environ, "LD_LIBRARY_PATH": "/exact/lib"},
                        )
                    )
                    await asyncio.sleep(1)
                    unit = session.snapshot().units[0]
                    print(
                        "SESSION ECHO",
                        unit.topics,
                        unit.discovery_incomplete,
                        flush=True,
                    )
                    assert len(unit.topics) == 2 and not unit.discovery_incomplete
                    a, b = await asyncio.gather(a, b)
                    print(
                        "SESSION BRIDGED PREVIEW",
                        preview,
                        "reclaim",
                        current.reclaim,
                        a.stdout.decode().splitlines()[-1],
                        b.stdout.decode().splitlines()[-1],
                        flush=True,
                    )
                    if preview:
                        assert b"received=0 " in a.stdout and b"received=0 " in b.stdout
                    else:
                        assert a.returncode == 0 and b.returncode == 0
                finally:
                    stop = await session.stop(result.unit_id)
                    print(
                        "SESSION STOP",
                        stop.cleanup.value,
                        "records",
                        len(journal.records),
                        flush=True,
                    )
                    assert stop.cleanup.value == "Confirmed" and not journal.records
                    if environment is not None:
                        assert not environment.exists()
            spec = DdsSpec(policy, artifact, work, False, True, True, path, artifact)
            prepared = await session.prepare(spec)
            assert isinstance(prepared, PreparedOperation), prepared
            result = await session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
            assert result.state == "Ready", result
            # Fault injection only against the disposable lab's owned SSH control stream.
            unit = session._units[result.unit_id]
            unit.handle.remote.process.stdin.close()
            deadline = asyncio.get_running_loop().time() + 25
            while (
                session.snapshot().units
                and asyncio.get_running_loop().time() < deadline
            ):
                await asyncio.sleep(0.2)
            assert not session.snapshot().units and not journal.records, (
                session.snapshot()
            )
            print(
                "BRIDGE EOF: remote lease, Local Router and risk records withdrawn",
                flush=True,
            )
            assert (await session.disconnect()).cleanup.value == "Confirmed"


async def configuration_cases() -> None:
    """Qualify generated Any, blocklist and Builtin settings with native Router."""
    from network_bridge.dds.access import start_direct
    from network_bridge.model import Builtin
    from network_bridge.recovery import InstanceLock, RiskJournal

    artifact = Path("/router/ddsrouter-2.3.0-humble-amd64.AppImage")
    state = TopicRule("rt/nb_lab/low_state", "h10_w::msg::dds_::LowState_")
    cmd = TopicRule("rt/nb_lab/low_cmd", "h10_w::msg::dds_::LowCmd_")
    base = DdsIntent(90, "127.0.0.1", history_depth=16, threads=2)
    cases = (
        ("All/Any", replace(base, trigger="any"), (True, True)),
        (
            "Block state",
            replace(base, filtering="blocklist", blocklist=(state,)),
            (True, False),
        ),
        (
            "Builtin",
            replace(
                base,
                filtering="allowlist",
                allowlist=(state, cmd),
                builtin_topics=tuple(
                    Builtin(rule.name, rule.type, "best_effort", "volatile", 2)
                    for rule in (state, cmd)
                ),
            ),
            (True, True),
        ),
    )
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        with InstanceLock(root / "state"):
            journal = RiskJournal(root / "state")
            for index, (label, policy, expected) in enumerate(cases):
                access = await start_direct(
                    policy,
                    artifact,
                    root,
                    preview=False,
                    source_isolated=True,
                    budget_confirmed=True,
                    journal=journal,
                    unit_id=str(index),
                )
                try:
                    loop = asyncio.get_running_loop()
                    env = {**os.environ, "LD_LIBRARY_PATH": "/exact/lib"}
                    results = await asyncio.gather(
                        run(
                            ("/probe/native", "A", "90", "127.0.0.1", "100", "3"),
                            loop.time() + 6,
                            env,
                        ),
                        run(
                            ("/probe/native", "B", "42", "127.0.0.1", "100", "3"),
                            loop.time() + 6,
                            env,
                        ),
                    )
                    for result, enabled in zip(results, expected, strict=True):
                        line = result.stdout.decode().splitlines()[-1]
                        print(label, line, flush=True)
                        assert "bad=0 dup=0" in line, line
                        assert result.returncode == (0 if enabled else 1), line
                        if not enabled:
                            assert "received=0 " in line, line
                finally:
                    stop = await access.stop()
                    assert stop.cleanup.value == "Confirmed" and not journal.records, (
                        stop
                    )


async def restart_cases() -> None:
    """Actual Remote restart, simultaneous sources and confirmed reconfigure."""
    import json

    from network_bridge.dds.access import start_local_config
    from network_bridge.dds.configuration import generate_configs
    from network_bridge.model import Cleanup, ErrorCode, OperationError, Profile
    from network_bridge.recovery import InstanceLock, RiskJournal
    from network_bridge.session import Confirmation, DdsSpec, PreparedOperation, Session

    policy = DdsIntent(
        90,
        "127.0.0.1",
        filtering="allowlist",
        allowlist=(
            TopicRule("rt/nb_lab/low_state", "h10_w::msg::dds_::LowState_"),
            TopicRule("rt/nb_lab/low_cmd", "h10_w::msg::dds_::LowCmd_"),
        ),
    )
    artifact = Path("/router/ddsrouter-2.3.0-humble-amd64.AppImage")
    env = {**os.environ, "LD_LIBRARY_PATH": "/exact/lib"}
    loop = asyncio.get_running_loop()
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        with InstanceLock(work / "state"):
            journal = RiskJournal(work / "state")
            session = Session(journal)
            assert (
                await session.select(Profile("direct", (), dds=policy))
            ).state == "Selected"

            async def activate(current, preview=False):
                spec = DdsSpec(current, artifact, work, preview, True, True)
                prepared = await session.prepare(spec)
                assert isinstance(prepared, PreparedOperation), prepared
                result = await session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
                assert result.state == "Ready", result
                return result

            async def endpoint(role, domain, seconds):
                return await run(
                    (
                        "/probe/native",
                        role,
                        str(domain),
                        "127.0.0.1",
                        "100",
                        str(seconds),
                    ),
                    loop.time() + seconds + 4,
                    env,
                )

            def writer_ids(handle):
                return {
                    e.guid
                    for e in handle.directory.endpoints.values()
                    if e.participant == "lan"
                    and e.kind == "writer"
                    and e.name == "rt/nb_lab/low_state"
                }

            async def wait_writers(handle, count):
                deadline = loop.time() + 5
                while loop.time() < deadline:
                    ids = writer_ids(handle)
                    if len(ids) == count:
                        return ids
                    await asyncio.sleep(0.05)
                raise AssertionError(
                    f"Expected {count} LAN writers: {writer_ids(handle)}"
                )

            try:
                active = await activate(policy)
                handle = session._units[active.unit_id].handle
                pid = handle.child.process.pid
                directory_generation = handle.directory.generation
                environment = session.local_environment(active.unit_id, "humble")
                local = asyncio.create_task(endpoint("B", 42, 8))
                first = asyncio.create_task(endpoint("A", 90, 2))
                first_ids = await wait_writers(handle, 1)
                a = await first
                assert a.returncode == 0, a.stdout
                await wait_writers(handle, 0)
                second = asyncio.create_task(endpoint("A", 90, 2))
                second_ids = await wait_writers(handle, 1)
                a = await second
                assert a.returncode == 0, a.stdout
                assert first_ids.isdisjoint(second_ids)
                b = await local
                # Sequence numbers intentionally restart at 1; duplicates in this fixture
                # are not a Router duplication measure across publisher incarnations.
                assert b"bad=0" in b.stdout, b.stdout
                assert handle.child.process.pid == pid
                assert handle.directory.generation == directory_generation
                assert session.snapshot().units[0].unit_id == active.unit_id
                print(
                    "REMOTE RESTART: distinct writer GUID, unchanged Router generation",
                    flush=True,
                )

                # Two source processes use identical topic/type. The directory preserves
                # both endpoint identities rather than assigning a source-IP guarantee.
                a1 = asyncio.create_task(endpoint("A", 90, 2))
                a2 = asyncio.create_task(endpoint("A", 90, 2))
                ids = await wait_writers(handle, 2)
                assert len(ids) == 2 and not handle.directory.incomplete
                await asyncio.gather(a1, a2)
                print(
                    "DUAL SOURCE: two actual writer GUIDs, same LAN topic/type",
                    flush=True,
                )

                preview = await activate(policy, preview=True)
                assert preview.unit_id != active.unit_id
                assert not environment.exists()
                assert handle.child.process.returncode is not None
                assert len(journal.records) == 1
                try:
                    session.local_environment(active.unit_id, "humble")
                except OperationError as exc:
                    assert exc.code is ErrorCode.INVALID_SCOPE
                else:
                    raise AssertionError("Old environment still available")
                assert (
                    await session.stop(preview.unit_id)
                ).cleanup is Cleanup.CONFIRMED
                print(
                    "RECONFIGURE: old Router/environment revoked before Preview",
                    flush=True,
                )

                # Deliberately invalid generated version, actual native parser rejects.
                config = json.loads(generate_configs("direct", policy).local)
                config["version"] = "invalid-version"
                try:
                    await start_local_config(
                        json.dumps(config),
                        artifact,
                        work,
                        False,
                        journal=journal,
                        unit_id="failed",
                    )
                except OperationError as exc:
                    assert exc.code is ErrorCode.START_FAILED, exc
                else:
                    raise AssertionError("Invalid native Router config accepted")
                assert not journal.records and not list(work.glob("dds-*"))
                print(
                    "NATIVE START FAILURE: no owned stage or risk records remain",
                    flush=True,
                )
            finally:
                assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


async def remote_entry_case():
    """Separate WAN/LAN Remote must use a real owned Bridge -W path."""
    from network_bridge.files import TransferSpec
    from network_bridge.model import Cleanup, ErrorCode, Profile
    from network_bridge.process import terminate
    from network_bridge.recovery import InstanceLock, RiskJournal
    from network_bridge.session import (
        Confirmation,
        ManagedFileRequest,
        MappingSpec,
        PreparedOperation,
        Session,
    )
    from network_bridge.ssh import external_shell_command, run_checked
    from network_bridge.tcp import ForwardSpec

    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        bwan, rip = os.environ["BWAN"], os.environ["REMOTE_IP"]
        known = work / "known_hosts"
        pub = Path("/keys/host.pub").read_text()
        known.write_text(f"[{bwan}]:2222 {pub}[{rip}]:2222 {pub}")
        known.chmod(0o600)
        bridge = Host(bwan, "root", 2222, "/keys/key")
        remote = Host(rip, "root", 2222, "/keys/key")
        entry = write_config(work / "entry.conf", "nb-bridge", bridge, bwan, known)
        path = write_config(work / "remote.conf", "nb-remote", remote, rip, known)
        with InstanceLock(work / "state"):
            journal = RiskJournal(work / "state")
            session = Session(journal)
            assert (
                await session.select(
                    Profile("bridged", (("robot", Remote(rip, remote)),), bridge=bridge)
                )
            ).state == "Selected"
            spec = MappingSpec(
                path, ForwardSpec("local", 19443, "127.0.0.1", 9443), "robot"
            )
            assert (await session.prepare(spec)).error_code is ErrorCode.INVALID_SCOPE
            spec = replace(spec, entry=entry)

            async def activate(item):
                prepared = await session.prepare(item)
                assert isinstance(prepared, PreparedOperation), prepared
                result = await session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
                assert result.state == "Ready", result
                return result.unit_id

            async def check(port):
                ctx = ssl.create_default_context(cafile="/keys/tls.crt")
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", port, ssl=ctx, server_hostname="nb-fixture"
                )
                try:
                    writer.write(b"GET / HTTP/1.0\r\nHost: nb-fixture\r\n\r\n")
                    await writer.drain()
                    data = await asyncio.wait_for(reader.read(4096), 4)
                    assert b"HTTP/1.0 200" in data, data
                finally:
                    writer.close()
                    await writer.wait_closed()

            try:
                prepared = await session.prepare(spec)
                assert isinstance(prepared, PreparedOperation), prepared
                owner = session._request.management
                observed = await run_checked(
                    session._request.actual_path,
                    ("/bin/echo", "remote-entry"),
                    asyncio.get_running_loop().time() + 4,
                )
                assert observed.stdout.strip() == b"remote-entry"
                assert (
                    await session.cancel(prepared.request_id)
                ).cleanup is Cleanup.CONFIRMED
                assert (
                    owner.child.process.returncode is not None
                    and not owner.path.control.exists()
                )
                a = await activate(spec)
                b = await activate(
                    replace(spec, forward=replace(spec.forward, listen_port=19444))
                )
                assert session._units[a].management is not session._units[b].management
                await check(19443)
                await check(19444)
                lost = session._units[a].management
                assert (
                    await terminate(lost.child, asyncio.get_running_loop().time() + 7)
                ).cleanup is Cleanup.CONFIRMED
                deadline = asyncio.get_running_loop().time() + 7
                while (
                    any(u.unit_id == a for u in session.snapshot().units)
                    and asyncio.get_running_loop().time() < deadline
                ):
                    await asyncio.sleep(0.1)
                assert not any(u.unit_id == a for u in session.snapshot().units), (
                    session.snapshot()
                )
                await check(19444)
                stopped = await session.stop(b)
                if stopped.cleanup is not Cleanup.CONFIRMED:
                    print("STOP DIAGNOSTIC", stopped, flush=True)
                    print(
                        "PROCESS FACTS",
                        (
                            await run(
                                ("/bin/ps", "-eo", "pid,ppid,pgid,stat,comm"),
                                asyncio.get_running_loop().time() + 3,
                            )
                        ).stdout.decode(),
                        flush=True,
                    )
                assert stopped.cleanup is Cleanup.CONFIRMED, stopped
                assert not list(work.glob("m-*"))
                source = work / "source"
                source.write_bytes(b"remote via Bridge")
                dest = "/tmp/nb-remote-entry-file"
                transfer = TransferSpec(
                    source,
                    dest,
                    4096,
                    source.stat().st_size,
                    100000,
                    True,
                    hardlink_confirmed=True,
                    same_object_confirmed=True,
                )
                request = ManagedFileRequest(
                    path, "robot", "upload", transfer, entry=entry
                )
                prepared = await session.prepare(request)
                assert isinstance(prepared, PreparedOperation), prepared
                result = await session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
                assert (
                    result.commit == "committed" and result.verification == "verified"
                ), result
                if result.cleanup is not Cleanup.CONFIRMED:
                    print(
                        "FILE STOP DIAGNOSTIC", result, session.snapshot(), flush=True
                    )
                    print(
                        "PROCESS FACTS",
                        (
                            await run(
                                ("/bin/ps", "-eo", "pid,ppid,pgid,stat,comm"),
                                asyncio.get_running_loop().time() + 3,
                            )
                        ).stdout.decode(),
                        flush=True,
                    )
                assert result.cleanup is Cleanup.CONFIRMED and not journal.records
                assert not list(work.glob("m-*"))
                command = shlex.split(external_shell_command(path, entry))
                assert f"root@{bwan}:2222" in command and f"root@{rip}" in command
                assert "-S" not in command and str(path.config) not in command
                print(
                    "REAL REMOTE ENTRY: owned -W, independent dependency exit, TLS, managed SFTP, no fallback: PASS",
                    flush=True,
                )
            finally:
                assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


async def bridge_auth_case():
    """Authenticate once in native TTY; confirm, cancel and expire that exact lease."""
    from network_bridge.model import Cleanup, ErrorCode, Profile
    from network_bridge.recovery import InstanceLock, RiskJournal
    from network_bridge.session import Confirmation, DdsSpec, PreparedOperation, Session

    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        bwan, blan = os.environ["BWAN"], os.environ["BLAN"]
        lwan = (await route_to(bwan)).source
        known = work / "known_hosts"
        known.write_text(f"[{bwan}]:2222 " + Path("/keys/host.pub").read_text())
        known.chmod(0o600)
        host = Host(bwan, "root", 2222, "/keys/key")
        path = write_config(work / "ssh.conf", "nb-bridge", host, bwan, known)
        policy = DdsIntent(90, blan, bridge_wan_ip=bwan, local_wan_ip=lwan)
        artifact = Path("/router/ddsrouter-2.3.0-humble-amd64.AppImage")
        with InstanceLock(work / "state"):
            journal = RiskJournal(work / "state")
            session = Session(journal)
            assert (
                await session.select(Profile("bridged", (), bridge=host, dds=policy))
            ).state == "Selected"
            spec = DdsSpec(
                policy,
                artifact,
                work,
                True,
                True,
                True,
                path,
                artifact,
                interactive_auth=True,
            )
            try:
                prepared = await session.prepare(spec)
                assert isinstance(prepared, PreparedOperation), prepared
                lease = session._request.management
                assert lease.child.process.returncode is None
                assert os.tcgetpgrp(0) == os.getpgrp()
                assert not journal.records and not session.snapshot().units
                assert (
                    await session.cancel(prepared.request_id)
                ).cleanup is Cleanup.CONFIRMED
                assert (
                    lease.child.process.returncode is not None
                    and not lease.path.control.exists()
                )
                assert not list(work.glob("m-*"))
                prepared = await session.prepare(spec)
                assert isinstance(prepared, PreparedOperation), prepared
                lease = session._request.management
                session._expire(prepared.request_id)
                if session._request is not None:
                    await asyncio.shield(session._request.task)
                assert (
                    lease.child.process.returncode is not None
                    and not lease.path.control.exists()
                )
                assert (
                    await session.start(
                        prepared.request_id,
                        Confirmation(
                            prepared.request_id, prepared.session_id, prepared.scope
                        ),
                    )
                ).error_code is ErrorCode.CONFIRMATION_REQUIRED
                prepared = await session.prepare(spec)
                assert isinstance(prepared, PreparedOperation), prepared
                lease = session._request.management
                result = await session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
                assert result.state == "Ready", result
                assert session._units[result.unit_id].management is lease
                assert (await session.stop(result.unit_id)).cleanup is Cleanup.CONFIRMED
                assert (
                    lease.child.process.returncode is not None
                    and not lease.path.control.exists()
                )
                assert not journal.records and not list(work.glob("m-*"))
                print("BRIDGE-AUTH-HANDOFF-OK", flush=True)
                return 0
            finally:
                assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


async def startup_cancel_case():
    """Cancel after the real owned Router process has appeared, before Ready."""
    from network_bridge.dds.access import start_local_config, verify_artifact
    from network_bridge.dds.configuration import generate_configs
    from network_bridge.model import DdsIntent
    from network_bridge.recovery import InstanceLock, RiskJournal

    artifact = Path("/router/ddsrouter-2.3.0-humble-amd64.AppImage")
    assert verify_artifact(artifact, "x86_64")
    assert verify_artifact(
        artifact.with_name("ddsrouter-2.3.0-humble-arm64.AppImage"), "aarch64"
    )
    version = await run(
        (str(artifact), "--version"),
        asyncio.get_running_loop().time() + 10,
        {**os.environ, "APPIMAGE_EXTRACT_AND_RUN": "1"},
    )
    assert version.returncode == 0 and b"2.3.0" in version.stdout + version.stderr, (
        version
    )
    print(
        "FIXED ARTIFACT: both hashes verified, amd64 native version 2.3.0", flush=True
    )
    policy = DdsIntent(
        90,
        "127.0.0.1",
        filtering="allowlist",
        allowlist=(TopicRule("rt/nb_lab/low_state", "h10_w::msg::dds_::LowState_"),),
    )
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        with InstanceLock(work / "state"):
            journal = RiskJournal(work / "state")
            cfg = generate_configs("direct", policy, preview=False).local
            task = asyncio.create_task(
                start_local_config(
                    cfg, artifact, work, False, journal=journal, unit_id="cancel-start"
                )
            )
            pid = None
            try:
                deadline = asyncio.get_running_loop().time() + 8
                while asyncio.get_running_loop().time() < deadline:
                    for proc in Path("/proc").iterdir():
                        if not proc.name.isdecimal():
                            continue
                        try:
                            argv = (proc / "cmdline").read_bytes().split(b"\0")
                            if str(artifact).encode() in argv and any(
                                str(work).encode() in a and a.endswith(b"router.yaml")
                                for a in argv
                            ):
                                pid = int(proc.name)
                                break
                        except OSError:
                            pass
                    if pid is not None or task.done():
                        break
                    await asyncio.sleep(0.01)
                assert pid is not None and not task.done(), (
                    "No native startup window observed"
                )
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                else:
                    raise AssertionError("Canceled startup returned Ready")
                assert not Path(f"/proc/{pid}").exists()
                assert not journal.records and not list(work.glob("dds-*"))
                print(
                    "NATIVE START CANCELED: real child exited, stage and risk records removed",
                    flush=True,
                )
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)


async def local_shell_case():
    """Native TTY gets only the selected live DDS environment."""
    from network_bridge.model import Cleanup, ErrorCode, Profile
    from network_bridge.recovery import InstanceLock, RiskJournal
    from network_bridge.session import (
        Confirmation,
        DdsSpec,
        LocalShellRequest,
        PreparedOperation,
        Session,
    )

    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        with InstanceLock(work / "state"):
            session = Session(RiskJournal(work / "state"))
            policy = DdsIntent(90, "127.0.0.1")
            artifact = Path("/router/ddsrouter-2.3.0-humble-amd64.AppImage")
            await session.select(Profile("direct", (), dds=policy))
            spec = DdsSpec(policy, artifact, work, False, True, True)
            prepared = await session.prepare(spec)
            assert isinstance(prepared, PreparedOperation), prepared
            result = await session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
            assert result.state == "Ready", result
            uid = result.unit_id
            os.environ["ROS_DOMAIN_ID"] = "199"
            os.environ["ROS_STATIC_PEERS"] = "fixture"
            os.environ["PS1"] = "NB-DDS-PROMPT> "
            shell = LocalShellRequest(Path("/bin/sh"), uid, "humble")
            try:
                prepared = await session.prepare(shell)
                assert isinstance(prepared, PreparedOperation), prepared
                result = await session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
                assert result.state == "Exited", result
                assert (
                    os.environ["ROS_DOMAIN_ID"] == "199"
                    and os.environ["ROS_STATIC_PEERS"] == "fixture"
                )
                assert session.snapshot().units[0].unit_id == uid
                stopped = await session.stop(uid)
                assert (
                    stopped.cleanup is Cleanup.CONFIRMED
                    and "no longer valid" in stopped.message
                )
                assert (
                    await session.prepare(shell)
                ).error_code is ErrorCode.INVALID_SCOPE
                return 0
            finally:
                assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


async def path_loss_case():
    """Host fixture disconnects only the disposable Bridge LAN, retaining WAN."""
    from network_bridge.model import Cleanup, ErrorCode, Profile
    from network_bridge.recovery import InstanceLock, RiskJournal
    from network_bridge.session import (
        Confirmation,
        DdsSpec,
        MappingSpec,
        PreparedOperation,
        Session,
    )
    from network_bridge.tcp import ForwardSpec

    bwan, blan = os.environ["BWAN"], os.environ["BLAN"]
    lwan = (await route_to(bwan)).source
    policy = DdsIntent(90, blan, bridge_wan_ip=bwan, local_wan_ip=lwan)
    artifact = Path("/router/ddsrouter-2.3.0-humble-amd64.AppImage")
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        known = work / "known_hosts"
        known.write_text(f"[{bwan}]:2222 " + Path("/keys/host.pub").read_text())
        known.chmod(0o600)
        host = Host(bwan, "root", 2222, "/keys/key")
        path = write_config(work / "ssh.conf", "nb-bridge", host, bwan, known)
        with InstanceLock(work / "state"):
            journal = RiskJournal(work / "state")
            session = Session(journal)
            await session.select(Profile("bridged", (), bridge=host, dds=policy))

            async def activate(spec):
                prepared = await session.prepare(spec)
                assert isinstance(prepared, PreparedOperation), prepared
                result = await session.start(
                    prepared.request_id,
                    Confirmation(
                        prepared.request_id, prepared.session_id, prepared.scope
                    ),
                )
                assert result.state == "Ready", result
                return result.unit_id

            async def check_mapping():
                reader, writer = await asyncio.open_connection("127.0.0.1", 19422)
                try:
                    assert (await asyncio.wait_for(reader.readline(), 3)).startswith(
                        b"SSH-2.0-"
                    )
                finally:
                    writer.close()
                    await writer.wait_closed()

            try:
                uid = await activate(
                    DdsSpec(policy, artifact, work, False, True, True, path, artifact)
                )
                mapping = await activate(
                    MappingSpec(
                        path, ForwardSpec("local", 19422, "127.0.0.1", 2222), "bridge"
                    )
                )
                await check_mapping()
                print("FIXTURE_READY_FOR_LAN_DISCONNECT", flush=True)
                deadline = asyncio.get_running_loop().time() + 15
                while asyncio.get_running_loop().time() < deadline:
                    if all(unit.unit_id != uid for unit in session.snapshot().units):
                        break
                    await asyncio.sleep(0.1)
                else:
                    raise AssertionError(session.snapshot())
                assert (
                    session.snapshot().last_failure.error_code is ErrorCode.PATH_UNKNOWN
                )
                assert not journal.records and not session.snapshot().pending
                assert session.snapshot().units[0].unit_id == mapping
                await check_mapping()
                print(
                    "REAL LAN LOSS: DDS withdrawn, SSH mapping remains live, risk records 0",
                    flush=True,
                )
            finally:
                assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


async def qos_loss_case():
    """Real non-VOLATILE writer violates the explicitly confirmed reclaim scope."""
    from network_bridge.model import Cleanup, ErrorCode, Profile
    from network_bridge.recovery import InstanceLock, RiskJournal
    from network_bridge.session import Confirmation, DdsSpec, PreparedOperation, Session

    policy = DdsIntent(
        90,
        "127.0.0.1",
        filtering="allowlist",
        reclaim=True,
        allowlist=(
            TopicRule("rt/nb_lab/low_state", "h10_w::msg::dds_::LowState_"),
            TopicRule("rt/nb_lab/low_cmd", "h10_w::msg::dds_::LowCmd_"),
        ),
    )
    artifact = Path("/router/ddsrouter-2.3.0-humble-amd64.AppImage")
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        with InstanceLock(work / "state"):
            journal = RiskJournal(work / "state")
            session = Session(journal)
            await session.select(Profile("direct", (), dds=policy))
            spec = DdsSpec(
                policy, artifact, work, False, True, True, stable_volatile=True
            )
            prepared = await session.prepare(spec)
            assert isinstance(prepared, PreparedOperation), prepared
            result = await session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
            assert result.state == "Ready", result
            handle = session._units[result.unit_id].handle
            loop = asyncio.get_running_loop()
            probe = asyncio.create_task(
                run(
                    ("/fixture/native-tl", "A", "90", "127.0.0.1", "100", "3"),
                    loop.time() + 6,
                    {**os.environ, "LD_LIBRARY_PATH": "/exact/lib"},
                )
            )
            try:
                deadline = loop.time() + 10
                while session.snapshot().units and loop.time() < deadline:
                    await asyncio.sleep(0.05)
                assert not session.snapshot().units and not journal.records, (
                    session.snapshot()
                )
                assert (
                    session.snapshot().last_failure.error_code
                    is ErrorCode.ECHO_INCOMPLETE
                )
                assert b"TRANSIENT_LOCAL" in handle.child.stdout, bytes(
                    handle.child.stdout
                )[-2000:]
                await probe
                print(
                    "REAL TRANSIENT_LOCAL WRITER: reclaim violation withdrawn, risk records 0",
                    flush=True,
                )
            finally:
                await asyncio.gather(probe, return_exceptions=True)
                assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


if __name__ == "__main__":
    cases = {
        "--configuration": configuration_cases,
        "--restart": restart_cases,
        "--path-loss": path_loss_case,
        "--qos-loss": qos_loss_case,
        "--startup-cancel": startup_cancel_case,
        "--remote-entry": remote_entry_case,
    }
    if sys.argv[1:] == ["--bridge-auth"]:
        from integration_native import tty_test

        tty_test(bridge_auth_case, b"not-a-prompt", b"", b"BRIDGE-AUTH-HANDOFF-OK")
        print(
            "BRIDGE AUTH: actual TTY lease cancel, expiry, confirmation reuse and final release: PASS",
            flush=True,
        )
    elif sys.argv[1:] == ["--local-shell"]:
        from integration_native import tty_test

        tty_test(
            local_shell_case,
            b"NB-DDS-PROMPT>",
            b'test "$ROS_DOMAIN_ID" = 42 && test -f "$FASTRTPS_DEFAULT_PROFILES_FILE" && test -z "${ROS_STATIC_PEERS+x}" && printf "DDS-SHELL-%s\\n" OK; exit\n',
            b"DDS-SHELL-OK",
        )
        print(
            "DDS local native Shell, child-only environment and expiry: PASS",
            flush=True,
        )
    else:
        asyncio.run(cases[sys.argv[1]]() if len(sys.argv) == 2 else main())
