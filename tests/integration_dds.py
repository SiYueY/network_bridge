"""Opt-in real DDS integration, run only in an isolated lab container."""

import asyncio
import os
import shlex
import tempfile
from pathlib import Path

from network_bridge.model import DdsIntent, Host, TopicRule
from network_bridge.network import route_to
from network_bridge.process import run
from network_bridge.ssh import (
    build_argv,
    write_config,
)


async def main():
    from network_bridge.model import Profile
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
            for preview in (False, True):
                spec = DdsSpec(
                    policy, artifact, work, preview, True, True, path, artifact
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


if __name__ == "__main__":
    asyncio.run(main())
