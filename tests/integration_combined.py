"""Restricted integration gate: actual backends, no transparent NAT."""

import asyncio
import os
from pathlib import Path

from integration_native import http, request, start

from network_bridge.files import TransferSpec
from network_bridge.internet import InternetSpec
from network_bridge.model import Cleanup, DdsIntent, Host, Profile, Remote, TopicRule
from network_bridge.process import run
from network_bridge.recovery import InstanceLock, RiskJournal
from network_bridge.session import (
    Confirmation,
    DdsSpec,
    InternetRequest,
    ManagedFileRequest,
    MappingSpec,
    PreparedOperation,
    Session,
)
from network_bridge.ssh import write_config
from network_bridge.tcp import ForwardSpec


async def main():
    work = Path(os.environ["WORK"])
    host = Host("127.0.0.1", "root", 2222, str(work / "key"))
    path = write_config(
        work / "combined.conf", "nb-combined", host, "127.0.0.1", work / "known_hosts"
    )
    artifact = Path("/router/ddsrouter-2.3.0-humble-amd64.AppImage")
    policy = DdsIntent(
        90,
        "127.0.0.1",
        filtering="allowlist",
        allowlist=(
            TopicRule("rt/nb_lab/low_state", "h10_w::msg::dds_::LowState_"),
            TopicRule("rt/nb_lab/low_cmd", "h10_w::msg::dds_::LowCmd_"),
        ),
    )
    server = await asyncio.start_server(http, "127.0.0.1", 19000)
    with InstanceLock(work / "state"):
        journal = RiskJournal(work / "state")
        session = Session(journal)
        await session.select(
            Profile("direct", (("robot", Remote("127.0.0.1", host)),), dds=policy)
        )
        try:
            dds = await start(
                session, DdsSpec(policy, artifact, work, False, True, True)
            )
            mapping = await start(
                session,
                MappingSpec(
                    path, ForwardSpec("local", 19001, "127.0.0.1", 19000), "robot"
                ),
            )
            internet = await start(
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
            assert {u.kind for u in session.snapshot().units} == {
                "dds",
                "mapping",
                "internet",
            }
            await request(19004)
            reader, writer = await asyncio.open_connection("127.0.0.1", 19001)
            writer.write(b"GET / HTTP/1.0\r\n\r\n")
            await writer.drain()
            assert b"NB-OK!" in await asyncio.wait_for(reader.read(), 4)
            writer.close()
            await writer.wait_closed()
            loop = asyncio.get_running_loop()
            env = {**os.environ, "LD_LIBRARY_PATH": "/exact/lib"}
            a = asyncio.create_task(
                run(
                    ("/probe/native", "A", "90", "127.0.0.1", "100", "4"),
                    loop.time() + 8,
                    env,
                )
            )
            b = asyncio.create_task(
                run(
                    ("/probe/native", "B", "42", "127.0.0.1", "100", "4"),
                    loop.time() + 8,
                    env,
                )
            )
            source = work / "combined-source"
            source.write_bytes(b"real combined session")
            target = work / "combined-target"
            spec = ManagedFileRequest(
                path,
                "robot",
                "upload",
                TransferSpec(
                    source,
                    str(target),
                    4096,
                    source.stat().st_size,
                    100000,
                    True,
                    hardlink_confirmed=True,
                    same_object_confirmed=True,
                ),
            )
            prepared = await session.prepare(spec)
            assert isinstance(prepared, PreparedOperation), prepared
            result = await session.start(
                prepared.request_id,
                Confirmation(prepared.request_id, prepared.session_id, prepared.scope),
            )
            assert result.commit == "committed" and result.verification == "verified", (
                result
            )
            assert target.read_bytes() == source.read_bytes()
            bad = await session.prepare(
                MappingSpec(
                    path, ForwardSpec("local", 19001, "127.0.0.1", 19000), "robot"
                )
            )
            assert isinstance(bad, PreparedOperation), bad
            failure = await session.start(
                bad.request_id, Confirmation(bad.request_id, bad.session_id, bad.scope)
            )
            assert (
                failure.error_code is not None and failure.cleanup is Cleanup.CONFIRMED
            ), failure
            assert {u.unit_id for u in session.snapshot().units} == {
                dds,
                mapping,
                internet,
            }
            assert (await session.stop(mapping)).cleanup is Cleanup.CONFIRMED
            await request(19004)
            for result in await asyncio.gather(a, b):
                print(result.stdout.decode().splitlines()[-1], flush=True)
                assert result.returncode == 0 and b"bad=0 dup=0" in result.stdout, (
                    result
                )
            assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED
            assert not journal.records and not session.snapshot().units
            print(
                "Restricted gate: DDS + TCP mapping + HTTP proxy + SFTP, failed mapping isolated, cleanup verified",
                flush=True,
            )
        finally:
            server.close()
            await server.wait_closed()
            assert (await session.disconnect()).cleanup is Cleanup.CONFIRMED


if __name__ == "__main__":
    asyncio.run(main())
