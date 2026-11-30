"""Opt-in real Textual workflow in the isolated native lab."""

import asyncio
import os
from pathlib import Path

from integration_native import http, request
from textual.widgets import Button, Checkbox, Input, Select, SelectionList

from network_bridge.config import save
from network_bridge.model import Config, DdsIntent, Host, Profile, Remote
from network_bridge.process import run
from network_bridge.recovery import InstanceLock, RiskJournal
from network_bridge.tui.app import BridgeApp


async def main():
    work = Path(os.environ["WORK"])
    host = Host("127.0.0.1", "root", 2222, str(work / "key"))
    profile = Profile(
        "direct",
        (("robot", Remote("127.0.0.1", host)),),
        dds=DdsIntent(90, "127.0.0.1"),
    )
    save(work / "profiles.json", Config(1, (("lab", profile),), "lab"))
    with InstanceLock(work / "state"):
        journal = RiskJournal(work / "state")
        app = BridgeApp(work / "profiles.json", work, journal, Path("/router"), "lab")
        server = await asyncio.start_server(http, "127.0.0.1", 19000)
        async with app.run_test(size=(80, 24)) as pilot:

            async def wait(predicate, timeout=15):
                end = asyncio.get_running_loop().time() + timeout
                while not predicate():
                    if asyncio.get_running_loop().time() >= end:
                        raise AssertionError(
                            (
                                type(app.screen).__name__,
                                app.busy,
                                app.session.snapshot(),
                            )
                        )
                    await pilot.pause(0.05)

            async def command(text):
                field = app.query_one("#command", Input)
                field.focus()
                field.value = text
                await pilot.press("enter")

            async def form(values):
                await wait(
                    lambda: (
                        type(app.screen).__name__ == "Form"
                        and bool(app.screen.query("#accept"))
                    )
                )
                for index, (key, _, _) in enumerate(app.screen.fields):
                    if key in values:
                        widget = app.screen.query_one(f"#field-{index}")
                        if isinstance(widget, Checkbox):
                            widget.value = values[key] == "yes"
                        elif isinstance(widget, (Select, Input)):
                            widget.value = values[key]
                        else:
                            raise AssertionError(f"Unexpected control: {key}")
                app.screen.query_one("#accept", Button).press()

            async def confirm(accept=True):
                await wait(
                    lambda: (
                        type(app.screen).__name__ == "Confirm"
                        and bool(app.screen.query("#accept"))
                    )
                )
                previous = app.screen
                previous.query_one("#accept" if accept else "#cancel", Button).press()
                await wait(lambda: app.screen is not previous)

            async def idle():
                await wait(lambda: not app.busy)

            async def units(kind):
                return [u for u in app.session.snapshot().units if u.kind == kind]

            try:
                await command("/dds preview")
                await form({"isolated": "yes"})
                await confirm(False)
                await idle()
                assert not app.session.snapshot().units and not journal.records
                await command("/dds preview")
                await form({"isolated": "yes"})
                await confirm()
                await idle()
                assert (await units("dds"))[0].mode == "preview"
                loop = asyncio.get_running_loop()
                probe = asyncio.create_task(
                    run(
                        ("/probe/native", "A", "90", "127.0.0.1", "100", "4"),
                        loop.time() + 8,
                        {**os.environ, "LD_LIBRARY_PATH": "/exact/lib"},
                    )
                )
                try:
                    await wait(lambda: bool(app.session.snapshot().units[0].topics))
                    await command("/dds topics")
                    await wait(
                        lambda: (
                            type(app.screen).__name__ == "Topics"
                            and bool(app.screen.query("#topics-list"))
                        )
                    )
                    await pilot.pause()
                    search = app.screen.query_one("#topic-search", Input)
                    search.value = "low_state"
                    await pilot.pause()
                    selections = app.screen.query_one("#topics-list", SelectionList)
                    assert selections.option_count == 1
                    selections.focus()
                    selections.highlighted = 0
                    await pilot.press("space")
                    await pilot.pause()
                    app.screen.query_one("#accept", Button).press()
                    await idle()
                    assert app.topic_selection == (
                        ("rt/nb_lab/low_state", "h10_w::msg::dds_::LowState_"),
                    ), app.topic_selection
                finally:
                    await probe
                await command("/dds start")
                await form({"isolated": "yes"})
                await confirm()
                await wait(
                    lambda: (
                        type(app.screen).__name__ == "Confirm"
                        and bool(app.screen.query("#accept"))
                    )
                )
                await confirm(False)  # Save rule prompt only.
                await idle()
                assert (await units("dds"))[0].mode == "access"
                assert (await units("dds"))[0].dds_policy.filtering == "allowlist"
                await command("/tcp add")
                await form({"target": "robot", "listen": "19001", "port": "19000"})
                await confirm()
                await idle()
                assert len(await units("mapping")) == 1
                await command("/internet start")
                await form(
                    {
                        "target": "robot",
                        "port": "19003",
                        "reverse_port": "19004",
                        "policy": "yes",
                    }
                )
                await confirm()
                await idle()
                assert len(await units("internet")) == 1
                await request(19004)
                reader, writer = await asyncio.open_connection("127.0.0.1", 19001)
                writer.write(b"GET / HTTP/1.0\r\n\r\n")
                await writer.drain()
                assert b"NB-OK!" in await asyncio.wait_for(reader.read(), 4)
                writer.close()
                await writer.wait_closed()
                source = work / "ui-source"
                source.write_bytes(b"real UI transfer")
                target = work / "ui-target"
                await command("/upload")
                await form(
                    {
                        "target": "robot",
                        "local": str(source),
                        "remote": str(target),
                        "size": str(source.stat().st_size),
                        "space": "1000000",
                        "stable": "yes",
                        "link": "yes",
                    }
                )
                await confirm()
                await idle()
                assert target.read_bytes() == source.read_bytes()
                assert len(app.session.snapshot().units) == 3
                await command("/tcp start")
                await wait(lambda: type(app.screen).__name__ == "Details")
                await pilot.press("escape")
                await idle()
                assert len(app.session.snapshot().units) == 3
                await command("/disconnect")
                await confirm()
                await idle()
                assert not app.session.snapshot().units and not journal.records
                await command("/exit")
                await confirm()
                print(
                    "TUI real Preview/cancel/Access, mapping, proxy, SFTP, unavailable guard and Disconnect: PASS",
                    flush=True,
                )
            finally:
                server.close()
                await server.wait_closed()
                await app.session.disconnect()


if __name__ == "__main__":
    asyncio.run(main())
