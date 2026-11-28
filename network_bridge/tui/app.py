"""Textual front end for the real Session; no native business owner in UI."""

import platform
import shlex
from dataclasses import replace
from ipaddress import IPv4Address
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult, SuspendNotSupported
from textual.containers import Horizontal, Vertical
from textual.suggester import SuggestFromList
from textual.widgets import Button, Input, Static

from network_bridge.config import load, save, validate, validate_dds
from network_bridge.files import TransferSpec
from network_bridge.internet import InternetSpec
from network_bridge.model import (
    Cleanup,
    Config,
    DdsIntent,
    Host,
    OperationError,
    Profile,
    Remote,
    TopicRule,
)
from network_bridge.network import addresses
from network_bridge.recovery import RiskJournal, atomic_private_write
from network_bridge.session import (
    Confirmation,
    DdsSpec,
    InternetRequest,
    LocalShellRequest,
    ManagedFileRequest,
    MappingSpec,
    NativeFileRequest,
    PreparedOperation,
    RemoteShellRequest,
    Session,
)
from network_bridge.ssh import external_shell_command, write_config
from network_bridge.tcp import ForwardSpec
from network_bridge.tui.commands import COMMANDS, complete, parse
from network_bridge.tui.screens import Confirm, Details, Form, Topics

FEATURES = (
    ("dds", "⇄  DDS"),
    ("mapping", "⇆  TCP"),
    ("internet", "🌍 Internet"),
    ("shell", "▸  Shell"),
    ("files", "📁 Files"),
)
TRANSPARENT = "Transparent TCP unavailable: native sudo/NAT qualification pending."


class BridgeApp(App):
    """Render actual snapshots and issue confirmed Session operations."""

    CSS_PATH = Path(__file__).with_name("app.tcss")
    BINDINGS = [
        ("ctrl+q", "safe_exit", "Exit"),
        ("ctrl+c", "cancel_operation", "Cancel"),
    ]

    def __init__(
        self,
        config_path: Path,
        runtime: Path,
        journal: RiskJournal,
        artifact_dir: Path,
        initial: str | None = None,
    ):
        super().__init__()
        self.config_path, self.runtime, self.journal = config_path, runtime, journal
        self.artifact_dir, self.initial = artifact_dir, initial
        self.session = Session(journal)
        self.config = (
            load(config_path)
            if config_path.exists() or config_path.is_symlink()
            else Config(1, ())
        )
        self.profile_name = None
        self.topic_selection = ()
        self.topic_generation = None
        self.request_id = None
        self.busy = False
        self.exit_cleanup = Cleanup.PENDING
        self.known_hosts = config_path.parent / "known_hosts"

    def compose(self) -> ComposeResult:
        with Vertical(id="workspace"):
            with Horizontal(id="header"):
                yield Static("Network Bridge", id="heading", markup=False)
                yield Button(
                    "🌐",
                    id="network-button",
                    classes="icon",
                    tooltip="Network configuration",
                )
            with Vertical(id="network") as panel:
                panel.border_title = "Network"
                with Horizontal(id="topology"):
                    yield Static("💻\nLocal", id="local", markup=False)
                    yield Static("", id="middle", markup=False)
                    yield Static("🤖\nRemote", id="remote", markup=False)
            with Vertical(id="bridge") as panel:
                panel.border_title = "Bridge"
                for key, label in FEATURES:
                    yield Button(label, id=f"feature-{key}", classes="feature")
            with Horizontal(id="bar"):
                yield Button(
                    "⚙", id="settings", classes="icon", tooltip="Settings / help"
                )
                yield Input(
                    placeholder="/help",
                    id="command",
                    suggester=SuggestFromList(list(COMMANDS)),
                )
                yield Button(
                    "🔌",
                    id="connect",
                    classes="icon",
                    tooltip="Select profile / disconnect",
                )

    async def on_mount(self) -> None:
        self.set_interval(0.5, self.refresh_snapshot)
        try:
            facts = await addresses()
            ips = [a.address for a in facts if a.up and a.address != "127.0.0.1"]
            self.query_one("#local", Static).update(
                "💻 Local\n" + ("\n".join(ips[:2]) or "No observed IPv4")
            )
        except OperationError:
            self.query_one("#local", Static).update("💻 Local\nAddress unknown")
        if self.initial:
            try:
                self.report(await self.select_profile(self.initial))
            except ValueError as exc:
                self.notify(str(exc), severity="error")
        self.refresh_snapshot()
        self.query_one("#command", Input).focus()

    def refresh_snapshot(self) -> None:
        snapshot = self.session.snapshot()
        profile = snapshot.profile
        pending = bool(snapshot.pending or self.journal.historical)
        self.query_one("#heading", Static).update(
            f"Network Bridge · {self.profile_name or 'No profile'}"
            + (" · CLEANUP PENDING" if pending else "")
        )
        self.query_one("#middle", Static).update(
            "···\n🖥 Bridge\n" + profile.bridge.host + "\n───"
            if profile and profile.bridge
            else "────────"
        )
        remotes = (
            ", ".join(name + ": " + remote.address for name, remote in profile.remotes)
            if profile
            else ""
        )
        self.query_one("#remote", Static).update(
            "🤖 Remote\n" + (remotes or "Not selected")
        )
        for kind, label in FEATURES:
            units = [u for u in snapshot.units if u.kind == kind]
            summary = (
                ", ".join(f"{u.state} {u.endpoint or ''}".strip() for u in units)
                or "Idle"
            )
            if kind == "dds" and units:
                summary += f" · {units[0].mode} · {len(units[0].topics)} topics" + (
                    " · discovery unknown" if units[0].discovery_incomplete else ""
                )
            if kind == "mapping":
                summary += " · Transparent unavailable"
            self.query_one(f"#feature-{kind}", Button).label = Text(
                f"{label:<16} {summary}  ›"
            )
        self.query_one("#connect", Button).label = (
            "🔌×" if snapshot.units or pending else "🔌"
        )

    def report(self, result) -> None:
        message = f"{result.state}: {result.error_code.value if result.error_code else ''} {result.message}".strip()
        if result.commit:
            message += (
                f" | Commit: {result.commit} · Verification: {result.verification}"
            )
        if result.cleanup is not Cleanup.CONFIRMED:
            message += " | CLEANUP PENDING"
        self.notify(
            message,
            severity="error"
            if result.error_code or result.cleanup is not Cleanup.CONFIRMED
            else "information",
            timeout=8,
        )
        self.refresh_snapshot()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "command":
            event.stop()
            event.input.value = ""
            self.dispatch(event.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        key = event.button.id
        commands = {
            "network-button": "/config save",
            "settings": "/help",
            "feature-dds": "/dds",
            "feature-mapping": "/tcp",
            "feature-internet": "/internet",
            "feature-shell": "/shell",
            "feature-files": "/files",
        }
        if key == "connect":
            self.dispatch(
                "/disconnect"
                if self.session.snapshot().units or self.session.snapshot().pending
                else "/connect"
            )
        elif key in commands:
            self.dispatch(commands[key])

    def dispatch(self, command: str) -> None:
        if self.busy:
            self.notify(
                "Operation in progress; Ctrl+C cancels the active request.",
                severity="warning",
            )
            return
        self.busy = True
        self.run_worker(self.execute(command), exit_on_error=False)

    async def form(self, title, fields, note=""):
        return await self.push_screen_wait(Form(title, tuple(fields), note))

    async def confirm(self, title, details):
        return await self.push_screen_wait(Confirm(title, details))

    async def details(self, title, details):
        await self.push_screen_wait(Details(title, details))

    async def select_profile(self, name):
        profile = dict(self.config.profiles).get(name)
        if profile is None:
            raise ValueError("Unknown profile: " + name)
        result = await self.session.select(profile)
        if not result.error_code:
            if self.profile_name != name:
                self.topic_selection = ()
            self.profile_name = name
        return result

    async def configure(self, args):
        action = args[0] if args else "list"
        if action == "list":
            await self.details(
                "Profiles",
                "\n".join(name for name, _ in self.config.profiles)
                or "No saved profiles. Use /config save.",
            )
        elif action == "load":
            await self.choose_profile(args[1:])
        elif action == "delete":
            name = (
                args[1]
                if len(args) == 2
                else (
                    await self.form("Delete profile", [("name", "Profile", "")]) or {}
                ).get("name")
            )
            if (
                name
                and name in dict(self.config.profiles)
                and await self.confirm(
                    "Delete profile",
                    f"Delete saved profile {name}? Active resources are unchanged.",
                )
            ):
                self.config = replace(
                    self.config,
                    profiles=tuple(
                        (n, p) for n, p in self.config.profiles if n != name
                    ),
                    last_profile=None
                    if self.config.last_profile == name
                    else self.config.last_profile,
                )
                save(self.config_path, self.config)
        elif action == "save":
            current = self.session.snapshot().profile
            name = args[1] if len(args) == 2 else self.profile_name or ""
            old = dict(self.config.profiles).get(name) or current
            bridge = old.bridge if old else None
            remote_lines = (
                "; ".join(
                    f"{n} {r.address} {r.ssh.user if r.ssh else '-'} {r.ssh.port if r.ssh else 22} {r.ssh.identity_file or '' if r.ssh else ''}".strip()
                    for n, r in old.remotes
                )
                if old
                else ""
            )
            f = await self.form(
                "Network configuration",
                [
                    ("name", "Profile name", name),
                    (
                        "topology",
                        "Topology: direct / bridged",
                        old.topology if old else "direct",
                    ),
                    ("bridge", "Bridge IPv4", bridge.host if bridge else ""),
                    ("user", "Bridge SSH user", bridge.user if bridge else ""),
                    ("port", "Bridge SSH port", str(bridge.port) if bridge else "22"),
                    (
                        "key",
                        "Bridge identity file (optional)",
                        bridge.identity_file or "" if bridge else "",
                    ),
                    (
                        "remotes",
                        "Remote entries: name IPv4 user port [identity]; separate by ; (user - = DDS only)",
                        remote_lines,
                    ),
                ],
            )
            if not f:
                return
            remotes = []
            for item in f["remotes"].split(";"):
                if not item.strip():
                    continue
                n, ip, user, port, *key = shlex.split(item)
                if len(key) > 1:
                    raise ValueError("Quote identity paths containing spaces.")
                ip = str(IPv4Address(ip))
                remotes.append(
                    (
                        n,
                        Remote(
                            ip,
                            None
                            if user == "-"
                            else Host(ip, user, int(port), key[0] if key else None),
                        ),
                    )
                )
            host = (
                Host(
                    str(IPv4Address(f["bridge"])),
                    f["user"],
                    int(f["port"]),
                    f["key"] or None,
                )
                if f["topology"] == "bridged"
                else None
            )
            profile = replace(
                old or Profile("direct", ()),
                topology=f["topology"],
                bridge=host,
                remotes=tuple(remotes),
            )
            configs = dict(self.config.profiles)
            configs[f["name"]] = profile
            candidate = validate(Config(1, tuple(configs.items()), f["name"]))
            if f["name"] in dict(self.config.profiles) and not await self.confirm(
                "Save profile", "Replace the saved profile?"
            ):
                return
            save(self.config_path, candidate)
            self.config = candidate
            self.report(await self.select_profile(f["name"]))
        else:
            raise ValueError("Use /config list|save|load|delete")

    async def choose_profile(self, args):
        name = (
            args[0]
            if args
            else (
                await self.form(
                    "Select profile",
                    [
                        (
                            "name",
                            "Profile: " + ", ".join(dict(self.config.profiles)),
                            self.config.last_profile or "",
                        )
                    ],
                )
                or {}
            ).get("name")
        )
        if name:
            self.report(await self.select_profile(name))

    def paths(self, target):
        profile = self.session.snapshot().profile
        if profile is None:
            raise ValueError("Select a profile first.")
        if not self.known_hosts.exists() and not self.known_hosts.is_symlink():
            atomic_private_write(self.known_hosts, b"")

        def path_for(name, host, ip):
            if host is None:
                raise ValueError("Target has no SSH endpoint.")
            # Use stable configuration paths for same-Session continuation.
            import hashlib

            token = hashlib.sha256(repr((name, host, ip)).encode()).hexdigest()[:16]
            return write_config(
                self.runtime / (token + ".conf"),
                "nb-" + token,
                host,
                ip,
                self.known_hosts,
            )

        bridge = (
            path_for("bridge", profile.bridge, profile.bridge.host)
            if profile.bridge
            else None
        )
        if target == "bridge" and bridge:
            return bridge, None
        remote = dict(profile.remotes).get(target)
        if remote is None:
            raise ValueError("Unknown SSH target.")
        return path_for(target, remote.ssh, remote.address), bridge

    def target_field(self):
        profile = self.session.snapshot().profile
        if profile is None:
            raise ValueError("Select a profile first.")
        names = (["bridge"] if profile.bridge else []) + [
            n for n, r in profile.remotes if r.ssh
        ]
        return (
            "target",
            "SSH target: " + ", ".join(names),
            names[0] if len(names) == 1 else "",
        )

    async def native(self, operation):
        # Textual 8.2.8 resumes only if the suspend context exits normally.
        # Preserve exceptions, including cancellation, until terminal restoration.
        error = None
        result = None
        try:
            with self.suspend():
                try:
                    result = await operation()
                except BaseException as exc:
                    error = exc
        except SuspendNotSupported as exc:
            raise ValueError(
                "A native terminal is required for this operation."
            ) from exc
        if error is not None:
            raise error
        return result

    async def operate(self, spec, tty=False):
        # Native authentication and shell use the real foreground TTY, not a simulated prompt.
        if self.journal.historical:
            raise ValueError("Historical cleanup pending: no new access may start.")
        if (
            tty
            and getattr(spec, "interactive_auth", False)
            and (getattr(spec, "entry", None) is not None or isinstance(spec, DdsSpec))
        ):
            prepared = await self.native(lambda: self.session.prepare(spec))
        else:
            prepared = await self.session.prepare(spec)
        if not isinstance(prepared, PreparedOperation):
            self.report(prepared)
            return
        self.request_id = prepared.request_id
        try:
            ordinary = (
                isinstance(
                    spec, (LocalShellRequest, NativeFileRequest, RemoteShellRequest)
                )
                and not getattr(spec, "trust", False)
                and not getattr(spec, "internet_unit", None)
            )
            if not ordinary and not await self.confirm(
                "Confirm effective scope",
                "\n".join(
                    f"{name}: {value}"
                    for name, value in vars(prepared.scope.spec).items()
                )
                + "\n\nObserved facts:\n"
                + "\n".join(prepared.scope.facts),
            ):
                self.report(await self.session.cancel(prepared.request_id))
                return
            confirmation = Confirmation(
                prepared.request_id, prepared.session_id, prepared.scope
            )
            if tty:
                result = await self.native(
                    lambda: self.session.start(prepared.request_id, confirmation)
                )
            else:
                result = await self.session.start(prepared.request_id, confirmation)
            self.report(result)
            return result
        finally:
            await self.session.cancel(prepared.request_id)
            self.request_id = None

    async def stop_kind(self, kind, uid=None):
        units = [u for u in self.session.snapshot().units if u.kind == kind]
        if uid:
            units = [u for u in units if u.unit_id == uid]
        if not units:
            self.notify("No matching live unit.")
            return
        if await self.confirm(
            "Stop", "\n".join(u.unit_id + " " + (u.endpoint or u.kind) for u in units)
        ):
            for unit in units:
                self.report(await self.session.stop(unit.unit_id))

    async def dds(self, args):
        action = (
            args[0]
            if args
            else (
                await self.form(
                    "DDS Access",
                    [("action", "preview / start / stop / topics / env", "preview")],
                )
                or {}
            ).get("action")
        )
        if not action:
            return
        units = [u for u in self.session.snapshot().units if u.kind == "dds"]
        if action == "stop":
            await self.stop_kind("dds")
            return
        if action == "topics":
            if not units:
                raise ValueError("Start Preview or Access first.")
            selected = await self.push_screen_wait(Topics(units[0]))
            if selected:
                self.topic_selection = selected
                self.topic_generation = units[0].unit_id
                self.notify("Exact rules selected. Use /dds start to confirm access.")
            return
        if action == "env":
            if not units:
                raise ValueError("No DDS Access.")
            f = await self.form(
                "ROS environment", [("ros", "humble / jazzy", "humble")]
            )
            if f:
                path = self.session.local_environment(units[0].unit_id, f["ros"])
                await self.details(
                    "Environment (valid only while Access is active)",
                    "source " + shlex.quote(str(path)),
                )
            return
        if action not in {"preview", "start"}:
            raise ValueError("Unknown DDS action.")
        profile = self.session.snapshot().profile
        if profile is None:
            raise ValueError("Select a profile first.")
        policy = units[0].dds_policy if units else profile.dds
        if (
            self.topic_selection
            and units
            and self.topic_generation == units[0].unit_id
            and action == "start"
        ):
            policy = replace(
                policy,
                filtering="allowlist",
                allowlist=tuple(TopicRule(*pair) for pair in self.topic_selection),
                blocklist=(),
                reclaim=False,
            )
        f = await self.form(
            "DDS " + action,
            [
                ("domain", "LAN Domain", str(policy.lan_domain) if policy else ""),
                ("lan", "LAN interface IPv4", policy.lan_interface if policy else ""),
                (
                    "loopback",
                    "Loopback Domain",
                    str(policy.loopback_domain) if policy else "42",
                ),
                (
                    "bwan",
                    "Bridge WAN IPv4 (Bridged)",
                    policy.bridge_wan_ip or "" if policy else "",
                ),
                (
                    "lwan",
                    "Local WAN IPv4 (Bridged)",
                    policy.local_wan_ip or "" if policy else "",
                ),
                ("arch", "Bridge architecture: amd64 / arm64", ""),
                (
                    "filter",
                    "Filtering: all / allowlist / blocklist",
                    policy.filtering if policy else "",
                ),
                (
                    "rules",
                    "Rules: raw topic [type]; separate by ;",
                    "; ".join(
                        r.name + (" " + r.type if r.type else "")
                        for r in (
                            (policy.allowlist or policy.blocklist) if policy else ()
                        )
                    ),
                ),
                ("trigger", "reader / any", policy.trigger if policy else "reader"),
                (
                    "reclaim",
                    "Enable reclaim only for confirmed stable VOLATILE exact rules? yes/no",
                    "no",
                ),
                (
                    "isolated",
                    "Confirmed isolated source and traffic budget? type yes",
                    "",
                ),
            ],
            "Preview has no cross-domain data path. Reader without reclaim may continue traffic after the last reader exits. Any may forward continuously.",
        )
        if not f:
            return
        if f["isolated"] != "yes":
            raise ValueError("Isolation and traffic budget must be confirmed.")
        rules = tuple(
            TopicRule(*shlex.split(r)) for r in f["rules"].split(";") if r.strip()
        )
        mode = f["filter"] or ("all" if action == "preview" else "")
        policy = replace(
            policy or DdsIntent(int(f["domain"]), f["lan"]),
            lan_domain=int(f["domain"]),
            lan_interface=f["lan"],
            loopback_domain=int(f["loopback"]),
            bridge_wan_ip=f["bwan"] or None,
            local_wan_ip=f["lwan"] or None,
            filtering=mode,
            allowlist=rules if mode == "allowlist" else (),
            blocklist=rules if mode == "blocklist" else (),
            trigger=f["trigger"],
            reclaim=False if action == "preview" else f["reclaim"] == "yes",
        )
        validate_dds(policy)
        arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
        if arch is None:
            raise ValueError("Unsupported Local architecture.")

        def artifact(a):
            return self.artifact_dir / f"ddsrouter-2.3.0-humble-{a}.AppImage"

        bridge = self.paths("bridge")[0] if profile.bridge else None
        if bridge and f["arch"] not in {"amd64", "arm64"}:
            raise ValueError("Select the actual Bridge architecture.")
        result = await self.operate(
            DdsSpec(
                policy,
                artifact(arch),
                self.runtime,
                action == "preview",
                True,
                True,
                bridge,
                artifact(f["arch"]) if bridge else None,
                stable_volatile=policy.reclaim,
                interactive_auth=bool(bridge),
            ),
            tty=bool(bridge),
        )
        if (
            result
            and result.state == "Ready"
            and action == "start"
            and self.profile_name
            and await self.confirm(
                "Save DDS rules", "Save confirmed DDS intent for the next session?"
            )
        ):
            profiles = dict(self.config.profiles)
            profiles[self.profile_name] = replace(
                profiles[self.profile_name], dds=policy
            )
            candidate = validate(Config(1, tuple(profiles.items()), self.profile_name))
            save(self.config_path, candidate)
            self.config = candidate
            self.topic_selection = ()

    async def tcp(self, args):
        action = (
            args[0]
            if args
            else (
                await self.form(
                    "TCP Access",
                    [("action", "add / remove / list", "add")],
                    TRANSPARENT,
                )
                or {}
            ).get("action")
        )
        if action == "start":
            await self.details("Unavailable", TRANSPARENT)
        elif action == "list":
            await self.status()
        elif action in {"remove", "stop"}:
            if len(args) < 2:
                await self.details(
                    "Mapping IDs",
                    "\n".join(
                        u.unit_id + " " + (u.endpoint or "")
                        for u in self.session.snapshot().units
                        if u.kind == "mapping"
                    )
                    + "\nUse /tcp remove ID.",
                )
            else:
                await self.stop_kind("mapping", args[1])
        elif action == "add":
            f = await self.form(
                "TCP mapping",
                [
                    self.target_field(),
                    ("direction", "local / reverse", "local"),
                    ("listen", "Listen port", ""),
                    ("dest", "Destination IPv4", "127.0.0.1"),
                    ("port", "Destination port", ""),
                    ("auth", "Interactive native authentication? yes/no", "no"),
                    (
                        "reverse",
                        "For reverse: confirmed remote loopback policy? yes",
                        "",
                    ),
                ],
            )
            if f:
                path, entry = self.paths(f["target"])
                await self.operate(
                    MappingSpec(
                        path,
                        ForwardSpec(
                            f["direction"],
                            int(f["listen"]),
                            f["dest"],
                            int(f["port"]),
                            f["reverse"] == "yes",
                        ),
                        f["target"],
                        f["auth"] == "yes",
                        entry,
                    ),
                    tty=f["auth"] == "yes",
                )

    async def internet(self, args):
        action = (
            args[0]
            if args
            else (
                await self.form("Internet", [("action", "start / stop / uri", "start")])
                or {}
            ).get("action")
        )
        if action == "stop":
            await self.stop_kind("internet")
        elif action == "uri":
            await self.details(
                "Proxy URI",
                "\n".join(
                    u.endpoint or "Unknown"
                    for u in self.session.snapshot().units
                    if u.kind == "internet"
                )
                or "Not active",
            )
        elif action == "start":
            f = await self.form(
                "Internet access",
                [
                    self.target_field(),
                    ("mode", "direct / proxy", "direct"),
                    ("host", "Local proxy IPv4", "127.0.0.1"),
                    ("port", "Local proxy port", ""),
                    ("reverse", "Remote loopback port", ""),
                    ("policy", "Confirmed reverse loopback policy and scope? yes", ""),
                    ("auth", "Interactive native authentication? yes/no", "no"),
                ],
            )
            if f:
                path, entry = self.paths(f["target"])
                await self.operate(
                    InternetRequest(
                        path,
                        InternetSpec(
                            f["mode"],
                            int(f["port"]),
                            int(f["reverse"]),
                            f["host"],
                            f["policy"] == "yes",
                            f["policy"] == "yes",
                        ),
                        f["target"],
                        f["auth"] == "yes",
                        entry,
                    ),
                    tty=f["auth"] == "yes",
                )

    async def shell_files(self, command, args):
        if command == "/shell" and args and args[0] == "external":
            f = await self.form("Independent external SSH", [self.target_field()])
            if f:
                path, entry = self.paths(f["target"])
                await self.details(
                    "Independent native SSH command",
                    external_shell_command(path, entry),
                )
            return
        if command == "/shell" and args and args[0] == "local":
            f = await self.form(
                "Local shell",
                [
                    ("shell", "Absolute shell", "/bin/bash"),
                    ("dds", "DDS Unit ID (optional)", ""),
                    ("ros", "humble / jazzy", "humble"),
                ],
            )
            if f:
                await self.operate(
                    LocalShellRequest(Path(f["shell"]), f["dds"] or None, f["ros"]),
                    tty=True,
                )
            return
        fields = [
            self.target_field(),
            (
                "trust",
                "First use: verify host fingerprint in native prompt? yes/no",
                "no",
            ),
        ]
        if command == "/files":
            fields.append(("rate", "Rate kbit/s", "4096"))
        else:
            fields.append(("proxy", "Active Internet Unit ID (optional)", ""))
        if args:
            fields[0] = (fields[0][0], fields[0][1], args[0])
        f = await self.form("Native " + command[1:], fields)
        if f:
            path, entry = self.paths(f["target"])
            spec = (
                NativeFileRequest(
                    path,
                    f["target"],
                    int(f["rate"]),
                    f["trust"] == "yes",
                    bool(entry),
                    entry,
                )
                if command == "/files"
                else RemoteShellRequest(
                    path,
                    f["target"],
                    f["proxy"] or None,
                    f["trust"] == "yes",
                    bool(entry),
                    entry,
                )
            )
            await self.operate(spec, tty=True)

    async def transfer(self, direction):
        f = await self.form(
            "Managed " + direction,
            [
                self.target_field(),
                ("local", "Absolute local file", ""),
                ("remote", "Absolute remote file", ""),
                ("size", "Expected size bytes", ""),
                ("space", "Confirmed target free bytes", ""),
                ("rate", "Rate kbit/s", "4096"),
                ("auth", "Interactive native authentication? yes/no", "no"),
                ("stable", "Stable trusted source and destination? yes", ""),
                ("link", "Remote hardlink capability confirmed? yes (upload)", ""),
                ("overwrite", "Explicit local overwrite? yes (download)", "no"),
                (
                    "resume",
                    "Keep verified partial for same Session resume? yes/no",
                    "no",
                ),
            ],
        )
        if f:
            path, entry = self.paths(f["target"])
            spec = TransferSpec(
                Path(f["local"]),
                f["remote"],
                int(f["rate"]),
                int(f["size"]),
                int(f["space"]),
                f["stable"] == "yes",
                overwrite=f["overwrite"] == "yes",
                hardlink_confirmed=f["link"] == "yes",
                resume=f["resume"] == "yes",
            )
            await self.operate(
                ManagedFileRequest(
                    path, f["target"], direction, spec, f["auth"] == "yes", entry
                ),
                tty=f["auth"] == "yes",
            )

    async def status(self):
        s = self.session.snapshot()
        lines = [f"Session: {s.state}", TRANSPARENT]
        lines.extend(
            f"{u.kind} {u.mode or ''} {u.target or ''}: {u.state} | {u.endpoint or ''} | {u.unit_id}"
            for u in s.units
        )
        lines.extend(
            f"CLEANUP {p.cleanup.value}: {p.message} {p.retained_artifacts}"
            for p in s.pending
        )
        if s.last_failure:
            lines.append(f"Last failure: {s.last_failure.message}")
        if self.journal.historical:
            lines.append(f"Historical unresolved risk journal: {self.journal.path}")
        await self.details("Actual status", "\n".join(lines))

    async def execute(self, command):
        try:
            args = parse(command)
            cmd, rest = args[0], args[1:]
            if cmd == "/connect":
                await self.choose_profile(rest)
            elif cmd == "/config":
                await self.configure(rest)
            elif cmd == "/dds":
                await self.dds(rest)
            elif cmd == "/tcp":
                await self.tcp(rest)
            elif cmd == "/internet":
                await self.internet(rest)
            elif cmd in {"/shell", "/files"}:
                await self.shell_files(cmd, rest)
            elif cmd in {"/upload", "/download"}:
                await self.transfer(cmd[1:])
            elif cmd == "/status":
                await self.status()
            elif cmd == "/help":
                await self.details(
                    "Commands",
                    "\n".join(f"{k:14} {v}" for k, v in COMMANDS.items())
                    + "\n\n"
                    + TRANSPARENT,
                )
            elif cmd in {"/disconnect", "/exit"}:
                if await self.confirm(
                    "Disconnect" if cmd == "/disconnect" else "Exit",
                    "Stop all owned resources. Previously issued DDS environments become invalid.",
                ):
                    result = await self.session.disconnect()
                    self.report(result)
                    if (
                        cmd == "/exit"
                        and result.cleanup is Cleanup.CONFIRMED
                        and not self.journal.historical
                    ):
                        self.exit_cleanup = Cleanup.CONFIRMED
                        self.exit()
                    elif (
                        cmd == "/exit"
                        and self.journal.historical
                        and not self.session.snapshot().units
                        and await self.confirm(
                            "Unresolved recovery",
                            "Exit without resolving historical risk? Evidence is retained.",
                        )
                    ):
                        self.exit()
        except (OperationError, ValueError, TypeError, OSError) as exc:
            self.notify(str(exc), severity="error", timeout=8)
        finally:
            self.busy = False
            self.refresh_snapshot()

    def action_safe_exit(self) -> None:
        self.dispatch("/exit")

    def action_cancel_operation(self) -> None:
        if self.request_id:
            self.run_worker(self.session.cancel(self.request_id), exit_on_error=False)
        else:
            self.notify("No active request. Ctrl+Q exits.")

    def on_key(self, event) -> None:
        field = self.query_one("#command", Input)
        if event.key == "tab" and field.has_focus:
            value = complete(field.value)
            if value:
                field.value = value
                field.cursor_position = len(value)
                event.prevent_default()
                event.stop()
