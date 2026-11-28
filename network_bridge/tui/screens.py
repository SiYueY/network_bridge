"""Small keyboard-accessible forms and explicit confirmation dialogs."""

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, SelectionList, Static


class Form(ModalScreen[dict[str, str] | None]):
    """Collect only fields required by the current operation."""

    BINDINGS = [("escape", "dismiss(None)", "Cancel")]

    def __init__(
        self, title: str, fields: tuple[tuple[str, str, str], ...], note: str = ""
    ):
        super().__init__()
        self.heading, self.fields, self.note = title, fields, note

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog"):
            yield Label(self.heading, classes="dialog-title")
            if self.note:
                yield Static(self.note, markup=False)
            for index, (_, label, value) in enumerate(self.fields):
                yield Label(label, markup=False)
                yield Input(value, id=f"field-{index}")
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Continue", id="accept", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if self.app.screen is not self:
            return
        if event.button.id == "cancel":
            self.dismiss(None)
        elif event.button.id == "accept":
            self.submit()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        if self.app.screen is self:
            self.submit()

    def submit(self) -> None:
        self.dismiss(
            {
                key: self.query_one(f"#field-{i}", Input).value.strip()
                for i, (key, _, _) in enumerate(self.fields)
            }
        )


class Confirm(ModalScreen[bool]):
    BINDINGS = [("escape", "dismiss(False)", "Cancel")]

    def __init__(self, heading: str, details: str):
        super().__init__()
        self.heading, self.details = heading, details

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog"):
            yield Label(self.heading, classes="dialog-title")
            yield Static(self.details, markup=False)
            with Horizontal(classes="actions"):
                yield Button("Cancel", id="cancel")
                yield Button("Confirm", id="accept", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if self.app.screen is not self:
            return
        self.dismiss(event.button.id == "accept")


class Details(ModalScreen[None]):
    BINDINGS = [("escape", "dismiss(None)", "Close")]

    def __init__(self, heading: str, details: str):
        super().__init__()
        self.heading, self.details = heading, details

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog"):
            yield Label(self.heading, classes="dialog-title")
            yield Static(self.details, markup=False)
            yield Button("Close", id="close")

    def on_button_pressed(self) -> None:
        self.dismiss(None)


class Topics(ModalScreen[tuple[tuple[str, str], ...] | None]):
    """Select exact observed name/type pairs; never infer endpoint identity from names."""

    BINDINGS = [("escape", "dismiss(None)", "Close")]

    def __init__(self, unit):
        super().__init__()
        self.unit = unit
        self.chosen = set()
        self.events = {}
        for event in unit.discovery:
            self.events.setdefault((event.name, event.type), []).append(event)

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="dialog"):
            yield Label("Observed LAN topics")
            yield Static(
                "Discovery incomplete; observations may be missing."
                if self.unit.discovery_incomplete
                else "LAN observations, not a source-IP guarantee.",
                markup=False,
            )
            yield Input(placeholder="Filter raw topic / type", id="topic-search")
            yield SelectionList(id="topics-list")
            with Horizontal(classes="actions"):
                yield Button("Close", id="cancel")
                yield Button("Use selected", id="accept", variant="primary")

    def on_mount(self) -> None:
        self.filter("")

    def filter(self, search: str) -> None:
        items = self.query_one(SelectionList)
        items.clear_options()
        for index, pair in enumerate(self.unit.topics):
            if search.casefold() not in " ".join(pair).casefold():
                continue
            events = self.events.get(pair, ())
            readers = sum(e.kind == "reader" for e in events)
            writers = sum(e.kind == "writer" for e in events)
            qos = sorted(
                {
                    f"{k}={v}({level})"
                    for e in events
                    for k, v, level in e.qos
                    if k in {"reliability", "durability"}
                }
            )

            items.add_option(
                (
                    Text(
                        f"{pair[0]} | {pair[1]} | R:{readers} W:{writers} | LAN | {' '.join(qos)}"
                    ),
                    index,
                    index in self.chosen,
                )
            )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "topic-search":
            self.filter(event.value)

    def on_selection_list_selection_toggled(
        self, event: SelectionList.SelectionToggled
    ) -> None:
        value = event.selection.value
        if value in self.chosen:
            self.chosen.remove(value)
        else:
            self.chosen.add(value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if self.app.screen is not self:
            return
        if event.button.id == "accept":
            if not self.chosen:
                self.notify("Select at least one topic.", severity="warning")
                return
            self.dismiss(tuple(self.unit.topics[i] for i in sorted(self.chosen)))
        else:
            self.dismiss(None)
