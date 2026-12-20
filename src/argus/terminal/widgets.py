"""Formatting helpers shared by the CLI and the Textual dashboard."""

from __future__ import annotations

import json

from argus.analyzer.secrets import redact_text
from argus.proxy.models import is_texty

METHOD_STYLES = {
    "GET": "green", "POST": "yellow", "PUT": "blue", "PATCH": "cyan",
    "DELETE": "red", "OPTIONS": "grey62", "HEAD": "grey62",
}


def method_style(method: str) -> str:
    return METHOD_STYLES.get(method.upper(), "white")


def status_style(code: int | None) -> str:
    if code is None:
        return "bold red"
    if code < 200:
        return "cyan"
    if code < 300:
        return "green"
    if code < 400:
        return "yellow"
    if code < 500:
        return "red"
    return "bold magenta"


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def human_duration(ms: float | None) -> str:
    if ms is None:
        return "-"
    return f"{ms:.0f} ms" if ms < 1000 else f"{ms / 1000:.2f} s"


def format_body(body: bytes, content_type: str, size: int, truncated: bool, max_chars: int = 20_000,
                redact: bool = False) -> str:
    """Render a body for display: pretty JSON, plain text, or a binary summary.

    With redact=True any detected secrets (tokens, keys, ...) are masked."""
    if not body:
        if truncated:
            return f"<body not stored: {human_size(size)} streamed through the proxy>"
        return "<empty body>"
    text = None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        if is_texty(content_type):
            text = body.decode("utf-8", errors="replace")
    if text is None:
        head = body[:64].hex(" ")
        return f"<binary body, {human_size(size)}; first bytes: {head}>"
    if "json" in content_type.lower() or text.lstrip()[:1] in "{[":
        try:
            text = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
        except ValueError:
            pass
    if len(body) < size and not truncated:
        text += f"\n… [showing first {human_size(len(body))} of {human_size(size)}]"
    if redact:
        text = redact_text(text)
    if len(text) > max_chars:
        text = text[:max_chars] + f"\n… [{len(text) - max_chars} more characters not shown]"
    return text


# ------------------------------------------------------------ Textual modals

from textual.app import ComposeResult  # noqa: E402
from textual.binding import Binding  # noqa: E402
from textual.containers import Horizontal, Vertical  # noqa: E402
from textual.screen import ModalScreen  # noqa: E402
from textual.widgets import Button, Input, Label  # noqa: E402


class PromptModal(ModalScreen):
    """Single-line text prompt. Dismisses with the entered string, or None on Escape."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, title: str, hint: str = "", initial: str = "") -> None:
        super().__init__()
        self._title, self._hint, self._initial = title, hint, initial

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label(self._title, classes="dialog-title")
            if self._hint:
                yield Label(self._hint, classes="dialog-hint")
            yield Input(value=self._initial, id="prompt-input")
            yield Label("Enter = apply   Esc = cancel", classes="dialog-hint")

    def on_mount(self) -> None:
        self.query_one(Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.dismiss(event.value)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ConfirmModal(ModalScreen):
    """Yes/No confirmation. Dismisses with True/False."""

    BINDINGS = [
        Binding("y", "yes", "Yes"),
        Binding("n,escape", "no", "No"),
    ]

    def __init__(self, question: str) -> None:
        super().__init__()
        self._question = question

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label(self._question, classes="dialog-title")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Yes (y)", id="yes", variant="error")
                yield Button("No (n)", id="no", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")

    def action_yes(self) -> None:
        self.dismiss(True)

    def action_no(self) -> None:
        self.dismiss(False)
