"""Textual application shell for the Argus dashboard."""

from __future__ import annotations

from textual.app import App

from argus.config import Settings
from argus.storage.repository import Repository
from argus.terminal.dashboard import DashboardScreen

CSS = """
#statusbar { height: 1; padding: 0 1; background: $boost; color: $text; }
#traffic { height: 45%; }
#detail { height: 1fr; }
RequestPane, ResponsePane { width: 1fr; border: round $primary; }
.pane-title { text-style: bold; padding: 0 1; }
TextArea { height: 1fr; }

PromptModal, ConfirmModal { align: center middle; }
#dialog { width: 80; height: auto; border: thick $accent; background: $surface; padding: 1 2; }
.dialog-title { text-style: bold; padding-bottom: 1; }
.dialog-hint { color: $text-muted; padding-top: 1; }
.dialog-buttons { height: auto; padding-top: 1; align-horizontal: center; }
.dialog-buttons Button { margin: 0 2; }
"""


class ArgusApp(App):
    TITLE = "Argus"
    SUB_TITLE = "live traffic"
    CSS = CSS

    def __init__(self, repo: Repository, project_id: int | None = None, cfg: Settings | None = None) -> None:
        super().__init__()
        self.repo = repo
        self.project_id = project_id or repo.active_project_id()
        self.cfg = cfg

    def on_mount(self) -> None:
        self.push_screen(DashboardScreen(self.repo, self.project_id, self.cfg))
