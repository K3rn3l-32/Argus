"""
The live traffic dashboard screen.

Responsiveness: every database read runs in a worker thread
(`asyncio.to_thread`), so the UI loop never blocks on SQLite while the
proxy is writing new traffic.
"""

from __future__ import annotations

import asyncio

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Static

from argus.config import Settings
from argus.proxy.models import Transaction
from argus.search.filters import SearchFilters, parse_filter_expr
from argus.storage.repository import Repository, RequestSummary
from argus.terminal.request_view import RequestPane
from argus.terminal.response_view import ResponsePane
from argus.terminal.widgets import (
    ConfirmModal, PromptModal, human_duration, human_size, method_style, status_style,
)

POLL_SECONDS = 0.75
INITIAL_ROWS = 500
DETAIL_BODY_LIMIT = 200_000
FILTER_HINT = "key=value pairs: host= method= status= url= header= param= req= res= text=   (bare words = free text)"


class DashboardScreen(Screen):
    BINDINGS = [
        Binding("r,R", "show_request", "Request"),
        Binding("v,V", "show_response", "Response"),
        Binding("f,F", "filter", "Filter"),
        Binding("s,S", "search", "Search"),
        Binding("e,E", "export", "Export"),
        Binding("d,D", "delete", "Delete"),
        Binding("x,X", "toggle_reveal", "Reveal/Mask"),
        Binding("c,C", "clear_filters", "Clear filters"),
        Binding("q,Q", "quit_app", "Quit"),
    ]

    def __init__(self, repo: Repository, project_id: int, cfg: Settings | None = None) -> None:
        super().__init__()
        self.repo = repo
        self.project_id = project_id
        self.cfg = cfg
        self.filter_expr = ""
        self.search_text = ""
        self.reveal = False
        self.last_id = 0
        self.selected_id: int | None = None
        self.current_txn: Transaction | None = None
        self._busy = False
        self._detail_token = 0
        self._row_count = 0
        self._seen: set[int] = set()

    # ----------------------------------------------------------- layout

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static("", id="statusbar")
        yield DataTable(id="traffic", cursor_type="row", zebra_stripes=True)
        with Horizontal(id="detail"):
            yield RequestPane(id="request-pane")
            yield ResponsePane(id="response-pane")
        yield Footer()

    async def on_mount(self) -> None:
        table = self.query_one("#traffic", DataTable)
        table.add_column("ID", width=6, key="id")
        table.add_column("Method", width=8, key="method")
        table.add_column("Status", width=7, key="status")
        table.add_column("Host", width=28, key="host")
        table.add_column("Path", key="path")
        table.add_column("Time", width=9, key="time")
        table.add_column("Size", width=9, key="size")
        table.focus()
        await self.reload()
        self.set_interval(POLL_SECONDS, self.poll)

    # ---------------------------------------------------------- filters

    def effective_filters(self) -> SearchFilters | None:
        f = parse_filter_expr(self.filter_expr) if self.filter_expr.strip() else SearchFilters()
        if self.search_text.strip():
            f.text = self.search_text.strip()
        return None if f.is_empty() else f

    def _update_status(self, total: int | None = None) -> None:
        f = self.effective_filters()
        total = total if total is not None else self.repo.count_requests(self.project_id)
        self.query_one("#statusbar", Static).update(
            f" project #{self.project_id} | showing {self._row_count} of {total} | "
            f"filter: {f.describe() if f else 'none'} | secrets: {'REVEALED' if self.reveal else 'masked'}"
        )

    # ------------------------------------------------------- live table

    @staticmethod
    def _cells(r: RequestSummary) -> tuple:
        path = r.full_path if len(r.full_path) <= 70 else r.full_path[:67] + "..."
        return (
            Text(str(r.id)),
            Text(r.method, style=method_style(r.method)),
            Text(str(r.status) if r.status is not None else "ERR", style=status_style(r.status)),
            Text(r.host),
            Text(path + ("  [ws]" if r.is_websocket else "")),
            Text(human_duration(r.duration_ms)),
            Text(human_size(r.size)),
        )

    def _add_rows(self, rows: list[RequestSummary]) -> None:
        table = self.query_one("#traffic", DataTable)
        follow = table.row_count == 0 or table.cursor_row >= table.row_count - 1
        for r in rows:
            if r.id in self._seen:  # a poll can overlap a reload
                continue
            self._seen.add(r.id)
            table.add_row(*self._cells(r), key=str(r.id))
            self.last_id = max(self.last_id, r.id)
            self._row_count += 1
        if rows and follow:
            table.move_cursor(row=table.row_count - 1, animate=False)

    async def reload(self) -> None:
        """Rebuild the table from the database using the current filters."""
        table = self.query_one("#traffic", DataTable)
        table.clear()
        self.last_id = 0
        self._row_count = 0
        self._seen.clear()
        try:
            filters = self.effective_filters()
        except ValueError as e:
            self.app.notify(str(e), severity="error")
            return
        # ids must keep advancing even if the filter hides newer rows; read the
        # high-water mark first so nothing inserted meanwhile is missed.
        newest = await asyncio.to_thread(self.repo.list_summaries, None, self.project_id, 1)
        rows = await asyncio.to_thread(
            self.repo.list_summaries, filters, self.project_id, INITIAL_ROWS, 0, None, True
        )
        self._add_rows(list(reversed(rows)))
        if newest:
            self.last_id = max(self.last_id, newest[0].id)
        self._update_status()
        if table.row_count == 0:
            self.request_pane.show(None)
            self.response_pane.show(None)

    async def poll(self) -> None:
        if self._busy:
            return
        self._busy = True
        try:
            filters = self.effective_filters()
            rows = await asyncio.to_thread(
                self.repo.list_summaries, filters, self.project_id, 500, 0, self.last_id, False
            )
            if rows:
                self._add_rows(rows)
            # keep last_id moving past filtered-out rows too
            newest = await asyncio.to_thread(self.repo.list_summaries, None, self.project_id, 1)
            if newest:
                self.last_id = max(self.last_id, newest[0].id)
            self._update_status()
        except ValueError:
            pass  # invalid filter already reported when it was entered
        finally:
            self._busy = False

    # ---------------------------------------------------------- details

    @property
    def request_pane(self) -> RequestPane:
        return self.query_one("#request-pane", RequestPane)

    @property
    def response_pane(self) -> ResponsePane:
        return self.query_one("#response-pane", ResponsePane)

    async def load_detail(self, request_id: int | None) -> None:
        self.selected_id = request_id
        self._detail_token += 1
        token = self._detail_token
        if request_id is None:
            self.current_txn = None
        else:
            txn = await asyncio.to_thread(self.repo.get_transaction, request_id, DETAIL_BODY_LIMIT)
            if token != self._detail_token:  # user already moved on
                return
            self.current_txn = txn
        self.request_pane.show(self.current_txn, self.reveal)
        self.response_pane.show(self.current_txn, self.reveal)

    async def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is not None and event.row_key.value is not None:
            await self.load_detail(int(event.row_key.value))

    async def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Enter: inspect the selected request (and move focus into it)."""
        if event.row_key.value is not None:
            await self.load_detail(int(event.row_key.value))
            self.query_one("#req-raw").focus()

    # ---------------------------------------------------------- actions

    def action_show_request(self) -> None:
        self.query_one("#req-raw").focus()

    def action_show_response(self) -> None:
        self.query_one("#res-raw").focus()

    def action_filter(self) -> None:
        def done(value: str | None) -> None:
            if value is None:
                return
            try:
                parse_filter_expr(value)
            except ValueError as e:
                self.app.notify(str(e), severity="error")
                return
            self.filter_expr = value
            self.run_worker(self.reload(), exclusive=True)

        self.app.push_screen(PromptModal("Filter traffic", FILTER_HINT, self.filter_expr), done)

    def action_search(self) -> None:
        def done(value: str | None) -> None:
            if value is None:
                return
            self.search_text = value
            self.run_worker(self.reload(), exclusive=True)

        self.app.push_screen(
            PromptModal("Search all stored traffic", "Matches URLs, headers, parameters, request and response bodies.", self.search_text),
            done,
        )

    def action_clear_filters(self) -> None:
        self.filter_expr = ""
        self.search_text = ""
        self.run_worker(self.reload(), exclusive=True)

    def action_toggle_reveal(self) -> None:
        self.reveal = not self.reveal
        self.request_pane.show(self.current_txn, self.reveal)
        self.response_pane.show(self.current_txn, self.reveal)
        self._update_status()
        self.app.notify("Sensitive values REVEALED" if self.reveal else "Sensitive values masked",
                        severity="warning" if self.reveal else "information")

    def action_export(self) -> None:
        def done(value: str | None) -> None:
            if value:
                self.run_worker(self._export(value.strip().lower()), exclusive=True)

        self.app.push_screen(
            PromptModal("Export current view", "Format: json | har | csv   (exports the currently filtered traffic)", "json"),
            done,
        )

    async def _export(self, fmt: str) -> None:
        from argus.exports import ExportError, export_traffic
        if self.cfg is None:
            self.app.notify("Export needs the application settings (not available here).", severity="error")
            return
        pname = next((p.name for p in self.repo.list_projects() if p.id == self.project_id), str(self.project_id))
        try:
            summary = await asyncio.to_thread(
                export_traffic, self.repo, self.project_id, pname, fmt,
                output=None, cfg=self.cfg, filters=self.effective_filters(), redact=True,
            )
        except (ExportError, ValueError) as e:
            self.app.notify(str(e), severity="error")
            return
        self.app.notify(f"Exported {summary.count} transactions to {summary.path} (secrets masked)")

    def action_delete(self) -> None:
        if self.selected_id is None:
            self.app.notify("Nothing selected.", severity="warning")
            return
        rid = self.selected_id

        def done(confirmed: bool | None) -> None:
            if confirmed:
                self.run_worker(self._delete(rid), exclusive=True)

        self.app.push_screen(ConfirmModal(f"Delete request #{rid} and its response?"), done)

    async def _delete(self, request_id: int) -> None:
        ok = await asyncio.to_thread(self.repo.delete_request, request_id)
        if not ok:
            return
        table = self.query_one("#traffic", DataTable)
        try:
            table.remove_row(str(request_id))
            self._row_count -= 1
        except Exception:
            pass
        if table.row_count == 0:
            await self.load_detail(None)
        self._update_status()
        self.app.notify(f"Deleted request #{request_id}")

    def action_quit_app(self) -> None:
        self.app.exit()
