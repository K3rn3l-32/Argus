"""
Recorder: a TransactionSink that persists traffic on a background thread.

The proxy's event loop only ever does a queue.put — all SQLite work
happens on the writer thread, so a slow disk can't stall browsing.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections import OrderedDict

from argus.proxy.models import Transaction, WebSocketMessageData
from argus.storage.repository import Repository

log = logging.getLogger("argus.recorder")

_STOP = object()


class Recorder:
    def __init__(self, repo: Repository, project_id: int | None = None, max_queue: int = 10_000) -> None:
        self.repo = repo
        self.project_id = project_id or repo.active_project_id()
        self._q: queue.Queue = queue.Queue(maxsize=max_queue)
        self._flow_to_request: OrderedDict[str, int] = OrderedDict()
        self._thread = threading.Thread(target=self._run, name="argus-recorder", daemon=True)
        self.saved = 0
        self.dropped = 0
        self._thread.start()

    # --- sink interface (called from the proxy loop; must never block) ---

    def submit_transaction(self, flow_id: str, txn: Transaction) -> None:
        self._put(("txn", flow_id, txn))

    def submit_ws_message(self, flow_id: str, msg: WebSocketMessageData) -> None:
        self._put(("ws", flow_id, msg))

    def _put(self, item) -> None:
        try:
            self._q.put_nowait(item)
        except queue.Full:
            self.dropped += 1
            log.warning("recorder queue full; dropped an item (total dropped: %d)", self.dropped)

    # --- writer thread ---

    def _run(self) -> None:
        while True:
            item = self._q.get()
            try:
                if item is _STOP:
                    return
                kind, flow_id, payload = item
                if kind == "txn":
                    rid = self.repo.save_transaction(payload, self.project_id, flow_id)
                    self._flow_to_request[flow_id] = rid
                    while len(self._flow_to_request) > 10_000:
                        self._flow_to_request.popitem(last=False)
                    self.saved += 1
                elif kind == "ws":
                    rid = self._flow_to_request.get(flow_id)
                    if rid is not None:
                        self.repo.save_ws_message(rid, payload)
            except Exception as e:
                # type only: exception text can contain captured credentials
                log.error("failed to persist item (%s)", type(e).__name__)
            finally:
                self._q.task_done()

    # --- lifecycle ---

    def flush(self, timeout: float = 10.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if self._q.unfinished_tasks == 0:
                return True
            time.sleep(0.02)
        return False

    def close(self, timeout: float = 10.0) -> None:
        self.flush(timeout)
        self._q.put(_STOP)
        self._thread.join(timeout)
