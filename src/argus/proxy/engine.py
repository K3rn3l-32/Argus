"""
Proxy engine: runs mitmproxy's DumpMaster with the TraceAddon.

Two ways to run it:
  * `run_forever()` — blocking, installs SIGINT/SIGTERM handlers; used by
    `argus start`.
  * `start_background()` / `stop()` — runs in a thread; used by tests and
    anything that needs the proxy alongside other work.
"""

from __future__ import annotations

import asyncio
import logging
import signal
import socket
import threading
import time

from mitmproxy.options import Options
from mitmproxy.tools.dump import DumpMaster

from argus.config import Settings
from argus.proxy.interceptor import TraceAddon, TransactionSink
from argus.proxy.tls import ensure_ca

log = logging.getLogger("argus.engine")


class ProxyEngine:
    def __init__(
        self,
        settings: Settings,
        sink: TransactionSink,
        extra_options: dict | None = None,
    ) -> None:
        self.settings = settings
        self.sink = sink
        self.extra_options = extra_options or {}
        self._master: DumpMaster | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._error: BaseException | None = None

    async def _main(self, install_signals: bool) -> None:
        self._loop = asyncio.get_running_loop()
        ensure_ca(self.settings.ca_dir)

        opts = Options(
            listen_host=self.settings.host,
            listen_port=self.settings.port,
            confdir=str(self.settings.ca_dir),
        )
        master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        self._master = master
        # Bodies above this size are streamed through, not buffered: we
        # record their declared size but not their content.
        master.options.update(
            stream_large_bodies=str(self.settings.max_body_capture_bytes),
            **self.extra_options,
        )
        master.addons.add(
            TraceAddon(
                self.sink,
                scope_patterns=self.settings.in_scope_hosts,
                capture_scope_only=self.settings.capture_scope_only,
                inject_headers=(
                    self.settings.replay_extra_headers
                    if self.settings.apply_headers_to_live_traffic else None
                ),
            )
        )
        if install_signals:
            for sig in (signal.SIGINT, signal.SIGTERM):
                self._loop.add_signal_handler(sig, master.shutdown)
        try:
            await master.run()
        finally:
            await self._release_listeners(master)

    @staticmethod
    async def _release_listeners(master: DumpMaster) -> None:
        """Close the proxy's listening sockets explicitly.

        mitmproxy's shutdown stops the event loop but can leave the listener
        open. In a standalone process that is harmless (exit frees the port),
        but inside the long-lived `argus console` it left port 8080
        bound after "Stopped.", so `start` then failed with "already in use".
        """
        try:
            proxyserver = master.addons.get("proxyserver")
            if proxyserver is not None:
                await proxyserver.servers.update([])  # no modes -> stop every listener
        except Exception as e:  # never mask the real shutdown path; type only (messages can hold data)
            log.error("failed to close proxy listeners (%s)", type(e).__name__)

    # ---- blocking mode ----
    def run_forever(self) -> None:
        asyncio.run(self._main(install_signals=True))

    # ---- background mode ----
    def start_background(self, timeout: float = 20.0) -> None:
        def target() -> None:
            try:
                asyncio.run(self._main(install_signals=False))
            except BaseException as e:  # surfaced to the caller below
                self._error = e

        self._thread = threading.Thread(target=target, name="argus-engine", daemon=True)
        self._thread.start()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._error:
                raise RuntimeError(f"proxy failed to start: {self._error!r}") from self._error
            try:
                with socket.create_connection((self.settings.host, self.settings.port), 0.2):
                    return
            except OSError:
                time.sleep(0.1)
        raise TimeoutError("proxy did not start listening in time")

    def stop(self, timeout: float = 10.0) -> None:
        if self._loop and self._master:
            self._loop.call_soon_threadsafe(self._master.shutdown)
        if self._thread:
            self._thread.join(timeout)
