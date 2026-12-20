"""Process management for `argus start/stop/status`."""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass

from argus.config import Settings


@dataclass
class RunState:
    pid: int
    host: str
    port: int
    project: str
    started_at: float


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def write_state(settings: Settings, state: RunState) -> None:
    settings.ensure_dirs()
    settings.pid_file.write_text(json.dumps(state.__dict__))
    os.chmod(settings.pid_file, 0o600)


def read_state(settings: Settings) -> RunState | None:
    """Return the state of a *live* proxy, cleaning up stale pid files."""
    try:
        data = json.loads(settings.pid_file.read_text())
        state = RunState(**data)
    except (FileNotFoundError, ValueError, TypeError):
        return None
    if not pid_alive(state.pid):
        clear_state(settings)
        return None
    return state


def clear_state(settings: Settings) -> None:
    try:
        settings.pid_file.unlink()
    except FileNotFoundError:
        pass


def stop_running(settings: Settings, timeout: float = 10.0) -> bool:
    """SIGTERM the running proxy (graceful shutdown) and wait for it to exit."""
    state = read_state(settings)
    if state is None:
        return False
    os.kill(state.pid, signal.SIGTERM)
    end = time.time() + timeout
    while time.time() < end:
        if not pid_alive(state.pid):
            clear_state(settings)
            return True
        time.sleep(0.1)
    os.kill(state.pid, signal.SIGKILL)
    clear_state(settings)
    return True


def port_in_use(host: str, port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0


def spawn_detached(settings: Settings, host: str, port: int, project: str | None) -> int:
    """Re-launch `argus start` in the background and return its pid."""
    cmd = [sys.executable, "-m", "argus.main", "start", "--host", host, "--port", str(port), "--no-browser"]
    if project:
        cmd += ["--project", project]
    settings.ensure_dirs()
    log = open(settings.log_file, "ab")
    os.chmod(settings.log_file, 0o600)
    proc = subprocess.Popen(
        cmd, stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True,
    )
    return proc.pid
