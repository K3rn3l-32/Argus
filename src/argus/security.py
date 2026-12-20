"""Self-checks for the local security posture (permissions and exposure)."""

from __future__ import annotations

import stat
from pathlib import Path

from argus.config import Settings
from argus.proxy.tls import CA_CERT_NAME

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _mode(path: Path) -> int | None:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        return None


def security_warnings(cfg: Settings) -> list[str]:
    """Return human-readable warnings; an empty list means everything looks right."""
    warnings: list[str] = []

    def check(path: Path, want_private: bool, what: str) -> None:
        mode = _mode(path)
        if mode is not None and want_private and mode & 0o077:
            warnings.append(f"{what} ({path}) is accessible by other users (mode {mode:o}); fix with: chmod {'700' if path.is_dir() else '600'} {path}")

    check(cfg.data_dir, True, "data directory")
    for suffix in ("", "-wal", "-shm"):
        check(Path(str(cfg.db_path) + suffix), True, "captured-traffic database")
    check(cfg.ca_dir, True, "CA directory")
    if cfg.ca_dir.exists():
        for p in cfg.ca_dir.iterdir():
            if p.is_file() and p.name != CA_CERT_NAME:
                check(p, True, "CA private key material")
    exports = cfg.data_dir / "exports"
    if exports.exists():
        check(exports, True, "exports directory")
        for p in exports.iterdir():
            check(p, True, "export file")
    if cfg.host not in LOCAL_HOSTS:
        warnings.append(f"the proxy is configured to bind to {cfg.host}, which exposes it beyond this machine")
    return warnings
