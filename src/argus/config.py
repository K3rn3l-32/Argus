"""
Central configuration for Argus.

Settings load from (in increasing priority): built-in defaults, a
~/.argus/config.toml file if present, then environment variables
prefixed ARGUS_ (e.g. ARGUS_PORT=9090).

Nothing here starts a proxy or touches the network — this module only
defines *where things live* (data dir, DB path, CA cert path) and the
safety-relevant defaults (localhost-only bind, empty scope by default).
"""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DATA_DIR = Path.home() / ".argus"
CONFIG_FILE = DATA_DIR / "config.toml"


def _load_toml_overrides() -> dict:
    if not CONFIG_FILE.exists():
        return {}
    with open(CONFIG_FILE, "rb") as f:
        return tomllib.load(f)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ARGUS_", extra="ignore")

    # --- Proxy bind ---
    # Defaults to localhost-only. Binding to a non-local address is a
    # deliberate choice an operator has to make explicitly, never a default.
    host: str = "127.0.0.1"
    port: int = 8080

    # --- Storage ---
    data_dir: Path = DATA_DIR
    db_path: Path = DATA_DIR / "argus.db"

    # --- TLS / CA ---
    ca_dir: Path = DATA_DIR / "ca"

    # --- Scope ---
    # Hosts (exact or "*.example.com" wildcard) that active features
    # (replay, future auto-scanning) are allowed to touch. Passive capture
    # still logs whatever the proxied browser sends — scope restricts what
    # Argus will *actively* send requests to on your behalf.
    in_scope_hosts: list[str] = Field(default_factory=list)

    # --- Capture behaviour ---
    # If true, only hosts matching in_scope_hosts are recorded at all.
    capture_scope_only: bool = False
    # Bodies up to this size are stored inside the database; larger ones
    # are written to files under data_dir/bodies and referenced by path.
    max_inline_body_bytes: int = 1_000_000
    # Bodies above this size are streamed through the proxy un-buffered;
    # only their declared size is recorded.
    max_body_capture_bytes: int = 50_000_000

    # --- Rate limiting for active replay ---
    replay_rate_limit_per_minute: int = 30
    replay_timeout_seconds: float = 20.0
    replay_max_redirects: int = 5
    replay_verify_tls: bool = True
    replay_max_response_bytes: int = 5_000_000
    # Headers added to every replayed request unless you set them yourself,
    # e.g. a program-mandated {"X-HackerOne-Research" = "your-username"}.
    replay_extra_headers: dict[str, str] = Field(default_factory=dict)
    # Opt-in: also set those headers on live proxied requests to in-scope hosts
    # (replacing any existing value, e.g. a mandated User-Agent suffix).
    apply_headers_to_live_traffic: bool = False

    @field_validator("data_dir", "db_path", "ca_dir", mode="before")
    @classmethod
    def _expand_path(cls, v):
        return Path(v).expanduser()

    @property
    def bodies_dir(self) -> Path:
        return self.data_dir / "bodies"

    @property
    def pid_file(self) -> Path:
        return self.data_dir / "argus.pid"

    @property
    def log_file(self) -> Path:
        return self.data_dir / "argus.log"

    def ensure_dirs(self) -> None:
        """Create the data directories, owner-only: they hold captured credentials and the CA key."""
        for d in (self.data_dir, self.ca_dir, self.bodies_dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(d, 0o700)


def load_settings() -> Settings:
    """defaults < ~/.argus/config.toml < ARGUS_* environment variables.

    pydantic-settings gives constructor arguments priority over the
    environment, so TOML values for which an environment variable exists
    are dropped before they are passed in.
    """
    overrides = {k: v for k, v in _load_toml_overrides().items()
                 if f"{Settings.model_config['env_prefix']}{k}".upper() not in os.environ}
    return Settings(**overrides)


settings = load_settings()


def effective_settings(base: "Settings", scope_hosts: list[str] | None, extra_headers: dict[str, str] | None) -> "Settings":
    """Overlay a project's scope/header overrides onto base settings.

    `scope_hosts`/`extra_headers` of `None` means "this project doesn't
    override it" and the global config value is kept as-is.
    """
    update = {}
    if scope_hosts is not None:
        update["in_scope_hosts"] = scope_hosts
    if extra_headers is not None:
        update["replay_extra_headers"] = extra_headers
    return base.model_copy(update=update) if update else base
