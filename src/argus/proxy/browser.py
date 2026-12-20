"""Launch a Chromium window pre-configured to use the Argus listener."""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

CANDIDATES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome")


def find_browser() -> str | None:
    for name in CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    return None


def _ca_spki_b64(ca_cert: Path) -> str | None:
    """Base64 SHA-256 of the CA's public key, for Chromium's SPKI trust flag."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        cert = x509.load_pem_x509_certificate(ca_cert.read_bytes())
        spki = cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return base64.b64encode(hashlib.sha256(spki).digest()).decode()
    except Exception:
        return None


def launch_browser(host: str, port: int, data_dir: Path, ca_cert: Path | None = None,
                   url: str = "about:blank") -> int:
    """Open Chromium proxied through host:port with an isolated profile. Returns its pid.

    Raises RuntimeError if no Chromium/Chrome binary is found.
    """
    binary = find_browser()
    if not binary:
        raise RuntimeError("no Chromium/Chrome binary found on PATH")
    profile = data_dir / "browser-profile"
    profile.mkdir(parents=True, exist_ok=True)
    args = [
        binary,
        f"--proxy-server=http://{host}:{port}",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        # Without this Chromium bypasses the proxy for localhost targets.
        "--proxy-bypass-list=<-loopback>",
    ]
    if ca_cert and ca_cert.exists():
        spki = _ca_spki_b64(ca_cert)
        if spki:
            args.append(f"--ignore-certificate-errors-spki-list={spki}")
    if os.geteuid() == 0:
        args.append("--no-sandbox")  # Chromium refuses to start as root otherwise
    args.append(url)
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)
    pid_file = data_dir / "browser.pid"
    pid_file.write_text(str(proc.pid))
    os.chmod(pid_file, 0o600)
    return proc.pid


def close_browser(data_dir: Path, timeout: float = 5.0) -> bool:
    """Close the browser opened by launch_browser (whole process group). True if one was closed."""
    pid_file = data_dir / "browser.pid"
    try:
        pid = int(pid_file.read_text())
    except (FileNotFoundError, ValueError):
        return False
    pid_file.unlink(missing_ok=True)
    try:
        pgid = os.getpgid(pid)
    except ProcessLookupError:
        return False
    if pgid != pid:  # pid was recycled by something that isn't our browser group leader
        return False
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            return True
        end = time.time() + timeout
        while time.time() < end:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.1)
    return True
