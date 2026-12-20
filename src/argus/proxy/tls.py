"""
Local CA handling.

Argus never installs its CA anywhere on its own. It generates the CA
(using mitmproxy's own certificate machinery) into the configured ca_dir,
locks the file permissions down, and tells the user how to trust the
*public* certificate in their own browser profile.
"""

from __future__ import annotations

import hashlib
import os
import ssl
from pathlib import Path

CA_CERT_NAME = "mitmproxy-ca-cert.pem"  # public cert — the only file to share
CA_KEY_BUNDLE = "mitmproxy-ca.pem"  # contains the PRIVATE KEY — never share


def ca_cert_path(ca_dir: Path) -> Path:
    return Path(ca_dir) / CA_CERT_NAME


def lock_down_permissions(ca_dir: Path) -> None:
    ca_dir = Path(ca_dir)
    os.chmod(ca_dir, 0o700)
    for name in os.listdir(ca_dir):
        p = ca_dir / name
        if p.is_file():
            # public cert may be readable; anything with a key is owner-only
            os.chmod(p, 0o644 if name == CA_CERT_NAME else 0o600)


def ensure_ca(ca_dir: Path) -> Path:
    """Create the CA if it doesn't exist yet; return the public cert path."""
    from mitmproxy.certs import CertStore

    ca_dir = Path(ca_dir)
    ca_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(ca_dir, 0o700)
    CertStore.from_store(str(ca_dir), "mitmproxy", 2048)
    lock_down_permissions(ca_dir)
    return ca_cert_path(ca_dir)


def ca_fingerprint_sha256(cert_path: Path) -> str:
    der = ssl.PEM_cert_to_DER_cert(Path(cert_path).read_text())
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i : i + 2] for i in range(0, len(h), 2))


def install_instructions(cert_path: Path, host: str, port: int) -> str:
    return f"""\
Argus CA certificate (public part): {cert_path}
SHA-256 fingerprint: {ca_fingerprint_sha256(cert_path)}

The private key stays in {Path(cert_path).parent} (mode 600) and must never
be shared or committed. Argus does NOT trust this CA system-wide.
Trust it only in a dedicated, throwaway browser profile:

Chromium / Chrome (separate profile, no system settings touched):
  chromium --proxy-server="{host}:{port}" --user-data-dir=/tmp/argus-profile
  then open chrome://settings/certificates -> Authorities -> Import
  -> select {cert_path}
  -> tick "Trust this certificate for identifying websites"

Firefox (dedicated profile):
  Settings -> Privacy & Security -> Certificates -> View Certificates
  -> Authorities -> Import -> {cert_path} -> trust for websites
  Settings -> Network Settings -> Manual proxy: {host} port {port},
  tick "Also use this proxy for HTTPS".

Remove the cert from the browser profile when you are done testing.
"""
