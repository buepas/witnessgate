"""TLS helpers for stdlib urllib clients.

macOS framework Pythons often do not know about the system CA bundle unless the
"Install Certificates" helper was run.  Keep urllib secure, but point it at a
known CA bundle when Python's default OpenSSL paths are empty.
"""
from __future__ import annotations

import os
import ssl
from pathlib import Path


_CA_CANDIDATES = (
    "/etc/ssl/cert.pem",
    "/opt/homebrew/etc/openssl@3/cert.pem",
    "/usr/local/etc/openssl@3/cert.pem",
)


def default_context() -> ssl.SSLContext:
    cafile = os.environ.get("SSL_CERT_FILE", "")
    if not cafile:
        try:
            import certifi  # type: ignore
            cafile = certifi.where()
        except Exception:
            cafile = ""
    if not cafile:
        cafile = next((p for p in _CA_CANDIDATES if Path(p).exists()), "")
    return ssl.create_default_context(cafile=cafile or None)
