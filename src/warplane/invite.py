"""WarpLane Invite Code encoder/decoder (`warp://1:<payload>`).

Encodes everything needed for a zero-config, MITM-proof direct P2P connection:
- host (IPv4 or IPv6)
- port (ephemeral TCP port)
- token (256-bit one-time session secret)
- cert_fp (64-hex SHA-256 fingerprint of the receiver's ephemeral TLS certificate)
- tls (bool, always True for Internet P2P mode)
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass


INVITE_PREFIX = "warp://1:"


@dataclass(frozen=True)
class InviteData:
    host: str
    port: int
    token: str
    cert_fp: str = ""
    tls: bool = True

    @property
    def base_url(self) -> str:
        scheme = "https" if self.tls else "http"
        h = f"[{self.host}]" if (":" in self.host and not self.host.startswith("[")) else self.host
        return f"{scheme}://{h}:{self.port}"


def encode_invite(host: str, port: int, token: str, cert_fp: str = "", tls: bool = True) -> str:
    payload = {
        "v": 1,
        "h": host.strip().strip("[]"),
        "p": int(port),
        "t": token.strip(),
        "s": 1 if tls else 0,
    }
    if cert_fp:
        payload["fp"] = cert_fp.strip().lower()
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return INVITE_PREFIX + b64


def decode_invite(code: str) -> InviteData:
    s = code.strip()
    if not s.startswith(INVITE_PREFIX):
        raise ValueError("Invalid WarpLane invite code (expected 'warp://1:...')")
    b64 = s[len(INVITE_PREFIX) :].strip()
    pad = "=" * ((4 - (len(b64) % 4)) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Corrupted invite code: {exc}") from exc

    if not isinstance(data, dict) or data.get("v") != 1:
        raise ValueError("Unsupported invite code version")

    host = str(data.get("h", "")).strip().strip("[]")
    port = int(data.get("p", 0))
    token = str(data.get("t", "")).strip()
    tls = bool(data.get("s", 1))
    fp = str(data.get("fp", "")).strip().lower()

    if not host or not (1 <= port <= 65535) or not token:
        raise ValueError("Incomplete invite code (missing host, port, or token)")
    if tls and len(fp) != 64:
        raise ValueError("TLS invite code missing valid 64-char SHA-256 certificate fingerprint")

    return InviteData(host=host, port=port, token=token, cert_fp=fp, tls=tls)
