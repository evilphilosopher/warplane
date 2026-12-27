"""Ephemeral TLS 1.3 certificate generation and SHA-256 fingerprint pinning.

Generates a fresh ECDSA P-256 self-signed X.509 certificate in a temporary
directory for every Internet P2P session, computes its exact DER SHA-256
fingerprint for pinning inside `warp://` invite codes, and removes key material
cleanly on shutdown.

Primary backend: `cryptography` (bundled in WarpLane-Server.exe).
Fallback backend: `openssl` CLI (available on macOS, Linux, and Git for Windows).
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import os
import shutil
import ssl
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass
class EphemeralCert:
    cert_path: Path
    key_path: Path
    fingerprint_sha256: str
    temp_dir: Path

    def cleanup(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)


def _generate_with_cryptography(temp_dir: Path, extra_ips: list[str]) -> EphemeralCert:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WarpLane Ephemeral P2P")])

    san_entries: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    seen_ips = {"127.0.0.1"}
    for ip_str in extra_ips:
        clean = ip_str.strip().strip("[]")
        if clean and clean not in seen_ips:
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(clean)))
                seen_ips.add(clean)
            except ValueError:
                pass

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=24))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    cert_der = cert.public_bytes(serialization.Encoding.DER)
    fp = hashlib.sha256(cert_der).hexdigest()

    cert_path = temp_dir / "ephemeral_cert.pem"
    key_path = temp_dir / "ephemeral_key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass

    return EphemeralCert(cert_path=cert_path, key_path=key_path, fingerprint_sha256=fp, temp_dir=temp_dir)


def _generate_with_openssl(temp_dir: Path) -> EphemeralCert:
    openssl = shutil.which("openssl")
    if not openssl:
        # Check common Git for Windows location
        for cand in (
            r"C:\Program Files\Git\usr\bin\openssl.exe",
            r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        ):
            if os.path.isfile(cand):
                openssl = cand
                break
    if not openssl:
        raise RuntimeError(
            "Cannot generate ephemeral TLS certificate: install 'cryptography' (`pip install cryptography`) "
            "or ensure `openssl` is on PATH."
        )

    cert_path = temp_dir / "ephemeral_cert.pem"
    key_path = temp_dir / "ephemeral_key.pem"
    res = subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(key_path),
            "-out", str(cert_path),
            "-days", "1", "-nodes",
            "-subj", "/CN=WarpLane Ephemeral P2P",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if res.returncode != 0:
        raise RuntimeError(f"openssl cert generation failed: {res.stderr.strip()}")

    # Read DER bytes via Python ssl helper
    pem_text = cert_path.read_text(encoding="ascii")
    cert_der = ssl.PEM_cert_to_DER_cert(pem_text)
    fp = hashlib.sha256(cert_der).hexdigest()
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return EphemeralCert(cert_path=cert_path, key_path=key_path, fingerprint_sha256=fp, temp_dir=temp_dir)


def generate_ephemeral_cert(extra_ips: list[str] | None = None) -> EphemeralCert:
    """Create a fresh 24-hour ECDSA P-256 self-signed certificate for one session."""
    temp_dir = Path(tempfile.mkdtemp(prefix="warplane_tls_"))
    try:
        try:
            return _generate_with_cryptography(temp_dir, extra_ips or [])
        except ImportError:
            return _generate_with_openssl(temp_dir)
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def create_server_ssl_context(cert: EphemeralCert) -> ssl.SSLContext:
    """Build a hardened TLS 1.3 (min TLS 1.2) server SSLContext."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.options |= getattr(ssl, "OP_SINGLE_ECDH_USE", 0)
    try:
        ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    except ssl.SSLError:
        pass
    ctx.load_cert_chain(certfile=str(cert.cert_path), keyfile=str(cert.key_path))
    return ctx


def create_pinned_client_ssl_context() -> ssl.SSLContext:
    """Create a client TLS context for ephemeral self-signed certs; caller verifies exact SHA-256 pin."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def verify_pinned_ssl_socket(ssl_sock: ssl.SSLSocket, expected_fp_hex: str) -> None:
    """Strictly verify the remote TLS certificate's DER SHA-256 matches the pinned fingerprint."""
    cert_der = ssl_sock.getpeercert(binary_form=True)
    if not cert_der:
        raise ssl.SSLError("Server did not present a TLS certificate")
    actual = hashlib.sha256(cert_der).hexdigest().lower()
    expected = expected_fp_hex.strip().lower()
    if not expected or len(expected) != 64:
        raise ssl.SSLError("Invalid expected TLS fingerprint")
    # Constant-time comparison
    import hmac
    if not hmac.compare_digest(actual, expected):
        raise ssl.SSLError(
            f"TLS CERTIFICATE PIN MISMATCH! Possible MITM attack. Expected {expected[:16]}..., got {actual[:16]}..."
        )
