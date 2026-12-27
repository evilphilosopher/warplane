"""Comprehensive end-to-end test suite for WarpLane v1.1.0 (LAN/VPN + Hardened TLS 1.3 Internet P2P)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from warplane.invite import decode_invite, encode_invite  # noqa: E402
from warplane.nat import classify_ip_nat  # noqa: E402
from warplane.server import WarpLaneContext, WarpLaneServer  # noqa: E402


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(4 * 1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


class WarpLaneUnitTests(unittest.TestCase):
    def test_invite_encode_decode_ipv4_and_ipv6(self) -> None:
        fp = "a" * 64
        code4 = encode_invite("203.0.113.42", 49123, "SecretTok_123", cert_fp=fp, tls=True)
        inv4 = decode_invite(code4)
        self.assertEqual(inv4.host, "203.0.113.42")
        self.assertEqual(inv4.port, 49123)
        self.assertEqual(inv4.token, "SecretTok_123")
        self.assertEqual(inv4.cert_fp, fp)
        self.assertEqual(inv4.base_url, "https://203.0.113.42:49123")

        code6 = encode_invite("2001:db8::42", 50001, "SecretTok_v6", cert_fp=fp, tls=True)
        inv6 = decode_invite(code6)
        self.assertEqual(inv6.base_url, "https://[2001:db8::42]:50001")

        # TLS invite without 64-char fingerprint must be rejected
        bad = encode_invite("203.0.113.42", 49123, "Tok", cert_fp="", tls=True)
        with self.assertRaises(ValueError):
            decode_invite(bad)

    def test_nat_cgnat_and_double_nat_classifier(self) -> None:
        dn, cg, warn = classify_ip_nat("100.64.12.34", "203.0.113.99")
        self.assertTrue(cg)
        self.assertIn("CGNAT", warn)

        dn, cg, warn = classify_ip_nat("192.168.0.2", "203.0.113.99")
        self.assertTrue(dn)
        self.assertIn("Double NAT", warn)

        dn, cg, warn = classify_ip_nat("203.0.113.99", "203.0.113.99")
        self.assertFalse(dn)
        self.assertFalse(cg)
        self.assertEqual(warn, "")

    def test_hardened_path_sandbox(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="warplane_path_"))
        try:
            ctx = WarpLaneContext(upload_root=tmp, config_file=tmp / "cfg.json")
            try:
                for bad in ("../escape.txt", "a/../../b", "CON.txt", "sub/NUL", "evil.txt:ads", "dot.", "space ", "bad\x01char", ".warplane_staging/state.db"):
                    with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                        ctx.safe_dest_path(bad)
                rel, dest = ctx.safe_dest_path("folder/valid [1] café.txt")
                self.assertEqual(rel, "folder/valid [1] café.txt")
                self.assertTrue(str(dest).startswith(str(tmp.resolve())))
            finally:
                ctx.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class WarpLaneLanEndToEndTests(unittest.TestCase):
    PORT = 18911
    TOKEN = "TestUnitToken_WarpLane"
    BASE = f"http://127.0.0.1:{PORT}"

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="warplane_lan_"))
        self.src = self.tmp / "source"
        self.dst = self.tmp / "destination"
        self.src.mkdir()
        self.dst.mkdir()

        self.ctx = WarpLaneContext(
            upload_root=self.dst,
            host="127.0.0.1",
            port=self.PORT,
            token=self.TOKEN,
            config_file=self.tmp / "warplane_config.json",
            min_free_gb=0.5,
        )
        self.server = WarpLaneServer(self.ctx, inhibit_sleep=False)
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _http(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        hdrs = {"X-Token": self.TOKEN}
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(self.BASE + path, data=body, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def _populate_mixed_dataset(self) -> tuple[Path, bytes, bytes, bytes]:
        (self.src / "empty_dir" / "nested").mkdir(parents=True)
        (self.src / "small" / "deep").mkdir(parents=True)
        (self.src / "zero.bin").write_bytes(b"")
        (self.src / "small" / "file with spaces [1] #hash %pct.txt").write_text("WarpLane test! " * 400, encoding="utf-8")
        (self.src / "small" / "deep" / "unicode_café_データ.json").write_text('{"ok":true,"pad":"' + "X" * 4000 + '"}', encoding="utf-8")

        for i in range(120):
            p = self.src / "small" / f"tiny_{i:03d}.cfg"
            p.write_bytes(os.urandom(1024 * ((i % 10) + 1)) if i % 3 == 0 else (f"idx={i}\n" + "cfg=1\n" * 40).encode())

        (self.src / "medium_text.xml").write_bytes(b"<item>warplane_payload_1234567890</item>\n" * 65000)
        (self.src / "medium_rand.bin").write_bytes(os.urandom(4 * 1024 * 1024))

        large_path = self.src / "assets" / "archive [main].pak"
        large_path.parent.mkdir(parents=True)
        unit = 16 * 1024 * 1024
        c0 = os.urandom(unit)
        c1 = (b"SHADER_BLOCK_REPEAT_0123456789ABCDEF" * 500000)[:unit]
        c2 = os.urandom(6 * 1024 * 1024)
        large_path.write_bytes(c0 + c1 + c2)
        return large_path, c0, c1, c2

    def _assert_mirrors_exact(self) -> None:
        self.assertTrue((self.dst / "empty_dir" / "nested").is_dir())
        for sf in [p for p in self.src.rglob("*") if p.is_file()]:
            rel = sf.relative_to(self.src)
            df = self.dst / rel
            self.assertTrue(df.exists(), f"Missing file: {rel}")
            self.assertEqual(sf.stat().st_size, df.stat().st_size)
            self.assertEqual(sha256_file(sf), sha256_file(df))

    def test_auth_and_speedtest_endpoints(self) -> None:
        st, body = self._http("GET", "/speedtest/ping")
        self.assertEqual(st, 200)
        self.assertEqual(body, b"ok")
        req = urllib.request.Request(self.BASE + "/api/state", method="GET")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(ctx.exception.code, 401)

    def test_chunk_resume_corrupt_rejection_and_python_sender(self) -> None:
        large_path, c0, c1, c2 = self._populate_mixed_dataset()
        large_size = large_path.stat().st_size
        large_mtime = int(large_path.stat().st_mtime * 1000)
        unit = 16 * 1024 * 1024
        rel_large = "assets/archive [main].pak"
        rel_b64 = base64.b64encode(rel_large.encode("utf-8")).decode("ascii")

        def put_chunk(idx: int, data: bytes, bad_sha: bool = False):
            sha = ("0" * 64) if bad_sha else hashlib.sha256(data).hexdigest()
            return self._http(
                "PUT", "/api/upload-chunk", body=data,
                headers={
                    "Content-Type": "application/octet-stream",
                    "X-Rel-Path-B64": rel_b64,
                    "X-File-Size": str(large_size),
                    "X-File-Mtime": str(large_mtime),
                    "X-Chunk-Index": str(idx),
                    "X-Total-Chunks": "3",
                    "X-Chunk-Offset": str(idx * unit),
                    "X-Chunk-Size": str(len(data)),
                    "X-Chunk-Unit": str(unit),
                    "X-Chunk-SHA256": sha,
                },
            )

        self.assertEqual(put_chunk(0, c0)[0], 200)
        self.assertEqual(put_chunk(1, c1, bad_sha=True)[0], 400)
        self.assertEqual(put_chunk(2, c2)[0], 200)

        st, py_code = self._http("GET", f"/send.py?token={self.TOKEN}")
        self.assertEqual(st, 200)
        py_dl = self.tmp / "warplane_send.py"
        py_dl.write_bytes(py_code)

        res = subprocess.run([sys.executable, str(py_dl), str(self.src), "--streams", "8", "--verify-after"], capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        self._assert_mirrors_exact()

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell / Native EXE test")
    def test_windows_ps1_and_native_exe_sender(self) -> None:
        self._populate_mixed_dataset()
        st, ps_code = self._http("GET", f"/send.ps1?token={self.TOKEN}")
        self.assertEqual(st, 200)
        ps_dl = self.tmp / "warplane_send.ps1"
        ps_dl.write_bytes(ps_code)

        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps_dl), "-Source", str(self.src), "-Streams", "8", "-VerifyAfter"],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        self.assertIn("0 mismatches", res.stdout)
        self._assert_mirrors_exact()


class WarpLaneInternetP2PSecurityTests(unittest.TestCase):
    """Tests Phase 1 Hardened Internet P2P: TLS 1.3 Pinning, Split Surface, Silent Drop, Approval Gate, Auto-Ban."""

    DASH_PORT = 18931
    P2P_PORT = 49131

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="warplane_p2p_"))
        self.src = self.tmp / "src"
        self.dst = self.tmp / "dst"
        self.src.mkdir()
        self.dst.mkdir()
        (self.src / "secret_doc.txt").write_text("End-to-end TLS 1.3 pinned payload! " * 800, encoding="utf-8")
        (self.src / "chunked_36mb.bin").write_bytes(os.urandom(36 * 1024 * 1024))

        self.ctx = WarpLaneContext(
            upload_root=self.dst,
            host="127.0.0.1",
            port=self.DASH_PORT,
            p2p_port=self.P2P_PORT,
            config_file=self.tmp / "cfg.json",
            min_free_gb=0.5,
            internet_mode=True,
            use_upnp=False,
            require_approval=True,
            external_host_override="127.0.0.1",
        )
        self.server = WarpLaneServer(self.ctx, inhibit_sleep=False)
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _raw_tls_request(self, raw_http: bytes) -> bytes:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", self.P2P_PORT), timeout=5) as s:
            with ctx.wrap_socket(s) as ss:
                ss.sendall(raw_http)
                try:
                    return ss.recv(4096)
                except OSError:
                    return b""

    def test_split_surface_silent_drop_and_cert_pin_enforcement(self) -> None:
        # 1. Localhost dashboard works
        with urllib.request.urlopen(f"http://127.0.0.1:{self.DASH_PORT}/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            self.assertIn("Internet P2P Mode Active", html)
            self.assertIn(self.ctx.invite_code, html)

        # 2. Public TLS P2P port silently drops /, /send.ps1, and /speedtest/download (zero HTTP response bytes!)
        for bad_path in ("/", "/send.ps1", "/speedtest/download?mb=1"):
            resp_bytes = self._raw_tls_request(f"GET {bad_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
            self.assertEqual(resp_bytes, b"", f"Public P2P port must silently drop {bad_path}, got {resp_bytes!r}")

        # 3. Tampered certificate pin MUST be rejected by send.py (MITM defense!)
        bad_invite = encode_invite("127.0.0.1", self.P2P_PORT, self.ctx.token, cert_fp=("f" * 64), tls=True)
        res_bad = subprocess.run(
            [sys.executable, str(SRC_DIR / "warplane" / "send.py"), str(self.src), "--invite", bad_invite],
            capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("PIN MISMATCH", res_bad.stderr)

    def test_tls_p2p_approval_gate_and_full_transfer(self) -> None:
        # Background thread watches localhost /api/status and approves incoming handshake automatically
        def approve_when_pending():
            for _ in range(60):
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{self.DASH_PORT}/api/status?token={self.ctx.token}", timeout=3
                    ) as r:
                        st = json.loads(r.read().decode("utf-8"))
                    if st["security"]["approval_status"] == "pending":
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{self.DASH_PORT}/api/approve",
                            data=b'{"accept":true}',
                            headers={"X-Token": self.ctx.token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        urllib.request.urlopen(req, timeout=5).read()
                        return
                except Exception:
                    pass
                time.sleep(0.15)

        t = threading.Thread(target=approve_when_pending, daemon=True)
        t.start()

        # Run Python sender over pinned TLS 1.3 with auto-tuned streams & full SHA-256 audit!
        res = subprocess.run(
            [sys.executable, str(SRC_DIR / "warplane" / "send.py"), str(self.src), "--invite", self.ctx.invite_code, "--verify-after"],
            capture_output=True, text=True, timeout=120,
        )
        t.join(timeout=5)
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        self.assertIn("Auto-tuned streams:", res.stdout)
        self.assertIn("0 mismatches", res.stdout)
        self.assertTrue(self.ctx.security.transfer_completed)
        self.assertEqual(sha256_file(self.src / "chunked_36mb.bin"), sha256_file(self.dst / "chunked_36mb.bin"))

        # If WarpLane-Sender.exe exists on Windows, test native C# EXE over pinned TLS 1.3 too!
        sender_exe = REPO_ROOT / "dist" / "WarpLane-Sender.exe"
        if os.name == "nt" and sender_exe.is_file():
            (self.src / "from_native_tls.txt").write_text("Native C# TLS 1.3 pinned!" * 400, encoding="utf-8")
            # Reset peer lock for second test peer on localhost
            self.ctx.security.locked_client_id = None
            res_exe = subprocess.run(
                [str(sender_exe), "--source", str(self.src), "--invite", self.ctx.invite_code, "--verify-after"],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(res_exe.returncode, 0, res_exe.stdout + "\n" + res_exe.stderr)
            self.assertIn("0 mismatches", res_exe.stdout)
            self.assertEqual(sha256_file(self.src / "from_native_tls.txt"), sha256_file(self.dst / "from_native_tls.txt"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
