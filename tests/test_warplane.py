"""End-to-end test suite for WarpLane Server, PowerShell sender, Python sender, and Native EXE."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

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


class WarpLaneEndToEndTests(unittest.TestCase):
    PORT = 18911
    TOKEN = "TestUnitToken_WarpLane"
    BASE = f"http://127.0.0.1:{PORT}"

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="warplane_test_"))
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

        for i in range(140):
            p = self.src / "small" / f"tiny_{i:03d}.cfg"
            if i % 3 == 0:
                p.write_bytes(os.urandom(1024 * ((i % 15) + 1)))
            else:
                p.write_text(f"idx={i}\n" + ("setting=enabled\n" * (40 + i)), encoding="utf-8")

        (self.src / "medium_text.xml").write_bytes(b"<item>warplane_payload_1234567890</item>\n" * 65000)
        (self.src / "medium_rand.bin").write_bytes(os.urandom(4 * 1024 * 1024))

        large_path = self.src / "assets" / "archive [main].pak"
        large_path.parent.mkdir(parents=True)
        unit = 16 * 1024 * 1024
        c0 = os.urandom(unit)
        c1 = (b"SHADER_BLOCK_REPEAT_0123456789ABCDEF" * 500000)[:unit]
        c2 = os.urandom(8 * 1024 * 1024)
        large_path.write_bytes(c0 + c1 + c2)
        return large_path, c0, c1, c2

    def _assert_mirrors_exact(self) -> None:
        self.assertTrue((self.dst / "empty_dir" / "nested").is_dir())
        src_files = [p for p in self.src.rglob("*") if p.is_file()]
        for sf in src_files:
            rel = sf.relative_to(self.src)
            df = self.dst / rel
            self.assertTrue(df.exists(), f"Missing file: {rel}")
            self.assertEqual(sf.stat().st_size, df.stat().st_size, f"Size mismatch: {rel}")
            self.assertEqual(sha256_file(sf), sha256_file(df), f"SHA-256 mismatch: {rel}")

    def test_auth_and_speedtest_endpoints(self) -> None:
        st, body = self._http("GET", "/speedtest/ping")
        self.assertEqual(st, 200)
        self.assertEqual(body, b"ok")

        # Unauthorized request must fail
        req = urllib.request.Request(self.BASE + "/api/state", method="GET")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(ctx.exception.code, 401)

        # Speedtest download + upload
        st, dl = self._http("GET", "/speedtest/download?mb=2")
        self.assertEqual(st, 200)
        self.assertEqual(len(dl), 2 * 1024 * 1024)

        st, ul = self._http("POST", "/speedtest/upload", body=b"\x00" * (1024 * 1024))
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(ul.decode())["received"], 1024 * 1024)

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
                "PUT",
                "/api/upload-chunk",
                body=data,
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

        # Stage chunks 0 and 2; reject corrupt chunk 1
        st, _ = put_chunk(0, c0)
        self.assertEqual(st, 200)
        st, _ = put_chunk(1, c1, bad_sha=True)
        self.assertEqual(st, 400)
        st, _ = put_chunk(2, c2)
        self.assertEqual(st, 200)

        st, raw_state = self._http("GET", "/api/state")
        self.assertEqual(st, 200)
        state = json.loads(raw_state.decode("utf-8"))
        self.assertEqual(state["in_progress"][rel_large]["done"], [0, 2])
        self.assertFalse((self.dst / "assets" / "archive [main].pak").exists())

        # Download send.py live and run full transfer + verify-after
        st, py_code = self._http("GET", f"/send.py?token={self.TOKEN}")
        self.assertEqual(st, 200)
        self.assertNotIn(b"__DEFAULT_SERVER__", py_code)
        py_dl = self.tmp / "warplane_send.py"
        py_dl.write_bytes(py_code)

        res = subprocess.run(
            [sys.executable, str(py_dl), str(self.src), "--streams", "8", "--verify-after"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        self._assert_mirrors_exact()

        # Idempotent re-run must skip everything
        res2 = subprocess.run(
            [sys.executable, str(py_dl), str(self.src), "--streams", "4"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(res2.returncode, 0, res2.stdout + "\n" + res2.stderr)
        self.assertIn("ALL FILES ALREADY UP TO DATE", res2.stdout)

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell / Native EXE test")
    def test_windows_ps1_and_native_exe_sender(self) -> None:
        self._populate_mixed_dataset()

        # 1. Test live-downloaded send.ps1
        st, ps_code = self._http("GET", f"/send.ps1?token={self.TOKEN}")
        self.assertEqual(st, 200)
        self.assertNotIn(b"__DEFAULT_SERVER__", ps_code)
        ps_dl = self.tmp / "warplane_send.ps1"
        ps_dl.write_bytes(ps_code)

        res = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-File", str(ps_dl), "-Source", str(self.src), "-Streams", "8", "-VerifyAfter",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        self.assertIn("0 mismatches", res.stdout)
        self._assert_mirrors_exact()

        # 2. If WarpLane-Sender.exe has been compiled, test it on a new file + verify-only
        sender_exe = REPO_ROOT / "dist" / "WarpLane-Sender.exe"
        if sender_exe.is_file():
            (self.src / "native_exe_check.txt").write_text("verified via native C# exe! " * 500, encoding="utf-8")
            res_exe = subprocess.run(
                [
                    str(sender_exe),
                    "--source", str(self.src),
                    "--server", self.BASE,
                    "--token", self.TOKEN,
                    "--streams", "4",
                    "--verify-after",
                ],
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(res_exe.returncode, 0, res_exe.stdout + "\n" + res_exe.stderr)
            self.assertIn("0 mismatches", res_exe.stdout)
            self._assert_mirrors_exact()


if __name__ == "__main__":
    unittest.main(verbosity=2)
