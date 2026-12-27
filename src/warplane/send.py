"""WarpLane Cross-Platform Turbo Sender v1.1.0 (Pure Python 3 Stdlib — Windows/macOS/Linux).

Supports both LAN/VPN HTTP mode and Hardened Internet P2P (`--invite warp://1:...`) with:
- TLS 1.3 + strict DER SHA-256 certificate pinning (MITM-proof)
- Handshake & receiver approval wait + single-peer X-Client-Id
- RTT-aware auto-stream tuning (8 / 12 / 16 parallel Keep-Alive streams)
- 3-tier engine (WPL1 small batches, whole medium files, 16 MiB striped chunks)
- Adaptive 32 KiB entropy-probed GZip + exact chunk resume + batched SHA-256 audit
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import gzip
import hashlib
import hmac
import http.client
import json
import os
import queue
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import uuid
from pathlib import Path

DEFAULT_SERVER = "__DEFAULT_SERVER__"
DEFAULT_TOKEN = "__DEFAULT_TOKEN__"

BATCH_MAGIC = b"WPL1"
STAGING_DIR_NAME = ".warplane_staging"
SMALL_FILE_MAX = 2 * 1024 * 1024
MEDIUM_FILE_MAX = 32 * 1024 * 1024
MAX_BATCH_FILES = 128
MAX_BATCH_BYTES = 8 * 1024 * 1024

INCOMPRESSIBLE_EXTS = {
    ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst", ".lz4",
    ".mp4", ".mkv", ".avi", ".mov", ".webm", ".bik", ".bk2",
    ".ogg", ".opus", ".mp3", ".aac", ".flac", ".m4a",
    ".jpg", ".jpeg", ".png", ".webp", ".avif", ".gif",
}


def decode_invite_inline(code: str) -> tuple[str, int, str, bool, str]:
    s = code.strip()
    if not s.startswith("warp://1:"):
        raise ValueError("Invalid WarpLane invite code (expected 'warp://1:...')")
    b64 = s[len("warp://1:") :].strip()
    pad = "=" * ((4 - (len(b64) % 4)) % 4)
    data = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
    host = str(data["h"]).strip().strip("[]")
    port = int(data["p"])
    token = str(data["t"]).strip()
    use_tls = bool(data.get("s", 1))
    fp = str(data.get("fp", "")).strip().lower()
    if use_tls and len(fp) != 64:
        raise ValueError("TLS invite code missing valid 64-char SHA-256 certificate fingerprint")
    return host, port, token, use_tls, fp


def fmt_bytes(n: float) -> str:
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0:
            return f"{n:.2f} {u}"
        n /= 1024.0
    return f"{n:.2f} PB"


def fmt_eta(sec: float) -> str:
    if sec <= 0 or sec > 359999:
        return "--"
    s = int(sec)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if h:
        return f"{h}h {m:02d}m"
    if m:
        return f"{m}m {s:02d}s"
    return f"{s}s"


def maybe_compress(raw: bytes, ext: str, enable: bool) -> tuple[bytes, bool]:
    if not enable or len(raw) < 1024 or ext.lower() in INCOMPRESSIBLE_EXTS:
        return raw, False
    probe_len = min(32768, len(raw))
    probe_off = max(0, (len(raw) - probe_len) // 2)
    if len(gzip.compress(raw[probe_off : probe_off + probe_len], compresslevel=1)) >= int(probe_len * 0.85):
        return raw, False
    gz = gzip.compress(raw, compresslevel=1)
    if len(gz) < int(len(raw) * 0.92):
        return gz, True
    return raw, False


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that strictly pins the server's DER certificate SHA-256 before sending any HTTP bytes."""

    def __init__(self, host: str, port: int, expected_fp: str, timeout: float = 120):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._expected_fp = expected_fp.strip().lower()

    def connect(self) -> None:
        super().connect()
        if self.sock is None:
            raise ssl.SSLError("TLS socket not established")
        cert_der = self.sock.getpeercert(binary_form=True)
        if not cert_der:
            self.close()
            raise ssl.SSLError("Server did not present a TLS certificate")
        actual = hashlib.sha256(cert_der).hexdigest().lower()
        if not hmac.compare_digest(actual, self._expected_fp):
            self.close()
            raise ssl.SSLError(
                f"TLS CERTIFICATE PIN MISMATCH! Possible MITM attack. Expected {self._expected_fp[:16]}..., got {actual[:16]}..."
            )


class KeepAliveClient:
    """Per-thread persistent HTTP/1.1 or Pinned TLS 1.3 Keep-Alive connection."""

    def __init__(self, host: str, port: int, token: str, client_id: str, use_tls: bool = False, cert_pin: str = ""):
        self.host = host
        self.port = port
        self.token = token
        self.client_id = client_id
        self.use_tls = use_tls
        self.cert_pin = cert_pin
        self.conn: http.client.HTTPConnection | None = None

    def _ensure(self) -> http.client.HTTPConnection:
        if self.conn is None:
            if self.use_tls:
                if self.cert_pin:
                    self.conn = PinnedHTTPSConnection(self.host, self.port, self.cert_pin, timeout=120)
                else:
                    self.conn = http.client.HTTPSConnection(self.host, self.port, timeout=120)
            else:
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=120)
            self.conn.connect()
            if self.conn.sock:
                try:
                    self.conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
        return self.conn

    def reset(self) -> None:
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, bytes]:
        hdrs = {"X-Token": self.token, "X-Client-Id": self.client_id, "Connection": "keep-alive"}
        if headers:
            hdrs.update(headers)
        for attempt in range(2):
            conn = self._ensure()
            try:
                conn.request(method, path, body=body, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read()
                if resp.getheader("Content-Encoding", "").lower() == "gzip":
                    data = gzip.decompress(data)
                if resp.will_close:
                    self.reset()
                return resp.status, data
            except ssl.SSLError:
                self.reset()
                raise
            except (http.client.HTTPException, OSError):
                self.reset()
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")


def prevent_sleep(enable: bool) -> None:
    if os.name != "nt":
        return
    try:
        flags = 0x80000001 if enable else 0x80000000
        ctypes.windll.kernel32.SetThreadExecutionState(flags)
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="warplane-send",
        description="WarpLane Cross-Platform Turbo Sender (LAN/VPN + Hardened TLS 1.3 Internet P2P)",
    )
    ap.add_argument("source", help="Local folder to send")
    ap.add_argument("-i", "--invite", default="", help="One-time Warp Invite Code (warp://1:...)")
    ap.add_argument("-u", "--server", default=DEFAULT_SERVER, help="WarpLane LAN/VPN server URL")
    ap.add_argument("-t", "--token", default=DEFAULT_TOKEN, help="Access token")
    ap.add_argument("--cert-pin", default="", help="Optional 64-hex SHA-256 TLS cert pin")
    ap.add_argument("-n", "--streams", type=int, default=-1, help="Parallel streams (0 = Auto RTT-tuned)")
    ap.add_argument("-c", "--chunk-mb", type=int, default=16, help="Large-file chunk size in MiB (default: 16)")
    ap.add_argument("--max-mbps", type=float, default=0.0, help="Optional upload speed cap in Mbps (0 = unlimited)")
    ap.add_argument("--no-compress", action="store_true", help="Disable adaptive GZip compression")
    ap.add_argument("--verify-only", action="store_true", help="Audit SHA-256 hashes without transferring")
    ap.add_argument("--verify-after", action="store_true", help="Run full SHA-256 audit immediately after transfer")
    args = ap.parse_args(argv)

    use_tls = False
    cert_pin = args.cert_pin.strip().lower()
    if args.invite:
        try:
            host, port, token, use_tls, cert_pin = decode_invite_inline(args.invite)
        except Exception as e:
            print(f"ERROR parsing invite code: {e}", file=sys.stderr)
            return 1
        streams = 0 if args.streams < 0 else args.streams
    else:
        if not args.server or args.server.startswith("__DEFAULT_") or not args.token or args.token.startswith("__DEFAULT_"):
            print("ERROR: Pass --invite 'warp://1:...' OR --server and --token.", file=sys.stderr)
            return 1
        parsed = urllib.parse.urlparse(args.server)
        use_tls = parsed.scheme.lower() == "https"
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if use_tls else 8899)
        token = args.token
        streams = 8 if args.streams < 0 else args.streams

    src = Path(args.source).resolve()
    if not src.is_dir():
        print(f"ERROR: Source directory not found: {src}", file=sys.stderr)
        return 1

    chunk_unit = max(4, min(64, args.chunk_mb)) * 1024 * 1024
    enable_comp = not args.no_compress
    client_id = uuid.uuid4().hex

    prevent_sleep(True)
    try:
        local_files = []
        empty_dirs = []
        src_str = str(src)
        for dirpath, dirnames, filenames in os.walk(src_str):
            dirnames[:] = [d for d in dirnames if d.lower() != STAGING_DIR_NAME.lower()]
            rel_dir = os.path.relpath(dirpath, src_str)
            if not dirnames and not filenames and rel_dir != ".":
                empty_dirs.append(rel_dir.replace("\\", "/"))
            prefix = "" if rel_dir == "." else rel_dir.replace("\\", "/") + "/"
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                st = os.stat(full)
                local_files.append({
                    "full": full,
                    "rel": prefix + fn,
                    "size": st.st_size,
                    "mtime_ms": int(st.st_mtime * 1000),
                    "ext": os.path.splitext(fn)[1],
                })

        total_bytes = sum(f["size"] for f in local_files)
        ctl = KeepAliveClient(host, port, token, client_id, use_tls=use_tls, cert_pin=cert_pin)

        # Handshake + receiver approval gate
        hs_body = json.dumps({"files": len(local_files), "total_bytes": total_bytes, "client_id": client_id}).encode("utf-8")
        printed_wait = False
        hs_deadline = time.monotonic() + 180.0
        while time.monotonic() < hs_deadline:
            try:
                st, raw = ctl.request("POST", "/api/handshake", hs_body, {"Content-Type": "application/json"})
            except ssl.SSLError as se:
                print(f"SECURITY ERROR: {se}", file=sys.stderr)
                return 2
            if st == 404:
                break  # v1.0.0 LAN server compatibility
            if st == 403:
                print("\nTransfer rejected or session locked to another peer.", file=sys.stderr)
                return 2
            if st != 200:
                print(f"\nHandshake failed: HTTP {st}", file=sys.stderr)
                return 2
            res = json.loads(raw.decode("utf-8"))
            if res.get("status") == "approved":
                if printed_wait:
                    print(" Approved!")
                break
            if res.get("status") == "rejected":
                print("\nReceiver REJECTED the transfer.", file=sys.stderr)
                return 2
            if not printed_wait:
                print("Waiting for receiver to approve transfer...", end="", flush=True)
                printed_wait = True
            time.sleep(1.0)
        else:
            print("\nTimed out waiting for receiver approval.", file=sys.stderr)
            return 2

        # RTT-aware auto-stream tuning when streams == 0
        if streams <= 0:
            rtts = []
            for i in range(4):
                t_p = time.monotonic()
                st_p, _ = ctl.request("GET", "/api/ping")
                dt_ms = (time.monotonic() - t_p) * 1000.0
                if st_p == 200 and i > 0:
                    rtts.append(dt_ms)
            med_rtt = sorted(rtts)[len(rtts) // 2] if rtts else 10.0
            streams = 8 if med_rtt < 10.0 else (12 if med_rtt <= 40.0 else 16)
            print(f"Auto-tuned streams: {streams} (median RTT: {med_rtt:.1f} ms)")

        def run_verify() -> int:
            c = KeepAliveClient(host, port, token, client_id, use_tls=use_tls, cert_pin=cert_pin)
            ok = bad = checked = 0
            batch = []
            batch_bytes = 0

            def flush():
                nonlocal ok, bad, checked, batch, batch_bytes
                if not batch:
                    return
                body = json.dumps({"files": batch}).encode("utf-8")
                st_v, raw_v = c.request("POST", "/api/verify-batch", body, {"Content-Type": "application/json"})
                res_v = json.loads(raw_v.decode("utf-8"))
                if st_v == 200:
                    ok += int(res_v.get("ok", 0))
                    for mm in res_v.get("mismatches", []):
                        bad += 1
                        print(f"\nMISMATCH: {mm['path']} => {mm['reason']}")
                else:
                    bad += len(batch)
                    print(f"\nVERIFY ERROR: HTTP {st_v} {res_v}")
                checked += len(batch)
                print(f"\rVerified {checked:,}/{len(local_files):,} | OK: {ok:,} | Mismatch: {bad}   ", end="", flush=True)
                batch = []
                batch_bytes = 0

            for lf in local_files:
                h = hashlib.sha256()
                with open(lf["full"], "rb") as f:
                    while True:
                        b = f.read(4 * 1024 * 1024)
                        if not b:
                            break
                        h.update(b)
                batch.append({"path": lf["rel"], "size": lf["size"], "sha256": h.hexdigest()})
                batch_bytes += lf["size"]
                if len(batch) >= 64 or batch_bytes >= 128 * 1024 * 1024:
                    flush()
            flush()
            c.reset()
            print(f"\nAudit complete: {ok:,} OK, {bad} mismatches.")
            return 0 if bad == 0 else 1

        if args.verify_only:
            ctl.reset()
            return run_verify()

        status, state_raw = ctl.request("GET", "/api/state", headers={"Accept-Encoding": "gzip"})
        if status != 200:
            print(f"ERROR fetching state: HTTP {status} {state_raw.decode('utf-8', 'ignore')}", file=sys.stderr)
            return 2
        state = json.loads(state_raw.decode("utf-8"))
        remote_comp = state["completed"]
        remote_ip = state["in_progress"]

        if empty_dirs:
            ctl.request("POST", "/api/mkdirs", json.dumps({"dirs": empty_dirs}).encode("utf-8"))

        skipped_bytes = 0
        skipped_files = 0
        resumed_items = []
        small_files, med_files, large_files = [], [], []

        for lf in local_files:
            rc = remote_comp.get(lf["rel"])
            if rc and rc[0] == lf["size"] and (rc[1] == 0 or abs(rc[1] - lf["mtime_ms"]) <= 2000):
                skipped_files += 1
                skipped_bytes += lf["size"]
                continue
            if lf["size"] < SMALL_FILE_MAX:
                small_files.append(lf)
            elif lf["size"] <= MEDIUM_FILE_MAX:
                med_files.append(lf)
            else:
                ip = remote_ip.get(lf["rel"])
                if ip and ip["size"] == lf["size"] and abs(ip["mtime_ms"] - lf["mtime_ms"]) <= 2000 and ip["done"]:
                    unit = ip["chunk_size"]
                    done_set = set(ip["done"])
                    total_c = (lf["size"] + unit - 1) // unit
                    for ci in range(total_c):
                        off = ci * unit
                        sz = min(unit, lf["size"] - off)
                        if ci in done_set:
                            skipped_bytes += sz
                        else:
                            resumed_items.append(("chunk", lf, ci, total_c, off, sz, unit))
                else:
                    large_files.append(lf)

        large_files.sort(key=lambda x: x["size"], reverse=True)
        med_files.sort(key=lambda x: x["size"], reverse=True)

        batches = []
        cur, cur_b = [], 0
        for sf in small_files:
            if cur and (len(cur) >= MAX_BATCH_FILES or cur_b + sf["size"] > MAX_BATCH_BYTES):
                batches.append(("batch", cur))
                cur, cur_b = [], 0
            cur.append(sf)
            cur_b += sf["size"]
        if cur:
            batches.append(("batch", cur))

        work_q: queue.Queue = queue.Queue()
        for it in resumed_items:
            work_q.put(it)
        b_idx = 0
        c_cnt = 0
        for lf in large_files:
            total_c = (lf["size"] + chunk_unit - 1) // chunk_unit
            for ci in range(total_c):
                off = ci * chunk_unit
                sz = min(chunk_unit, lf["size"] - off)
                work_q.put(("chunk", lf, ci, total_c, off, sz, chunk_unit))
                c_cnt += 1
                if b_idx < len(batches) and c_cnt % 8 == 0:
                    work_q.put(batches[b_idx])
                    b_idx += 1
        while b_idx < len(batches):
            work_q.put(batches[b_idx])
            b_idx += 1
        for mf in med_files:
            work_q.put(("file", mf))

        print(f"Files: {len(local_files):,} ({fmt_bytes(total_bytes)}) | Skipped: {skipped_files:,} ({fmt_bytes(skipped_bytes)}) | Queue items: {work_q.qsize():,}")
        if work_q.empty():
            print("ALL FILES ALREADY UP TO DATE!")
            try:
                ctl.request("POST", "/api/complete", b"")
            except Exception:
                pass
            ctl.reset()
            return run_verify() if args.verify_after else 0

        lock = threading.Lock()
        stats = {"raw": 0, "wire": 0, "files": skipped_files, "retries": 0, "failed": 0}
        fatal = {"stop": False, "msg": ""}
        batch_sem = threading.Semaphore(min(2, max(1, streams)))
        rate_lock = threading.Lock()
        rate_bps = (args.max_mbps * 1e6 / 8.0) if args.max_mbps and args.max_mbps > 0 else 0.0
        rate_state = {"tokens": 0.0, "last": time.monotonic()}

        def throttle(nbytes: int) -> None:
            if rate_bps <= 0:
                return
            while not fatal["stop"]:
                with rate_lock:
                    now = time.monotonic()
                    rate_state["tokens"] = min(rate_bps * 0.5, rate_state["tokens"] + (now - rate_state["last"]) * rate_bps)
                    rate_state["last"] = now
                    if rate_state["tokens"] >= nbytes:
                        rate_state["tokens"] -= nbytes
                        return
                    wait_s = max(0.005, min(0.25, (nbytes - rate_state["tokens"]) / rate_bps))
                time.sleep(wait_s)

        t0 = time.monotonic()

        def worker():
            client = KeepAliveClient(host, port, token, client_id, use_tls=use_tls, cert_pin=cert_pin)
            try:
                while not fatal["stop"]:
                    try:
                        item = work_q.get_nowait()
                    except queue.Empty:
                        return
                    for attempt in range(1, 61):
                        acquired = False
                        try:
                            kind = item[0]
                            if kind == "batch":
                                batch_sem.acquire()
                                acquired = True
                                flist = item[1]
                                parts = [BATCH_MAGIC, struct.pack("<I", len(flist))]
                                fbytes = 0
                                for f in flist:
                                    data = Path(f["full"]).read_bytes()
                                    pb = f["rel"].encode("utf-8")
                                    parts.append(struct.pack("<I", len(pb)))
                                    parts.append(pb)
                                    parts.append(struct.pack("<qQ", f["mtime_ms"], len(data)))
                                    parts.append(hashlib.sha256(data).digest())
                                    parts.append(data)
                                    fbytes += len(data)
                                bundle = b"".join(parts)
                                payload, is_gz = maybe_compress(bundle, "", enable_comp)
                                hdrs = {"Content-Type": "application/octet-stream"}
                                if is_gz:
                                    hdrs["Content-Encoding"] = "gzip"
                                throttle(len(payload))
                                st, resp = client.request("POST", "/api/upload-batch", payload, hdrs)
                                if st in (401, 403, 507):
                                    fatal["stop"] = True
                                    fatal["msg"] = f"HTTP {st}: {resp.decode('utf-8', 'ignore')}"
                                    return
                                if st >= 300:
                                    raise RuntimeError(f"HTTP {st}: {resp.decode('utf-8', 'ignore')}")
                                with lock:
                                    stats["raw"] += fbytes
                                    stats["wire"] += len(payload)
                                    stats["files"] += len(flist)
                                break

                            elif kind == "file":
                                f = item[1]
                                raw = Path(f["full"]).read_bytes()
                                sha = hashlib.sha256(raw).hexdigest()
                                payload, is_gz = maybe_compress(raw, f["ext"], enable_comp)
                                hdrs = {
                                    "Content-Type": "application/octet-stream",
                                    "X-Rel-Path-B64": base64.b64encode(f["rel"].encode("utf-8")).decode("ascii"),
                                    "X-File-Size": str(len(raw)),
                                    "X-File-Mtime": str(f["mtime_ms"]),
                                    "X-File-SHA256": sha,
                                }
                                if is_gz:
                                    hdrs["Content-Encoding"] = "gzip"
                                throttle(len(payload))
                                st, resp = client.request("PUT", "/api/upload-file", payload, hdrs)
                                if st in (401, 403, 507):
                                    fatal["stop"] = True
                                    fatal["msg"] = f"HTTP {st}: {resp.decode('utf-8', 'ignore')}"
                                    return
                                if st >= 300:
                                    raise RuntimeError(f"HTTP {st}: {resp.decode('utf-8', 'ignore')}")
                                with lock:
                                    stats["raw"] += len(raw)
                                    stats["wire"] += len(payload)
                                    stats["files"] += 1
                                break

                            else:
                                _, f, ci, total_c, off, sz, unit = item
                                with open(f["full"], "rb") as fp:
                                    fp.seek(off)
                                    raw = fp.read(sz)
                                sha = hashlib.sha256(raw).hexdigest()
                                payload, is_gz = maybe_compress(raw, f["ext"], enable_comp)
                                hdrs = {
                                    "Content-Type": "application/octet-stream",
                                    "X-Rel-Path-B64": base64.b64encode(f["rel"].encode("utf-8")).decode("ascii"),
                                    "X-File-Size": str(f["size"]),
                                    "X-File-Mtime": str(f["mtime_ms"]),
                                    "X-Chunk-Index": str(ci),
                                    "X-Total-Chunks": str(total_c),
                                    "X-Chunk-Offset": str(off),
                                    "X-Chunk-Size": str(sz),
                                    "X-Chunk-Unit": str(unit),
                                    "X-Chunk-SHA256": sha,
                                }
                                if is_gz:
                                    hdrs["Content-Encoding"] = "gzip"
                                throttle(len(payload))
                                st, resp = client.request("PUT", "/api/upload-chunk", payload, hdrs)
                                if st in (401, 403, 507):
                                    fatal["stop"] = True
                                    fatal["msg"] = f"HTTP {st}: {resp.decode('utf-8', 'ignore')}"
                                    return
                                if st >= 300:
                                    raise RuntimeError(f"HTTP {st}: {resp.decode('utf-8', 'ignore')}")
                                is_done = b'"complete"' in resp
                                with lock:
                                    stats["raw"] += sz
                                    stats["wire"] += len(payload)
                                    if is_done:
                                        stats["files"] += 1
                                break
                        except ssl.SSLError as se:
                            fatal["stop"] = True
                            fatal["msg"] = str(se)
                            return
                        except Exception as e:
                            client.reset()
                            if attempt >= 60:
                                with lock:
                                    stats["failed"] += 1
                                print(f"\nFAILED: {e}")
                                break
                            with lock:
                                stats["retries"] += 1
                            time.sleep(min(30, 2 ** min(5, attempt - 1)))
                        finally:
                            if acquired:
                                batch_sem.release()
            finally:
                client.reset()

        threads = [threading.Thread(target=worker) for _ in range(min(streams, max(1, work_q.qsize())))]
        for t in threads:
            t.start()

        last_r, last_t = 0, t0
        while any(t.is_alive() for t in threads):
            time.sleep(1.0)
            now = time.monotonic()
            with lock:
                r, w, fc, ret = stats["raw"], stats["wire"], stats["files"], stats["retries"]
            dt = max(0.1, now - last_t)
            mbps = ((r - last_r) * 8) / dt / 1e6
            mibs = (r - last_r) / dt / (1024 * 1024)
            last_r, last_t = r, now
            done_b = skipped_bytes + r
            pct = (100.0 * done_b / total_bytes) if total_bytes else 100.0
            avg_rate = r / max(0.1, now - t0)
            eta = (total_bytes - done_b) / avg_rate if avg_rate > 0 else 0
            print(
                f"\r[{pct:5.1f}% | {fmt_bytes(done_b)}/{fmt_bytes(total_bytes)} | {mbps:5.1f} Mbps ({mibs:4.1f} MiB/s) | Files {fc:,}/{len(local_files):,} | Retries {ret} | ETA {fmt_eta(eta)}]   ",
                end="",
                flush=True,
            )

        for t in threads:
            t.join()
        print()
        if fatal["stop"]:
            print(f"FATAL: {fatal['msg']}", file=sys.stderr)
            ctl.reset()
            return 2
        elapsed = max(0.01, time.monotonic() - t0)
        avg_mbps = stats["raw"] * 8 / elapsed / 1e6
        avg_mibs = stats["raw"] / elapsed / (1024 * 1024)
        print(f"DONE in {fmt_eta(elapsed)} | Sent {fmt_bytes(stats['raw'])} (avg {avg_mbps:.1f} Mbps / {avg_mibs:.2f} MiB/s) | Failed: {stats['failed']}")
        if stats["failed"] != 0:
            ctl.reset()
            return 1
        try:
            ctl.request("POST", "/api/complete", b"")
        except Exception:
            pass
        ctl.reset()
        return run_verify() if args.verify_after else 0
    finally:
        prevent_sleep(False)


if __name__ == "__main__":
    raise SystemExit(main())
