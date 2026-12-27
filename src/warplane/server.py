"""WarpLane Receiver Server — Multi-Tier High-Speed Transfer Engine & Hardened Internet P2P.

Pure Python 3 standard library for LAN/VPN mode (zero external dependencies).
Hardened Internet P2P Mode adds:
- Ephemeral TLS 1.3 certificate + SHA-256 certificate pinning inside `warp://1:...` Invite Codes
- Pure-stdlib UPnP IGD + NAT-PMP (RFC 6886) + IPv6 Direct with rolling 10-min leases & auto-teardown
- Strict Split Surface: Localhost (127.0.0.1) Dashboard vs. Public TLS Binary-Only Transfer Port
- Silent drop on bad auth / unknown paths, per-IP auto-ban, single-peer lock, and Receiver Accept/Reject Gate
"""

from __future__ import annotations

import argparse
import base64
import collections
import ctypes
import gzip
import hashlib
import hmac
import html
import json
import os
import secrets
import shutil
import socket
import sqlite3
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from warplane import __version__
from warplane.invite import encode_invite
from warplane.nat import NatMappingSession, NatResult, pick_ephemeral_port
from warplane.tls_util import EphemeralCert, create_server_ssl_context, generate_ephemeral_cert

STAGING_DIR_NAME = ".warplane_staging"
BATCH_MAGIC = b"WPL1"
DEFAULT_PORT = 8899
DEFAULT_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB striped chunks
STREAM_BUF_SIZE = 1024 * 1024          # 1 MiB socket read buffer
MAX_SINGLE_PAYLOAD = 96 * 1024 * 1024  # 96 MiB safety cap per HTTP body
SPEEDTEST_BUF = b"\x00" * (1024 * 1024)

WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}


def get_resource_dir() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass = Path(sys._MEIPASS)
        if (meipass / "warplane").is_dir():
            return meipass / "warplane"
        return meipass
    return Path(__file__).resolve().parent


def get_exe_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def detect_local_ips() -> list[str]:
    ips: list[str] = []

    def _add(ip: str) -> None:
        if not ip or ip.startswith("127.") or ip.startswith("169.254.") or ip == "0.0.0.0":
            return
        if ip not in ips:
            ips.append(ip)

    for target in (("1.1.1.1", 80), ("10.255.255.255", 1), ("192.168.1.1", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(target)
                _add(s.getsockname()[0])
        except OSError:
            pass

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            _add(info[4][0])
    except OSError:
        pass

    return ips or ["127.0.0.1"]


def load_or_create_token(config_file: Path, port: int, explicit_token: str | None = None, ephemeral: bool = False) -> str:
    if explicit_token:
        return explicit_token.strip()
    if ephemeral:
        return secrets.token_urlsafe(24)  # Fresh 192-bit one-time session secret
    if config_file.exists():
        try:
            data = json.loads(config_file.read_text(encoding="utf-8"))
            if data.get("token"):
                return str(data["token"])
        except Exception:
            pass
    tok = secrets.token_urlsafe(16)
    try:
        config_file.parent.mkdir(parents=True, exist_ok=True)
        config_file.write_text(json.dumps({"token": tok, "port": port}, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass
    return tok


def format_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0:
            return f"{n:.2f} {unit}"
        n /= 1024.0
    return f"{n:.2f} PB"


def set_file_mtime(path: Path, mtime_ms: int) -> None:
    if mtime_ms and mtime_ms > 0:
        try:
            ts = mtime_ms / 1000.0
            os.utime(path, (ts, ts))
        except OSError:
            pass


def atomic_replace(src: Path, dst: Path) -> None:
    if dst.exists():
        try:
            os.chmod(dst, 0o666)
        except OSError:
            pass
    os.replace(src, dst)


def prevent_windows_sleep(enable: bool) -> None:
    if os.name != "nt":
        return
    try:
        es_continuous = 0x80000000
        es_system_required = 0x00000001
        flags = (es_continuous | es_system_required) if enable else es_continuous
        ctypes.windll.kernel32.SetThreadExecutionState(flags)
    except Exception:
        pass


class SecurityGate:
    """Rate limiting, IP auto-banning, single-peer session locking, and receiver transfer approval."""

    MAX_FAILS_PER_IP = 5
    MAX_GLOBAL_FAILS = 15

    def __init__(self, require_approval: bool = False, on_pending_callback=None) -> None:
        self._lock = threading.RLock()
        self.require_approval = require_approval
        self.on_pending_callback = on_pending_callback

        self._fails_by_ip: dict[str, int] = collections.defaultdict(int)
        self._banned_ips: set[str] = set()
        self._global_fails = 0
        self.lockdown = False

        # Single-peer lock & approval state
        self.locked_peer_ip: str | None = None
        self.locked_client_id: str | None = None
        self.approval_status: str = "approved" if not require_approval else "idle"  # idle | pending | approved | rejected
        self.pending_request: dict | None = None
        self.transfer_completed = False

    def is_banned(self, ip: str) -> bool:
        with self._lock:
            return self.lockdown or (ip in self._banned_ips)

    def record_auth_failure(self, ip: str) -> bool:
        """Record bad auth / probing attempt. Returns True if IP or server was just banned."""
        with self._lock:
            self._fails_by_ip[ip] += 1
            self._global_fails += 1
            newly_banned = False
            if self._fails_by_ip[ip] >= self.MAX_FAILS_PER_IP:
                if ip not in self._banned_ips:
                    self._banned_ips.add(ip)
                    newly_banned = True
            if self._global_fails >= self.MAX_GLOBAL_FAILS:
                self.lockdown = True
                newly_banned = True
            return newly_banned

    def register_handshake(self, peer_ip: str, client_id: str, file_count: int, total_bytes: int) -> tuple[bool, str]:
        """Handle sender handshake. Returns (allowed, status_string)."""
        notify_payload = None
        with self._lock:
            if self.locked_peer_ip is not None:
                if peer_ip != self.locked_peer_ip or (self.locked_client_id and client_id != self.locked_client_id):
                    return False, "locked_to_other_peer"
                return True, self.approval_status

            self.locked_peer_ip = peer_ip
            self.locked_client_id = client_id or "default"

            if not self.require_approval:
                self.approval_status = "approved"
                return True, "approved"

            self.approval_status = "pending"
            self.pending_request = {
                "peer_ip": peer_ip,
                "client_id": self.locked_client_id,
                "files": file_count,
                "total_bytes": total_bytes,
                "total_h": format_bytes(total_bytes),
                "requested_at": time.time(),
            }
            notify_payload = dict(self.pending_request)

        if notify_payload and self.on_pending_callback:
            try:
                self.on_pending_callback(notify_payload)
            except Exception:
                pass
        return True, "pending"

    def set_decision(self, accept: bool) -> dict:
        with self._lock:
            if accept:
                self.approval_status = "approved"
            else:
                self.approval_status = "rejected"
                if self.locked_peer_ip:
                    self._banned_ips.add(self.locked_peer_ip)
            return self.snapshot()

    def is_peer_authorized_for_transfer(self, peer_ip: str, client_id: str | None = None) -> bool:
        with self._lock:
            if self.lockdown or peer_ip in self._banned_ips:
                return False
            if not self.require_approval:
                if self.locked_peer_ip is not None and peer_ip != self.locked_peer_ip:
                    return False
                return True
            if self.approval_status != "approved":
                return False
            if self.locked_peer_ip is not None and peer_ip != self.locked_peer_ip:
                return False
            if self.locked_client_id and client_id and client_id != self.locked_client_id:
                return False
            return True

    def mark_complete(self) -> None:
        with self._lock:
            self.transfer_completed = True

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "require_approval": self.require_approval,
                "approval_status": self.approval_status,
                "pending_request": dict(self.pending_request) if self.pending_request else None,
                "locked_peer_ip": self.locked_peer_ip,
                "banned_count": len(self._banned_ips),
                "global_fails": self._global_fails,
                "lockdown": self.lockdown,
                "transfer_completed": self.transfer_completed,
            }


class DirCache:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._known: set[str] = set()

    def ensure(self, directory: Path) -> None:
        key = str(directory)
        if key in self._known:
            return
        directory.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._known.add(key)


class TransferStateStore:
    """Thread-safe SQLite WAL state store for crash-resilient resumable transfers."""

    def __init__(self, upload_root: Path, staging_dir: Path, db_path: Path) -> None:
        self.upload_root = upload_root
        self.staging_dir = staging_dir
        self.db_path = db_path
        self._db_lock = threading.Lock()
        self._file_locks_guard = threading.Lock()
        self._file_locks: dict[str, threading.Lock] = {}
        staging_dir.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False, timeout=60.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA temp_store=MEMORY;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._db_lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS completed_files (
                    rel_path TEXT PRIMARY KEY,
                    size INTEGER NOT NULL,
                    mtime_ms INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    completed_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS in_progress_files (
                    rel_path TEXT PRIMARY KEY,
                    size INTEGER NOT NULL,
                    mtime_ms INTEGER NOT NULL,
                    total_chunks INTEGER NOT NULL,
                    chunk_size INTEGER NOT NULL,
                    part_name TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS received_chunks (
                    rel_path TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    chunk_size INTEGER NOT NULL,
                    chunk_sha256 TEXT NOT NULL,
                    PRIMARY KEY (rel_path, chunk_index)
                );
                CREATE INDEX IF NOT EXISTS idx_chunks_rel ON received_chunks(rel_path);
                """
            )
            self._conn.commit()

    def get_file_lock(self, rel_path: str) -> threading.Lock:
        with self._file_locks_guard:
            lk = self._file_locks.get(rel_path)
            if lk is None:
                lk = threading.Lock()
                self._file_locks[rel_path] = lk
            return lk

    def release_file_lock_if_unused(self, rel_path: str) -> None:
        with self._file_locks_guard:
            lk = self._file_locks.get(rel_path)
            if lk is not None and not lk.locked():
                self._file_locks.pop(rel_path, None)

    def mark_completed_many(self, rows: list[tuple[str, int, int, str]]) -> None:
        now = time.time()
        with self._db_lock:
            self._conn.executemany(
                "INSERT OR REPLACE INTO completed_files (rel_path, size, mtime_ms, sha256, completed_at) VALUES (?, ?, ?, ?, ?)",
                [(r, s, m, h, now) for (r, s, m, h) in rows],
            )
            rels = [(r,) for (r, _, _, _) in rows]
            self._conn.executemany("DELETE FROM in_progress_files WHERE rel_path = ?", rels)
            self._conn.executemany("DELETE FROM received_chunks WHERE rel_path = ?", rels)
            self._conn.commit()

    def mark_completed(self, rel_path: str, size: int, mtime_ms: int, sha256_hex: str) -> None:
        self.mark_completed_many([(rel_path, size, mtime_ms, sha256_hex)])

    def is_completed(self, rel_path: str, size: int, mtime_ms: int) -> bool:
        with self._db_lock:
            row = self._conn.execute(
                "SELECT size, mtime_ms FROM completed_files WHERE rel_path = ?",
                (rel_path,),
            ).fetchone()
        if row is None:
            return False
        return row[0] == size and abs(row[1] - mtime_ms) <= 2000

    def ensure_in_progress(
        self, rel_path: str, file_size: int, mtime_ms: int, total_chunks: int, chunk_unit: int
    ) -> Path:
        part_name = hashlib.sha1(rel_path.encode("utf-8")).hexdigest() + ".part"
        part_path = self.staging_dir / part_name
        now = time.time()

        with self._db_lock:
            row = self._conn.execute(
                "SELECT size, mtime_ms, total_chunks, chunk_size, part_name FROM in_progress_files WHERE rel_path = ?",
                (rel_path,),
            ).fetchone()

            need_reset = False
            if row is None:
                need_reset = True
            else:
                old_size, old_mtime, old_total, old_unit, old_part = row
                if (
                    old_size != file_size
                    or abs(old_mtime - mtime_ms) > 2000
                    or old_total != total_chunks
                    or old_unit != chunk_unit
                    or not (self.staging_dir / old_part).exists()
                ):
                    need_reset = True
                else:
                    part_path = self.staging_dir / old_part

            if need_reset:
                self._conn.execute("DELETE FROM received_chunks WHERE rel_path = ?", (rel_path,))
                self._conn.execute(
                    "INSERT OR REPLACE INTO in_progress_files "
                    "(rel_path, size, mtime_ms, total_chunks, chunk_size, part_name, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (rel_path, file_size, mtime_ms, total_chunks, chunk_unit, part_name, now),
                )
                self._conn.commit()
                self.staging_dir.mkdir(parents=True, exist_ok=True)
                with open(part_path, "wb") as f:
                    f.truncate(file_size)
            else:
                self._conn.execute(
                    "UPDATE in_progress_files SET updated_at = ? WHERE rel_path = ?",
                    (now, rel_path),
                )
                self._conn.commit()
        return part_path

    def record_chunk_and_check_complete(
        self, rel_path: str, chunk_index: int, chunk_size: int, chunk_sha256: str, total_chunks: int
    ) -> tuple[int, list[str] | None]:
        now = time.time()
        with self._db_lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO received_chunks (rel_path, chunk_index, chunk_size, chunk_sha256) "
                "VALUES (?, ?, ?, ?)",
                (rel_path, chunk_index, chunk_size, chunk_sha256),
            )
            self._conn.execute(
                "UPDATE in_progress_files SET updated_at = ? WHERE rel_path = ?",
                (now, rel_path),
            )
            self._conn.commit()
            rows = self._conn.execute(
                "SELECT chunk_index, chunk_sha256 FROM received_chunks WHERE rel_path = ? ORDER BY chunk_index ASC",
                (rel_path,),
            ).fetchall()
            count = len(rows)
            if count == total_chunks and rows[0][0] == 0 and rows[-1][0] == total_chunks - 1:
                return count, [r[1] for r in rows]
            return count, None

    def get_full_state_for_resume(self) -> dict:
        disk_files: dict[str, tuple[int, int]] = {}
        if self.upload_root.exists():
            root_str = str(self.upload_root)
            for dirpath, dirnames, filenames in os.walk(root_str):
                dirnames[:] = [d for d in dirnames if d.lower() != STAGING_DIR_NAME.lower()]
                rel_dir = os.path.relpath(dirpath, root_str)
                prefix = "" if rel_dir == "." else rel_dir.replace("\\", "/") + "/"
                for fn in filenames:
                    full = os.path.join(dirpath, fn)
                    try:
                        st = os.stat(full)
                        disk_files[prefix + fn] = (st.st_size, int(st.st_mtime * 1000))
                    except OSError:
                        pass

        with self._db_lock:
            db_completed = {
                r[0]: (r[1], r[2], r[3])
                for r in self._conn.execute("SELECT rel_path, size, mtime_ms, sha256 FROM completed_files")
            }
            in_prog_rows = self._conn.execute(
                "SELECT rel_path, size, mtime_ms, total_chunks, chunk_size, part_name FROM in_progress_files"
            ).fetchall()
            chunk_rows = self._conn.execute(
                "SELECT rel_path, chunk_index FROM received_chunks ORDER BY rel_path, chunk_index"
            ).fetchall()

        chunks_by_file: dict[str, list[int]] = collections.defaultdict(list)
        for rel, idx in chunk_rows:
            chunks_by_file[rel].append(idx)

        completed: dict[str, list] = {}
        stale_completed = []
        for rel, (sz, mt, _sha) in db_completed.items():
            disk = disk_files.get(rel)
            if disk is not None and disk[0] == sz:
                completed[rel] = [sz, mt]
            else:
                stale_completed.append((rel,))

        for rel, (sz, mt) in disk_files.items():
            if rel not in completed:
                completed[rel] = [sz, mt]

        in_progress: dict[str, dict] = {}
        stale_in_prog = []
        for rel, sz, mt, total_chunks, chunk_unit, part_name in in_prog_rows:
            part_path = self.staging_dir / part_name
            if part_path.exists() and rel not in completed:
                in_progress[rel] = {
                    "size": sz,
                    "mtime_ms": mt,
                    "total_chunks": total_chunks,
                    "chunk_size": chunk_unit,
                    "done": chunks_by_file.get(rel, []),
                }
            else:
                stale_in_prog.append((rel,))

        if stale_completed or stale_in_prog:
            with self._db_lock:
                if stale_completed:
                    self._conn.executemany("DELETE FROM completed_files WHERE rel_path = ?", stale_completed)
                if stale_in_prog:
                    self._conn.executemany("DELETE FROM in_progress_files WHERE rel_path = ?", stale_in_prog)
                    self._conn.executemany("DELETE FROM received_chunks WHERE rel_path = ?", stale_in_prog)
                self._conn.commit()

        return {
            "chunk_size": DEFAULT_CHUNK_SIZE,
            "free_bytes": shutil.disk_usage(self.upload_root).free,
            "completed": completed,
            "in_progress": in_progress,
        }

    def get_summary_status(self) -> dict:
        with self._db_lock:
            comp_count, comp_bytes = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM completed_files"
            ).fetchone()
            ip_rows = self._conn.execute(
                """
                SELECT ip.rel_path, ip.size, ip.total_chunks,
                       (SELECT COUNT(*) FROM received_chunks rc WHERE rc.rel_path = ip.rel_path) AS done_cnt,
                       (SELECT COALESCE(SUM(rc.chunk_size), 0) FROM received_chunks rc WHERE rc.rel_path = ip.rel_path) AS done_bytes
                FROM in_progress_files ip
                ORDER BY ip.updated_at DESC
                LIMIT 20
                """
            ).fetchall()
            ip_total_bytes = self._conn.execute(
                "SELECT COALESCE(SUM(chunk_size), 0) FROM received_chunks"
            ).fetchone()[0]
            ip_count = self._conn.execute("SELECT COUNT(*) FROM in_progress_files").fetchone()[0]

        in_progress_list = [
            {
                "path": r[0],
                "size": r[1],
                "size_h": format_bytes(r[1]),
                "total_chunks": r[2],
                "done_chunks": r[3],
                "done_bytes": r[4],
                "pct": round((r[3] / max(1, r[2])) * 100.0, 1),
            }
            for r in ip_rows
        ]
        return {
            "completed_files": comp_count,
            "completed_bytes": comp_bytes,
            "in_progress_files": ip_count,
            "in_progress_bytes": ip_total_bytes,
            "total_received_bytes": comp_bytes + ip_total_bytes,
            "in_progress": in_progress_list,
        }

    def can_cleanup_staging(self) -> tuple[bool, int]:
        with self._db_lock:
            cnt = self._conn.execute("SELECT COUNT(*) FROM in_progress_files").fetchone()[0]
            return cnt == 0, cnt

    def close(self) -> None:
        with self._db_lock:
            self._conn.close()


class TransferTelemetry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[int, list[int]] = {}
        self.started_at = time.time()
        self.total_raw_bytes = 0
        self.total_wire_bytes = 0
        self.session_files_completed = 0
        self.session_chunks_received = 0
        self.session_batches_received = 0
        self.session_errors = 0
        self.peak_mbps = 0.0
        self._active: dict[int, dict] = {}
        self._recent: collections.deque = collections.deque(maxlen=25)
        self._next_id = 1

    def begin_stream(self, label: str, tier: str) -> int:
        with self._lock:
            sid = self._next_id
            self._next_id += 1
            self._active[sid] = {"label": label, "tier": tier, "started": time.time()}
            return sid

    def end_stream(self, sid: int) -> None:
        with self._lock:
            self._active.pop(sid, None)

    def record_recent(self, rel_path: str, size: int, tier: str) -> None:
        with self._lock:
            self._recent.appendleft({
                "path": rel_path,
                "size": size,
                "size_h": format_bytes(size),
                "tier": tier,
                "at": time.strftime("%H:%M:%S"),
            })

    def record_bytes(self, raw_bytes: int, wire_bytes: int) -> None:
        sec = int(time.time())
        with self._lock:
            self.total_raw_bytes += raw_bytes
            self.total_wire_bytes += wire_bytes
            b = self._buckets.get(sec)
            if b is None:
                self._buckets[sec] = [raw_bytes, wire_bytes]
                cutoff = sec - 90
                for old in [k for k in self._buckets if k < cutoff]:
                    del self._buckets[old]
            else:
                b[0] += raw_bytes
                b[1] += wire_bytes

    def record_event(self, files: int = 0, chunks: int = 0, batches: int = 0, errors: int = 0) -> None:
        with self._lock:
            self.session_files_completed += files
            self.session_chunks_received += chunks
            self.session_batches_received += batches
            self.session_errors += errors

    def snapshot(self) -> dict:
        now = int(time.time())
        with self._lock:
            raw_3s = 0
            wire_3s = 0
            for s in range(now - 3, now):
                b = self._buckets.get(s)
                if b:
                    raw_3s += b[0]
                    wire_3s += b[1]
            if raw_3s == 0 and now in self._buckets:
                raw_3s = self._buckets[now][0]
                wire_3s = self._buckets[now][1]
                div = 1.0
            else:
                div = 3.0

            raw_mbps = (raw_3s * 8.0) / div / 1e6
            wire_mbps = (wire_3s * 8.0) / div / 1e6
            raw_mbs = raw_3s / div / (1024 * 1024)
            if raw_mbps > self.peak_mbps:
                self.peak_mbps = raw_mbps

            history = []
            history_wire = []
            for s in range(now - 59, now + 1):
                b = self._buckets.get(s)
                history.append(round((b[0] * 8.0) / 1e6, 1) if b else 0.0)
                history_wire.append(round((b[1] * 8.0) / 1e6, 1) if b else 0.0)

            saved_bytes = max(0, self.total_raw_bytes - self.total_wire_bytes)
            saved_pct = round((saved_bytes / self.total_raw_bytes) * 100.0, 1) if self.total_raw_bytes > 0 else 0.0
            active_list = list(self._active.values())[:16]

            return {
                "raw_mbps": round(raw_mbps, 1),
                "wire_mbps": round(wire_mbps, 1),
                "raw_mbs": round(raw_mbs, 2),
                "peak_mbps": round(self.peak_mbps, 1),
                "session_raw_bytes": self.total_raw_bytes,
                "session_wire_bytes": self.total_wire_bytes,
                "compression_saved_bytes": saved_bytes,
                "compression_saved_pct": saved_pct,
                "session_files": self.session_files_completed,
                "session_chunks": self.session_chunks_received,
                "session_batches": self.session_batches_received,
                "session_errors": self.session_errors,
                "active_streams": len(self._active),
                "active": active_list,
                "recent": list(self._recent),
                "history_mbps": history,
                "history_wire_mbps": history_wire,
                "uptime_sec": int(time.time() - self.started_at),
            }


class WarpLaneContext:
    """Self-contained server runtime context for LAN/VPN or Hardened Internet P2P mode."""

    def __init__(
        self,
        upload_root: Path,
        host: str = "0.0.0.0",
        port: int = DEFAULT_PORT,
        token: str | None = None,
        config_file: Path | None = None,
        min_free_gb: float = 5.0,
        log_callback=None,
        internet_mode: bool = False,
        p2p_port: int | None = None,
        require_approval: bool | None = None,
        on_pending_callback=None,
        on_complete_callback=None,
        use_upnp: bool = True,
        external_host_override: str | None = None,
        auto_close: bool = False,
    ) -> None:
        self.upload_root = upload_root.resolve()
        self.host = host
        self.port = port
        self.internet_mode = internet_mode
        self.p2p_port = p2p_port or (pick_ephemeral_port() if internet_mode else port)
        self.use_upnp = use_upnp
        self.external_host_override = (external_host_override or "").strip()
        self.auto_close = auto_close
        self.on_complete_callback = on_complete_callback

        self.staging_dir = self.upload_root / STAGING_DIR_NAME
        self.db_path = self.staging_dir / "state.db"
        self.config_file = config_file or (Path.cwd() / "warplane_config.json")
        self.token = load_or_create_token(
            self.config_file,
            port,
            explicit_token=token,
            ephemeral=internet_mode and not bool(token),
        )
        self.min_free_bytes = int(max(0.1, min_free_gb) * (1024 ** 3))
        self.resource_dir = get_resource_dir()
        self.exe_dir = get_exe_dir()
        self.log_callback = log_callback

        self.upload_root.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)

        self.dir_cache = DirCache()
        self.state = TransferStateStore(self.upload_root, self.staging_dir, self.db_path)
        self.telemetry = TransferTelemetry()
        self.local_ips = detect_local_ips()

        need_approval = internet_mode if require_approval is None else require_approval
        self.security = SecurityGate(require_approval=need_approval, on_pending_callback=on_pending_callback)

        # Internet P2P runtime artifacts (initialized on server start)
        self.ephemeral_cert: EphemeralCert | None = None
        self.nat_session: NatMappingSession | None = None
        self.nat_result: NatResult | None = None
        self.invite_code: str = ""
        self.ipv6_invite_code: str = ""

    def log(self, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        if self.log_callback:
            try:
                self.log_callback(line)
                return
            except Exception:
                pass
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    def safe_dest_path(self, rel_path: str) -> tuple[str, Path]:
        norm = rel_path.replace("\\", "/").lstrip("/")
        if not norm:
            raise ValueError("Empty path")
        if any(ord(ch) < 32 for ch in norm):
            raise ValueError("Control characters forbidden in path")
        parts = [p for p in norm.split("/") if p not in ("", ".")]
        if not parts:
            raise ValueError("Empty path")
        for p in parts:
            if p == ".." or ":" in p:
                raise ValueError("Invalid path traversal or alternate data stream")
            if p.endswith(" ") or p.endswith("."):
                raise ValueError(f"Unsafe trailing dot/space in path segment: {p!r}")
            stem = p.split(".", 1)[0].upper()
            if stem in WINDOWS_RESERVED_NAMES:
                raise ValueError(f"Reserved Windows device name forbidden: {p!r}")
        if parts[0].lower() == STAGING_DIR_NAME.lower():
            raise ValueError("Reserved staging directory")
        canonical_rel = "/".join(parts)
        dest = (self.upload_root / Path(*parts)).resolve()
        if self.upload_root not in dest.parents:
            raise ValueError("Path escapes destination root")
        return canonical_rel, dest

    def check_disk_headroom(self, needed_bytes: int = 0) -> None:
        free = shutil.disk_usage(self.upload_root).free
        if free - needed_bytes < self.min_free_bytes:
            raise OSError(f"Low disk space: {free / (1024 ** 3):.2f} GiB free")

    def find_sender_exe(self) -> Path | None:
        for base in (self.exe_dir, self.resource_dir, Path.cwd() / "dist"):
            cand = base / "WarpLane-Sender.exe"
            if cand.is_file():
                return cand
        return None

    def close(self) -> None:
        if self.nat_session is not None:
            try:
                self.nat_session.close()
            except Exception:
                pass
            self.nat_session = None
        if self.ephemeral_cert is not None:
            try:
                self.ephemeral_cert.cleanup()
            except Exception:
                pass
            self.ephemeral_cert = None
        self.state.close()


def render_dashboard_html(ctx: WarpLaneContext, request_host: str) -> str:
    candidate_hosts: list[str] = []
    if request_host:
        candidate_hosts.append(request_host)
    for ip in ctx.local_ips:
        hp = f"{ip}:{ctx.port}"
        if hp not in candidate_hosts:
            candidate_hosts.append(hp)
    default_host = candidate_hosts[0]
    has_sender_exe = ctx.find_sender_exe() is not None
    mode_badge = "INTERNET P2P &bull; TLS 1.3" if ctx.internet_mode else "LAN / VPN MODE"
    mode_cls = "badge-p2p" if ctx.internet_mode else "badge"

    internet_card_html = ""
    if ctx.internet_mode:
        nat_details = html.escape(ctx.nat_result.details) if ctx.nat_result else "TLS 1.3 Ephemeral Listener"
        nat_warn = (
            f'<div class="warn-box">{html.escape(ctx.nat_result.warning)}</div>'
            if (ctx.nat_result and ctx.nat_result.warning)
            else ""
        )
        fp_short = (ctx.ephemeral_cert.fingerprint_sha256[:20] + "...") if ctx.ephemeral_cert else "--"
        share_msg = (
            "WarpLane Direct P2P Transfer Ready!\n"
            "1. Download WarpLane-Sender.exe: https://github.com/evilphilosopher/warplane/releases/latest\n"
            f"2. Double-click it, pick your folder, and paste this one-time Invite Code:\n{ctx.invite_code}"
        )
        ipv6_block = ""
        if ctx.ipv6_invite_code:
            ipv6_block = (
                '<div class="status" style="margin-top:10px;"><b>Direct IPv6 Invite Code:</b></div>'
                f'<pre id="invite-v6">{html.escape(ctx.ipv6_invite_code)}</pre>'
                '<button class="btn2" onclick="copyEl(\'invite-v6\', this)">Copy IPv6 Invite</button>'
            )
        internet_card_html = f"""
  <div class="card card-p2p">
    <h2><span>Internet P2P Mode Active <span class="badge-p2p">TLS 1.3 Pinned &bull; Port {ctx.p2p_port}</span></span><span class="status" style="margin:0;">Cert Pin: <code>{html.escape(fp_short)}</code></span></h2>
    <div class="sub">
      {nat_details}<br>
      <b>Zero-Trust Split Surface:</b> Dashboard is locked strictly to <code>127.0.0.1</code>.
      Public port accepts <b>only</b> authenticated TLS 1.3 binary transfers (silent drop + auto-ban + single-peer lock).
    </div>
    {nat_warn}
    <div id="approval-box" class="approval-box" style="display:none;">
      <div class="approval-title">Incoming Internet Transfer Request</div>
      <div id="approval-text" style="margin-bottom:10px; font-size:0.92rem;"></div>
      <div class="row">
        <button class="btn-ok" onclick="decideTransfer(true)">Accept Transfer</button>
        <button class="btn-danger" onclick="decideTransfer(false)">Reject &amp; Block Peer</button>
      </div>
    </div>
    <div class="status" style="margin-top:12px;"><b>One-Time Warp Invite Code</b> (share privately via WhatsApp / Discord / Signal):</div>
    <pre id="invite-main">{html.escape(ctx.invite_code)}</pre>
    <textarea id="share-msg" style="display:none;">{html.escape(share_msg)}</textarea>
    <div class="row">
      <button class="btn-ok" onclick="copyEl('invite-main', this)">Copy Invite Code</button>
      <button class="btn-purple" onclick="copyVal('share-msg', this)">Copy Share Message for Friend</button>
      <button class="btn2" onclick="copyEl('invite-cli', this)">Copy CLI Command</button>
    </div>
    <pre id="invite-cli">WarpLane-Sender.exe --source "D:\\FolderToSend" --invite "{html.escape(ctx.invite_code)}"</pre>
    {ipv6_block}
  </div>
"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WarpLane v{html.escape(__version__)} — Transfer Dashboard</title>
<style>
  :root {{
    --bg: #060a12; --card: #0e1624; --card2: #0a101b; --border: #1c2a42;
    --text: #e6edf7; --muted: #8b9bb4; --accent: #3b82f6; --accent2: #10b981;
    --purple: #8b5cf6; --warn: #f59e0b; --danger: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: radial-gradient(circle at 12% 0%, #11203a 0%, var(--bg) 42%), var(--bg);
    color: var(--text); padding: 20px 16px 56px;
  }}
  .wrap {{ max-width: 1100px; margin: 0 auto; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 12px; margin-bottom: 18px; }}
  h1 {{ margin: 0; font-size: 1.65rem; letter-spacing: -0.025em; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .live-dot {{ width: 10px; height: 10px; border-radius: 50%; background: var(--accent2); box-shadow: 0 0 12px var(--accent2); animation: pulse 2s infinite; }}
  @keyframes pulse {{ 0%, 100% {{ opacity: 1; transform: scale(1); }} 50% {{ opacity: 0.45; transform: scale(0.85); }} }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 99px; font-size: 0.72rem; font-weight: 700; background: #3b82f622; color: #60a5fa; border: 1px solid #3b82f655; letter-spacing: 0.03em; }}
  .badge-p2p {{ display: inline-block; padding: 3px 10px; border-radius: 99px; font-size: 0.72rem; font-weight: 700; background: #10b98122; color: #34d399; border: 1px solid #10b98155; letter-spacing: 0.03em; }}
  .sub {{ color: var(--muted); font-size: 0.87rem; margin-top: 5px; line-height: 1.5; }}
  .warn-box {{ margin-top: 10px; padding: 10px 14px; border-radius: 9px; background: #78350f44; border: 1px solid #f59e0b88; color: #fde68a; font-size: 0.85rem; }}
  .done-banner {{ display: none; margin-bottom: 16px; padding: 14px 18px; border-radius: 12px; background: linear-gradient(135deg, #064e3b88, #0f172a); border: 1px solid #10b981; font-weight: 600; color: #6ee7b7; }}
  .approval-box {{ margin-top: 12px; padding: 14px 16px; border-radius: 10px; background: #1c2538; border: 1px solid #f59e0b; box-shadow: 0 0 24px #f59e0b22; }}
  .approval-title {{ font-weight: 700; color: #fbbf24; margin-bottom: 6px; font-size: 0.96rem; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px; margin-bottom: 16px; box-shadow: 0 6px 24px rgba(0,0,0,0.28); }}
  .card-p2p {{ border-color: #10b98188; background: linear-gradient(180deg, #0e1e24 0%, var(--card) 100%); }}
  .card h2 {{ margin: 0 0 12px; font-size: 1.05rem; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }}
  .grid4 {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 11px; margin: 10px 0; }}
  .grid3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 11px; margin: 10px 0; }}
  .grid2 {{ display: grid; grid-template-columns: 1.2fr 1fr; gap: 14px; }}
  .metric {{ background: var(--card2); border: 1px solid var(--border); border-radius: 11px; padding: 13px 12px; text-align: center; transition: border-color 0.2s; }}
  .metric:hover {{ border-color: #2f456b; }}
  .metric .label {{ color: var(--muted); font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }}
  .metric .val {{ font-size: 1.42rem; font-weight: 800; margin-top: 5px; color: var(--accent2); letter-spacing: -0.02em; }}
  .metric .subv {{ font-size: 0.75rem; color: var(--muted); margin-top: 3px; }}
  button {{ background: var(--accent); color: #fff; border: 0; border-radius: 8px; padding: 8px 14px; font-size: 0.85rem; font-weight: 600; cursor: pointer; transition: transform 0.1s, filter 0.15s; }}
  button:hover {{ filter: brightness(1.1); transform: translateY(-1px); }}
  button:disabled {{ opacity: 0.5; cursor: wait; transform: none; }}
  .btn2 {{ background: #182336; border: 1px solid var(--border); }}
  .btn-ok {{ background: #059669; }}
  .btn-purple {{ background: #7c3aed; }}
  .btn-danger {{ background: #dc2626; }}
  .ip-pill {{ background: #141f31; border: 1px solid var(--border); color: var(--muted); padding: 5px 11px; border-radius: 99px; font-size: 0.77rem; cursor: pointer; }}
  .ip-pill.active {{ background: #1d4ed833; border-color: var(--accent); color: #93c5fd; }}
  .tabs {{ display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 10px; }}
  .tab {{ background: #141f31; border: 1px solid var(--border); color: var(--muted); padding: 6px 12px; border-radius: 8px; font-size: 0.82rem; font-weight: 600; cursor: pointer; }}
  .tab.active {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
  .tab-pane {{ display: none; }}
  .tab-pane.active {{ display: block; }}
  .bar {{ width: 100%; height: 9px; background: var(--card2); border-radius: 99px; overflow: hidden; margin-top: 8px; }}
  .bar > div {{ height: 100%; width: 0%; background: linear-gradient(90deg, var(--accent), var(--accent2)); transition: width 0.2s; }}
  pre {{ background: #060a12; border: 1px solid var(--border); border-radius: 9px; padding: 11px 13px; overflow-x: auto; font-size: 0.8rem; color: #c9d8ef; margin: 6px 0 10px; white-space: pre-wrap; word-break: break-all; }}
  .status {{ color: var(--muted); font-size: 0.83rem; margin-top: 6px; }}
  .row {{ display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }}
  select, input[type=text], input[type=search] {{ background: var(--card2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 7px 11px; font-size: 0.85rem; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; margin-top: 8px; }}
  th, td {{ text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  canvas {{ width: 100%; height: 118px; background: #070c15; border: 1px solid var(--border); border-radius: 10px; display: block; margin-top: 10px; }}
  .legend {{ display: flex; gap: 16px; font-size: 0.75rem; color: var(--muted); margin-top: 6px; }}
  .lg-dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 5px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.72rem; font-weight: 600; background: #1a2740; color: #93c5fd; margin: 2px 4px 2px 0; }}
  .tier-badge {{ display: inline-block; padding: 1px 6px; border-radius: 5px; font-size: 0.69rem; font-weight: 700; background: #10b98122; color: #34d399; }}
  .dropzone {{ border: 2px dashed var(--border); border-radius: 12px; padding: 22px; text-align: center; background: var(--card2); transition: border-color 0.2s, background 0.2s; }}
  .dropzone.drag {{ border-color: var(--accent2); background: #10b98114; }}
  @media (max-width: 780px) {{ .grid4, .grid3, .grid2 {{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1><span class="live-dot"></span> WarpLane <span class="{mode_cls}">{mode_badge}</span> <span class="badge">v{html.escape(__version__)}</span></h1>
      <div class="sub">Destination: <code>{html.escape(str(ctx.upload_root))}</code> &bull; SHA-256 Verified &bull; <span id="lv-uptime">Uptime 0s</span></div>
    </div>
    <div class="row" id="ip-selector"></div>
  </div>

  <div id="done-banner" class="done-banner">Transfer Complete — All files verified by SHA-256 and committed safely!</div>

  {internet_card_html}

  <div class="card">
    <h2>Live Telemetry Monitor <span class="status" id="live-streams" style="margin:0;">0 active streams</span></h2>
    <div class="grid4">
      <div class="metric"><div class="label">Effective Speed</div><div class="val" id="lv-mbps">0.0 Mbps</div><div class="subv" id="lv-mbs">0.00 MiB/s &bull; Peak 0.0</div></div>
      <div class="metric"><div class="label">Total Received</div><div class="val" id="lv-bytes">0 B</div><div class="subv" id="lv-files">0 files completed</div></div>
      <div class="metric"><div class="label">Compression Saved</div><div class="val" id="lv-saved">0 B</div><div class="subv" id="lv-wire">Wire: 0.0 Mbps (0%)</div></div>
      <div class="metric"><div class="label">Destination Free</div><div class="val" id="lv-free">-- GB</div><div class="subv" id="lv-err">0 errors &bull; 0 banned</div></div>
    </div>
    <canvas id="spark" width="1020" height="118"></canvas>
    <div class="legend">
      <span><span class="lg-dot" style="background:#10b981;"></span>Effective Speed (Uncompressed)</span>
      <span><span class="lg-dot" style="background:#3b82f6;"></span>Wire Speed (Compressed)</span>
    </div>
    <div id="active-tags" style="margin-top:8px;"></div>
    <div id="inprog-wrap" style="margin-top:10px; display:none;">
      <div class="status" style="font-weight:600; color:#e6edf3; margin-bottom:4px;">In-Progress Striped Large Files (16 MiB Chunks)</div>
      <table><thead><tr><th>File</th><th>Size</th><th>Chunks</th><th style="width:170px;">Progress</th></tr></thead><tbody id="inprog-body"></tbody></table>
    </div>
  </div>

  <div class="card">
    <h2>1. LAN / VPN Folder Push (Local Network)</h2>
    <div class="row" style="margin-bottom:10px;">
      <label class="status" style="margin:0;">Source folder:</label>
      <input type="text" id="src-path" value="D:\\FolderToSend" style="width:240px;" oninput="updateCommands()">
      <label class="status" style="margin:0;">Streams:</label>
      <select id="cmd-streams" onchange="updateCommands()">
        <option value="0">Auto (RTT-Tuned)</option>
        <option value="4">4</option>
        <option value="8" selected>8</option>
        <option value="12">12</option>
        <option value="16">16</option>
      </select>
      <label class="status" style="margin:0;">Speed Cap:</label>
      <select id="cmd-cap" onchange="updateCommands()">
        <option value="0" selected>Unlimited</option>
        <option value="50">50 Mbps</option>
        <option value="100">100 Mbps</option>
        <option value="250">250 Mbps</option>
        <option value="500">500 Mbps</option>
      </select>
    </div>
    <div class="tabs">
      <button class="tab active" onclick="showTab('exe', this)">Windows Standalone EXE (GUI + CLI)</button>
      <button class="tab" onclick="showTab('ps', this)">Windows PowerShell (Zero-Install)</button>
      <button class="tab" onclick="showTab('py', this)">macOS / Linux / Python 3</button>
      <button class="tab" onclick="showTab('verify', this)">SHA-256 Audit</button>
    </div>
    <div id="pane-exe" class="tab-pane active">
      <pre id="cmd-exe"></pre>
      <div class="row">
        <button onclick="copyEl('cmd-exe', this)">Copy EXE Command</button>
        <a id="dl-exe-link" style="display:{'inline-block' if has_sender_exe else 'none'}; text-decoration:none;"><button class="btn-ok" type="button">Download WarpLane-Sender.exe</button></a>
      </div>
    </div>
    <div id="pane-ps" class="tab-pane">
      <pre id="cmd-ps"></pre>
      <button onclick="copyEl('cmd-ps', this)">Copy PowerShell Command</button>
    </div>
    <div id="pane-py" class="tab-pane">
      <pre id="cmd-py"></pre>
      <button onclick="copyEl('cmd-py', this)">Copy Python Command</button>
    </div>
    <div id="pane-verify" class="tab-pane">
      <pre id="cmd-verify"></pre>
      <button onclick="copyEl('cmd-verify', this)">Copy Audit Command</button>
    </div>
  </div>

  <div class="grid2">
    <div class="card">
      <h2>2. Quick Browser Upload</h2>
      <div id="dropzone" class="dropzone">
        <div style="font-weight:600; margin-bottom:6px;">Drag &amp; drop files here, or pick files / a folder</div>
        <div class="row" style="justify-content:center; margin-top:8px;">
          <button class="btn2" type="button" onclick="document.getElementById('file-picker').click()">Select Files</button>
          <button class="btn2" type="button" onclick="document.getElementById('dir-picker').click()">Select Folder</button>
        </div>
        <input type="file" id="file-picker" multiple style="display:none" onchange="uploadBrowserFiles(this.files)">
        <input type="file" id="dir-picker" webkitdirectory directory multiple style="display:none" onchange="uploadBrowserFiles(this.files)">
        <div class="status" id="up-status">Ready (great for quick files from phone or laptop)</div>
        <div class="bar"><div id="up-bar"></div></div>
      </div>
    </div>

    <div class="card">
      <h2>3. Multi-Stream Speedtest</h2>
      <div class="grid3">
        <div class="metric"><div class="label">Ping</div><div class="val" id="m-ping" style="font-size:1.1rem;">-- ms</div></div>
        <div class="metric"><div class="label">Download</div><div class="val" id="m-dl" style="font-size:1.1rem;">-- Mbps</div></div>
        <div class="metric"><div class="label">Upload</div><div class="val" id="m-ul" style="font-size:1.1rem;">-- Mbps</div></div>
      </div>
      <div class="row">
        <select id="st-streams">
          <option value="1">1 Stream</option>
          <option value="4">4 Streams</option>
          <option value="8" selected>8 Streams</option>
          <option value="16">16 Streams</option>
        </select>
        <button id="btn-test" onclick="runSpeedtest()">Run Speedtest</button>
      </div>
      <div class="status" id="st-status">In-memory benchmark (zero disk wear)</div>
      <div class="bar"><div id="st-bar"></div></div>
    </div>
  </div>

  <div class="card">
    <h2>4. Recent Activity &amp; Received Files <span class="status" id="disk-info" style="margin:0;"></span></h2>
    <div id="recent-wrap" style="display:none; margin-bottom:12px;">
      <div class="status" style="font-weight:600; color:#e6edf3; margin-bottom:4px;">Just Received (Live Feed)</div>
      <div id="recent-pills"></div>
    </div>
    <div class="row" style="margin-bottom:8px;">
      <input type="search" id="file-filter" placeholder="Filter received files..." style="width:260px;" oninput="renderFilteredFiles()">
      <button class="btn2" onclick="refreshFiles()">Refresh List</button>
      <button class="btn-ok" onclick="cleanupStaging()">Clean Temporary Staging Files</button>
    </div>
    <table><thead><tr><th>File</th><th style="width:120px;">Size</th></tr></thead><tbody id="file-list"><tr><td colspan="2" style="color:#8b9bb4;">Loading...</td></tr></tbody></table>
  </div>
</div>
<script>
const TOKEN = {json.dumps(ctx.token)};
const CANDIDATE_HOSTS = {json.dumps(candidate_hosts)};
let activeHost = {json.dumps(default_host)};
let allFiles = [];
let wasPending = false;
let wasCompleted = false;

function playChime(freq) {{
  try {{
    const ac = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ac.createOscillator(), g = ac.createGain();
    osc.frequency.value = freq || 660; g.gain.value = 0.08;
    osc.connect(g); g.connect(ac.destination); osc.start();
    osc.stop(ac.currentTime + 0.16);
  }} catch (e) {{}}
}}
function initIpSelector() {{
  const box = document.getElementById('ip-selector');
  box.innerHTML = '<span class="status" style="margin:0;">Target IP:</span>' + CANDIDATE_HOSTS.map((h) =>
    '<button type="button" class="ip-pill ' + (h === activeHost ? 'active' : '') + '" onclick="selectHost(\\'' + h + '\\')">' + h + '</button>'
  ).join('');
  updateCommands();
}}
function selectHost(h) {{ activeHost = h; initIpSelector(); }}
function showTab(name, btn) {{
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('pane-' + name).classList.add('active');
}}
function updateCommands() {{
  const base = 'http://' + activeHost;
  const src = document.getElementById('src-path').value || 'D:\\\\FolderToSend';
  const st = document.getElementById('cmd-streams').value || '8';
  const cap = parseInt(document.getElementById('cmd-cap').value || '0', 10);
  const capCli = cap > 0 ? ' --max-mbps ' + cap : '';
  const capPs = cap > 0 ? ' -MaxMbps ' + cap : '';
  document.getElementById('cmd-exe').textContent =
    'WarpLane-Sender.exe --source "' + src + '" --server "' + base + '" --token "' + TOKEN + '" --streams ' + st + capCli;
  document.getElementById('cmd-ps').textContent =
    'irm "' + base + '/send.ps1?token=' + TOKEN + '" -OutFile "$env:TEMP\\\\warplane_send.ps1"; ' +
    'powershell -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\\\\warplane_send.ps1" -Source "' + src + '" -Streams ' + st + capPs;
  document.getElementById('cmd-py').textContent =
    'curl -sS "' + base + '/send.py?token=' + TOKEN + '" -o warplane_send.py && ' +
    'python3 warplane_send.py "' + src.replace(/\\\\/g, '/') + '" --streams ' + st + capCli;
  document.getElementById('cmd-verify').textContent =
    'WarpLane-Sender.exe --source "' + src + '" --server "' + base + '" --token "' + TOKEN + '" --verify-only';
  const dlLink = document.getElementById('dl-exe-link');
  if (dlLink) dlLink.href = base + '/WarpLane-Sender.exe?token=' + encodeURIComponent(TOKEN);
}}
function fmtBytes(b) {{
  const u = ['B','KB','MB','GB','TB'];
  let i = 0, v = b;
  while (v >= 1024 && i < u.length - 1) {{ v /= 1024; i++; }}
  return v.toFixed(i === 0 ? 0 : 2) + ' ' + u[i];
}}
function fmtUptime(s) {{
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), r = s % 60;
  return h ? (h + 'h ' + m + 'm') : (m ? (m + 'm ' + r + 's') : (r + 's'));
}}
function copyText(txt, btn) {{
  navigator.clipboard.writeText(txt).then(() => {{
    const old = btn.textContent; btn.textContent = 'Copied!';
    setTimeout(() => btn.textContent = old, 1500);
  }});
}}
function copyEl(id, btn) {{ copyText(document.getElementById(id).textContent, btn); }}
function copyVal(id, btn) {{ copyText(document.getElementById(id).value, btn); }}
async function decideTransfer(accept) {{
  await fetch('/api/approve', {{
    method: 'POST',
    headers: {{ 'X-Token': TOKEN, 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ accept }})
  }});
  pollStatus();
}}
function drawSpark(histRaw, histWire) {{
  const c = document.getElementById('spark'), ctx = c.getContext('2d'), w = c.width, h = c.height;
  ctx.clearRect(0, 0, w, h);
  const maxV = Math.max(20, ...histRaw, ...(histWire || [])) * 1.18;
  ctx.strokeStyle = '#182438'; ctx.lineWidth = 1; ctx.fillStyle = '#64748b'; ctx.font = '11px system-ui';
  for (let i = 1; i <= 3; i++) {{
    const y = (h / 4) * i;
    ctx.beginPath(); ctx.setLineDash([4, 4]); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); ctx.setLineDash([]);
    const lbl = Math.round(maxV * (1 - i / 4)) + ' Mbps';
    ctx.fillText(lbl, 8, y - 3);
  }}
  const plot = (arr, color, fill) => {{
    if (!arr || !arr.length) return;
    ctx.beginPath();
    arr.forEach((v, i) => {{
      const x = (i / Math.max(1, arr.length - 1)) * w;
      const y = h - (v / maxV) * (h - 10) - 5;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }});
    ctx.strokeStyle = color; ctx.lineWidth = 2.2; ctx.stroke();
    if (fill) {{
      ctx.lineTo(w, h); ctx.lineTo(0, h); ctx.closePath();
      const grad = ctx.createLinearGradient(0, 0, 0, h);
      grad.addColorStop(0, 'rgba(16,185,129,0.28)'); grad.addColorStop(1, 'rgba(16,185,129,0.0)');
      ctx.fillStyle = grad; ctx.fill();
    }}
  }};
  plot(histRaw, '#10b981', true);
  plot(histWire, '#3b82f6', false);
}}
async function pollStatus() {{
  try {{
    const r = await fetch('/api/status?token=' + encodeURIComponent(TOKEN));
    if (!r.ok) return;
    const d = await r.json();
    const t = d.telemetry, s = d.storage, sec = d.security || {{}};
    document.getElementById('lv-uptime').textContent = 'Uptime ' + fmtUptime(t.uptime_sec || 0);
    document.getElementById('lv-mbps').textContent = t.raw_mbps.toFixed(1) + ' Mbps';
    document.getElementById('lv-mbs').textContent = t.raw_mbs.toFixed(2) + ' MiB/s • Peak ' + t.peak_mbps.toFixed(1) + ' Mbps';
    document.getElementById('lv-bytes').textContent = fmtBytes(s.total_received_bytes);
    document.getElementById('lv-files').textContent = s.completed_files.toLocaleString() + ' files done (' + s.in_progress_files + ' in progress)';
    document.getElementById('lv-saved').textContent = fmtBytes(t.compression_saved_bytes);
    document.getElementById('lv-wire').textContent = 'Wire: ' + t.wire_mbps.toFixed(1) + ' Mbps (' + (t.compression_saved_pct || 0) + '% saved)';
    document.getElementById('lv-free').textContent = d.free_gb.toFixed(1) + ' GB';
    document.getElementById('lv-err').textContent = t.session_errors + ' errors • ' + (sec.banned_count || 0) + ' banned';
    document.getElementById('live-streams').textContent = t.active_streams + ' active stream(s)';
    drawSpark(t.history_mbps || [], t.history_wire_mbps || []);

    const abox = document.getElementById('approval-box');
    if (abox) {{
      if (sec.approval_status === 'pending' && sec.pending_request) {{
        const pr = sec.pending_request;
        abox.style.display = 'block';
        document.getElementById('approval-text').textContent =
          'Peer ' + pr.peer_ip + ' wants to send ' + pr.files.toLocaleString() + ' files (' + pr.total_h + ').';
        if (!wasPending) {{ wasPending = true; playChime(784); }}
      }} else {{
        abox.style.display = 'none';
        wasPending = false;
      }}
    }}

    if (sec.transfer_completed && !wasCompleted) {{
      wasCompleted = true;
      document.getElementById('done-banner').style.display = 'block';
      playChime(880);
      refreshFiles();
    }}

    const rwrap = document.getElementById('recent-wrap'), rpills = document.getElementById('recent-pills');
    if (t.recent && t.recent.length) {{
      rwrap.style.display = 'block';
      rpills.innerHTML = t.recent.slice(0, 12).map(x =>
        '<span class="pill"><span class="tier-badge">' + x.tier + '</span> ' + x.path.replace(/</g,'&lt;') + ' (' + x.size_h + ')</span>'
      ).join('');
    }}

    const tags = document.getElementById('active-tags');
    tags.innerHTML = (t.active || []).map(a => '<span class="pill">[' + a.tier + '] ' + a.label.replace(/</g,'&lt;') + '</span>').join('');
    const wrap = document.getElementById('inprog-wrap'), body = document.getElementById('inprog-body');
    if (s.in_progress && s.in_progress.length) {{
      wrap.style.display = 'block';
      body.innerHTML = s.in_progress.map(f =>
        '<tr><td>' + f.path.replace(/</g,'&lt;') + '</td><td>' + f.size_h + '</td><td>' + f.done_chunks + '/' + f.total_chunks +
        ' (' + f.pct + '%)</td><td><div class="bar" style="margin:0;"><div style="width:' + f.pct + '%"></div></div></td></tr>'
      ).join('');
    }} else {{ wrap.style.display = 'none'; }}
  }} catch (e) {{}}
}}
const dz = document.getElementById('dropzone');
dz.addEventListener('dragover', e => {{ e.preventDefault(); dz.classList.add('drag'); }});
dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
dz.addEventListener('drop', e => {{
  e.preventDefault(); dz.classList.remove('drag');
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) uploadBrowserFiles(e.dataTransfer.files);
}});
async function uploadBrowserFiles(fileList) {{
  const files = Array.from(fileList || []); if (!files.length) return;
  const st = document.getElementById('up-status'), bar = document.getElementById('up-bar');
  const totalBytes = files.reduce((a, f) => a + f.size, 0);
  let doneBytes = 0; const t0 = performance.now();
  try {{
    for (let i = 0; i < files.length; i++) {{
      const f = files[i];
      const rel = (f.webkitRelativePath && f.webkitRelativePath.length) ? f.webkitRelativePath : f.name;
      const enc = rel.split('/').map(encodeURIComponent).join('/');
      await new Promise((resolve, reject) => {{
        const xhr = new XMLHttpRequest();
        xhr.open('PUT', '/upload/' + enc);
        xhr.setRequestHeader('X-Token', TOKEN);
        xhr.upload.onprogress = ev => {{
          if (ev.lengthComputable) {{
            const cur = doneBytes + ev.loaded, pct = totalBytes > 0 ? (cur / totalBytes) * 100 : 100;
            const sec = Math.max(0.1, (performance.now() - t0) / 1000);
            bar.style.width = pct.toFixed(1) + '%';
            st.textContent = 'Uploading (' + (i + 1) + '/' + files.length + ') ' + rel + ' — ' + pct.toFixed(1) + '% (' + (cur * 8 / sec / 1e6).toFixed(1) + ' Mbps)';
          }}
        }};
        xhr.onload = () => xhr.status < 300 ? resolve() : reject('HTTP ' + xhr.status);
        xhr.onerror = () => reject('Network error');
        xhr.send(f);
      }});
      doneBytes += f.size;
    }}
    bar.style.width = '100%';
    st.textContent = 'Uploaded ' + files.length + ' file(s) (' + fmtBytes(totalBytes) + ') successfully!';
    refreshFiles();
  }} catch (err) {{ st.textContent = 'Upload failed: ' + err; }}
}}
async function runSpeedtest() {{
  const btn = document.getElementById('btn-test'), st = document.getElementById('st-status'), bar = document.getElementById('st-bar');
  const streams = parseInt(document.getElementById('st-streams').value, 10) || 8, perMB = streams >= 8 ? 16 : 32;
  btn.disabled = true; bar.style.width = '5%';
  try {{
    let times = [];
    for (let i = 0; i < 7; i++) {{ const t0 = performance.now(); await fetch('/speedtest/ping?t=' + Date.now() + i, {{ cache: 'no-store' }}); times.push(performance.now() - t0); }}
    times.sort((a, b) => a - b);
    const medPing = times[3];
    document.getElementById('m-ping').textContent = medPing.toFixed(1) + ' ms';
    bar.style.width = '20%';
    const totalBytes = streams * perMB * 1048576; let dlBytes = 0; const d0 = performance.now();
    await Promise.all(Array.from({{ length: streams }}, async (_, idx) => {{
      const dResp = await fetch('/speedtest/download?mb=' + perMB + '&s=' + idx + '&t=' + Date.now(), {{ cache: 'no-store' }});
      const reader = dResp.body.getReader();
      while (true) {{ const {{ done, value }} = await reader.read(); if (done) break; dlBytes += value.byteLength; bar.style.width = (20 + Math.min(40, (dlBytes / totalBytes) * 40)).toFixed(1) + '%'; }}
    }}));
    const dlMbps = (dlBytes * 8) / ((performance.now() - d0) / 1000) / 1e6;
    document.getElementById('m-dl').textContent = dlMbps.toFixed(1) + ' Mbps';
    const buf = new Uint8Array(perMB * 1048576); const u0 = performance.now();
    await Promise.all(Array.from({{ length: streams }}, async () => {{ await fetch('/speedtest/upload', {{ method: 'POST', headers: {{ 'X-Token': TOKEN }}, body: buf }}); }}));
    const ulMbps = (totalBytes * 8) / ((performance.now() - u0) / 1000) / 1e6;
    document.getElementById('m-ul').textContent = ulMbps.toFixed(1) + ' Mbps';
    bar.style.width = '100%';
    const rec = medPing < 10 ? 8 : (medPing <= 40 ? 12 : 16);
    st.textContent = streams + '-stream: ~' + (ulMbps / 8).toFixed(1) + ' MB/s up | Recommended: --streams ' + rec;
  }} catch (e) {{ st.textContent = 'Error: ' + e; }} finally {{ btn.disabled = false; }}
}}
function renderFilteredFiles() {{
  const q = (document.getElementById('file-filter').value || '').toLowerCase();
  const tb = document.getElementById('file-list');
  const shown = q ? allFiles.filter(f => f.path.toLowerCase().includes(q)) : allFiles;
  if (!shown.length) {{ tb.innerHTML = '<tr><td colspan="2" style="color:#8b9bb4;">No matching files.</td></tr>'; return; }}
  tb.innerHTML = shown.slice(0, 150).map(f => '<tr><td>' + f.path.replace(/</g,'&lt;') + '</td><td>' + f.size_h + '</td></tr>').join('');
}}
async function refreshFiles() {{
  try {{
    const r = await fetch('/api/files?token=' + encodeURIComponent(TOKEN) + '&limit=500');
    const d = await r.json();
    allFiles = d.files || [];
    document.getElementById('disk-info').textContent = d.total_count.toLocaleString() + ' files on disk • ' + d.free_gb.toFixed(1) + ' GB free';
    renderFilteredFiles();
  }} catch (e) {{}}
}}
async function cleanupStaging() {{
  if (!confirm('Remove temporary .part/.tmp staging files?')) return;
  const r = await fetch('/api/cleanup-staging', {{ method: 'POST', headers: {{ 'X-Token': TOKEN }} }});
  const d = await r.json(); alert(d.message || d.error || 'Done'); pollStatus();
}}
initIpSelector(); setInterval(pollStatus, 1500); pollStatus(); refreshFiles();
</script>
</body>
</html>
"""


class TurboHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address,
        RequestHandlerClass,
        ctx: WarpLaneContext,
        public_p2p: bool = False,
        ssl_context: ssl.SSLContext | None = None,
    ):
        self.ctx = ctx
        self.public_p2p = public_p2p
        self.ssl_context = ssl_context
        super().__init__(server_address, RequestHandlerClass)

    def get_request(self):
        sock, addr = super().get_request()
        if self.public_p2p and self.ctx.security.is_banned(addr[0]):
            try:
                sock.close()
            except OSError:
                pass
            raise ConnectionAbortedError("Banned peer dropped")
        return sock, addr

    def process_request_thread(self, request, client_address):
        try:
            request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            request.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            request.settimeout(180.0)
            if self.ssl_context is not None:
                request = self.ssl_context.wrap_socket(request, server_side=True)
            self.finish_request(request, client_address)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError, ssl.SSLError, OSError):
            pass
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError, ssl.SSLError)):
            return
        super().handle_error(request, client_address)


class WarpLaneHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    rbufsize = 256 * 1024

    @property
    def ctx(self) -> WarpLaneContext:
        return self.server.ctx  # type: ignore[attr-defined]

    @property
    def is_public_p2p(self) -> bool:
        return bool(getattr(self.server, "public_p2p", False))

    def version_string(self) -> str:
        # Suppress server version fingerprinting on public P2P listeners
        return "" if self.is_public_p2p else f"WarpLane/{__version__}"

    def send_header(self, keyword, value):
        if self.is_public_p2p and keyword.lower() == "server":
            return
        super().send_header(keyword, value)

    def log_message(self, fmt, *args):
        msg = fmt % args
        if any(
            ep in msg
            for ep in (
                "/api/status",
                "/api/upload-chunk",
                "/api/upload-batch",
                "/api/upload-file",
                "/api/verify-file",
                "/api/verify-batch",
                "/api/handshake",
            )
        ):
            if " 200 " in msg or " 201 " in msg:
                return
        self.ctx.log(f"{self.client_address[0]} {msg}")

    def _silent_drop(self, record_fail: bool = False) -> None:
        """Close socket without sending any HTTP banner (anti-scanner / anti-fingerprinting)."""
        ip = self.client_address[0]
        if record_fail:
            banned = self.ctx.security.record_auth_failure(ip)
            if banned:
                self.ctx.log(f"SECURITY: Auto-banned peer {ip} after repeated invalid/unauthorized requests.")
        self.close_connection = True
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _authorized(self) -> bool:
        hdr_tok = self.headers.get("X-Token", "")
        if self.is_public_p2p:
            # On public Internet P2P ports, require X-Token header ONLY (never query strings!)
            supplied = hdr_tok
        else:
            parsed = urllib.parse.urlparse(self.path)
            q_tok = urllib.parse.parse_qs(parsed.query).get("token", [""])[0]
            supplied = hdr_tok or q_tok
        return bool(supplied) and hmac.compare_digest(supplied, self.ctx.token)

    def _check_public_guard(self, allow_pre_approval: bool = False) -> bool:
        ip = self.client_address[0]
        if self.is_public_p2p and self.ctx.security.is_banned(ip):
            self._silent_drop(record_fail=False)
            return False
        if not self._authorized():
            if self.is_public_p2p:
                self._silent_drop(record_fail=True)
            else:
                self.close_connection = True
                self._send_json(401, {"error": "unauthorized"})
            return False
        if self.is_public_p2p and not allow_pre_approval:
            cid = self.headers.get("X-Client-Id", "").strip()
            if not self.ctx.security.is_peer_authorized_for_transfer(ip, cid):
                if self.ctx.security.approval_status == "pending":
                    self._send_json(403, {"error": "approval_pending"})
                else:
                    self._silent_drop(record_fail=True)
                return False
        return True

    def _decode_rel_path_header(self) -> tuple[str, Path]:
        b64 = self.headers.get("X-Rel-Path-B64", "").strip()
        if b64:
            try:
                raw = base64.b64decode(b64).decode("utf-8")
            except Exception as e:
                raise ValueError(f"Invalid X-Rel-Path-B64: {e}")
            return self.ctx.safe_dest_path(raw)
        plain = self.headers.get("X-Rel-Path", "").strip()
        if plain:
            return self.ctx.safe_dest_path(urllib.parse.unquote(plain))
        raise ValueError("Missing X-Rel-Path-B64 header")

    def _send_json(self, code: int, obj: dict, allow_gzip: bool = False) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        use_gz = allow_gzip and len(raw) > 4096 and "gzip" in self.headers.get("Accept-Encoding", "").lower()
        body = gzip.compress(raw, compresslevel=1) if use_gz else raw
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if use_gz:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, code: int, text: str, content_type: str = "text/plain; charset=utf-8") -> None:
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_exact(self, length: int) -> bytes:
        if length < 0 or length > MAX_SINGLE_PAYLOAD:
            self.close_connection = True
            raise ValueError(f"Invalid Content-Length: {length}")
        if length == 0:
            return b""
        buf = bytearray(length)
        view = memoryview(buf)
        got = 0
        while got < length:
            n = self.rfile.readinto(view[got : min(length, got + STREAM_BUF_SIZE)])
            if not n:
                self.close_connection = True
                raise EOFError(f"Truncated body: expected {length}, got {got}")
            got += n
        return bytes(buf)

    def _maybe_decompress(self, data: bytes) -> bytes:
        enc = self.headers.get("Content-Encoding", "").strip().lower()
        if enc == "gzip":
            return gzip.decompress(data)
        if enc in ("", "identity"):
            return data
        raise ValueError(f"Unsupported Content-Encoding: {enc}")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # PUBLIC P2P SURFACE: Strictly allow ONLY authenticated /api/state and /api/ping!
        if self.is_public_p2p:
            if path == "/api/ping":
                if not self._check_public_guard(allow_pre_approval=True):
                    return
                self._send_json(200, {"ok": True})
                return
            if path == "/api/state":
                if not self._check_public_guard(allow_pre_approval=False):
                    return
                self._send_json(200, self.ctx.state.get_full_state_for_resume(), allow_gzip=True)
                return
            # Silent drop everything else on public port (no HTML, no scripts, no speedtest!)
            self._silent_drop(record_fail=True)
            return

        # LOCALHOST / LAN SURFACE
        if path in ("/", "/index.html"):
            host = self.headers.get("Host", f"{self.ctx.local_ips[0]}:{self.ctx.port}")
            self._send_text(200, render_dashboard_html(self.ctx, host), "text/html; charset=utf-8")
            return

        if path == "/speedtest/ping":
            self._send_text(200, "ok", "text/plain")
            return

        if path == "/api/ping":
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(200, {"ok": True})
            return

        if path == "/speedtest/download":
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                mb = max(1, min(512, int(qs.get("mb", ["32"])[0])))
            except ValueError:
                mb = 32
            total = mb * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(total))
            self.end_headers()
            sent = 0
            while sent < total:
                chunk_len = min(len(SPEEDTEST_BUF), total - sent)
                self.wfile.write(SPEEDTEST_BUF[:chunk_len])
                sent += chunk_len
            return

        if path in ("/send.ps1", "/send.py"):
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            script_path = self.ctx.resource_dir / path.lstrip("/")
            if not script_path.exists():
                self._send_json(404, {"error": f"{path.lstrip('/')} not found"})
                return
            host = self.headers.get("Host", f"{self.ctx.local_ips[0]}:{self.ctx.port}")
            base_url = f"http://{host}"
            src = script_path.read_text(encoding="utf-8")
            src = src.replace("__DEFAULT_SERVER__", base_url).replace("__DEFAULT_TOKEN__", self.ctx.token)
            self._send_text(200, src, "text/plain; charset=utf-8")
            return

        if path == "/WarpLane-Sender.exe":
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            exe = self.ctx.find_sender_exe()
            if exe is None:
                self._send_json(404, {"error": "WarpLane-Sender.exe not found on host"})
                return
            data = exe.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", 'attachment; filename="WarpLane-Sender.exe"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/state":
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            self._send_json(200, self.ctx.state.get_full_state_for_resume(), allow_gzip=True)
            return

        if path == "/api/status":
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            free_gb = shutil.disk_usage(self.ctx.upload_root).free / (1024 ** 3)
            self._send_json(
                200,
                {
                    "version": __version__,
                    "internet_mode": self.ctx.internet_mode,
                    "free_gb": round(free_gb, 2),
                    "storage": self.ctx.state.get_summary_status(),
                    "telemetry": self.ctx.telemetry.snapshot(),
                    "security": self.ctx.security.snapshot(),
                },
            )
            return

        if path == "/api/files":
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            qs = urllib.parse.parse_qs(parsed.query)
            limit = int(qs.get("limit", ["0"])[0])
            files = []
            total_count = 0
            if self.ctx.upload_root.exists():
                root_str = str(self.ctx.upload_root)
                for dirpath, dirnames, filenames in os.walk(root_str):
                    dirnames[:] = sorted(d for d in dirnames if d.lower() != STAGING_DIR_NAME.lower())
                    rel_dir = os.path.relpath(dirpath, root_str)
                    prefix = "" if rel_dir == "." else rel_dir.replace("\\", "/") + "/"
                    for fn in sorted(filenames):
                        total_count += 1
                        if limit == 0 or len(files) < limit:
                            full = os.path.join(dirpath, fn)
                            try:
                                sz = os.path.getsize(full)
                            except OSError:
                                sz = 0
                            files.append({"path": prefix + fn, "size": sz, "size_h": format_bytes(sz)})
            free_gb = shutil.disk_usage(self.ctx.upload_root).free / (1024 ** 3)
            self._send_json(200, {"free_gb": free_gb, "total_count": total_count, "files": files}, allow_gzip=True)
            return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/handshake":
            if not self._check_public_guard(allow_pre_approval=True):
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self._read_exact(length).decode("utf-8"))
                files = int(payload.get("files", 0))
                total_bytes = int(payload.get("total_bytes", 0))
                client_id = str(payload.get("client_id", self.headers.get("X-Client-Id", "")))[:64]
                allowed, status = self.ctx.security.register_handshake(
                    self.client_address[0], client_id, files, total_bytes
                )
                if not allowed:
                    if self.is_public_p2p:
                        self._silent_drop(record_fail=True)
                    else:
                        self._send_json(403, {"status": status})
                    return
                if status == "rejected":
                    self._send_json(403, {"status": "rejected"})
                    return
                self._send_json(200, {"status": status, "chunk_size": DEFAULT_CHUNK_SIZE})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        if path == "/api/approve":
            # Approval can ONLY be triggered from localhost dashboard, NEVER from public P2P port!
            if self.is_public_p2p or self.client_address[0] not in ("127.0.0.1", "::1"):
                self._silent_drop(record_fail=True)
                return
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self._read_exact(length).decode("utf-8"))
                accept = bool(payload.get("accept", False))
                snap = self.ctx.security.set_decision(accept)
                self.ctx.log(f"Receiver {'APPROVED' if accept else 'REJECTED'} incoming transfer.")
                self._send_json(200, snap)
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        if path == "/api/complete":
            if not self._check_public_guard(allow_pre_approval=False):
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    self._read_exact(length)
            except Exception:
                pass
            self.ctx.security.mark_complete()
            self.ctx.log("Sender signaled transfer completion.")
            self._send_json(200, {"ok": True})
            if self.ctx.on_complete_callback:
                try:
                    threading.Thread(target=self.ctx.on_complete_callback, daemon=True).start()
                except Exception:
                    pass
            return

        if path == "/speedtest/upload":
            if self.is_public_p2p:
                self._silent_drop(record_fail=True)
                return
            if not self._authorized():
                self.close_connection = True
                self._send_json(401, {"error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            rem = length
            while rem > 0:
                chunk = self.rfile.read(min(STREAM_BUF_SIZE, rem))
                if not chunk:
                    self.close_connection = True
                    break
                rem -= len(chunk)
            self._send_json(200, {"received": length - rem})
            return

        if path == "/api/mkdirs":
            if not self._check_public_guard(allow_pre_approval=False):
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self._maybe_decompress(self._read_exact(length))
                payload = json.loads(raw.decode("utf-8"))
                created = 0
                for d in payload.get("dirs", []):
                    _, dest = self.ctx.safe_dest_path(d)
                    self.ctx.dir_cache.ensure(dest)
                    created += 1
                self._send_json(200, {"created": created})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        if path == "/api/upload-batch":
            if not self._check_public_guard(allow_pre_approval=False):
                return
            self._handle_upload_batch()
            return

        if path == "/api/verify-file":
            if not self._check_public_guard(allow_pre_approval=False):
                return
            self._handle_verify_file()
            return

        if path == "/api/verify-batch":
            if not self._check_public_guard(allow_pre_approval=False):
                return
            self._handle_verify_batch()
            return

        if path == "/api/cleanup-staging":
            if self.is_public_p2p:
                self._silent_drop(record_fail=True)
                return
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            ok, remaining = self.ctx.state.can_cleanup_staging()
            if not ok:
                self._send_json(409, {"error": f"Cannot clean staging: {remaining} large file(s) still in progress."})
                return
            try:
                removed = 0
                for p in self.ctx.staging_dir.glob("*"):
                    if p.name.endswith(".part") or p.name.endswith(".tmp"):
                        p.unlink(missing_ok=True)
                        removed += 1
                self._send_json(200, {"message": f"Cleaned {removed} temporary staging file(s)."})
            except Exception as e:
                self._send_json(500, {"error": str(e)})
            return

        if self.is_public_p2p:
            self._silent_drop(record_fail=True)
            return
        self._send_json(404, {"error": "not_found"})

    def do_PUT(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/upload-file":
            if not self._check_public_guard(allow_pre_approval=False):
                return
            self._handle_upload_file()
            return

        if path == "/api/upload-chunk":
            if not self._check_public_guard(allow_pre_approval=False):
                return
            self._handle_upload_chunk()
            return

        if path.startswith("/upload/"):
            if self.is_public_p2p:
                self._silent_drop(record_fail=True)
                return
            if not self._authorized():
                self.close_connection = True
                self._send_json(401, {"error": "unauthorized"})
                return
            self._handle_direct_put(path[len("/upload/"):])
            return

        if self.is_public_p2p:
            self._silent_drop(record_fail=True)
            return
        self._send_json(404, {"error": "not_found"})

    def _handle_upload_batch(self):
        sid = self.ctx.telemetry.begin_stream("small-file batch", "BATCH")
        try:
            self.ctx.check_disk_headroom()
            length = int(self.headers.get("Content-Length", "0"))
            wire_data = self._read_exact(length)
            raw = self._maybe_decompress(wire_data)

            if len(raw) < 8 or raw[:4] != BATCH_MAGIC:
                raise ValueError("Invalid batch magic (expected WPL1)")
            (count,) = struct.unpack_from("<I", raw, 4)
            pos = 8
            total_file_bytes = 0
            committed: list[tuple[str, int, int, str]] = []
            mv = memoryview(raw)

            for _ in range(count):
                if pos + 4 > len(raw):
                    raise ValueError("Truncated batch entry header")
                (path_len,) = struct.unpack_from("<I", raw, pos)
                pos += 4
                if pos + path_len + 16 + 32 > len(raw):
                    raise ValueError("Truncated batch metadata")
                rel_raw = bytes(mv[pos : pos + path_len]).decode("utf-8")
                pos += path_len
                mtime_ms, file_size = struct.unpack_from("<qQ", raw, pos)
                pos += 16
                expected_sha = bytes(mv[pos : pos + 32])
                pos += 32
                if pos + file_size > len(raw):
                    raise ValueError(f"Truncated payload for {rel_raw}")
                file_bytes = mv[pos : pos + file_size]
                pos += file_size

                actual_sha = hashlib.sha256(file_bytes).digest()
                if actual_sha != expected_sha:
                    raise ValueError(f"SHA-256 mismatch in batch for {rel_raw}")

                canonical_rel, dest = self.ctx.safe_dest_path(rel_raw)
                self.ctx.dir_cache.ensure(dest.parent)
                tmp_path = self.ctx.staging_dir / f"b_{threading.get_ident()}_{secrets.token_hex(6)}.tmp"
                try:
                    with open(tmp_path, "wb") as f:
                        f.write(file_bytes)
                    set_file_mtime(tmp_path, mtime_ms)
                    atomic_replace(tmp_path, dest)
                finally:
                    if tmp_path.exists():
                        tmp_path.unlink(missing_ok=True)

                committed.append((canonical_rel, file_size, mtime_ms, actual_sha.hex()))
                total_file_bytes += file_size

            if committed:
                self.ctx.state.mark_completed_many(committed)
                for (r_p, f_sz, _, _) in committed[-5:]:
                    self.ctx.telemetry.record_recent(r_p, f_sz, "BATCH")

            self.ctx.telemetry.record_bytes(max(total_file_bytes, len(raw)), len(wire_data))
            self.ctx.telemetry.record_event(files=len(committed), batches=1)
            self._send_json(201, {"saved": len(committed), "bytes": total_file_bytes})
        except OSError as e:
            self.ctx.telemetry.record_event(errors=1)
            code = 507 if "Low disk space" in str(e) else 500
            self._send_json(code, {"error": str(e)})
        except Exception as e:
            self.ctx.telemetry.record_event(errors=1)
            self._send_json(400, {"error": str(e)})
        finally:
            self.ctx.telemetry.end_stream(sid)

    def _handle_upload_file(self):
        sid = None
        try:
            canonical_rel, dest = self._decode_rel_path_header()
            expected_size = int(self.headers.get("X-File-Size", "-1"))
            mtime_ms = int(self.headers.get("X-File-Mtime", "0"))
            expected_sha = self.headers.get("X-File-SHA256", "").strip().lower()
            if expected_size < 0 or len(expected_sha) != 64:
                raise ValueError("Missing or invalid X-File-Size / X-File-SHA256")

            self.ctx.check_disk_headroom(expected_size)
            sid = self.ctx.telemetry.begin_stream(os.path.basename(canonical_rel), "FILE")

            wire_len = int(self.headers.get("Content-Length", "0"))
            wire_data = self._read_exact(wire_len)
            raw = self._maybe_decompress(wire_data)

            if len(raw) != expected_size:
                raise ValueError(f"Size mismatch for {canonical_rel}: expected {expected_size}, got {len(raw)}")
            actual_sha = hashlib.sha256(raw).hexdigest()
            if actual_sha != expected_sha:
                raise ValueError(f"SHA-256 mismatch for {canonical_rel}")

            self.ctx.dir_cache.ensure(dest.parent)
            tmp_path = self.ctx.staging_dir / f"f_{threading.get_ident()}_{secrets.token_hex(6)}.tmp"
            try:
                with open(tmp_path, "wb") as f:
                    f.write(raw)
                set_file_mtime(tmp_path, mtime_ms)
                atomic_replace(tmp_path, dest)
            finally:
                if tmp_path.exists():
                    tmp_path.unlink(missing_ok=True)

            self.ctx.state.mark_completed(canonical_rel, expected_size, mtime_ms, actual_sha)
            self.ctx.telemetry.record_recent(canonical_rel, expected_size, "FILE")
            self.ctx.telemetry.record_bytes(expected_size, len(wire_data))
            self.ctx.telemetry.record_event(files=1)
            self._send_json(201, {"status": "complete", "path": canonical_rel, "bytes": expected_size})
        except OSError as e:
            self.ctx.telemetry.record_event(errors=1)
            code = 507 if "Low disk space" in str(e) else 500
            self._send_json(code, {"error": str(e)})
        except Exception as e:
            self.ctx.telemetry.record_event(errors=1)
            self._send_json(400, {"error": str(e)})
        finally:
            if sid is not None:
                self.ctx.telemetry.end_stream(sid)

    def _handle_upload_chunk(self):
        sid = None
        try:
            canonical_rel, dest = self._decode_rel_path_header()
            file_size = int(self.headers.get("X-File-Size", "-1"))
            mtime_ms = int(self.headers.get("X-File-Mtime", "0"))
            chunk_index = int(self.headers.get("X-Chunk-Index", "-1"))
            total_chunks = int(self.headers.get("X-Total-Chunks", "0"))
            chunk_offset = int(self.headers.get("X-Chunk-Offset", "-1"))
            chunk_size = int(self.headers.get("X-Chunk-Size", "-1"))
            chunk_unit = int(self.headers.get("X-Chunk-Unit", str(DEFAULT_CHUNK_SIZE)))
            expected_sha = self.headers.get("X-Chunk-SHA256", "").strip().lower()

            if (
                file_size <= 0
                or chunk_index < 0
                or total_chunks <= 0
                or chunk_index >= total_chunks
                or chunk_offset < 0
                or chunk_size <= 0
                or chunk_offset + chunk_size > file_size
                or len(expected_sha) != 64
            ):
                raise ValueError("Invalid chunk metadata headers")

            self.ctx.check_disk_headroom(chunk_size)
            sid = self.ctx.telemetry.begin_stream(
                f"{os.path.basename(canonical_rel)} #{chunk_index + 1}/{total_chunks}", "CHUNK"
            )

            wire_len = int(self.headers.get("Content-Length", "0"))
            wire_data = self._read_exact(wire_len)
            raw = self._maybe_decompress(wire_data)

            if len(raw) != chunk_size:
                raise ValueError(f"Chunk size mismatch: expected {chunk_size}, got {len(raw)}")
            actual_sha = hashlib.sha256(raw).hexdigest()
            if actual_sha != expected_sha:
                raise ValueError(f"Chunk SHA-256 mismatch at index {chunk_index}")

            file_lock = self.ctx.state.get_file_lock(canonical_rel)
            finalized = False
            with file_lock:
                if self.ctx.state.is_completed(canonical_rel, file_size, mtime_ms) and dest.exists():
                    self._send_json(
                        200,
                        {
                            "status": "complete",
                            "duplicate": True,
                            "chunk": chunk_index,
                            "received_chunks": total_chunks,
                            "total_chunks": total_chunks,
                        },
                    )
                    return

                part_path = self.ctx.state.ensure_in_progress(
                    canonical_rel, file_size, mtime_ms, total_chunks, chunk_unit
                )
                with open(part_path, "r+b") as f:
                    f.seek(chunk_offset)
                    f.write(raw)

                recv_cnt, ordered_hashes = self.ctx.state.record_chunk_and_check_complete(
                    canonical_rel, chunk_index, chunk_size, actual_sha, total_chunks
                )
                if ordered_hashes is not None:
                    actual_disk_size = part_path.stat().st_size
                    if actual_disk_size != file_size:
                        raise IOError(f"Final size mismatch on disk: {actual_disk_size} != {file_size}")
                    manifest_sha = hashlib.sha256("".join(ordered_hashes).encode("ascii")).hexdigest()
                    self.ctx.dir_cache.ensure(dest.parent)
                    set_file_mtime(part_path, mtime_ms)
                    atomic_replace(part_path, dest)
                    self.ctx.state.mark_completed(canonical_rel, file_size, mtime_ms, f"chunks:{manifest_sha}")
                    self.ctx.telemetry.record_recent(canonical_rel, file_size, "CHUNK")
                    finalized = True

            if finalized:
                self.ctx.state.release_file_lock_if_unused(canonical_rel)

            self.ctx.telemetry.record_bytes(chunk_size, len(wire_data))
            self.ctx.telemetry.record_event(files=1 if finalized else 0, chunks=1)
            self._send_json(
                201 if finalized else 200,
                {
                    "status": "complete" if finalized else "ok",
                    "chunk": chunk_index,
                    "received_chunks": recv_cnt,
                    "total_chunks": total_chunks,
                },
            )
        except OSError as e:
            self.ctx.telemetry.record_event(errors=1)
            code = 507 if "Low disk space" in str(e) else 500
            self._send_json(code, {"error": str(e)})
        except Exception as e:
            self.ctx.telemetry.record_event(errors=1)
            self._send_json(400, {"error": str(e)})
        finally:
            if sid is not None:
                self.ctx.telemetry.end_stream(sid)

    def _handle_verify_file(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self._read_exact(length).decode("utf-8"))
            _, dest = self.ctx.safe_dest_path(payload["path"])
            expected_sha = str(payload.get("sha256", "")).strip().lower()
            expected_size = int(payload.get("size", -1))
            if not dest.exists():
                self._send_json(200, {"ok": False, "reason": "missing"})
                return
            actual_size = dest.stat().st_size
            if expected_size >= 0 and actual_size != expected_size:
                self._send_json(200, {"ok": False, "reason": f"size_mismatch ({actual_size} != {expected_size})"})
                return
            h = hashlib.sha256()
            with open(dest, "rb") as f:
                while True:
                    b = f.read(4 * 1024 * 1024)
                    if not b:
                        break
                    h.update(b)
            actual_sha = h.hexdigest()
            ok = (not expected_sha) or (actual_sha == expected_sha)
            self._send_json(200, {"ok": ok, "sha256": actual_sha, "size": actual_size})
        except Exception as e:
            self._send_json(400, {"error": str(e)})

    def _handle_verify_batch(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self._maybe_decompress(self._read_exact(length))
            payload = json.loads(raw.decode("utf-8"))
            items = payload.get("files", [])
            ok_cnt = 0
            mismatches = []
            for it in items:
                rel = it["path"]
                expected_sha = str(it.get("sha256", "")).strip().lower()
                expected_size = int(it.get("size", -1))
                try:
                    _, dest = self.ctx.safe_dest_path(rel)
                except ValueError as ve:
                    mismatches.append({"path": rel, "reason": str(ve)})
                    continue
                if not dest.exists():
                    mismatches.append({"path": rel, "reason": "missing"})
                    continue
                actual_size = dest.stat().st_size
                if expected_size >= 0 and actual_size != expected_size:
                    mismatches.append({"path": rel, "reason": f"size_mismatch ({actual_size} != {expected_size})"})
                    continue
                h = hashlib.sha256()
                with open(dest, "rb") as f:
                    while True:
                        b = f.read(4 * 1024 * 1024)
                        if not b:
                            break
                        h.update(b)
                actual_sha = h.hexdigest()
                if expected_sha and actual_sha != expected_sha:
                    mismatches.append({"path": rel, "reason": "sha256_mismatch"})
                else:
                    ok_cnt += 1
            self._send_json(200, {"ok": ok_cnt, "mismatches": mismatches})
        except Exception as e:
            self._send_json(400, {"error": str(e)})

    def _handle_direct_put(self, rel_url_path: str):
        sid = None
        try:
            canonical_rel, dest = self.ctx.safe_dest_path(urllib.parse.unquote(rel_url_path))
            length = int(self.headers.get("Content-Length", "0"))
            self.ctx.check_disk_headroom(length)
            sid = self.ctx.telemetry.begin_stream(os.path.basename(canonical_rel), "WEB")
            self.ctx.dir_cache.ensure(dest.parent)
            tmp_path = self.ctx.staging_dir / f"w_{threading.get_ident()}_{secrets.token_hex(6)}.tmp"
            t0 = time.monotonic()
            written = 0
            h = hashlib.sha256()
            try:
                with open(tmp_path, "wb") as f:
                    rem = length
                    while rem > 0:
                        chunk = self.rfile.read(min(STREAM_BUF_SIZE, rem))
                        if not chunk:
                            self.close_connection = True
                            raise EOFError(f"Truncated upload: {written}/{length}")
                        f.write(chunk)
                        h.update(chunk)
                        written += len(chunk)
                        rem -= len(chunk)
                atomic_replace(tmp_path, dest)
            finally:
                if tmp_path.exists():
                    tmp_path.unlink(missing_ok=True)
            mtime_ms = int(dest.stat().st_mtime * 1000)
            self.ctx.state.mark_completed(canonical_rel, written, mtime_ms, h.hexdigest())
            self.ctx.telemetry.record_recent(canonical_rel, written, "WEB")
            self.ctx.telemetry.record_bytes(written, written)
            self.ctx.telemetry.record_event(files=1)
            elapsed = max(time.monotonic() - t0, 0.001)
            self._send_json(
                201,
                {
                    "saved": str(dest),
                    "bytes": written,
                    "sha256": h.hexdigest(),
                    "mb_per_s": round(written / 1048576 / elapsed, 2),
                },
            )
        except Exception as e:
            self.ctx.telemetry.record_event(errors=1)
            self._send_json(400, {"error": str(e)})
        finally:
            if sid is not None:
                self.ctx.telemetry.end_stream(sid)


class WarpLaneServer:
    """Lifecycle wrapper supporting both LAN/VPN mode and Split-Surface TLS 1.3 Internet P2P mode."""

    def __init__(self, ctx: WarpLaneContext, inhibit_sleep: bool = True) -> None:
        self.ctx = ctx
        self.inhibit_sleep = inhibit_sleep
        self._dash_httpd: TurboHTTPServer | None = None
        self._p2p_httpd: TurboHTTPServer | None = None
        self._threads: list[threading.Thread] = []

    def _setup_internet_p2p(self) -> ssl.SSLContext:
        ext_ips = list(self.ctx.local_ips)
        if self.ctx.external_host_override:
            ext_ips.append(self.ctx.external_host_override)

        if self.ctx.use_upnp:
            self.ctx.log(f"Attempting automatic UPnP IGD / NAT-PMP port mapping on TCP {self.ctx.p2p_port}...")
            self.ctx.nat_session = NatMappingSession(self.ctx.p2p_port, self.ctx.p2p_port)
            self.ctx.nat_result = self.ctx.nat_session.open()
            if self.ctx.nat_result.external_ip:
                ext_ips.append(self.ctx.nat_result.external_ip)
            if self.ctx.nat_result.ipv6_address:
                ext_ips.append(self.ctx.nat_result.ipv6_address)
            self.ctx.log(self.ctx.nat_result.details)
            if self.ctx.nat_result.warning:
                self.ctx.log("WARN: " + self.ctx.nat_result.warning)

        self.ctx.ephemeral_cert = generate_ephemeral_cert(extra_ips=ext_ips)
        ssl_ctx = create_server_ssl_context(self.ctx.ephemeral_cert)

        adv_host = (
            self.ctx.external_host_override
            or (self.ctx.nat_result.external_ip if self.ctx.nat_result and self.ctx.nat_result.external_ip else "")
            or self.ctx.local_ips[0]
        )
        adv_port = (
            self.ctx.nat_result.external_port
            if (self.ctx.nat_result and self.ctx.nat_result.external_port)
            else self.ctx.p2p_port
        )
        self.ctx.invite_code = encode_invite(
            host=adv_host,
            port=adv_port,
            token=self.ctx.token,
            cert_fp=self.ctx.ephemeral_cert.fingerprint_sha256,
            tls=True,
        )
        if self.ctx.nat_result and self.ctx.nat_result.ipv6_available and self.ctx.nat_result.ipv6_address != adv_host:
            self.ctx.ipv6_invite_code = encode_invite(
                host=self.ctx.nat_result.ipv6_address,
                port=self.ctx.p2p_port,
                token=self.ctx.token,
                cert_fp=self.ctx.ephemeral_cert.fingerprint_sha256,
                tls=True,
            )
        return ssl_ctx

    def start(self) -> None:
        if self._dash_httpd is not None or self._p2p_httpd is not None:
            return

        if self.ctx.internet_mode:
            ssl_ctx = self._setup_internet_p2p()
            # 1. Public hardened TLS 1.3 binary-only listener
            self._p2p_httpd = TurboHTTPServer(
                (self.ctx.host, self.ctx.p2p_port),
                WarpLaneHandler,
                self.ctx,
                public_p2p=True,
                ssl_context=ssl_ctx,
            )
            # 2. Localhost-only Web Dashboard (never exposed to public Internet)
            self._dash_httpd = TurboHTTPServer(
                ("127.0.0.1", self.ctx.port),
                WarpLaneHandler,
                self.ctx,
                public_p2p=False,
                ssl_context=None,
            )
            for srv in (self._p2p_httpd, self._dash_httpd):
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                self._threads.append(t)
        else:
            self._dash_httpd = TurboHTTPServer(
                (self.ctx.host, self.ctx.port),
                WarpLaneHandler,
                self.ctx,
                public_p2p=False,
                ssl_context=None,
            )
            t = threading.Thread(target=self._dash_httpd.serve_forever, daemon=True)
            t.start()
            self._threads.append(t)

        if self.inhibit_sleep:
            prevent_windows_sleep(True)

    def stop(self) -> None:
        for srv in (self._p2p_httpd, self._dash_httpd):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        self._p2p_httpd = None
        self._dash_httpd = None
        for t in self._threads:
            t.join(timeout=3.0)
        self._threads.clear()
        self.ctx.close()
        if self.inhibit_sleep:
            prevent_windows_sleep(False)

    def serve_forever(self) -> None:
        self.start()
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\nShutting down WarpLane cleanly (closing sockets & removing UPnP port mappings)...", flush=True)
        finally:
            self.stop()


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="warplane-server",
        description="WarpLane Receiver Server — Ultra-fast LAN/VPN & Hardened Internet P2P file transfer engine.",
    )
    ap.add_argument("-d", "--dest", default=os.environ.get("WARPLANE_DEST", str(Path.cwd() / "WarpLane_Received")), help="Destination folder")
    ap.add_argument("--host", default=os.environ.get("WARPLANE_HOST", "0.0.0.0"), help="Bind interface address (default: 0.0.0.0)")
    ap.add_argument("-p", "--port", type=int, default=int(os.environ.get("WARPLANE_PORT", str(DEFAULT_PORT))), help=f"Dashboard / LAN port (default: {DEFAULT_PORT})")
    ap.add_argument("-t", "--token", default=os.environ.get("WARPLANE_TOKEN"), help="Custom access token (default: auto-generated)")
    ap.add_argument("--config", default=os.environ.get("WARPLANE_CONFIG"), help="Path to JSON config file")
    ap.add_argument("--min-free-gb", type=float, default=5.0, help="Disk headroom floor in GiB (default: 5.0)")
    ap.add_argument("--open-browser", action="store_true", help="Auto-open live web dashboard in browser")
    ap.add_argument("--no-sleep-inhibit", action="store_true", help="Do not inhibit Windows sleep")

    # Internet P2P Mode flags
    ap.add_argument("--internet", action="store_true", help="Enable Hardened Internet P2P Mode (Ephemeral TLS 1.3 + UPnP/NAT-PMP + Invite Code)")
    ap.add_argument("--p2p-port", type=int, default=0, help="Explicit public P2P TCP port (default: random high port 42000-59999)")
    ap.add_argument("--no-upnp", action="store_true", help="Skip automatic UPnP/NAT-PMP mapping (use manual port forward or IPv6)")
    ap.add_argument("--external-host", default="", help="Override external IP/hostname encoded into the warp:// Invite Code")
    ap.add_argument("--auto-accept", action="store_true", help="Automatically approve incoming Internet P2P transfer without interactive prompt")
    ap.add_argument("--auto-close", action="store_true", help="Automatically shut down and unmap UPnP port 3s after transfer completes")
    ap.add_argument("--version", action="version", version=f"WarpLane {__version__}")
    return ap


def cli_main(argv: list[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    cfg = Path(args.config).resolve() if args.config else (Path.cwd() / "warplane_config.json")

    def on_cli_pending(req: dict) -> None:
        def _prompt():
            print("\n" + "!" * 72, flush=True)
            print(
                f"  INCOMING INTERNET TRANSFER from {req['peer_ip']}: {req['files']:,} files ({req['total_h']})",
                flush=True,
            )
            print("  Approve in browser dashboard OR type 'y' and press Enter here (or 'n' to reject): ", end="", flush=True)
            try:
                ans = input().strip().lower()
                if ctx.security.approval_status == "pending":
                    ctx.security.set_decision(ans in ("y", "yes"))
                    print(f"  Decision recorded: {'APPROVED' if ans in ('y', 'yes') else 'REJECTED'}", flush=True)
            except EOFError:
                pass
        threading.Thread(target=_prompt, daemon=True).start()

    stop_event = threading.Event()

    def on_cli_complete() -> None:
        if args.auto_close:
            print("\n  Transfer complete! Auto-closing server and removing UPnP mapping in 3s...", flush=True)
            time.sleep(3.0)
            stop_event.set()

    ctx = WarpLaneContext(
        upload_root=Path(args.dest),
        host=args.host,
        port=args.port,
        token=args.token,
        config_file=cfg,
        min_free_gb=args.min_free_gb,
        internet_mode=args.internet,
        p2p_port=args.p2p_port or None,
        require_approval=(args.internet and not args.auto_accept),
        on_pending_callback=on_cli_pending if (args.internet and not args.auto_accept) else None,
        on_complete_callback=on_cli_complete if args.auto_close else None,
        use_upnp=not args.no_upnp,
        external_host_override=args.external_host,
        auto_close=args.auto_close,
    )

    inhibit = (not args.no_sleep_inhibit) and (os.environ.get("WARPLANE_NO_SLEEP_INHIBIT") != "1")
    srv = WarpLaneServer(ctx, inhibit_sleep=inhibit)
    srv.start()

    print("=" * 72, flush=True)
    mode_lbl = "HARDENED INTERNET P2P (TLS 1.3)" if ctx.internet_mode else "LAN / VPN MODE"
    print(f"  WarpLane Server v{__version__}  |  {mode_lbl}", flush=True)
    print("=" * 72, flush=True)
    print(f"  Destination:  {ctx.upload_root}", flush=True)
    if ctx.internet_mode:
        print(f"  Public P2P:   TLS 1.3 on port {ctx.p2p_port} (binary API only, silent drop enabled)", flush=True)
        print(f"  Cert Pin:     {ctx.ephemeral_cert.fingerprint_sha256[:32]}..." if ctx.ephemeral_cert else "", flush=True)
        print(f"  Local Dash:   http://127.0.0.1:{ctx.port}/ (loopback only)", flush=True)
        print("-" * 72, flush=True)
        print("  ONE-TIME WARP INVITE CODE (share privately with sender):", flush=True)
        print(f"  {ctx.invite_code}", flush=True)
        if ctx.ipv6_invite_code:
            print("  DIRECT IPv6 INVITE CODE:", flush=True)
            print(f"  {ctx.ipv6_invite_code}", flush=True)
        print("-" * 72, flush=True)
        print(f'  Sender CLI:   WarpLane-Sender.exe --source "D:\\Folder" --invite "{ctx.invite_code}"', flush=True)
    else:
        print(f"  Access Token: {ctx.token}", flush=True)
        for ip in ctx.local_ips:
            print(f"  Dashboard:    http://{ip}:{ctx.port}/", flush=True)
    print("=" * 72, flush=True)
    print("  Press Ctrl+C to stop (UPnP mapping & ephemeral TLS keys auto-cleaned).", flush=True)

    if args.open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(f"http://127.0.0.1:{ctx.port}/")).start()

    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nShutting down WarpLane cleanly...", flush=True)
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_main())
