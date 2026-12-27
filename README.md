# WarpLane

> **Ultra-fast, resumable, SHA-256 verified multi-tier file transfer engine for LAN, Wi-Fi, Tailscale, WireGuard, and Site-to-Site VPNs.**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3b82f6.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-8b5cf6.svg)](#quick-start)
[![Dependencies](https://img.shields.io/badge/Runtime%20Dependencies-Zero-10b981.svg)](#architecture)
[![Website](https://img.shields.io/badge/Project%20Page-GitHub%20Pages-0ea5e9.svg)](https://evilphilosopher.github.io/warplane/)

Transferring a **200+ GB folder with thousands of mixed-size files** (bytes, KBs, MBs, and multi-GB archives) over Wi-Fi or a Site-to-Site VPN exposes every weakness of traditional tools: SMB stalls on latency, `scp` chokes on single-stream TCP limits and drops back to byte 0 on disconnect, and per-file HTTP scripts waste minutes on connection handshakes.

**WarpLane** solves all of them in a **zero-dependency** receiver + sender engine with a live web dashboard, built-in multi-stream speedtest, native Windows executables, and exact chunk-level resumability.

---

## Table of Contents

- [Key Features](#key-features)
- [How It Works (3-Tier Architecture)](#how-it-works-3-tier-architecture)
- [Comparison With Other Tools](#comparison-with-other-tools)
- [Quick Start](#quick-start)
  - [Option 1: Windows Pre-Built Executables (Easiest)](#option-1-windows-pre-built-executables-easiest)
  - [Option 2: Zero-Install PowerShell Sender (1-Liner)](#option-2-zero-install-powershell-sender-1-liner)
  - [Option 3: Cross-Platform Python 3 (macOS / Linux / Windows)](#option-3-cross-platform-python-3-macos--linux--windows)
  - [Option 4: Browser Drag-and-Drop](#option-4-browser-drag-and-drop)
- [Web Dashboard & Speedtest](#web-dashboard--speedtest)
- [CLI Reference](#cli-reference)
- [Protocol & Integrity Details](#protocol--integrity-details)
- [Performance Tuning & Troubleshooting](#performance-tuning--troubleshooting)
- [Security Model](#security-model)
- [Building From Source](#building-from-source)
- [License](#license)

---

## Key Features

- **3-Tier Adaptive Transfer Engine** — Automatically routes tiny files (`< 2 MiB`) into streaming binary batches, medium files (`2–32 MiB`) onto single persistent streams, and large files (`> 32 MiB`) into parallel **16 MiB striped chunks** across multiple threads.
- **Exact Chunk-Level Resume** — Crash-safe **SQLite WAL** staging database tracks every completed file and every verified 16 MiB chunk. If your VPN drops at 198.4 GB of 210 GB (even mid-file on a 40 GB archive), WarpLane resumes from the exact next 16 MiB chunk with zero wasted bytes.
- **End-to-End SHA-256 Verification** — Every batch entry, whole file, and 16 MiB chunk is verified in memory via SHA-256 *before* touching the destination folder, then atomically committed. Includes an optional batched disk-to-disk `--verify-only` cryptographic audit.
- **Adaptive Entropy-Probed Compression** — Samples 32 KiB in ~0.1 ms before sending. Already-compressed archives (`.zip`, `.mp4`, `.bik`, `.ogg`, incompressible `.pak`) are sent raw at full wire speed; compressible configs, logs, XML/JSON, shaders, and raw assets are GZip-compressed on the fly.
- **Zero-Install Sender Options** — Receiver serves a self-contained PowerShell script (`/send.ps1`) that compiles native multi-threaded .NET C# in memory on Windows (zero installs, no admin required), a ~32 KB native `WarpLane-Sender.exe`, and a pure Python 3 stdlib sender (`/send.py`) for macOS/Linux.
- **Built-In Multi-Stream Speedtest** — Benchmark 1, 4, 8, or 16 parallel streams + ping/jitter directly between sender and receiver (100% in-memory, zero disk wear) to pick the ideal `--streams` count for your link.
- **Live Telemetry Dashboard & Native Desktop GUI** — Real-time effective vs. wire Mbps sparkline, compression savings, active stream badges, per-file chunk progress bars, multi-IP interface picker, and a clean desktop GUI launcher when double-clicking `WarpLane-Server.exe`.
- **Resilient by Default** — Auto-retries transient network drops up to 60× with exponential backoff, preserves original timestamps (`mtime`) and empty directories, prevents Windows sleep while transferring, and enforces a configurable free-disk safety floor.

---

## How It Works (3-Tier Architecture)

```mermaid
flowchart LR
    SRC["Source Folder<br/>(Bytes to Multi-GB)"] --> SCAN["Scanner &amp; Resume Diff<br/>(GET /api/state)"]
    SCAN --> T1["Tier 1: Small (&lt; 2 MiB)<br/>Pack up to 128 files / 8 MiB<br/>WPL1 Binary Bundle"]
    SCAN --> T2["Tier 2: Medium (2–32 MiB)<br/>Single-Stream Whole File"]
    SCAN --> T3["Tier 3: Large (&gt; 32 MiB)<br/>Split into 16 MiB Striped Chunks<br/>Largest-First Scheduling"]

    T1 --> COMP["32 KiB Entropy Probe<br/>Adaptive GZip (Fastest)"]
    T2 --> COMP
    T3 --> COMP

    COMP --> POOL["N Parallel Persistent<br/>HTTP/1.1 Keep-Alive Streams<br/>(TCP_NODELAY, No WPAD Proxy)"]
    POOL --> VERIFY["Server In-Memory<br/>SHA-256 Verification"]
    VERIFY --> STAGE[".warplane_staging/<br/>SQLite WAL + .part Files"]
    STAGE --> COMMIT["Atomic Rename + Preserve mtime<br/>Destination Folder"]
```

### Why This Is So Fast Over VPNs & Wi-Fi
1. **Eliminates Small-File Latency**: Sending 4,500 tiny files individually over a 15 ms VPN wastes ~67 seconds on pure RTT per thread. Packing them into `WPL1` bundles collapses 4,500 HTTP requests into ~35 requests while keeping TCP in full congestion-window cruise speed.
2. **Eliminates Single-Stream Tail Stragglers**: Over WAN/VPN/Wi-Fi, a single TCP stream slows down drastically after any packet loss. Splitting large files into 16 MiB chunks across 8 parallel Keep-Alive streams saturates the entire pipe right down to the very last chunk.
3. **Zero Corruption**: Destination files are never written partially in place. Staged `.part`/`.tmp` files are only moved into the destination directory once every byte passes SHA-256 validation.

---

## Comparison With Other Tools

| Feature | WarpLane | SMB / File Explorer | Robocopy | SCP / SFTP | Browser Upload |
|---|:---:|:---:|:---:|:---:|:---:|
| Small-file batching (5,000+ files) | Yes (`WPL1` bundles) | Very slow over VPN | Moderate | Slow | Very slow |
| Multi-stream striping *within* 1 large file | Yes (16 MiB chunks) | Needs SMB Multichannel | No | No | No |
| Resume mid-file after drop / reboot | Exact 16 MiB chunk | Restarts file | `/Z` (very slow) | Restarts file | Restarts file |
| In-flight SHA-256 verification | Every chunk & file | No | No | Transport only | No |
| Adaptive per-chunk compression | Yes (32 KiB probe) | No | No | All-or-nothing | No |
| Zero-install sender on Windows | 1-liner or 32 KB EXE | Built-in | Built-in | Needs SSH server | Browser only |
| Live web speedtest & dashboard | Built-in | No | No | No | No |

---

## Quick Start

### Option 1: Windows Pre-Built Executables (Easiest)

Download the latest release binaries from **[GitHub Releases](https://github.com/evilphilosopher/warplane/releases/latest)**:
- **`WarpLane-Server.exe`** — Run on the **receiving PC**
- **`WarpLane-Sender.exe`** — Run on the **sending PC** (~32 KB, zero dependencies)

1. **On the Receiver PC**: Double-click `WarpLane-Server.exe`.
   - Pick your **Destination Folder**, select your LAN/VPN **Target IP**, and click **Start Server**.
   - Click **Open Web Dashboard** to view live throughput or run the built-in Speedtest.
2. **On the Sender PC**: Either double-click `WarpLane-Sender.exe` for **Interactive Guided Mode** (drag & drop your folder right into the prompt), or run via CLI:

```powershell
WarpLane-Sender.exe --source "D:\FolderToSend" --server "http://192.168.1.50:8899" --token "YOUR_TOKEN" --streams 8
```

---

### Option 2: Zero-Install PowerShell Sender (1-Liner)

No downloads or admin rights needed on the sending Windows PC!

1. Start `WarpLane-Server.exe` (or `python -m warplane`) on the **receiver PC** and open the Web Dashboard (`http://<RECEIVER_IP>:8899/`).
2. Click **Copy PowerShell Command** in the dashboard and paste it into **Windows PowerShell** on the **sender PC**:

```powershell
irm "http://192.168.1.50:8899/send.ps1?token=YOUR_TOKEN" -OutFile "$env:TEMP\warplane_send.ps1"; powershell -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\warplane_send.ps1" -Source "D:\FolderToSend" -Streams 8
```

> **Interruped or want to pause?** Press `Ctrl+C` anytime. Re-run the exact same command later to skip all completed files and resume half-finished multi-GB files from the exact next 16 MiB chunk.

---

### Option 3: Cross-Platform Python 3 (macOS / Linux / Windows)

Requires **Python 3.10+** and **zero `pip` dependencies** (100% Python standard library):

```bash
git clone https://github.com/evilphilosopher/warplane.git
cd warplane

# Optional editable install (adds `warplane`, `warplane-server`, `warplane-send` commands)
pip install -e .

# Receiver machine
python -m warplane server --dest "/path/to/destination" --port 8899

# Sender machine (or download send.py straight from the receiver dashboard)
python -m warplane send "/path/to/source" --server "http://192.168.1.50:8899" --token "YOUR_TOKEN" --streams 8
```

---

### Option 4: Browser Drag-and-Drop

Open `http://<RECEIVER_IP>:8899/` from any device on your network (Windows, macOS, Linux, phone, tablet) and drag files or pick a folder right in the **Quick Browser Upload** panel.

---

## Web Dashboard & Speedtest

Opening `http://<RECEIVER_IP>:8899/` provides:
- **Automatic Interface / IP Picker**: Detects all local LAN, Wi-Fi, VPN, and Tailscale IPv4 addresses and dynamically updates all copy-paste commands.
- **Live Transfer Monitor**: Effective Mbps & MiB/s, Wire Mbps, Peak speed, 60-second throughput sparkline, total received bytes & file count, compression savings, active stream badges, and live chunk progress bars for large files.
- **Multi-Stream Network Speedtest**: Compare 1, 4, 8, and 16 parallel streams + median ping & jitter (in-memory, zero disk writes) to dial in optimal parallelism before pushing huge folders.
- **Staging Maintenance**: One-click cleanup for temporary `.part`/`.tmp` files once transfers finish.

---

## CLI Reference

### Receiver (`WarpLane-Server.exe` / `python -m warplane server`)

| Flag | Default | Description |
|---|---|---|
| `-d, --dest <path>` | `./WarpLane_Received` | Destination directory for incoming files |
| `--host <ip>` | `0.0.0.0` | Bind address |
| `-p, --port <int>` | `8899` | TCP listen port |
| `-t, --token <str>` | Auto-generated | Custom access token (saved in `warplane_config.json`) |
| `--config <path>` | `./warplane_config.json` | Path to JSON config file |
| `--min-free-gb <float>` | `5.0` | Reject uploads if free disk drops below threshold (HTTP 507) |
| `--open-browser` | Off | Auto-open dashboard in default browser on start |
| `--no-sleep-inhibit` | Off | Allow Windows to sleep while server is running |
| `--gui` | Auto on EXE double-click | Launch native Tkinter desktop GUI |

### Sender (`WarpLane-Sender.exe` / `warplane send` / `send.ps1`)

| Flag (EXE / Python) | Flag (PowerShell) | Default | Description |
|---|---|---|---|
| `-s, --source <path>` | `-Source <path>` | Required | Source folder to transfer |
| `-u, --server <url>` | `-Server <url>` | Injected | Receiver URL (`http://<IP>:8899`) |
| `-t, --token <str>` | `-Token <str>` | Injected | Receiver access token |
| `-n, --streams <int>` | `-Streams <int>` | `8` | Parallel HTTP/1.1 Keep-Alive workers (`1–32`) |
| `-c, --chunk-mb <int>` | `-ChunkMB <int>` | `16` | Large-file chunk size in MiB (`4–64`) |
| `--no-compress` | `-NoCompress` | Off | Disable adaptive 32 KiB entropy-probed GZip |
| `--verify-only` | `-VerifyOnly` | Off | Run batched full-file SHA-256 audit without transferring |
| `--verify-after` | `-VerifyAfter` | Off | Run full SHA-256 audit immediately after transfer finishes |

---

## Protocol & Integrity Details

### `WPL1` Small-File Batch Binary Format (`POST /api/upload-batch`)
All integers are little-endian:
```text
[4 bytes]  Magic: "WPL1"
[4 bytes]  uint32: file_count
For each file:
  [4 bytes]  uint32: rel_path_utf8_len
  [N bytes]  UTF-8 POSIX relative path (e.g. "assets/config.json")
  [8 bytes]  int64:  mtime_ms (UTC Unix epoch milliseconds)
  [8 bytes]  uint64: file_size
  [32 bytes] raw SHA-256 digest of file payload
  [M bytes]  raw file payload
```
The entire batch may optionally carry `Content-Encoding: gzip` if the 32 KiB entropy probe finds >= 15% compression savings.

### Striped Large-File Chunk Headers (`PUT /api/upload-chunk`)
Paths are Base64-encoded (`X-Rel-Path-B64`) so Unicode characters, spaces, `#`, `%`, and `[brackets]` never break URL routing:
- `X-Rel-Path-B64`, `X-File-Size`, `X-File-Mtime`
- `X-Chunk-Index`, `X-Total-Chunks`, `X-Chunk-Offset`, `X-Chunk-Size`, `X-Chunk-Unit`
- `X-Chunk-SHA256` (hex SHA-256 of the uncompressed chunk)

Every chunk is verified in memory before writing to `<dest>/.warplane_staging/<sha1>.part` and recording in SQLite WAL (`state.db`). Once `received_chunks == total_chunks`, the `.part` file is size-checked, timestamped, and atomically promoted via `os.replace()`.

---

## Performance Tuning & Troubleshooting

1. **Allow the Port Through Windows Firewall (Receiver PC)**
   Run once in an Administrator PowerShell on the receiving Windows PC:
   ```powershell
   New-NetFirewallRule -DisplayName "WarpLane-8899" -Direction Inbound -Protocol TCP -LocalPort 8899 -Action Allow
   ```
   Remove it when done:
   ```powershell
   Remove-NetFirewallRule -DisplayName "WarpLane-8899"
   ```
2. **Dial In `--streams` Using the Built-In Speedtest**
   - **Gigabit LAN / low-latency VPN (< 15 ms)**: `6–8` streams is typically optimal.
   - **Higher-latency Site-to-Site VPN (20–80 ms)**: Try `8–12` streams to overcome Bandwidth-Delay Product (BDP).
   - **Slower Wi-Fi (< 150 Mbps)**: `4–6` streams avoids excessive Wi-Fi contention.
3. **Antivirus Real-Time Scanning on Massive Folders**
   When writing thousands of `.dll`/`.exe`/archive files on Windows, Defender Real-Time Protection can throttle disk writes. Temporarily excluding your destination folder in Windows Security during a 100+ GB transfer (and removing the exclusion afterward) can significantly improve write throughput.

---

## Security Model

WarpLane is designed for **private trusted networks** (home LAN, Tailscale, WireGuard, ZeroTier, Site-to-Site VPN):
- **Token Authentication**: Every API, script-download, and upload endpoint requires a random high-entropy token (`X-Token` header or `?token=` query parameter), validated with constant-time `hmac.compare_digest`.
- **Strict Path Sandboxing**: Relative paths are normalized and checked against the destination root (`..`, drive prefixes, and `.warplane_staging` escapes are rejected with HTTP 400).
- **Plain HTTP Transport**: WarpLane uses plain HTTP for maximum throughput over already-encrypted tunnels (WireGuard/IPsec/Tailscale) or private LANs. **Do not expose port 8899 directly to the public internet** without putting it behind a VPN or TLS reverse proxy.

See [SECURITY.md](SECURITY.md) for full details.

---

## Building From Source

### Build Windows Standalone EXEs (`WarpLane-Server.exe` & `WarpLane-Sender.exe`)

```powershell
git clone https://github.com/evilphilosopher/warplane.git
cd warplane
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
```

Outputs:
- `dist\WarpLane-Server.exe` (PyInstaller one-file bundle with GUI + CLI + embedded sender scripts)
- `dist\WarpLane-Sender.exe` (~32 KB native .NET Framework 4.x executable)
- `dist\SHA256SUMS.txt`

### Run Automated Test Suite

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](LICENSE).
