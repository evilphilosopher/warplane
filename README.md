# WarpLane

> **Ultra-fast, resumable, SHA-256 verified multi-tier file transfer engine for LAN, Wi-Fi, VPN, and Hardened Direct Internet P2P (TLS 1.3 + Auto UPnP).**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Release](https://img.shields.io/badge/Release-v1.2.0-3b82f6.svg)](https://github.com/evilphilosopher/warplane/releases/latest)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3b82f6.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-8b5cf6.svg)](#quick-start)
[![Website](https://img.shields.io/badge/Project%20Page-GitHub%20Pages-0ea5e9.svg)](https://evilphilosopher.github.io/warplane/)

Transferring a **200+ GB folder with thousands of mixed-size files** (bytes, KBs, MBs, and multi-GB archives) over the Internet, Wi-Fi, or a Site-to-Site VPN exposes every weakness of traditional tools: SMB stalls on latency, `scp` chokes on single-stream TCP limits and restarts from byte 0 on drop, and cloud drives cap speed and size.

**WarpLane** gives you **100% direct peer-to-peer ISP/LAN line rate** with a **3-tier batch + striped-chunk engine**, **exact 16 MiB chunk-level resume**, **in-flight SHA-256 verification**, and **Hardened Internet P2P Mode** (ephemeral TLS 1.3 certificate pinning, automatic UPnP IGD / NAT-PMP / IPv6 Direct, one-click `warp://` Invite Codes, and receiver Accept/Reject approval).

---

## Table of Contents

- [Key Features](#key-features)
- [How It Works](#how-it-works)
- [Quick Start: 100% Browser P2P (Zero Installs on Either End)](#quick-start-100-browser-p2p-zero-installs-on-either-end)
- [Quick Start: Internet P2P (Any Two People Online)](#quick-start-internet-p2p-any-two-people-online)
- [Quick Start: LAN / Wi-Fi / VPN](#quick-start-lan--wi-fi--vpn)
- [Comparison With Other Tools](#comparison-with-other-tools)
- [CLI Reference](#cli-reference)
- [Protocol & Security Architecture](#protocol--security-architecture)
- [Performance Tuning & Troubleshooting](#performance-tuning--troubleshooting)
- [Building From Source](#building-from-source)
- [License](#license)

---

## Key Features

- **Native Dark-Mode Desktop GUIs on BOTH Sides (v1.2.0)** — Double-click **`WarpLane-Server.exe`** for a live sparkline dashboard, 1-click Copy Share Message, inline Accept/Reject banner, Open Folder, Firewall Helper, and Auto-Close; double-click **`WarpLane-Sender.exe`** (~55 KB!) for a native WinForms Dark GUI with **Drag-and-Drop folders**, live GDI+ speed sparkline, **Pause/Resume**, and **Live Bandwidth Limiter** (`50–500 Mbps` or `Unlimited`)!
- **Hardened Direct Internet P2P** — No central relay bottleneck! Pure-stdlib **UPnP IGD + NAT-PMP (RFC 6886) + IPv6 Direct** automatically maps a random high ephemeral port (`42000–59999`) with a rolling 10-minute lease and auto-unmaps on exit. Detects Double-NAT and ISP CGNAT automatically.
- **Zero-Trust Internet Security** — Fresh ephemeral **TLS 1.3** ECDSA P-256 cert per session with **SHA-256 certificate pinning** inside the `warp://1:...` Invite Code, split localhost/public surface (no public Web UI or scripts), silent drop on probes, per-IP auto-ban, single-peer lock, and explicit **Receiver Accept/Reject** approval before a single byte is written.
- **RTT-Aware Auto-Stream Tuning** — Automatically probes median latency and dials in `8 / 12 / 16` parallel Keep-Alive streams to overcome high-BDP Internet latency and packet loss.
- **3-Tier Adaptive Transfer Engine** — Small files (`< 2 MiB`) pack into `WPL1` streaming binary bundles; medium files (`2–32 MiB`) stream whole; large files (`> 32 MiB`) split into **16 MiB parallel striped chunks** scheduled largest-first.
- **Exact Chunk-Level Resume** — Crash-safe **SQLite WAL** staging tracks every verified file and 16 MiB chunk. Survives Wi-Fi drops, VPN reconnects, Ctrl+C, and full reboots with zero wasted bytes.
- **In-Flight SHA-256 + Batched Audit** — Every chunk and file is SHA-256 verified in memory before touching the destination directory, plus an optional `--verify-only` full disk-to-disk audit.
- **Adaptive 32 KiB Entropy-Probed Compression** — Samples each chunk in ~0.1 ms; skips already-compressed media/archives and GZip-compresses text, configs, shaders, and raw assets on the fly.
- **Native Desktop GUI + Standalone Windows EXEs + Cross-Platform Python** — Double-click `WarpLane-Server.exe` (~15.8 MB) and `WarpLane-Sender.exe` (~55 KB) on Windows for full GUI mode (or pass flags for headless CLI), or run natively on macOS/Linux with Python 3.10+.

---

## How It Works

```mermaid
flowchart LR
    SRC["Source Folder<br/>(Bytes to Multi-GB)"] --> HS["TLS 1.3 Pinned Handshake<br/>&amp; Receiver Accept Gate"]
    HS --> SCAN["RTT Auto-Tune &amp; Resume Diff<br/>(GET /api/state)"]
    SCAN --> T1["Tier 1: Small (&lt; 2 MiB)<br/>WPL1 Binary Bundles"]
    SCAN --> T2["Tier 2: Medium (2–32 MiB)<br/>Single-Stream Whole File"]
    SCAN --> T3["Tier 3: Large (&gt; 32 MiB)<br/>16 MiB Parallel Striped Chunks"]

    T1 --> COMP["32 KiB Entropy Probe<br/>Adaptive GZip"]
    T2 --> COMP
    T3 --> COMP

    COMP --> POOL["8–16 Parallel Persistent<br/>TLS 1.3 / HTTP/1.1 Streams"]
    POOL --> VERIFY["Server In-Memory<br/>SHA-256 Verification"]
    VERIFY --> STAGE[".warplane_staging/<br/>SQLite WAL + .part Files"]
    STAGE --> COMMIT["Atomic Rename + Preserve mtime<br/>Destination Folder"]
```

---

## Quick Start: 100% Browser P2P (Zero Installs on Either End)

Don't want to download an `.exe` or run Python? Open **[WarpLane Web](https://evilphilosopher.github.io/warplane/web.html)** on **both** devices (Windows, macOS, Linux, Chromebook, Android, iPhone):

1. **Sender** clicks **Create Offer Code** (`wweb-o1:...`) and sends it via WhatsApp / Discord / iMessage.
2. **Receiver** pastes the Offer Code, clicks **Generate Answer Code** (`wweb-a1:...`), and sends it back.
3. **Sender** pastes the Answer Code and clicks **Connect Peer** → direct DTLS-encrypted WebRTC P2P link established with **zero servers, zero accounts, and zero installs**!

- In **Chrome / Edge / Brave**, the receiver can pick a save folder via the **File System Access API** to stream chunks straight to disk without using RAM (Firefox/Safari fall back to standard browser downloads).
- Includes drag-and-drop folders, live 60s speed sparkline, Pause/Resume, optional live bandwidth cap, and SHA-256 verification (files `<= 256 MiB`).
- For **200+ GB folders at 1 Gbps+**, use the native Windows EXEs or Python CLI below.

---

## Quick Start: Internet P2P (Any Two People Online)

Download **`WarpLane-Server.exe`** and **`WarpLane-Sender.exe`** from **[GitHub Releases](https://github.com/evilphilosopher/warplane/releases/latest)** (zero Python or admin rights needed):

### Step 1 — Receiver PC (Accepting the Files)
1. Double-click **`WarpLane-Server.exe`** (or run `WarpLane-Server.exe --dest "C:\WarpLane_Received" --internet`).
2. Select **Internet P2P (TLS 1.3 + Auto UPnP + Invite Code)** and pick your **Destination Folder**.
3. Click **Start Server** → WarpLane automatically maps an ephemeral UPnP/NAT-PMP port (or IPv6 Direct), generates a pinned ephemeral TLS 1.3 certificate, and creates a one-time **Warp Invite Code** (`warp://1:...`).
4. Click **Copy Invite** and send it privately to the sender (WhatsApp, Discord, Signal, iMessage).

### Step 2 — Sender PC (Sending the Folder)
Double-click **`WarpLane-Sender.exe`** (drag in your folder and paste the `warp://1:...` Invite Code), or run via CLI:

```powershell
# Windows Standalone EXE (~35 KB)
WarpLane-Sender.exe --source "D:\FolderToSend" --invite "warp://1:eyJ2IjoxLC..."

# macOS / Linux / Python 3
python -m warplane send "/path/to/folder" --invite "warp://1:eyJ2IjoxLC..."
```

### Step 3 — Approve & Transfer at Full Line Speed
- Receiver gets a confirmation popup: *"Incoming Internet P2P transfer from `<peer_ip>`: 5,120 files (210.4 GB) — Accept?"*
- Click **Accept** → WarpLane auto-tunes stream count for the connection's RTT and blasts directly peer-to-peer over pinned TLS 1.3!
- When finished (or when you stop the server), WarpLane automatically closes the socket, removes the UPnP/NAT-PMP mapping, and deletes ephemeral TLS keys.

---

## Quick Start: LAN / Wi-Fi / VPN

### Option A: Windows Pre-Built EXEs
1. Receiver: Double-click `WarpLane-Server.exe` in **LAN / VPN Mode** and click **Start Server**.
2. Sender: Run `WarpLane-Sender.exe` or click **Copy Sender Command** for the zero-install PowerShell 1-liner:

```powershell
irm "http://192.168.1.50:8899/send.ps1?token=YOUR_TOKEN" -OutFile "$env:TEMP\warplane_send.ps1"; powershell -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\warplane_send.ps1" -Source "D:\FolderToSend" -Streams 8
```

### Option B: Cross-Platform Python 3 (macOS / Linux / Windows)
```bash
git clone https://github.com/evilphilosopher/warplane.git
cd warplane
pip install -e ".[p2p]"   # `cryptography` optional for Internet TLS 1.3 (or uses system `openssl`)

# LAN/VPN Receiver
warplane server --dest "/path/to/received" --port 8899

# Internet P2P Receiver
warplane server --dest "/path/to/received" --internet --open-browser

# Sender (LAN/VPN or Internet Invite)
warplane send "/path/to/folder" --invite "warp://1:..."
```

### Option C: Browser Drag-and-Drop (LAN / VPN)
Open `http://<RECEIVER_IP>:8899/` from any browser (desktop or mobile) to drag & drop files/folders or run the built-in **1 / 4 / 8 / 16-stream Speedtest**.

---

## Comparison With Other Tools

| Feature | WarpLane v1.1 | SMB / Explorer | Robocopy | SCP / SFTP | Cloud Drives |
|---|:---:|:---:|:---:|:---:|:---:|
| Direct Internet P2P (Auto UPnP / NAT-PMP / IPv6) | Yes (`warp://` Invite) | Unsafe over WAN | No | Needs port forward | Slow upload/download twice |
| End-to-End TLS 1.3 + Cert Pinning | Yes (MITM-proof) | Optional | No | SSH keys | Provider sees/scans |
| Small-File Batching (5,000+ files) | Yes (`WPL1` bundles) | Very slow on latency | Moderate | Very slow | Rate-limited |
| Multi-Stream Striping *Inside* 1 Large File | Yes (16 MiB chunks) | SMB Multichannel only | No | No | Varies |
| Exact Mid-File Resume on Drop / Reboot | 16 MiB Chunk SQLite WAL | Restarts file | Slow (`/Z`) | Restarts file | Varies |
| In-Flight SHA-256 + Batched Full Audit | Yes | No | No | Transport only | Partial |
| Size Limit / Cost | Unlimited / Free | Unlimited | Unlimited | Unlimited | Paid tiers |

---

## CLI Reference

### Receiver (`WarpLane-Server.exe` / `warplane server`)

| Flag | Default | Description |
|---|---|---|
| `-d, --dest <path>` | `./WarpLane_Received` | Destination directory |
| `--internet` | Off | Enable Hardened Internet P2P Mode (TLS 1.3 + Auto UPnP/NAT-PMP + Invite Code) |
| `--p2p-port <int>` | Random `42000–59999` | Explicit public TLS P2P port |
| `--no-upnp` | Off | Skip automatic UPnP/NAT-PMP (use manual forward or IPv6) |
| `--external-host <ip>` | Auto-detected | Override public IP/domain encoded in Invite Code |
| `--auto-accept` | Off | Skip interactive Accept/Reject prompt in `--internet` mode |
| `--auto-close` | Off | Automatically shut down and remove UPnP mapping 3s after transfer completes |
| `-p, --port <int>` | `8899` | LAN port (or localhost-only dashboard port in `--internet` mode) |
| `-t, --token <str>` | Auto-generated | Custom access token |
| `--min-free-gb <float>` | `5.0` | Reject uploads below free-disk floor (HTTP 507) |
| `--open-browser` | Off | Auto-open dashboard in browser |
| `--gui` | Auto on EXE double-click | Launch native Tkinter GUI |

### Sender (`WarpLane-Sender.exe` / `warplane send` / `send.ps1`)

| Flag (EXE / Python) | Flag (PowerShell) | Default | Description |
|---|---|---|---|
| `-s, --source <path>` | `-Source <path>` | Required | Local folder to send |
| `-i, --invite <code>` | `-Invite <code>` | — | One-time `warp://1:...` Internet P2P Invite Code |
| `-u, --server <url>` | `-Server <url>` | Injected | LAN/VPN receiver URL |
| `-t, --token <str>` | `-Token <str>` | Injected | Access token |
| `-n, --streams <int>` | `-Streams <int>` | `0` (Auto for Invite) / `8` (LAN) | Parallel streams (`0` = RTT auto-tuned `8/12/16`) |
| `-c, --chunk-mb <int>` | `-ChunkMB <int>` | `16` | Large-file chunk size in MiB (`4–64`) |
| `--max-mbps <num>` | `-MaxMbps <num>` | `0` (Unlimited) | Optional upload speed cap in Mbps (live-adjustable in Sender GUI) |
| `--gui` | — | Auto on EXE double-click | Launch Native Dark-Mode Sender Desktop GUI |
| `--no-compress` | `-NoCompress` | Off | Disable adaptive 32 KiB entropy-probed GZip |
| `--verify-only` | `-VerifyOnly` | Off | Batched full-file SHA-256 audit only |
| `--verify-after` | `-VerifyAfter` | Off | Run full SHA-256 audit right after transfer |

---

## Protocol & Security Architecture

- **`warp://1:...` Invite Format**: URL-safe Base64 compact JSON containing `{v, h, p, t, s, fp}` (host, port, 192-bit session token, TLS flag, and 64-hex DER SHA-256 certificate fingerprint).
- **Split Surface**: In `--internet` mode, the public TLS port serves *only* authenticated binary transfer endpoints (`/api/handshake`, `/api/ping`, `/api/state`, `/api/mkdirs`, `/api/upload-*`, `/api/verify-*`, `/api/complete`), suppresses `Server:` headers, silently drops unauthorized probes, bans IPs after 5 failures, and locks to a single approved peer.
- **Double-NAT / CGNAT Diagnostics**: Automatically compares your router's WAN IP against public IP echo and warns immediately if your ISP uses CGNAT (`100.64.0.0/10`) or Double NAT.
- See [SECURITY.md](SECURITY.md) for the complete threat model.

---

## Performance Tuning & Troubleshooting

1. **Windows Firewall**: On first run, click **Allow** on the Windows Firewall prompt for `WarpLane-Server.exe` (or run `New-NetFirewallRule -DisplayName "WarpLane-8899" -Direction Inbound -Protocol TCP -LocalPort 8899 -Action Allow` for LAN mode).
2. **Router Has UPnP Disabled or ISP Uses CGNAT**:
   - WarpLane checks **UPnP IGD → NAT-PMP → IPv6 Direct** automatically.
   - If your router has UPnP disabled, enable UPnP/NAT-PMP temporarily or forward a single TCP port and pass `--internet --no-upnp --p2p-port 49500`.
   - If your ISP uses IPv4 CGNAT (Starlink, T-Mobile Home, cellular), use the **Direct IPv6 Invite Code** (when both peers have IPv6) or connect over Tailscale/WireGuard.
3. **Windows Defender on Massive Game/Media Folders**: Temporarily excluding the destination folder during a 100+ GB transfer prevents antivirus real-time scanning from throttling NTFS disk writes.

---

## Building From Source

```powershell
git clone https://github.com/evilphilosopher/warplane.git
cd warplane
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
python -m unittest discover -s tests -v
```

---

## License

MIT License — see [LICENSE](LICENSE).
