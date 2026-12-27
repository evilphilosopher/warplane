# Changelog

All notable changes to **WarpLane** are documented in this file.

## [1.2.0] — Desktop GUI Studio, Live Bandwidth Limiter & Enhanced Telemetry

### Added
- **Native Dark-Mode Desktop GUI inside `WarpLane-Sender.exe`** (~55 KB, zero external dependencies):
  - Double-click `WarpLane-Sender.exe` (or pass `--gui`) to open a modern WinForms dark UI with **Drag-and-Drop Folder Zone** and instant file count + 3-tier breakdown preview.
  - Auto-validates pasted `warp://1:...` Internet P2P Invite Codes with live TLS 1.3 cert-pin badge, or accepts LAN/VPN URL + Token.
  - **Custom GDI+ Anti-Aliased Live 60-Second Throughput Sparkline**, modern gradient progress bar, and 4 KPI metric cards.
  - **Live Pause / Resume** and **Cancel** buttons without losing completed chunks.
  - **Live Bandwidth Limiter** (`Unlimited`, `50`, `100`, `250`, `500 Mbps`) adjustable even mid-transfer (`--max-mbps` / `-MaxMbps` also supported across CLI, PowerShell, and Python senders).
- **Redesigned Receiver Desktop GUI (`WarpLane-Server.exe`)**:
  - Modern dark-glass card layout with live **Effective + Wire Dual-Line Throughput Sparkline**, 4 KPI tiles, and glowing live status pill.
  - **Inline Incoming Transfer Approval Banner** (Accept / Reject & Block) with sound notification.
  - **Open Destination Folder**, **Copy Share Message** (ready-to-paste WhatsApp/Discord instructions), **Windows Firewall Helper**, and **Auto-Close Port After Transfer** (`--auto-close`).
- **Upgraded Live Web Dashboard**:
  - Dual-line canvas chart (Effective vs. Wire Mbps with Y-axis scale and dashed grid), compression ratio `%`, live recent-files activity feed (`[BATCH]` / `[FILE]` / `[CHUNK]` / `[WEB]`), searchable received-files table, smart speedtest stream recommendation, and audio chimes.

## [1.1.0] — Hardened Direct Internet P2P Mode (Phase 1)

### Added
- Pure-stdlib **UPnP IGD + NAT-PMP (RFC 6886) + IPv6 Direct** automatic NAT port mapping with random ephemeral ports (`42000–59999`), 10-minute rolling leases, auto-teardown, and Double-NAT / CGNAT diagnostics.
- **Ephemeral TLS 1.3 + SHA-256 Certificate Pinning** encoded into one-time `warp://1:...` Invite Codes.
- **Zero-Trust Split Surface**: Loopback-only Web Dashboard vs. binary-only public TLS port with silent drop, per-IP auto-ban, single-peer lock, and Receiver Accept/Reject Gate.
- **RTT-Aware Auto-Stream Tuning** (`8 / 12 / 16` parallel streams).

## [1.0.0] — Initial Public Release

### Added
- 3-tier adaptive transfer engine (`WPL1` small-file batches, whole medium files, 16 MiB parallel striped chunks).
- Crash-safe SQLite WAL chunk-level resumability and in-flight SHA-256 verification.
- Adaptive 32 KiB entropy-probed GZip compression, multi-stream Speedtest, and standalone Windows EXEs.
