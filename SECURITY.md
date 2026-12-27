# Security Policy

## Defense-in-Depth Architecture

WarpLane supports two modes, each with strict security boundaries:

### 1. Hardened Internet P2P Mode (`--internet` / GUI Toggle)
Designed for direct peer-to-peer transfers over the public Internet with zero infiltration surface:
- **Mandatory Ephemeral TLS 1.3 + Certificate Pinning**: Every session generates a fresh ECDSA P-256 self-signed X.509 certificate in a temporary directory (wiped cleanly on exit). Its exact DER **SHA-256 fingerprint** is embedded inside the one-time `warp://1:...` Invite Code. Senders reject any connection whose certificate does not match the exact pin (immune to MITM attacks and rogue CAs).
- **Split Public / Localhost Surface**: The live Web Dashboard binds strictly to `127.0.0.1` (loopback only). The public UPnP/NAT-PMP port exposes **only** the minimal authenticated binary transfer endpoints — **no** HTML dashboard, **no** script/binary downloads, **no** unauthenticated speedtest, and **no** `Server:` header.
- **Random High Ephemeral Ports + Rolling UPnP Leases**: Picks a random TCP port in `42000–59999` with a 10-minute rolling UPnP/NAT-PMP lease (renewed while active) and explicitly deletes the port mapping on exit. Even after a power outage, the router closes the port automatically.
- **Silent Drop, Auto-Ban & Single-Peer Lock**: Unauthorized requests or unknown paths on the public port are silently closed with zero HTTP banner. Any IP triggering 5 failed requests is auto-banned. Once the legitimate sender completes handshake, the session locks to that single peer.
- **Receiver Approval Gate**: Before writing any data on an Internet session, the receiver must explicitly **Accept** the incoming transfer manifest (peer IP, file count, and total size) in the GUI, Localhost Dashboard, or CLI.

### 2. LAN / VPN Mode (Default)
Designed for private trusted networks (home LAN, Tailscale, WireGuard, ZeroTier, Site-to-Site VPN):
- **Token Authentication**: All API, script-download, and upload endpoints require the server's access token compared in constant time via `hmac.compare_digest`.
- **Plain HTTP Transport**: Used for maximum raw throughput over already-encrypted tunnels or private LANs. **Never forward LAN-mode port 8899 directly to the public Internet** — use `--internet` mode instead.

### Write-Only Path Sandbox (All Modes)
All uploaded relative paths are strictly validated before touching disk:
- Rejects `..`, drive letters, NTFS Alternate Data Streams (`:`), ASCII control characters, trailing dots/spaces, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1–9`, `LPT1–9`), and `.warplane_staging` escapes.
- WarpLane never executes received files and only promotes staged files atomically after SHA-256 verification succeeds.

## Reporting a Vulnerability

If you discover a security issue, please open a private security advisory on GitHub or report it responsibly via the repository's issue tracker without disclosing exploit payloads publicly until fixed.
