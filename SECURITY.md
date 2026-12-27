# Security Policy

## Scope & Intended Use

WarpLane is designed for high-speed transfers over **private trusted networks** (LAN, Wi-Fi, Tailscale, WireGuard, ZeroTier, or Site-to-Site VPNs).

- **Authentication**: All upload, state, verification, and script-download endpoints require the server's random access token (`X-Token` header or `?token=` query parameter), compared using constant-time `hmac.compare_digest`.
- **Path Traversal Protection**: All relative paths are canonicalized and validated to stay strictly inside the configured destination directory (`..`, drive letters, and `.warplane_staging` escapes are rejected).
- **Transport Encryption**: WarpLane uses plain HTTP to maximize raw throughput over already-encrypted VPN tunnels or private LANs. **Do not expose WarpLane directly to the public internet** without wrapping it in a VPN or TLS reverse proxy.

## Reporting a Vulnerability

If you discover a security issue, please open a private security advisory on GitHub or report it responsibly via the repository's issue tracker without disclosing exploit payloads publicly until fixed.
