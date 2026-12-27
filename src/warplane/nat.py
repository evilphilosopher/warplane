"""Pure-Python Stdlib NAT Traversal: UPnP IGD, NAT-PMP (RFC 6886), IPv6 Direct & CGNAT Diagnostics.

Zero external dependencies. Designed for safe, temporary, auto-expiring Internet P2P port mappings:
- Uses random ephemeral high ports (42000-59999) instead of static well-known ports.
- Requests short rolling leases (default 600s, renewed every 300s) and unmaps cleanly on exit.
- Diagnoses Double-NAT and ISP CGNAT immediately so users never have to guess why a port isn't reachable.
"""

from __future__ import annotations

import atexit
import ipaddress
import os
import random
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass


UPNP_MCAST_ADDR = ("239.255.255.250", 1900)
NATPMP_PORT = 5351
DEFAULT_LEASE_SECONDS = 600  # 10-minute rolling lease (auto-expires even after power loss)


@dataclass
class NatResult:
    ok: bool
    method: str               # "upnp", "natpmp", "ipv6", "manual", or "none"
    external_ip: str
    external_port: int
    internal_ip: str
    internal_port: int
    ipv6_available: bool = False
    ipv6_address: str = ""
    double_nat: bool = False
    cgnat: bool = False
    public_ip_echo: str = ""
    warning: str = ""
    details: str = ""


def pick_ephemeral_port() -> int:
    """Pick an unused random high TCP port in 42000-59999."""
    for _ in range(40):
        port = random.randint(42000, 59999)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("0.0.0.0", port))
                return port
        except OSError:
            continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


def detect_primary_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def detect_global_ipv6() -> str:
    """Return global unicast IPv6 address if available, else empty string."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2606:4700:4700::1111", 80))
            addr = s.getsockname()[0].split("%")[0]
            ip = ipaddress.ip_address(addr)
            if ip.is_global and not ip.is_private and not ip.is_link_local:
                return str(ip)
    except OSError:
        pass
    return ""


def fetch_public_ipv4(timeout: float = 4.0) -> str:
    """Discover real public IPv4 via lightweight HTTPS IP echo services (no user data sent)."""
    urls = (
        "https://api.ipify.org",
        "https://icanhazip.com",
        "https://ifconfig.me/ip",
    )
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "WarpLane-NAT/1.1"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                txt = resp.read().decode("ascii", "ignore").strip()
                ip = ipaddress.ip_address(txt)
                if ip.version == 4 and ip.is_global:
                    return str(ip)
        except Exception:
            continue
    return ""


def classify_ip_nat(router_ext_ip: str, public_echo_ip: str) -> tuple[bool, bool, str]:
    """Detect CGNAT (RFC 6598 100.64.0.0/10) or Double NAT (private RFC 1918 WAN IP)."""
    cgnat = False
    double_nat = False
    warning = ""
    if not router_ext_ip:
        return double_nat, cgnat, warning
    try:
        rip = ipaddress.ip_address(router_ext_ip)
        cgnat_net = ipaddress.ip_network("100.64.0.0/10")
        rfc1918 = (
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
        )
        if rip.version == 4 and rip in cgnat_net:
            cgnat = True
            warning = (
                f"ISP CGNAT detected (router WAN IP {router_ext_ip} is in 100.64.0.0/10, "
                f"public IP is {public_echo_ip or 'different'}). Direct IPv4 UPnP cannot punch through ISP CGNAT; "
                "use IPv6 Direct or a VPN (Tailscale/WireGuard)."
            )
        elif rip.version == 4 and any(rip in net for net in rfc1918):
            double_nat = True
            warning = (
                f"Double NAT detected (router WAN IP {router_ext_ip} is private, "
                f"public IP is {public_echo_ip or 'different'}). Enable bridge mode on your ISP modem, "
                "forward the port on the outer router, or use IPv6 Direct."
            )
        elif public_echo_ip and router_ext_ip != public_echo_ip:
            double_nat = True
            warning = (
                f"Router external IP ({router_ext_ip}) differs from public IP ({public_echo_ip}). "
                "You may be behind Double NAT, CGNAT, or an active VPN client."
            )
    except ValueError:
        pass
    return double_nat, cgnat, warning


def detect_default_gateway_ipv4() -> str:
    """Best-effort detection of default IPv4 gateway for NAT-PMP/PCP."""
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["route", "PRINT", "0.0.0.0"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    ipaddress.ip_address(parts[2])
                    return parts[2]
        except Exception:
            pass
    else:
        # Linux /proc/net/route
        try:
            with open("/proc/net/route", "r", encoding="utf-8") as f:
                for line in f.readlines()[1:]:
                    cols = line.strip().split()
                    if len(cols) >= 3 and cols[1] == "00000000":
                        gw = socket.inet_ntoa(struct.pack("<L", int(cols[2], 16)))
                        return gw
        except Exception:
            pass
        # macOS route
        try:
            out = subprocess.check_output(["route", "-n", "get", "default"], text=True, stderr=subprocess.DEVNULL, timeout=3)
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        except Exception:
            pass
    return ""


# ---------------------------------------------------------------------------
# Pure-Stdlib UPnP IGD Client
# ---------------------------------------------------------------------------

class UpnpIgdClient:
    """Minimal, dependency-free UPnP Internet Gateway Device (IGD) client."""

    SEARCH_TARGETS = (
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    )

    WAN_SERVICES = (
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    )

    def __init__(self, control_url: str, service_type: str) -> None:
        self.control_url = control_url
        self.service_type = service_type

    @classmethod
    def discover(cls, timeout: float = 2.5) -> UpnpIgdClient | None:
        locations: list[str] = []
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.settimeout(0.6)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            for st in cls.SEARCH_TARGETS:
                msg = (
                    "M-SEARCH * HTTP/1.1\r\n"
                    f"HOST: {UPNP_MCAST_ADDR[0]}:{UPNP_MCAST_ADDR[1]}\r\n"
                    'MAN: "ssdp:discover"\r\n'
                    "MX: 2\r\n"
                    f"ST: {st}\r\n\r\n"
                ).encode("ascii")
                try:
                    sock.sendto(msg, UPNP_MCAST_ADDR)
                except OSError:
                    continue

            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    data, _ = sock.recvfrom(4096)
                except socket.timeout:
                    if locations:
                        break
                    continue
                except OSError:
                    break
                text = data.decode("utf-8", "ignore")
                m = re.search(r"^location:\s*(\S+)", text, re.IGNORECASE | re.MULTILINE)
                if m:
                    loc = m.group(1).strip()
                    if loc not in locations:
                        locations.append(loc)
        finally:
            sock.close()

        for loc in locations:
            client = cls._parse_device_description(loc)
            if client is not None:
                return client
        return None

    @classmethod
    def _parse_device_description(cls, location_url: str) -> UpnpIgdClient | None:
        try:
            req = urllib.request.Request(location_url, headers={"User-Agent": "WarpLane-UPnP/1.1"})
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                xml_bytes = resp.read(256 * 1024)
            root = ET.fromstring(xml_bytes)
        except Exception:
            return None

        # Strip XML namespaces for resilient traversal across router vendors
        def local_tag(el) -> str:
            return el.tag.split("}", 1)[-1] if "}" in el.tag else el.tag

        found: dict[str, str] = {}
        for elem in root.iter():
            if local_tag(elem) == "service":
                stype = ""
                ctrl = ""
                for child in elem:
                    lt = local_tag(child)
                    if lt == "serviceType" and child.text:
                        stype = child.text.strip()
                    elif lt == "controlURL" and child.text:
                        ctrl = child.text.strip()
                if stype in cls.WAN_SERVICES and ctrl:
                    found[stype] = urllib.parse.urljoin(location_url, ctrl)

        for pref in cls.WAN_SERVICES:
            if pref in found:
                return cls(control_url=found[pref], service_type=pref)
        return None

    def _soap_call(self, action: str, args: dict[str, str]) -> str:
        arg_xml = "".join(f"<{k}>{v}</{k}>" for k, v in args.items())
        envelope = (
            '<?xml version="1.0"?>'
            '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
            "<s:Body>"
            f'<u:{action} xmlns:u="{self.service_type}">'
            f"{arg_xml}"
            f"</u:{action}>"
            "</s:Body>"
            "</s:Envelope>"
        ).encode("utf-8")

        req = urllib.request.Request(
            self.control_url,
            data=envelope,
            headers={
                "Content-Type": 'text/xml; charset="utf-8"',
                "SOAPAction": f'"{self.service_type}#{action}"',
                "User-Agent": "WarpLane-UPnP/1.1",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            return resp.read().decode("utf-8", "ignore")

    def get_external_ip(self) -> str:
        xml_resp = self._soap_call("GetExternalIPAddress", {})
        m = re.search(r"<NewExternalIPAddress>\s*([^<]+)\s*</NewExternalIPAddress>", xml_resp)
        return m.group(1).strip() if m else ""

    def add_port_mapping(
        self,
        external_port: int,
        internal_ip: str,
        internal_port: int,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        description: str = "WarpLane P2P",
    ) -> int:
        """Map TCP port; falls back to lease=0 if router returns 725 OnlyPermanentLeasesSupported."""
        args = {
            "NewRemoteHost": "",
            "NewExternalPort": str(external_port),
            "NewProtocol": "TCP",
            "NewInternalPort": str(internal_port),
            "NewInternalClient": internal_ip,
            "NewEnabled": "1",
            "NewPortMappingDescription": description,
            "NewLeaseDuration": str(lease_seconds),
        }
        try:
            self._soap_call("AddPortMapping", args)
            return lease_seconds
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "ignore")
            if "725" in body and lease_seconds != 0:
                args["NewLeaseDuration"] = "0"
                self._soap_call("AddPortMapping", args)
                return 0
            raise RuntimeError(f"UPnP AddPortMapping failed (HTTP {e.code}): {body[:200]}") from e

    def delete_port_mapping(self, external_port: int) -> None:
        self._soap_call(
            "DeletePortMapping",
            {
                "NewRemoteHost": "",
                "NewExternalPort": str(external_port),
                "NewProtocol": "TCP",
            },
        )


# ---------------------------------------------------------------------------
# Pure-Stdlib NAT-PMP (RFC 6886) Client
# ---------------------------------------------------------------------------

class NatPmpClient:
    """Minimal NAT-PMP (RFC 6886) UDP port mapper for Apple/UniFi/pfSense/BSD routers."""

    def __init__(self, gateway_ip: str) -> None:
        self.gateway_ip = gateway_ip

    def _exchange(self, payload: bytes, expected_len: int, timeout: float = 1.5) -> bytes:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(payload, (self.gateway_ip, NATPMP_PORT))
            data, _ = sock.recvfrom(64)
            if len(data) < expected_len:
                raise RuntimeError(f"Short NAT-PMP response ({len(data)} bytes)")
            return data
        finally:
            sock.close()

    def get_external_ip(self) -> str:
        # Version 0, Opcode 0
        resp = self._exchange(struct.pack("!BB", 0, 0), 12)
        ver, op, result, _epoch = struct.unpack_from("!BBHI", resp, 0)
        if ver != 0 or op != 128 or result != 0:
            raise RuntimeError(f"NAT-PMP external IP error (result={result})")
        return socket.inet_ntoa(resp[8:12])

    def map_tcp(self, internal_port: int, external_port: int, lifetime: int = DEFAULT_LEASE_SECONDS) -> tuple[int, int]:
        # Version 0, Opcode 2 (TCP), reserved 2 bytes, internal_port, external_port, lifetime
        req = struct.pack("!BBHHHI", 0, 2, 0, internal_port, external_port, lifetime)
        resp = self._exchange(req, 16)
        ver, op, result, _epoch, int_p, ext_p, granted = struct.unpack_from("!BBHIHHI", resp, 0)
        if ver != 0 or op != 130 or result != 0:
            raise RuntimeError(f"NAT-PMP TCP mapping error (result={result})")
        return ext_p, granted


# ---------------------------------------------------------------------------
# High-Level Managed NAT Mapping Session (Auto-Renew + Guaranteed Cleanup)
# ---------------------------------------------------------------------------

class NatMappingSession:
    """Manages an ephemeral Internet port mapping with rolling lease renewal and clean teardown."""

    def __init__(self, internal_port: int, preferred_external_port: int | None = None, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> None:
        self.internal_port = internal_port
        self.preferred_external_port = preferred_external_port or internal_port
        self.lease_seconds = lease_seconds
        self.internal_ip = detect_primary_lan_ip()

        self._upnp: UpnpIgdClient | None = None
        self._natpmp: NatPmpClient | None = None
        self._mapped_port: int = 0
        self._stop_evt = threading.Event()
        self._renew_thread: threading.Thread | None = None
        self._closed = False
        self.result: NatResult | None = None

    def open(self) -> NatResult:
        """Attempt UPnP IGD -> NAT-PMP -> IPv6 Direct, plus Double-NAT / CGNAT diagnostics."""
        ipv6_addr = detect_global_ipv6()
        public_echo = fetch_public_ipv4()

        # 1. Try UPnP IGD
        try:
            upnp = UpnpIgdClient.discover(timeout=2.5)
            if upnp is not None:
                ext_ip = upnp.get_external_ip()
                granted = upnp.add_port_mapping(
                    self.preferred_external_port,
                    self.internal_ip,
                    self.internal_port,
                    lease_seconds=self.lease_seconds,
                )
                self._upnp = upnp
                self._mapped_port = self.preferred_external_port
                double_nat, cgnat, warn = classify_ip_nat(ext_ip, public_echo)
                best_ip = public_echo if (not ext_ip and public_echo) else (ext_ip or public_echo)
                self.result = NatResult(
                    ok=not (double_nat or cgnat),
                    method="upnp",
                    external_ip=best_ip,
                    external_port=self._mapped_port,
                    internal_ip=self.internal_ip,
                    internal_port=self.internal_port,
                    ipv6_available=bool(ipv6_addr),
                    ipv6_address=ipv6_addr,
                    double_nat=double_nat,
                    cgnat=cgnat,
                    public_ip_echo=public_echo,
                    warning=warn,
                    details=f"UPnP IGD mapped TCP {self._mapped_port} -> {self.internal_ip}:{self.internal_port} (lease {granted}s)",
                )
                self._start_renewal(granted)
                atexit.register(self.close)
                return self.result
        except Exception:
            pass

        # 2. Try NAT-PMP (RFC 6886)
        gw = detect_default_gateway_ipv4()
        if gw:
            try:
                pmp = NatPmpClient(gw)
                ext_ip = pmp.get_external_ip()
                ext_port, granted = pmp.map_tcp(self.internal_port, self.preferred_external_port, self.lease_seconds)
                self._natpmp = pmp
                self._mapped_port = ext_port
                double_nat, cgnat, warn = classify_ip_nat(ext_ip, public_echo)
                best_ip = public_echo if (not ext_ip and public_echo) else (ext_ip or public_echo)
                self.result = NatResult(
                    ok=not (double_nat or cgnat),
                    method="natpmp",
                    external_ip=best_ip,
                    external_port=self._mapped_port,
                    internal_ip=self.internal_ip,
                    internal_port=self.internal_port,
                    ipv6_available=bool(ipv6_addr),
                    ipv6_address=ipv6_addr,
                    double_nat=double_nat,
                    cgnat=cgnat,
                    public_ip_echo=public_echo,
                    warning=warn,
                    details=f"NAT-PMP mapped TCP {self._mapped_port} -> {self.internal_ip}:{self.internal_port} (lease {granted}s)",
                )
                self._start_renewal(granted)
                atexit.register(self.close)
                return self.result
            except Exception:
                pass

        # 3. IPv6 Direct fallback (no NAT needed on global IPv6!)
        if ipv6_addr:
            self.result = NatResult(
                ok=True,
                method="ipv6",
                external_ip=ipv6_addr,
                external_port=self.internal_port,
                internal_ip=self.internal_ip,
                internal_port=self.internal_port,
                ipv6_available=True,
                ipv6_address=ipv6_addr,
                public_ip_echo=public_echo,
                warning="UPnP/NAT-PMP unavailable on router; using Direct IPv6 (both peers need IPv6).",
                details=f"Direct IPv6 on [{ipv6_addr}]:{self.internal_port}",
            )
            return self.result

        # 4. Neither UPnP, NAT-PMP, nor IPv6 worked — return clear diagnostic for manual forward
        self.result = NatResult(
            ok=False,
            method="manual",
            external_ip=public_echo or self.internal_ip,
            external_port=self.internal_port,
            internal_ip=self.internal_ip,
            internal_port=self.internal_port,
            ipv6_available=False,
            public_ip_echo=public_echo,
            warning=(
                "Router did not respond to UPnP IGD or NAT-PMP. Either enable UPnP/NAT-PMP on your router, "
                f"temporarily forward TCP port {self.internal_port} -> {self.internal_ip}:{self.internal_port}, "
                "or connect over Tailscale/WireGuard."
            ),
            details="No automatic NAT port mapping available",
        )
        return self.result

    def _start_renewal(self, granted_lease: int) -> None:
        if granted_lease <= 0:
            return
        interval = max(60, granted_lease // 2)

        def _loop():
            while not self._stop_evt.wait(interval):
                try:
                    if self._upnp is not None:
                        self._upnp.add_port_mapping(
                            self._mapped_port, self.internal_ip, self.internal_port, lease_seconds=granted_lease
                        )
                    elif self._natpmp is not None:
                        self._natpmp.map_tcp(self.internal_port, self._mapped_port, granted_lease)
                except Exception:
                    pass

        self._renew_thread = threading.Thread(target=_loop, daemon=True)
        self._renew_thread.start()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop_evt.set()
        try:
            if self._upnp is not None and self._mapped_port:
                self._upnp.delete_port_mapping(self._mapped_port)
        except Exception:
            pass
        try:
            if self._natpmp is not None and self._mapped_port:
                self._natpmp.map_tcp(self.internal_port, self._mapped_port, 0)
        except Exception:
            pass
        self._upnp = None
        self._natpmp = None
