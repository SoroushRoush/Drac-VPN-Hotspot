"""Optional non-ICS Proxy Mode relay bound strictly to 192.168.137.1.

NOTE / LIMITATION:
Proxy Mode does NOT use Windows ICS (HNetCfg.HNetShare) and avoids 0x80040201
COM failures completely. Clients configure HTTP proxy 192.168.137.1:8888 (or
SOCKS5 192.168.137.1:1080). Some mobile apps that ignore system proxy settings
or rely on raw UDP/QUIC will bypass a manual HTTP/SOCKS5 proxy.
"""

from __future__ import annotations

import ipaddress
import select
import socket
import socketserver
import struct
import threading
from typing import Optional, Tuple

from core.adapter_detector import HOTSPOT_GATEWAY_IP, HOTSPOT_SUBNET_CIDR
from core.logger import get_logger

log = get_logger("proxy_mode")

DEFAULT_HTTP_PROXY_PORT = 8888
DEFAULT_SOCKS5_PROXY_PORT = 1080

_ALLOWED_NET = ipaddress.ip_network(HOTSPOT_SUBNET_CIDR, strict=False)


def _is_client_allowed(ip_str: str) -> bool:
    """Permit connections strictly from 192.168.137.0/24 (and loopback for local tests)."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr in _ALLOWED_NET or addr.is_loopback
    except ValueError:
        return False


def _relay_bidirectional(left: socket.socket, right: socket.socket, timeout: float = 60.0) -> None:
    sockets = [left, right]
    try:
        while True:
            readable, _, errored = select.select(sockets, [], sockets, timeout)
            if errored or not readable:
                break
            for sock in readable:
                data = sock.recv(16384)
                if not data:
                    return
                peer = right if sock is left else left
                peer.sendall(data)
    except OSError:
        pass


def _open_upstream(host: str, port: int, source_ip: Optional[str] = None, timeout: float = 10.0) -> socket.socket:
    """Connect upstream, optionally binding to the VPN adapter's source IPv4 address."""
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    last_err: Optional[OSError] = None
    for af, socktype, proto, _, sa in infos:
        sock = socket.socket(af, socktype, proto)
        sock.settimeout(timeout)
        try:
            if source_ip:
                sock.bind((source_ip, 0))
            sock.connect(sa)
            sock.settimeout(60.0)
            return sock
        except OSError as exc:
            last_err = exc
            sock.close()
    raise last_err or OSError(f"Could not connect to {host}:{port}")


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _HTTPProxyHandler(socketserver.BaseRequestHandler):
    source_ip: Optional[str] = None

    def handle(self) -> None:
        client_ip = self.client_address[0]
        if not _is_client_allowed(client_ip):
            log.debug("Rejected proxy client outside hotspot subnet: %s", client_ip)
            return

        self.request.settimeout(15.0)
        try:
            header_buf = b""
            while b"\r\n\r\n" not in header_buf and len(header_buf) < 65536:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                header_buf += chunk

            head, _, remainder = header_buf.partition(b"\r\n\r\n")
            lines = head.decode("latin-1", errors="ignore").split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ")
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]

            if method == "CONNECT":
                host, _, port_str = target.rpartition(":")
                port = int(port_str) if port_str.isdigit() else 443
                upstream = _open_upstream(host.strip("[]"), port, source_ip=self.source_ip)
                try:
                    self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    if remainder:
                        upstream.sendall(remainder)
                    _relay_bidirectional(self.request, upstream)
                finally:
                    upstream.close()
            else:
                # Standard HTTP proxy request (absolute URI)
                from urllib.parse import urlsplit

                parsed = urlsplit(target)
                host = parsed.hostname
                if not host:
                    return
                port = parsed.port or 80
                path = parsed.path or "/"
                if parsed.query:
                    path += f"?{parsed.query}"

                rebuilt = [f"{method} {path} HTTP/1.1"]
                for hdr in lines[1:]:
                    if hdr.lower().startswith("proxy-connection:"):
                        continue
                    rebuilt.append(hdr)
                payload = ("\r\n".join(rebuilt) + "\r\n\r\n").encode("latin-1") + remainder

                upstream = _open_upstream(host, port, source_ip=self.source_ip)
                try:
                    upstream.sendall(payload)
                    _relay_bidirectional(self.request, upstream)
                finally:
                    upstream.close()
        except Exception as exc:
            log.debug("HTTP proxy session error (%s): %s", client_ip, exc)


class _SOCKS5ProxyHandler(socketserver.BaseRequestHandler):
    source_ip: Optional[str] = None

    def handle(self) -> None:
        client_ip = self.client_address[0]
        if not _is_client_allowed(client_ip):
            return

        self.request.settimeout(15.0)
        try:
            ver_nmethods = self.request.recv(2)
            if len(ver_nmethods) < 2 or ver_nmethods[0] != 0x05:
                return
            self.request.recv(ver_nmethods[1])
            # No authentication (0x00)
            self.request.sendall(b"\x05\x00")

            req = self.request.recv(4)
            if len(req) < 4 or req[0] != 0x05 or req[1] != 0x01:  # CONNECT only
                self.request.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            atyp = req[3]
            if atyp == 0x01:  # IPv4
                host = socket.inet_ntoa(self.request.recv(4))
            elif atyp == 0x03:  # Domain
                length = self.request.recv(1)[0]
                host = self.request.recv(length).decode("utf-8", errors="ignore")
            else:
                self.request.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            port = struct.unpack("!H", self.request.recv(2))[0]
            upstream = _open_upstream(host, port, source_ip=self.source_ip)
            try:
                self.request.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                _relay_bidirectional(self.request, upstream)
            finally:
                upstream.close()
        except Exception as exc:
            log.debug("SOCKS5 proxy session error (%s): %s", client_ip, exc)


class ProxyRelayServer:
    """Hosts local HTTP/CONNECT + SOCKS5 proxies strictly on the hotspot interface."""

    def __init__(
        self,
        bind_ip: str = HOTSPOT_GATEWAY_IP,
        http_port: int = DEFAULT_HTTP_PROXY_PORT,
        socks_port: int = DEFAULT_SOCKS5_PROXY_PORT,
    ) -> None:
        self._bind_ip = bind_ip
        self._http_port = http_port
        self._socks_port = socks_port
        self._http_server: Optional[_ThreadedTCPServer] = None
        self._socks_server: Optional[_ThreadedTCPServer] = None
        self._threads: list[threading.Thread] = []
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def http_endpoint(self) -> str:
        return f"{self._bind_ip}:{self._http_port}"

    @property
    def socks_endpoint(self) -> str:
        return f"{self._bind_ip}:{self._socks_port}"

    def start(self, vpn_source_ip: Optional[str] = None) -> Tuple[bool, Optional[str]]:
        """Start HTTP/CONNECT and SOCKS5 relays bound strictly to bind_ip."""
        if self._running:
            return True, None

        http_handler = type("BoundHTTPHandler", (_HTTPProxyHandler,), {"source_ip": vpn_source_ip})
        socks_handler = type("BoundSOCKS5Handler", (_SOCKS5ProxyHandler,), {"source_ip": vpn_source_ip})

        try:
            self._http_server = _ThreadedTCPServer((self._bind_ip, self._http_port), http_handler)
            self._socks_server = _ThreadedTCPServer((self._bind_ip, self._socks_port), socks_handler)
            self._http_port = self._http_server.server_address[1]
            self._socks_port = self._socks_server.server_address[1]

            for name, srv in (
                ("DracHTTPProxy", self._http_server),
                ("DracSOCKS5Proxy", self._socks_server),
            ):
                t = threading.Thread(target=srv.serve_forever, name=name, daemon=True)
                t.start()
                self._threads.append(t)

            self._running = True
            log.info(
                "Proxy Mode active on %s (HTTP) & %s (SOCKS5), vpn_source_ip=%s",
                self.http_endpoint,
                self.socks_endpoint,
                vpn_source_ip,
            )
            return True, None
        except Exception as exc:
            log.error("Failed starting Proxy Mode relay: %s", exc)
            self.stop()
            return False, f"Failed to start Proxy Mode relay on {self._bind_ip}: {exc}"

    def stop(self) -> None:
        """Stop both proxy relays cleanly."""
        for srv in (self._http_server, self._socks_server):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        self._http_server = None
        self._socks_server = None
        self._threads.clear()
        self._running = False
