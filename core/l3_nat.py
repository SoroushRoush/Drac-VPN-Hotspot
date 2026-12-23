"""WinDivert Layer-3 NAT router & transparent DNS engine (ICS-free Windows sharing).

Forwards IPv4 TCP, UDP, and ICMPv4 packets between the Mobile Hotspot virtual
adapter subnet (192.168.137.0/24) and the active VPN tunnel adapter directly via
WinDivert, completely bypassing Windows ICS COM (HNetCfg.HNetShare / 0x80040201)
and adapter Properties dialogs.

Features:
  - Intercepts hotspot client DNS queries to 192.168.137.1:53 (UDP & TCP) at
    Layer.NETWORK Inbound (priority 1100, above SharedAccess socket) and NATs them
    straight to tunnel DNS (e.g. 1.1.1.1:53) out the VPN adapter.
  - Intercepts forwarded internet traffic from 192.168.137.2-254 at
    Layer.NETWORK_FORWARD (priority 1050), clamps TCP SYN MSS to vpn_mtu - 40,
    optionally drops UDP/443 (QUIC), SNATs SrcAddr -> vpn_ip + unique mapped port,
    and injects Outbound onto vpn_if_index.
  - Captures replies arriving Inbound on vpn_if_index in the dedicated NAT port
    range (30000-48999, avoiding Windows dynamic ephemeral ports 49152-65535),
    rewrites DstAddr -> client_ip (+ SrcAddr -> 192.168.137.1 for gateway DNS),
    and injects Outbound onto hotspot_if_index.
"""

from __future__ import annotations

import ipaddress
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from core.adapter_detector import HOTSPOT_GATEWAY_IP, HOTSPOT_SUBNET_CIDR
from core.logger import get_logger

log = get_logger("l3_nat")

NAT_PORT_MIN = 30000
NAT_PORT_MAX = 48999
DEFAULT_NAT_DNS = "1.1.1.1"

TCP_ESTABLISHED_TTL = 300.0
TCP_CLOSED_TTL = 15.0
UDP_TTL = 90.0
DNS_TTL = 25.0
ICMP_TTL = 30.0


@dataclass
class NatEntry:
    proto: str
    client_ip: str
    client_port: int
    mapped_port: int
    orig_dst_ip: str
    orig_dst_port: int
    is_gw_dns: bool = False
    tcp_closing: bool = False
    last_seen: float = field(default_factory=time.monotonic)


@dataclass
class NatIcmpEntry:
    client_ip: str
    orig_id: int
    mapped_id: int
    last_seen: float = field(default_factory=time.monotonic)


class NatTable:
    """Thread-safe NAT mapping table (Full Cone UDP, 5-tuple TCP, ICMP Echo ID)."""

    def __init__(
        self,
        port_min: int = NAT_PORT_MIN,
        port_max: int = NAT_PORT_MAX,
        max_entries: int = 16000,
    ) -> None:
        self._port_min = port_min
        self._port_max = port_max
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._cursor = port_min
        self._alloc_counter = 0

        # Outbound maps
        # UDP/gw-DNS key: (proto, client_ip, client_port, is_gw_dns)
        # TCP key: (proto, client_ip, client_port, orig_dst_ip, orig_dst_port)
        self._out_map: Dict[Tuple[Any, ...], NatEntry] = {}
        self._in_map: Dict[Tuple[str, int], NatEntry] = {}

        self._icmp_out: Dict[Tuple[str, int], NatIcmpEntry] = {}
        self._icmp_in: Dict[int, NatIcmpEntry] = {}

    def _next_free_port_locked(self, proto: str) -> Optional[int]:
        span = self._port_max - self._port_min + 1
        for _ in range(span):
            port = self._cursor
            self._cursor = self._port_min if port >= self._port_max else port + 1
            if (proto, port) not in self._in_map:
                return port
        return None

    def _next_free_icmp_id_locked(self) -> Optional[int]:
        span = self._port_max - self._port_min + 1
        for _ in range(span):
            ident = self._cursor
            self._cursor = self._port_min if ident >= self._port_max else ident + 1
            if ident not in self._icmp_in:
                return ident
        return None

    def _gc_locked(self, now: float) -> None:
        expired_flows = []
        for out_k, entry in self._out_map.items():
            if entry.is_gw_dns:
                ttl = DNS_TTL
            elif entry.proto == "tcp":
                ttl = TCP_CLOSED_TTL if entry.tcp_closing else TCP_ESTABLISHED_TTL
            else:
                ttl = UDP_TTL
            if now - entry.last_seen > ttl:
                expired_flows.append((out_k, (entry.proto, entry.mapped_port)))
        for out_k, in_k in expired_flows:
            self._out_map.pop(out_k, None)
            self._in_map.pop(in_k, None)

        expired_icmp = [
            (out_k, e.mapped_id)
            for out_k, e in self._icmp_out.items()
            if now - e.last_seen > ICMP_TTL
        ]
        for out_k, mid in expired_icmp:
            self._icmp_out.pop(out_k, None)
            self._icmp_in.pop(mid, None)

    def get_or_allocate(
        self,
        *,
        proto: str,
        client_ip: str,
        client_port: int,
        orig_dst_ip: str,
        orig_dst_port: int,
        is_gw_dns: bool = False,
        tcp_closing: bool = False,
    ) -> Optional[int]:
        """Return mapped port for an outbound flow (reusing active mappings cleanly)."""
        now = time.monotonic()
        if proto == "udp" or is_gw_dns:
            out_key: Tuple[Any, ...] = (proto, client_ip, int(client_port), bool(is_gw_dns))
        else:
            out_key = (proto, client_ip, int(client_port), orig_dst_ip, int(orig_dst_port))

        with self._lock:
            existing = self._out_map.get(out_key)
            if existing is not None:
                existing.last_seen = now
                if tcp_closing:
                    existing.tcp_closing = True
                return existing.mapped_port

            self._alloc_counter += 1
            if self._alloc_counter % 128 == 0 or len(self._out_map) >= self._max_entries:
                self._gc_locked(now)

            if len(self._out_map) >= self._max_entries:
                return None

            mapped = self._next_free_port_locked(proto)
            if mapped is None:
                self._gc_locked(now)
                mapped = self._next_free_port_locked(proto)
            if mapped is None:
                return None

            entry = NatEntry(
                proto=proto,
                client_ip=client_ip,
                client_port=int(client_port),
                mapped_port=mapped,
                orig_dst_ip=orig_dst_ip,
                orig_dst_port=int(orig_dst_port),
                is_gw_dns=is_gw_dns,
                tcp_closing=tcp_closing,
                last_seen=now,
            )
            self._out_map[out_key] = entry
            self._in_map[(proto, mapped)] = entry
            return mapped

    def lookup_inbound(self, proto: str, mapped_port: int, *, tcp_closing: bool = False) -> Optional[NatEntry]:
        """Look up the client destination for an inbound reply arriving at mapped_port."""
        now = time.monotonic()
        with self._lock:
            entry = self._in_map.get((proto, int(mapped_port)))
            if entry is not None:
                entry.last_seen = now
                if tcp_closing:
                    entry.tcp_closing = True
            return entry

    def get_or_allocate_icmp(self, client_ip: str, orig_id: int) -> Optional[int]:
        """Map an ICMPv4 Echo Identifier cleanly."""
        now = time.monotonic()
        key = (client_ip, int(orig_id))
        with self._lock:
            existing = self._icmp_out.get(key)
            if existing is not None:
                existing.last_seen = now
                return existing.mapped_id
            mapped = self._next_free_icmp_id_locked()
            if mapped is None:
                self._gc_locked(now)
                mapped = self._next_free_icmp_id_locked()
            if mapped is None:
                return None
            entry = NatIcmpEntry(client_ip=client_ip, orig_id=int(orig_id), mapped_id=mapped, last_seen=now)
            self._icmp_out[key] = entry
            self._icmp_in[mapped] = entry
            return mapped

    def lookup_inbound_icmp(self, mapped_id: int) -> Optional[NatIcmpEntry]:
        """Look up client_ip and original ICMP Echo ID for an inbound Echo Reply."""
        now = time.monotonic()
        with self._lock:
            entry = self._icmp_in.get(int(mapped_id))
            if entry is not None:
                entry.last_seen = now
            return entry

    @property
    def active_flow_count(self) -> int:
        with self._lock:
            return len(self._out_map) + len(self._icmp_out)

    def clear(self) -> None:
        with self._lock:
            self._out_map.clear()
            self._in_map.clear()
            self._icmp_out.clear()
            self._icmp_in.clear()


def clamp_tcp_syn_mss(raw: bytearray | memoryview, max_mss: int) -> bool:
    """Clamp TCP SYN MSS option in an IPv4 TCP packet in-place; return True if modified.

    Checksum recalculation MUST follow before WinDivertSend. Safe against malformed
    TCP option lengths (returns cleanly without looping).
    """
    if max_mss < 536 or len(raw) < 40:
        return False
    if (raw[0] >> 4) != 4:
        return False
    ihl = (raw[0] & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl + 20 or raw[9] != 6:
        return False
    flags = raw[ihl + 13]
    if not (flags & 0x02):  # SYN flag
        return False
    doff = (raw[ihl + 12] >> 4) * 4
    if doff <= 20 or len(raw) < ihl + doff:
        return False

    opt_idx = ihl + 20
    opt_end = ihl + doff
    changed = False
    while opt_idx < opt_end:
        kind = raw[opt_idx]
        if kind == 0:  # End of Options List
            break
        if kind == 1:  # NOP
            opt_idx += 1
            continue
        if opt_idx + 1 >= opt_end:
            break
        length = raw[opt_idx + 1]
        if length < 2 or opt_idx + length > opt_end:
            break
        if kind == 2 and length == 4:
            cur_mss = struct.unpack_from("!H", raw, opt_idx + 2)[0]
            if cur_mss > max_mss:
                struct.pack_into("!H", raw, opt_idx + 2, int(max_mss))
                changed = True
            break
        opt_idx += length
    return changed


def build_nat_filters(
    *,
    vpn_ip: str,
    vpn_if_index: int,
    hotspot_if_index: int,
    gateway_ip: str = HOTSPOT_GATEWAY_IP,
    hotspot_subnet: str = HOTSPOT_SUBNET_CIDR,
    dns_only: bool = False,
    dns_upstream: str = DEFAULT_NAT_DNS,
) -> Dict[str, str]:
    """Build WinDivert filters for DNS inbound, forward transit, and VPN reply paths.

    CRITICAL: The NETWORK_FORWARD filter intentionally omits 'inbound'/'outbound'
    keywords per WinDivert specification (forwarded transit traffic is directionless
    in the WFP forward layer).

    dns_only=True (Tier 2 fallback while Windows ICS does the forwarding): the VPN
    reply filter is narrowed to DNS answers from the tunnel resolver, so client flows
    the Windows NAT translates into the same port range never detour through user mode.
    """
    net = ipaddress.IPv4Network(hotspot_subnet, strict=False)
    gw = ipaddress.IPv4Address(gateway_ip)
    hosts = list(net.hosts())
    first_host = str(hosts[1] if str(hosts[0]) == str(gw) and len(hosts) > 1 else hosts[0])
    last_host = str(hosts[-1])
    net_addr = str(net.network_address)
    bcast_addr = str(net.broadcast_address)

    icmp_body_min = (NAT_PORT_MIN << 16)
    icmp_body_max = (NAT_PORT_MAX << 16) | 0xFFFF
    upstream = str(ipaddress.IPv4Address((dns_upstream or DEFAULT_NAT_DNS).strip()))

    if dns_only:
        vpn_port_scope = (
            f"ip.SrcAddr == {upstream} and ("
            f"(udp and udp.SrcPort == 53 and udp.DstPort >= {NAT_PORT_MIN} and udp.DstPort <= {NAT_PORT_MAX}) or "
            f"(tcp and tcp.SrcPort == 53 and tcp.DstPort >= {NAT_PORT_MIN} and tcp.DstPort <= {NAT_PORT_MAX}))"
        )
    else:
        vpn_port_scope = (
            f"(tcp and tcp.DstPort >= {NAT_PORT_MIN} and tcp.DstPort <= {NAT_PORT_MAX}) or "
            f"(udp and udp.DstPort >= {NAT_PORT_MIN} and udp.DstPort <= {NAT_PORT_MAX}) or "
            f"(icmp.Type == 0 and icmp.Body >= 0x{icmp_body_min:08X} and icmp.Body <= 0x{icmp_body_max:08X})"
        )

    return {
        # Layer.NETWORK (priority 1100): Client DNS to gateway 192.168.137.1:53
        "dns_in": (
            f"ip and inbound and !impostor and ifIdx == {int(hotspot_if_index)} "
            f"and ip.DstAddr == {gw} and (udp.DstPort == 53 or tcp.DstPort == 53) "
            f"and ip.SrcAddr >= {first_host} and ip.SrcAddr <= {last_host}"
        ),
        # Layer.NETWORK_FORWARD (priority 1050): NO inbound/outbound keywords!
        "forward": (
            f"ip and !impostor "
            f"and ip.SrcAddr >= {first_host} and ip.SrcAddr <= {last_host} "
            f"and ip.DstAddr < 224.0.0.0 "
            f"and (ip.DstAddr < {net_addr} or ip.DstAddr > {bcast_addr}) "
            f"and (tcp or udp or icmp)"
        ),
        # Layer.NETWORK (priority 1050): Replies arriving Inbound on VPN interface.
        # Restrict ICMP strictly to Echo Replies whose Identifier falls inside
        # NAT_PORT_MIN..NAT_PORT_MAX so Windows host pings (ID=1, <30000) bypass WinDivert.
        "vpn_in": (
            f"ip and inbound and !impostor and ifIdx == {int(vpn_if_index)} "
            f"and ip.DstAddr == {vpn_ip} and ({vpn_port_scope})"
        ),
    }


def _extract_icmp_echo(raw: memoryview | bytearray) -> Optional[Tuple[int, int]]:
    """Return (icmp_type, icmp_id) for IPv4 ICMPv4 packets, or None."""
    if len(raw) < 28 or (raw[0] >> 4) != 4 or raw[9] != 1:
        return None
    ihl = (raw[0] & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl + 8:
        return None
    icmp_type = raw[ihl]
    icmp_id = struct.unpack_from("!H", raw, ihl + 4)[0]
    return icmp_type, icmp_id


def _patch_icmp_id(raw: bytearray | memoryview, new_id: int) -> None:
    ihl = (raw[0] & 0x0F) * 4
    struct.pack_into("!H", raw, ihl + 4, int(new_id))


def _prepare_outbound_packet(pkt: Any, if_index: int, Direction: Any) -> None:
    """Configure WINDIVERT_ADDRESS for Layer.NETWORK Outbound injection on if_index."""
    addr = pkt.wd_addr
    addr.Layer = 0   # WINDIVERT_LAYER_NETWORK
    addr.Event = 0   # WINDIVERT_EVENT_NETWORK_PACKET
    addr.Loopback = 0
    pkt.direction = Direction.OUTBOUND
    pkt.interface = (if_index, 0)


class WinDivertL3NAT:
    """Self-contained WinDivert L3 NAT router forwarding hotspot traffic over VPN."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._active = False
        self._nat = NatTable()

        self._send_handle: Any = None
        self._dns_handle: Any = None
        self._fwd_handle: Any = None
        self._vpn_in_handle: Any = None
        self._threads: list[threading.Thread] = []

        self._vpn_ip: str = ""
        self._vpn_if_index: int = 0
        self._hotspot_if_index: int = 0
        self._dns_upstream: str = DEFAULT_NAT_DNS
        self._max_mss: int = 1380
        self._block_quic: bool = False
        self._dns_only: bool = False

        self._stats = {
            "dns_out": 0,
            "fwd_out": 0,
            "vpn_in": 0,
            "icmp_out": 0,
            "host_passthrough": 0,
            "quic_dropped": 0,
            "send_errors": 0,
        }

    @property
    def is_active(self) -> bool:
        return self._active

    @property
    def dns_upstream(self) -> str:
        return self._dns_upstream

    @property
    def is_dns_only(self) -> bool:
        return self._dns_only

    @property
    def stats(self) -> Dict[str, Any]:
        with self._lock:
            out = dict(self._stats)
        out["active_flows"] = self._nat.active_flow_count
        return out

    def start(
        self,
        *,
        vpn_ip: str,
        vpn_if_index: int,
        hotspot_if_index: int,
        dns_upstream: str = DEFAULT_NAT_DNS,
        vpn_mtu: Optional[int] = 1420,
        block_quic: bool = False,
        gateway_ip: str = HOTSPOT_GATEWAY_IP,
        hotspot_subnet: str = HOTSPOT_SUBNET_CIDR,
        dns_only: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """Open WinDivert handles and launch NAT forwarding loops.

        dns_only=True runs just the transparent DNS engine (client 192.168.137.1:53
        queries -> tunnel DNS) and leaves all other forwarding to Windows ICS; the
        NETWORK_FORWARD handle and its loop are not created.
        """
        self.stop()

        if not vpn_ip or vpn_if_index <= 0 or hotspot_if_index <= 0:
            return False, "Missing VPN IP or interface indices for WinDivert L3 NAT."

        try:
            import pydivert  # type: ignore
            from pydivert import consts  # type: ignore
        except ImportError:
            msg = (
                "pydivert is not installed in this Python environment. "
                "Install it with: py -m pip install pydivert"
            )
            log.warning("[l3_nat] %s", msg)
            return False, msg

        filters = build_nat_filters(
            vpn_ip=vpn_ip,
            vpn_if_index=vpn_if_index,
            hotspot_if_index=hotspot_if_index,
            gateway_ip=gateway_ip,
            hotspot_subnet=hotspot_subnet,
            dns_only=dns_only,
            dns_upstream=dns_upstream,
        )

        self._vpn_ip = vpn_ip
        self._vpn_if_index = int(vpn_if_index)
        self._hotspot_if_index = int(hotspot_if_index)
        self._dns_upstream = (dns_upstream or DEFAULT_NAT_DNS).strip() or DEFAULT_NAT_DNS
        eff_mtu = int(vpn_mtu) if vpn_mtu and int(vpn_mtu) >= 576 else 1420
        self._max_mss = max(536, min(1460, eff_mtu - 40))
        self._block_quic = bool(block_quic)
        self._dns_only = bool(dns_only)
        self._nat.clear()
        with self._lock:
            for k in self._stats:
                self._stats[k] = 0

        opened: list[Any] = []
        try:
            send_h = pydivert.WinDivert("true", layer=consts.Layer.NETWORK, priority=900, flags=consts.Flag.SEND_ONLY)
            send_h.open()
            opened.append(send_h)

            dns_h = pydivert.WinDivert(filters["dns_in"], layer=consts.Layer.NETWORK, priority=1100, flags=0)
            dns_h.open()
            opened.append(dns_h)

            fwd_h = None
            if not dns_only:
                fwd_h = pydivert.WinDivert(filters["forward"], layer=consts.Layer.NETWORK_FORWARD, priority=1050, flags=0)
                fwd_h.open()
                opened.append(fwd_h)

            vpn_h = pydivert.WinDivert(filters["vpn_in"], layer=consts.Layer.NETWORK, priority=1050, flags=0)
            vpn_h.open()
            opened.append(vpn_h)
        except Exception as exc:
            for h in opened:
                try:
                    h.close()
                except Exception:
                    pass
            msg = f"Failed to initialize WinDivert L3 NAT ({exc}). Verify Administrator privileges and AV exclusions."
            log.error("[l3_nat] %s", msg)
            return False, msg

        self._send_handle = send_h
        self._dns_handle = dns_h
        self._fwd_handle = fwd_h
        self._vpn_in_handle = vpn_h
        self._stop_event.clear()
        self._active = True

        self._threads = [
            threading.Thread(target=self._dns_in_loop, args=(dns_h, consts.Direction), name="DracNatDnsIn", daemon=True),
        ]
        if not dns_only:
            self._threads.append(
                threading.Thread(target=self._forward_loop, args=(fwd_h, consts.Direction), name="DracNatFwd", daemon=True)
            )
        self._threads.append(
            threading.Thread(target=self._vpn_in_loop, args=(vpn_h, consts.Direction), name="DracNatVpnIn", daemon=True)
        )
        for t in self._threads:
            t.start()

        if dns_only:
            log.info(
                "[l3_nat] DNS-only active: hotspot(if=%d, %s) %s:53 <-> %s:53 via vpn(if=%d, ip=%s, max_mss=%d).",
                self._hotspot_if_index,
                hotspot_subnet,
                gateway_ip,
                self._dns_upstream,
                self._vpn_if_index,
                self._vpn_ip,
                self._max_mss,
            )
        else:
            log.info(
                "[l3_nat] Active: hotspot(if=%d, %s) -> vpn(if=%d, ip=%s, dns=%s, max_mss=%d, block_quic=%s).",
                self._hotspot_if_index,
                hotspot_subnet,
                self._vpn_if_index,
                self._vpn_ip,
                self._dns_upstream,
                self._max_mss,
                self._block_quic,
            )
        return True, None

    def _inc_stat(self, key: str) -> None:
        with self._lock:
            self._stats[key] = self._stats.get(key, 0) + 1

    def _dns_in_loop(self, handle: Any, Direction: Any) -> None:
        """Intercept hotspot client DNS queries to 192.168.137.1:53 and send directly over VPN."""
        send_h = self._send_handle
        while not self._stop_event.is_set():
            try:
                pkt = handle.recv()
            except Exception:
                if self._stop_event.is_set():
                    break
                continue
            try:
                proto = "udp" if pkt.udp is not None else ("tcp" if pkt.tcp is not None else "")
                if not proto:
                    continue
                mapped = self._nat.get_or_allocate(
                    proto=proto,
                    client_ip=str(pkt.src_addr),
                    client_port=int(pkt.src_port),
                    orig_dst_ip=str(pkt.dst_addr),
                    orig_dst_port=int(pkt.dst_port),
                    is_gw_dns=True,
                )
                if mapped is None:
                    continue
                pkt.src_addr = self._vpn_ip
                pkt.src_port = mapped
                pkt.dst_addr = self._dns_upstream
                pkt.dst_port = 53
                if proto == "tcp":
                    clamp_tcp_syn_mss(pkt.raw, self._max_mss)
                _prepare_outbound_packet(pkt, self._vpn_if_index, Direction)
                send_h.send(pkt, recalculate_checksum=True)
                self._inc_stat("dns_out")
            except Exception as exc:
                self._inc_stat("send_errors")
                if not self._stop_event.is_set():
                    log.debug("[l3_nat:dns] packet error: %s", exc)

    def _forward_loop(self, handle: Any, Direction: Any) -> None:
        """NAT hotspot client transit TCP/UDP/ICMP directly out the VPN tunnel."""
        send_h = self._send_handle
        while not self._stop_event.is_set():
            try:
                pkt = handle.recv()
            except Exception:
                if self._stop_event.is_set():
                    break
                continue
            try:
                proto = "udp" if pkt.udp is not None else ("tcp" if pkt.tcp is not None else "")
                if proto:
                    if self._block_quic and proto == "udp" and int(pkt.dst_port) == 443:
                        self._inc_stat("quic_dropped")
                        continue
                    is_closing = False
                    if proto == "tcp":
                        clamp_tcp_syn_mss(pkt.raw, self._max_mss)
                        raw = pkt.raw
                        ihl = (raw[0] & 0x0F) * 4
                        if len(raw) > ihl + 13:
                            is_closing = bool(raw[ihl + 13] & 0x05)  # FIN | RST
                    mapped = self._nat.get_or_allocate(
                        proto=proto,
                        client_ip=str(pkt.src_addr),
                        client_port=int(pkt.src_port),
                        orig_dst_ip=str(pkt.dst_addr),
                        orig_dst_port=int(pkt.dst_port),
                        is_gw_dns=False,
                        tcp_closing=is_closing,
                    )
                    if mapped is None:
                        continue
                    pkt.src_addr = self._vpn_ip
                    pkt.src_port = mapped
                    _prepare_outbound_packet(pkt, self._vpn_if_index, Direction)
                    send_h.send(pkt, recalculate_checksum=True)
                    self._inc_stat("fwd_out")
                    continue

                if pkt.icmpv4 is not None:
                    info = _extract_icmp_echo(pkt.raw)
                    if info is not None and info[0] == 8:  # Echo Request
                        mapped_id = self._nat.get_or_allocate_icmp(str(pkt.src_addr), info[1])
                        if mapped_id is None:
                            continue
                        _patch_icmp_id(pkt.raw, mapped_id)
                        pkt.src_addr = self._vpn_ip
                        _prepare_outbound_packet(pkt, self._vpn_if_index, Direction)
                        send_h.send(pkt, recalculate_checksum=True)
                        self._inc_stat("icmp_out")
            except Exception as exc:
                self._inc_stat("send_errors")
                if not self._stop_event.is_set():
                    log.debug("[l3_nat:fwd] packet error: %s", exc)

    def _vpn_in_loop(self, handle: Any, Direction: Any) -> None:
        """Reverse-NAT VPN replies back to the hotspot client on hotspot_if_index."""
        send_h = self._send_handle
        while not self._stop_event.is_set():
            try:
                pkt = handle.recv()
            except Exception:
                if self._stop_event.is_set():
                    break
                continue
            try:
                proto = "udp" if pkt.udp is not None else ("tcp" if pkt.tcp is not None else "")
                if proto:
                    is_closing = False
                    if proto == "tcp":
                        raw = pkt.raw
                        ihl = (raw[0] & 0x0F) * 4
                        if len(raw) > ihl + 13:
                            is_closing = bool(raw[ihl + 13] & 0x05)
                    entry = self._nat.lookup_inbound(proto, int(pkt.dst_port), tcp_closing=is_closing)
                    if entry is None:
                        # Not an active NAT flow (rare host socket in 30000-48999): pass to local stack
                        self._inc_stat("host_passthrough")
                        handle.send(pkt, recalculate_checksum=True)
                        continue
                    pkt.dst_addr = entry.client_ip
                    pkt.dst_port = entry.client_port
                    if entry.is_gw_dns:
                        pkt.src_addr = entry.orig_dst_ip
                    _prepare_outbound_packet(pkt, self._hotspot_if_index, Direction)
                    send_h.send(pkt, recalculate_checksum=True)
                    self._inc_stat("vpn_in")
                    continue

                if pkt.icmpv4 is not None:
                    info = _extract_icmp_echo(pkt.raw)
                    if info is not None and info[0] == 0:  # Echo Reply
                        ientry = self._nat.lookup_inbound_icmp(info[1])
                        if ientry is not None:
                            _patch_icmp_id(pkt.raw, ientry.orig_id)
                            pkt.dst_addr = ientry.client_ip
                            _prepare_outbound_packet(pkt, self._hotspot_if_index, Direction)
                            send_h.send(pkt, recalculate_checksum=True)
                            self._inc_stat("vpn_in")
                            continue
                    # Host's own ICMP reply in mapped range (unlikely): pass through with valid checksum
                    self._inc_stat("host_passthrough")
                    handle.send(pkt, recalculate_checksum=True)
            except Exception as exc:
                self._inc_stat("send_errors")
                if not self._stop_event.is_set():
                    log.debug("[l3_nat:vpn_in] packet error: %s", exc)

    def stop(self) -> None:
        """Close all WinDivert handles cleanly and join NAT threads."""
        self._stop_event.set()
        for attr in ("_dns_handle", "_fwd_handle", "_vpn_in_handle", "_send_handle"):
            h = getattr(self, attr, None)
            setattr(self, attr, None)
            if h is not None:
                try:
                    h.close()
                except Exception:
                    pass
        for t in self._threads:
            if t.is_alive() and t is not threading.current_thread():
                t.join(timeout=2.0)
        self._threads = []
        self._nat.clear()
        if self._active:
            log.info("[l3_nat] Stopped (stats=%s).", self._stats)
        self._active = False
        self._dns_only = False
