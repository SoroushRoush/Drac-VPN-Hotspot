"""End-to-end health check gate — prevents fake green 'Active / Protected' status."""

from __future__ import annotations

import ipaddress
import socket
import struct
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core.adapter_detector import (
    HOTSPOT_GATEWAY_IP,
    NetworkAdapter,
    get_adapter_ipv4_addresses,
    is_hotspot_gateway_assigned,
)
from core.ics_manager import ICSManager
from core.logger import get_logger
from core.routing_guard import RoutingGuard
from core.win_net import get_net_ip_interface_state

log = get_logger("health_check")

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
DNS_PROBE_DOMAINS = ("google.com", "youtube.com", "instagram.com")
DIRECT_TUNNEL_DNS = "1.1.1.1"
DEFAULT_DNS_POOL = ("1.1.1.1", "8.8.8.8", "1.0.0.1", "9.9.9.9")
FALLBACK_ICMP_TARGETS = ("1.1.1.1", "8.8.8.8")
FALLBACK_HTTPS_URLS = (
    "https://1.1.1.1/cdn-cgi/trace",
    "https://8.8.8.8/",
    "https://1.0.0.1/cdn-cgi/trace",
)


def is_poisoned_or_private_ip(ip_str: str) -> bool:
    """Return True for RFC1918 (incl. 10.10.34.x), loopback, link-local, or non-routable DNS answers."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
    )


def _skip_dns_name(packet: bytes, offset: int) -> int:
    """Advance past a DNS wire-format domain name (handling compression pointers)."""
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return len(packet)


def parse_dns_a_response(data: bytes, expected_tx_id: int) -> Tuple[bool, List[str], str]:
    """Parse a raw DNS UDP reply and return (ok, ipv4_answers, error_detail)."""
    if len(data) < 12:
        return False, [], f"Short DNS response ({len(data)} bytes)"
    tx_id, flags, qdcount, ancount = struct.unpack("!HHHH", data[:8])
    if tx_id != expected_tx_id:
        return False, [], f"Unexpected DNS transaction ID (got 0x{tx_id:04X})"
    rcode = flags & 0x000F
    if rcode != 0:
        return False, [], f"RCODE={rcode}"
    if ancount < 1:
        return False, [], "0 answer records"

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(data, offset) + 4
        if offset > len(data):
            return False, [], "Truncated DNS question section"

    ips: List[str] = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        offset = _skip_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        if offset + rdlen > len(data):
            break
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(data[offset : offset + 4]))
        offset += rdlen

    if not ips:
        return False, [], "No IPv4 A records in DNS answer"
    poisoned = [ip for ip in ips if is_poisoned_or_private_ip(ip)]
    if poisoned:
        return False, ips, f"Poisoned/private DNS IP(s) returned: {poisoned}"
    return True, ips, "ok"


@dataclass
class HealthCheckResult:
    ok: bool
    failing_stage: Optional[str] = None
    checks: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "failing_stage": self.failing_stage,
            "checks": self.checks,
            "error": self.error,
        }


def _probe_icmp(target: str = "1.1.1.1", timeout_ms: int = 1200) -> Tuple[bool, str]:
    targets = FALLBACK_ICMP_TARGETS if target == "1.1.1.1" else (target, target)
    last_detail = ""
    for idx, host in enumerate(targets):
        try:
            proc = subprocess.run(
                ["ping", "-n", "1", "-w", str(timeout_ms), host],
                capture_output=True,
                text=True,
                timeout=3.5,
                creationflags=_NO_WINDOW,
            )
            if proc.returncode == 0:
                return True, ""
            raw = " ".join((proc.stdout or proc.stderr or "").split())
            last_detail = raw[:180] if raw else f"returncode={proc.returncode}"
        except Exception as exc:
            last_detail = str(exc)
        if idx == 0 and host == target and len(targets) > 1 and targets[1] == target:
            time.sleep(0.2)
    return False, f"ICMP ping to {target} failed ({last_detail})"


def _probe_dns(
    hostname: str = "cloudflare.com",
    dns_candidates: Optional[Sequence[str]] = None,
) -> Tuple[bool, str]:
    import threading

    done = threading.Event()
    result_box: Dict[str, Any] = {"ok": False, "err": "timed out"}

    def _lookup() -> None:
        try:
            infos = socket.getaddrinfo(hostname, 443, socket.AF_INET, socket.SOCK_STREAM)
            if infos:
                result_box["ok"] = True
                result_box["err"] = ""
            else:
                result_box["err"] = f"DNS returned no records for {hostname}"
        except Exception as exc:
            result_box["err"] = str(exc)
        finally:
            done.set()

    threading.Thread(target=_lookup, name="DracDnsProbe", daemon=True).start()
    done.wait(2.5)
    if result_box["ok"]:
        return True, ""

    # Fallback: direct UDP A-record race across public tunnel DNS pool so a stalled OS primary
    # resolver (e.g. 12s Windows dnscache stall on 1.1.1.1) does not mask working alternate DNS.
    pool = [str(s).strip() for s in (dns_candidates or DEFAULT_DNS_POOL) if str(s).strip()]
    with ThreadPoolExecutor(max_workers=max(1, len(pool))) as ex:
        futs = {srv: ex.submit(_query_dns_a_records, srv, hostname, 1.5) for srv in pool}
        for srv, fut in futs.items():
            try:
                ok_direct, _ips, _err = fut.result(timeout=2.0)
                if ok_direct:
                    return True, f"direct:{srv}"
            except Exception:
                continue

    return False, f"DNS resolution failed for {hostname}: {result_box['err']}"


def _probe_https(url: str = "https://1.1.1.1/cdn-cgi/trace", timeout: float = 2.5) -> Tuple[bool, str]:
    urls = FALLBACK_HTTPS_URLS if url == "https://1.1.1.1/cdn-cgi/trace" else (url,)
    last_err = ""
    for candidate in urls:
        try:
            req = urllib.request.Request(candidate, method="GET", headers={"User-Agent": "Drac-HealthCheck/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if 200 <= resp.status < 400:
                    return True, ""
                last_err = f"HTTP {resp.status}"
        except Exception as exc:
            last_err = str(exc)
    return False, f"HTTPS probe failed: {last_err}"


def _build_dns_query(domain: str = "example.com") -> bytes:
    header = struct.pack("!HHHHHH", 0xBEEF, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # A, IN
    return header + question


def _query_dns_a_records(
    server_ip: str,
    domain: str,
    timeout: float = 2.5,
    tx_id: int = 0xBEEF,
    source_ip: Optional[str] = None,
) -> Tuple[bool, List[str], str]:
    """Send a UDP DNS A query to server_ip:53 and validate non-poisoned public A answers."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        if source_ip:
            sock.bind((source_ip, 0))
        header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
        qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
        query = header + qname + struct.pack("!HH", 1, 1)
        sock.sendto(query, (server_ip, 53))
        data, _ = sock.recvfrom(2048)
        return parse_dns_a_response(data, tx_id)
    except Exception as exc:
        return False, [], f"{server_ip}:53 failed for {domain}: {exc}"
    finally:
        sock.close()


def rank_working_dns_servers(
    candidates: Sequence[str],
    *,
    source_ip: Optional[str] = None,
    timeout: float = 1.2,
) -> List[str]:
    """Order candidate DNS servers with live-responsive resolvers first (best effort)."""
    clean: List[str] = []
    seen: set[str] = set()
    for raw in candidates:
        s = str(raw or "").strip()
        if s and s not in seen:
            seen.add(s)
            clean.append(s)
    if len(clean) <= 1:
        return clean

    responsive: List[str] = []
    unresponsive: List[str] = []
    with ThreadPoolExecutor(max_workers=len(clean)) as ex:
        futs = {
            srv: ex.submit(_query_dns_a_records, srv, "google.com", timeout, 0xBEEF, source_ip)
            for srv in clean
        }
        for srv in clean:
            ok = False
            try:
                ok, _, _ = futs[srv].result(timeout=timeout + 0.5)
            except Exception:
                ok = False
            (responsive if ok else unresponsive).append(srv)

    return responsive + unresponsive


def _probe_local_dns_relay(
    gateway_ip: str = HOTSPOT_GATEWAY_IP,
    direct_dns: str = DIRECT_TUNNEL_DNS,
    domains: Tuple[str, ...] = DNS_PROBE_DOMAINS,
    query_fn: Callable[[str, str], Tuple[bool, List[str], str]] = _query_dns_a_records,
    direct_dns_fallbacks: Optional[Sequence[str]] = None,
) -> Tuple[bool, str]:
    """Verify google.com, youtube.com, and instagram.com resolve cleanly via 192.168.137.1:53 vs tunnel DNS."""
    failures: List[str] = []
    verified: List[str] = []
    dir_pool = [direct_dns, *[s for s in (direct_dns_fallbacks or ()) if s and s != direct_dns]]

    def _check_one(domain: str) -> Tuple[str, Optional[str], Optional[str]]:
        gw_ok, gw_ips, gw_err = query_fn(gateway_ip, domain)
        if not gw_ok:
            return domain, None, f"{domain} via {gateway_ip}: {gw_err}"

        dir_ok = False
        dir_ips: List[str] = []
        dir_err = ""
        used_direct = direct_dns
        for srv in dir_pool:
            dir_ok, dir_ips, dir_err = query_fn(srv, domain)
            used_direct = srv
            if dir_ok:
                break
        if not dir_ok:
            return domain, None, f"{domain} direct {used_direct}: {dir_err}"

        gw_prefixes = {tuple(ip.split(".")[:2]) for ip in gw_ips}
        dir_prefixes = {tuple(ip.split(".")[:2]) for ip in dir_ips}
        if not (gw_prefixes & dir_prefixes):
            log.debug(
                "DNS CDN prefix note for %s: gateway=%s vs direct=%s (both public/non-poisoned).",
                domain,
                gw_ips,
                dir_ips,
            )
        return domain, f"{domain}->{gw_ips[0]}", None

    with ThreadPoolExecutor(max_workers=max(1, len(domains))) as ex:
        results = list(ex.map(_check_one, domains))

    for _domain, ok_text, err_text in results:
        if err_text:
            failures.append(err_text)
        elif ok_text:
            verified.append(ok_text)

    if failures:
        return False, "; ".join(failures)
    return True, f"ok ({', '.join(verified)})"


def _probe_vpn_bound_dns(
    direct_dns: str = DIRECT_TUNNEL_DNS,
    source_ip: Optional[str] = None,
    domains: Tuple[str, ...] = DNS_PROBE_DOMAINS,
    direct_dns_candidates: Optional[Sequence[str]] = None,
) -> Tuple[bool, str]:
    """Verify google.com, youtube.com, and instagram.com resolve cleanly from source_ip -> tunnel DNS pool."""
    pool: List[str] = []
    for s in [direct_dns, *(direct_dns_candidates or DEFAULT_DNS_POOL)]:
        item = str(s or "").strip()
        if item and item not in pool:
            pool.append(item)

    last_failures: List[str] = []
    for server in pool:
        failures: List[str] = []
        verified: List[str] = []

        def _query_one(domain: str, srv: str = server) -> Tuple[str, bool, List[str], str]:
            ok, ips, err = _query_dns_a_records(srv, domain, timeout=1.8, source_ip=source_ip)
            return domain, ok, ips, err

        with ThreadPoolExecutor(max_workers=max(1, len(domains))) as ex:
            results = list(ex.map(_query_one, domains))

        for domain, ok, ips, err in results:
            if not ok:
                failures.append(f"{domain} ({err})")
            else:
                verified.append(f"{domain}->{ips[0]}")
        if not failures:
            return True, f"ok via {server} ({', '.join(verified)})"
        last_failures = failures

    return False, "; ".join(last_failures)


def run_health_check_gate(
    *,
    share_mode: str,
    uplink_adapter: Optional[NetworkAdapter],
    vpn_adapter: NetworkAdapter,
    hotspot_adapter: NetworkAdapter,
    routing_guard: RoutingGuard,
    ics_manager: ICSManager,
    expected_mtu: Optional[int],
    l3_nat_active: Optional[bool] = None,
    dns_upstream: str = DIRECT_TUNNEL_DNS,
    icmp_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
    dns_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
    https_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
    local_dns_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
    query_if_fn: Optional[Callable[..., Optional[Dict[str, Any]]]] = None,
    skip_dns_checks: bool = False,
) -> HealthCheckResult:
    """Verify every required invariant before declaring Active / Protected."""
    checks: Dict[str, Dict[str, Any]] = {}
    # Resolved here, not as default arguments, so the real probes can be replaced (tests/diagnostics).
    icmp_fn = icmp_fn or _probe_icmp
    dns_fn = dns_fn or _probe_dns
    https_fn = https_fn or _probe_https
    query_if_fn = query_if_fn or get_net_ip_interface_state

    def record(stage: str, ok: bool, detail: str = "") -> Optional[HealthCheckResult]:
        checks[stage] = {"ok": ok, "detail": detail}
        if not ok:
            log.error("Health check gate FAILED at stage '%s': %s", stage, detail)
            return HealthCheckResult(
                ok=False,
                failing_stage=stage,
                checks=checks,
                error=f"Health check failed ({stage}): {detail}",
            )
        log.info("Health check gate PASSED stage '%s'.", stage)
        return None

    # 1. Host tunnel connectivity (ICMP + DNS + HTTPS) — run concurrently to cut health-gate wait time.
    # Run DNS & HTTPS even if ICMP ping fails so transient/throttled ICMP on VPN servers
    # does not reject a working tunnel, while full failure records all three probe details.
    with ThreadPoolExecutor(max_workers=2 if skip_dns_checks else 3) as probe_ex:
        icmp_fut = probe_ex.submit(icmp_fn)
        dns_fut = None if skip_dns_checks else probe_ex.submit(dns_fn)
        https_fut = probe_ex.submit(https_fn)
        icmp_ok, icmp_err = icmp_fut.result()
        dns_ok, dns_err = (True, "skipped (no-DNS mode)") if dns_fut is None else dns_fut.result()
        https_ok, https_err = https_fut.result()

    if icmp_ok:
        record("host_icmp_probe", True, icmp_err or "ok")

        if skip_dns_checks:
            checks["host_dns_probe"] = {"ok": True, "skipped": True, "detail": dns_err}
        else:
            fail = record("host_dns_probe", dns_ok, dns_err or "ok")
            if fail:
                return fail

        fail = record("host_https_probe", https_ok, https_err or "ok")
        if fail:
            return fail
    else:
        if dns_ok and https_ok:
            note = f"non-fatal ICMP warning ({icmp_err or 'ICMP failed'}); {'HTTPS' if skip_dns_checks else 'DNS+HTTPS'} verified"
            log.warning("Health check gate ICMP degraded: %s", note)
            checks["host_icmp_probe"] = {"ok": True, "degraded": True, "detail": note}
            if skip_dns_checks:
                checks["host_dns_probe"] = {"ok": True, "skipped": True, "detail": dns_err}
            else:
                checks["host_dns_probe"] = {"ok": True, "detail": dns_err or "ok"}
            checks["host_https_probe"] = {"ok": True, "detail": https_err or "ok"}
        else:
            checks["host_icmp_probe"] = {"ok": False, "detail": icmp_err or "ICMP failed"}
            checks["host_dns_probe"] = {"ok": bool(dns_ok), "detail": dns_err or ("ok" if dns_ok else "DNS failed")}
            checks["host_https_probe"] = {"ok": bool(https_ok), "detail": https_err or ("ok" if https_ok else "HTTPS failed")}
            detail = icmp_err or "ICMP ping failed"
            log.error("Health check gate FAILED at stage 'host_icmp_probe': %s (dns=%s, https=%s)", detail, dns_ok, https_ok)
            return HealthCheckResult(
                ok=False,
                failing_stage="host_icmp_probe",
                checks=checks,
                error=f"Health check failed (host_icmp_probe): {detail}",
            )

    # 2. Hotspot gateway IP 192.168.137.1/24
    gw_ok = is_hotspot_gateway_assigned(hotspot_adapter)
    fail = record(
        "hotspot_gateway_ip",
        gw_ok,
        "192.168.137.1 present" if gw_ok else f"192.168.137.1 missing on '{hotspot_adapter.friendly_name}'",
    )
    if fail:
        return fail

    # 3. Forwarding guard + active sharing path check (ICS OR WinDivert L3 NAT)
    if share_mode in ("ics", "nat"):
        fwd_ok, drifts = routing_guard.verify(uplink_adapter, vpn_adapter, hotspot_adapter)
        fail = record("forwarding_guard", fwd_ok, "ok" if fwd_ok else "; ".join(drifts))
        if fail:
            return fail

    if share_mode == "ics":
        ics_ok, ics_msg = ics_manager.verify_sharing_pair(vpn_adapter.id, hotspot_adapter.id)
        fail = record("ics_sharing_binding", ics_ok, ics_msg)
        if fail:
            return fail
    elif share_mode == "nat":
        nat_ok = bool(l3_nat_active)
        fail = record("l3_nat_engine", nat_ok, "WinDivert L3 NAT active" if nat_ok else "WinDivert L3 NAT is not active")
        if fail:
            return fail

    # 4. Real multi-domain DNS Health Gate
    # ICS mode probes the Windows DNS relay from the host (192.168.137.1:53 vs tunnel DNS).
    # When the opt-in Tier 2 fallback takes over client DNS, api_bridge re-runs this gate
    # with local_dns_fn bound to the tunnel probe instead - the relay is then knowingly unused.
    if skip_dns_checks:
        checks["local_dns_check"] = {"ok": True, "skipped": True, "detail": "skipped (no-DNS mode)"}
    else:
        if local_dns_fn is not None:
            local_ok, local_err = local_dns_fn()
        elif share_mode == "nat":
            vpn_ips = get_adapter_ipv4_addresses(vpn_adapter.friendly_name)
            vpn_src = vpn_ips[0] if vpn_ips else None
            local_ok, local_err = _probe_vpn_bound_dns(
                direct_dns=dns_upstream or DIRECT_TUNNEL_DNS,
                source_ip=vpn_src,
            )
        else:
            local_ok, local_err = _probe_local_dns_relay(
                direct_dns=dns_upstream or DIRECT_TUNNEL_DNS,
                direct_dns_fallbacks=DEFAULT_DNS_POOL,
            )
        fail = record("local_dns_check", local_ok, local_err or "ok")
        if fail:
            return fail

    # 5. Hotspot MTU applied
    if expected_mtu is not None:
        hs_state = query_if_fn(
            hotspot_adapter.id, "IPv4", interface_alias=hotspot_adapter.friendly_name
        )
        actual_mtu = hs_state.get("nl_mtu") if hs_state else None
        mtu_ok = actual_mtu is not None and actual_mtu <= expected_mtu
        fail = record(
            "hotspot_mtu",
            mtu_ok,
            f"NlMtu={actual_mtu} (expected <= {expected_mtu})" if not mtu_ok else f"NlMtu={actual_mtu}",
        )
        if fail:
            return fail

    return HealthCheckResult(ok=True, failing_stage=None, checks=checks, error=None)
