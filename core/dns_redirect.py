"""Optional Tier 2 DNS fallback for ICS mode: a WinDivert DNS-only NAT.

Started ONLY when the native Windows ICS DNS relay on 192.168.137.1:53 fails the
live health check (api_bridge calls TrafficFixManager.start_dns_redirector()).
It reuses the transparent DNS engine of core.l3_nat - the same handles, NAT table
and injection rules as the ICS-free L3 NAT engine - restricted to DNS:

  - client queries (inbound on the hotspot adapter, 192.168.137.2-254 ->
    192.168.137.1:53) are SNAT'd to the VPN address and injected outbound on the
    VPN adapter toward tunnel DNS (default 1.1.1.1:53);
  - tunnel replies (inbound on the VPN adapter) are rewritten back to
    192.168.137.1:53 and injected outbound on the hotspot adapter.

Host traffic is out of scope by construction. Both filters require *inbound*
packets on the hotspot / VPN adapter, and WinDivert only reports host-originated
traffic as outbound, so Drac's own probe to 192.168.137.1:53 (a loopback packet)
always reaches the ICS DNS relay. The previous implementation matched on
addresses alone, hijacked that loopback probe and dead-ended it: this is exactly
why the laptop run on 2026-12-20 03:28 failed local_dns_check with three timeouts.

Note: Requires the signed WinDivert driver (bundled with pydivert) and
Administrator privileges. Some antivirus products may flag kernel packet-diversion
drivers heuristically; keep Tier 1 (upstream_fix) as the primary zero-driver path.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.adapter_detector import HOTSPOT_GATEWAY_IP, HOTSPOT_SUBNET_CIDR
from core.l3_nat import DEFAULT_NAT_DNS, WinDivertL3NAT
from core.logger import get_logger

log = get_logger("dns_redirect")

DEFAULT_UPSTREAM_DNS = (DEFAULT_NAT_DNS, "8.8.8.8", "1.0.0.1", "9.9.9.9")


class WinDivertDNSRedirector:
    """Transparent DNS fallback: 192.168.137.1:53 <-> tunnel DNS via the DNS-only L3 NAT engine."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        gateway_ip: str = HOTSPOT_GATEWAY_IP,
        hotspot_subnet: str = HOTSPOT_SUBNET_CIDR,
        upstream_servers: Optional[List[str]] = None,
    ) -> None:
        self._enabled = enabled
        self._gateway_ip = gateway_ip
        self._hotspot_subnet = hotspot_subnet
        clean_up = [str(s).strip() for s in (upstream_servers or []) if str(s).strip()]
        self._upstreams = clean_up if clean_up else list(DEFAULT_UPSTREAM_DNS)
        self._primary_upstream = self._upstreams[0]
        self._engine: Optional[WinDivertL3NAT] = None

    @property
    def is_active(self) -> bool:
        return self._engine is not None and self._engine.is_active

    @property
    def upstreams(self) -> List[str]:
        return list(self._upstreams)

    @property
    def dns_upstream(self) -> str:
        return self._primary_upstream

    @property
    def stats(self) -> Optional[Dict[str, Any]]:
        return self._engine.stats if self._engine is not None else None

    def start(
        self,
        *,
        vpn_ip: str,
        vpn_if_index: int,
        hotspot_if_index: int,
        vpn_mtu: Optional[int] = 1420,
    ) -> Tuple[bool, Optional[str]]:
        """Start the DNS-only NAT engine; returns (ok, error)."""
        if not self._enabled:
            return False, "WinDivert DNS redirect is disabled (Tier 2 optional fallback)."

        try:
            import pydivert  # type: ignore  # noqa: F401
        except ImportError:
            msg = "pydivert is not installed; Tier 2 WinDivert DNS redirect unavailable."
            log.info(msg)
            return False, msg

        self.stop()
        engine = WinDivertL3NAT()
        ok, err = engine.start(
            vpn_ip=vpn_ip,
            vpn_if_index=vpn_if_index,
            hotspot_if_index=hotspot_if_index,
            dns_upstream=self._primary_upstream,
            vpn_mtu=vpn_mtu,
            gateway_ip=self._gateway_ip,
            hotspot_subnet=self._hotspot_subnet,
            dns_only=True,
        )
        if not ok:
            log.warning("Tier 2 WinDivert DNS redirect could not start (%s).", err)
            return False, err

        self._engine = engine
        log.info(
            "Tier 2 WinDivert DNS redirect active: %s:53 <-> %s:53 (subnet=%s)",
            self._gateway_ip,
            self._primary_upstream,
            self._hotspot_subnet,
        )
        return True, None

    def stop(self) -> None:
        """Stop the DNS-only NAT engine and close its WinDivert handles."""
        engine, self._engine = self._engine, None
        if engine is not None:
            engine.stop()
