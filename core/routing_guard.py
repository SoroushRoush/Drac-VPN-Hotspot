"""Automated anti-loop Forwarding / WeakHostSend guard for WireGuard + ICS."""

from __future__ import annotations

from typing import Callable, Dict, List, Optional, Tuple

from core.adapter_detector import NetworkAdapter
from core.logger import get_logger
from core.win_net import get_net_ip_interface_state, set_net_ip_interface

log = get_logger("routing_guard")


class RoutingGuard:
    """Enforces safe IPv4 Forwarding rules to prevent WireGuard routing loops."""

    def __init__(
        self,
        query_fn: Callable[..., Optional[Dict]] = get_net_ip_interface_state,
        set_fn: Callable[..., Tuple[bool, str]] = set_net_ip_interface,
    ) -> None:
        self._query_fn = query_fn
        self._set_fn = set_fn

    def apply(
        self,
        uplink: Optional[NetworkAdapter],
        vpn: NetworkAdapter,
        hotspot: NetworkAdapter,
        *,
        stage: str = "apply",
    ) -> Tuple[bool, List[str], Optional[str]]:
        """Enforce anti-loop IPv4 forwarding policy across uplink, VPN, and hotspot NICs.

        Policy:
        - Physical uplink IPv4: Forwarding=Disabled, WeakHostSend=Disabled (if enabled)
        - Physical uplink IPv6: intentionally untouched (never flipped before ICS binds)
        - VPN adapter IPv4:     Forwarding=Enabled
        - Hotspot adapter IPv4: Forwarding=Enabled
        """
        actions: List[str] = []
        errors: List[str] = []

        # 1. Physical uplink IPv4 only: prevent WireGuardNT routing loop
        if uplink is not None:
            up_v4 = self._query_fn(uplink.id, "IPv4", interface_alias=uplink.friendly_name)
            whs_fix = None
            if up_v4 and up_v4.get("weak_host_send") == "Enabled":
                whs_fix = "Disabled"

            if (up_v4 is None) or up_v4.get("forwarding") != "Disabled" or whs_fix:
                ok, err = self._set_fn(
                    uplink.friendly_name,
                    "IPv4",
                    forwarding="Disabled",
                    weak_host_send=whs_fix,
                )
                if ok:
                    msg = f"[{stage}] Uplink '{uplink.friendly_name}' IPv4 Forwarding=Disabled"
                    if whs_fix:
                        msg += ", WeakHostSend=Disabled"
                    log.info(msg)
                    actions.append(msg)
                else:
                    errors.append(f"uplink IPv4 ({uplink.friendly_name}): {err}")

        # 2. VPN adapter IPv4: enable Forwarding
        vpn_v4 = self._query_fn(vpn.id, "IPv4", interface_alias=vpn.friendly_name)
        if vpn_v4 is None or vpn_v4.get("forwarding") != "Enabled":
            ok, err = self._set_fn(vpn.friendly_name, "IPv4", forwarding="Enabled")
            if ok:
                msg = f"[{stage}] VPN '{vpn.friendly_name}' IPv4 Forwarding=Enabled"
                log.info(msg)
                actions.append(msg)
            else:
                errors.append(f"vpn IPv4 ({vpn.friendly_name}): {err}")

        # 3. Hotspot virtual adapter IPv4: enable Forwarding
        hs_v4 = self._query_fn(hotspot.id, "IPv4", interface_alias=hotspot.friendly_name)
        if hs_v4 is None or hs_v4.get("forwarding") != "Enabled":
            ok, err = self._set_fn(hotspot.friendly_name, "IPv4", forwarding="Enabled")
            if ok:
                msg = f"[{stage}] Hotspot '{hotspot.friendly_name}' IPv4 Forwarding=Enabled"
                log.info(msg)
                actions.append(msg)
            else:
                errors.append(f"hotspot IPv4 ({hotspot.friendly_name}): {err}")

        if errors:
            combined = "; ".join(errors)
            log.warning("[%s] RoutingGuard errors: %s", stage, combined)
            return False, actions, combined

        return True, actions, None

    def verify(
        self,
        uplink: Optional[NetworkAdapter],
        vpn: NetworkAdapter,
        hotspot: NetworkAdapter,
    ) -> Tuple[bool, List[str]]:
        """Verify current Forwarding state matches anti-loop policy.

        Returns (all_ok, list_of_drift_descriptions).
        """
        drifts: List[str] = []

        if uplink is not None:
            up_v4 = self._query_fn(uplink.id, "IPv4", interface_alias=uplink.friendly_name)
            if not up_v4 or up_v4.get("forwarding") != "Disabled":
                drifts.append(
                    f"uplink '{uplink.friendly_name}' IPv4 Forwarding={up_v4.get('forwarding') if up_v4 else 'unknown'} (expected Disabled)"
                )
            if up_v4 and up_v4.get("weak_host_send") == "Enabled":
                drifts.append(
                    f"uplink '{uplink.friendly_name}' IPv4 WeakHostSend=Enabled (expected Disabled)"
                )

        vpn_v4 = self._query_fn(vpn.id, "IPv4", interface_alias=vpn.friendly_name)
        if not vpn_v4 or vpn_v4.get("forwarding") != "Enabled":
            drifts.append(
                f"VPN '{vpn.friendly_name}' IPv4 Forwarding={vpn_v4.get('forwarding') if vpn_v4 else 'unknown'} (expected Enabled)"
            )

        hs_v4 = self._query_fn(hotspot.id, "IPv4", interface_alias=hotspot.friendly_name)
        if not hs_v4 or hs_v4.get("forwarding") != "Enabled":
            drifts.append(
                f"hotspot '{hotspot.friendly_name}' IPv4 Forwarding={hs_v4.get('forwarding') if hs_v4 else 'unknown'} (expected Enabled)"
            )

        return len(drifts) == 0, drifts

    def reapply_if_drifted(
        self,
        uplink: Optional[NetworkAdapter],
        vpn: NetworkAdapter,
        hotspot: NetworkAdapter,
    ) -> Tuple[bool, bool, List[str]]:
        """Check for OS-initiated forwarding drift and re-apply if needed.

        Returns (is_healthy_now, drifted_this_tick, details).
        """
        ok, drifts = self.verify(uplink, vpn, hotspot)
        if ok:
            return True, False, []

        log.warning("Detected Forwarding drift: %s — reapplying anti-loop guard.", drifts)
        applied_ok, actions, err = self.apply(uplink, vpn, hotspot, stage="watchdog_reapply")
        if not applied_ok:
            return False, True, [*drifts, f"reapply failed: {err}"]
        return True, True, [*drifts, *actions]
