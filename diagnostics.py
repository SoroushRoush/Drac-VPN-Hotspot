"""Read-only --dry-run / diagnostics-only verification script for Drac."""

from __future__ import annotations

import argparse
import json
import sys
import time

from core.adapter_detector import (
    detect_adapters,
    find_hotspot_virtual_adapter,
    find_physical_uplink_adapter,
    get_adapter_ipv4_addresses,
)
from core.health_check import _probe_dns, _probe_https, _probe_icmp
from core.ics_manager import ICSManager, build_redacted_diagnostic_bundle, save_diagnostic_bundle
from core.l3_nat import WinDivertL3NAT
from core.preflight import run_preflight_report
from core.state_guard import StateGuard
from core.win_net import (
    check_port_53_owner,
    get_dns_servers_for_interface,
    get_net_ip_interface_state,
)


def _run_test_l3_nat(vpn, hotspot) -> int:
    if vpn is None:
        print(json.dumps({"ok": False, "error": "Active VPN tunnel is required for --test-l3-nat."}, indent=2))
        return 1

    vpn_ips = get_adapter_ipv4_addresses(vpn.friendly_name)
    if not vpn_ips:
        print(json.dumps({"ok": False, "error": f"No IPv4 address assigned to VPN adapter '{vpn.friendly_name}'."}, indent=2))
        return 1

    vpn_dns = get_dns_servers_for_interface(vpn.friendly_name, "IPv4", interface_guid=vpn.id) or ["1.1.1.1"]
    hotspot_if = int(hotspot.if_index) if hotspot else 1

    baseline = {
        "icmp": _probe_icmp(),
        "dns": _probe_dns(),
        "https": _probe_https(),
    }

    nat = WinDivertL3NAT()
    started, err = nat.start(
        vpn_ip=vpn_ips[0],
        vpn_if_index=int(vpn.if_index),
        hotspot_if_index=hotspot_if,
        dns_upstream=vpn_dns[0],
        vpn_mtu=vpn.mtu,
        block_quic=False,
    )
    during = {}
    stats = {}
    try:
        if started:
            time.sleep(0.3)
            during = {
                "icmp": _probe_icmp(),
                "dns": _probe_dns(),
                "https": _probe_https(),
            }
            stats = nat.stats
    finally:
        nat.stop()

    ok = bool(started and during.get("dns", (False,))[0] and during.get("https", (False,))[0])
    print(
        json.dumps(
            {
                "ok": ok,
                "vpn": {"name": vpn.friendly_name, "if_index": vpn.if_index, "ip": vpn_ips[0], "dns": vpn_dns[0]},
                "hotspot_if_index_used": hotspot_if,
                "nat_started": started,
                "nat_error": err,
                "baseline_before_nat": {k: {"ok": v[0], "detail": v[1]} for k, v in baseline.items()},
                "while_nat_open": {k: {"ok": v[0], "detail": v[1]} for k, v in during.items()},
                "nat_stats": stats,
            },
            indent=2,
        )
    )
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Drac read-only network & conflict diagnostics")
    parser.add_argument("--dry-run", action="store_true", help="Run read-only checks without mutating Windows state")
    parser.add_argument("--export", action="store_true", help="Save redacted diagnostic bundle JSON to diagnostics/")
    parser.add_argument(
        "--test-ics-bind",
        action="store_true",
        help="Run the GUI-free ICS bind ladder once and print every step + the HomeNet flag report (requires Admin + active hotspot)",
    )
    parser.add_argument(
        "--test-l3-nat",
        action="store_true",
        help="Briefly open WinDivertL3NAT handles and compare host ICMP/DNS/HTTPS probes before vs while active (requires Admin)",
    )
    args = parser.parse_args()

    state_guard = StateGuard()
    auto_vpn, up_adapters, detect_err = detect_adapters()
    uplink = find_physical_uplink_adapter(exclude_adapter_id=auto_vpn.id if auto_vpn else None)
    hotspot = find_hotspot_virtual_adapter()

    if args.test_l3_nat:
        return _run_test_l3_nat(auto_vpn, hotspot)

    if args.test_ics_bind:
        if auto_vpn is None or hotspot is None:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": "Active VPN tunnel and active Mobile Hotspot virtual adapter are both required.",
                        "vpn": auto_vpn.to_dict() if auto_vpn else None,
                        "hotspot": hotspot.to_dict() if hotspot else None,
                    },
                    indent=2,
                )
            )
            return 1
        ics_res = ICSManager(state_guard=state_guard).compare_ics_bind_engines(auto_vpn, hotspot)
        print(json.dumps(ics_res, indent=2, default=str))
        return 0 if ics_res.get("ok") else 1

    preflight = run_preflight_report(
        selected_adapter_name=auto_vpn.friendly_name if auto_vpn else "",
        selected_adapter_desc=auto_vpn.description if auto_vpn else "",
        state_guard=state_guard,
        require_ics=True,
    )

    if_states = {}
    for role, ad in (("vpn", auto_vpn), ("uplink", uplink), ("hotspot", hotspot)):
        if ad is not None:
            if_states[role] = {
                "ipv4": get_net_ip_interface_state(ad.id, "IPv4", interface_alias=ad.friendly_name),
                "ipv6": get_net_ip_interface_state(ad.id, "IPv6", interface_alias=ad.friendly_name),
                "dns_v4": get_dns_servers_for_interface(ad.friendly_name, "IPv4", interface_guid=ad.id),
            }

    port53 = check_port_53_owner("192.168.137.1")

    # Read-only ICS picture: what HNetCfg reports vs the WMI HomeNet flags. A disagreement between
    # the two is the documented cause of EnableSharing failing with 0x80040201. Nothing is repaired.
    ics_probe = ICSManager(state_guard=state_guard)
    ics_state = {
        "sharing_bindings": ics_probe.get_sharing_bindings(),
        "homenet_flags": ics_probe.reconcile_homenet_ics_flags(repair=False),
    }

    summary = {
        "dry_run": True,
        "detect_error": detect_err,
        "preflight": preflight,
        "adapters": {
            "vpn": auto_vpn.to_dict() if auto_vpn else None,
            "uplink": uplink.to_dict() if uplink else None,
            "hotspot": hotspot.to_dict() if hotspot else None,
            "all_up_count": len(up_adapters),
        },
        "interface_states": if_states,
        "port_53": port53,
        "ics": ics_state,
    }

    print(json.dumps(summary, indent=2, default=str))

    if args.export:
        bundle = build_redacted_diagnostic_bundle(
            failing_stage="dry_run_diagnostics",
            vpn_adapter=auto_vpn,
            hotspot_adapter=hotspot,
            uplink_adapter=uplink,
            ics_connections=ics_probe.last_connections_dump,
            extra={
                "preflight": preflight,
                "interface_states": if_states,
                "port_53": port53,
                "homenet_ics_flags": ics_state["homenet_flags"],
            },
        )
        saved = save_diagnostic_bundle(bundle)
        print(f"\nExported redacted bundle to: {saved}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
