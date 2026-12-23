"""Comprehensive unit and sanity tests for Drac v1.0 resilient orchestrator."""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pywintypes

import main as drac_main
from core import adapter_detector, ics_manager
from core.adapter_detector import (
    IF_OPER_STATUS_UP,
    IF_TYPE_ETHERNET_CSMACD,
    IF_TYPE_IEEE80211,
    IF_TYPE_PROP_VIRTUAL,
    NetworkAdapter,
    guid_key,
)
from core.api_bridge import HotspotAPI
from core.config_manager import ConfigManager
from core.health_check import HealthCheckResult, run_health_check_gate
from core.hotspot import HotspotController
from core.icons import create_shield_icon, ensure_app_ico
from core.ics_manager import (
    HRESULT_ERROR_BUSY_0x800700AA,
    HRESULT_ICS_FAILED_0x80040201,
    ICSSHARINGTYPE_PRIVATE,
    ICSSHARINGTYPE_PUBLIC,
    ICSManager,
)
from core.proxy_mode import ProxyRelayServer, _is_client_allowed
from core.routing_guard import RoutingGuard
from core.state_guard import StateGuard
from core.traffic_fix import TrafficFixManager, compute_safe_hotspot_mtu
from core.tray import TrayManager
from core.watchdog import VPNWatchdog
from core.win_net import redact_sensitive_text


def _make_vpn() -> NetworkAdapter:
    return NetworkAdapter(
        id="{44444444-4444-4444-4444-444444444444}",
        if_index=48,
        friendly_name="TunnelA",
        description="WireGuard Tunnel",
        if_type=IF_TYPE_PROP_VIRTUAL,
        oper_status=IF_OPER_STATUS_UP,
        is_vpn=True,
        is_auto=True,
    )


def _make_uplink() -> NetworkAdapter:
    return NetworkAdapter(
        id="{11111111-1111-1111-1111-111111111111}",
        if_index=5,
        friendly_name="UplinkNIC",
        description="Wireless Adapter",
        if_type=IF_TYPE_IEEE80211,
        oper_status=IF_OPER_STATUS_UP,
        is_vpn=False,
    )


def _make_hotspot() -> NetworkAdapter:
    return NetworkAdapter(
        id="{55555555-5555-5555-5555-555555555555}",
        if_index=16,
        friendly_name="HotspotVirt",
        description="Microsoft Wi-Fi Direct Virtual Adapter #2",
        if_type=IF_TYPE_IEEE80211,
        oper_status=IF_OPER_STATUS_UP,
        is_vpn=False,
        is_hotspot_virtual=True,
    )


def test_imports_and_gui_resolution() -> None:
    gui_path = drac_main.resolve_gui_path()
    assert gui_path.endswith("GUI\\index.html") or gui_path.endswith("GUI/index.html")
    ico_path = drac_main.resolve_icon_path()
    assert ico_path.endswith("drac.ico") and Path(ico_path).is_file()


def test_ics_constants_verified() -> None:
    assert ICSSHARINGTYPE_PUBLIC == 0
    assert ICSSHARINGTYPE_PRIVATE == 1


def test_redact_sensitive_text_strips_keys_and_passwords() -> None:
    sample = (
        "PrivateKey = aBcDeFgHiJk123456==\n"
        "PresharedKey = zYxWvUt987654==\n"
        '{"password": "MySecretPassword", "password_dpapi": "BASE64BLOB"}'
    )
    redacted = redact_sensitive_text(sample)
    assert "aBcDeFgHiJk123456" not in redacted
    assert "zYxWvUt987654" not in redacted
    assert "MySecretPassword" not in redacted
    assert "BASE64BLOB" not in redacted
    assert "<REDACTED>" in redacted


def test_state_guard_snapshot_and_exact_restore(tmp_path: Path) -> None:
    snap_path = tmp_path / "state_snapshot.json"
    guard = StateGuard(snapshot_path=snap_path)
    uplink = _make_uplink()
    vpn = _make_vpn()
    hs = _make_hotspot()

    initial_if = {
        (uplink.id, "IPv4"): {"forwarding": "Enabled", "weak_host_send": "Enabled", "weak_host_receive": "Disabled", "nl_mtu": 1500},
        (uplink.id, "IPv6"): {"forwarding": "Enabled", "weak_host_send": "Disabled", "weak_host_receive": "Disabled", "nl_mtu": 1500},
        (vpn.id, "IPv4"): {"forwarding": "Disabled", "weak_host_send": "Disabled", "weak_host_receive": "Disabled", "nl_mtu": 1420},
        (vpn.id, "IPv6"): None,
        (hs.id, "IPv4"): {"forwarding": "Disabled", "weak_host_send": "Disabled", "weak_host_receive": "Disabled", "nl_mtu": 1500},
        (hs.id, "IPv6"): None,
    }

    guard.capture_snapshot(
        uplink_guid=uplink.id,
        uplink_alias=uplink.friendly_name,
        vpn_guid=vpn.id,
        vpn_alias=vpn.friendly_name,
        hotspot_guid=hs.id,
        hotspot_alias=hs.friendly_name,
        ics_bindings=[{"guid": uplink.id, "sharing_type": 0}],
        hotspot_was_on=False,
        query_interface_fn=lambda g, fam, interface_alias=None: initial_if.get((g, fam)),
        query_ipv6_binding_fn=lambda _alias: True,
        query_dns_config_fn=lambda *a, **k: {"mode": "dhcp", "servers": ["192.168.1.1"], "address_family": "IPv4"},
    )
    guard.record_firewall_rule("DracHotspot_TestRule")

    # Simulate crash & fresh instance detecting dirty snapshot
    guard2 = StateGuard(snapshot_path=snap_path)
    dirty = guard2.read_dirty_snapshot()
    assert dirty is not None and dirty["dirty"] is True

    restored_calls = []
    v6_calls = []
    fw_calls = []
    ics_calls = []
    stopped_hs = []
    order = []

    def rec_fw(rules):
        order.append("fw_cleanup")
        fw_calls.extend(rules)

    def rec_ics(bindings):
        order.append("ics_disable")
        ics_calls.extend(bindings)

    def rec_stop_hs():
        order.append("stop_hotspot")
        stopped_hs.append(True)

    def rec_set_if(alias, fam, **kw):
        if kw.get("nl_mtu") is not None:
            order.append(f"mtu:{alias}")
        else:
            order.append(f"fwd:{alias}:{fam}")
        restored_calls.append((alias, fam, kw))
        return True, ""

    def rec_set_v6(alias, enabled):
        order.append("ms_tcpip6")
        v6_calls.append((alias, enabled))
        return True, ""

    with patch("core.state_guard.flush_dns_cache"):  # no real 'ipconfig /flushdns' from a unit test
        ok, warnings = guard2.restore_snapshot(
            dirty,
            cleanup_firewall_fn=rec_fw,
            restore_ics_fn=rec_ics,
            stop_hotspot_fn=rec_stop_hs,
            set_interface_fn=rec_set_if,
            set_ipv6_binding_fn=rec_set_v6,
            set_dns_servers_fn=lambda *a: (True, ""),
            reset_dns_dhcp_fn=lambda *a: (True, ""),
            resolve_alias_fn=lambda g: None,
            ics_settle_seconds=0.0,
            ipv6_settle_seconds=0.0,
        )

    assert ok is True and warnings == []
    assert "DracHotspot_TestRule" in fw_calls
    assert ics_calls == [{"guid": uplink.id, "sharing_type": 0}]
    assert stopped_hs == [True]
    # Exact teardown order: DisableSharing -> ms_tcpip6 -> firewall/MTU -> Forwarding -> stop hotspot
    assert order.index("ics_disable") < order.index("ms_tcpip6")
    assert order.index("ms_tcpip6") < order.index("fw_cleanup")
    assert order.index("fw_cleanup") < order.index(f"fwd:{uplink.friendly_name}:IPv4")
    assert order.index(f"mtu:{hs.friendly_name}") < order.index("stop_hotspot")
    assert order.index(f"fwd:{uplink.friendly_name}:IPv4") < order.index("stop_hotspot")
    assert any(
        alias == uplink.friendly_name and fam == "IPv4" and kw.get("forwarding") == "Enabled"
        for alias, fam, kw in restored_calls
    )
    assert any(
        alias == hs.friendly_name and fam == "IPv4" and kw.get("nl_mtu") == 1500
        for alias, fam, kw in restored_calls
    )
    assert (hs.friendly_name, True) in v6_calls
    assert not snap_path.exists()

    # If rollback hits an error, state_snapshot.json MUST be kept for next recovery
    guard.capture_snapshot(
        uplink_guid=uplink.id,
        uplink_alias=uplink.friendly_name,
        query_interface_fn=lambda *a, **k: None,
        query_ipv6_binding_fn=lambda _alias: None,
        query_dns_config_fn=lambda *a, **k: None,  # never a real PowerShell query from a unit test
    )
    with patch("core.state_guard.flush_dns_cache"):
        ok_fail, warns_fail = guard.restore_snapshot(
            stop_hotspot_fn=lambda: (_ for _ in ()).throw(RuntimeError("stop failed")),
            ics_settle_seconds=0.0,
            ipv6_settle_seconds=0.0,
        )
    assert ok_fail is False and warns_fail
    assert snap_path.exists()


def test_routing_guard_apply_verify_and_drift_reapply() -> None:
    uplink = _make_uplink()
    vpn = _make_vpn()
    hs = _make_hotspot()

    live = {
        (uplink.friendly_name, "IPv4"): {"forwarding": "Enabled", "weak_host_send": "Enabled"},
        (uplink.friendly_name, "IPv6"): {"forwarding": "Enabled"},
        (vpn.friendly_name, "IPv4"): {"forwarding": "Disabled"},
        (hs.friendly_name, "IPv4"): {"forwarding": "Disabled"},
    }
    by_guid = {uplink.id: uplink.friendly_name, vpn.id: vpn.friendly_name, hs.id: hs.friendly_name}

    def query(guid, fam, interface_alias=None):
        return live.get((interface_alias or by_guid[guid], fam))

    def setter(alias, fam, forwarding=None, weak_host_send=None, **_kw):
        d = live[(alias, fam)]
        if forwarding:
            d["forwarding"] = forwarding
        if weak_host_send:
            d["weak_host_send"] = weak_host_send
        return True, ""

    rg = RoutingGuard(query_fn=query, set_fn=setter)
    ok, actions, err = rg.apply(uplink, vpn, hs, stage="test")
    # Uplink IPv6 Forwarding MUST NOT be flipped before ICS binds
    assert ok is True and err is None and len(actions) == 3
    assert live[(uplink.friendly_name, "IPv6")]["forwarding"] == "Enabled"
    assert rg.verify(uplink, vpn, hs) == (True, [])

    # Simulate Windows silently flipping uplink Forwarding back to Enabled
    live[(uplink.friendly_name, "IPv4")]["forwarding"] = "Enabled"
    healthy, drifted, _ = rg.reapply_if_drifted(uplink, vpn, hs)
    assert healthy is True and drifted is True
    assert live[(uplink.friendly_name, "IPv4")]["forwarding"] == "Disabled"
    assert live[(uplink.friendly_name, "IPv6")]["forwarding"] == "Enabled"


def test_traffic_fix_mtu_and_scoped_firewall_rules() -> None:
    assert compute_safe_hotspot_mtu(1420, 1280) == 1280
    assert compute_safe_hotspot_mtu(1200, 1280) == 1200
    assert compute_safe_hotspot_mtu(None, 1280) == 1280

    vpn = _make_vpn()
    hs = _make_hotspot()
    wan = _make_uplink()
    mgr = TrafficFixManager()

    with patch("core.traffic_fix.get_physical_wan_adapters", return_value=[wan]):
        names, cmds = mgr._build_rule_commands(
            vpn_adapter=vpn,
            hotspot_adapter=hs,
            block_quic=True,
            proxy_ports=(8888, 1080),
        )

    assert all(n.startswith("DracHotspot_") for n in names)
    joined = "\n".join(cmds)
    assert "-Profile Any" in joined
    assert "-IcmpType '3:4'" in joined
    assert "-LocalPort 67 -RemotePort 68" in joined
    assert "-RemotePort 853" in joined
    assert "DracHotspot_BlockQUIC_Hotspot_In" in names
    assert "DracHotspot_AllowProxy_TCP_In" in names
    assert "DracHotspot_BlockIPv6_Hotspot_Out" in names
    assert "@('::/1','8000::/1')" in joined


def test_firewall_rules_have_valid_win10_address_prefixes() -> None:
    import re

    vpn = _make_vpn()
    hs = _make_hotspot()
    wan = _make_uplink()
    mgr = TrafficFixManager()

    with patch("core.traffic_fix.get_physical_wan_adapters", return_value=[wan]):
        names, cmds = mgr._build_rule_commands(
            vpn_adapter=vpn,
            hotspot_adapter=hs,
            block_quic=True,
            proxy_ports=(8888, 1080),
        )

    assert len(names) == len(cmds)
    for name, cmd in zip(names, cmds):
        # Never use /0 catch-all prefixes rejected by Windows 10 MSFT_NetFirewallRule
        assert "::/0" not in cmd, f"{name} contains forbidden ::/0: {cmd}"
        assert "0.0.0.0/0" not in cmd, f"{name} contains forbidden 0.0.0.0/0: {cmd}"
        # Never chain multiple New-NetFirewallRule commands into one line
        assert cmd.count("New-NetFirewallRule") == 1, f"{name} chains commands: {cmd}"

        addr_vals = re.findall(r"-(?:Local|Remote)Address\s+(@\([^)]*\)|'[^']*'|\S+)", cmd)
        has_v4 = False
        has_v6 = False
        for raw in addr_vals:
            if raw.startswith("@("):
                items = re.findall(r"'([^']+)'", raw)
                assert len(items) >= 1, f"{name} empty prefix array: {raw}"
            else:
                # Never pass comma-separated prefixes inside a single quoted string
                if raw.startswith("'") and raw.endswith("'"):
                    inner = raw[1:-1]
                    assert "," not in inner, f"{name} uses single quoted comma-separated prefix: {raw}"
                    items = [inner]
                else:
                    assert "," not in raw, f"{name} uses unquoted comma-separated address prefix: {raw}"
                    items = [raw]
            for prefix in items:
                if ":" in prefix:
                    has_v6 = True
                elif re.match(r"^\d+\.\d+\.\d+\.\d+", prefix):
                    has_v4 = True
        assert not (has_v4 and has_v6), f"{name} mixes IPv4 and IPv6 prefixes: {cmd}"

    # Verify optional IPv6 rules degrade cleanly when IPv6 is absent from the hotspot (ONE batched PS call)
    cleaned: list[list[str]] = []

    with (
        patch(
            "core.traffic_fix.run_powershell_encoded",
            return_value=(0, "SKIPPED:DracHotspot_BlockIPv6_Hotspot_In,DracHotspot_BlockIPv6_Hotspot_Out", ""),
        ) as ps_enc,
        patch("core.traffic_fix.cleanup_orphan_rules", side_effect=lambda lst=None: cleaned.append(list(lst or []))),
    ):
        ok, err = mgr._apply_rules(names, cmds, ipv6_rules_optional=True, hotspot_adapter_name=hs.friendly_name)
    assert ok is True and err is None
    assert ps_enc.call_count == 1
    assert "DracHotspot_BlockIPv6_Hotspot_In" not in mgr.created_rules
    assert "DracHotspot_BlockIPv6_Hotspot_Out" not in mgr.created_rules
    assert "DracHotspot_AllowDHCP_In" in mgr.created_rules
    assert cleaned == []
    # The skipped optional rules surface as ONE plain warning (both 'SKIPPED:' and 'SKIPPED_ERROR=' markers)
    rule_warnings = mgr.pop_rule_warnings()
    assert len(rule_warnings) == 1 and "IPv6" in rule_warnings[0] and hs.friendly_name in rule_warnings[0]
    assert "DracHotspot_BlockIPv6_Hotspot_In" in rule_warnings[0]
    assert mgr.pop_rule_warnings() == []  # popped once, not repeated on the next enable()

    with patch(
        "core.traffic_fix.run_powershell_encoded",
        return_value=(
            0,
            "SKIPPED_ERROR=DracHotspot_BlockIPv6_Hotspot_In :: The parameter is incorrect.\n"
            "SKIPPED:DracHotspot_BlockIPv6_Hotspot_In",
            "",
        ),
    ):
        ok, err = mgr._apply_rules(names, cmds, ipv6_rules_optional=True, hotspot_adapter_name=hs.friendly_name)
    assert ok is True and err is None
    assert "DracHotspot_BlockIPv6_Hotspot_Out" in mgr.created_rules
    (detail,) = mgr.pop_rule_warnings()
    assert "The parameter is incorrect." in detail and "DracHotspot_BlockIPv6_Hotspot_In" in detail

    # Optional IPv6 rules stay mandatory when IPv6 is confirmed enabled on the hotspot
    strict_script = mgr._build_batched_rules_script(names, cmds, ipv6_rules_optional=False)
    assert "SKIPPED_ERROR" not in strict_script
    loose_script = mgr._build_batched_rules_script(names, cmds, ipv6_rules_optional=True)
    assert loose_script.count("SKIPPED_ERROR=") == 2  # exactly the two IPv6 block rules are optional
    assert "RULE_FAILED=" in loose_script and "RULE_ERROR=" in loose_script

    # A rejected optional IPv6 rule is reported with the real Windows reason (not a failure)
    with patch(
        "core.traffic_fix.run_powershell_encoded",
        return_value=(
            0,
            "SKIPPED_ERROR=DracHotspot_BlockIPv6_Hotspot_In :: The parameter is incorrect\n"
            "SKIPPED:DracHotspot_BlockIPv6_Hotspot_In,DracHotspot_BlockIPv6_Hotspot_Out",
            "",
        ),
    ):
        ok, err = mgr._apply_rules(names, cmds, ipv6_rules_optional=True, hotspot_adapter_name=hs.friendly_name)
    assert ok is True and err is None
    warnings = mgr.pop_rule_warnings()
    assert len(warnings) == 1 and "The parameter is incorrect" in warnings[0] and hs.friendly_name in warnings[0]
    assert mgr.pop_rule_warnings() == []  # consumed once

    # Required rule failure: stdout markers name the exact rule + concise reason, then cleanup
    with (
        patch(
            "core.traffic_fix.run_powershell_encoded",
            return_value=(1, "RULE_FAILED=DracHotspot_AllowDNS_TCP_In\nRULE_ERROR=Access denied", ""),
        ),
        patch("core.traffic_fix.cleanup_orphan_rules", side_effect=lambda lst=None: cleaned.append(list(lst or []))),
    ):
        ok, err = mgr._apply_rules(names, cmds, ipv6_rules_optional=True, hotspot_adapter_name=hs.friendly_name)
    assert ok is False and err is not None and "DracHotspot_AllowDNS_TCP_In" in err
    assert "Access denied" in err and "$ruleName" not in err
    assert len(cleaned) == 1

    # Without stdout markers, the CLIXML stderr is decoded and only a real rule name is accepted
    clixml = (
        '#< CLIXML\r\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/2003/10/Serialization/">'
        '<S S="Error">try {</S><S S="Error">  $ruleName = \'DracHotspot_AllowDNS_TCP_In\'</S>'
        "<S S=\"Error\">  New-NetFirewallRule -Name 'DracHotspot_AllowDNS_TCP_In'</S>"
        '<S S="Error">} : RULE=DracHotspot_AllowDNS_TCP_In :: The parameter is incorrect</S>'
        '<S S="Error">    + CategoryInfo          : InvalidArgument: (:) [New-NetFirewallRule], ParameterBindingException</S>'
        '<S S="Error">    + FullyQualifiedErrorId : ParameterBindingArgumentOutOfRangeError,New-NetFirewallRule</S></Objs>'
    )
    with (
        patch("core.traffic_fix.run_powershell_encoded", return_value=(1, "", clixml)),
        patch("core.traffic_fix.cleanup_orphan_rules"),
    ):
        ok, err = mgr._apply_rules(names, cmds, ipv6_rules_optional=True, hotspot_adapter_name=hs.friendly_name)
    assert ok is False and err is not None
    assert "'DracHotspot_AllowDNS_TCP_In'" in err and "The parameter is incorrect" in err
    assert "<S " not in err and "CategoryInfo" not in err and "$ruleName" not in err


def test_ipv6_rules_are_optional_when_ms_tcpip6_state_is_unknown() -> None:
    # ms_tcpip6 state unknown (None) must no longer make the IPv6 block rules mandatory
    vpn = _make_vpn()
    hs = _make_hotspot()
    mgr = TrafficFixManager()
    seen: dict[str, bool] = {}

    def fake_apply(_names, _cmds, *, ipv6_rules_optional, hotspot_adapter_name):
        seen["optional"] = ipv6_rules_optional
        return True, None

    with (
        patch("core.traffic_fix.get_net_ip_interface_state", return_value=None),
        patch("core.traffic_fix.get_ipv6_binding_enabled", return_value=None),
        patch("core.traffic_fix.set_ipv6_binding_enabled") as set_v6,
        patch("core.traffic_fix.get_physical_wan_adapters", return_value=[]),
        patch("core.traffic_fix.cleanup_orphan_rules"),
        patch("core.traffic_fix.check_port_53_owner", return_value={"shared_access_owns_53": True, "udp_bind_free": False}),
        patch("core.traffic_fix.get_dns_servers_for_interface", return_value=["1.1.1.1"]),
        patch.object(mgr, "_apply_rules", side_effect=fake_apply),
    ):
        ok, err = mgr.enable(vpn, hs, target_mtu=0)
    assert ok is True and err is None
    assert seen["optional"] is True
    set_v6.assert_not_called()  # unknown state -> never toggle the binding blindly


def test_get_ipv6_binding_enabled_uses_netsh_table_then_literal_powershell() -> None:
    from core import win_net

    table = (
        "Idx  Met MTU   State        Name\n"
        "---  --- ----  -----------  --------------------------\n"
        "  5    5 1500  connected    Wi-Fi\n"
        " 15    5 1500  connected    Local Area Connection* 12\n"
        " 18   50 1500  disconnected Radmin VPN\n"
    )

    # 1. Listed in the IPv6 interface table -> bound (literal match, '*' is not a wildcard)
    with patch.object(win_net, "run_netsh", return_value=(0, table, "")) as netsh_mock:
        assert win_net.get_ipv6_binding_enabled("Local Area Connection* 12") is True
    assert netsh_mock.call_count == 1

    # 2. Adapter exists (IPv4 table) but is missing from the IPv6 table -> not bound
    with (
        patch.object(win_net, "run_netsh", return_value=(0, table, "")),
        patch.object(win_net, "adapter_exists", return_value=True),
        patch.object(win_net, "run_ps_json") as ps_json,
    ):
        assert win_net.get_ipv6_binding_enabled("Radmin VPN") is False
    ps_json.assert_not_called()

    # 3. Similar-but-different names must not match ('* 1' is not '* 12')
    with (
        patch.object(win_net, "run_netsh", return_value=(0, table, "")),
        patch.object(win_net, "adapter_exists", return_value=False),
        patch.object(win_net, "run_ps_json", return_value=(False, None, "")),
    ):
        assert win_net.get_ipv6_binding_enabled("Local Area Connection* 1") is None

    # 4. netsh failed -> the literal -Name * | Where-Object PowerShell fallback decides
    fallback_script = ""

    def fake_ps_json(script, **_kw):
        nonlocal fallback_script
        fallback_script = script
        return True, False, ""

    with patch.object(win_net, "run_netsh", return_value=(1, "", "error")), patch.object(
        win_net, "run_ps_json", side_effect=fake_ps_json
    ):
        assert win_net.get_ipv6_binding_enabled("Local Area Connection* 12") is False
    # Wildcard-prone alias is never passed to -Name; it is compared literally instead
    assert "-Name * -ComponentID ms_tcpip6" in fallback_script
    assert "-Name 'Local Area Connection* 12'" not in fallback_script
    assert "-eq 'Local Area Connection* 12'" in fallback_script

    with patch.object(win_net, "run_netsh", return_value=(1, "", "error")), patch.object(
        win_net, "run_ps_json", return_value=(False, None, "")
    ):
        assert win_net.get_ipv6_binding_enabled("Local Area Connection* 12") is None
    assert win_net.get_ipv6_binding_enabled("") is None


def test_ics_adopts_windows_native_pairing_without_any_com_write() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()
    ics = ICSManager(native_wait_seconds=0.0)

    # GUID with no braces and lowercase still matches (GUID matching, never display names)
    hs_props = SimpleNamespace(Guid=hs.id.strip("{}").lower(), Name="LocalizedName", DeviceName="Other", Status=2)
    assert ICSManager._match_connection([("hs", hs_props, MagicMock())], hs, is_hotspot=True)[1] is hs_props

    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch.object(ics, "wait_for_windows_pairing", return_value=True) as wait_mock,
        patch.object(ics, "_bind_once") as bind_mock,
        patch.object(ics, "_bind_via_powershell_com") as ps_mock,
        patch.object(ics, "reconcile_homenet_ics_flags") as wmi_mock,
    ):
        ok, err = ics.enable_ics(vpn, hs)

    assert ok is True and err is None
    assert ics.last_bind_engine == "windows_native"
    assert wait_mock.call_count == 1
    bind_mock.assert_not_called()
    ps_mock.assert_not_called()
    wmi_mock.assert_not_called()
    assert [guid_key(g) for g in ics._bound_guids] == [guid_key(vpn.id), guid_key(hs.id)]
    assert ics.last_hresult is None and ics.last_failed_stage is None
    assert [(a["engine"], a["ok"]) for a in ics.last_attempts] == [("windows_native", True)]


def test_ics_wait_for_windows_pairing_polls_until_windows_finishes() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()
    ics = ICSManager(native_wait_seconds=0.0)
    # Windows pairs ICS itself a moment after Mobile Hotspot starts: first check misses, second sees it
    with (
        patch.object(ics, "verify_sharing_pair", side_effect=[(False, "not yet"), (True, "ok")]) as verify,
        patch("core.ics_manager.time.sleep") as sleep_mock,
    ):
        assert ics.wait_for_windows_pairing(vpn, hs, timeout=4.0, poll_interval=0.4) is True
    assert verify.call_count == 2
    sleep_mock.assert_called_once_with(0.4)
    assert [guid_key(g) for g in ics._bound_guids] == [guid_key(vpn.id), guid_key(hs.id)]

    # Timeout -> False after polling until the deadline (never spins past it)
    ics2 = ICSManager()
    clock = {"t": 0.0}

    def fake_monotonic() -> float:
        clock["t"] += 1.0
        return clock["t"]

    with (
        patch.object(ics2, "verify_sharing_pair", return_value=(False, "absent")) as verify2,
        patch("core.ics_manager.time.sleep") as sleep2,
        patch("core.ics_manager.time.monotonic", side_effect=fake_monotonic),
    ):
        assert ics2.wait_for_windows_pairing(vpn, hs, timeout=4.0, poll_interval=0.4) is False
    # monotonic: deadline + one check per round -> rounds at t=2,3,4 poll, round t=5 hits the deadline
    assert verify2.call_count == 4 and sleep2.call_count == 3
    assert ics2._bound_guids == []


def test_ics_ladder_repairs_homenet_flags_once_then_retries_com() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()
    ics = ICSManager(native_wait_seconds=0.0)
    calls: list[tuple] = []

    def fake_bind(_v, _h, attempt: int, order: str):
        calls.append(("com", attempt, order))
        if attempt == 1:
            return False, HRESULT_ICS_FAILED_0x80040201, "Windows ICS rejected the sharing binding (0x80040201).", "enable_public"
        return True, None, None, "ok"

    def fake_reconcile(repair=True):
        calls.append(("homenet", repair))
        return {"flagged": 1, "stale": [{"guid": "x"}], "repaired": 1, "remaining_stale": 0, "error": None}

    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch("core.ics_manager.time.sleep"),
        patch.object(ics, "wait_for_windows_pairing", return_value=False) as wait_mock,
        patch.object(ics, "_bind_once", side_effect=fake_bind),
        patch.object(ics, "_bind_via_powershell_com") as ps_mock,
        patch.object(ics, "reconcile_homenet_ics_flags", side_effect=fake_reconcile),
    ):
        ok, err = ics.enable_ics(vpn, hs)

    assert ok is True and err is None
    assert ics.last_bind_engine == "com_after_wmi_repair"
    assert calls == [("com", 1, "public_first"), ("homenet", True), ("com", 2, "public_first")]
    assert wait_mock.call_count == 2  # once before COM, once right after the rejection
    ps_mock.assert_not_called()
    assert ics.last_hresult is None and ics.last_failed_stage is None and ics.last_failed_engine is None
    assert [a["engine"] for a in ics.last_attempts] == [
        "windows_native", "com", "windows_native", "com_after_wmi_repair",
    ]
    assert [a["ok"] for a in ics.last_attempts] == [False, False, False, True]
    assert ics.last_attempts[1]["hresult_hex"] == "0x80040201"
    assert ics.last_attempts[1]["stage"] == "enable_public"


def test_ics_ladder_ends_after_one_other_bitness_attempt_with_exact_hresult() -> None:
    import struct

    vpn = _make_vpn()
    hs = _make_hotspot()
    other_bits = 64 if struct.calcsize("P") == 4 else 32
    ics = ICSManager(native_wait_seconds=0.0)
    calls: list[tuple] = []
    busy_msg = "Windows ICS is busy applying another network change (0x800700AA)."

    def fake_bind(_v, _h, attempt: int, order: str):
        calls.append(("com", attempt))
        return False, HRESULT_ERROR_BUSY_0x800700AA, busy_msg, "enable_private"

    def fake_ps(_v, _h, attempt: int, order: str, bitness=None):
        calls.append(("ps", attempt, order, bitness))
        return False, HRESULT_ERROR_BUSY_0x800700AA, busy_msg, "enable_private"

    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch("core.ics_manager.time.sleep"),
        patch.object(ics, "wait_for_windows_pairing", return_value=False),
        patch.object(ics, "_bind_once", side_effect=fake_bind) as bind_mock,
        patch.object(ics, "_bind_via_powershell_com", side_effect=fake_ps) as ps_mock,
        patch.object(ics, "reconcile_homenet_ics_flags", return_value={"stale": [], "repaired": 0}) as wmi_mock,
        patch.object(ics, "snapshot_connections", return_value=[]) as snap_mock,
        patch("core.ics_manager.get_powershell_path", return_value=r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"),
    ):
        ok, err = ics.enable_ics(vpn, hs)

    assert ok is False and err is not None
    # Bounded ladder: 2 in-proc COM binds, 2 HomeNet checks, exactly ONE other-bitness attempt, then stop
    assert calls == [("com", 1), ("com", 2), ("ps", 3, "public_first", other_bits)]
    assert bind_mock.call_count == 2 and ps_mock.call_count == 1 and wmi_mock.call_count == 2
    assert ics.last_hresult == HRESULT_ERROR_BUSY_0x800700AA
    assert ics.last_failed_stage == "enable_private"
    assert ics.last_failed_engine == f"powershell_com_{other_bits}"
    assert ics.last_bind_engine is None
    assert "0x800700AA" in err
    assert f"[stage=enable_private, engine=powershell_com_{other_bits}, hresult=0x800700AA]" in err
    assert "Proxy Mode" not in err and "uia" not in err.lower()
    assert ics._bound_guids == []
    snap_mock.assert_called_once_with("failed_bind")  # adapter snapshot logged next to the exact error
    assert [a["engine"] for a in ics.last_attempts] == [
        "windows_native", "com", "windows_native", "com_after_wmi_repair", f"powershell_com_{other_bits}",
    ]
    assert ics.last_attempts[-1]["hresult_hex"] == "0x800700AA"

    # Same rejection when the other-bitness PowerShell is not installed: reported, never improvised
    ics2 = ICSManager(native_wait_seconds=0.0)
    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch("core.ics_manager.time.sleep"),
        patch.object(ics2, "wait_for_windows_pairing", return_value=False),
        patch.object(ics2, "_bind_once", side_effect=fake_bind),
        patch.object(ics2, "_bind_via_powershell_com") as ps2,
        patch.object(ics2, "reconcile_homenet_ics_flags", return_value={"stale": []}),
        patch.object(ics2, "snapshot_connections", return_value=[]),
        patch("core.ics_manager.get_powershell_path", return_value=None),
    ):
        ok2, err2 = ics2.enable_ics(vpn, hs)
    assert ok2 is False and "0x800700AA" in err2
    ps2.assert_not_called()
    assert ics2.last_attempts[-1]["stage"] == "unavailable"
    # The reported engine is the rung that really produced the HRESULT, not the skipped one
    assert ics2.last_failed_engine == "com_after_wmi_repair"
    assert "[stage=enable_private, engine=com_after_wmi_repair, hresult=0x800700AA]" in err2


def test_ics_non_retryable_rejection_skips_in_process_retry_but_tries_other_bitness_once() -> None:
    import struct

    vpn = _make_vpn()
    hs = _make_hotspot()
    other_bits = 64 if struct.calcsize("P") == 4 else 32
    ics = ICSManager(native_wait_seconds=0.0)
    calls: list[tuple] = []
    access_denied = -2147024891  # 0x80070005

    def fake_bind(_v, _h, attempt: int, order: str):
        calls.append(("com", attempt))
        return False, access_denied, "Windows Internet Connection Sharing failed (0x80070005).", "create_hnetshare"

    def fake_ps(_v, _h, attempt: int, order: str, bitness=None):
        calls.append(("ps", attempt, bitness))
        return True, None, None, "bound"

    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch("core.ics_manager.time.sleep"),
        patch.object(ics, "wait_for_windows_pairing", return_value=False) as wait_mock,
        patch.object(ics, "_bind_once", side_effect=fake_bind),
        patch.object(ics, "_bind_via_powershell_com", side_effect=fake_ps),
        patch.object(ics, "reconcile_homenet_ics_flags", return_value={"stale": []}) as wmi_mock,
        patch("core.ics_manager.get_powershell_path", return_value=r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"),
    ):
        ok, err = ics.enable_ics(vpn, hs)

    assert ok is True and err is None
    assert calls == [("com", 1), ("ps", 3, other_bits)]
    assert wait_mock.call_count == 1  # no second wait for a non-retryable rejection
    assert wmi_mock.call_count == 1  # only the consistency check before the last rung
    assert ics.last_bind_engine == f"powershell_com_{other_bits}"
    assert [a["engine"] for a in ics.last_attempts] == ["windows_native", "com", f"powershell_com_{other_bits}"]


def test_ics_adapter_missing_in_hnetshare_stops_without_further_attempts() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()
    ics = ICSManager(native_wait_seconds=0.0)
    not_found = f"VPN adapter '{vpn.friendly_name}' was not found in Windows ICS."

    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch.object(ics, "wait_for_windows_pairing", return_value=False),
        patch.object(
            ics, "_bind_once", return_value=(False, None, not_found, "resolve_public")
        ) as bind_mock,
        patch.object(ics, "_bind_via_powershell_com") as ps_mock,
        patch.object(ics, "reconcile_homenet_ics_flags") as wmi_mock,
        patch.object(ics, "snapshot_connections", return_value=[]),
    ):
        ok, err = ics.enable_ics(vpn, hs)

    assert ok is False
    assert err == f"{not_found} [stage=resolve_public, engine=com, hresult=no-hresult]"
    assert bind_mock.call_count == 1
    ps_mock.assert_not_called()
    wmi_mock.assert_not_called()
    assert ics.last_hresult is None
    assert ics.last_failed_stage == "resolve_public" and ics.last_failed_engine == "com"


def test_ics_bind_found_already_in_place_is_not_claimed_as_a_com_write() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()
    ics = ICSManager(native_wait_seconds=0.0)
    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch.object(ics, "wait_for_windows_pairing", return_value=False),
        patch.object(ics, "_bind_once", return_value=(True, None, None, "already_bound")),
    ):
        ok, err = ics.enable_ics(vpn, hs)
    assert ok is True and err is None
    assert ics.last_bind_engine == "windows_native"  # nothing was written by Drac


def test_ics_service_check_failure_stops_before_any_bind_attempt() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()
    ics = ICSManager(native_wait_seconds=0.0)
    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(False, [], "SharedAccess could not start.")),
        patch.object(ics, "wait_for_windows_pairing", return_value=False) as wait_mock,
        patch.object(ics, "_bind_once") as bind_mock,
    ):
        ok, err = ics.enable_ics(vpn, hs)
    assert ok is False and "SharedAccess could not start." in err and "stage=service_check" in err
    wait_mock.assert_not_called()
    bind_mock.assert_not_called()
    assert ics.last_attempts == [] and ics.last_hresult is None


class _FakeHomenetEntry:
    """Minimal SWbemObject stand-in for one HNet_ConnectionProperties row.

    A template object is the persisted WMI row; fresh() hands out the object one ExecQuery scan
    sees (Windows returns new objects per query). Properties_.Item reads the live cached flags and a
    successful Put_ writes them back to the row, like pywin32.
    """

    def __init__(
        self,
        ref: str,
        pub: bool,
        priv: bool,
        fail_put: bool = False,
        _store: "_FakeHomenetEntry | None" = None,
    ) -> None:
        self.ref, self.pub, self.priv = ref, pub, priv
        self.fail_put = fail_put
        if _store is None:
            self.store = self
            self.puts: list[int] = []
        else:
            self.store = _store
            self.puts = _store.puts
        self.Properties_ = SimpleNamespace(Item=self._item)
        self.Put_ = self._put

    def fresh(self) -> "_FakeHomenetEntry":
        return _FakeHomenetEntry(self.ref, self.pub, self.priv, fail_put=self.fail_put, _store=self.store)

    # Like pywin32: assigning obj.IsIcsPublic changes the cached value that Properties_.Item returns
    @property
    def IsIcsPublic(self) -> bool:
        return self.pub

    @IsIcsPublic.setter
    def IsIcsPublic(self, value: bool) -> None:
        self.pub = bool(value)

    @property
    def IsIcsPrivate(self) -> bool:
        return self.priv

    @IsIcsPrivate.setter
    def IsIcsPrivate(self, value: bool) -> None:
        self.priv = bool(value)

    def _item(self, name: str) -> SimpleNamespace:
        return SimpleNamespace(
            Value={"Connection": self.ref, "IsIcsPublic": self.pub, "IsIcsPrivate": self.priv}[name]
        )

    def _put(self, flag: int) -> None:
        if self.fail_put:
            raise pywintypes.com_error(-2147352567, "Exception occurred.", (0, None, None, None, 0, -2147024891), None)
        self.store.puts.append(flag)
        self.store.pub, self.store.priv = self.pub, self.priv


def _fake_homenet_entry(ref: str, pub: bool, priv: bool, fail_put: bool = False) -> _FakeHomenetEntry:
    return _FakeHomenetEntry(ref, pub, priv, fail_put=fail_put)


def test_ics_reconcile_homenet_flags_repairs_only_stale_entries() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()

    # Windows ICS (HNetCfg) really shares VPN (Public) -> hotspot (Private)
    vp = SimpleNamespace(Guid=vpn.id, Name="TunnelA", DeviceName="WireGuard Tunnel", Status=2)
    hp = SimpleNamespace(Guid=hs.id, Name="HotspotVirt", DeviceName="Microsoft Wi-Fi Direct Virtual Adapter #2", Status=2)
    vc = SimpleNamespace(SharingEnabled=True, SharingConnectionType=ICSSHARINGTYPE_PUBLIC)
    hc = SimpleNamespace(SharingEnabled=True, SharingConnectionType=ICSSHARINGTYPE_PRIVATE)
    mgr = MagicMock(EnumEveryConnection=["vpn", "hs"])
    mgr.NetConnectionProps.side_effect = lambda c: {"vpn": vp, "hs": hp}[c]
    mgr.INetSharingConfigurationForINetConnection.side_effect = lambda c: {"vpn": vc, "hs": hc}[c]

    def _ref(guid: str) -> str:
        return f'HNet_Connection.Guid="{guid}"'

    consistent_vpn = _fake_homenet_entry(_ref(vpn.id), True, False)
    consistent_hs = _fake_homenet_entry(_ref(hs.id.strip("{}").lower()), False, True)
    orphan_all_flags = _fake_homenet_entry(_ref("{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}"), True, True)
    phantom_private = _fake_homenet_entry(_ref("{EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE}"), False, True)
    put_fails = _fake_homenet_entry(_ref("{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}"), True, False, fail_put=True)
    entries = [consistent_vpn, consistent_hs, orphan_all_flags, phantom_private, put_fails]

    flagged = MagicMock()
    flagged.Count = len(entries)
    flagged.__iter__.side_effect = lambda: iter([e.fresh() for e in entries])  # new objects per query
    service = MagicMock()
    service.ExecQuery.return_value = flagged
    locator = MagicMock()
    locator.ConnectServer.return_value = service

    ics = ICSManager()
    with (
        patch("core.ics_manager.win32com.client.Dispatch", return_value=locator),
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=mgr),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
    ):
        # Read-only pass: reports the disagreement, writes nothing
        report = ics.reconcile_homenet_ics_flags(repair=False)
        assert all(e.puts == [] for e in entries)
        assert len(report["stale"]) == 3 and report["repaired"] == 0 and report["repair"] is False

        # Repair pass: only provably stale flags are written back (UpdateOnly), never the consistent ones
        report = ics.reconcile_homenet_ics_flags(repair=True)

    locator.ConnectServer.assert_called_with(".", "root\\Microsoft\\HomeNet")
    service.ExecQuery.assert_called_with(
        "SELECT * FROM HNet_ConnectionProperties WHERE IsIcsPublic=True OR IsIcsPrivate=True"
    )
    assert consistent_vpn.puts == [] and consistent_hs.puts == []
    assert orphan_all_flags.puts == [1] and orphan_all_flags.pub is False and orphan_all_flags.priv is False
    assert phantom_private.puts == [1] and phantom_private.priv is False and phantom_private.pub is False
    assert put_fails.puts == [] and put_fails.pub is True  # denied Put_ persisted nothing
    assert report["flagged"] == 5 and report["repaired"] == 2
    assert report["remaining_stale"] == 1  # re-queried: only the one whose Put_ was denied
    by_guid = {e["guid"]: e for e in report["stale"]}
    assert by_guid[guid_key("{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}")]["repaired"] is True
    assert by_guid[guid_key("{EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE}")]["repaired"] is True
    assert all(e["error"] is None for g, e in by_guid.items() if e["repaired"])
    denied = by_guid[guid_key("{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}")]
    assert denied["repaired"] is False and "0x80070005" in denied["error"]
    assert report["live_public"] == [guid_key(vpn.id)] and report["live_private"] == [guid_key(hs.id)]
    assert ics.last_homenet_report["repaired"] == 2

    # WMI itself unreachable: captured in the report, never raised
    locator.ConnectServer.side_effect = pywintypes.com_error(-2147352567, "Exception occurred.", (0, None, None, None, 0, -2147024891), None)
    with (
        patch("core.ics_manager.win32com.client.Dispatch", return_value=locator),
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=mgr),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
    ):
        failed = ics.reconcile_homenet_ics_flags(repair=True)
    assert failed["stale"] == [] and "0x80070005" in failed["error"]
    assert failed["live_public"] == [guid_key(vpn.id)]  # what could be read is kept even then

    # Non-elevated diagnostics: Windows ICS refuses its roles, WMI is readable -> the flags are only
    # listed (nothing is called stale, nothing is written even with repair=True)
    mgr.NetConnectionProps.side_effect = pywintypes.com_error(
        -2147352567, "Exception occurred.", (0, None, None, None, 0, -2147024891), None
    )
    locator.ConnectServer.side_effect = None
    puts_before = [len(e.puts) for e in entries]
    with (
        patch("core.ics_manager.win32com.client.Dispatch", return_value=locator),
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=mgr),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
    ):
        listed = ics.reconcile_homenet_ics_flags(repair=True)
    assert listed["error"] is None and "0x80070005" in listed["live_error"]
    assert listed["live_public"] is None and listed["live_private"] is None
    assert listed["flagged"] == 5 and len(listed["flagged_entries"]) == 5 and listed["stale"] == []
    assert listed["repaired"] == 0 and [len(e.puts) for e in entries] == puts_before
    assert {e["guid"] for e in listed["flagged_entries"]} == {
        guid_key(vpn.id), guid_key(hs.id),
        guid_key("{DDDDDDDD-DDDD-DDDD-DDDD-DDDDDDDDDDDD}"),
        guid_key("{EEEEEEEE-EEEE-EEEE-EEEE-EEEEEEEEEEEE}"),
        guid_key("{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}"),
    }


def test_disable_ics_only_undoes_the_session_pair_and_restores_prior_bindings() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()
    uplink = _make_uplink()
    other_guid = "{AAAAAAAA-2222-2222-2222-222222222222}"

    def _cfg(enabled: bool, stype: int) -> SimpleNamespace:
        return SimpleNamespace(
            SharingEnabled=enabled, SharingConnectionType=stype,
            DisableSharing=MagicMock(), EnableSharing=MagicMock(),
        )

    vp = SimpleNamespace(Guid=vpn.id, Name="TunnelA", DeviceName="WireGuard Tunnel", Status=2)
    hp = SimpleNamespace(Guid=hs.id, Name="HotspotVirt", DeviceName="Microsoft Wi-Fi Direct Virtual Adapter #2", Status=2)
    op = SimpleNamespace(Guid=other_guid, Name="Local Area Connection* 10", DeviceName="Microsoft Wi-Fi Direct Virtual Adapter #3", Status=2)
    up = SimpleNamespace(Guid=uplink.id, Name="UplinkNIC", DeviceName="Wireless Adapter", Status=2)
    vc, hc, oc, uc = _cfg(True, 0), _cfg(True, 1), _cfg(True, 1), _cfg(False, 0)
    mgr = MagicMock(EnumEveryConnection=["vpn", "hs", "other", "up"])
    mgr.NetConnectionProps.side_effect = lambda c: {"vpn": vp, "hs": hp, "other": op, "up": up}[c]
    mgr.INetSharingConfigurationForINetConnection.side_effect = lambda c: {"vpn": vc, "hs": hc, "other": oc, "up": uc}[c]

    prior_uplink = {"guid": uplink.id, "name": "UplinkNIC", "device_name": "Wireless Adapter", "sharing_type": 0}
    ics = ICSManager()
    ics._remember_session_pair(vpn.id, hs.id)
    ics._previous_sharing.append(dict(prior_uplink))
    with (
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=mgr),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
        patch("core.ics_manager.time.sleep"),
    ):
        assert ics.disable_ics([prior_uplink]) is True

    vc.DisableSharing.assert_called_once()
    hc.DisableSharing.assert_called_once()
    oc.DisableSharing.assert_not_called()  # another Wi-Fi Direct virtual adapter: not ours, untouched
    uc.EnableSharing.assert_called_once_with(ICSSHARINGTYPE_PUBLIC)  # pre-start binding restored
    hc.EnableSharing.assert_not_called()  # the session hotspot adapter is never re-shared
    assert ics._bound_guids == [] and ics._previous_sharing == [] and ics._hotspot_guid == ""

    # A binding that already existed before Start is kept, everything else is left alone
    vp2 = SimpleNamespace(Guid=vpn.id, Name="TunnelA", DeviceName="WireGuard Tunnel", Status=2)
    hp2 = SimpleNamespace(Guid=hs.id, Name="HotspotVirt", DeviceName="Microsoft Wi-Fi Direct Virtual Adapter #2", Status=2)
    op2 = SimpleNamespace(Guid=other_guid, Name="Local Area Connection* 10", DeviceName="Microsoft Wi-Fi Direct Virtual Adapter #3", Status=2)
    vc2, hc2, oc2 = _cfg(True, 0), _cfg(True, 1), _cfg(True, 1)
    mgr2 = MagicMock(EnumEveryConnection=["vpn", "hs", "other"])
    mgr2.NetConnectionProps.side_effect = lambda c: {"vpn": vp2, "hs": hp2, "other": op2}[c]
    mgr2.INetSharingConfigurationForINetConnection.side_effect = lambda c: {"vpn": vc2, "hs": hc2, "other": oc2}[c]
    ics2 = ICSManager()
    ics2._remember_session_pair(vpn.id, hs.id)
    with (
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=mgr2),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
        patch("core.ics_manager.time.sleep"),
    ):
        assert ics2.disable_ics([{"guid": vpn.id, "sharing_type": 0}]) is True
    vc2.DisableSharing.assert_not_called()  # VPN was already Public before Drac started
    hc2.DisableSharing.assert_called_once()  # Drac's hotspot side always goes
    oc2.DisableSharing.assert_not_called()

    # No session pair and no snapshot (fresh process): nothing is disabled at all (no disable-all)
    vc3, hc3, oc3, uc3 = _cfg(True, 0), _cfg(True, 1), _cfg(True, 1), _cfg(False, 0)
    mgr3 = MagicMock(EnumEveryConnection=["vpn", "hs", "other", "up"])
    mgr3.NetConnectionProps.side_effect = lambda c: {"vpn": vp, "hs": hp, "other": op, "up": up}[c]
    mgr3.INetSharingConfigurationForINetConnection.side_effect = lambda c: {"vpn": vc3, "hs": hc3, "other": oc3, "up": uc3}[c]
    ics3 = ICSManager()
    with (
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=mgr3),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
        patch("core.ics_manager.time.sleep"),
    ):
        assert ics3.disable_ics() is False
    assert all(c.DisableSharing.call_count == 0 and c.EnableSharing.call_count == 0 for c in (vc3, hc3, oc3, uc3))

    # Crashed-session recovery only has the snapshot: the recorded session GUIDs scope the teardown
    # and the recorded pre-start bindings (uplink Public) are restored
    ics4 = ICSManager()
    with (
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=mgr3),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
        patch("core.ics_manager.time.sleep"),
    ):
        assert ics4.disable_ics([prior_uplink], session_guids={"vpn": vpn.id, "hotspot": hs.id}) is True
    vc3.DisableSharing.assert_called_once()
    hc3.DisableSharing.assert_called_once()
    oc3.DisableSharing.assert_not_called()  # stale adapter from an older hotspot run: untouched
    uc3.DisableSharing.assert_not_called()
    uc3.EnableSharing.assert_called_once_with(ICSSHARINGTYPE_PUBLIC)
    hc3.EnableSharing.assert_not_called()

    # A hotspot that was already ON (Private, paired with the uplink) before Drac started: Drac only
    # moved the Public side to the VPN, and since that hotspot is left on at teardown its Private
    # side must stay shared while the uplink's Public side comes back
    vc5, hc5, uc5 = _cfg(True, 0), _cfg(True, 1), _cfg(False, 0)
    mgr5 = MagicMock(EnumEveryConnection=["vpn", "hs", "up"])
    mgr5.NetConnectionProps.side_effect = lambda c: {"vpn": vp, "hs": hp, "up": up}[c]
    mgr5.INetSharingConfigurationForINetConnection.side_effect = lambda c: {"vpn": vc5, "hs": hc5, "up": uc5}[c]
    ics5 = ICSManager()
    ics5._remember_session_pair(vpn.id, hs.id)
    with (
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=mgr5),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
        patch("core.ics_manager.time.sleep"),
    ):
        assert ics5.disable_ics(
            [{"guid": uplink.id, "sharing_type": 0}, {"guid": hs.id, "sharing_type": 1}]
        ) is True
    vc5.DisableSharing.assert_called_once()  # Drac's VPN Public side goes
    hc5.DisableSharing.assert_not_called()  # pre-existing hotspot Private side is kept
    uc5.EnableSharing.assert_called_once_with(ICSSHARINGTYPE_PUBLIC)


def test_ics_binding_is_dialog_free() -> None:
    # The adapter Properties -> Sharing dialog is never automated (rejected: UIPI-blocked and fragile)
    import importlib.util

    assert importlib.util.find_spec("core.ics_uia") is None
    source = Path(ics_manager.__file__).read_text(encoding="utf-8")
    assert "ics_uia" not in source and "bind_ics_via_uia" not in source and "uia" not in source.lower()
    assert not hasattr(ICSManager, "_bind_via_uia")
    # Manual Plan B (open Network Connections + detect the external binding) stays available
    assert hasattr(HotspotAPI, "open_network_connections_helper")
    assert hasattr(HotspotAPI, "_watch_external_ics_binding")


def test_ics_fresh_com_reinstantiation_on_retry_and_stale_sibling_exclusion() -> None:
    vpn = _make_vpn()
    hs_10 = NetworkAdapter(
        id="{AAAAAAAA-1010-1010-1010-101010101010}",
        friendly_name="Local Area Connection* 10",
        description="Microsoft Wi-Fi Direct Virtual Adapter #2",
        if_index=18,
        if_type=71,
        oper_status=1,
        is_vpn=False,
        is_hotspot_virtual=True,
    )
    hs_12 = NetworkAdapter(
        id="{A3DDE999-7E22-42DE-89C0-41AC079461DD}",
        friendly_name="Local Area Connection* 12",
        description="Microsoft Wi-Fi Direct Virtual Adapter #4",
        if_index=15,
        if_type=71,
        oper_status=1,
        is_vpn=False,
        is_hotspot_virtual=True,
    )

    # find_hotspot_virtual_adapter strictly prefers '* 12' holding 192.168.137.1 over idle '* 10'
    with (
        patch.object(adapter_detector, "list_up_adapters", return_value=[hs_10, hs_12]),
        patch.object(
            adapter_detector,
            "get_adapter_ipv4_addresses",
            side_effect=lambda name: ["192.168.137.1"] if name == "Local Area Connection* 12" else [],
        ),
    ):
        picked = adapter_detector.find_hotspot_virtual_adapter()
    assert picked is not None and picked.friendly_name == "Local Area Connection* 12"

    # _match_connection never selects disconnected '* 10' (Status=7) when GUID differs
    props_10 = SimpleNamespace(Guid=hs_10.id, Name=hs_10.friendly_name, DeviceName=hs_10.description, Status=7)
    props_12 = SimpleNamespace(Guid=hs_12.id, Name=hs_12.friendly_name, DeviceName=hs_12.description, Status=2)
    stale_hs = NetworkAdapter(
        id="{00000000-0000-0000-0000-000000000001}",
        friendly_name="Hotspot",
        description="Microsoft Wi-Fi Direct Virtual Adapter",
        if_index=99,
        if_type=71,
        oper_status=1,
        is_vpn=False,
        is_hotspot_virtual=True,
    )
    assert ICSManager._match_connection([("10", props_10, MagicMock())], stale_hs, is_hotspot=True) is None
    matched = ICSManager._match_connection([("10", props_10, MagicMock()), ("12", props_12, MagicMock())], stale_hs, is_hotspot=True)
    assert matched is not None and matched[1] is props_12

    # Both in-proc COM binds are rejected with 0x80040201: a fresh HNetCfg.HNetShare per attempt,
    # then exactly one attempt through the other-bitness Windows PowerShell COM succeeds.
    import struct

    m_fail = MagicMock(EnumEveryConnection=["vpn", "hs12"])
    vp = SimpleNamespace(Guid=vpn.id, Name=vpn.friendly_name, DeviceName=vpn.description, Status=2)
    hp = SimpleNamespace(Guid=hs_12.id, Name=hs_12.friendly_name, DeviceName=hs_12.description, Status=2)
    vc = MagicMock(SharingEnabled=False, SharingConnectionType=0)
    hc = MagicMock(SharingEnabled=False, SharingConnectionType=1)
    vc.EnableSharing.side_effect = pywintypes.com_error(-2147352567, "Exception", (0, None, None, None, 0, HRESULT_ICS_FAILED_0x80040201), None)
    m_fail.NetConnectionProps.side_effect = lambda c: {"vpn": vp, "hs12": hp}[c]
    m_fail.INetSharingConfigurationForINetConnection.side_effect = lambda c: {"vpn": vc, "hs12": hc}[c]
    other_bits = 64 if struct.calcsize("P") == 4 else 32

    ics = ICSManager(enum_poll_timeout=0.0, enum_poll_step=0.01, native_wait_seconds=0.0)
    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch("core.ics_manager.find_hotspot_virtual_adapter", return_value=hs_12),
        patch("core.ics_manager.time.sleep"),
        patch.object(ics, "wait_for_windows_pairing", return_value=False),
        patch.object(ics, "reconcile_homenet_ics_flags", return_value={"stale": [], "repaired": 0}) as wmi_mock,
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=m_fail) as dispatch_ex,
        patch(
            "core.ics_manager.get_powershell_path",
            return_value=r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
        ),
        patch("core.ics_manager.run_powershell_encoded", return_value=(0, '{"ok":true,"status":"bound","vpn_name":"TunnelA","hotspot_name":"Local Area Connection* 12"}', "")) as ps_mock,
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
    ):
        ok, err = ics.enable_ics(vpn, hs_12)

    assert ok is True and err is None
    assert dispatch_ex.call_count == 2  # one fresh HNetCfg.HNetShare per in-proc attempt
    assert wmi_mock.call_count == 2
    assert ps_mock.call_count == 1
    assert ps_mock.call_args.kwargs["sta"] is True
    assert ps_mock.call_args.kwargs["bitness"] == other_bits
    assert ics.last_bind_engine == f"powershell_com_{other_bits}"
    assert [guid_key(g) for g in ics._bound_guids] == [guid_key(vpn.id), guid_key(hs_12.id)]


def test_ics_skips_redundant_disable_when_already_private() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()

    vp = SimpleNamespace(Guid=vpn.id, Name=vpn.friendly_name, DeviceName=vpn.description, Status=2)
    hp = SimpleNamespace(Guid=hs.id, Name=hs.friendly_name, DeviceName=hs.description, Status=2)
    vc = MagicMock(SharingEnabled=False, SharingConnectionType=0)
    hc = MagicMock(SharingEnabled=True, SharingConnectionType=ICSSHARINGTYPE_PRIVATE)

    mgr = MagicMock(EnumEveryConnection=["vpn", "hs"])
    mgr.NetConnectionProps.side_effect = lambda c: {"vpn": vp, "hs": hp}[c]
    mgr.INetSharingConfigurationForINetConnection.side_effect = lambda c: {"vpn": vc, "hs": hc}[c]

    ics = ICSManager(enum_poll_timeout=0.0, enum_poll_step=0.01, native_wait_seconds=0.0)
    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch("core.ics_manager.find_hotspot_virtual_adapter", return_value=hs),
        patch("core.ics_manager.time.sleep"),
        patch("core.ics_manager.win32com.client.DispatchEx", return_value=mgr),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
    ):
        ok, err = ics.enable_ics(vpn, hs)

    assert ok is True and err is None
    hc.DisableSharing.assert_not_called()
    hc.EnableSharing.assert_not_called()
    vc.EnableSharing.assert_called_once_with(ICSSHARINGTYPE_PUBLIC)
    assert ics.last_bind_engine == "com"


def test_api_bridge_guarded_shared_access_recovery_and_proxy_removed_from_ui(tmp_path: Path) -> None:
    # Verify Proxy Mode removed from main UI and 0x80040201 message
    root = Path(__file__).resolve().parent.parent
    assert "Proxy Mode" not in (root / "GUI" / "index.html").read_text(encoding="utf-8")
    assert "Proxy Mode" not in (root / "GUI" / "app.js").read_text(encoding="utf-8")
    msg = ics_manager._format_ics_user_error(HRESULT_ICS_FAILED_0x80040201, "0x80040201")
    assert "Proxy Mode" not in msg

    api = HotspotAPI(
        config_manager=ConfigManager(tmp_path / "config.json"),
        state_guard=StateGuard(tmp_path / "snapshot.json"),
    )
    vpn = _make_vpn()
    uplink = _make_uplink()
    hs = _make_hotspot()
    events = []

    def fake_enable_ics(_v, _h):
        api._ics._last_hresult = HRESULT_ICS_FAILED_0x80040201
        api._ics._last_failed_stage = "enable_private"
        return False, msg

    from contextlib import ExitStack

    def _run_guarded_start():
        with ExitStack() as stack:
            for ctx in (
                patch("core.api_bridge.run_preflight", return_value=(True, None)),
                patch("core.api_bridge.run_preflight_report", return_value={"ok": True, "warnings": []}),
                patch("core.api_bridge.detect_adapters", return_value=(vpn, [vpn, uplink], None)),
                patch("core.api_bridge.find_physical_uplink_adapter", return_value=uplink),
                patch("core.api_bridge.get_dns_servers_for_interface", return_value=["1.1.1.1"]),
                patch("core.api_bridge.wait_for_hotspot_adapter", return_value=hs),
                patch("core.api_bridge.detect_third_party_vpn_services", return_value=[{"name": "WindscribeService"}]),
                patch("core.api_bridge.build_redacted_diagnostic_bundle", return_value={"failing_stage": "ics:enable_private"}),
                patch("core.api_bridge.cleanup_orphan_rules"),
                patch.object(api._state_guard, "capture_snapshot"),
                patch.object(api._state_guard, "update_snapshot_hotspot"),
                patch.object(api._hotspot, "get_status", return_value=("Off", 0)),
                patch.object(api._hotspot, "start", return_value=(True, None)),
                patch.object(api._hotspot, "stop", return_value=(True, None)),
                patch.object(api._routing_guard, "apply", return_value=(True, [], None)),
                patch.object(api._ics, "get_sharing_bindings", return_value=[]),
                patch.object(api._ics, "snapshot_connections", return_value=[]),
                patch.object(api._ics, "has_stale_sharing_state", return_value=False),
                patch.object(api._ics, "log_recent_event_log_errors", side_effect=lambda **k: (events.append("event_log"), [])[1]),
                patch.object(api._ics, "enable_ics", side_effect=fake_enable_ics),
                patch.object(api._ics, "disable_ics"),
                patch.object(api, "_run_recovery_cycle", side_effect=lambda **k: (events.append("recovery_cycle"), (False, hs, msg))[1]),
            ):
                stack.enter_context(ctx)
            return api.start_hotspot("Drac-VPN", "drac-secure-99", vpn.id, "auto")

    res = _run_guarded_start()

    assert res["ok"] is False
    # Default path skips slow 30s paired icssvc+SharedAccess reset (the dialog-free ladder already ran)
    assert events == ["event_log"]
    assert res["conflicting_services"] == ["WindscribeService"]

    # Opt-in _auto_paired_reset=True still invokes recovery_cycle
    events.clear()
    api._auto_paired_reset = True
    res2 = _run_guarded_start()
    assert res2["ok"] is False
    assert events == ["event_log", "recovery_cycle"]


def test_ics_fallback_lookup_by_devicename_with_lag_poll() -> None:
    vpn = _make_vpn()
    hs_stale = _make_hotspot()
    hs_stale.id = "{00000000-0000-0000-0000-000000000001}"

    vpn_props = SimpleNamespace(Guid=vpn.id, Name=vpn.friendly_name, DeviceName=vpn.description, Status=2)
    vpn_cfg = MagicMock(SharingEnabled=False)
    hs_old_props = SimpleNamespace(Guid="{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}", Name="Old", DeviceName="Microsoft Wi-Fi Direct Virtual Adapter", Status=7)
    hs_old_cfg = MagicMock(SharingEnabled=False)
    hs_new_props = SimpleNamespace(Guid="{CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC}", Name="HotspotVirt", DeviceName="Microsoft Wi-Fi Direct Virtual Adapter #2", Status=2)
    hs_new_cfg = MagicMock(SharingEnabled=False)

    mgr_lag = MagicMock(EnumEveryConnection=["vpn"])
    mgr_lag.NetConnectionProps.side_effect = lambda c: vpn_props
    mgr_lag.INetSharingConfigurationForINetConnection.side_effect = lambda c: vpn_cfg

    mgr_ok = MagicMock(EnumEveryConnection=["vpn", "old", "new"])
    mgr_ok.NetConnectionProps.side_effect = lambda c: {"vpn": vpn_props, "old": hs_old_props, "new": hs_new_props}[c]
    mgr_ok.INetSharingConfigurationForINetConnection.side_effect = lambda c: {"vpn": vpn_cfg, "old": hs_old_cfg, "new": hs_new_cfg}[c]

    ics = ICSManager(enum_poll_timeout=1.0, enum_poll_step=0.05, native_wait_seconds=0.0)
    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch("core.ics_manager.find_hotspot_virtual_adapter", return_value=None),
        patch("core.ics_manager.time.sleep"),
        # Windows has not paired anything by itself (so the COM bind is the path under test)
        patch.object(ics, "wait_for_windows_pairing", return_value=False),
        patch("core.ics_manager.win32com.client.DispatchEx", side_effect=[mgr_lag, mgr_ok]),
        patch.object(ics_manager._sta_executor, "run", side_effect=lambda fn: fn()),
    ):
        ok, err = ics.enable_ics(vpn, hs_stale)

    assert ok is True and err is None
    hs_new_cfg.EnableSharing.assert_called_once_with(ICSSHARINGTYPE_PRIVATE)
    vpn_cfg.EnableSharing.assert_called_once_with(ICSSHARINGTYPE_PUBLIC)
    hs_old_cfg.EnableSharing.assert_not_called()
    assert ics.last_bind_engine == "com"


def test_watchdog_ics_rebind_uses_a_short_native_wait() -> None:
    vpn = _make_vpn()
    uplink = _make_uplink()
    hs = _make_hotspot()
    ics = MagicMock(spec=ICSManager)
    ics.verify_sharing_pair.return_value = (False, "ICS sharing mismatch")
    rebind_kwargs: list[dict] = []
    wd = VPNWatchdog(hotspot=MagicMock(spec=HotspotController), on_kill_switch=lambda _r: None, ics_manager=ics, poll_interval=0.01)
    wd._hotspot.get_status.return_value = ("On", 0)

    def fake_enable(_v, _h, **kwargs):
        rebind_kwargs.append(kwargs)
        wd.stop()  # end the loop after the single rebind under test
        return True, None

    ics.enable_ics.side_effect = fake_enable
    with (
        patch("core.watchdog.is_adapter_up", return_value=True),
        patch("core.watchdog.find_hotspot_virtual_adapter", return_value=hs),
        patch("core.watchdog.is_hotspot_gateway_assigned", return_value=True),
    ):
        wd._run(vpn.id, vpn.if_index, vpn.friendly_name, "manual", "ics", uplink, vpn, hs)

    assert rebind_kwargs == [{"native_wait_seconds": 1.0}]
    ics.verify_sharing_pair.assert_called_once_with(vpn.id, hs.id)


def test_api_bridge_dirty_snapshot_restore_scopes_ics_to_the_recorded_session(tmp_path: Path) -> None:
    api = HotspotAPI(
        config_manager=ConfigManager(tmp_path / "config.json"),
        state_guard=StateGuard(tmp_path / "snap.json"),
    )
    vpn = _make_vpn()
    uplink = _make_uplink()
    hs = _make_hotspot()
    prior = [{"guid": uplink.id, "name": "UplinkNIC", "sharing_type": 0}]
    snap = {
        "adapters": {
            uplink.id: {"role": "uplink"},
            vpn.id: {"role": "vpn"},
            hs.id: {"role": "hotspot"},
        },
        "ics_bindings": prior,
    }
    with patch.object(api._ics, "disable_ics", return_value=True) as disable_mock:
        assert api._restore_ics_from_snapshot(snap, prior) is True
    disable_mock.assert_called_once_with(prior, session_guids={"vpn": vpn.id, "hotspot": hs.id})


def test_proxy_mode_subnet_filter_and_loopback_lifecycle() -> None:
    assert _is_client_allowed("192.168.137.42") is True
    assert _is_client_allowed("10.0.0.5") is False
    assert _is_client_allowed("8.8.8.8") is False

    srv = ProxyRelayServer(bind_ip="127.0.0.1", http_port=0, socks_port=0)
    ok, err = srv.start()
    try:
        assert ok is True and err is None and srv.is_running
    finally:
        srv.stop()
    assert srv.is_running is False


def test_health_check_gate_blocks_fake_green() -> None:
    uplink = _make_uplink()
    vpn = _make_vpn()
    hs = _make_hotspot()
    rg = MagicMock(spec=RoutingGuard)
    rg.verify.return_value = (False, ["uplink IPv4 Forwarding=Enabled"])
    ics = MagicMock(spec=ICSManager)
    ics.verify_sharing_pair.return_value = (True, "ok")

    with patch("core.health_check.is_hotspot_gateway_assigned", return_value=True):
        res = run_health_check_gate(
            share_mode="ics",
            uplink_adapter=uplink,
            vpn_adapter=vpn,
            hotspot_adapter=hs,
            routing_guard=rg,
            ics_manager=ics,
            expected_mtu=1280,
            icmp_fn=lambda: (True, ""),
            dns_fn=lambda: (True, ""),
            https_fn=lambda: (True, ""),
            local_dns_fn=lambda: (True, ""),
            query_if_fn=lambda *a, **k: {"nl_mtu": 1280},
        )
    assert res.ok is False
    assert res.failing_stage == "forwarding_guard"

    # Now pass all gates
    rg.verify.return_value = (True, [])
    with patch("core.health_check.is_hotspot_gateway_assigned", return_value=True):
        res_ok = run_health_check_gate(
            share_mode="ics",
            uplink_adapter=uplink,
            vpn_adapter=vpn,
            hotspot_adapter=hs,
            routing_guard=rg,
            ics_manager=ics,
            expected_mtu=1280,
            icmp_fn=lambda: (True, ""),
            dns_fn=lambda: (True, ""),
            https_fn=lambda: (True, ""),
            local_dns_fn=lambda: (True, ""),
            query_if_fn=lambda *a, **k: {"nl_mtu": 1280},
        )
    assert res_ok.ok is True and res_ok.failing_stage is None


def test_config_manager_dpapi_and_new_options(tmp_path: Path, caplog) -> None:
    cfg_path = tmp_path / "Drac" / "config.json"
    mgr = ConfigManager(config_path=cfg_path)
    secret_pw = "MySuperSecretHotspot!2026"

    with caplog.at_level(logging.DEBUG, logger="drac"):
        mgr.save(
            {
                "ssid": "Drac-Test",
                "password": secret_pw,
                "mode": "manual",
                "last_adapter_id": "{1528B5B8-540A-7510-7BC9-39E2BA0A5511}",
                "share_mode": "proxy",
                "block_quic": True,
                "target_mtu": 1420,
            }
        )

    assert secret_pw not in cfg_path.read_text(encoding="utf-8")
    assert secret_pw not in "\n".join(r.getMessage() for r in caplog.records)

    loaded = mgr.load()
    assert loaded["ssid"] == "Drac-Test"
    assert loaded["password"] == secret_pw
    assert loaded["share_mode"] == "proxy"
    assert loaded["block_quic"] is True
    assert loaded["target_mtu"] == 1420


def test_api_bridge_orchestrates_forwarding_before_and_after_ics_and_gate_rollback(tmp_path: Path) -> None:
    cfg_mgr = ConfigManager(tmp_path / "config.json")
    state_guard = StateGuard(tmp_path / "snapshot.json")
    api = HotspotAPI(config_manager=cfg_mgr, state_guard=state_guard)
    vpn = _make_vpn()
    uplink = _make_uplink()
    hs = _make_hotspot()
    stages = []

    from contextlib import ExitStack

    with ExitStack() as stack:
        for ctx in (
            patch("core.api_bridge.run_preflight", return_value=(True, None)),
            patch("core.api_bridge.run_preflight_report", return_value={"ok": True, "warnings": ["3rd-party VPN"]}),
            patch("core.api_bridge.detect_adapters", return_value=(vpn, [vpn, uplink], None)),
            patch("core.api_bridge.find_physical_uplink_adapter", return_value=uplink),
            patch("core.api_bridge.wait_for_hotspot_adapter", return_value=hs),
            patch("core.api_bridge.get_adapter_ipv4_addresses", return_value=["10.66.0.2"]),
            patch("core.api_bridge.get_dns_servers_for_interface", return_value=["1.1.1.1"]),
            patch("core.api_bridge.rank_working_dns_servers", side_effect=lambda c, **k: list(c)),
            patch("core.api_bridge.build_redacted_diagnostic_bundle", return_value={"failing_stage": "health_check:host_https_probe"}),
            patch("core.api_bridge.run_health_check_gate", return_value=HealthCheckResult(ok=False, failing_stage="host_https_probe", error="HTTPS failed")),
            patch("core.api_bridge.cleanup_orphan_rules"),
            patch.object(api._state_guard, "capture_snapshot", side_effect=lambda **k: stages.append("snapshot")),
            patch.object(api._state_guard, "update_snapshot_hotspot"),
            patch.object(api._hotspot, "get_status", return_value=("Off", 0)),
            patch.object(api._hotspot, "start", side_effect=lambda **k: (stages.append("hotspot_start"), (True, None))[1]),
            patch.object(api._hotspot, "stop", side_effect=lambda **k: (stages.append("hotspot_stop"), (True, None))[1]),
            patch.object(api._routing_guard, "apply", side_effect=lambda *a, **k: (stages.append(f"rg:{k.get('stage')}"), (True, [], None))[1]),
            patch.object(api._ics, "get_sharing_bindings", return_value=[]),
            patch.object(api._ics, "snapshot_connections", return_value=[]),
            patch.object(api._ics, "enable_ics", side_effect=lambda *a, **k: (stages.append("ics_enable"), (True, None))[1]),
            patch.object(api._ics, "disable_ics"),
            patch.object(api._leak, "enable", side_effect=lambda *a, **k: (stages.append("traffic_fix"), (True, None))[1]),
            patch.object(api._leak, "disable"),
        ):
            stack.enter_context(ctx)
        res = api.start_hotspot("Drac-VPN", "drac-secure-99", vpn.id, "auto")

    assert res["ok"] is False
    assert res["failing_stage"] == "health_check:host_https_probe"
    assert api.get_status()["state"] == "idle"
    assert stages == [
        "snapshot",
        "hotspot_start",
        "rg:post_hotspot_on",
        "ics_enable",
        "rg:post_ics_enable",
        "traffic_fix",
        "hotspot_stop",
    ]


def test_api_bridge_rejects_overlapping_start_calls(tmp_path: Path) -> None:
    api = HotspotAPI(
        config_manager=ConfigManager(tmp_path / "config.json"),
        state_guard=StateGuard(tmp_path / "snapshot.json"),
    )
    entered = threading.Event()
    release = threading.Event()

    def slow_preflight():
        entered.set()
        release.wait(timeout=2.0)
        return False, "Stopped for test"

    results = []
    with (
        patch.object(api, "_run_pre_start_hygiene"),
        patch("core.api_bridge.run_preflight", side_effect=slow_preflight),
    ):
        t = threading.Thread(
            target=lambda: results.append(api.start_hotspot("Drac-VPN", "drac-secure-99", "{1}", "manual"))
        )
        t.start()
        assert entered.wait(timeout=1.0)
        overlap = api.start_hotspot("Drac-VPN", "drac-secure-99", "{1}", "manual")
        release.set()
        t.join(timeout=2.0)

    assert overlap["ok"] is False and "in progress" in overlap["error"].lower()


def test_find_physical_uplink_adapter_excludes_vpn() -> None:
    vpn = _make_vpn()
    uplink = _make_uplink()
    with (
        patch.object(adapter_detector, "list_up_adapters", return_value=[vpn, uplink]),
        patch.object(adapter_detector, "get_ipv4_default_route_candidates", return_value=[(0, 5, vpn.if_index), (1, 35, uplink.if_index)]),
    ):
        found = adapter_detector.find_physical_uplink_adapter(exclude_adapter_id=vpn.id)
    assert found is not None and found.id == uplink.id


def test_live_adapter_detector_sanity() -> None:
    auto_adapter, adapters, err = adapter_detector.detect_adapters()
    assert isinstance(adapters, list)
    if auto_adapter is not None:
        assert auto_adapter.is_vpn is True and err is None
    else:
        assert isinstance(err, str) and len(err) > 0


def test_programmatic_icons_and_tray_lifecycle(tmp_path: Path) -> None:
    assert create_shield_icon(False, 64).tobytes() != create_shield_icon(True, 64).tobytes()
    ico = ensure_app_ico(tmp_path / "drac.ico")
    assert ico.is_file() and ico.stat().st_size > 0

    tray = TrayManager(on_show=lambda: None, on_stop_hotspot=lambda: None, on_exit=lambda: None)
    tray.start()
    time.sleep(0.1)
    tray.update_state("active", "TunnelA")
    assert tray._is_active(None) is True
    tray.stop()


def test_watchdog_auto_reapplies_forwarding_and_warns() -> None:
    warnings = []
    hs = MagicMock(spec=HotspotController)
    hs.get_status.return_value = ("On", 1)
    rg = MagicMock(spec=RoutingGuard)
    rg.reapply_if_drifted.return_value = (True, True, ["drift"])
    ics = MagicMock(spec=ICSManager)
    ics.verify_sharing_pair.return_value = (True, "ok")

    wd = VPNWatchdog(
        hotspot=hs,
        on_kill_switch=lambda _r: None,
        routing_guard=rg,
        ics_manager=ics,
        on_warning=warnings.append,
        poll_interval=0.05,
    )
    vpn = _make_vpn()
    uplink = _make_uplink()
    hsa = _make_hotspot()

    with (
        patch("core.watchdog.is_adapter_up", return_value=True),
        patch("core.watchdog.get_default_route_if_index", return_value=vpn.if_index),
        patch("core.watchdog.find_hotspot_virtual_adapter", return_value=hsa),
        patch("core.watchdog.is_hotspot_gateway_assigned", return_value=True),
    ):
        wd.start(vpn.id, vpn.if_index, vpn.friendly_name, "auto", share_mode="ics", uplink_adapter=uplink, vpn_adapter=vpn, hotspot_adapter=hsa)
        deadline = time.monotonic() + 1.0
        while not warnings and time.monotonic() < deadline:
            time.sleep(0.03)
        wd.stop()

    assert len(warnings) >= 1
    assert "reverted forwarding" in warnings[0].lower()


def test_elevation_and_credential_validation() -> None:
    with patch.object(drac_main.sys, "executable", r"C:\Python313\python.exe"):
        with patch.object(Path, "is_file", return_value=True):
            assert drac_main._select_elevation_executable(False).lower().endswith("pythonw.exe")
            assert drac_main._select_elevation_executable(True).lower().endswith("python.exe")

    assert HotspotController.validate_credentials("Drac", "1234567")[0] is False
    assert HotspotController.validate_credentials("Drac", "12345678")[0] is True


def test_auto_repair_disabled_service_start_type_and_snapshot(tmp_path: Path) -> None:
    import win32service
    from core import preflight

    guard = StateGuard(tmp_path / "snap.json")
    guard.capture_snapshot(
        uplink_guid="{1}",
        uplink_alias="Wi-Fi",
        query_interface_fn=lambda *a, **k: None,
        query_ipv6_binding_fn=lambda _alias: None,
        query_dns_config_fn=lambda *a, **k: None,
    )

    changed = []
    started = []

    def fake_inspect(name: str):
        if name in ("SharedAccess", "icssvc"):
            return {"name": name, "state": win32service.SERVICE_STOPPED, "start_type": win32service.SERVICE_DISABLED, "start_type_name": "Disabled", "error": None}
        return {"name": name, "state": win32service.SERVICE_RUNNING, "start_type": win32service.SERVICE_AUTO_START, "start_type_name": "Automatic", "error": None}

    with (
        patch.object(preflight, "inspect_service_state", side_effect=fake_inspect),
        patch.object(preflight, "set_service_start_type", side_effect=lambda n, st: (changed.append((n, st)), (True, None))[1]),
        patch.object(preflight, "ensure_service_running", side_effect=lambda n, l: (started.append(n), (True, None))[1]),
    ):
        ok, report, err = preflight.log_and_repair_ics_services(state_guard=guard)

    assert ok is True and err is None
    assert changed == [
        ("SharedAccess", win32service.SERVICE_DEMAND_START),
        ("icssvc", win32service.SERVICE_DEMAND_START),
    ]
    assert started == ["SharedAccess", "icssvc"]
    snap = guard.read_dirty_snapshot()
    assert snap is not None
    assert snap["service_start_types"] == {
        "SharedAccess": win32service.SERVICE_DISABLED,
        "icssvc": win32service.SERVICE_DISABLED,
    }


def test_paired_reset_recovery_cycle_and_pre_start_hygiene(tmp_path: Path) -> None:
    from core import preflight

    # 1. Verify paired_reset_ics_services stops BOTH icssvc & SharedAccess, then starts SharedAccess -> icssvc
    svc_events = []

    with (
        patch.object(preflight, "_query_service_info", return_value=(4, 3, None)),
        patch.object(preflight.win32serviceutil, "StopService", side_effect=lambda s: svc_events.append(f"stop:{s}")),
        patch.object(preflight, "ensure_service_running", side_effect=lambda s, *a, **k: (svc_events.append(f"start:{s}"), (True, None))[1]),
        patch.object(preflight.time, "sleep"),
    ):
        ok_rst, err_rst = preflight.paired_reset_ics_services(timeout=0.1, settle_seconds=0.0)

    assert ok_rst is True and err_rst is None
    assert svc_events[:2] == ["stop:icssvc", "stop:SharedAccess"]
    assert svc_events[2:] == ["start:SharedAccess", "start:icssvc"]

    # 2. Verify _run_recovery_cycle calls stop_hotspot -> paired_reset -> start -> enable_ics
    api = HotspotAPI(
        config_manager=ConfigManager(tmp_path / "config.json"),
        state_guard=StateGuard(tmp_path / "snap.json"),
    )
    vpn = _make_vpn()
    uplink = _make_uplink()
    hs = _make_hotspot()
    seq = []

    with (
        patch.object(api._hotspot, "stop", side_effect=lambda **k: (seq.append("hotspot_stop"), (True, None))[1]),
        patch("core.api_bridge.paired_reset_ics_services", side_effect=lambda **k: (seq.append("paired_reset"), (True, None))[1]),
        patch("core.api_bridge.log_and_repair_ics_services", side_effect=lambda **k: (seq.append("repair_svcs"), (True, [], None))[1]),
        patch.object(api._hotspot, "start", side_effect=lambda **k: (seq.append("hotspot_start"), (True, None))[1]),
        patch("core.api_bridge.wait_for_hotspot_adapter", return_value=hs),
        patch.object(api._routing_guard, "apply", side_effect=lambda *a, **k: (seq.append("rg_apply"), (True, [], None))[1]),
        patch.object(api._ics, "enable_ics", side_effect=lambda *a: (seq.append("ics_enable"), (True, None))[1]),
        patch("core.api_bridge.time.sleep"),
    ):
        ok_rec, rec_hs, err_rec = api._run_recovery_cycle("Drac-VPN", "drac-secure-99", vpn, uplink)

    assert ok_rec is True and rec_hs is hs and err_rec is None
    assert seq == ["hotspot_stop", "paired_reset", "repair_svcs", "hotspot_start", "rg_apply", "ics_enable"]

    # 3. Verify pre-start hygiene cleans orphan rules, re-enables stuck ms_tcpip6, clears stale GUIDs
    hygiene_events = []
    api._ics._bound_guids = ["{OLD-GUID}"]
    with (
        patch("core.api_bridge.cleanup_orphan_rules", side_effect=lambda: hygiene_events.append("cleanup_fw")),
        patch("core.api_bridge.list_hotspot_virtual_adapters", return_value=[hs]),
        patch("core.api_bridge.get_ipv6_binding_enabled", return_value=False),
        patch("core.api_bridge.set_ipv6_binding_enabled", side_effect=lambda name, en: (hygiene_events.append(("set_v6", name, en)), (True, ""))[1]),
        patch("core.api_bridge.time.sleep"),
    ):
        api._run_pre_start_hygiene()

    assert api._ics._bound_guids == []
    assert "cleanup_fw" in hygiene_events
    assert ("set_v6", hs.friendly_name, True) in hygiene_events


def test_uplink_dns_snapshot_and_restore_dhcp_and_static(tmp_path: Path) -> None:
    uplink = _make_uplink()
    vpn = _make_vpn()

    # Case 1: Static uplink DNS restored to exact prior server list
    guard_static = StateGuard(tmp_path / "snap_static.json")
    guard_static.capture_snapshot(
        uplink_guid=uplink.id,
        uplink_alias=uplink.friendly_name,
        vpn_guid=vpn.id,
        vpn_alias=vpn.friendly_name,
        query_interface_fn=lambda *a, **k: None,
        query_dns_config_fn=lambda *a, **k: {"mode": "static", "servers": ["8.8.8.8", "8.8.4.4"], "address_family": "IPv4"},
    )
    set_dns_calls = []
    dhcp_calls = []
    with patch("core.state_guard.flush_dns_cache"):
        ok, warns = guard_static.restore_snapshot(
            set_dns_servers_fn=lambda alias, srvs, fam: (set_dns_calls.append((alias, srvs, fam)), (True, ""))[1],
            reset_dns_dhcp_fn=lambda alias, fam: (dhcp_calls.append((alias, fam)), (True, ""))[1],
            resolve_alias_fn=lambda _g: None,
            ics_settle_seconds=0.0,
            ipv6_settle_seconds=0.0,
        )
    assert ok is True and warns == []
    assert set_dns_calls == [(uplink.friendly_name, ["8.8.8.8", "8.8.4.4"], "IPv4")]
    assert dhcp_calls == []

    # Case 2: DHCP uplink DNS restored back to Automatic (DHCP)
    guard_dhcp = StateGuard(tmp_path / "snap_dhcp.json")
    guard_dhcp.capture_snapshot(
        uplink_guid=uplink.id,
        uplink_alias=uplink.friendly_name,
        vpn_guid=vpn.id,
        vpn_alias=vpn.friendly_name,
        query_interface_fn=lambda *a, **k: None,
        query_dns_config_fn=lambda *a, **k: {"mode": "dhcp", "servers": ["192.168.1.1"], "address_family": "IPv4"},
    )
    set_dns_calls.clear()
    with patch("core.state_guard.flush_dns_cache"):
        ok2, warns2 = guard_dhcp.restore_snapshot(
            set_dns_servers_fn=lambda alias, srvs, fam: (set_dns_calls.append((alias, srvs, fam)), (True, ""))[1],
            reset_dns_dhcp_fn=lambda alias, fam: (dhcp_calls.append((alias, fam)), (True, ""))[1],
            resolve_alias_fn=lambda _g: None,
            ics_settle_seconds=0.0,
            ipv6_settle_seconds=0.0,
        )
    assert ok2 is True and warns2 == []
    assert set_dns_calls == []
    assert dhcp_calls == [(uplink.friendly_name, "IPv4")]


def test_health_check_rejects_poisoned_and_rfc1918_dns() -> None:
    import socket
    import struct
    from core.health_check import (
        _probe_local_dns_relay,
        is_poisoned_or_private_ip,
        parse_dns_a_response,
    )

    assert is_poisoned_or_private_ip("10.10.34.254") is True
    assert is_poisoned_or_private_ip("192.168.1.1") is True
    assert is_poisoned_or_private_ip("127.0.0.1") is True
    assert is_poisoned_or_private_ip("142.250.180.78") is False

    def make_reply(tx_id: int, ip_str: str, rcode: int = 0) -> bytes:
        header = struct.pack("!HHHHHH", tx_id, 0x8180 | rcode, 1, 1 if rcode == 0 else 0, 0, 0)
        q = b"\x06google\x03com\x00" + struct.pack("!HH", 1, 1)
        ans = (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip_str)) if rcode == 0 else b""
        return header + q + ans

    ok_p, _, err_p = parse_dns_a_response(make_reply(0xBEEF, "10.10.34.254"), 0xBEEF)
    assert ok_p is False and "poisoned" in err_p.lower()

    ok_r, _, err_r = parse_dns_a_response(make_reply(0xBEEF, "142.250.180.78", rcode=2), 0xBEEF)
    assert ok_r is False and "RCODE=2" in err_r

    ok_good, ips_good, _ = parse_dns_a_response(make_reply(0xBEEF, "142.250.180.78"), 0xBEEF)
    assert ok_good is True and ips_good == ["142.250.180.78"]

    # Multi-domain probe rejects poisoned response from 192.168.137.1 even if 1.1.1.1 succeeds
    def fake_query(server_ip: str, domain: str):
        if server_ip == "192.168.137.1" and domain == "youtube.com":
            return False, ["10.10.34.254"], "Poisoned/private DNS IP(s) returned: ['10.10.34.254']"
        return True, ["142.250.180.78"], "ok"

    probe_ok, probe_msg = _probe_local_dns_relay(query_fn=fake_query)
    assert probe_ok is False and "youtube.com" in probe_msg


def test_dns_redirect_wrapper_delegates_to_l3_nat_and_handles_errors() -> None:
    import sys
    from core.dns_redirect import WinDivertDNSRedirector

    redir_off = WinDivertDNSRedirector(enabled=False)
    ok_off, err_off = redir_off.start(vpn_ip="10.66.0.2", vpn_if_index=25, hotspot_if_index=15)
    assert ok_off is False and err_off is not None and "disabled" in err_off.lower()
    assert redir_off.is_active is False

    # Missing pydivert returns clean failure
    redir_missing = WinDivertDNSRedirector(enabled=True)
    with patch.dict(sys.modules, {"pydivert": None}):
        ok_miss, err_miss = redir_missing.start(vpn_ip="10.66.0.2", vpn_if_index=25, hotspot_if_index=15)
    assert ok_miss is False and err_miss is not None and "pydivert" in err_miss.lower()
    assert redir_missing.is_active is False

    # Enabled delegates to WinDivertL3NAT.start(..., dns_only=True, dns_upstream=...)
    fake_engine = MagicMock()
    fake_engine.is_active = True
    fake_engine.stats = {"dns_out": 2}
    fake_engine.start.return_value = (True, None)

    fake_pydivert = MagicMock()
    redir_on = WinDivertDNSRedirector(enabled=True, upstream_servers=["1.1.1.1", "1.0.0.1"])
    with (
        patch.dict(sys.modules, {"pydivert": fake_pydivert}),
        patch("core.dns_redirect.WinDivertL3NAT", return_value=fake_engine),
    ):
        ok_on, err_on = redir_on.start(
            vpn_ip="10.66.0.2", vpn_if_index=25, hotspot_if_index=15, vpn_mtu=1400
        )
    assert ok_on is True and err_on is None
    assert redir_on.is_active is True
    assert redir_on.dns_upstream == "1.1.1.1"
    assert redir_on.upstreams == ["1.1.1.1", "1.0.0.1"]
    assert redir_on.stats == {"dns_out": 2}
    fake_engine.start.assert_called_once_with(
        vpn_ip="10.66.0.2",
        vpn_if_index=25,
        hotspot_if_index=15,
        dns_upstream="1.1.1.1",
        vpn_mtu=1400,
        gateway_ip="192.168.137.1",
        hotspot_subnet="192.168.137.0/24",
        dns_only=True,
    )
    redir_on.stop()
    fake_engine.stop.assert_called_once()
    assert redir_on.is_active is False

    # Engine start failure returns (False, err) and leaves is_active False
    fail_engine = MagicMock()
    fail_engine.is_active = False
    fail_engine.start.return_value = (False, "driver blocked")
    redir_fail = WinDivertDNSRedirector(enabled=True)
    with (
        patch.dict(sys.modules, {"pydivert": fake_pydivert}),
        patch("core.dns_redirect.WinDivertL3NAT", return_value=fail_engine),
    ):
        ok_f, err_f = redir_fail.start(vpn_ip="10.66.0.2", vpn_if_index=25, hotspot_if_index=15)
    assert ok_f is False and err_f == "driver blocked"
    assert redir_fail.is_active is False
    assert redir_fail.stats is None


def test_default_off_mtu_quic_and_tier1_upstream_fix(tmp_path: Path) -> None:
    cfg = ConfigManager(tmp_path / "default_cfg.json").load()
    assert cfg["target_mtu"] == 0
    assert cfg["block_quic"] is False
    assert cfg["enable_windivert_dns"] is False
    assert cfg["dns_policy"] == "full_auto"
    assert cfg["config_version"] == 2

    vpn = _make_vpn()
    hs = _make_hotspot()
    uplink = _make_uplink()
    mgr = TrafficFixManager()
    mtu_calls = []
    dns_calls = []

    with (
        patch("core.traffic_fix.cleanup_orphan_rules"),
        patch("core.traffic_fix.get_net_ip_interface_state", return_value={"nl_mtu": 1420}),
        patch("core.traffic_fix.set_net_ip_interface", side_effect=lambda *a, **k: (mtu_calls.append(k), (True, ""))[1]),
        patch("core.traffic_fix.get_ipv6_binding_enabled", return_value=False),
        patch("core.traffic_fix.get_physical_wan_adapters", return_value=[uplink]),
        patch("core.traffic_fix.run_powershell_encoded", return_value=(0, "", "")),
        patch("core.traffic_fix.get_dns_servers_for_interface", return_value=["1.1.1.1", "1.0.0.1"]),
        patch("core.traffic_fix.set_dns_client_servers", side_effect=lambda alias, srvs, fam: (dns_calls.append((alias, srvs, fam)), (True, ""))[1]),
        patch("core.traffic_fix.flush_dns_cache"),
        patch("core.traffic_fix.check_port_53_owner", return_value={"shared_access_owns_53": True, "udp_bind_free": False}),
    ):
        ok, err = mgr.enable(vpn, hs, uplink_adapter=uplink)

    assert ok is True and err is None
    assert mtu_calls == []  # target_mtu=0 leaves Windows hotspot MTU untouched
    assert mgr.applied_mtu is None
    assert mgr.dns_mode == "upstream_fix"
    assert dns_calls == [(uplink.friendly_name, ["1.1.1.1", "1.0.0.1", "8.8.8.8", "9.9.9.9"], "IPv4")]

    # No-DNS bypass mode skips uplink DNS override and WAN DNS leak rules
    mgr_none = TrafficFixManager()
    dns_calls_none = []
    with (
        patch("core.traffic_fix.cleanup_orphan_rules"),
        patch("core.traffic_fix.get_net_ip_interface_state", return_value={"nl_mtu": 1420}),
        patch("core.traffic_fix.get_ipv6_binding_enabled", return_value=False),
        patch("core.traffic_fix.get_physical_wan_adapters", return_value=[uplink]),
        patch("core.traffic_fix.run_powershell_encoded", return_value=(0, "", "")),
        patch("core.traffic_fix.set_dns_client_servers", side_effect=lambda *a: dns_calls_none.append(a)),
    ):
        ok_n, err_n = mgr_none.enable(vpn, hs, uplink_adapter=uplink, dns_policy="none", skip_orphan_cleanup=True)
    assert ok_n is True and err_n is None
    assert mgr_none.dns_mode == "none_bypass"
    assert mgr_none.dns_servers == []
    assert dns_calls_none == []
    assert not any("BlockLeak_" in r for r in mgr_none.created_rules)


def test_batched_teardown_script_and_watchdog_instant_wake(tmp_path: Path) -> None:
    uplink = _make_uplink()
    vpn = _make_vpn()
    hs = _make_hotspot()
    guard = StateGuard(tmp_path / "batched.json")
    guard.capture_snapshot(
        uplink_guid=uplink.id,
        uplink_alias=uplink.friendly_name,
        vpn_guid=vpn.id,
        vpn_alias=vpn.friendly_name,
        hotspot_guid=hs.id,
        hotspot_alias=hs.friendly_name,
        query_interface_fn=lambda g, f, **k: {"forwarding": "Enabled", "weak_host_send": "Disabled", "weak_host_receive": "Disabled", "nl_mtu": 1500} if f == "IPv4" else None,
        query_ipv6_binding_fn=lambda _a: True,
        query_dns_config_fn=lambda *a, **k: {"mode": "dhcp", "servers": ["192.168.1.1"], "address_family": "IPv4"},
    )
    script = guard.build_batched_restore_script(guard.read_dirty_snapshot())
    assert "Get-NetFirewallRule -Name 'DracHotspot_*'" in script
    assert "Clear-DnsClientCache" in script
    assert "-ResetServerAddresses" in script
    assert "${a}:" in script
    assert "$a:$(" not in script

    ps_calls = []
    ok, warns = guard.restore_snapshot(
        restore_ics_fn=lambda _b: False,  # nothing disabled -> skip extra sleep
        batched_ps_fn=lambda s: (ps_calls.append(s), (0, "", ""))[1],
        ics_settle_seconds=0.5,
    )
    assert ok is True and warns == []
    assert len(ps_calls) == 1  # ONE single PowerShell invocation for entire teardown!
    assert not (tmp_path / "batched.json").exists()

    # Watchdog wakes instantaneously on stop_event even with 10s poll_interval
    wd = VPNWatchdog(hotspot=MagicMock(spec=HotspotController), on_kill_switch=lambda _r: None, poll_interval=10.0)
    wd.start(vpn.id, vpn.if_index, vpn.friendly_name, "auto")
    t0 = time.monotonic()
    wd.stop()
    assert (time.monotonic() - t0) < 0.5


def test_ps_ics_bind_script_guid_only_and_ncpa_auto_continue(tmp_path: Path) -> None:
    from core.ics_manager import build_powershell_ics_bind_script

    vpn = _make_vpn()
    hs_12 = NetworkAdapter(
        id="{A3DDE999-7E22-42DE-89C0-41AC079461DD}",
        friendly_name="Local Area Connection* 12",
        description="Microsoft Wi-Fi Direct Virtual Adapter #4",
        if_index=15,
        if_type=71,
        oper_status=1,
        is_vpn=False,
        is_hotspot_virtual=True,
    )
    script = build_powershell_ics_bind_script(vpn.id, hs_12.id, order="public_first")
    assert vpn.id.strip("{}").lower() in script
    assert hs_12.id.strip("{}").lower() in script
    assert "Local Area Connection 2" not in script
    assert "Local Area Connection* 12" not in script  # matched strictly by GUID, never display name!
    assert "clearHotspotFirst" not in script and "$order = 'public_first'" in script
    assert "$stage = 'create_com'" in script and "STAGE=resolve_public" in script  # stage travels with the error
    assert "EnableSharing(0)" not in script and ".EnableSharing($st.t)" in script
    assert "DisableSharing()" in script  # only for a foreign Public/Private pair, never the session pair
    assert "0x00020108" not in script and "SendKeys" not in script and "UIAutomation" not in script  # no dialog automation
    assert "EnableControl" not in script and "control or disable" not in script  # second ICS checkbox never touched

    # Verify ncpa.cpl watcher auto-continues into TrafficFix + HealthCheck + Active
    api = HotspotAPI(
        config_manager=ConfigManager(tmp_path / "config.json"),
        state_guard=StateGuard(tmp_path / "snap.json"),
    )
    uplink = _make_uplink()
    seq = []
    with (
        patch.object(api._ics, "verify_sharing_pair", side_effect=[(False, "not yet"), (True, "ok")]),
        patch("core.api_bridge.get_dns_servers_for_interface", return_value=["1.1.1.1"]),
        patch.object(api._routing_guard, "apply", side_effect=lambda *a, **k: (seq.append("rg"), (True, [], None))[1]),
        patch.object(api._leak, "enable", side_effect=lambda *a, **k: (seq.append("traffic_fix"), (True, None))[1]),
        patch("core.api_bridge.run_health_check_gate", return_value=HealthCheckResult(ok=True)),
        patch.object(api._watchdog, "start", side_effect=lambda *a, **k: seq.append("watchdog")),
    ):
        api._watch_external_ics_binding(vpn, uplink, hs_12, {"mode": "auto"}, timeout=3.0, poll_interval=0.05)

    assert seq == ["rg", "traffic_fix", "watchdog"]
    assert api.get_status()["state"] == "active"


def test_restore_snapshot_skips_absent_ephemeral_hotspot_and_clears(tmp_path: Path, caplog) -> None:
    snap_path = tmp_path / "dirty_ephemeral.json"
    guard = StateGuard(snapshot_path=snap_path)
    hs_12 = NetworkAdapter(
        id="{A3DDE999-7E22-42DE-89C0-41AC079461DD}",
        friendly_name="Local Area Connection* 12",
        description="Microsoft Wi-Fi Direct Virtual Adapter #4",
        if_index=15,
        if_type=71,
        oper_status=1,
        is_vpn=False,
        is_hotspot_virtual=True,
    )
    guard.capture_snapshot(
        hotspot_guid=hs_12.id,
        hotspot_alias=hs_12.friendly_name,
        query_interface_fn=lambda g, fam, interface_alias=None: {"forwarding": "Disabled", "nl_mtu": 1500} if fam == "IPv4" else None,
        query_ipv6_binding_fn=lambda _a: True,
    )
    assert snap_path.exists()

    with (
        caplog.at_level(logging.INFO, logger="drac"),
        patch("core.state_guard.adapter_exists", return_value=False),
        patch("core.state_guard.set_ipv6_binding_enabled") as set_v6_mock,
        patch("core.state_guard.set_net_ip_interface") as set_if_mock,
    ):
        ok, warns = guard.restore_snapshot(
            ics_settle_seconds=0.0,
            ipv6_settle_seconds=0.0,
        )

    assert ok is True
    assert warns == []
    assert not snap_path.exists()
    set_v6_mock.assert_not_called()
    set_if_mock.assert_not_called()
    assert any(
        r.levelno == logging.INFO and "Local Area Connection* 12" in r.getMessage() and "absent" in r.getMessage().lower()
        for r in caplog.records
    )
    assert not any(r.levelno >= logging.WARNING for r in caplog.records)


def test_state_guard_skips_ipv6_query_when_ms_tcpip6_disabled(tmp_path: Path) -> None:
    hs = _make_hotspot()
    queried: list[tuple[str, str]] = []

    def q_if(guid: str, fam: str, interface_alias: str | None = None):
        queried.append((interface_alias or guid, fam))
        return {"forwarding": "Disabled", "nl_mtu": 1500}

    # capture_snapshot with ms_tcpip6 False -> must NOT query IPv6
    guard = StateGuard(snapshot_path=tmp_path / "snap_v6_off.json")
    snap = guard.capture_snapshot(
        hotspot_guid=hs.id,
        hotspot_alias=hs.friendly_name,
        query_interface_fn=q_if,
        query_ipv6_binding_fn=lambda _a: False,
    )
    assert (hs.friendly_name, "IPv6") not in queried
    assert snap["adapters"][hs.id]["ipv6"] is None
    assert snap["adapters"][hs.id]["ms_tcpip6_enabled"] is False

    # update_snapshot_hotspot with ms_tcpip6 None -> must NOT query IPv6
    queried.clear()
    guard2 = StateGuard(snapshot_path=tmp_path / "snap_v6_none.json")
    guard2.capture_snapshot(
        uplink_guid=_make_uplink().id,
        uplink_alias=_make_uplink().friendly_name,
        query_interface_fn=lambda *a, **k: None,
        query_dns_config_fn=lambda *a, **k: None,
    )
    guard2.update_snapshot_hotspot(
        hs.id,
        hs.friendly_name,
        query_interface_fn=q_if,
        query_ipv6_binding_fn=lambda _a: None,
    )
    assert (hs.friendly_name, "IPv6") not in queried
    assert guard2.read_dirty_snapshot()["adapters"][hs.id]["ipv6"] is None


def test_fast_netsh_teardown_and_exact_firewall_rule_deletion() -> None:
    from core import traffic_fix, win_net

    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        if "show" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    "Rule Name:                            DracHotspot_AllowDNS_In\n"
                    "Rule Name:                            UserCustomRule\n"
                    "Rule Name:                            DracHotspot_BlockDoT_Out\n"
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="Ok.\n", stderr="")

    with patch.object(traffic_fix.subprocess, "run", side_effect=fake_run):
        traffic_fix.cleanup_orphan_rules(["DracHotspot_AllowDHCP_In", "NotDrac_ShouldIgnore"])

    assert len(calls) == 1
    assert calls[0] == ["netsh", "advfirewall", "firewall", "delete", "rule", "name=DracHotspot_AllowDHCP_In"]
    assert all("name=all" not in " ".join(c).lower() for c in calls if "delete" in c)

    # Listing unknown orphans only deletes DracHotspot_* rules individually
    calls.clear()
    with patch.object(traffic_fix.subprocess, "run", side_effect=fake_run):
        traffic_fix.cleanup_orphan_rules()

    del_calls = [c for c in calls if "delete" in c]
    assert del_calls == [
        ["netsh", "advfirewall", "firewall", "delete", "rule", "name=DracHotspot_AllowDNS_In"],
        ["netsh", "advfirewall", "firewall", "delete", "rule", "name=DracHotspot_BlockDoT_Out"],
    ]
    assert all("name=all" not in " ".join(c).lower() for c in del_calls)

    # win_net mutations use fast native netsh without falling back to PowerShell
    with (
        patch.object(win_net, "run_netsh", return_value=(0, "Ok.", "")) as netsh_mock,
        patch.object(win_net, "run_powershell_encoded") as ps_mock,
    ):
        assert win_net.set_net_ip_interface("Wi-Fi", "IPv4", forwarding="Disabled", nl_mtu=1500)[0] is True
        assert win_net.set_dns_client_servers("Wi-Fi", ["1.1.1.1", "1.0.0.1"], "IPv4")[0] is True
        assert win_net.reset_dns_client_to_dhcp("Wi-Fi", "IPv4")[0] is True
    assert netsh_mock.call_count >= 5
    ps_mock.assert_not_called()


def test_ncpa_watcher_logs_lifecycle_events(tmp_path: Path, caplog) -> None:
    api = HotspotAPI(
        config_manager=ConfigManager(tmp_path / "config.json"),
        state_guard=StateGuard(tmp_path / "snap.json"),
    )
    vpn = _make_vpn()
    uplink = _make_uplink()
    hs = _make_hotspot()

    # Case 1: started -> polling -> detected
    with (
        caplog.at_level(logging.INFO, logger="drac"),
        patch.object(api._ics, "verify_sharing_pair", side_effect=[(False, "waiting"), (True, "ok")]),
        patch.object(api, "_complete_after_external_ics", return_value={"ok": True}),
    ):
        api._watch_external_ics_binding(vpn, uplink, hs, {"mode": "auto"}, timeout=2.0, poll_interval=0.01)

    msgs = [r.getMessage() for r in caplog.records if "[ncpa_watcher]" in r.getMessage()]
    assert any("Started" in m for m in msgs)
    assert any("Polling" in m for m in msgs)
    assert any("Detected" in m for m in msgs)

    # Case 2: cancelled cleanly
    caplog.clear()
    api._ncpa_cancel_event.set()
    with (
        caplog.at_level(logging.INFO, logger="drac"),
        patch.object(api._ics, "verify_sharing_pair", return_value=(False, "waiting")),
    ):
        api._watch_external_ics_binding(vpn, uplink, hs, {"mode": "auto"}, timeout=2.0, poll_interval=0.01)

    msgs_cancel = [r.getMessage() for r in caplog.records if "[ncpa_watcher]" in r.getMessage()]
    assert any("Cancelled" in m for m in msgs_cancel)


def test_run_powershell_encoded_uses_temp_file_for_large_script() -> None:
    from core import win_net

    # Any script too long for the command line (WinError 206) is written to a temp .ps1 instead
    big_script = "\n".join(f"Write-Output 'line {i}'" for i in range(1500))
    assert len(big_script) > win_net._MAX_ENCODED_CMD_CHARS
    seen_args: list[list[str]] = []
    seen_content: list[str] = []
    seen_path: list[Path] = []

    def fake_subproc(cmd, **kwargs):
        seen_args.append(list(cmd))
        assert "-STA" in cmd
        assert "-File" in cmd
        assert "-EncodedCommand" not in cmd
        ps_path = Path(cmd[cmd.index("-File") + 1])
        seen_path.append(ps_path)
        assert ps_path.is_file()
        seen_content.append(ps_path.read_text(encoding="utf-8-sig"))
        return SimpleNamespace(returncode=0, stdout='{"ok":true}\n', stderr="")

    with patch.object(win_net.subprocess, "run", side_effect=fake_subproc):
        rc, out, err = win_net.run_powershell_encoded(big_script, timeout=10.0, sta=True)

    assert rc == 0 and out == '{"ok":true}' and err == ""
    assert seen_content == [big_script]
    assert not seen_path[0].exists()  # temp .ps1 cleaned up immediately

    # Command line stays tiny (no WinError 206)
    assert len(" ".join(seen_args[0])) < 1024

    # Also verify temp file is cleaned up even if subprocess.run raises
    err_paths: list[Path] = []

    def boom_subproc(cmd, **kwargs):
        err_paths.append(Path(cmd[cmd.index("-File") + 1]))
        raise RuntimeError("boom")

    try:
        with patch.object(win_net.subprocess, "run", side_effect=boom_subproc):
            win_net.run_powershell_encoded(big_script, timeout=10.0, sta=True)
        assert False, "Expected RuntimeError"
    except RuntimeError:
        pass
    assert err_paths and not err_paths[0].exists()


def test_run_powershell_encoded_selects_the_requested_bitness() -> None:
    import struct

    from core import win_net

    other_bits = 64 if struct.calcsize("P") == 4 else 32
    other_path = win_net.get_powershell_path(other_bits)
    if other_path is None:
        pytest.skip(f"{other_bits}-bit Windows PowerShell is not installed on this machine")

    seen: list[list[str]] = []

    def fake_subproc(cmd, **kwargs):
        seen.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    short = "Write-Output 'ok'"
    with patch.object(win_net.subprocess, "run", side_effect=fake_subproc):
        # Default: the same bitness as Drac, passed by PATH like before
        win_net.run_powershell_encoded(short, timeout=5.0, sta=True)
        # Other bitness: the explicit SysWOW64 / System32 binary
        win_net.run_powershell_encoded(short, timeout=5.0, sta=True, bitness=other_bits)
        # Explicit own bitness is resolved from System32, never through PATH
        win_net.run_powershell_encoded(short, timeout=5.0, sta=True, bitness=64)

    assert seen[0][0] == "powershell" and "-STA" in seen[0] and "-EncodedCommand" in seen[0]
    assert Path(seen[1][0]) == Path(other_path) and "-STA" in seen[1]
    assert Path(seen[2][0]) == Path(win_net.get_powershell_path(64))
    assert win_net.get_powershell_path(16) is None


def test_l3_nat_filters_compile_nat_table_and_mss_clamp() -> None:
    import ctypes
    import struct
    from pydivert import consts, windivert_dll
    from core.l3_nat import (
        NAT_PORT_MAX,
        NAT_PORT_MIN,
        NatTable,
        build_nat_filters,
        clamp_tcp_syn_mss,
    )

    filters = build_nat_filters(vpn_ip="10.66.0.2", vpn_if_index=25, hotspot_if_index=15)
    assert "inbound" in filters["dns_in"] and "inbound" in filters["vpn_in"]
    assert "inbound" not in filters["forward"] and "outbound" not in filters["forward"]

    # Validate every filter against real WinDivert64.dll compiler!
    layer_map = {
        "dns_in": consts.Layer.NETWORK.value,
        "forward": consts.Layer.NETWORK_FORWARD.value,
        "vpn_in": consts.Layer.NETWORK.value,
    }
    for key, flt in filters.items():
        obj = ctypes.create_string_buffer(4096)
        err_str = ctypes.c_char_p()
        err_pos = ctypes.c_uint(0)
        ok = windivert_dll.WinDivertHelperCompileFilter(
            flt.encode("ascii"),
            layer_map[key],
            obj,
            len(obj),
            ctypes.byref(err_str),
            ctypes.byref(err_pos),
        )
        assert ok != 0, f"WinDivert filter '{key}' failed compile at {err_pos.value}: {err_str.value}"

    # Verify NatTable Full Cone UDP, gateway DNS, 5-tuple TCP, and ICMP ID mapping
    tbl = NatTable()
    p_dns = tbl.get_or_allocate(
        proto="udp", client_ip="192.168.137.50", client_port=55555, orig_dst_ip="192.168.137.1", orig_dst_port=53, is_gw_dns=True
    )
    assert p_dns is not None and NAT_PORT_MIN <= p_dns <= NAT_PORT_MAX
    assert tbl.lookup_inbound("udp", p_dns).is_gw_dns is True

    p_udp = tbl.get_or_allocate(
        proto="udp", client_ip="192.168.137.50", client_port=50001, orig_dst_ip="1.1.1.1", orig_dst_port=443, is_gw_dns=False
    )
    p_udp2 = tbl.get_or_allocate(
        proto="udp", client_ip="192.168.137.50", client_port=50001, orig_dst_ip="8.8.8.8", orig_dst_port=443, is_gw_dns=False
    )
    assert p_udp is not None and p_udp == p_udp2 and p_udp != p_dns  # Full Cone reuse!

    p_tcp1 = tbl.get_or_allocate(
        proto="tcp", client_ip="192.168.137.50", client_port=50002, orig_dst_ip="142.250.180.78", orig_dst_port=443
    )
    p_tcp2 = tbl.get_or_allocate(
        proto="tcp", client_ip="192.168.137.50", client_port=50002, orig_dst_ip="157.240.1.174", orig_dst_port=443
    )
    assert p_tcp1 is not None and p_tcp2 is not None and p_tcp1 != p_tcp2

    mid = tbl.get_or_allocate_icmp("192.168.137.50", 1234)
    assert mid is not None and tbl.lookup_inbound_icmp(mid).orig_id == 1234

    # Verify TCP SYN MSS clamping (with NOP padding + malformed safety)
    ip_hdr = bytearray([0x45, 0, 0, 48, 0, 1, 0, 0, 64, 6, 0, 0, 192, 168, 137, 50, 1, 1, 1, 1])
    tcp_hdr = bytearray(20)
    tcp_hdr[12] = (7 << 4)  # 28 bytes (20 + 8 bytes options)
    tcp_hdr[13] = 0x02      # SYN
    opts = bytearray([1, 1, 2, 4]) + bytearray(struct.pack("!H", 1460)) + bytearray([0, 0])
    pkt = ip_hdr + tcp_hdr + opts
    assert clamp_tcp_syn_mss(pkt, 1380) is True
    assert struct.unpack_from("!H", pkt, 20 + 20 + 4)[0] == 1380
    assert clamp_tcp_syn_mss(pkt, 1460) is False  # already <= 1460

    # Malformed option length=0 must exit safely
    bad = bytearray(ip_hdr + tcp_hdr + bytearray([99, 0, 2, 4, 5, 180, 0, 0]))
    assert clamp_tcp_syn_mss(bad, 1380) is False


def _auto_start_patches(
    api: HotspotAPI,
    vpn: NetworkAdapter,
    uplink: NetworkAdapter,
    hs: NetworkAdapter,
    *,
    enable_ics,
    nat_start,
    stages: list[str],
):
    """Every system call start_hotspot() makes in Auto mode, patched: nothing real is touched."""
    from contextlib import ExitStack

    stack = ExitStack()
    for ctx in (
        patch("core.api_bridge.run_preflight", return_value=(True, None)),
        patch("core.api_bridge.run_preflight_report", return_value={"ok": True, "warnings": []}),
        patch("core.api_bridge.detect_adapters", return_value=(vpn, [vpn, uplink], None)),
        patch("core.api_bridge.find_physical_uplink_adapter", return_value=uplink),
        patch("core.api_bridge.wait_for_hotspot_adapter", return_value=hs),
        patch("core.api_bridge.get_adapter_ipv4_addresses", return_value=["10.66.0.2"]),
        patch("core.api_bridge.get_dns_servers_for_interface", return_value=["1.1.1.1"]),
        patch("core.api_bridge.rank_working_dns_servers", side_effect=lambda c, **k: list(c)),
        patch("core.api_bridge.get_net_ip_interface_state", return_value={"nl_mtu": 1420}),
        patch("core.api_bridge.cleanup_orphan_rules"),
        patch.object(api._state_guard, "capture_snapshot"),
        patch.object(api._state_guard, "update_snapshot_hotspot"),
        patch.object(api._hotspot, "get_status", return_value=("Off", 0)),
        patch.object(api._hotspot, "start", return_value=(True, None)),
        patch.object(api._hotspot, "stop", return_value=(True, None)),
        patch.object(api._routing_guard, "apply", return_value=(True, [], None)),
        patch.object(api._routing_guard, "verify", return_value=(True, [])),
        patch.object(api._ics, "get_sharing_bindings", return_value=[]),
        patch.object(api._ics, "snapshot_connections", return_value=[]),
        patch.object(api._ics, "enable_ics", side_effect=enable_ics),
        patch.object(api._l3_nat, "start", side_effect=nat_start),
        patch.object(api._l3_nat, "stop", side_effect=lambda: setattr(api._l3_nat, "_active", False)),
        patch.object(
            api._leak,
            "enable",
            side_effect=lambda *a, **k: (stages.append(f"leak:nat={k.get('l3_nat_active')}"), (True, None))[1],
        ),
        patch.object(api._leak, "disable"),
        patch("core.health_check.is_hotspot_gateway_assigned", return_value=True),
        patch("core.health_check._probe_icmp", return_value=(True, "")),
        patch("core.health_check._probe_dns", return_value=(True, "")),
        patch("core.health_check._probe_https", return_value=(True, "")),
        patch("core.health_check._probe_vpn_bound_dns", return_value=(True, "ok")),
        patch.object(
            api._watchdog, "start", side_effect=lambda *a, **k: stages.append(f"wd:{k.get('share_mode')}")
        ),
        patch.object(api._watchdog, "stop"),
        patch("core.state_guard.flush_dns_cache"),
        # Failure path: the diagnostic bundle and the rollback stay hermetic too
        patch.object(api, "_capture_diag"),
        patch("core.api_bridge.cleanup_orphan_rules"),
        patch.object(api._ics, "disable_ics", return_value=False),
    ):
        stack.enter_context(ctx)
    return stack


def _make_auto_api(tmp_path: Path) -> HotspotAPI:
    return HotspotAPI(
        config_manager=ConfigManager(tmp_path / "config.json"),
        state_guard=StateGuard(tmp_path / "snap.json"),
    )


def test_api_bridge_auto_switches_to_l3_nat_on_0x80040201_and_passes_health_gate(tmp_path: Path) -> None:
    api = _make_auto_api(tmp_path)
    vpn = _make_vpn()
    uplink = _make_uplink()
    hs = _make_hotspot()
    stages: list[str] = []

    def fake_start_nat(**kwargs):
        stages.append("start_l3_nat")
        api._l3_nat._active = True
        return True, None

    def fake_enable_ics(_v, _h, **_kw):
        api._ics._last_hresult = HRESULT_ICS_FAILED_0x80040201
        api._ics._last_failed_stage = "enable_public"
        api._ics._last_failed_engine = "powershell_com_32"
        stages.append("ics_com_rejected")
        return False, "ICS rejected [stage=enable_public, engine=powershell_com_32, hresult=0x80040201]"

    with _auto_start_patches(
        api, vpn, uplink, hs, enable_ics=fake_enable_ics, nat_start=fake_start_nat, stages=stages
    ):
        res = api.start_hotspot("Drac-VPN", "drac-secure-99", vpn.id, "auto")

    assert res["ok"] is True
    assert res["share_mode"] == "nat"
    assert res["bind_engine"] == "windivert_l3_nat"
    assert stages == ["ics_com_rejected", "start_l3_nat", "leak:nat=True", "wd:nat"]
    # The user sees the exact HRESULT that made Drac switch engines (no dialog was ever opened)
    assert any("0x80040201" in w and "WinDivert L3 NAT" in w for w in res["warnings"])
    assert not any("Network Connections" in w or "Properties" in w for w in res["warnings"])

    # TrafficFix adds subnet leak block on WAN when l3_nat_active=True
    mgr = TrafficFixManager()
    with patch("core.traffic_fix.get_physical_wan_adapters", return_value=[uplink]):
        r_names, _ = mgr._build_rule_commands(
            vpn_adapter=vpn, hotspot_adapter=hs, block_quic=False, block_hotspot_wan_leak=True
        )
    assert f"DracHotspot_BlockSubnetLeak_WAN_{uplink.if_index}" in r_names

    # Teardown stays scoped: only Drac's own rules and Drac's own ICS pair are touched, and the unit
    # test never runs a real netsh sweep or a real HNetCfg COM enumeration on this machine
    with (
        patch("core.api_bridge.cleanup_orphan_rules") as cleanup_fw,
        patch.object(api._ics, "disable_ics", return_value=False) as disable_ics,
        patch("core.state_guard.flush_dns_cache"),
    ):
        api.stop_hotspot()
    assert disable_ics.call_count == 1
    disable_ics.assert_called_once_with()  # no snapshot: the manager's in-memory session pair scopes it
    cleanup_fw.assert_called_once_with([])  # NAT mode created no firewall rule of its own here
    assert api._l3_nat.is_active is False
    assert api.get_status()["state"] == "idle"


def test_api_bridge_auto_mode_switches_to_nat_for_every_ics_bind_failure(tmp_path: Path) -> None:
    # Auto mode must keep the hotspot working whenever Windows ICS could not be enabled at all,
    # not only for the two well-known HRESULTs (here: the adapter is missing from the ICS list).
    api = _make_auto_api(tmp_path)
    vpn, uplink, hs = _make_vpn(), _make_uplink(), _make_hotspot()
    stages: list[str] = []
    not_found = "VPN adapter 'TunnelA' was not found in Windows ICS. [stage=resolve_public, engine=com, hresult=no-hresult]"

    def fake_enable_ics(_v, _h, **_kw):
        api._ics._last_hresult = None
        api._ics._last_failed_stage = "resolve_public"
        api._ics._last_failed_engine = "com"
        stages.append("ics_failed")
        return False, not_found

    def fake_start_nat(**kwargs):
        stages.append("start_l3_nat")
        api._l3_nat._active = True
        return True, None

    with _auto_start_patches(
        api, vpn, uplink, hs, enable_ics=fake_enable_ics, nat_start=fake_start_nat, stages=stages
    ):
        res = api.start_hotspot("Drac-VPN", "drac-secure-99", vpn.id, "auto")

    assert res["ok"] is True and res["share_mode"] == "nat"
    assert stages == ["ics_failed", "start_l3_nat", "leak:nat=True", "wd:nat"]
    assert any("no-hresult" in w and "resolve_public" in w and "WinDivert L3 NAT" in w for w in res["warnings"])


def test_api_bridge_auto_mode_never_falls_back_to_nat_when_the_ics_services_are_down(tmp_path: Path) -> None:
    # Without SharedAccess the Mobile Hotspot has no DHCP either: a NAT fallback could not help, so
    # the start fails with the exact service error instead of a silently "half-working" hotspot.
    api = _make_auto_api(tmp_path)
    vpn, uplink, hs = _make_vpn(), _make_uplink(), _make_hotspot()
    svc_err = "Windows ICS services could not be prepared (0x80070422). [stage=service_check, engine=service_check, hresult=no-hresult]"

    def fake_enable_ics(_v, _h, **_kw):
        api._ics._last_hresult = None
        api._ics._last_failed_stage = "service_check"
        api._ics._last_failed_engine = "service_check"
        return False, svc_err

    nat_start = MagicMock(return_value=(True, None))
    with _auto_start_patches(
        api, vpn, uplink, hs, enable_ics=fake_enable_ics, nat_start=nat_start, stages=[]
    ):
        res = api.start_hotspot("Drac-VPN", "drac-secure-99", vpn.id, "auto")

    assert res["ok"] is False and res["failing_stage"] == "ics:service_check"
    assert "service_check" in (res.get("error") or "")
    nat_start.assert_not_called()
    assert api.get_status()["state"] == "idle"


def test_l3_nat_vpn_in_filter_skips_host_icmp_ping() -> None:
    import ctypes
    import struct
    from pydivert import windivert_dll
    from pydivert.windivert_dll.structs import WinDivertAddress
    from core.l3_nat import NAT_PORT_MAX, NAT_PORT_MIN, build_nat_filters

    filters = build_nat_filters(vpn_ip="10.8.0.6", vpn_if_index=25, hotspot_if_index=15)
    vpn_flt = filters["vpn_in"].encode("ascii")

    err_str = ctypes.c_char_p()
    err_pos = ctypes.c_uint(0)
    assert windivert_dll.WinDivertHelperCompileFilter(
        vpn_flt, 0, None, 0, ctypes.byref(err_str), ctypes.byref(err_pos)
    ) != 0

    def eval_icmp(icmp_type: int, icmp_id: int, icmp_seq: int = 1) -> bool:
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 28, 100, 0, 64, 1, 0,
            b"\x01\x01\x01\x01", b"\x0a\x08\x00\x06",
        )
        icmp_hdr = struct.pack("!BBHHH", icmp_type, 0, 0, icmp_id, icmp_seq)
        pkt = ip_hdr + icmp_hdr
        addr = WinDivertAddress()
        addr.Layer = 0
        addr.Impostor = 0
        addr.Outbound = 0
        addr.Network.IfIdx = 25
        return bool(windivert_dll.WinDivertHelperEvalFilter(vpn_flt, pkt, len(pkt), ctypes.byref(addr)))

    # Normal Windows ping.exe Echo Reply (ID=1) & outside NAT pool MUST NOT be intercepted
    assert eval_icmp(0, 1, 1) is False
    assert eval_icmp(0, 1, NAT_PORT_MIN) is False
    assert eval_icmp(0, NAT_PORT_MIN - 1, 1) is False
    assert eval_icmp(0, NAT_PORT_MAX + 1, 1) is False
    # Non-Echo-Reply ICMP inside NAT range MUST NOT match
    assert eval_icmp(8, NAT_PORT_MIN, 1) is False
    # Client NAT Echo Replies inside NAT_PORT_MIN..NAT_PORT_MAX MUST match
    assert eval_icmp(0, NAT_PORT_MIN, 1) is True
    assert eval_icmp(0, NAT_PORT_MAX, 65535) is True


def test_health_check_gate_allows_degraded_icmp_when_dns_and_https_pass_and_fails_with_details() -> None:
    from core.health_check import _probe_icmp

    uplink = _make_uplink()
    vpn = _make_vpn()
    hs = _make_hotspot()
    rg = MagicMock(spec=RoutingGuard)
    rg.verify.return_value = (True, [])
    ics = MagicMock(spec=ICSManager)

    fake_proc = MagicMock(returncode=1, stdout="Pinging 1.1.1.1...\nRequest timed out.\n", stderr="")
    with patch("core.health_check.subprocess.run", return_value=fake_proc), patch("core.health_check.time.sleep"):
        icmp_ok, icmp_detail = _probe_icmp("1.1.1.1")
    assert icmp_ok is False
    assert "Request timed out" in icmp_detail

    # Degraded ICMP alone must NOT block session if host DNS + HTTPS pass over tunnel
    with (
        patch("core.health_check.is_hotspot_gateway_assigned", return_value=True),
        patch("core.health_check.get_adapter_ipv4_addresses", return_value=["10.8.0.6"]),
        patch("core.health_check._probe_vpn_bound_dns", return_value=(True, "ok")),
    ):
        res_degraded = run_health_check_gate(
            share_mode="nat",
            uplink_adapter=uplink,
            vpn_adapter=vpn,
            hotspot_adapter=hs,
            routing_guard=rg,
            ics_manager=ics,
            expected_mtu=None,
            l3_nat_active=True,
            icmp_fn=lambda: (False, "Request timed out"),
            dns_fn=lambda: (True, "ok"),
            https_fn=lambda: (True, "ok"),
        )
    assert res_degraded.ok is True
    assert res_degraded.checks["host_icmp_probe"]["degraded"] is True

    # If ICMP fails AND HTTPS also fails, gate must fail and preserve all 3 probe details
    with patch("core.health_check.is_hotspot_gateway_assigned", return_value=True):
        res_fail = run_health_check_gate(
            share_mode="nat",
            uplink_adapter=uplink,
            vpn_adapter=vpn,
            hotspot_adapter=hs,
            routing_guard=rg,
            ics_manager=ics,
            expected_mtu=None,
            l3_nat_active=True,
            icmp_fn=lambda: (False, "Request timed out"),
            dns_fn=lambda: (True, "ok"),
            https_fn=lambda: (False, "HTTPS timed out"),
        )
    assert res_fail.ok is False
    assert res_fail.failing_stage == "host_icmp_probe"
    assert res_fail.checks["host_icmp_probe"]["ok"] is False
    assert res_fail.checks["host_dns_probe"]["ok"] is True
    assert res_fail.checks["host_https_probe"]["ok"] is False


def test_l3_nat_dns_only_filters_compile_and_scope() -> None:
    import ctypes
    import socket
    import struct
    from pydivert import consts, windivert_dll
    from pydivert.windivert_dll.structs import WinDivertAddress
    from core.l3_nat import NAT_PORT_MIN, build_nat_filters

    filters = build_nat_filters(
        vpn_ip="10.66.0.2",
        vpn_if_index=25,
        hotspot_if_index=15,
        dns_only=True,
        dns_upstream="1.1.1.1",
    )
    layer_map = {
        "dns_in": consts.Layer.NETWORK.value,
        "forward": consts.Layer.NETWORK_FORWARD.value,
        "vpn_in": consts.Layer.NETWORK.value,
    }
    for key, flt in filters.items():
        obj = ctypes.create_string_buffer(4096)
        err_str = ctypes.c_char_p()
        err_pos = ctypes.c_uint(0)
        ok = windivert_dll.WinDivertHelperCompileFilter(
            flt.encode("ascii"),
            layer_map[key],
            obj,
            len(obj),
            ctypes.byref(err_str),
            ctypes.byref(err_pos),
        )
        assert ok != 0, f"dns_only filter '{key}' failed compile at {err_pos.value}: {err_str.value}"

    def make_udp(src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> bytes:
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 28, 1, 0, 64, 17, 0,
            socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        )
        return ip_hdr + struct.pack("!HHHH", src_port, dst_port, 8, 0)

    def make_tcp(src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> bytes:
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 40, 1, 0, 64, 6, 0,
            socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        )
        return ip_hdr + struct.pack("!HHLLBBHHH", src_port, dst_port, 0, 0, 0x50, 0x10, 8192, 0, 0)

    def eval_pkt(flt_str: str, pkt: bytes, *, if_idx: int, outbound: int = 0, loopback: int = 0) -> bool:
        addr = WinDivertAddress()
        addr.Layer = 0
        addr.Impostor = 0
        addr.Outbound = outbound
        addr.Loopback = loopback
        addr.Network.IfIdx = if_idx
        return bool(
            windivert_dll.WinDivertHelperEvalFilter(
                flt_str.encode("ascii"), pkt, len(pkt), ctypes.byref(addr)
            )
        )

    dns_in = filters["dns_in"]
    vpn_in = filters["vpn_in"]

    # Client query inbound on hotspot adapter MUST match
    assert eval_pkt(dns_in, make_udp("192.168.137.42", "192.168.137.1", 54321, 53), if_idx=15) is True
    # Host loopback probe MUST NOT match
    assert eval_pkt(
        dns_in, make_udp("192.168.137.1", "192.168.137.1", 54321, 53), if_idx=15, outbound=1, loopback=1
    ) is False
    # Gateway-sourced packet, wrong interface, wrong port MUST NOT match
    assert eval_pkt(dns_in, make_udp("192.168.137.1", "192.168.137.1", 54321, 53), if_idx=15) is False
    assert eval_pkt(dns_in, make_udp("192.168.137.42", "192.168.137.1", 54321, 53), if_idx=25) is False
    assert eval_pkt(dns_in, make_udp("192.168.137.42", "192.168.137.1", 54321, 5353), if_idx=15) is False

    # DNS replies from upstream inside NAT port range (UDP & TCP) MUST match
    assert eval_pkt(vpn_in, make_udp("1.1.1.1", "10.66.0.2", 53, 31000), if_idx=25) is True
    assert eval_pkt(vpn_in, make_tcp("1.1.1.1", "10.66.0.2", 53, 31000), if_idx=25) is True
    # Non-DNS reply, wrong upstream, wrong destination, port outside NAT range MUST NOT match
    assert eval_pkt(vpn_in, make_udp("1.1.1.1", "10.66.0.2", 443, 31000), if_idx=25) is False
    assert eval_pkt(vpn_in, make_tcp("1.1.1.1", "10.66.0.2", 443, 31000), if_idx=25) is False
    assert eval_pkt(vpn_in, make_udp("8.8.8.8", "10.66.0.2", 53, 31000), if_idx=25) is False
    assert eval_pkt(vpn_in, make_udp("1.1.1.1", "10.66.0.99", 53, 31000), if_idx=25) is False
    assert eval_pkt(vpn_in, make_udp("1.1.1.1", "10.66.0.2", 53, NAT_PORT_MIN - 1), if_idx=25) is False


def test_traffic_fix_defers_tier2_dns_redirector_until_called() -> None:
    vpn = _make_vpn()
    hs = _make_hotspot()
    uplink = _make_uplink()
    mgr = TrafficFixManager()

    fake_redir = MagicMock()
    fake_redir.is_active = True
    fake_redir.start.return_value = (True, None)

    with (
        patch("core.traffic_fix.cleanup_orphan_rules"),
        patch("core.traffic_fix.get_net_ip_interface_state", return_value={"nl_mtu": 1420}),
        patch("core.traffic_fix.set_net_ip_interface", return_value=(True, "")),
        patch("core.traffic_fix.get_ipv6_binding_enabled", return_value=False),
        patch("core.traffic_fix.get_physical_wan_adapters", return_value=[uplink]),
        patch("core.traffic_fix.run_powershell_encoded", return_value=(0, "", "")),
        patch("core.traffic_fix.get_dns_servers_for_interface", return_value=["1.1.1.1", "1.0.0.1"]),
        patch("core.traffic_fix.set_dns_client_servers", return_value=(True, "")),
        patch("core.traffic_fix.flush_dns_cache"),
        patch("core.traffic_fix.check_port_53_owner", return_value={"shared_access_owns_53": True, "udp_bind_free": False}),
        patch("core.traffic_fix.WinDivertDNSRedirector", return_value=fake_redir) as redir_cls,
    ):
        ok, err = mgr.enable(vpn, hs, uplink_adapter=uplink, enable_windivert_dns=True)
        assert ok is True and err is None
        assert mgr.dns_mode == "upstream_fix"
        redir_cls.assert_not_called()

        # Missing vpn_ip rejected
        ok_no_ip, _ = mgr.start_dns_redirector(vpn_ip=None, vpn_if_index=25, hotspot_if_index=15)
        assert ok_no_ip is False
        redir_cls.assert_not_called()

        # Explicit call starts Tier 2 and flips dns_mode
        ok_t2, err_t2 = mgr.start_dns_redirector(vpn_ip="10.66.0.2", vpn_if_index=25, hotspot_if_index=15)
        assert ok_t2 is True and err_t2 is None
        assert mgr.dns_mode == "windivert_redirect"
        redir_cls.assert_called_once()
        fake_redir.start.assert_called_once()

    # Without opt-in, start_dns_redirector refuses and never builds the redirector
    mgr_no_opt = TrafficFixManager()
    with (
        patch("core.traffic_fix.cleanup_orphan_rules"),
        patch("core.traffic_fix.get_net_ip_interface_state", return_value={"nl_mtu": 1420}),
        patch("core.traffic_fix.set_net_ip_interface", return_value=(True, "")),
        patch("core.traffic_fix.get_ipv6_binding_enabled", return_value=False),
        patch("core.traffic_fix.get_physical_wan_adapters", return_value=[uplink]),
        patch("core.traffic_fix.run_powershell_encoded", return_value=(0, "", "")),
        patch("core.traffic_fix.get_dns_servers_for_interface", return_value=["1.1.1.1", "1.0.0.1"]),
        patch("core.traffic_fix.set_dns_client_servers", return_value=(True, "")),
        patch("core.traffic_fix.flush_dns_cache"),
        patch("core.traffic_fix.check_port_53_owner", return_value={"shared_access_owns_53": True, "udp_bind_free": False}),
        patch("core.traffic_fix.WinDivertDNSRedirector") as redir_cls_off,
    ):
        ok, err = mgr_no_opt.enable(vpn, hs, uplink_adapter=uplink, enable_windivert_dns=False)
        assert ok is True and err is None
        ok_ref, err_ref = mgr_no_opt.start_dns_redirector(vpn_ip="10.66.0.2", vpn_if_index=25, hotspot_if_index=15)
        assert ok_ref is False and err_ref is not None
        redir_cls_off.assert_not_called()


def test_api_bridge_tier2_dns_fallback_engages_when_relay_fails(tmp_path: Path) -> None:
    api = _make_auto_api(tmp_path)
    vpn, uplink, hs = _make_vpn(), _make_uplink(), _make_hotspot()
    stages: list[str] = []

    def fake_enable_ics(_v, _h, **_kw):
        api._ics._last_bind_engine = "powershell_com_32"
        return True, None

    def fake_start_redir(**_kw):
        api._leak._dns_mode = "windivert_redirect"
        return True, None

    from core.health_check import run_health_check_gate as real_gate

    gate_calls: list[dict] = []

    def spying_gate(**kwargs):
        gate_calls.append(kwargs)
        return real_gate(**kwargs)

    with (
        _auto_start_patches(
            api, vpn, uplink, hs, enable_ics=fake_enable_ics, nat_start=lambda **_k: (False, "unused"), stages=stages
        ),
        patch.object(api._ics, "verify_sharing_pair", return_value=(True, "ok")),
        patch("core.health_check._probe_local_dns_relay", return_value=(False, "timed out")),
        patch("core.api_bridge._probe_vpn_bound_dns", return_value=(True, "ok")),
        patch.object(api._leak, "start_dns_redirector", side_effect=fake_start_redir) as start_redir,
        patch("core.api_bridge.run_health_check_gate", side_effect=spying_gate),
    ):
        res = api.start_hotspot(
            "Drac-VPN", "drac-secure-99", vpn.id, "auto", "ui", {"enable_windivert_dns": True}
        )

    assert res["ok"] is True
    assert res["status"] == "Active"
    assert res["dns_mode"] == "windivert_redirect"
    start_redir.assert_called_once()
    assert len(gate_calls) == 2
    assert gate_calls[0].get("local_dns_fn") is None
    assert callable(gate_calls[1].get("local_dns_fn"))
    assert any("WinDivert DNS Redirect (Tier 2)" in w for w in res["warnings"])


def test_api_bridge_tier2_dns_fallback_failure_paths(tmp_path: Path) -> None:
    vpn, uplink, hs = _make_vpn(), _make_uplink(), _make_hotspot()

    def fake_enable_ics_factory(api_obj: HotspotAPI):
        def _fn(_v, _h, **_kw):
            api_obj._ics._last_bind_engine = "powershell_com_32"
            return True, None
        return _fn

    # 1. Not opted in -> fails local_dns_check and hints to enable Tier 2
    api1 = _make_auto_api(tmp_path / "c1")
    with (
        _auto_start_patches(
            api1, vpn, uplink, hs, enable_ics=fake_enable_ics_factory(api1), nat_start=lambda **_k: (False, "unused"), stages=[]
        ),
        patch.object(api1._ics, "verify_sharing_pair", return_value=(True, "ok")),
        patch("core.health_check._probe_local_dns_relay", return_value=(False, "timed out")),
        patch("core.api_bridge._probe_vpn_bound_dns", return_value=(True, "ok")),
    ):
        res1 = api1.start_hotspot(
            "Drac-VPN",
            "drac-secure-99",
            vpn.id,
            "auto",
            "ui",
            {"enable_windivert_dns": False, "dns_policy": "auto"},
        )
    assert res1["ok"] is False
    assert res1["failing_stage"] == "health_check:local_dns_check"
    assert "WinDivert DNS Redirect (Tier 2)" in (res1["error"] or "")

    # 2. Opted in, Tier 2 start fails -> same failure
    api2 = _make_auto_api(tmp_path / "c2")
    with (
        _auto_start_patches(
            api2, vpn, uplink, hs, enable_ics=fake_enable_ics_factory(api2), nat_start=lambda **_k: (False, "unused"), stages=[]
        ),
        patch.object(api2._ics, "verify_sharing_pair", return_value=(True, "ok")),
        patch("core.health_check._probe_local_dns_relay", return_value=(False, "timed out")),
        patch("core.api_bridge._probe_vpn_bound_dns", return_value=(True, "ok")),
        patch.object(api2._leak, "start_dns_redirector", return_value=(False, "no driver")),
    ):
        res2 = api2.start_hotspot(
            "Drac-VPN",
            "drac-secure-99",
            vpn.id,
            "auto",
            "ui",
            {"enable_windivert_dns": True, "dns_policy": "auto"},
        )
    assert res2["ok"] is False
    assert res2["failing_stage"] == "health_check:local_dns_check"
    assert "WinDivert DNS Redirect (Tier 2)" in (res2["error"] or "")

    # 3. Opted in, Tier 2 starts OK, tunnel DNS still fails -> explicit error message
    api3 = _make_auto_api(tmp_path / "c3")

    def fake_start_ok(**_kw):
        api3._leak._dns_mode = "windivert_redirect"
        return True, None

    with (
        _auto_start_patches(
            api3, vpn, uplink, hs, enable_ics=fake_enable_ics_factory(api3), nat_start=lambda **_k: (False, "unused"), stages=[]
        ),
        patch.object(api3._ics, "verify_sharing_pair", return_value=(True, "ok")),
        patch("core.health_check._probe_local_dns_relay", return_value=(False, "timed out")),
        patch("core.api_bridge._probe_vpn_bound_dns", return_value=(False, "upstream timeout")),
        patch.object(api3._leak, "start_dns_redirector", side_effect=fake_start_ok),
    ):
        res3 = api3.start_hotspot(
            "Drac-VPN",
            "drac-secure-99",
            vpn.id,
            "auto",
            "ui",
            {"enable_windivert_dns": True, "dns_policy": "auto"},
        )
    assert res3["ok"] is False
    assert res3["failing_stage"] == "health_check:local_dns_check"
    assert "tunnel upstream DNS did not resolve either" in (res3["error"] or "")


def test_health_check_multi_target_probes_and_dns_ranking() -> None:
    from core.health_check import (
        _probe_dns,
        _probe_https,
        _probe_icmp,
        rank_working_dns_servers,
    )

    # 1. rank_working_dns_servers puts responsive server (8.8.8.8) before timed-out 1.1.1.1
    def fake_query(srv: str, domain: str, timeout: float = 1.2, tx_id: int = 0xBEEF, source_ip=None):
        if srv == "8.8.8.8" or srv == "9.9.9.9":
            return True, ["142.250.180.78"], "ok"
        return False, [], "timed out"

    with patch("core.health_check._query_dns_a_records", side_effect=fake_query):
        ranked = rank_working_dns_servers(["1.1.1.1", "8.8.8.8", "1.0.0.1", "9.9.9.9", "8.8.8.8"])
    assert ranked == ["8.8.8.8", "9.9.9.9", "1.1.1.1", "1.0.0.1"]

    # 2. _probe_icmp falls over from 1.1.1.1 -> 8.8.8.8
    ping_targets = []

    def fake_ping(cmd, **_kw):
        ping_targets.append(cmd[-1])
        return MagicMock(returncode=(0 if cmd[-1] == "8.8.8.8" else 1), stdout="Request timed out.", stderr="")

    with patch("core.health_check.subprocess.run", side_effect=fake_ping):
        ok_icmp, _ = _probe_icmp()
    assert ok_icmp is True and ping_targets == ["1.1.1.1", "8.8.8.8"]

    # 3. _probe_https falls over from 1.1.1.1 -> 8.8.8.8
    seen_urls = []

    def fake_urlopen(req, timeout=2.5):
        seen_urls.append(req.full_url)
        if "8.8.8.8" in req.full_url:
            resp = MagicMock()
            resp.status = 200
            resp.__enter__ = lambda s: s
            resp.__exit__ = lambda s, *a: False
            return resp
        raise OSError("timed out")

    with patch("core.health_check.urllib.request.urlopen", side_effect=fake_urlopen):
        ok_https, _ = _probe_https()
    assert ok_https is True and len(seen_urls) >= 2

    # 4. _probe_dns falls back to direct UDP pool when socket.getaddrinfo fails
    with (
        patch("core.health_check.socket.getaddrinfo", side_effect=OSError("getaddrinfo failed")),
        patch("core.health_check._query_dns_a_records", side_effect=fake_query),
    ):
        ok_dns, detail_dns = _probe_dns("cloudflare.com", dns_candidates=["1.1.1.1", "8.8.8.8"])
    assert ok_dns is True and "direct:8.8.8.8" in detail_dns

    # 5. skip_dns_checks skips host_dns_probe and local_dns_check cleanly
    rg = MagicMock(spec=RoutingGuard)
    rg.verify.return_value = (True, [])
    ics = MagicMock(spec=ICSManager)
    ics.verify_sharing_pair.return_value = (True, "ok")
    with patch("core.health_check.is_hotspot_gateway_assigned", return_value=True):
        res_skip = run_health_check_gate(
            share_mode="ics",
            uplink_adapter=_make_uplink(),
            vpn_adapter=_make_vpn(),
            hotspot_adapter=_make_hotspot(),
            routing_guard=rg,
            ics_manager=ics,
            expected_mtu=None,
            icmp_fn=lambda: (True, "ok"),
            dns_fn=lambda: (_ for _ in ()).throw(AssertionError("dns_fn must not run")),
            https_fn=lambda: (True, "ok"),
            local_dns_fn=lambda: (_ for _ in ()).throw(AssertionError("local_dns_fn must not run")),
            skip_dns_checks=True,
        )
    assert res_skip.ok is True
    assert res_skip.checks["host_dns_probe"]["skipped"] is True
    assert res_skip.checks["local_dns_check"]["skipped"] is True


def test_api_bridge_dns_policy_none_and_auto_no_dns_fallback(tmp_path: Path) -> None:
    vpn, uplink, hs = _make_vpn(), _make_uplink(), _make_hotspot()

    # 1. Explicit dns_policy="none" skips DNS checks & runs cleanly
    api_none = _make_auto_api(tmp_path / "none")

    def fake_enable_ics_1(_v, _h, **_kw):
        api_none._ics._last_bind_engine = "powershell_com_32"
        return True, None

    with (
        _auto_start_patches(
            api_none, vpn, uplink, hs, enable_ics=fake_enable_ics_1, nat_start=lambda **_k: (False, "unused"), stages=[]
        ),
        patch.object(api_none._ics, "verify_sharing_pair", return_value=(True, "ok")),
        patch("core.health_check._probe_local_dns_relay", side_effect=AssertionError("relay must not be probed")),
    ):
        # Simulate LeakProtection setting none_bypass when called
        api_none._leak.enable.side_effect = lambda *a, **k: (setattr(api_none._leak, "_dns_mode", "none_bypass"), (True, None))[1]
        res_none = api_none.start_hotspot(
            "Drac-VPN", "drac-secure-99", vpn.id, "auto", "ui", {"dns_policy": "none"}
        )
    assert res_none["ok"] is True
    assert res_none["dns_mode"] == "none_bypass"
    assert any("No-DNS mode" in w for w in res_none["warnings"])

    # 2. dns_policy="fallback": relay fails while tunnel HTTPS is alive -> switches to No-DNS fallback
    api_fb = _make_auto_api(tmp_path / "fb")

    def fake_enable_ics_2(_v, _h, **_kw):
        api_fb._ics._last_bind_engine = "powershell_com_32"
        return True, None

    with (
        _auto_start_patches(
            api_fb, vpn, uplink, hs, enable_ics=fake_enable_ics_2, nat_start=lambda **_k: (False, "unused"), stages=[]
        ),
        patch.object(api_fb._ics, "verify_sharing_pair", return_value=(True, "ok")),
        patch("core.health_check._probe_local_dns_relay", return_value=(False, "timed out")),
        patch.object(
            api_fb._leak,
            "switch_to_no_dns_bypass",
            side_effect=lambda: setattr(api_fb._leak, "_dns_mode", "none_fallback"),
        ) as bypass_mock,
    ):
        res_fb = api_fb.start_hotspot(
            "Drac-VPN", "drac-secure-99", vpn.id, "auto", "ui", {"dns_policy": "fallback"}
        )
    assert res_fb["ok"] is True
    assert res_fb["dns_mode"] == "none_fallback"
    bypass_mock.assert_called_once()
    assert any("No-DNS fallback" in w for w in res_fb["warnings"])

    # 3. dns_policy="fallback": if tunnel ICMP and HTTPS are BOTH dead -> still fails (no fake green)
    api_dead = _make_auto_api(tmp_path / "dead")
    with (
        _auto_start_patches(
            api_dead, vpn, uplink, hs, enable_ics=fake_enable_ics_2, nat_start=lambda **_k: (False, "unused"), stages=[]
        ),
        patch.object(api_dead._ics, "verify_sharing_pair", return_value=(True, "ok")),
        patch("core.health_check._probe_icmp", return_value=(False, "icmp timed out")),
        patch("core.health_check._probe_dns", return_value=(False, "dns failed")),
        patch("core.health_check._probe_https", return_value=(False, "https timed out")),
        patch("core.api_bridge._probe_icmp", return_value=(False, "icmp timed out")),
        patch("core.api_bridge._probe_https", return_value=(False, "https timed out")),
    ):
        res_dead = api_dead.start_hotspot(
            "Drac-VPN", "drac-secure-99", vpn.id, "auto", "ui", {"dns_policy": "fallback"}
        )
    assert res_dead["ok"] is False


def test_ics_prefer_other_bitness_fast_path_and_single_com_dump() -> None:
    import struct

    vpn = _make_vpn()
    hs = _make_hotspot()
    other_bits = 64 if struct.calcsize("P") == 4 else 32
    ics = ICSManager(native_wait_seconds=0.0)

    with (
        patch("core.ics_manager.log_and_repair_ics_services", return_value=(True, [], None)),
        patch.object(ics, "wait_for_windows_pairing", return_value=False),
        patch.object(ics, "_bind_once") as bind_mock,
        patch.object(ics, "_bind_via_powershell_com", return_value=(True, None, None, "bound")) as ps_mock,
        patch.object(ics, "reconcile_homenet_ics_flags") as wmi_mock,
        patch("core.ics_manager.get_powershell_path", return_value=r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"),
    ):
        ok, err = ics.enable_ics(vpn, hs, prefer_other_bitness=True)

    assert ok is True and err is None
    assert ics.last_bind_engine == f"powershell_com_{other_bits}"
    ps_mock.assert_called_once()
    bind_mock.assert_not_called()
    wmi_mock.assert_not_called()

    # Single-pass get_sharing_bindings(capture_dump=True) populates last_connections_dump
    fake_props = MagicMock(Name="TunnelA", DeviceName="WireGuard", Guid=vpn.id, Status=2)
    fake_cfg = MagicMock(SharingEnabled=True, SharingConnectionType=0)
    fake_mgr = MagicMock()
    fake_mgr.EnumEveryConnection = [object()]
    fake_mgr.NetConnectionProps.return_value = fake_props
    fake_mgr.INetSharingConfigurationForINetConnection.return_value = fake_cfg
    with (
        patch("core.ics_manager._create_net_sharing_manager", return_value=fake_mgr),
        patch("core.ics_manager._sta_executor.run", side_effect=lambda fn: fn()),
    ):
        bindings = ics.get_sharing_bindings(capture_dump=True)
    assert len(bindings) == 1
    assert len(ics.last_connections_dump) == 1
    assert ics.last_connections_dump[0]["name"] == "TunnelA"


def test_fast_port53_check_and_win32_scm_vpn_service_detection() -> None:
    import socket
    from types import SimpleNamespace
    from core import preflight, win_net

    # 1a. psutil detects svchost on 0.0.0.0:53 even if sock.bind(('192.168.137.1', 53)) succeeded (zero PowerShell)
    fake_conn = SimpleNamespace(
        laddr=SimpleNamespace(ip="0.0.0.0", port=53),
        type=socket.SOCK_DGRAM,
        status="NONE",
        pid=4321,
    )
    fake_proc = MagicMock()
    fake_proc.name.return_value = "svchost.exe"
    with (
        patch("core.win_net.socket.socket") as sock_cls,
        patch("psutil.net_connections", return_value=[fake_conn]),
        patch("psutil.Process", return_value=fake_proc),
        patch("core.win_net.run_ps_json", side_effect=AssertionError("PowerShell must not be used")),
    ):
        res_psutil = win_net.check_port_53_owner("192.168.137.1", fast_if_busy=True)
    assert res_psutil["udp_bind_free"] is True
    assert res_psutil["shared_access_owns_53"] is True

    # 1b. If psutil fails and bind fails, fast_if_busy=True skips PowerShell cleanly
    with (
        patch("core.win_net.socket.socket") as sock_cls,
        patch("psutil.net_connections", side_effect=RuntimeError("denied")),
        patch("core.win_net.run_ps_json") as ps_mock,
    ):
        sock_cls.return_value.bind.side_effect = OSError("in use")
        res = win_net.check_port_53_owner("192.168.137.1", fast_if_busy=True)
    assert res["udp_bind_free"] is False
    assert res["shared_access_owns_53"] is True
    ps_mock.assert_not_called()

    # 2. detect_third_party_vpn_services uses Win32 SCM (zero PowerShell)
    fake_services = [
        ("WindscribeService", "Windscribe Service", 4),
        ("Spooler", "Print Spooler", 4),
        ("nordvpn-service", "nordvpn-service", 4),
    ]
    with (
        patch("core.preflight.win32service.OpenSCManager", return_value=1),
        patch("core.preflight.win32service.EnumServicesStatus", return_value=fake_services),
        patch("core.preflight.win32service.CloseServiceHandle"),
        patch("core.preflight._query_service_info", return_value=(4, 2, None)),
        patch("core.preflight.run_ps_json", side_effect=AssertionError("PowerShell must not be used")),
    ):
        vpns = preflight.detect_third_party_vpn_services()
    assert [v["name"] for v in vpns] == ["WindscribeService", "nordvpn-service"]


def test_hotspot_winrt_sta_fallback_and_traffic_fix_reset_state() -> None:
    import winrt.windows.networking.networkoperators as no

    # 1. HotspotController.stop() retries on MTA worker when STA thread blocks .get()
    ctrl = HotspotController()
    fake_mgr = MagicMock()
    fake_mgr.tethering_operational_state = no.TetheringOperationalState.ON

    async_op = MagicMock()
    ok_res = MagicMock(status=no.TetheringOperationStatus.SUCCESS)
    calls = {"n": 0}

    def fake_get():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("get() cannot block a single-threaded apartment")
        fake_mgr.tethering_operational_state = no.TetheringOperationalState.OFF
        return ok_res

    async_op.get.side_effect = fake_get
    fake_mgr.stop_tethering_async.return_value = async_op

    with (
        patch.object(ctrl, "_get_manager", return_value=fake_mgr),
        patch("core.hotspot.time.sleep"),
    ):
        ok, err = ctrl.stop(reason="dirty_snapshot_recovery")
    assert ok is True and err is None
    assert calls["n"] == 2

    # 2. TrafficFixManager.reset_state() clears dns_servers alongside dns_mode
    mgr = TrafficFixManager()
    mgr._dns_servers = ["1.1.1.1", "8.8.8.8"]
    mgr._dns_mode = "upstream_fix"
    mgr.reset_state()
    assert mgr.dns_mode == "none"
    assert mgr.dns_servers == []


def test_full_auto_dns_migration_and_mid_connect_cancel(tmp_path: Path) -> None:
    import json
    import threading
    from core.traffic_fix import is_self_dns_proxy_tunnel

    # 1. ConfigManager v1 -> v2 migrates both new and existing users onto 'full_auto' once, then saves user changes
    legacy_path = tmp_path / "legacy_cfg.json"
    legacy_path.write_text(
        json.dumps({"ssid": "Drac-VPN", "dns_policy": "auto", "mode": "auto"}),
        encoding="utf-8",
    )
    mgr_cfg = ConfigManager(legacy_path)
    migrated = mgr_cfg.load()
    assert migrated["dns_policy"] == "full_auto"
    assert migrated["config_version"] == 2
    saved_after_override = mgr_cfg.save({"dns_policy": "none"})
    assert saved_after_override["dns_policy"] == "none"
    assert mgr_cfg.load()["dns_policy"] == "none"

    # 2. is_self_dns_proxy_tunnel matches proxy-TUN cores or internal FakeDNS IPs, never plain WireGuard
    v2ray_vpn = NetworkAdapter(
        id="{A1A1A1A1-0000-0000-0000-000000000001}",
        friendly_name="sing-tun",
        description="sing-box Wintun",
        if_index=33,
        if_type=53,
        oper_status="Up",
        is_vpn=True,
        is_auto=True,
    )
    generic_fakeip_vpn = NetworkAdapter(
        id="{A1A1A1A1-0000-0000-0000-000000000002}",
        friendly_name="Wintun Tunnel",
        description="Wintun Userspace Tunnel",
        if_index=34,
        if_type=53,
        oper_status="Up",
        is_vpn=True,
        is_auto=True,
    )
    wg_vpn = _make_vpn()
    assert is_self_dns_proxy_tunnel(v2ray_vpn, ["1.1.1.1"]) is True
    assert is_self_dns_proxy_tunnel(generic_fakeip_vpn, ["198.18.0.2"]) is True
    assert is_self_dns_proxy_tunnel(wg_vpn, ["1.1.1.1", "8.8.8.8"]) is False

    # 3. Full Auto on v2ray/sing-tun picks No-DNS Bypass immediately (zero DNS probe wait)
    api_v2 = _make_auto_api(tmp_path / "v2ray_auto")
    uplink, hs = _make_uplink(), _make_hotspot()

    def fake_enable_ics_v2(_v, _h, **_kw):
        api_v2._ics._last_bind_engine = "powershell_com_32"
        return True, None

    with (
        _auto_start_patches(
            api_v2, v2ray_vpn, uplink, hs, enable_ics=fake_enable_ics_v2, nat_start=lambda **_k: (False, "unused"), stages=[]
        ),
        patch.object(api_v2._ics, "verify_sharing_pair", return_value=(True, "ok")),
        patch("core.api_bridge.get_dns_servers_for_interface", return_value=["172.19.0.2"]),
        patch("core.health_check._probe_local_dns_relay", side_effect=AssertionError("relay must not run for v2ray")),
        patch("core.health_check._probe_dns", side_effect=AssertionError("host dns probe must not run for v2ray")),
    ):
        api_v2._leak.enable.side_effect = (
            lambda *a, **k: (setattr(api_v2._leak, "_dns_mode", "none_bypass"), (True, None))[1]
        )
        res_v2 = api_v2.start_hotspot("Drac-VPN", "drac-secure-99", v2ray_vpn.id, "auto", "ui", {"dns_policy": "full_auto"})
        assert api_v2._leak.enable.call_args.kwargs["dns_policy"] == "none"
    assert res_v2["ok"] is True
    assert res_v2["dns_mode"] == "none_bypass"

    # 4. switch_to_no_dns_bypass defaults to keep_uplink_dns=False (restores WAN DNS on fallback)
    tf_fb = TrafficFixManager(state_guard=api_v2._state_guard)
    tf_fb._dns_servers = ["1.1.1.1", "8.8.8.8"]
    with patch.object(api_v2._state_guard, "restore_uplink_dns") as restore_wan_dns:
        tf_fb.switch_to_no_dns_bypass()
    restore_wan_dns.assert_called_once()
    assert tf_fb.dns_servers == []

    # 5. Mid-connect cancellation aborts cleanly during ICS bind without committing Active state
    api_cancel = _make_auto_api(tmp_path / "cancel_mid")
    ics_started = threading.Event()
    result_box: Dict[str, Any] = {}

    def slow_ics(_v, _h, **kw):
        cancel_ev = kw.get("cancel_event")
        ics_started.set()
        if cancel_ev is not None:
            cancel_ev.wait(2.0)
        return False, "cancelled"

    def run_start() -> None:
        with (
            _auto_start_patches(
                api_cancel, wg_vpn, uplink, hs, enable_ics=slow_ics, nat_start=lambda **_k: (False, "unused"), stages=[]
            ),
            patch("core.api_bridge.get_dns_servers_for_interface", return_value=["1.1.1.1"]),
        ):
            result_box["start"] = api_cancel.start_hotspot(
                "Drac-VPN", "drac-secure-99", wg_vpn.id, "auto", "ui", {"dns_policy": "full_auto"}
            )

    t_start = threading.Thread(target=run_start, daemon=True)
    t_start.start()
    assert ics_started.wait(2.0)
    res_stop = api_cancel.stop_hotspot("ui_cancel")
    t_start.join(timeout=3.0)

    assert res_stop["ok"] is True
    assert result_box["start"]["ok"] is False
    assert result_box["start"]["cancelled"] is True
    assert result_box["start"]["failing_stage"] == "cancelled"
    assert result_box["start"]["error"] is None
    assert api_cancel.get_status()["state"] == "idle"


def test_wireguard_full_auto_retries_dns_before_bypass(tmp_path: Path) -> None:
    vpn, uplink, hs = _make_vpn(), _make_uplink(), _make_hotspot()
    api = _make_auto_api(tmp_path / "wg_retry")
    api._leak._dns_servers = ["1.1.1.1", "8.8.8.8", "1.0.0.1", "9.9.9.9"]
    api._leak._dns_mode = "upstream_fix"

    # Attempt 1 fails (relay race after flushdns), Retry 1 succeeds without dropping Multi-DNS;
    # Attempt 1 + Retry 1 fail -> Retry 2 rotates 1.1.1.1 -> 8.8.8.8 and keeps Multi-DNS!
    dns_calls = []
    relay_calls = {"n": 0}

    def fake_relay(*a, **k):
        relay_calls["n"] += 1
        return (False, "timed out") if relay_calls["n"] <= 2 else (True, "ok")

    class _NoSleepCancelEvent:
        def is_set(self) -> bool:
            return False

        def set(self) -> None:
            pass

        def clear(self) -> None:
            pass

        def wait(self, _timeout: float = 0.0) -> bool:
            return False

    api._start_cancel_event = _NoSleepCancelEvent()

    with (
        patch("core.traffic_fix.set_dns_client_servers", side_effect=lambda alias, srvs, fam: (dns_calls.append(list(srvs)), (True, ""))[1]),
        patch("core.traffic_fix.flush_dns_cache"),
        patch.object(api._leak, "switch_to_no_dns_bypass", side_effect=AssertionError("Must not bypass when DNS retry succeeds")),
        patch("core.health_check.is_hotspot_gateway_assigned", return_value=True),
        patch("core.health_check._probe_icmp", return_value=(True, "")),
        patch("core.health_check._probe_dns", return_value=(True, "")),
        patch("core.health_check._probe_https", return_value=(True, "")),
        patch("core.health_check._probe_local_dns_relay", side_effect=fake_relay),
        patch.object(api._routing_guard, "verify", return_value=(True, [])),
        patch.object(api._ics, "verify_sharing_pair", return_value=(True, "ok")),
    ):
        hc, _ = api._run_health_gate(
            share_mode="ics",
            vpn=vpn,
            hotspot=hs,
            uplink=uplink,
            enable_windivert_dns=False,
            dns_policy="full_auto",
        )

    assert hc.ok is True
    assert relay_calls["n"] == 3
    assert dns_calls == [["8.8.8.8", "1.0.0.1", "9.9.9.9", "1.1.1.1"]]
    assert api._leak.dns_mode == "upstream_fix"
    assert api._leak.dns_servers[0] == "8.8.8.8"

    # Only when ALL DNS retries fail does Full Auto fall back cleanly to No-DNS
    api2 = _make_auto_api(tmp_path / "wg_all_fail")
    api2._start_cancel_event = _NoSleepCancelEvent()
    api2._leak._dns_servers = ["1.1.1.1", "8.8.8.8"]
    api2._leak._dns_mode = "upstream_fix"

    with (
        patch("core.traffic_fix.set_dns_client_servers", return_value=(True, "")),
        patch("core.traffic_fix.flush_dns_cache"),
        patch.object(api2._state_guard, "restore_uplink_dns"),
        patch("core.health_check.is_hotspot_gateway_assigned", return_value=True),
        patch("core.health_check._probe_icmp", return_value=(True, "")),
        patch("core.health_check._probe_dns", return_value=(True, "")),
        patch("core.health_check._probe_https", return_value=(True, "")),
        patch("core.health_check._probe_local_dns_relay", return_value=(False, "timed out")),
        patch.object(api2._routing_guard, "verify", return_value=(True, [])),
        patch.object(api2._ics, "verify_sharing_pair", return_value=(True, "ok")),
    ):
        hc2, _ = api2._run_health_gate(
            share_mode="ics",
            vpn=vpn,
            hotspot=hs,
            uplink=uplink,
            enable_windivert_dns=False,
            dns_policy="full_auto",
        )

    assert hc2.ok is True
    assert api2._leak.dns_mode == "none_fallback"


def test_logger_path_frozen_beside_config_vs_open_source_dir(tmp_path: Path) -> None:
    import sys
    from core.config_manager import get_default_config_path
    from core.logger import get_app_base_dir, get_log_path

    exe_dir = tmp_path / "Desktop"
    appdata_dir = tmp_path / "AppData" / "Roaming"
    with patch.dict("os.environ", {"APPDATA": str(appdata_dir)}):
        with patch.object(sys, "frozen", False, create=True):
            src_log = get_log_path()
            assert src_log == get_app_base_dir() / "drac.log"

        with (
            patch.object(sys, "frozen", True, create=True),
            patch.object(sys, "executable", str(exe_dir / "Drac.exe")),
        ):
            exe_log = get_log_path()
            assert exe_log.parent == get_default_config_path().parent
            assert exe_log == appdata_dir / "Drac" / "drac.log"
