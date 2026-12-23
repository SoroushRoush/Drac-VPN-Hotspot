"""Thread-safe pywebview API bridge & self-healing hotspot orchestrator for Drac."""

from __future__ import annotations

import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.adapter_detector import (
    NetworkAdapter,
    detect_adapters,
    find_adapter_by_id,
    find_hotspot_virtual_adapter,
    find_physical_uplink_adapter,
    get_adapter_ipv4_addresses,
    list_hotspot_virtual_adapters,
)
from core.config_manager import ConfigManager
from core.health_check import (
    HealthCheckResult,
    _probe_https,
    _probe_icmp,
    _probe_vpn_bound_dns,
    rank_working_dns_servers,
    run_health_check_gate,
)
from core.hotspot import HotspotController
from core.ics_manager import (
    HRESULT_ERROR_BUSY_0x800700AA,
    HRESULT_ICS_FAILED_0x80040201,
    ICSManager,
    build_redacted_diagnostic_bundle,
    save_diagnostic_bundle,
    wait_for_hotspot_adapter,
)
from core.logger import get_logger
from core.l3_nat import DEFAULT_NAT_DNS, WinDivertL3NAT
from core.preflight import (
    detect_third_party_vpn_services,
    log_and_repair_ics_services,
    paired_reset_ics_services,
    pause_conflicting_vpn_services,
    restore_paused_services,
    run_preflight,
    run_preflight_report,
)
from core.proxy_mode import (
    DEFAULT_HTTP_PROXY_PORT,
    DEFAULT_SOCKS5_PROXY_PORT,
    ProxyRelayServer,
)
from core.routing_guard import RoutingGuard
from core.state_guard import StateGuard
from core.traffic_fix import (
    DEFAULT_TARGET_MTU,
    TrafficFixManager,
    VALID_DNS_POLICIES,
    build_upstream_dns_list,
    cleanup_orphan_rules,
    is_self_dns_proxy_tunnel,
)
from core.watchdog import VPNWatchdog
from core.win_net import (
    get_dns_servers_for_interface,
    get_ipv6_binding_enabled,
    get_net_ip_interface_state,
    set_ipv6_binding_enabled,
)

log = get_logger("api_bridge")


class HotspotAPI:
    """Exposed to pywebview frontend via js_api."""

    def __init__(
        self,
        config_manager: Optional[ConfigManager] = None,
        state_guard: Optional[StateGuard] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._op_lock = threading.Lock()
        self._state: str = "idle"  # "idle" | "connecting" | "active"
        self._share_mode: str = "ics"
        self._active_adapter_name: Optional[str] = None
        self._last_error: Optional[str] = None
        self._failing_stage: Optional[str] = None
        self._warnings: List[str] = []
        self._last_diag_bundle: Optional[Dict[str, Any]] = None

        self._last_vpn_adapter: Optional[NetworkAdapter] = None
        self._last_uplink_adapter: Optional[NetworkAdapter] = None
        self._last_hotspot_adapter: Optional[NetworkAdapter] = None
        self._paused_services: List[str] = []
        self._pre_hotspot_ics_snapshot: List[Dict[str, Any]] = []
        self._ncpa_cancel_event = threading.Event()
        self._start_cancel_event = threading.Event()
        self._cancelled_rollback_done = False
        self._waiting_external_ics = False
        self._external_ics_hint: Optional[str] = None
        self._pending_external_ctx: Optional[Dict[str, Any]] = None
        self._boot_rules_swept = False

        self._window: Any = None
        self._on_state_change: Optional[Callable[[str, Optional[str]], None]] = None
        self._on_close_request: Optional[Callable[[], None]] = None

        self._config = config_manager or ConfigManager()
        self._state_guard = state_guard or StateGuard()
        self._hotspot = HotspotController()
        self._ics = ICSManager(state_guard=self._state_guard)
        self._routing_guard = RoutingGuard()
        self._leak = TrafficFixManager(state_guard=self._state_guard)
        self._l3_nat = WinDivertL3NAT()
        self._proxy = ProxyRelayServer()
        self._watchdog = VPNWatchdog(
            hotspot=self._hotspot,
            on_kill_switch=self._handle_kill_switch,
            routing_guard=self._routing_guard,
            ics_manager=self._ics,
            l3_nat=self._l3_nat,
            on_warning=self._add_warning,
            poll_interval=3.5,
        )

    def _set_ui_hooks(
        self,
        window: Any = None,
        on_state_change: Optional[Callable[[str, Optional[str]], None]] = None,
        on_close_request: Optional[Callable[[], None]] = None,
    ) -> None:
        """Internal hook registration used by main.py (hidden from JS via _ prefix)."""
        self._window = window
        self._on_state_change = on_state_change
        self._on_close_request = on_close_request

    def _notify_state_change(self, state: str, adapter_name: Optional[str]) -> None:
        cb = self._on_state_change
        if cb is not None:
            try:
                cb(state, adapter_name)
            except Exception as exc:
                log.debug("State change callback failed: %s", exc)

    def _add_warning(self, msg: str) -> None:
        with self._lock:
            if msg and msg not in self._warnings:
                self._warnings.append(msg)
                self._warnings = self._warnings[-5:]

    def _has_dirty_snapshot(self) -> bool:
        return self._state_guard.read_dirty_snapshot() is not None

    def get_config(self) -> Dict[str, Any]:
        """Return saved user preferences (with DPAPI-decrypted password)."""
        try:
            cfg = self._config.load()
            return {"ok": True, "config": cfg, "error": None}
        except Exception as exc:
            log.error("get_config failed: %s", exc)
            return {
                "ok": False,
                "config": {
                    "ssid": "Drac-VPN",
                    "password": "",
                    "mode": "auto",
                    "last_adapter_id": "",
                    "share_mode": "ics",
                    "block_quic": False,
                    "target_mtu": DEFAULT_TARGET_MTU,
                    "enable_mss_clamp": False,
                    "enable_windivert_dns": False,
                    "dns_policy": "full_auto",
                    "preferred_ics_engine": "",
                    "has_saved_config": False,
                },
                "error": f"Failed to load saved configuration: {exc}",
            }

    def save_config(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Persist user preferences securely (never logs plaintext password)."""
        try:
            saved = self._config.save(data)
            return {"ok": True, "config": saved, "error": None}
        except Exception as exc:
            log.error("save_config failed: %s", exc)
            return {"ok": False, "error": f"Failed to save configuration: {exc}"}

    def get_preflight(self) -> Dict[str, Any]:
        """Return read-only preflight/conflict diagnostics and dirty snapshot flag."""
        try:
            auto_adapter, _, _ = detect_adapters()
            report = run_preflight_report(
                selected_adapter_name=auto_adapter.friendly_name if auto_adapter else "",
                selected_adapter_desc=auto_adapter.description if auto_adapter else "",
                state_guard=self._state_guard,
                require_ics=True,
            )
            return report
        except Exception as exc:
            log.error("get_preflight failed: %s", exc)
            return {
                "ok": False,
                "error": str(exc),
                "warnings": [],
                "dirty_snapshot": self._has_dirty_snapshot(),
            }

    def _restore_ics_from_snapshot(self, snap: Dict[str, Any], prior_bindings: List[Dict[str, Any]]) -> bool:
        """Undo only the crashed session's ICS pair and restore the bindings recorded before it.

        A dirty snapshot is recovered by a fresh process, so the in-memory session GUIDs are gone;
        the snapshot's adapter roles (vpn / hotspot) say which pair that was.
        """
        roles = {
            str(info.get("role") or ""): str(guid)
            for guid, info in (snap.get("adapters") or {}).items()
            if isinstance(info, dict)
        }
        return bool(
            self._ics.disable_ics(
                list(prior_bindings or []),
                session_guids={"vpn": roles.get("vpn"), "hotspot": roles.get("hotspot")},
            )
        )

    def recover_dirty_snapshot(self) -> Dict[str, Any]:
        """Restore prior OS network state from an abnormal-exit snapshot."""
        with self._op_lock:
            snap = self._state_guard.read_dirty_snapshot()
            if snap is None:
                return {"ok": True, "warnings": [], "message": "No dirty snapshot present."}
            ok, warnings = self._state_guard.restore_snapshot(
                snap,
                cleanup_firewall_fn=cleanup_orphan_rules,
                restore_ics_fn=lambda prior: self._restore_ics_from_snapshot(snap, prior),
                stop_hotspot_fn=lambda: self._hotspot.stop(reason="dirty_snapshot_recovery"),
                restore_services_fn=restore_paused_services,
            )
            return {"ok": ok, "warnings": warnings, "message": "Recovered previous network state."}

    def pause_vpn_services(self, service_names: List[str]) -> Dict[str, Any]:
        """Temporarily pause explicitly user-confirmed third-party VPN services for this session."""
        if not isinstance(service_names, list) or not service_names:
            return {"ok": False, "paused": [], "errors": ["No services specified."]}
        with self._op_lock:
            paused, errors = pause_conflicting_vpn_services(service_names)
            if paused:
                with self._lock:
                    for name in paused:
                        if name not in self._paused_services:
                            self._paused_services.append(name)
                    tracked = list(self._paused_services)
                self._state_guard.set_paused_services(tracked)
            return {"ok": bool(paused) and not errors, "paused": paused, "errors": errors}

    def _restore_tracked_services(self, service_names: List[str]) -> List[str]:
        targets = sorted({s for s in [*service_names, *self._paused_services] if s})
        if not targets:
            return []
        warns = restore_paused_services(targets)
        with self._lock:
            self._paused_services.clear()
        return warns

    def export_diagnostics(self) -> Dict[str, Any]:
        """Build and save a redacted diagnostic JSON bundle (never includes private keys)."""
        try:
            bundle = self._last_diag_bundle or build_redacted_diagnostic_bundle(
                failing_stage=self._failing_stage or "manual_export",
                last_hresult=self._ics.last_hresult,
                vpn_adapter=self._last_vpn_adapter,
                hotspot_adapter=self._last_hotspot_adapter,
                uplink_adapter=self._last_uplink_adapter,
                ics_connections=self._ics.last_connections_dump,
                extra=self._diag_extra({"warnings": list(self._warnings), "share_mode": self._share_mode}),
            )
            path = save_diagnostic_bundle(bundle)
            return {"ok": True, "path": path, "error": None}
        except Exception as exc:
            log.error("export_diagnostics failed: %s", exc)
            return {"ok": False, "path": None, "error": f"Failed to export diagnostics: {exc}"}

    def open_network_connections_helper(self) -> Dict[str, Any]:
        """Plan B: open ncpa.cpl, show exact VPN + hotspot names, and auto-continue once enabled."""
        ctx = dict(self._pending_external_ctx or {})
        vpn: Optional[NetworkAdapter] = ctx.get("vpn_adapter") or self._last_vpn_adapter
        uplink: Optional[NetworkAdapter] = ctx.get("uplink_adapter") or self._last_uplink_adapter
        hotspot: Optional[NetworkAdapter] = ctx.get("hotspot_adapter") or self._last_hotspot_adapter

        if vpn is None:
            auto_vpn, _, err = detect_adapters()
            if auto_vpn is None:
                return {"ok": False, "error": err or "No active VPN tunnel detected."}
            vpn = auto_vpn
        if uplink is None:
            uplink = find_physical_uplink_adapter(exclude_adapter_id=vpn.id)

        # Ensure Mobile Hotspot is active so the virtual adapter appears in ncpa.cpl
        if hotspot is None:
            cfg = self._config.load()
            ssid = str(ctx.get("ssid") or cfg.get("ssid") or "Drac-VPN")
            password = str(ctx.get("password") or cfg.get("password") or "")
            if password:
                hs_ok, _ = self._hotspot.start(ssid=ssid, password=password, preferred_adapter_id=vpn.id)
                if hs_ok:
                    hotspot = wait_for_hotspot_adapter(timeout=12.0, settle_delay=0.5)
            if hotspot is None:
                hotspot = find_hotspot_virtual_adapter()

        if hotspot is None:
            return {"ok": False, "error": "Start Mobile Hotspot first so its virtual adapter is visible in ncpa.cpl."}

        if not self._state_guard.has_active_snapshot:
            self._state_guard.capture_snapshot(
                uplink_guid=uplink.id if uplink else None,
                uplink_alias=uplink.friendly_name if uplink else None,
                vpn_guid=vpn.id,
                vpn_alias=vpn.friendly_name,
                hotspot_guid=hotspot.id,
                hotspot_alias=hotspot.friendly_name,
                ics_bindings=[],
                hotspot_was_on=False,
                mode="ics",
            )

        self._routing_guard.apply(uplink, vpn, hotspot, stage="ncpa_helper_pre")

        try:
            subprocess.Popen(["control.exe", "ncpa.cpl"])
        except Exception as exc:
            return {"ok": False, "error": f"Could not open ncpa.cpl: {exc}"}

        hint = (
            f"In Network Connections: open '{vpn.friendly_name}' -> Properties -> Sharing -> "
            f"check 'Allow other network users to connect', select '{hotspot.friendly_name}', and click OK."
        )
        with self._lock:
            self._waiting_external_ics = True
            self._external_ics_hint = hint
            self._last_error = None
            self._failing_stage = None

        self._ncpa_cancel_event.clear()
        threading.Thread(
            target=self._watch_external_ics_binding,
            args=(vpn, uplink, hotspot, ctx),
            name="DracNcpaWatcher",
            daemon=True,
        ).start()
        return {
            "ok": True,
            "vpn_name": vpn.friendly_name,
            "hotspot_name": hotspot.friendly_name,
            "message": hint,
        }

    def _watch_external_ics_binding(
        self,
        vpn: NetworkAdapter,
        uplink: Optional[NetworkAdapter],
        hotspot: NetworkAdapter,
        ctx: Dict[str, Any],
        timeout: float = 120.0,
        poll_interval: float = 1.0,
    ) -> None:
        """Poll EnumEveryConnection every 1s with clear lifecycle logging until OK or cancel/timeout."""
        t0 = time.monotonic()
        deadline = t0 + timeout
        poll_count = 0
        log.info(
            "[ncpa_watcher] Started for '%s' (%s) -> '%s' (%s) (timeout=%.0fs, poll=%.1fs).",
            vpn.friendly_name,
            vpn.id,
            hotspot.friendly_name,
            hotspot.id,
            timeout,
            poll_interval,
        )
        while not self._ncpa_cancel_event.is_set() and time.monotonic() < deadline:
            poll_count += 1
            ok, msg = self._ics.verify_sharing_pair(vpn.id, hotspot.id)
            if ok:
                log.info(
                    "[ncpa_watcher] Detected external ICS binding after %d poll(s) (%.1fs); auto-continuing.",
                    poll_count,
                    time.monotonic() - t0,
                )
                self._complete_after_external_ics(vpn, uplink, hotspot, ctx)
                return
            if poll_count == 1 or poll_count % 10 == 0:
                log.info(
                    "[ncpa_watcher] Polling (count=%d, elapsed=%.0fs): %s",
                    poll_count,
                    time.monotonic() - t0,
                    msg,
                )
            self._ncpa_cancel_event.wait(poll_interval)

        if self._ncpa_cancel_event.is_set():
            log.info("[ncpa_watcher] Cancelled after %d poll(s) (%.1fs).", poll_count, time.monotonic() - t0)
        else:
            log.warning("[ncpa_watcher] Timed out after %.0fs (%d polls).", timeout, poll_count)
        with self._lock:
            self._waiting_external_ics = False
            self._external_ics_hint = None

    def _local_dns_hint(self) -> str:
        """One actionable sentence for a failed local_dns_check, matching the DNS path in use."""
        if self._leak.dns_mode == "windivert_redirect":
            return (
                " The WinDivert DNS Redirect (Tier 2) fallback took over hotspot client DNS, "
                "but tunnel upstream DNS did not resolve either."
            )
        return (
            " The Windows DNS relay on 192.168.137.1:53 did not resolve; enable "
            "'WinDivert DNS Redirect (Tier 2)' or switch DNS to 'Full Auto' or 'No DNS (Bypass)' under Advanced and retry."
        )

    def _resolve_effective_dns_policy(
        self, dns_policy: str, vpn_adapter: NetworkAdapter
    ) -> Tuple[str, Optional[str]]:
        """Translate 'full_auto' into proxy-TUN bypass or WireGuard/OpenVPN Multi-DNS+fallback."""
        policy = str(dns_policy or "full_auto").strip().lower()
        if policy not in VALID_DNS_POLICIES:
            policy = "full_auto"
        if policy != "full_auto":
            return policy, None

        if is_self_dns_proxy_tunnel(vpn_adapter):
            return (
                "none",
                f"Full Auto: detected proxy-TUN tunnel '{vpn_adapter.friendly_name}'; "
                "using No-DNS mode (DNS checks bypassed).",
            )
        try:
            vpn_dns = get_dns_servers_for_interface(
                vpn_adapter.friendly_name, "IPv4", interface_guid=vpn_adapter.id
            )
        except Exception:
            vpn_dns = []
        if vpn_dns and is_self_dns_proxy_tunnel(vpn_adapter, vpn_dns):
            return (
                "none",
                f"Full Auto: detected internal tunnel DNS on '{vpn_adapter.friendly_name}'; "
                "using No-DNS mode (DNS checks bypassed).",
            )
        return "fallback", None

    def _run_health_gate(
        self,
        *,
        share_mode: str,
        vpn: NetworkAdapter,
        hotspot: NetworkAdapter,
        uplink: Optional[NetworkAdapter],
        enable_windivert_dns: bool,
        vpn_mtu: Optional[int] = None,
        dns_policy: str = "full_auto",
        skip_none_warning: bool = False,
    ) -> Tuple[HealthCheckResult, Optional[str]]:
        """Run the health gate; handle No-DNS bypass, Tier 2 fallback, and Auto->No-DNS fallback."""
        policy = str(dns_policy or "full_auto").strip().lower()
        if policy not in VALID_DNS_POLICIES:
            policy = "full_auto"

        gate_kwargs = dict(
            uplink_adapter=uplink,
            vpn_adapter=vpn,
            hotspot_adapter=hotspot,
            routing_guard=self._routing_guard,
            ics_manager=self._ics,
            expected_mtu=self._leak.applied_mtu,
        )
        if policy == "none":
            hc = run_health_check_gate(
                share_mode=share_mode,
                l3_nat_active=(self._l3_nat.is_active if share_mode == "nat" else None),
                skip_dns_checks=True,
                **gate_kwargs,
            )
            if hc.ok and not skip_none_warning:
                self._add_warning(
                    "No-DNS mode active: DNS checks and overrides are bypassed (hotspot uses OS/VPN default DNS)."
                )
            return hc, None

        if share_mode == "nat":
            hc = run_health_check_gate(
                share_mode="nat",
                l3_nat_active=self._l3_nat.is_active,
                dns_upstream=self._l3_nat.dns_upstream,
                **gate_kwargs,
            )
            if (
                not hc.ok
                and not self._start_cancel_event.is_set()
                and policy in ("fallback", "full_auto")
                and hc.failing_stage in ("host_dns_probe", "local_dns_check")
            ):
                return self._try_no_dns_fallback(
                    hc=hc,
                    relay_dns_error=None,
                    share_mode="nat",
                    gate_kwargs=gate_kwargs,
                )
            return hc, None

        hc = run_health_check_gate(
            share_mode=share_mode,
            dns_upstream=(self._leak.dns_servers or [DEFAULT_NAT_DNS])[0],
            **gate_kwargs,
        )
        relay_dns_error: Optional[str] = None
        if (
            not hc.ok
            and not self._start_cancel_event.is_set()
            and hc.failing_stage == "local_dns_check"
            and enable_windivert_dns
            and self._leak.dns_mode != "windivert_redirect"
        ):
            # The native Windows DNS relay on 192.168.137.1:53 failed its live check. Hand hotspot
            # client DNS to the opt-in Tier 2 fallback and verify the tunnel path it uses, instead
            # of re-probing the relay that was just bypassed.
            vpn_ips = get_adapter_ipv4_addresses(vpn.friendly_name)
            vpn_src = vpn_ips[0] if vpn_ips else None
            relay_dns_error = hc.error
            tier2_ok, tier2_err = self._leak.start_dns_redirector(
                vpn_ip=vpn_src,
                vpn_if_index=vpn.if_index,
                hotspot_if_index=hotspot.if_index,
                vpn_mtu=vpn_mtu,
            )
            if not tier2_ok:
                log.info("Tier 2 DNS fallback was not started (%s).", tier2_err)
            else:
                log.warning(
                    "Windows DNS relay on 192.168.137.1:53 failed its live check (%s); "
                    "WinDivert DNS Redirect (Tier 2) took over hotspot client DNS.",
                    relay_dns_error,
                )
                dns_pool = self._leak.dns_servers or [DEFAULT_NAT_DNS]
                hc = run_health_check_gate(
                    share_mode=share_mode,
                    # Late-bound on purpose: tests replace core.api_bridge._probe_vpn_bound_dns.
                    local_dns_fn=lambda: _probe_vpn_bound_dns(
                        direct_dns=dns_pool[0], source_ip=vpn_src, direct_dns_candidates=dns_pool
                    ),
                    **gate_kwargs,
                )
                if hc.ok:
                    self._add_warning(
                        "The Windows DNS relay on 192.168.137.1:53 failed its live check; hotspot "
                        "client DNS is served by the WinDivert DNS Redirect (Tier 2) fallback."
                    )
                    return hc, relay_dns_error

        if (
            not hc.ok
            and not self._start_cancel_event.is_set()
            and policy in ("fallback", "full_auto")
            and hc.failing_stage in ("host_dns_probe", "local_dns_check")
            and self._leak.dns_servers
        ):
            # Try persistently WITH Multi-DNS first (allow SharedAccess to pick up new DNS
            # after flushdns, then rotate primary DNS resolver) before falling back to No-DNS.
            log.info(
                "Initial Multi-DNS check failed (%s); settling and retrying with DNS before fallback...",
                hc.failing_stage,
            )
            if not self._start_cancel_event.wait(0.9) and self._leak.retry_upstream_dns(uplink, rotate=False):
                hc = run_health_check_gate(
                    share_mode=share_mode,
                    dns_upstream=(self._leak.dns_servers or [DEFAULT_NAT_DNS])[0],
                    **gate_kwargs,
                )
            if (
                not hc.ok
                and not self._start_cancel_event.is_set()
                and hc.failing_stage in ("host_dns_probe", "local_dns_check")
                and len(self._leak.dns_servers) > 1
                and self._leak.retry_upstream_dns(uplink, rotate=True)
                and not self._start_cancel_event.wait(0.7)
            ):
                hc = run_health_check_gate(
                    share_mode=share_mode,
                    dns_upstream=(self._leak.dns_servers or [DEFAULT_NAT_DNS])[0],
                    **gate_kwargs,
                )
            if hc.ok:
                return hc, relay_dns_error

        if (
            not hc.ok
            and not self._start_cancel_event.is_set()
            and policy in ("fallback", "full_auto")
            and hc.failing_stage in ("host_dns_probe", "local_dns_check")
        ):
            return self._try_no_dns_fallback(
                hc=hc,
                relay_dns_error=relay_dns_error,
                share_mode=share_mode,
                gate_kwargs=gate_kwargs,
            )
        return hc, relay_dns_error

    def _try_no_dns_fallback(
        self,
        *,
        hc: HealthCheckResult,
        relay_dns_error: Optional[str],
        share_mode: str,
        gate_kwargs: Dict[str, Any],
    ) -> Tuple[HealthCheckResult, Optional[str]]:
        """Switch to No-DNS fallback when DNS failed but tunnel IP/HTTPS connectivity is alive."""
        https_ok = bool(hc.checks.get("host_https_probe", {}).get("ok"))
        icmp_ok = bool(hc.checks.get("host_icmp_probe", {}).get("ok"))
        if not https_ok and hc.failing_stage == "host_dns_probe":
            https_ok, _ = _probe_https()
        if not https_ok and not icmp_ok:
            icmp_ok, _ = _probe_icmp()
        if not (https_ok or icmp_ok):
            return hc, relay_dns_error

        self._leak.switch_to_no_dns_bypass()
        bypass_hc = run_health_check_gate(
            share_mode=share_mode,
            l3_nat_active=(self._l3_nat.is_active if share_mode == "nat" else None),
            skip_dns_checks=True,
            **gate_kwargs,
        )
        if bypass_hc.ok:
            self._add_warning(
                "DNS verification failed while the VPN tunnel is reachable; switched to No-DNS fallback "
                "(OS/VPN DNS untouched). If client pages do not load, set DNS to 8.8.8.8/1.1.1.1 on the client."
            )
            return bypass_hc, relay_dns_error
        return hc, relay_dns_error

    def _complete_after_external_ics(
        self,
        vpn: NetworkAdapter,
        uplink: Optional[NetworkAdapter],
        hotspot: NetworkAdapter,
        ctx: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Finish routing guard, Tier 1 Multi-DNS, health check gate, and watchdog after ncpa.cpl."""
        with self._op_lock:
            if self._ncpa_cancel_event.is_set():
                return {"ok": False, "status": "Stopped", "error": "External ICS wait cancelled."}

            cfg = self._config.load()
            target_mtu = int(ctx.get("target_mtu", cfg.get("target_mtu", DEFAULT_TARGET_MTU)) or 0)
            block_quic = bool(ctx.get("block_quic", cfg.get("block_quic", False)))
            enable_mss_clamp = bool(ctx.get("enable_mss_clamp", cfg.get("enable_mss_clamp", False)))
            enable_windivert_dns = bool(ctx.get("enable_windivert_dns", cfg.get("enable_windivert_dns", False)))
            dns_policy = str(ctx.get("dns_policy", cfg.get("dns_policy", "full_auto")) or "full_auto").strip().lower()
            effective_dns_policy, full_auto_note = self._resolve_effective_dns_policy(dns_policy, vpn)
            if full_auto_note:
                self._add_warning(full_auto_note)
            norm_mode = str(ctx.get("mode") or "auto")

            with self._lock:
                self._waiting_external_ics = False
                self._external_ics_hint = None
                self._state = "connecting"

            self._routing_guard.apply(uplink, vpn, hotspot, stage="external_ics_post")
            try:
                leak_ok, leak_err = self._leak.enable(
                    vpn,
                    hotspot,
                    uplink_adapter=uplink,
                    target_mtu=target_mtu,
                    block_quic=block_quic,
                    enable_mss_clamp=enable_mss_clamp,
                    enable_windivert_dns=enable_windivert_dns,
                    dns_policy=effective_dns_policy,
                    skip_orphan_cleanup=True,
                )
            except TypeError:
                leak_ok, leak_err = self._leak.enable(
                    vpn,
                    hotspot,
                    uplink_adapter=uplink,
                    target_mtu=target_mtu,
                    block_quic=block_quic,
                    enable_mss_clamp=enable_mss_clamp,
                    enable_windivert_dns=enable_windivert_dns,
                )
            if not leak_ok:
                self._rollback_all(reason="external_ics_traffic_fix_failed")
                return self._fail_start(leak_err or "Failed to apply DNS/firewall rules.", stage="traffic_fix")
            for rule_warning in self._leak.pop_rule_warnings():
                self._add_warning(rule_warning)

            try:
                hc, _relay_dns_error = self._run_health_gate(
                    share_mode="ics",
                    vpn=vpn,
                    hotspot=hotspot,
                    uplink=uplink,
                    enable_windivert_dns=enable_windivert_dns,
                    dns_policy=effective_dns_policy,
                    skip_none_warning=bool(full_auto_note),
                )
            except TypeError:
                hc, _relay_dns_error = self._run_health_gate(
                    share_mode="ics",
                    vpn=vpn,
                    hotspot=hotspot,
                    uplink=uplink,
                    enable_windivert_dns=enable_windivert_dns,
                    dns_policy=effective_dns_policy,
                )
            if not hc.ok:
                self._rollback_all(reason=f"external_ics_hc:{hc.failing_stage}")
                err_text = hc.error or f"Health check failed ({hc.failing_stage})."
                if hc.failing_stage == "local_dns_check":
                    err_text += self._local_dns_hint()
                return self._fail_start(err_text, stage=f"health_check:{hc.failing_stage}")

            with self._lock:
                self._state = "active"
                self._active_adapter_name = vpn.display_name
                self._last_error = None
                self._failing_stage = None
                self._pending_external_ctx = None
            self._notify_state_change("active", vpn.friendly_name)
            self._watchdog.start(
                adapter_id=vpn.id,
                if_index=vpn.if_index,
                adapter_name=vpn.friendly_name,
                mode=norm_mode,
                share_mode="ics",
                uplink_adapter=uplink,
                vpn_adapter=vpn,
                hotspot_adapter=hotspot,
            )
            return {"ok": True, "status": "Active", "adapter_name": vpn.display_name, "dns_mode": self._leak.dns_mode}

    def get_adapters(self) -> Dict[str, Any]:
        """Enumerate Up adapters and detect active default-route VPN tunnel."""
        try:
            auto_adapter, adapters, err = detect_adapters()
            return {
                "ok": True,
                "auto_adapter": auto_adapter.to_dict() if auto_adapter else None,
                "adapters": [a.to_dict() for a in adapters],
                "error": err,
            }
        except Exception as exc:
            log.error("get_adapters failed: %s", exc, exc_info=True)
            return {
                "ok": False,
                "auto_adapter": None,
                "adapters": [],
                "error": f"Failed to inspect network adapters: {exc}",
            }

    def _run_pre_start_hygiene(self) -> None:
        """Automatically recover dirty snapshots, orphan rules, stuck ms_tcpip6, and stale GUIDs before Start."""
        # 1. Clear stale in-memory handles so GUIDs/connections are always resolved fresh
        self._last_hotspot_adapter = None
        self._last_vpn_adapter = None
        self._last_uplink_adapter = None
        self._pre_hotspot_ics_snapshot = []
        self._ics.reset_session_handles()

        # 2. Recover any leftover dirty snapshot automatically (skip if user just paused VPNs for this Start)
        dirty = self._state_guard.read_dirty_snapshot()
        if dirty is not None and not self._paused_services:
            log.warning("Pre-start hygiene: recovering dirty state snapshot automatically...")
            ok, warns = self._state_guard.restore_snapshot(
                dirty,
                cleanup_firewall_fn=cleanup_orphan_rules,
                restore_ics_fn=lambda prior: self._restore_ics_from_snapshot(dirty, prior),
                stop_hotspot_fn=lambda: self._hotspot.stop(reason="pre_start_dirty_recovery"),
                restore_services_fn=self._restore_tracked_services,
            )
            log.info("Pre-start dirty snapshot recovery: ok=%s, warnings=%s", ok, warns)

        # 3. Remove any orphan DracHotspot_* firewall rules (skip duplicate sweep right after clean boot sweep)
        if self._boot_rules_swept:
            self._boot_rules_swept = False
        else:
            cleanup_orphan_rules()

        # 4. Re-enable ms_tcpip6 on any existing Up hotspot virtual adapter stuck Disabled from a crash
        re_enabled_any = False
        for hs in list_hotspot_virtual_adapters():
            v6_state = get_ipv6_binding_enabled(hs.friendly_name)
            if v6_state is False:
                ok_v6, err_v6 = set_ipv6_binding_enabled(hs.friendly_name, True)
                if ok_v6:
                    log.info("Pre-start hygiene: re-enabled stuck ms_tcpip6 on '%s'.", hs.friendly_name)
                    re_enabled_any = True
                else:
                    log.warning("Pre-start hygiene: failed re-enabling ms_tcpip6 on '%s': %s", hs.friendly_name, err_v6)
        if re_enabled_any:
            time.sleep(0.5)

    def _run_recovery_cycle(
        self,
        ssid: str,
        password: str,
        target_adapter: NetworkAdapter,
        uplink_adapter: Optional[NetworkAdapter],
    ) -> Tuple[bool, Optional[NetworkAdapter], Optional[str]]:
        """Guarded single paired reset cycle: stop hotspot -> stop icssvc+SharedAccess -> start both -> retry fresh COM."""
        log.warning(
            "[recovery=1/1] Running guarded paired icssvc+SharedAccess recovery cycle (hresult=%s)...",
            f"0x{self._ics.last_hresult & 0xFFFFFFFF:08X}" if self._ics.last_hresult is not None else "None",
        )

        # 1. Stop hotspot cleanly FIRST so services are never reset mid-hotspot
        stop_ok, stop_err = self._hotspot.stop(reason="recovery_pre_stop")
        if not stop_ok:
            log.warning(
                "[recovery=1/1] Hotspot did not confirm OFF (%s); skipping paired service reset.",
                stop_err,
            )
            return False, None, f"Could not stop Mobile Hotspot before ICS recovery: {stop_err}"
        time.sleep(0.6)

        # 2. Stop BOTH icssvc AND SharedAccess together, wait ~2s, then start SharedAccess -> icssvc
        rst_ok, rst_err = paired_reset_ics_services(timeout=10.0, settle_seconds=2.0)
        if not rst_ok:
            return False, None, rst_err or "Failed to reset icssvc and SharedAccess services."

        # 3. Verify core dependencies + auto-repair Disabled StartType if needed
        dep_ok, dep_report, dep_err = log_and_repair_ics_services(state_guard=self._state_guard)
        self._ics._last_service_report = dep_report
        if not dep_ok:
            return False, None, dep_err

        # 4. Start Mobile Hotspot once
        hs_ok, hs_err = self._hotspot.start(
            ssid=ssid,
            password=password,
            preferred_adapter_id=target_adapter.id,
        )
        if not hs_ok:
            return False, None, hs_err or "Unable to restart Windows Mobile Hotspot."

        # 5. Re-detect fresh virtual adapter holding 192.168.137.1/24 (settle ~1.5s)
        fresh_hotspot = wait_for_hotspot_adapter(timeout=15.0, settle_delay=1.5)
        if fresh_hotspot is None:
            return False, None, "Mobile Hotspot restarted, but its virtual Wi-Fi adapter did not appear."

        # 6. Apply anti-loop IPv4 Forwarding guard (never flips Wi-Fi IPv6 Forwarding)
        self._routing_guard.apply(uplink_adapter, target_adapter, fresh_hotspot, stage="recovery_post_hotspot_on")

        # 7. Retry ICS bind with a fresh DispatchEx('HNetCfg.HNetShare') instance
        ics_ok, ics_err = self._ics.enable_ics(target_adapter, fresh_hotspot)
        if not ics_ok:
            return False, fresh_hotspot, ics_err or "Failed to configure Internet Connection Sharing."

        return True, fresh_hotspot, None

    def _stop_all_helpers(self) -> None:
        """Stop WinDivert L3 NAT, DNS redirector/forwarder, and MSS clamp helpers."""
        try:
            self._l3_nat.stop()
        except Exception as exc:
            log.debug("L3 NAT stop warning: %s", exc)
        self._leak.stop_helpers()

    def _resolve_ranked_dns(self, vpn_adapter: NetworkAdapter) -> List[str]:
        """Build multi-DNS pool for vpn_adapter and put live-responsive servers first."""
        vpn_ips = get_adapter_ipv4_addresses(vpn_adapter.friendly_name)
        vpn_src = vpn_ips[0] if vpn_ips else None
        vpn_dns_list = get_dns_servers_for_interface(
            vpn_adapter.friendly_name, "IPv4", interface_guid=vpn_adapter.id
        )
        candidates = build_upstream_dns_list(vpn_dns_list)
        return rank_working_dns_servers(candidates, source_ip=vpn_src)

    def _start_l3_nat(
        self,
        *,
        vpn_adapter: NetworkAdapter,
        hotspot_adapter: NetworkAdapter,
        block_quic: bool,
        vpn_mtu_override: Optional[int] = None,
        ranked_dns: Optional[List[str]] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Start pure WinDivert L3 NAT router directly from hotspot -> VPN tunnel."""
        vpn_ips = get_adapter_ipv4_addresses(vpn_adapter.friendly_name)
        if not vpn_ips:
            return False, f"VPN adapter '{vpn_adapter.friendly_name}' has no IPv4 address for WinDivert L3 NAT."
        vpn_ip = vpn_ips[0]
        dns_list = ranked_dns if ranked_dns else self._resolve_ranked_dns(vpn_adapter)
        dns_upstream = dns_list[0] if dns_list else DEFAULT_NAT_DNS
        if vpn_mtu_override:
            eff_mtu = vpn_mtu_override
        else:
            st = get_net_ip_interface_state(vpn_adapter.id, "IPv4", interface_alias=vpn_adapter.friendly_name)
            eff_mtu = st.get("nl_mtu") if st else 1420
        return self._l3_nat.start(
            vpn_ip=vpn_ip,
            vpn_if_index=vpn_adapter.if_index,
            hotspot_if_index=hotspot_adapter.if_index,
            dns_upstream=dns_upstream,
            vpn_mtu=eff_mtu,
            block_quic=block_quic,
        )

    def _can_try_l3_nat(self, vpn_adapter: NetworkAdapter) -> bool:
        """Return True when vpn_adapter has a live IPv4 address suitable for WinDivert L3 NAT."""
        return bool(get_adapter_ipv4_addresses(vpn_adapter.friendly_name))

    def start_hotspot(
        self,
        ssid: str,
        password: str,
        adapter_id: str,
        mode: str = "auto",
        caller: str = "ui",
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Run serialized, snapshot-guarded startup pipeline with Health Check Gate."""
        if not self._op_lock.acquire(blocking=False):
            log.warning("[start_hotspot caller=%s] Rejected overlapping operation.", caller)
            return {
                "ok": False,
                "status": "Active" if self._state == "active" else "Stopped",
                "adapter_name": self._active_adapter_name,
                "error": "Hotspot operation already in progress.",
                "failing_stage": "concurrency_guard",
            }

        try:
            t_start = time.monotonic()
            self._ncpa_cancel_event.set()
            saved_cfg = self._config.load()
            opts = options if isinstance(options, dict) else {}
            share_mode = str(opts.get("share_mode") or saved_cfg.get("share_mode") or "ics").strip().lower()
            if share_mode not in ("ics", "nat", "ics_only", "proxy"):
                share_mode = "ics"
            block_quic = bool(opts.get("block_quic", saved_cfg.get("block_quic", False)))
            enable_mss_clamp = bool(opts.get("enable_mss_clamp", saved_cfg.get("enable_mss_clamp", False)))
            enable_windivert_dns = bool(
                opts.get("enable_windivert_dns", saved_cfg.get("enable_windivert_dns", False))
            )
            raw_dns_policy = str(
                opts.get("dns_policy", saved_cfg.get("dns_policy", "full_auto")) or "full_auto"
            ).strip().lower()
            dns_policy = raw_dns_policy if raw_dns_policy in VALID_DNS_POLICIES else "full_auto"
            preferred_ics_engine = str(saved_cfg.get("preferred_ics_engine") or "").strip()
            try:
                raw_mtu = int(opts.get("target_mtu", saved_cfg.get("target_mtu", DEFAULT_TARGET_MTU)))
                target_mtu = 0 if raw_mtu <= 0 else max(576, min(1500, raw_mtu))
            except (TypeError, ValueError):
                target_mtu = DEFAULT_TARGET_MTU
            vpn_mtu_override = opts.get("vpn_mtu")
            vpn_mtu_int = int(vpn_mtu_override) if vpn_mtu_override else None

            log.info(
                "[start_hotspot caller=%s] mode=%s share_mode=%s dns_policy=%s block_quic=%s mtu=%d windivert_dns=%s adapter_id=%s",
                caller,
                mode,
                share_mode,
                dns_policy,
                block_quic,
                target_mtu,
                enable_windivert_dns,
                adapter_id,
            )

            with self._lock:
                if self._state in ("connecting", "active"):
                    return {
                        "ok": False,
                        "status": "Active" if self._state == "active" else "Stopped",
                        "adapter_name": self._active_adapter_name,
                        "error": "Hotspot operation already active or in progress.",
                        "failing_stage": "already_active",
                    }
                self._start_cancel_event.clear()
                self._cancelled_rollback_done = False
                self._state = "connecting"
                self._share_mode = share_mode
                self._last_error = None
                self._failing_stage = None
                self._warnings = []
                self._last_diag_bundle = None
                self._notify_state_change("connecting", None)

            def _abort_if_cancelled(step_name: str) -> Optional[Dict[str, Any]]:
                if not self._start_cancel_event.is_set():
                    return None
                log.info("[start_hotspot] Cancelled by user during '%s'; rolling back...", step_name)
                self._rollback_all(reason=f"cancelled:{step_name}")
                with self._lock:
                    self._cancelled_rollback_done = True
                return self._fail_start("Hotspot startup cancelled.", stage="cancelled")

            # 1. Credential validation & save
            valid, cred_err = self._hotspot.validate_credentials(ssid, password)
            if not valid:
                return self._fail_start(cred_err or "Invalid hotspot credentials.", stage="credentials")

            norm_mode = (mode or "auto").strip().lower()
            try:
                cfg_payload: Dict[str, Any] = {
                    "ssid": ssid.strip(),
                    "password": password,
                    "mode": norm_mode if norm_mode in ("auto", "manual") else "auto",
                    "share_mode": share_mode,
                    "block_quic": block_quic,
                    "target_mtu": target_mtu,
                    "enable_mss_clamp": enable_mss_clamp,
                    "enable_windivert_dns": enable_windivert_dns,
                    "dns_policy": dns_policy,
                }
                if norm_mode == "manual" and adapter_id:
                    cfg_payload["last_adapter_id"] = adapter_id
                self._config.save(cfg_payload)
            except Exception as exc:
                log.warning("Non-fatal config save warning: %s", exc)

            # 2. Automatic pre-start hygiene (recover dirty snapshot, orphan rules, stuck ms_tcpip6, stale GUIDs)
            self._run_pre_start_hygiene()

            # 2b. Pre-flight check & conflict warnings
            pre_ok, pre_err = run_preflight()
            if not pre_ok:
                return self._fail_start(pre_err or "System pre-flight check failed.", stage="preflight")

            # 3. Resolve VPN tunnel & physical uplink dynamically (never hardcoded)
            target_adapter: Optional[NetworkAdapter] = None
            if norm_mode == "auto":
                auto_adapter, _, detect_err = detect_adapters()
                if auto_adapter is None:
                    return self._fail_start(detect_err or "No active VPN tunnel detected.", stage="detect_vpn")
                target_adapter = auto_adapter
            else:
                if not adapter_id:
                    return self._fail_start("No network adapter selected.", stage="detect_vpn")
                target_adapter = find_adapter_by_id(adapter_id)
                if target_adapter is None:
                    return self._fail_start("Selected network adapter is no longer connected.", stage="detect_vpn")

            uplink_adapter = find_physical_uplink_adapter(exclude_adapter_id=target_adapter.id)
            self._last_vpn_adapter = target_adapter
            self._last_uplink_adapter = uplink_adapter
            effective_dns_policy, full_auto_note = self._resolve_effective_dns_policy(dns_policy, target_adapter)
            if full_auto_note:
                self._add_warning(full_auto_note)

            cancelled_res = _abort_if_cancelled("pre_hotspot_start")
            if cancelled_res:
                return cancelled_res

            # Collect non-fatal conflict warnings (capability & orphan rules already checked above)
            needs_ics = share_mode in ("ics", "ics_only")
            try:
                pre_report = run_preflight_report(
                    selected_adapter_name=target_adapter.friendly_name,
                    selected_adapter_desc=target_adapter.description,
                    state_guard=self._state_guard,
                    require_ics=needs_ics,
                    skip_capability_check=True,
                    skip_orphan_check=True,
                )
            except TypeError:
                pre_report = run_preflight_report(
                    selected_adapter_name=target_adapter.friendly_name,
                    selected_adapter_desc=target_adapter.description,
                    state_guard=self._state_guard,
                    require_ics=needs_ics,
                )
            for w in pre_report.get("warnings", []):
                self._add_warning(w)

            # 4. Atomic snapshot BEFORE mutating any Windows network state (single COM pass)
            hs_status_before, _ = self._hotspot.get_status()
            hotspot_was_on = hs_status_before == "On"
            if needs_ics:
                try:
                    prior_ics = self._ics.get_sharing_bindings(capture_dump=True)
                except TypeError:
                    prior_ics = self._ics.get_sharing_bindings()
                self._pre_hotspot_ics_snapshot = list(self._ics.last_connections_dump)
            else:
                prior_ics = []
                self._pre_hotspot_ics_snapshot = []
            self._state_guard.capture_snapshot(
                uplink_guid=uplink_adapter.id if uplink_adapter else None,
                uplink_alias=uplink_adapter.friendly_name if uplink_adapter else None,
                vpn_guid=target_adapter.id,
                vpn_alias=target_adapter.friendly_name,
                ics_bindings=prior_ics,
                hotspot_was_on=hotspot_was_on,
                mode=share_mode,
            )
            if self._paused_services:
                self._state_guard.set_paused_services(self._paused_services)

            # 5. Start Windows Mobile Hotspot
            hs_ok, hs_err = self._hotspot.start(
                ssid=ssid,
                password=password,
                preferred_adapter_id=target_adapter.id,
            )
            if not hs_ok:
                self._restore_tracked_services([])
                self._state_guard.clear_snapshot()
                return self._fail_start(hs_err or "Unable to start Windows Mobile Hotspot.", stage="start_hotspot")

            # 6. Wait for virtual hotspot adapter (Up + 192.168.137.1/24)
            cancelled_res = _abort_if_cancelled("post_hotspot_start")
            if cancelled_res:
                return cancelled_res

            try:
                hotspot_adapter = wait_for_hotspot_adapter(timeout=15.0, cancel_event=self._start_cancel_event)
            except TypeError:
                hotspot_adapter = wait_for_hotspot_adapter(timeout=15.0)

            cancelled_res = _abort_if_cancelled("wait_hotspot_adapter")
            if cancelled_res:
                return cancelled_res

            if hotspot_adapter is None:
                self._rollback_all(reason="hotspot_adapter_timeout")
                return self._fail_start(
                    "Mobile Hotspot started, but its virtual Wi-Fi adapter did not appear in time.",
                    stage="wait_hotspot_adapter",
                )
            self._last_hotspot_adapter = hotspot_adapter
            self._state_guard.update_snapshot_hotspot(hotspot_adapter.id, hotspot_adapter.friendly_name)

            # 7. Share via ICS / WinDivert L3 NAT / Proxy
            ranked_dns: List[str] = []

            def _get_ranked_dns() -> List[str]:
                nonlocal ranked_dns
                if not ranked_dns and effective_dns_policy != "none":
                    ranked_dns = self._resolve_ranked_dns(target_adapter)
                return ranked_dns

            proxy_ports: Optional[Tuple[int, int]] = None
            active_share_mode = "ics" if share_mode == "ics_only" else share_mode
            if share_mode == "nat":
                self._routing_guard.apply(
                    uplink_adapter, target_adapter, hotspot_adapter, stage="post_hotspot_on_nat"
                )
                nat_ok, nat_err = self._start_l3_nat(
                    vpn_adapter=target_adapter,
                    hotspot_adapter=hotspot_adapter,
                    block_quic=block_quic,
                    vpn_mtu_override=vpn_mtu_int,
                    ranked_dns=_get_ranked_dns(),
                )
                if not nat_ok:
                    cancelled_res = _abort_if_cancelled("l3_nat_start")
                    if cancelled_res:
                        return cancelled_res
                    self._capture_diag("l3_nat_start", target_adapter, hotspot_adapter, uplink_adapter)
                    self._rollback_all(reason="l3_nat_start_failed")
                    return self._fail_start(nat_err or "Failed to start WinDivert L3 NAT.", stage="l3_nat_start")
                active_share_mode = "nat"
                with self._lock:
                    self._share_mode = "nat"
            elif share_mode in ("ics", "ics_only"):
                # 7a. Apply anti-loop Forwarding guard right after Mobile Hotspot turns ON
                self._routing_guard.apply(
                    uplink_adapter, target_adapter, hotspot_adapter, stage="post_hotspot_on"
                )
                cancelled_res = _abort_if_cancelled("pre_ics_bind")
                if cancelled_res:
                    return cancelled_res

                # 7b. Bind ICS without any dialog (Windows' own pairing -> COM -> HomeNet flag repair ->
                #     other-bitness COM). On auto ('ics') mode a rejected binding falls back to
                #     WinDivert L3 NAT when the VPN adapter can carry it; 'ics_only' never does.
                nat_fallback_ready = (share_mode == "ics") and self._can_try_l3_nat(target_adapter)
                prefer_other = preferred_ics_engine.startswith("powershell_com_")
                native_wait = 0.0 if prefer_other else None
                try:
                    if prefer_other:
                        ics_ok, ics_err = self._ics.enable_ics(
                            target_adapter,
                            hotspot_adapter,
                            native_wait_seconds=native_wait,
                            prefer_other_bitness=True,
                            cancel_event=self._start_cancel_event,
                        )
                    else:
                        ics_ok, ics_err = self._ics.enable_ics(
                            target_adapter,
                            hotspot_adapter,
                            cancel_event=self._start_cancel_event,
                        )
                except TypeError:
                    if prefer_other:
                        try:
                            ics_ok, ics_err = self._ics.enable_ics(
                                target_adapter,
                                hotspot_adapter,
                                native_wait_seconds=0.0,
                                prefer_other_bitness=True,
                            )
                        except TypeError:
                            ics_ok, ics_err = self._ics.enable_ics(target_adapter, hotspot_adapter)
                    else:
                        ics_ok, ics_err = self._ics.enable_ics(target_adapter, hotspot_adapter)

                cancelled_res = _abort_if_cancelled("ics_bind")
                if cancelled_res:
                    return cancelled_res

                if ics_ok and self._ics.last_bind_engine and self._ics.last_bind_engine != preferred_ics_engine:
                    try:
                        self._config.save({"preferred_ics_engine": self._ics.last_bind_engine})
                    except Exception:
                        pass

                # Auto mode keeps the hotspot working whenever Windows ICS could not be enabled at all
                # (any HRESULT, or the adapter missing from the ICS enumeration). The only exception is
                # the service check: without SharedAccess the Mobile Hotspot has no DHCP either, so a
                # NAT fallback could not help.
                ics_services_ok = self._ics.last_failed_stage != "service_check"
                if not ics_ok and nat_fallback_ready and ics_services_ok:
                    last_hr = self._ics.last_hresult
                    hr_hex = f"0x{last_hr & 0xFFFFFFFF:08X}" if last_hr is not None else "no-hresult"
                    log.warning(
                        "Windows ICS could not be enabled (hresult=%s, stage=%s, engine=%s); "
                        "automatically switching to WinDivert L3 NAT (ICS-free)...",
                        hr_hex,
                        self._ics.last_failed_stage,
                        self._ics.last_failed_engine,
                    )
                    nat_ok, nat_err = self._start_l3_nat(
                        vpn_adapter=target_adapter,
                        hotspot_adapter=hotspot_adapter,
                        block_quic=block_quic,
                        vpn_mtu_override=vpn_mtu_int,
                        ranked_dns=_get_ranked_dns(),
                    )
                    if nat_ok:
                        active_share_mode = "nat"
                        ics_ok = True
                        ics_err = None
                        with self._lock:
                            self._share_mode = "nat"
                        self._add_warning(
                            f"Windows ICS could not be enabled ({hr_hex}, stage={self._ics.last_failed_stage}); "
                            "switched automatically to WinDivert L3 NAT."
                        )
                    else:
                        ics_err = f"{ics_err} | WinDivert NAT fallback failed: {nat_err}"

                if not ics_ok:
                    # Do NOT auto-run the slow 30s paired icssvc+SharedAccess reset on the default path
                    # once the GUI-free ladder + NAT fallback have already run; log Event Log errors only
                    # on real failure.
                    if self._ics.last_hresult in (HRESULT_ICS_FAILED_0x80040201, HRESULT_ERROR_BUSY_0x800700AA):
                        self._ics.log_recent_event_log_errors(minutes_back=5)
                        if getattr(self, "_auto_paired_reset", False):
                            rec_ok, rec_hs, rec_err = self._run_recovery_cycle(
                                ssid=ssid,
                                password=password,
                                target_adapter=target_adapter,
                                uplink_adapter=uplink_adapter,
                            )
                            if rec_ok and rec_hs is not None:
                                hotspot_adapter = rec_hs
                                self._last_hotspot_adapter = rec_hs
                                ics_ok = True
                                ics_err = None
                            else:
                                ics_err = rec_err or ics_err

                    if not ics_ok:
                        self._pending_external_ctx = {
                            "vpn_adapter": target_adapter,
                            "uplink_adapter": uplink_adapter,
                            "hotspot_adapter": hotspot_adapter,
                            "ssid": ssid,
                            "password": password,
                            "mode": norm_mode,
                            "target_mtu": target_mtu,
                            "block_quic": block_quic,
                            "enable_mss_clamp": enable_mss_clamp,
                            "enable_windivert_dns": enable_windivert_dns,
                            "dns_policy": dns_policy,
                        }
                        fail_stage = f"ics:{self._ics.last_failed_stage or 'bind'}"
                        self._capture_diag(
                            fail_stage,
                            target_adapter,
                            hotspot_adapter,
                            uplink_adapter,
                            extra={
                                "pre_hotspot_ics_connections": self._pre_hotspot_ics_snapshot,
                                "post_hotspot_ics_connections": self._ics.last_connections_dump,
                                "service_repair_report": self._ics.last_service_report,
                            },
                        )
                        self._rollback_all(reason="ics_bind_failed")
                        return self._fail_start(
                            ics_err or "Failed to configure Internet Connection Sharing.",
                            stage=fail_stage,
                        )

                # 7c. Re-apply anti-loop Forwarding guard AFTER ICS EnableSharing / NAT setup succeeds
                if active_share_mode == "ics":
                    self._routing_guard.apply(
                        uplink_adapter, target_adapter, hotspot_adapter, stage="post_ics_enable"
                    )
            else:
                vpn_ips = get_adapter_ipv4_addresses(target_adapter.friendly_name)
                vpn_src = vpn_ips[0] if vpn_ips else None
                px_ok, px_err = self._proxy.start(vpn_source_ip=vpn_src)
                if not px_ok:
                    self._rollback_all(reason="proxy_start_failed")
                    return self._fail_start(px_err or "Failed to start Proxy Mode relay.", stage="proxy_start")
                proxy_ports = (DEFAULT_HTTP_PROXY_PORT, DEFAULT_SOCKS5_PROXY_PORT)
                self._add_warning(
                    f"Proxy Mode active: HTTP {self._proxy.http_endpoint} / SOCKS5 {self._proxy.socks_endpoint}. "
                    "Some mobile apps and raw UDP traffic may bypass manual HTTP proxy settings."
                )

            # 8. Client traffic reliability: optional MTU, IPv6 isolation, scoped rules, Tier 1/2/NAT transparent DNS
            cancelled_res = _abort_if_cancelled("pre_traffic_fix")
            if cancelled_res:
                return cancelled_res

            resolved_dns = _get_ranked_dns()
            try:
                leak_ok, leak_err = self._leak.enable(
                    target_adapter,
                    hotspot_adapter,
                    uplink_adapter=uplink_adapter,
                    target_mtu=target_mtu,
                    vpn_mtu_override=vpn_mtu_int,
                    block_quic=block_quic,
                    enable_mss_clamp=enable_mss_clamp,
                    enable_windivert_dns=enable_windivert_dns,
                    proxy_ports=proxy_ports,
                    l3_nat_active=(active_share_mode == "nat"),
                    dns_policy=effective_dns_policy,
                    dns_servers_override=resolved_dns or None,
                    skip_orphan_cleanup=True,
                )
            except TypeError:
                leak_ok, leak_err = self._leak.enable(
                    target_adapter,
                    hotspot_adapter,
                    uplink_adapter=uplink_adapter,
                    target_mtu=target_mtu,
                    vpn_mtu_override=vpn_mtu_int,
                    block_quic=block_quic,
                    enable_mss_clamp=enable_mss_clamp,
                    enable_windivert_dns=enable_windivert_dns,
                    proxy_ports=proxy_ports,
                    l3_nat_active=(active_share_mode == "nat"),
                )
            cancelled_res = _abort_if_cancelled("traffic_fix")
            if cancelled_res:
                return cancelled_res

            if not leak_ok:
                self._capture_diag("traffic_fix", target_adapter, hotspot_adapter, uplink_adapter)
                self._rollback_all(reason="traffic_fix_failed")
                return self._fail_start(
                    leak_err or "Failed to apply DNS/MTU/firewall rules.", stage="traffic_fix"
                )
            for rule_warning in self._leak.pop_rule_warnings():
                self._add_warning(rule_warning)

            # 9. End-to-End Health Check Gate (No Fake Green Status!)
            try:
                hc, relay_dns_error = self._run_health_gate(
                    share_mode=active_share_mode,
                    vpn=target_adapter,
                    hotspot=hotspot_adapter,
                    uplink=uplink_adapter,
                    enable_windivert_dns=enable_windivert_dns,
                    vpn_mtu=vpn_mtu_int,
                    dns_policy=effective_dns_policy,
                    skip_none_warning=bool(full_auto_note),
                )
            except TypeError:
                hc, relay_dns_error = self._run_health_gate(
                    share_mode=active_share_mode,
                    vpn=target_adapter,
                    hotspot=hotspot_adapter,
                    uplink=uplink_adapter,
                    enable_windivert_dns=enable_windivert_dns,
                    vpn_mtu=vpn_mtu_int,
                    dns_policy=effective_dns_policy,
                )

            cancelled_res = _abort_if_cancelled("health_check")
            if cancelled_res:
                return cancelled_res

            if not hc.ok:
                fail_stage = f"health_check:{hc.failing_stage or 'unknown'}"
                self._capture_diag(
                    fail_stage,
                    target_adapter,
                    hotspot_adapter,
                    uplink_adapter,
                    extra={
                        "health_checks": hc.checks,
                        "dns_mode": self._leak.dns_mode,
                        "dns_servers": self._leak.dns_servers,
                        "relay_dns_error": relay_dns_error,
                    },
                )
                err_text = hc.error or f"Health check failed at stage '{hc.failing_stage}'."
                if hc.failing_stage == "local_dns_check":
                    err_text += self._local_dns_hint()
                self._rollback_all(reason=fail_stage)
                return self._fail_start(err_text, stage=fail_stage)

            # 10. Commit Active state & launch self-healing Watchdog (atomic cancel check)
            with self._lock:
                if self._start_cancel_event.is_set():
                    cancel_pending = True
                else:
                    cancel_pending = False
                    self._state = "active"
                    self._active_adapter_name = target_adapter.display_name
                    self._last_error = None
                    self._failing_stage = None
                    tray_label = target_adapter.friendly_name
                    warnings_out = list(self._warnings)

            if cancel_pending:
                return _abort_if_cancelled("commit_active") or self._fail_start(
                    "Hotspot startup cancelled.", stage="cancelled"
                )

            self._notify_state_change("active", tray_label)

            self._watchdog.start(
                adapter_id=target_adapter.id,
                if_index=target_adapter.if_index,
                adapter_name=target_adapter.friendly_name,
                mode=norm_mode,
                share_mode=active_share_mode,
                uplink_adapter=uplink_adapter,
                vpn_adapter=target_adapter,
                hotspot_adapter=hotspot_adapter,
            )

            bind_engine_out = (
                "windivert_l3_nat" if active_share_mode == "nat" else self._ics.last_bind_engine
            )
            log.info(
                "[timing] Drac hotspot ACTIVE (verified) in %.0fms: SSID='%s', Adapter='%s', share=%s, engine=%s, mtu=%s, dns=%s",
                (time.monotonic() - t_start) * 1000.0,
                ssid.strip(),
                target_adapter.display_name,
                active_share_mode,
                bind_engine_out,
                self._leak.applied_mtu,
                self._leak.dns_mode,
            )
            return {
                "ok": True,
                "status": "Active",
                "adapter_name": target_adapter.display_name,
                "share_mode": active_share_mode,
                "bind_engine": bind_engine_out,
                "warnings": warnings_out,
                "dns_mode": self._leak.dns_mode,
                "dns_servers": self._leak.dns_servers,
                "error": None,
                "failing_stage": None,
            }
        except Exception as exc:
            log.error("Unhandled error during start_hotspot: %s", exc, exc_info=True)
            self._capture_diag(
                "unhandled_exception",
                self._last_vpn_adapter,
                self._last_hotspot_adapter,
                self._last_uplink_adapter,
                extra={"exception": str(exc)},
            )
            self._rollback_all(reason="start_unhandled_exception")
            return self._fail_start(f"Unexpected error starting hotspot: {exc}", stage="unhandled_exception")
        finally:
            self._op_lock.release()

    def stop_hotspot(self, caller: str = "ui") -> Dict[str, Any]:
        """Cancel any in-flight startup / Stop Watchdog and run fast batched teardown."""
        t0 = time.monotonic()
        log.info("[stop_hotspot caller=%s] Requested.", caller)
        self._ncpa_cancel_event.set()
        self._start_cancel_event.set()
        with self._op_lock:
            with self._lock:
                skip_rollback = (
                    caller == "ui_cancel"
                    and self._cancelled_rollback_done
                    and self._state == "idle"
                    and not self._state_guard.has_active_snapshot
                )
                self._cancelled_rollback_done = False
                self._waiting_external_ics = False
                self._external_ics_hint = None
                self._watchdog.stop()
                t_wd = time.monotonic()
                if not skip_rollback:
                    self._rollback_all(reason=f"stop_hotspot:{caller}")
                self._state = "idle"
                self._active_adapter_name = None
                self._last_error = None
                self._failing_stage = None

        self._notify_state_change("idle", None)
        log.info(
            "[timing] [stop_hotspot caller=%s] Completed in %.0fms (watchdog_stop=%.0fms).",
            caller,
            (time.monotonic() - t0) * 1000.0,
            (t_wd - t0) * 1000.0,
        )
        return {"ok": True, "status": "Stopped", "error": None}

    def get_status(self) -> Dict[str, Any]:
        """Return live state, bound adapter, leak protection, warnings, client count, and diagnostics."""
        with self._lock:
            state = self._state
            adapter_name = self._active_adapter_name
            leak_on = self._leak.is_active
            last_error = self._last_error
            failing_stage = self._failing_stage
            warnings = list(self._warnings)
            share_mode = self._share_mode

        client_count = self._watchdog.client_count if state == "active" else 0
        if state == "active" and client_count == 0:
            _, live_clients = self._hotspot.get_status()
            client_count = live_clients

        return {
            "state": state,
            "share_mode": share_mode,
            "adapter_name": adapter_name,
            "leak_protection": leak_on,
            "client_count": client_count,
            "last_error": last_error,
            "failing_stage": failing_stage,
            "warnings": warnings,
            "applied_mtu": self._leak.applied_mtu,
            "dns_mode": self._leak.dns_mode,
            "dns_servers": self._leak.dns_servers,
            "bind_engine": "windivert_l3_nat" if share_mode == "nat" else self._ics.last_bind_engine,
            "nat_stats": self._l3_nat.stats if self._l3_nat.is_active else None,
            "waiting_external_ics": self._waiting_external_ics,
            "external_ics_hint": self._external_ics_hint,
            "proxy_http": self._proxy.http_endpoint if self._proxy.is_running else None,
            "proxy_socks": self._proxy.socks_endpoint if self._proxy.is_running else None,
            "has_dirty_snapshot": self._has_dirty_snapshot(),
        }

    def window_minimize(self) -> Dict[str, Any]:
        if self._window is not None:
            try:
                self._window.minimize()
                return {"ok": True}
            except Exception as exc:
                log.error("window_minimize failed: %s", exc)
                return {"ok": False, "error": str(exc)}
        return {"ok": False, "error": "No active window."}

    def window_hide_to_tray(self) -> Dict[str, Any]:
        if self._window is not None:
            try:
                self._window.hide()
                return {"ok": True}
            except Exception as exc:
                log.error("window_hide_to_tray failed: %s", exc)
                return {"ok": False, "error": str(exc)}
        return {"ok": False, "error": "No active window."}

    def window_close(self) -> Dict[str, Any]:
        cb = self._on_close_request
        if cb is not None:
            threading.Thread(target=cb, name="DracWindowClose", daemon=True).start()
            return {"ok": True}
        self._shutdown()
        if self._window is not None:
            try:
                self._window.destroy()
            except Exception:
                pass
        return {"ok": True}

    def _diag_extra(self, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Diagnostic fields that explain an ICS failure: every ladder step and the HomeNet flag report."""
        return {
            "ics_attempts": self._ics.last_attempts,
            "homenet_ics_flags": self._ics.last_homenet_report,
            "failed_engine": self._ics.last_failed_engine,
            **(extra or {}),
        }

    def _capture_diag(
        self,
        failing_stage: str,
        vpn_adapter: Optional[NetworkAdapter],
        hotspot_adapter: Optional[NetworkAdapter],
        uplink_adapter: Optional[NetworkAdapter],
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        try:
            self._last_diag_bundle = build_redacted_diagnostic_bundle(
                failing_stage=failing_stage,
                last_hresult=self._ics.last_hresult,
                vpn_adapter=vpn_adapter,
                hotspot_adapter=hotspot_adapter,
                uplink_adapter=uplink_adapter,
                ics_connections=self._ics.last_connections_dump,
                extra=self._diag_extra(extra),
            )
        except Exception as exc:
            log.debug("Failed building diagnostic bundle: %s", exc)

    def _shutdown(self) -> None:
        """Internal cleanup hook invoked on exit/signal/console-close."""
        log.info("[shutdown] Running application shutdown cleanup...")
        with self._op_lock:
            with self._lock:
                self._watchdog.stop()
                self._rollback_all(reason="app_shutdown")
                self._state = "idle"
                self._active_adapter_name = None
        self._notify_state_change("idle", None)

    def _handle_kill_switch(self, reason: str) -> None:
        with self._op_lock:
            with self._lock:
                if self._state != "active":
                    return
                log.warning("[kill_switch] Executing kill-switch shutdown: %s", reason)
                self._rollback_all(reason=f"kill_switch:{reason}")
                self._state = "idle"
                self._active_adapter_name = None
                self._last_error = reason
                self._failing_stage = "watchdog_kill_switch"
        self._notify_state_change("idle", None)

    def _fail_start(self, message: str, stage: str = "start") -> Dict[str, Any]:
        is_cancelled = stage == "cancelled"
        with self._lock:
            self._state = "idle"
            self._active_adapter_name = None
            self._last_error = None if is_cancelled else message
            self._failing_stage = stage
            warnings_out = list(self._warnings)

        conflicting_services: List[str] = []
        if not is_cancelled and stage.startswith("ics:") and self._ics.last_hresult == HRESULT_ICS_FAILED_0x80040201:
            try:
                conflicting_services = [s["name"] for s in detect_third_party_vpn_services() if s.get("name")]
            except Exception:
                conflicting_services = []

        if self._paused_services:
            try:
                self._restore_tracked_services([])
            except Exception as exc:
                log.warning("Failed restoring paused services in _fail_start: %s", exc)

        self._notify_state_change("idle", None)
        return {
            "ok": False,
            "cancelled": is_cancelled,
            "status": "Stopped",
            "adapter_name": None,
            "error": None if is_cancelled else message,
            "failing_stage": stage,
            "warnings": warnings_out,
            "conflicting_services": conflicting_services,
        }

    def _rollback_all(self, reason: str = "unspecified") -> None:
        """Idempotently revert session in exact safe teardown order:

        1. Stop helpers (DNS forwarder / MSS hook / Proxy) without touching rules or IPv6 yet.
        2. Disable ICS sharing FIRST, then wait ~1.5s.
        3. Restore ms_tcpip6 binding on hotspot adapter BEFORE stopping hotspot, wait ~1s.
        4. Remove DracHotspot_* firewall rules and restore ActiveStore NlMtu.
        5. Restore uplink/VPN/hotspot Forwarding (and paused third-party VPN services).
        6. Stop Mobile Hotspot cleanly.
        7. Clear state_snapshot.json ONLY after rollback succeeds.
        """
        log.info("[rollback reason=%s] Reverting session state safely...", reason)
        try:
            self._proxy.stop()
        except Exception as exc:
            log.warning("Proxy stop rollback error (reason=%s): %s", reason, exc)

        # If an atomic snapshot exists, delegate strict ordered teardown to StateGuard
        if self._state_guard.has_active_snapshot:
            self._state_guard.restore_snapshot(
                stop_helpers_fn=self._stop_all_helpers,
                restore_ics_fn=self._ics.disable_ics,
                cleanup_firewall_fn=cleanup_orphan_rules,
                stop_hotspot_fn=lambda: self._hotspot.stop(reason=f"rollback:{reason}"),
                restore_services_fn=self._restore_tracked_services,
            )
            self._leak.reset_state()
            return

        # Fallback exact order when no active snapshot exists
        try:
            self._stop_all_helpers()
        except Exception as exc:
            log.warning("Helper stop rollback error (reason=%s): %s", reason, exc)

        try:
            disabled_any = bool(self._ics.disable_ics())
            if disabled_any:
                time.sleep(0.4)
        except Exception as exc:
            log.warning("ICS rollback error (reason=%s): %s", reason, exc)

        try:
            if self._leak._ipv6_disabled_adapter_name and self._leak._ipv6_was_enabled:
                self._leak._restore_ipv6_binding()
                time.sleep(0.3)
        except Exception as exc:
            log.warning("ms_tcpip6 rollback error (reason=%s): %s", reason, exc)

        try:
            cleanup_orphan_rules(self._leak.created_rules)
            self._leak.reset_state()
        except Exception as exc:
            log.warning("Firewall cleanup rollback error (reason=%s): %s", reason, exc)

        try:
            self._restore_tracked_services([])
        except Exception as exc:
            log.warning("Paused service rollback error (reason=%s): %s", reason, exc)

        try:
            self._hotspot.stop(reason=f"rollback:{reason}")
        except Exception as exc:
            log.warning("Hotspot stop rollback error (reason=%s): %s", reason, exc)
