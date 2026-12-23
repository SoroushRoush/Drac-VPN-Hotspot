"""Background self-healing watchdog monitoring VPN tunnel, forwarding, gateway IP, and ICS."""

from __future__ import annotations

import threading
import time
from typing import Callable, Optional

from core.adapter_detector import (
    NetworkAdapter,
    find_hotspot_virtual_adapter,
    get_default_route_if_index,
    is_adapter_up,
    is_hotspot_gateway_assigned,
)
from core.hotspot import HotspotController
from core.ics_manager import ICSManager
from core.logger import get_logger
from core.routing_guard import RoutingGuard

log = get_logger("watchdog")


class VPNWatchdog:
    """Monitors tunnel health and auto-heals OS reversions while hotspot is active."""

    def __init__(
        self,
        hotspot: HotspotController,
        on_kill_switch: Callable[[str], None],
        *,
        routing_guard: Optional[RoutingGuard] = None,
        ics_manager: Optional[ICSManager] = None,
        l3_nat: Optional[Any] = None,
        on_warning: Optional[Callable[[str], None]] = None,
        poll_interval: float = 3.5,
        max_forwarding_reapplies: int = 5,
        max_ics_rebinds: int = 2,
    ) -> None:
        self._hotspot = hotspot
        self._on_kill_switch = on_kill_switch
        self._routing_guard = routing_guard
        self._ics_manager = ics_manager
        self._l3_nat = l3_nat
        self._on_warning = on_warning
        self._poll_interval = poll_interval
        self._max_forwarding_reapplies = max_forwarding_reapplies
        self._max_ics_rebinds = max_ics_rebinds

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._client_count: int = 0

    @property
    def client_count(self) -> int:
        with self._lock:
            return self._client_count

    def _emit_warning(self, message: str) -> None:
        log.warning("Watchdog warning: %s", message)
        if self._on_warning is not None:
            try:
                self._on_warning(message)
            except Exception as exc:
                log.debug("on_warning callback error: %s", exc)

    def start(
        self,
        adapter_id: str,
        if_index: int,
        adapter_name: str,
        mode: str,
        *,
        share_mode: str = "ics",
        uplink_adapter: Optional[NetworkAdapter] = None,
        vpn_adapter: Optional[NetworkAdapter] = None,
        hotspot_adapter: Optional[NetworkAdapter] = None,
    ) -> None:
        """Start monitoring the active tunnel, forwarding rules, and ICS binding."""
        self.stop()
        self._stop_event.clear()
        with self._lock:
            self._client_count = 0

        self._thread = threading.Thread(
            target=self._run,
            args=(adapter_id, if_index, adapter_name, mode, share_mode, uplink_adapter, vpn_adapter, hotspot_adapter),
            name="DracWatchdog",
            daemon=True,
        )
        self._thread.start()
        log.info(
            "Watchdog started for '%s' (ifIndex=%s, detect=%s, share=%s, interval=%.1fs).",
            adapter_name,
            if_index,
            mode,
            share_mode,
            self._poll_interval,
        )

    def stop(self) -> None:
        """Stop the watchdog thread cleanly."""
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=4.0)
        self._thread = None
        with self._lock:
            self._client_count = 0

    def _run(
        self,
        adapter_id: str,
        if_index: int,
        adapter_name: str,
        mode: str,
        share_mode: str,
        uplink_adapter: Optional[NetworkAdapter],
        vpn_adapter: Optional[NetworkAdapter],
        hotspot_adapter: Optional[NetworkAdapter],
    ) -> None:
        fwd_reapply_count = 0
        ics_rebind_count = 0
        next_ics_retry_at = 0.0

        while not self._stop_event.wait(self._poll_interval):
            try:
                # 1. Check VPN adapter link status
                if not is_adapter_up(adapter_id):
                    reason = f"VPN adapter '{adapter_name}' disconnected — hotspot stopped to prevent leaks."
                    log.warning("Kill-switch triggered: %s", reason)
                    self._on_kill_switch(reason)
                    return

                # 2. In Auto-Detect mode, verify VPN still owns the default route
                if mode == "auto":
                    active_default_idx = get_default_route_if_index()
                    if active_default_idx != if_index:
                        reason = (
                            f"Default route shifted away from '{adapter_name}' — "
                            "hotspot stopped to prevent traffic leak."
                        )
                        log.warning(
                            "Kill-switch triggered: %s (active_default_idx=%s)",
                            reason,
                            active_default_idx,
                        )
                        self._on_kill_switch(reason)
                        return

                # 3. Poll Mobile Hotspot operational state & client count
                hs_state, clients = self._hotspot.get_status()
                with self._lock:
                    self._client_count = clients

                if hs_state == "Off":
                    reason = "Windows Mobile Hotspot turned off externally."
                    log.warning("Watchdog detected external hotspot stop.")
                    self._on_kill_switch(reason)
                    return

                # 4. Self-heal anti-loop Forwarding drift & sharing checks (ICS or L3 NAT mode)
                if share_mode not in ("ics", "nat") or vpn_adapter is None:
                    continue

                if share_mode == "nat" and self._l3_nat is not None and not getattr(self._l3_nat, "is_active", False):
                    self._on_kill_switch("WinDivert L3 NAT forwarder stopped unexpectedly.")
                    return

                live_hs = find_hotspot_virtual_adapter() or hotspot_adapter
                if live_hs is None:
                    self._emit_warning("Hotspot virtual adapter is temporarily unavailable.")
                    continue

                # 4a. Check gateway IP 192.168.137.1
                if not is_hotspot_gateway_assigned(live_hs):
                    self._emit_warning(
                        f"Hotspot gateway 192.168.137.1 missing on '{live_hs.friendly_name}'."
                    )

                # 4b. Check & auto-reapply Forwarding guard (bounded retries)
                if self._routing_guard is not None:
                    healthy, drifted, details = self._routing_guard.reapply_if_drifted(
                        uplink_adapter, vpn_adapter, live_hs
                    )
                    if drifted:
                        fwd_reapply_count += 1
                        if fwd_reapply_count >= 2:
                            self._emit_warning(
                                f"Windows reverted Forwarding {fwd_reapply_count} time(s); "
                                "re-applied automatically to prevent tunnel loop."
                            )
                        if fwd_reapply_count >= self._max_forwarding_reapplies and not healthy:
                            self._on_kill_switch(
                                "Repeated OS Forwarding reversion could not be corrected safely."
                            )
                            return

                # 4c. Verify ICS Shared binding (ICS mode only)
                if share_mode == "ics" and self._ics_manager is not None and time.monotonic() >= next_ics_retry_at:
                    ics_ok, ics_msg = self._ics_manager.verify_sharing_pair(vpn_adapter.id, live_hs.id)
                    if not ics_ok:
                        if ics_rebind_count < self._max_ics_rebinds:
                            ics_rebind_count += 1
                            backoff = 5.0 * ics_rebind_count
                            next_ics_retry_at = time.monotonic() + backoff
                            log.warning(
                                "ICS binding lost (%s); attempting rebind %d/%d...",
                                ics_msg,
                                ics_rebind_count,
                                self._max_ics_rebinds,
                            )
                            # Mid-session rebind: only a short wait for Windows' own re-pairing.
                            rb_ok, rb_err = self._ics_manager.enable_ics(
                                vpn_adapter, live_hs, native_wait_seconds=1.0
                            )
                            if rb_ok and self._routing_guard is not None:
                                self._routing_guard.apply(
                                    uplink_adapter, vpn_adapter, live_hs, stage="watchdog_post_ics"
                                )
                            elif not rb_ok:
                                self._emit_warning(
                                    f"ICS sharing was lost and rebind failed ({rb_err})."
                                )
                        else:
                            self._emit_warning(
                                "ICS sharing binding was repeatedly dropped by Windows."
                            )
                            next_ics_retry_at = time.monotonic() + 30.0
            except Exception as exc:
                log.error("Watchdog loop error: %s", exc, exc_info=True)
