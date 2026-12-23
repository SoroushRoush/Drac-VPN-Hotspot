"""Atomic snapshot persistence and crash-safe rollback for Windows network mutations."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.logger import get_logger
from core.win_net import (
    adapter_exists,
    flush_dns_cache,
    get_dns_client_config,
    get_ipv6_binding_enabled,
    get_net_ip_interface_state,
    is_hotspot_ephemeral_adapter,
    ps_quote,
    reset_dns_client_to_dhcp,
    resolve_interface_alias_by_guid,
    run_powershell_encoded,
    set_dns_client_servers,
    set_ipv6_binding_enabled,
    set_net_ip_interface,
)

log = get_logger("state_guard")

SCHEMA_VERSION = 1


def get_default_snapshot_path() -> Path:
    """Return %APPDATA%\\Drac\\state_snapshot.json."""
    appdata = os.environ.get("APPDATA")
    base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
    return base / "Drac" / "state_snapshot.json"


class StateGuard:
    """Captures prior OS network state before mutating and restores it reliably on exit/crash."""

    def __init__(self, snapshot_path: Optional[Path] = None) -> None:
        self._path = snapshot_path or get_default_snapshot_path()
        self._lock = threading.RLock()
        self._snapshot: Optional[Dict[str, Any]] = None

    @property
    def path(self) -> Path:
        return self._path

    @property
    def has_active_snapshot(self) -> bool:
        with self._lock:
            return self._snapshot is not None

    def _atomic_write_locked(self, data: Dict[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(self._path.parent),
                prefix="state_snapshot_",
                suffix=".tmp",
                delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
                json.dump(data, tmp, indent=2, ensure_ascii=False)
                tmp.write("\n")
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(str(tmp_path), str(self._path))
            tmp_path = None
        finally:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def read_dirty_snapshot(self) -> Optional[Dict[str, Any]]:
        """Return an existing dirty snapshot left behind by a crash/abnormal exit, or None."""
        with self._lock:
            if not self._path.is_file():
                return None
            try:
                raw = json.loads(self._path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and raw.get("dirty"):
                    return raw
            except Exception as exc:
                log.warning("Failed reading state snapshot '%s': %s", self._path, exc)
            return None

    def clear_snapshot(self) -> None:
        """Delete snapshot file cleanly after verified restoration."""
        with self._lock:
            self._snapshot = None
            if self._path.is_file():
                try:
                    self._path.unlink()
                    log.debug("Cleared state snapshot '%s'.", self._path)
                except OSError as exc:
                    log.warning("Could not delete state snapshot '%s': %s", self._path, exc)

    def capture_snapshot(
        self,
        *,
        uplink_guid: Optional[str] = None,
        uplink_alias: Optional[str] = None,
        vpn_guid: Optional[str] = None,
        vpn_alias: Optional[str] = None,
        hotspot_guid: Optional[str] = None,
        hotspot_alias: Optional[str] = None,
        ics_bindings: Optional[List[Dict[str, Any]]] = None,
        hotspot_was_on: bool = False,
        mode: str = "ics",
        query_interface_fn: Callable[..., Optional[Dict[str, Any]]] = get_net_ip_interface_state,
        query_ipv6_binding_fn: Callable[[str], Optional[bool]] = get_ipv6_binding_enabled,
        query_dns_config_fn: Callable[..., Optional[Dict[str, Any]]] = get_dns_client_config,
    ) -> Dict[str, Any]:
        """Snapshot exact prior Windows network state keyed by InterfaceGuid before mutations."""
        adapters_state: Dict[str, Dict[str, Any]] = {}

        for role, guid, alias in (
            ("uplink", uplink_guid, uplink_alias),
            ("vpn", vpn_guid, vpn_alias),
            ("hotspot", hotspot_guid, hotspot_alias),
        ):
            if not guid:
                continue
            if role == "hotspot" and alias:
                v6_en = query_ipv6_binding_fn(alias)
                ipv6_state = query_interface_fn(guid, "IPv6", interface_alias=alias) if v6_en is True else None
            else:
                v6_en = None
                ipv6_state = query_interface_fn(guid, "IPv6", interface_alias=alias)
            entry: Dict[str, Any] = {
                "role": role,
                "interface_guid": guid,
                "interface_alias": alias or "",
                "ipv4": query_interface_fn(guid, "IPv4", interface_alias=alias),
                "ipv6": ipv6_state,
            }
            if role == "uplink":
                entry["dns_config_v4"] = query_dns_config_fn(guid, interface_alias=alias, address_family="IPv4")
            if role == "hotspot" and alias:
                entry["ms_tcpip6_enabled"] = v6_en
            adapters_state[guid] = entry

        snapshot: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "dirty": True,
            "mode": mode,
            "hotspot_was_on": bool(hotspot_was_on),
            "adapters": adapters_state,
            "ics_bindings": list(ics_bindings or []),
            "firewall_rules": [],
            "paused_services": [],
            "service_start_types": {},
        }

        with self._lock:
            self._snapshot = snapshot
            self._atomic_write_locked(snapshot)

        log.info(
            "Captured atomic state snapshot at '%s' (roles=%s, hotspot_was_on=%s, mode=%s).",
            self._path,
            [v["role"] for v in adapters_state.values()],
            hotspot_was_on,
            mode,
        )
        return snapshot

    def update_snapshot_hotspot(
        self,
        hotspot_guid: str,
        hotspot_alias: str,
        *,
        query_interface_fn: Callable[..., Optional[Dict[str, Any]]] = get_net_ip_interface_state,
        query_ipv6_binding_fn: Callable[[str], Optional[bool]] = get_ipv6_binding_enabled,
    ) -> None:
        """Record hotspot virtual adapter prior state once Mobile Hotspot creates/activates it."""
        with self._lock:
            if self._snapshot is None or not hotspot_guid:
                return
            if hotspot_guid in self._snapshot.get("adapters", {}):
                return
            v6_enabled = query_ipv6_binding_fn(hotspot_alias)
            entry: Dict[str, Any] = {
                "role": "hotspot",
                "interface_guid": hotspot_guid,
                "interface_alias": hotspot_alias,
                "ipv4": query_interface_fn(hotspot_guid, "IPv4", interface_alias=hotspot_alias),
                "ipv6": query_interface_fn(hotspot_guid, "IPv6", interface_alias=hotspot_alias) if v6_enabled is True else None,
                "ms_tcpip6_enabled": v6_enabled,
            }
            self._snapshot.setdefault("adapters", {})[hotspot_guid] = entry
            self._atomic_write_locked(self._snapshot)
            log.debug("Recorded hotspot prior state in snapshot: %s (%s)", hotspot_alias, hotspot_guid)

    def update_ics_bindings(self, ics_bindings: List[Dict[str, Any]]) -> None:
        """Persist prior ICS sharing bindings discovered before Drac modified them."""
        with self._lock:
            if self._snapshot is None:
                return
            self._snapshot["ics_bindings"] = list(ics_bindings)
            self._atomic_write_locked(self._snapshot)

    def record_firewall_rule(self, rule_name: str) -> None:
        """Track a created DracHotspot_* firewall rule in the persistent snapshot."""
        with self._lock:
            if self._snapshot is None:
                return
            rules = self._snapshot.setdefault("firewall_rules", [])
            if rule_name not in rules:
                rules.append(rule_name)
                self._atomic_write_locked(self._snapshot)

    def set_firewall_rules(self, rule_names: List[str]) -> None:
        """Replace tracked DracHotspot_* firewall rule list atomically."""
        with self._lock:
            if self._snapshot is None:
                return
            self._snapshot["firewall_rules"] = sorted(set(rule_names))
            self._atomic_write_locked(self._snapshot)

    def restore_uplink_dns(self) -> List[str]:
        """Restore ONLY uplink IPv4 DNS from the active snapshot (e.g. when entering No-DNS fallback)."""
        warnings: List[str] = []
        with self._lock:
            snap = dict(self._snapshot) if self._snapshot is not None else None
        if not snap:
            return warnings

        adapters = snap.get("adapters") or {}
        restored = False
        for guid, info in adapters.items():
            if info.get("role") != "uplink" or not isinstance(info.get("dns_config_v4"), dict):
                continue
            alias = resolve_interface_alias_by_guid(guid) or info.get("interface_alias") or ""
            if not alias:
                continue
            dns_cfg = info["dns_config_v4"]
            if dns_cfg.get("mode") == "static" and dns_cfg.get("servers"):
                ok_dns, err_dns = set_dns_client_servers(alias, list(dns_cfg["servers"]), "IPv4")
                if ok_dns:
                    restored = True
                else:
                    warnings.append(f"Could not restore uplink {alias} static IPv4 DNS: {err_dns}")
            else:
                ok_dns, err_dns = reset_dns_client_to_dhcp(alias, "IPv4")
                if ok_dns:
                    restored = True
                else:
                    warnings.append(f"Could not restore uplink {alias} IPv4 DNS to DHCP: {err_dns}")
        if restored:
            flush_dns_cache()
        return warnings

    def set_paused_services(self, service_names: List[str]) -> None:
        """Track user-confirmed temporarily paused third-party VPN services for crash-safe restore."""
        with self._lock:
            clean = sorted({str(s).strip() for s in service_names if str(s).strip()})
            if self._snapshot is None:
                if not clean:
                    return
                self._snapshot = {
                    "schema_version": SCHEMA_VERSION,
                    "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "dirty": True,
                    "mode": "ics",
                    "hotspot_was_on": False,
                    "adapters": {},
                    "ics_bindings": [],
                    "firewall_rules": [],
                    "paused_services": clean,
                    "service_start_types": {},
                }
            else:
                existing = {str(s).strip() for s in self._snapshot.get("paused_services", []) if str(s).strip()}
                self._snapshot["paused_services"] = sorted(existing | set(clean))
            self._atomic_write_locked(self._snapshot)

    def record_service_start_type(self, service_name: str, prior_start_type: int) -> None:
        """Record a service's prior StartType before auto-repairing Disabled -> Manual."""
        with self._lock:
            name = str(service_name).strip()
            if not name:
                return
            if self._snapshot is None:
                self._snapshot = {
                    "schema_version": SCHEMA_VERSION,
                    "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "dirty": True,
                    "mode": "ics",
                    "hotspot_was_on": False,
                    "adapters": {},
                    "ics_bindings": [],
                    "firewall_rules": [],
                    "paused_services": [],
                    "service_start_types": {name: int(prior_start_type)},
                }
            else:
                sst = self._snapshot.setdefault("service_start_types", {})
                if name not in sst:
                    sst[name] = int(prior_start_type)
            self._atomic_write_locked(self._snapshot)

    @staticmethod
    def build_batched_restore_script(snap: Dict[str, Any]) -> str:
        """Build ONE PowerShell script restoring firewall rules, ms_tcpip6, DNS, MTU, and Forwarding.

        Preserves strict safe order inside the single invocation:
        1. Re-enable hotspot ms_tcpip6 (if disabled in snapshot) before removing rules.
        2. Wildcard remove DracHotspot_* firewall rules.
        3. Restore uplink IPv4 DNS (static or DHCP) + Clear-DnsClientCache.
        4. Restore ActiveStore NlMtu & Forwarding/WeakHost settings keyed by InterfaceGuid.
        """
        lines = [
            "$ErrorActionPreference = 'Continue'",
            "$errs = @()",
            "function Resolve-Alias([string]$guid, [string]$fallback) {",
            "  $g = $guid.Trim('{}').ToLower()",
            "  $a = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceGuid.Trim('{}').ToLower() -eq $g } | Select-Object -First 1",
            "  if ($a) { return $a.Name }",
            "  return $fallback",
            "}",
        ]

        adapters = snap.get("adapters") or {}
        # 1. Restore ms_tcpip6 binding on hotspot virtual adapter first
        for guid, info in adapters.items():
            if info.get("role") == "hotspot" and info.get("ms_tcpip6_enabled") is not None:
                want = "$true" if info["ms_tcpip6_enabled"] else "$false"
                cmd = "Enable-NetAdapterBinding" if info["ms_tcpip6_enabled"] else "Disable-NetAdapterBinding"
                lines.append(
                    f"$a = Resolve-Alias {ps_quote(guid)} {ps_quote(info.get('interface_alias', ''))}; "
                    f"if ($a) {{ try {{ {cmd} -Name $a -ComponentID ms_tcpip6 -Confirm:$false -ErrorAction Stop | Out-Null }} catch {{ $errs += \"ms_tcpip6:${{a}}:$($_.Exception.Message)\" }} }}"
                )
                lines.append(f"Start-Sleep -Milliseconds 300")
                _ = want

        # 2. Wildcard cleanup of DracHotspot_* firewall rules
        lines.append(
            "try { Get-NetFirewallRule -Name 'DracHotspot_*' -ErrorAction SilentlyContinue | "
            "Remove-NetFirewallRule -ErrorAction SilentlyContinue } catch { $errs += \"fw:$($_.Exception.Message)\" }"
        )

        # 3. Restore uplink IPv4 DNS + Clear-DnsClientCache
        did_dns = False
        for guid, info in adapters.items():
            if info.get("role") == "uplink" and isinstance(info.get("dns_config_v4"), dict):
                did_dns = True
                dns_cfg = info["dns_config_v4"]
                fb = ps_quote(info.get("interface_alias", ""))
                gq = ps_quote(guid)
                if dns_cfg.get("mode") == "static" and dns_cfg.get("servers"):
                    arr = "@(" + ",".join(ps_quote(s) for s in dns_cfg["servers"]) + ")"
                    lines.append(
                        f"$a = Resolve-Alias {gq} {fb}; "
                        f"if ($a) {{ try {{ Set-DnsClientServerAddress -InterfaceAlias $a -ServerAddresses {arr} -ErrorAction Stop }} catch {{ $errs += \"dns:${{a}}:$($_.Exception.Message)\" }} }}"
                    )
                else:
                    lines.append(
                        f"$a = Resolve-Alias {gq} {fb}; "
                        f"if ($a) {{ try {{ Set-DnsClientServerAddress -InterfaceAlias $a -ResetServerAddresses -ErrorAction Stop }} catch {{ $errs += \"dns:${{a}}:$($_.Exception.Message)\" }} }}"
                    )
        if did_dns:
            lines.append("Clear-DnsClientCache -ErrorAction SilentlyContinue")

        # 4. Restore NlMtu & Forwarding/WeakHost settings keyed by InterfaceGuid
        for guid, info in adapters.items():
            gq = ps_quote(guid)
            fb = ps_quote(info.get("interface_alias", ""))
            for fam_key, fam_name in (("ipv4", "IPv4"), ("ipv6", "IPv6")):
                prior = info.get(fam_key)
                if not isinstance(prior, dict):
                    continue
                params = []
                fwd = prior.get("forwarding")
                whs = prior.get("weak_host_send")
                whr = prior.get("weak_host_receive")
                if fwd in ("Enabled", "Disabled"):
                    params.append(f"-Forwarding {fwd}")
                if whs in ("Enabled", "Disabled"):
                    params.append(f"-WeakHostSend {whs}")
                if whr in ("Enabled", "Disabled"):
                    params.append(f"-WeakHostReceive {whr}")
                if fam_name == "IPv4" and prior.get("nl_mtu") is not None:
                    params.append(f"-NlMtuBytes {int(prior['nl_mtu'])}")
                if params:
                    lines.append(
                        f"$a = Resolve-Alias {gq} {fb}; "
                        f"if ($a) {{ try {{ Set-NetIPInterface -InterfaceAlias $a -AddressFamily {fam_name} "
                        f"{' '.join(params)} -ErrorAction Stop }} catch {{ $errs += \"if:${{a}}:{fam_name}:$($_.Exception.Message)\" }} }}"
                    )

        lines.append("if ($errs.Count -gt 0) { Write-Output ('ERRS:' + ($errs -join ' | ')); exit 1 }")
        return "\n".join(lines)

    def restore_snapshot(
        self,
        snapshot: Optional[Dict[str, Any]] = None,
        *,
        cleanup_firewall_fn: Optional[Callable[[List[str]], None]] = None,
        restore_ics_fn: Optional[Callable[[List[Dict[str, Any]]], Any]] = None,
        stop_hotspot_fn: Optional[Callable[[], None]] = None,
        restore_services_fn: Optional[Callable[[List[str]], List[str]]] = None,
        stop_helpers_fn: Optional[Callable[[], None]] = None,
        set_interface_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
        set_ipv6_binding_fn: Optional[Callable[[str, bool], Tuple[bool, str]]] = None,
        set_dns_servers_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
        reset_dns_dhcp_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
        resolve_alias_fn: Optional[Callable[[str], Optional[str]]] = None,
        batched_ps_fn: Optional[Callable[[str], Tuple[int, str, str]]] = None,
        ics_settle_seconds: float = 0.4,
        ipv6_settle_seconds: float = 0.3,
    ) -> Tuple[bool, List[str]]:
        """Restore exact prior Windows network state fast using a single batched PowerShell script.

        Order:
        1. Stop helpers (DNS forwarder / WinDivert / MSS hook).
        2. Disable ICS sharing FIRST (short conditional settle only if ICS actually disabled something).
        3. In ONE batched PowerShell call (when default production callbacks are used):
           restore ms_tcpip6 -> remove DracHotspot_* rules -> restore uplink DNS + flush cache
           -> restore NlMtu & Forwarding/WeakHost.
           (When test mocks are passed, invokes those callbacks in the exact same order.)
        4. Restore any user-paused third-party VPN services.
        5. Stop Mobile Hotspot cleanly (only if Drac started it).
        6. Clear state_snapshot.json ONLY after rollback succeeds.
        """
        with self._lock:
            snap = snapshot if snapshot is not None else self._snapshot
            if snap is None:
                snap = self.read_dirty_snapshot()

        if snap is None:
            return True, []

        warnings: List[str] = []
        t0 = time.monotonic()
        log.info("Restoring Windows network state from snapshot (created_at=%s)...", snap.get("created_at"))

        if stop_helpers_fn is not None:
            try:
                stop_helpers_fn()
            except Exception as exc:
                warnings.append(f"Helper stop warning: {exc}")
                log.warning("Snapshot helper stop error: %s", exc)

        # 1. Disable ICS sharing FIRST; wait briefly only if sharing was actually disabled
        if restore_ics_fn is not None:
            try:
                ics_res = restore_ics_fn(list(snap.get("ics_bindings") or []))
                disabled_any = True if ics_res is None else bool(ics_res)
                if disabled_any and ics_settle_seconds > 0:
                    time.sleep(ics_settle_seconds)
            except Exception as exc:
                warnings.append(f"ICS restore warning: {exc}")
                log.warning("Snapshot ICS restore error: %s", exc)
        t_ics = time.monotonic()

        use_mocked_callbacks = any(
            fn is not None
            for fn in (set_interface_fn, set_ipv6_binding_fn, set_dns_servers_fn, reset_dns_dhcp_fn, resolve_alias_fn)
        )

        if not use_mocked_callbacks and batched_ps_fn is not None:
            # Explicit batched PS runner path (used by unit tests verifying script structure)
            script = self.build_batched_restore_script(snap)
            try:
                rc, out, err = batched_ps_fn(script)
                if rc != 0:
                    detail = out or err or f"exit={rc}"
                    warnings.append(f"Batched restore warning: {detail}")
                    log.warning("Batched state restore returned rc=%s: %s", rc, detail)
            except Exception as exc:
                warnings.append(f"Batched restore exception: {exc}")
                log.warning("Batched state restore failed: %s", exc)
        else:
            # Fast native production path (~1-3s via netsh + psutil + ipconfig)
            # AND injectable callback path for ordering unit tests.
            _set_if = set_interface_fn or set_net_ip_interface
            _set_v6 = set_ipv6_binding_fn or set_ipv6_binding_enabled
            _set_dns = set_dns_servers_fn or set_dns_client_servers
            _reset_dns = reset_dns_dhcp_fn or reset_dns_client_to_dhcp
            _resolve = resolve_alias_fn or (lambda _g: None)
            _exists = (lambda _a: True) if use_mocked_callbacks else adapter_exists

            adapters = snap.get("adapters") or {}
            resolved_aliases: Dict[str, str] = {}
            absent_ephemeral: set[str] = set()
            for guid, info in adapters.items():
                alias = _resolve(guid) or info.get("interface_alias") or ""
                resolved_aliases[guid] = alias
                if not alias:
                    continue
                is_ephemeral = is_hotspot_ephemeral_adapter(alias, role=info.get("role", ""))
                if is_ephemeral and not _exists(alias):
                    absent_ephemeral.add(guid)
                    log.info(
                        "Hotspot virtual adapter '%s' (%s) is absent (Mobile Hotspot already OFF); "
                        "skipping ms_tcpip6/MTU/Forwarding restore cleanly.",
                        alias,
                        guid,
                    )

            # 2. Restore ms_tcpip6 on active hotspot virtual adapter BEFORE stopping hotspot
            t_v6 = time.monotonic()
            restored_v6_any = False
            for guid, info in adapters.items():
                if guid in absent_ephemeral:
                    continue
                alias = resolved_aliases.get(guid, "")
                if not alias:
                    continue
                if info.get("role") == "hotspot" and info.get("ms_tcpip6_enabled") is not None:
                    want_enabled = bool(info["ms_tcpip6_enabled"])
                    # Skip slow PowerShell Enable-NetAdapterBinding if already in desired state
                    if not use_mocked_callbacks:
                        cur_v6 = get_ipv6_binding_enabled(alias)
                        if cur_v6 is None or cur_v6 == want_enabled:
                            log.debug("ms_tcpip6 on '%s' already=%s (or absent); skipping toggle.", alias, cur_v6)
                            continue
                    ok, err = _set_v6(alias, want_enabled)
                    if ok:
                        restored_v6_any = True
                    else:
                        warnings.append(f"Could not restore ms_tcpip6 on '{alias}': {err}")
            if restored_v6_any and ipv6_settle_seconds > 0:
                time.sleep(ipv6_settle_seconds)
            log.info("[timing] restore_step ms_tcpip6 took %.0fms (restored=%s).", (time.monotonic() - t_v6) * 1000.0, restored_v6_any)

            # 3. Remove ONLY exact tracked DracHotspot_* rules fast via netsh
            t_fw = time.monotonic()
            rules = list(snap.get("firewall_rules") or [])
            if cleanup_firewall_fn is not None:
                try:
                    cleanup_firewall_fn(rules)
                except Exception as exc:
                    warnings.append(f"Firewall cleanup warning: {exc}")
            log.info("[timing] restore_step firewall took %.0fms (rules=%d).", (time.monotonic() - t_fw) * 1000.0, len(rules))

            # 4. Restore uplink IPv4 DNS + ActiveStore NlMtu fast via native netsh
            t_dns = time.monotonic()
            dns_restored_any = False
            for guid, info in adapters.items():
                if guid in absent_ephemeral:
                    continue
                alias = resolved_aliases.get(guid, "")
                if not alias:
                    continue
                role = info.get("role", "unknown")
                if role == "uplink" and isinstance(info.get("dns_config_v4"), dict):
                    dns_cfg = info["dns_config_v4"]
                    if dns_cfg.get("mode") == "static" and dns_cfg.get("servers"):
                        ok_dns, err_dns = _set_dns(alias, list(dns_cfg["servers"]), "IPv4")
                        if ok_dns:
                            dns_restored_any = True
                        else:
                            warnings.append(f"Could not restore uplink {alias} static IPv4 DNS: {err_dns}")
                    else:
                        ok_dns, err_dns = _reset_dns(alias, "IPv4")
                        if ok_dns:
                            dns_restored_any = True
                        else:
                            warnings.append(f"Could not restore uplink {alias} IPv4 DNS to DHCP: {err_dns}")

                prior_v4 = info.get("ipv4")
                if isinstance(prior_v4, dict) and prior_v4.get("nl_mtu") is not None:
                    ok, err = _set_if(alias, "IPv4", nl_mtu=prior_v4.get("nl_mtu"))
                    if not ok:
                        warnings.append(f"Could not restore {role} {alias} IPv4 NlMtu: {err}")
            if dns_restored_any:
                flush_dns_cache()
            log.info("[timing] restore_step dns_mtu took %.0fms (dns_restored=%s).", (time.monotonic() - t_dns) * 1000.0, dns_restored_any)

            # 5. Restore Forwarding / WeakHost settings on existing adapters fast via native netsh
            t_fwd = time.monotonic()
            for guid, info in adapters.items():
                if guid in absent_ephemeral:
                    continue
                alias = resolved_aliases.get(guid, "")
                if not alias:
                    continue
                role = info.get("role", "unknown")
                for family_key, family_name in (("ipv4", "IPv4"), ("ipv6", "IPv6")):
                    prior = info.get(family_key)
                    if not isinstance(prior, dict):
                        continue
                    fwd = prior.get("forwarding")
                    whs = prior.get("weak_host_send")
                    whr = prior.get("weak_host_receive")
                    ok, err = _set_if(
                        alias,
                        family_name,
                        forwarding=fwd if fwd in ("Enabled", "Disabled") else None,
                        weak_host_send=whs if whs in ("Enabled", "Disabled") else None,
                        weak_host_receive=whr if whr in ("Enabled", "Disabled") else None,
                    )
                    if not ok:
                        warnings.append(f"Could not restore {role} {alias} {family_name}: {err}")
            log.info("[timing] restore_step forwarding took %.0fms.", (time.monotonic() - t_fwd) * 1000.0)

        paused = list(snap.get("paused_services") or [])
        if paused and restore_services_fn is not None:
            try:
                warnings.extend(restore_services_fn(paused) or [])
            except Exception as exc:
                warnings.append(f"Paused service restore warning: {exc}")

        if stop_hotspot_fn is not None and not snap.get("hotspot_was_on", False):
            try:
                stop_hotspot_fn()
            except Exception as exc:
                warnings.append(f"Hotspot stop warning: {exc}")

        log.info("[timing] restore_snapshot total took %.0fms (warnings=%d)", (time.monotonic() - t0) * 1000.0, len(warnings))

        all_clean = len(warnings) == 0
        if all_clean:
            self.clear_snapshot()
        else:
            log.warning(
                "Rollback completed with %d warning(s); keeping state snapshot for next recovery: %s",
                len(warnings),
                warnings,
            )
        return all_clean, warnings
