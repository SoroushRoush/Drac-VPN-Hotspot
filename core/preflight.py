"""System pre-flight checks and conflict diagnostics for Drac VPN Hotspot."""

from __future__ import annotations

import ctypes
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import win32service
import win32serviceutil

from core.logger import get_logger
from core.state_guard import StateGuard
from core.win_net import run_ps_json

log = get_logger("preflight")

_THIRD_PARTY_VPN_SERVICE_PATTERNS = (
    "expressvpn",
    "nordvpn",
    "windscribe",
    "protonvpn",
    "mullvad",
    "surfshark",
    "openvpn",
    "cyberghost",
    "hotspotshield",
    "tunnelbear",
    "cisco anyconnect",
    "anyconnect",
    "vpnagent",
    "globalprotect",
    "pangps",
    "forticlient",
    "avast secureline",
    "tailscale",
    "zerotier",
)


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception as exc:
        log.error("Admin check failed: %s", exc)
        return False


def get_windows_version_info() -> Dict[str, Any]:
    """Return OS version/build details for Windows 10/11 diagnostics."""
    v = sys.getwindowsversion()
    os_name = "Windows 11" if (v.major == 10 and v.build >= 22000) else f"Windows {v.major}"
    return {
        "name": os_name,
        "major": v.major,
        "minor": v.minor,
        "build": v.build,
        "supported": v.major >= 10,
    }


def _query_service_info(service_name: str) -> Tuple[Optional[int], Optional[int], Optional[str]]:
    """Return (current_state, start_type, error_message) for a Windows service."""
    scm = None
    svc = None
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        svc = win32service.OpenService(
            scm,
            service_name,
            win32service.SERVICE_QUERY_STATUS | win32service.SERVICE_QUERY_CONFIG,
        )
        status = win32service.QueryServiceStatus(svc)
        config = win32service.QueryServiceConfig(svc)
        return status[1], config[1], None
    except Exception as exc:
        return None, None, str(exc)
    finally:
        if svc is not None:
            try:
                win32service.CloseServiceHandle(svc)
            except Exception:
                pass
        if scm is not None:
            try:
                win32service.CloseServiceHandle(scm)
            except Exception:
                pass


def ensure_service_running(service_name: str, display_label: str, timeout: float = 8.0) -> Tuple[bool, Optional[str]]:
    """Ensure a Windows service exists, is not disabled, and is running."""
    state, start_type, err = _query_service_info(service_name)
    if err is not None or state is None:
        log.error("Service '%s' query failed: %s", service_name, err)
        return False, f"{display_label} ({service_name}) service was not found or cannot be accessed."

    if start_type == win32service.SERVICE_DISABLED:
        log.warning("Service '%s' is disabled.", service_name)
        return (
            False,
            f"{display_label} ({service_name}) service is disabled. Set it to Manual in services.msc.",
        )

    if state == win32service.SERVICE_RUNNING:
        return True, None

    log.info("Starting Windows service '%s' (current state=%s)...", service_name, state)
    try:
        win32serviceutil.StartService(service_name)
    except Exception as exc:
        log.error("Failed to start service '%s': %s", service_name, exc)
        return False, f"Could not start {display_label} ({service_name}) service: {exc}"

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        cur_state, _, _ = _query_service_info(service_name)
        if cur_state == win32service.SERVICE_RUNNING:
            log.info("Service '%s' is now running.", service_name)
            return True, None
        time.sleep(0.25)

    return False, f"{display_label} ({service_name}) service timed out while starting."


def restart_service(service_name: str, display_label: str, timeout: float = 10.0) -> Tuple[bool, Optional[str]]:
    """Stop and restart a Windows service cleanly."""
    log.info("Restarting Windows service '%s'...", service_name)
    state, start_type, err = _query_service_info(service_name)
    if err is not None or state is None:
        return False, f"{display_label} ({service_name}) service cannot be queried: {err}"
    if start_type == win32service.SERVICE_DISABLED:
        return False, f"{display_label} ({service_name}) service is disabled."

    if state != win32service.SERVICE_STOPPED:
        try:
            win32serviceutil.StopService(service_name)
        except Exception as exc:
            log.warning("StopService('%s') raised: %s", service_name, exc)

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            cur_state, _, _ = _query_service_info(service_name)
            if cur_state == win32service.SERVICE_STOPPED:
                break
            time.sleep(0.25)

    return ensure_service_running(service_name, display_label, timeout=timeout)


def check_shared_access_service() -> Tuple[bool, Optional[str]]:
    """Verify the Windows ICS (SharedAccess) service exists, is enabled, and can run."""
    return ensure_service_running("SharedAccess", "Internet Connection Sharing")


CORE_ICS_DEPENDENCY_SERVICES = ("BFE", "mpssvc", "EventSystem", "WlanSvc", "Netman", "NlaSvc")
AUTO_REPAIR_ICS_SERVICES = (
    ("SharedAccess", "Internet Connection Sharing"),
    ("icssvc", "Windows Mobile Hotspot Service"),
)

_START_TYPE_NAMES = {
    win32service.SERVICE_BOOT_START: "Boot",
    win32service.SERVICE_SYSTEM_START: "System",
    win32service.SERVICE_AUTO_START: "Automatic",
    win32service.SERVICE_DEMAND_START: "Manual",
    win32service.SERVICE_DISABLED: "Disabled",
}


def set_service_start_type(service_name: str, start_type: int) -> Tuple[bool, Optional[str]]:
    """Change a Windows service's StartType (e.g., Disabled -> SERVICE_DEMAND_START)."""
    scm = None
    svc = None
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        svc = win32service.OpenService(scm, service_name, win32service.SERVICE_CHANGE_CONFIG)
        win32service.ChangeServiceConfig(
            svc,
            win32service.SERVICE_NO_CHANGE,
            start_type,
            win32service.SERVICE_NO_CHANGE,
            None,
            None,
            0,
            None,
            None,
            None,
            None,
        )
        return True, None
    except Exception as exc:
        return False, str(exc)
    finally:
        if svc is not None:
            try:
                win32service.CloseServiceHandle(svc)
            except Exception:
                pass
        if scm is not None:
            try:
                win32service.CloseServiceHandle(scm)
            except Exception:
                pass


def inspect_service_state(service_name: str) -> Dict[str, Any]:
    """Return status, StartType code, and readable StartType label for a service."""
    state, start_type, err = _query_service_info(service_name)
    return {
        "name": service_name,
        "state": state,
        "start_type": start_type,
        "start_type_name": _START_TYPE_NAMES.get(start_type, str(start_type)) if start_type is not None else "Unknown",
        "error": err,
    }


def stop_service_clean(service_name: str, timeout: float = 10.0) -> Tuple[bool, Optional[str]]:
    """Stop a Windows service and wait until SERVICE_STOPPED."""
    state, _, err = _query_service_info(service_name)
    if err is not None or state is None:
        return False, f"Service '{service_name}' cannot be queried: {err}"
    if state == win32service.SERVICE_STOPPED:
        return True, None
    try:
        win32serviceutil.StopService(service_name)
    except Exception as exc:
        log.warning("StopService('%s') raised: %s", service_name, exc)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        cur_state, _, _ = _query_service_info(service_name)
        if cur_state == win32service.SERVICE_STOPPED:
            return True, None
        time.sleep(0.25)
    cur_state, _, _ = _query_service_info(service_name)
    if cur_state == win32service.SERVICE_STOPPED:
        return True, None
    return False, f"Service '{service_name}' timed out while stopping (state={cur_state})."


def paired_reset_ics_services(
    timeout: float = 10.0, settle_seconds: float = 2.0
) -> Tuple[bool, Optional[str]]:
    """Stop icssvc + SharedAccess together, settle ~2s, then start SharedAccess -> icssvc."""
    log.info("Performing paired reset of 'icssvc' and 'SharedAccess'...")

    # Issue stop to both services together so neither holds stale cross-service COM state
    for svc_name in ("icssvc", "SharedAccess"):
        state, _, err = _query_service_info(svc_name)
        if err is None and state is not None and state != win32service.SERVICE_STOPPED:
            try:
                log.info("Stopping Windows service '%s' (state=%s)...", svc_name, state)
                win32serviceutil.StopService(svc_name)
            except Exception as exc:
                log.warning("StopService('%s') raised: %s", svc_name, exc)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ics_s, _, _ = _query_service_info("icssvc")
        sa_s, _, _ = _query_service_info("SharedAccess")
        if ics_s == win32service.SERVICE_STOPPED and sa_s == win32service.SERVICE_STOPPED:
            break
        time.sleep(0.25)

    if settle_seconds > 0:
        log.debug("Waiting %.1fs after stopping icssvc + SharedAccess...", settle_seconds)
        time.sleep(settle_seconds)

    ok_sa, err_sa = ensure_service_running("SharedAccess", "Internet Connection Sharing", timeout=timeout)
    if not ok_sa:
        return False, err_sa

    ok_ics, err_ics = ensure_service_running("icssvc", "Windows Mobile Hotspot Service", timeout=timeout)
    if not ok_ics:
        return False, err_ics

    log.info("Paired reset completed: both 'SharedAccess' and 'icssvc' are Running.")
    return True, None


def log_and_repair_ics_services(
    state_guard: Optional[StateGuard] = None,
) -> Tuple[bool, List[Dict[str, Any]], Optional[str]]:
    """Log core ICS dependencies and auto-repair Disabled SharedAccess/icssvc -> Manual.

    Records prior StartType in StateGuard snapshot before switching Disabled -> Manual.
    """
    report: List[Dict[str, Any]] = []

    for dep in CORE_ICS_DEPENDENCY_SERVICES:
        info = inspect_service_state(dep)
        report.append(info)
        log.info(
            "Core service '%s': state=%s, StartType=%s (%s)%s",
            dep,
            info["state"],
            info["start_type_name"],
            info["start_type"],
            f", err={info['error']}" if info["error"] else "",
        )

    for svc_name, label in AUTO_REPAIR_ICS_SERVICES:
        info = inspect_service_state(svc_name)
        info["repaired_from"] = None
        if info["error"] is not None or info["state"] is None:
            report.append(info)
            msg = f"{label} ({svc_name}) service was not found or cannot be accessed."
            log.error(msg)
            return False, report, msg

        if info["start_type"] == win32service.SERVICE_DISABLED:
            if state_guard is not None:
                state_guard.record_service_start_type(svc_name, info["start_type"])
            ok_cfg, err_cfg = set_service_start_type(svc_name, win32service.SERVICE_DEMAND_START)
            if not ok_cfg:
                report.append(info)
                msg = f"Could not switch disabled {label} ({svc_name}) service to Manual: {err_cfg}"
                log.error(msg)
                return False, report, msg
            info["repaired_from"] = "Disabled"
            info["start_type"] = win32service.SERVICE_DEMAND_START
            info["start_type_name"] = "Manual"
            log.warning(
                "Auto-repaired service '%s' StartType: Disabled -> Manual (Demand) (prior StartType recorded in snapshot).",
                svc_name,
            )
        else:
            log.info(
                "ICS service '%s': state=%s, StartType=%s (%s)",
                svc_name,
                info["state"],
                info["start_type_name"],
                info["start_type"],
            )

        ok_run, err_run = ensure_service_running(svc_name, label)
        if not ok_run:
            report.append(info)
            return False, report, err_run

        info["state"] = win32service.SERVICE_RUNNING
        report.append(info)

    return True, report, None


def ensure_ics_dependencies() -> Tuple[bool, Optional[str]]:
    """Confirm BFE, Windows Firewall (mpssvc), and ICS (SharedAccess) are running."""
    for svc_name, label in (
        ("BFE", "Base Filtering Engine"),
        ("mpssvc", "Windows Defender Firewall"),
        ("SharedAccess", "Internet Connection Sharing"),
    ):
        ok, err = ensure_service_running(svc_name, label)
        if not ok:
            return False, err
    return True, None


def detect_third_party_vpn_services() -> List[Dict[str, str]]:
    """Detect running third-party VPN services fast via Win32 SCM (<5ms, zero PowerShell)."""
    scm = None
    try:
        scm = win32service.OpenSCManager(
            None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE | win32service.SC_MANAGER_CONNECT
        )
        services = win32service.EnumServicesStatus(
            scm, win32service.SERVICE_WIN32, win32service.SERVICE_ACTIVE
        )
    except Exception as exc:
        log.debug("EnumServicesStatus failed: %s", exc)
        return []
    finally:
        if scm is not None:
            try:
                win32service.CloseServiceHandle(scm)
            except Exception:
                pass

    found: List[Dict[str, str]] = []
    for svc_name, display_name, _status in services:
        name = str(svc_name or "")
        display = str(display_name or "")
        combined = f"{name} {display}".lower()
        if any(pat in combined for pat in _THIRD_PARTY_VPN_SERVICE_PATTERNS):
            _st, start_type, _err = _query_service_info(name)
            found.append(
                {
                    "name": name,
                    "display_name": display,
                    "start_type": str(start_type if start_type is not None else ""),
                }
            )
    return found


def pause_conflicting_vpn_services(
    service_names: List[str], timeout: float = 10.0
) -> Tuple[List[str], List[str]]:
    """Temporarily stop explicitly user-confirmed third-party VPN services.

    Safety gate: refuses any service name not matched by currently running
    _THIRD_PARTY_VPN_SERVICE_PATTERNS so arbitrary Windows services cannot be stopped.
    """
    running = detect_third_party_vpn_services()
    allowed = {s["name"].lower(): s["name"] for s in running}
    paused: List[str] = []
    errors: List[str] = []

    for req_name in service_names:
        key = str(req_name or "").strip().lower()
        actual = allowed.get(key)
        if not actual:
            continue
        log.info("User-confirmed session pause of third-party VPN service '%s'...", actual)
        try:
            win32serviceutil.StopService(actual)
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                cur_state, _, _ = _query_service_info(actual)
                if cur_state == win32service.SERVICE_STOPPED:
                    break
                time.sleep(0.25)
            cur_state, _, _ = _query_service_info(actual)
            if cur_state == win32service.SERVICE_STOPPED:
                paused.append(actual)
                log.info("Paused third-party VPN service '%s' for this session.", actual)
            else:
                msg = f"Service '{actual}' did not stop within {timeout:.0f}s (state={cur_state})."
                log.warning(msg)
                errors.append(msg)
        except Exception as exc:
            msg = f"Could not pause service '{actual}': {exc}"
            log.warning(msg)
            errors.append(msg)

    return paused, errors


def restore_paused_services(service_names: List[str], timeout: float = 10.0) -> List[str]:
    """Restart third-party VPN services that were temporarily paused for the session."""
    warnings: List[str] = []
    for svc_name in service_names:
        if not svc_name:
            continue
        ok, err = ensure_service_running(svc_name, svc_name, timeout=timeout)
        if ok:
            log.info("Restored paused third-party VPN service '%s'.", svc_name)
        else:
            msg = f"Could not restore paused service '{svc_name}': {err}"
            log.warning(msg)
            warnings.append(msg)
    return warnings


def list_orphan_drac_rules() -> List[str]:
    """List any leftover DracHotspot_* firewall rules fast via native netsh (read-only)."""
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        proc = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            creationflags=creationflags,
        )
        found: set[str] = set()
        for line in (proc.stdout or "").splitlines():
            if line.lower().startswith("rule name:"):
                name = line.split(":", 1)[1].strip()
                if name.startswith("DracHotspot_"):
                    found.add(name)
        return sorted(found)
    except Exception as exc:
        log.debug("list_orphan_drac_rules netsh fallback: %s", exc)
        return []


def check_wireguard_killswitch_warning(selected_adapter_desc: str = "", selected_adapter_name: str = "") -> Optional[str]:
    """Warn if a WireGuard tunnel is selected — never read/modify WireGuard .conf files!"""
    combined = f"{selected_adapter_name} {selected_adapter_desc}".lower()
    if "wireguard" not in combined and "wintun" not in combined:
        return None
    return (
        "WireGuard detected: if 'Block untunneled traffic (kill-switch)' is enabled in WireGuard, "
        "it may block hotspot DHCP/192.168.137.0/24 or ICS. Drac will never edit your WireGuard config."
    )


def check_wifi_hotspot_capability() -> Tuple[bool, Optional[str]]:
    """Verify the system has a Wi-Fi adapter capable of Windows Mobile Hotspot.

    Bluetooth is intentionally NOT required or checked: Wi-Fi Mobile Hotspot
    operates cleanly with Bluetooth disabled.
    """
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        proc = subprocess.run(
            ["netsh", "wlan", "show", "drivers"],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=creationflags,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        if "no wireless interface" in combined or ("wlan autoconfig" in combined and proc.returncode != 0):
            log.warning("No wireless interface reported by netsh: %s", combined.strip())
            return (
                False,
                "No Wi-Fi adapter detected. A Wi-Fi adapter supporting Mobile Hotspot is required.",
            )
    except Exception as exc:
        log.debug("netsh wlan show drivers check skipped: %s", exc)

    wlan_ok, wlan_err = ensure_service_running("WlanSvc", "WLAN AutoConfig")
    if not wlan_ok:
        return False, wlan_err

    try:
        import winrt.windows.networking.connectivity as nc
        import winrt.windows.networking.networkoperators as no

        profile = nc.NetworkInformation.get_internet_connection_profile()
        if profile is None:
            profiles = list(nc.NetworkInformation.get_connection_profiles())
            profile = profiles[0] if profiles else None

        if profile is None:
            return False, "No active network connection profile found to share."

        cap = no.NetworkOperatorTetheringManager.get_tethering_capability_from_connection_profile(profile)
        if cap != no.TetheringCapability.ENABLED:
            cap_messages = {
                no.TetheringCapability.DISABLED_BY_GROUP_POLICY: "Mobile Hotspot is disabled by Windows Group Policy.",
                no.TetheringCapability.DISABLED_BY_HARDWARE_LIMITATION: "This Wi-Fi hardware does not support Mobile Hotspot.",
                no.TetheringCapability.DISABLED_BY_OPERATOR: "Mobile Hotspot is disabled by the network operator.",
                no.TetheringCapability.DISABLED_BY_SKU: "Mobile Hotspot is unsupported on this Windows edition.",
                no.TetheringCapability.DISABLED_BY_SYSTEM_CAPABILITY: "Mobile Hotspot system capability is disabled.",
            }
            msg = cap_messages.get(cap, f"Mobile Hotspot is unavailable (capability={cap}).")
            log.warning("Tethering capability check failed: %s", msg)
            return False, msg

        try:
            _ = no.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        except OSError as exc:
            log.warning("create_from_connection_profile failed: %s", exc)
            return (
                False,
                "Wi-Fi Direct / Mobile Hotspot hardware is unavailable or turned off.",
            )
    except Exception as exc:
        log.error("WinRT capability check failed: %s", exc)
        return False, f"Failed to verify Mobile Hotspot capability: {exc}"

    return True, None


def run_preflight_report(
    *,
    selected_adapter_name: str = "",
    selected_adapter_desc: str = "",
    state_guard: Optional[StateGuard] = None,
    require_ics: bool = True,
    skip_capability_check: bool = False,
    skip_orphan_check: bool = False,
) -> Dict[str, Any]:
    """Run comprehensive preflight & conflict diagnostics without modifying third-party apps."""
    os_info = get_windows_version_info()
    warnings: List[str] = []
    third_party = detect_third_party_vpn_services()
    orphan_rules = [] if skip_orphan_check else list_orphan_drac_rules()
    dirty_snap = state_guard.read_dirty_snapshot() if state_guard is not None else None

    if dirty_snap is not None:
        warnings.append(
            "A dirty state snapshot from a previous abnormal exit was found; run recovery before starting."
        )
    if orphan_rules:
        warnings.append(f"Found {len(orphan_rules)} leftover DracHotspot_ firewall rule(s).")
    if third_party:
        names = ", ".join(s["name"] for s in third_party[:5])
        warnings.append(
            f"Running third-party VPN service(s) detected ({names}). They may conflict with Windows ICS "
            "(Drac will NOT stop or modify them)."
        )

    wg_warn = check_wireguard_killswitch_warning(selected_adapter_desc, selected_adapter_name)
    if wg_warn:
        warnings.append(wg_warn)

    report: Dict[str, Any] = {
        "ok": True,
        "error": None,
        "warnings": warnings,
        "os_version": os_info,
        "is_admin": is_admin(),
        "third_party_vpn_services": third_party,
        "orphan_rules": orphan_rules,
        "dirty_snapshot": dirty_snap is not None,
    }

    if not report["is_admin"]:
        report["ok"] = False
        report["error"] = "Administrator privileges are required to configure ICS and firewall rules."
        return report

    if not os_info["supported"]:
        report["ok"] = False
        report["error"] = f"Unsupported OS version ({os_info['name']}). Windows 10 or 11 is required."
        return report

    if not skip_capability_check:
        if require_ics:
            ok, err = check_shared_access_service()
            if not ok:
                report["ok"] = False
                report["error"] = err
                return report

        ok, err = check_wifi_hotspot_capability()
        if not ok:
            report["ok"] = False
            report["error"] = err
            return report

    return report


def run_preflight() -> Tuple[bool, Optional[str]]:
    """Run all system prerequisite checks before starting the hotspot."""
    if not is_admin():
        return False, "Administrator privileges are required to configure ICS and firewall rules."

    ok, err = check_shared_access_service()
    if not ok:
        return False, err

    ok, err = check_wifi_hotspot_capability()
    if not ok:
        return False, err

    return True, None
