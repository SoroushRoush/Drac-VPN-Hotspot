"""Dynamic Windows ICS COM manager running inside a single dedicated STA thread.

Sharing is bound without any on-screen dialog (no adapter Properties UI automation):

1. Adopt the pairing Windows Mobile Hotspot sets up by itself (icssvc shares the connection profile
   the hotspot was started from), when it matches VPN (Public) -> hotspot (Private).
2. Otherwise bind through HNetCfg.HNetShare. If Windows answers 0x80040201 / 0x800700AA, repair the
   stale ICS flags in the WMI HomeNet store (the documented cause of 0x80040201), retry once, and as
   a last resort retry from the other-bitness in-proc hnetcfg.dll via 32-bit Windows PowerShell.
3. Otherwise stop cleanly with the exact HRESULT.
"""

from __future__ import annotations

import json
import queue
import re
import struct
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

import pythoncom
import pywintypes
import win32com.client

from core.adapter_detector import (
    HOTSPOT_GATEWAY_IP,
    NetworkAdapter,
    find_hotspot_virtual_adapter,
    get_adapter_ipv4_addresses,
    guid_key,
    list_up_adapters,
    normalize_guid,
)
from core.logger import get_app_base_dir, get_logger
from core.preflight import (
    detect_third_party_vpn_services,
    ensure_service_running,
    log_and_repair_ics_services,
)
from core.win_net import (
    get_powershell_path,
    ps_quote,
    redact_sensitive_text,
    run_powershell_encoded,
    run_ps_json,
)

log = get_logger("ics_manager")

# Verified against Windows netcon.h tagSHARINGCONNECTIONTYPE:
# ICSSHARINGTYPE_PUBLIC = 0 (Internet-facing / VPN adapter)
# ICSSHARINGTYPE_PRIVATE = 1 (Home / Hotspot virtual adapter)
ICSSHARINGTYPE_PUBLIC = 0
ICSSHARINGTYPE_PRIVATE = 1
NCS_CONNECTED = 2
DISP_E_EXCEPTION = -2147352567

HRESULT_ICS_FAILED_0x80040201 = -2147220991   # EVENT_E_ALLSUBSCRIBERSFAILED
HRESULT_ERROR_BUSY_0x800700AA = -2147024726    # ERROR_BUSY
_RETRYABLE_HRESULTS = {HRESULT_ICS_FAILED_0x80040201, HRESULT_ERROR_BUSY_0x800700AA}
# After a COM rejection, give Windows' own pairing one more short window before repairing anything
# (icssvc is often still finishing it, which is exactly what makes EnableSharing fail as busy).
_NATIVE_RECHECK_SECONDS = 1.5

# Windows keeps a second copy of the ICS state in WMI: one HNet_ConnectionProperties instance per
# adapter GUID with IsIcsPublic / IsIcsPrivate flags. When those flags disagree with what
# INetSharingConfiguration reports, EnableSharing() fails with 0x80040201 on every later attempt
# until the flags are repaired (utapyngo/icsmanager issue #17, fixed by PR #18).
HOMENET_WMI_NAMESPACE = "root\\Microsoft\\HomeNet"
_HOMENET_FLAGGED_QUERY = (
    "SELECT * FROM HNet_ConnectionProperties WHERE IsIcsPublic=True OR IsIcsPrivate=True"
)
_WBEM_CHANGE_FLAG_UPDATE_ONLY = 1  # wbemChangeFlagUpdateOnly: never create a missing instance
_GUID_RE = re.compile(r"\{?[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?")

T = TypeVar("T")


class _STAExecutor:
    """Single dedicated STA thread executing all HNetCfg.HNetShare COM operations."""

    def __init__(self) -> None:
        self._tasks: "queue.Queue[Optional[Tuple[Callable[[], Any], list, list, threading.Event]]]" = queue.Queue()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def _ensure_started(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._thread = threading.Thread(target=self._loop, name="DracICS_STA", daemon=True)
            self._thread.start()

    def _loop(self) -> None:
        # Use explicit STA initialization + default impersonation COM security (matches Explorer/ncpa.cpl)
        pythoncom.CoInitializeEx(pythoncom.COINIT_APARTMENTTHREADED)
        try:
            init_sec = getattr(pythoncom, "CoInitializeSecurity", None)
            if callable(init_sec):
                try:
                    init_sec(
                        None,
                        -1,
                        None,
                        None,
                        pythoncom.RPC_C_AUTHN_LEVEL_DEFAULT,
                        pythoncom.RPC_C_IMP_LEVEL_IMPERSONATE,
                        None,
                        pythoncom.EOAC_NONE,
                        None,
                    )
                except Exception:
                    # RPC_E_TOO_LATE is expected if process already initialized COM security
                    pass
            while True:
                item = self._tasks.get()
                if item is None:
                    break
                fn, res_box, err_box, done = item
                try:
                    res_box.append(fn())
                except BaseException as exc:  # noqa: BLE001
                    err_box.append(exc)
                finally:
                    done.set()
        finally:
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass

    def run(self, fn: Callable[[], T]) -> T:
        self._ensure_started()
        res_box: List[T] = []
        err_box: List[BaseException] = []
        done = threading.Event()
        self._tasks.put((fn, res_box, err_box, done))
        done.wait()
        if err_box:
            raise err_box[0]
        return res_box[0]

    def shutdown(self) -> None:
        with self._lock:
            thread = self._thread
            if thread is None or not thread.is_alive():
                return
            self._tasks.put(None)
            self._thread = None
        thread.join(timeout=2.0)


_sta_executor = _STAExecutor()


def _extract_com_hresult(exc: pywintypes.com_error) -> Tuple[int, str]:
    """Extract underlying HRESULT from pywin32 com_error (including excepinfo[5])."""
    code = exc.hresult
    if code == DISP_E_EXCEPTION and exc.excepinfo and len(exc.excepinfo) > 5 and exc.excepinfo[5]:
        code = int(exc.excepinfo[5])
    return code, f"0x{code & 0xFFFFFFFF:08X}"


def _create_net_sharing_manager() -> Any:
    """Create a fresh INetSharingManager COM instance (prefer DispatchEx over cached Dispatch)."""
    dispatch_ex = getattr(win32com.client, "DispatchEx", None)
    if callable(dispatch_ex):
        try:
            return dispatch_ex("HNetCfg.HNetShare")
        except Exception as exc:
            log.debug("DispatchEx('HNetCfg.HNetShare') fell back to Dispatch: %s", exc)
    return win32com.client.Dispatch("HNetCfg.HNetShare")


def collect_ics_event_log_entries(minutes_back: int = 5, max_events: int = 20) -> List[Dict[str, Any]]:
    """Query recent System/Application Event Log warnings/errors related to ICS, COM, or VPN services."""
    minutes = max(1, min(60, int(minutes_back)))
    limit = max(1, min(50, int(max_events)))
    script = (
        f"$since = (Get-Date).AddMinutes(-{minutes}); "
        "$pat = 'SharedAccess|icssvc|HNet|EventSystem|DCOM|COM\\+|NetMan|RasMan|NlaSvc|mpssvc|BFE|"
        "ExpressVPN|NordVPN|Windscribe|WireGuard|Wintun|0x80040201|subscriber'; "
        "$events = @(Get-WinEvent -FilterHashtable @{ LogName=@('System','Application'); Level=1,2,3; StartTime=$since } "
        "-ErrorAction SilentlyContinue | Where-Object { "
        "$_.ProviderName -match $pat -or $_.Message -match $pat } | "
        f"Select-Object -First {limit} TimeCreated,LogName,ProviderName,Id,LevelDisplayName,Message); "
        "$events | ConvertTo-Json -Depth 2 -Compress"
    )
    ok, data, _ = run_ps_json(script, timeout=10.0)
    if not ok or data is None:
        return []
    raw_list = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    entries: List[Dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        msg = redact_sensitive_text(str(item.get("Message", "")).strip())
        if len(msg) > 400:
            msg = msg[:400] + "..."
        entries.append(
            {
                "time": str(item.get("TimeCreated", "")),
                "log": str(item.get("LogName", "")),
                "provider": str(item.get("ProviderName", "")),
                "id": item.get("Id"),
                "level": str(item.get("LevelDisplayName", "")),
                "message": msg,
            }
        )
    return entries


def _format_ics_user_error(hresult: int, hex_code: str) -> str:
    """Return a concise, human-readable ICS error message for the UI."""
    if hresult == HRESULT_ICS_FAILED_0x80040201:
        return (
            "Windows ICS rejected the sharing binding (0x80040201: subscriber event failed). "
            "Try pausing conflicting third-party VPN services and retrying, or Export Diagnostics for details."
        )
    if hresult == HRESULT_ERROR_BUSY_0x800700AA:
        return (
            "Windows ICS is busy applying another network change (0x800700AA). "
            "Please wait a moment and retry."
        )
    return f"Windows Internet Connection Sharing failed ({hex_code})."


def _concise_com_error(exc: BaseException) -> str:
    """Return '0xHRESULT: <server text>' for a com_error, or a short one-line text for anything else."""
    if isinstance(exc, pywintypes.com_error):
        _code, hex_code = _extract_com_hresult(exc)
        detail = ""
        try:
            info = exc.excepinfo
            if info and len(info) > 2 and info[2]:
                detail = f": {str(info[2]).strip()}"
        except Exception:
            detail = ""
        return f"{hex_code}{detail}"
    return re.sub(r"\s+", " ", f"{type(exc).__name__}: {exc}").strip()[:200]


def _homenet_reference_guid(reference: Any) -> str:
    """Extract the adapter GUID from an HNet reference such as HNet_Connection.Guid="{...}"."""
    match = _GUID_RE.search(str(reference or ""))
    return normalize_guid(match.group(0)) if match else ""


def _safe_sharing_state(cfg: Any) -> Tuple[bool, Optional[int]]:
    """Safely read (SharingEnabled, SharingConnectionType) from INetSharingConfiguration."""
    try:
        enabled = bool(cfg.SharingEnabled)
    except Exception:
        return False, None
    if not enabled:
        return False, None
    try:
        return True, int(cfg.SharingConnectionType)
    except Exception:
        return True, None


def _dump_connections(connections: List[Tuple[Any, Any, Any]], attempt: int, stage: str) -> List[Dict[str, Any]]:
    """Log every EnumEveryConnection entry and return structured snapshot records."""
    records: List[Dict[str, Any]] = []
    log.info(
        "[attempt=%d stage=%s] HNetShare EnumEveryConnection returned %d connection(s):",
        attempt,
        stage,
        len(connections),
    )
    for idx, (_, props, cfg) in enumerate(connections, 1):
        enabled, stype = _safe_sharing_state(cfg)
        guid = normalize_guid(str(getattr(props, "Guid", "")))
        rec = {
            "name": str(getattr(props, "Name", "")),
            "device_name": str(getattr(props, "DeviceName", "")),
            "guid": guid,
            "status": getattr(props, "Status", None),
            "sharing_enabled": enabled,
            "sharing_type": stype,
        }
        records.append(rec)
        log.info(
            "  [%d] Name=%r | DeviceName=%r | Guid=%s | Status=%s | SharingEnabled=%s | SharingConnectionType=%s",
            idx,
            rec["name"],
            rec["device_name"],
            rec["guid"],
            rec["status"],
            rec["sharing_enabled"],
            rec["sharing_type"],
        )
    return records


def _sleep_cancellable(seconds: float, cancel_event: Optional[threading.Event] = None) -> bool:
    """Sleep up to seconds, waking early with False when cancel_event is set."""
    if seconds <= 0:
        return not (cancel_event is not None and cancel_event.is_set())
    if cancel_event is None:
        time.sleep(seconds)
        return True
    return not cancel_event.wait(seconds)


def wait_for_hotspot_adapter(
    timeout: float = 15.0,
    poll_interval: float = 0.25,
    ipv4_wait: float = 8.0,
    settle_delay: Optional[float] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Optional[NetworkAdapter]:
    """Wait dynamically until Microsoft Wi-Fi Direct Virtual Adapter is Up with 192.168.137.1 and SharedAccess ready."""
    deadline = time.monotonic() + timeout
    adapter: Optional[NetworkAdapter] = None

    while time.monotonic() < deadline:
        if cancel_event is not None and cancel_event.is_set():
            log.info("Aborted waiting for hotspot virtual adapter (cancelled).")
            return None
        adapter = find_hotspot_virtual_adapter()
        if adapter is not None:
            log.info(
                "Hotspot virtual adapter detected Up: '%s' (desc='%s', ifIndex=%s, guid=%s)",
                adapter.friendly_name,
                adapter.description,
                adapter.if_index,
                adapter.id,
            )
            break
        if not _sleep_cancellable(poll_interval, cancel_event):
            log.info("Aborted waiting for hotspot virtual adapter (cancelled).")
            return None

    if adapter is None:
        log.warning("Timed out after %.1fs waiting for hotspot virtual adapter.", timeout)
        return None

    ipv4_deadline = min(deadline, time.monotonic() + ipv4_wait)
    ipv4_addrs = get_adapter_ipv4_addresses(adapter.friendly_name)
    while HOTSPOT_GATEWAY_IP not in ipv4_addrs and time.monotonic() < ipv4_deadline:
        if not _sleep_cancellable(0.25, cancel_event):
            return None
        adapter = find_hotspot_virtual_adapter() or adapter
        ipv4_addrs = get_adapter_ipv4_addresses(adapter.friendly_name)

    if HOTSPOT_GATEWAY_IP in ipv4_addrs:
        log.info("Hotspot gateway ready: '%s' -> %s", adapter.friendly_name, ipv4_addrs)
    elif ipv4_addrs:
        log.info(
            "Hotspot virtual adapter '%s' has IPv4 %s (expected %s); continuing after settle.",
            adapter.friendly_name,
            ipv4_addrs,
            HOTSPOT_GATEWAY_IP,
        )
    else:
        log.info(
            "Hotspot virtual adapter '%s' is Up (no IPv4 yet); continuing after settle.",
            adapter.friendly_name,
        )

    if cancel_event is not None and cancel_event.is_set():
        return None

    sa_ok, sa_err = ensure_service_running("SharedAccess", "Internet Connection Sharing")
    if not sa_ok:
        log.warning("SharedAccess not confirmed running after hotspot start: %s", sa_err)

    effective_settle = (
        (0.25 if (HOTSPOT_GATEWAY_IP in ipv4_addrs and sa_ok) else 0.55)
        if settle_delay is None
        else float(settle_delay)
    )
    if effective_settle > 0:
        log.debug("Waiting %.2fs settle delay before binding ICS...", effective_settle)
        if not _sleep_cancellable(effective_settle, cancel_event):
            return None

    return find_hotspot_virtual_adapter() or adapter


def build_redacted_diagnostic_bundle(
    *,
    failing_stage: str,
    last_hresult: Optional[int] = None,
    vpn_adapter: Optional[NetworkAdapter] = None,
    hotspot_adapter: Optional[NetworkAdapter] = None,
    uplink_adapter: Optional[NetworkAdapter] = None,
    ics_connections: Optional[List[Dict[str, Any]]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Collect a redacted diagnostic bundle (never includes WireGuard private keys or passwords)."""
    hex_hr = f"0x{last_hresult & 0xFFFFFFFF:08X}" if last_hresult is not None else None

    _, net_ip_if, _ = run_ps_json(
        "@(Get-NetIPInterface -ErrorAction SilentlyContinue | "
        "Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,Forwarding,WeakHostSend,WeakHostReceive,NlMtu,ConnectionState) "
        "| ConvertTo-Json -Depth 2 -Compress"
    )
    _, net_route, _ = run_ps_json(
        "@(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','192.168.137.0/24') } | "
        "Select-Object InterfaceAlias,InterfaceIndex,DestinationPrefix,NextHop,RouteMetric) "
        "| ConvertTo-Json -Depth 2 -Compress"
    )
    _, services, _ = run_ps_json(
        "@(Get-Service SharedAccess,icssvc,BFE,mpssvc,WlanSvc,EventSystem,NlaSvc,Netman -ErrorAction SilentlyContinue | "
        "Select-Object Name,Status,StartType) | ConvertTo-Json -Depth 2 -Compress"
    )

    bundle: Dict[str, Any] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "failing_stage": failing_stage,
        "hresult_decimal": last_hresult,
        "hresult_hex": hex_hr,
        "selected_adapters": {
            "vpn": vpn_adapter.to_dict() if vpn_adapter else None,
            "hotspot": hotspot_adapter.to_dict() if hotspot_adapter else None,
            "uplink": uplink_adapter.to_dict() if uplink_adapter else None,
        },
        "up_adapters": [a.to_dict() for a in list_up_adapters(include_hotspot_virtual=True)],
        "ics_connections": ics_connections or [],
        "net_ip_interface": net_ip_if,
        "net_routes": net_route,
        "core_services": services,
        "third_party_vpn_services": detect_third_party_vpn_services(),
        "event_log_entries": collect_ics_event_log_entries(minutes_back=5, max_events=20),
        "extra": extra or {},
    }

    sanitized_text = redact_sensitive_text(json.dumps(bundle, indent=2, default=str))
    return json.loads(sanitized_text)


def save_diagnostic_bundle(bundle: Dict[str, Any]) -> str:
    """Write redacted diagnostic JSON to the writable app directory and return its path."""
    out_dir = get_app_base_dir() / "diagnostics"
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S")
    out_path = out_dir / f"drac_diag_{ts}.json"
    safe_json = redact_sensitive_text(json.dumps(bundle, indent=2, default=str))
    out_path.write_text(safe_json, encoding="utf-8")
    log.info("Exported redacted diagnostics to '%s'.", out_path)
    return str(out_path)


def build_powershell_ics_bind_script(
    vpn_guid: str,
    hotspot_guid: str,
    order: str = "public_first",
) -> str:
    """Build a Windows PowerShell HNetCfg.HNetShare bind script matching strictly by GUID.

    It runs from Windows PowerShell of either bitness (out-of-process COM), so the other-bitness
    in-proc hnetcfg.dll can be tried without relaunching Drac. Never matches by display name so
    disconnected TAP adapters (e.g. 'Local Area Connection 2') can never be targeted instead of
    the active hotspot virtual adapter.
    """
    vpn_key = guid_key(vpn_guid)
    hs_key = guid_key(hotspot_guid)
    vpn_q = ps_quote(vpn_key)
    hs_q = ps_quote(hs_key)
    order_q = ps_quote("private_first" if order == "private_first" else "public_first")

    return "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            f"$vpnKey = {vpn_q}",
            f"$hsKey = {hs_q}",
            f"$order = {order_q}",
            "$stage = 'create_com'",
            "$enabledNow = @()",
            "try {",
            "  $mgr = New-Object -ComObject HNetCfg.HNetShare",
            "  $vpnCfg = $null; $vpnName = ''; $hsCfg = $null; $hsName = ''",
            "  $toDisable = @()",
            "  $stage = 'enumerate'",
            "  foreach ($c in $mgr.EnumEveryConnection) {",
            "    $p = $mgr.NetConnectionProps($c)",
            "    $cfg = $mgr.INetSharingConfigurationForINetConnection($c)",
            "    $g = ([string]$p.Guid).Trim('{}').ToLower()",
            "    if ($g -eq $vpnKey) { $vpnCfg = $cfg; $vpnName = [string]$p.Name }",
            "    if ($g -eq $hsKey) { $hsCfg = $cfg; $hsName = [string]$p.Name }",
            "    if ($cfg.SharingEnabled) {",
            "      $t = [int]$cfg.SharingConnectionType",
            "      if ($g -eq $vpnKey -and $t -eq 0) { continue }",
            "      if ($g -eq $hsKey -and $t -eq 1) { continue }",
            "      $toDisable += $cfg",
            "    }",
            "  }",
            "  if (-not $vpnCfg) { throw 'STAGE=resolve_public :: VPN GUID not found in HNetShare' }",
            "  if (-not $hsCfg) { throw 'STAGE=resolve_private :: Hotspot GUID not found in HNetShare' }",
            "  $vpnOk = ($vpnCfg.SharingEnabled -and ([int]$vpnCfg.SharingConnectionType -eq 0))",
            "  $hsOk = ($hsCfg.SharingEnabled -and ([int]$hsCfg.SharingConnectionType -eq 1))",
            "  if ($vpnOk -and $hsOk -and $toDisable.Count -eq 0) {",
            "    [PSCustomObject]@{ ok=$true; status='already_bound'; vpn_name=$vpnName; hotspot_name=$hsName; hresult_dec=$null; hresult_hex=$null; stage='ok'; error=$null } | ConvertTo-Json -Compress",
            "    exit 0",
            "  }",
            "  if ($toDisable.Count -gt 0) {",
            "    $stage = 'disable_existing'",
            "    foreach ($d in $toDisable) { try { $d.DisableSharing() } catch {} }",
            "    Start-Sleep -Milliseconds 1200",
            "    $mgr = New-Object -ComObject HNetCfg.HNetShare",
            "    $vpnCfg = $null; $hsCfg = $null",
            "    foreach ($c in $mgr.EnumEveryConnection) {",
            "      $p = $mgr.NetConnectionProps($c)",
            "      $g = ([string]$p.Guid).Trim('{}').ToLower()",
            "      if ($g -eq $vpnKey) { $vpnCfg = $mgr.INetSharingConfigurationForINetConnection($c) }",
            "      if ($g -eq $hsKey) { $hsCfg = $mgr.INetSharingConfigurationForINetConnection($c) }",
            "    }",
            "    if (-not $vpnCfg -or -not $hsCfg) { throw 'STAGE=resolve_post_disable :: Adapter missing after DisableSharing' }",
            "    $vpnOk = ($vpnCfg.SharingEnabled -and ([int]$vpnCfg.SharingConnectionType -eq 0))",
            "    $hsOk = ($hsCfg.SharingEnabled -and ([int]$hsCfg.SharingConnectionType -eq 1))",
            "  }",
            "  if ($order -eq 'private_first') {",
            "    $steps = @(@{s='enable_private';cfg=$hsCfg;t=1;ok=$hsOk}, @{s='enable_public';cfg=$vpnCfg;t=0;ok=$vpnOk})",
            "  } else {",
            "    $steps = @(@{s='enable_public';cfg=$vpnCfg;t=0;ok=$vpnOk}, @{s='enable_private';cfg=$hsCfg;t=1;ok=$hsOk})",
            "  }",
            "  foreach ($st in $steps) {",
            "    $stage = $st.s",
            "    if (-not $st.ok) {",
            "      $st.cfg.EnableSharing($st.t)",
            "      $enabledNow += $st.cfg",
            "    }",
            "  }",
            "  [PSCustomObject]@{ ok=$true; status='bound'; vpn_name=$vpnName; hotspot_name=$hsName; hresult_dec=$null; hresult_hex=$null; stage='ok'; error=$null } | ConvertTo-Json -Compress",
            "} catch {",
            "  foreach ($prev in $enabledNow) { try { $prev.DisableSharing() } catch {} }",
            "  $ex = $_.Exception",
            "  while ($ex.InnerException) { $ex = $ex.InnerException }",
            "  $msg = [string]$ex.Message",
            "  $hr = 0",
            "  if ($msg -notmatch 'STAGE=') { $hr = [int]$ex.HResult }",
            "  if ($msg -match 'STAGE=([^ ]+)') { $stage = $Matches[1] }",
            "  $hex = $null",
            "  if ($hr -ne 0) { $hex = '0x{0:X8}' -f ($hr -band 0xFFFFFFFFL) }",
            "  [PSCustomObject]@{ ok=$false; status='failed'; hresult_dec=$hr; hresult_hex=$hex; stage=$stage; error=$msg } | ConvertTo-Json -Compress",
            "  exit 1",
            "}",
        ]
    )


def _powershell_engine_name(bitness: Optional[int]) -> str:
    return "powershell_com" if bitness is None else f"powershell_com_{int(bitness)}"


def _attempt_record(
    engine: str,
    ok: bool,
    hr: Optional[int],
    stage: str,
    error: Optional[str],
    started: float,
) -> Dict[str, Any]:
    """One step of the bind ladder, kept for drac.log and the diagnostic bundle."""
    return {
        "engine": engine,
        "ok": bool(ok),
        "hresult_hex": f"0x{hr & 0xFFFFFFFF:08X}" if hr is not None else None,
        "stage": stage,
        "error": error,
        "ms": round((time.monotonic() - started) * 1000.0),
    }


class ICSManager:
    """Manages Windows ICS bindings without any on-screen dialog (ladder: see module docstring)."""

    def __init__(
        self,
        enum_poll_timeout: float = 6.0,
        enum_poll_step: float = 0.5,
        state_guard: Optional[Any] = None,
        native_wait_seconds: float = 2.0,
    ) -> None:
        self._state_guard = state_guard
        self._previous_sharing: List[Dict[str, Any]] = []
        self._bound_guids: List[str] = []
        self._hotspot_guid: str = ""
        self._last_hresult: Optional[int] = None
        self._last_connections_dump: List[Dict[str, Any]] = []
        self._last_failed_stage: Optional[str] = None
        self._last_failed_engine: Optional[str] = None
        self._last_service_report: List[Dict[str, Any]] = []
        self._last_bind_engine: Optional[str] = None
        self._last_attempts: List[Dict[str, Any]] = []
        self._last_homenet_report: Optional[Dict[str, Any]] = None
        self._enum_poll_timeout = enum_poll_timeout
        self._enum_poll_step = enum_poll_step
        self._native_wait_seconds = native_wait_seconds

    @property
    def last_bind_engine(self) -> Optional[str]:
        return self._last_bind_engine

    @property
    def last_service_report(self) -> List[Dict[str, Any]]:
        return list(self._last_service_report)

    @property
    def last_attempts(self) -> List[Dict[str, Any]]:
        return list(self._last_attempts)

    @property
    def last_homenet_report(self) -> Optional[Dict[str, Any]]:
        return dict(self._last_homenet_report) if self._last_homenet_report else None

    @property
    def last_failed_engine(self) -> Optional[str]:
        return self._last_failed_engine

    def reset_session_handles(self) -> None:
        """Clear any prior run's GUIDs and cached EnumEveryConnection dumps before a new Start."""
        self._bound_guids.clear()
        self._hotspot_guid = ""
        self._previous_sharing.clear()
        self._last_connections_dump.clear()
        self._last_hresult = None
        self._last_failed_stage = None
        self._last_failed_engine = None
        self._last_bind_engine = None
        self._last_attempts = []
        self._last_homenet_report = None

    def _remember_session_pair(self, vpn_guid: str, hotspot_guid: str) -> None:
        """Record the (Public, Private) pair this session owns, so teardown only ever touches it."""
        self._bound_guids = [normalize_guid(vpn_guid), normalize_guid(hotspot_guid)]
        self._hotspot_guid = normalize_guid(hotspot_guid)

    @property
    def last_hresult(self) -> Optional[int]:
        return self._last_hresult

    @property
    def last_failed_stage(self) -> Optional[str]:
        return self._last_failed_stage

    @property
    def last_connections_dump(self) -> List[Dict[str, Any]]:
        return list(self._last_connections_dump)

    @property
    def previous_sharing_bindings(self) -> List[Dict[str, Any]]:
        return list(self._previous_sharing)

    @staticmethod
    def _match_connection(
        connections: List[Tuple[Any, Any, Any]],
        target: NetworkAdapter,
        is_hotspot: bool = False,
    ) -> Optional[Tuple[Any, Any, Any]]:
        """Match connection in EnumEveryConnection by GUID first (never hardcoded names)."""
        target_guid = guid_key(target.id)
        target_name = target.friendly_name.strip().lower()
        target_desc = target.description.strip().lower()

        # 1. Normalized GUID / NetCfgInstanceId match (case-insensitive, braces stripped)
        if target_guid:
            for entry in connections:
                _, props, _ = entry
                if guid_key(str(getattr(props, "Guid", ""))) == target_guid:
                    return entry

        if is_hotspot:
            # 2. Connected DeviceName containing 'wi-fi direct virtual adapter' (exclude idle siblings)
            wifi_direct_matches: List[Tuple[Any, Any, Any]] = []
            for entry in connections:
                _, props, _ = entry
                dev = str(getattr(props, "DeviceName", "")).strip().lower()
                if "wi-fi direct virtual adapter" in dev and getattr(props, "Status", None) == NCS_CONNECTED:
                    wifi_direct_matches.append(entry)
            if wifi_direct_matches:
                return wifi_direct_matches[0]

            # 3. Connected 'Local Area Connection*' paired with virtual adapter description (exclude idle siblings)
            lac_matches: List[Tuple[Any, Any, Any]] = []
            for entry in connections:
                _, props, _ = entry
                name = str(getattr(props, "Name", "")).strip().lower()
                dev = str(getattr(props, "DeviceName", "")).strip().lower()
                desc_ok = (
                    (bool(target_desc) and (target_desc in dev or dev in target_desc))
                    or "wi-fi direct" in dev
                    or "virtual adapter" in dev
                )
                if name.startswith("local area connection*") and desc_ok and getattr(props, "Status", None) == NCS_CONNECTED:
                    lac_matches.append(entry)
            if lac_matches:
                return lac_matches[0]

            return None

        # Non-hotspot fallback: friendly name then description
        for entry in connections:
            _, props, _ = entry
            if str(getattr(props, "Name", "")).strip().lower() == target_name:
                return entry

        for entry in connections:
            _, props, _ = entry
            dev = str(getattr(props, "DeviceName", "")).strip().lower()
            if target_desc and dev == target_desc:
                return entry

        return None

    @staticmethod
    def _enumerate_connections(mgr: Any) -> List[Tuple[Any, Any, Any]]:
        connections: List[Tuple[Any, Any, Any]] = []
        for conn in mgr.EnumEveryConnection:
            props = mgr.NetConnectionProps(conn)
            cfg = mgr.INetSharingConfigurationForINetConnection(conn)
            connections.append((conn, props, cfg))
        return connections

    def snapshot_connections(self, label: str = "snapshot") -> List[Dict[str, Any]]:
        """Capture and log a fresh read-only EnumEveryConnection snapshot on the STA thread."""

        def _snap() -> List[Dict[str, Any]]:
            mgr = _create_net_sharing_manager()
            connections = self._enumerate_connections(mgr)
            return _dump_connections(connections, attempt=0, stage=label)

        try:
            records = _sta_executor.run(_snap)
            self._last_connections_dump = records
            return records
        except Exception as exc:
            log.debug("snapshot_connections(%s) failed: %s", label, exc)
            return []

    def log_recent_event_log_errors(self, minutes_back: int = 5) -> List[Dict[str, Any]]:
        """Query and log recent System/Application Event Log entries relevant to ICS/0x80040201."""
        entries = collect_ics_event_log_entries(minutes_back=minutes_back, max_events=15)
        if not entries:
            log.info("No matching System/Application Event Log warnings/errors in last %d min.", minutes_back)
            return []
        log.warning("Recent Event Log entries (%d) around ICS failure:", len(entries))
        for item in entries:
            log.warning(
                "  [%s/%s] Provider=%s Id=%s Level=%s: %s",
                item.get("log"),
                item.get("time"),
                item.get("provider"),
                item.get("id"),
                item.get("level"),
                item.get("message", "").replace("\r", " ").replace("\n", " "),
            )
        return entries

    def get_sharing_bindings(self, *, capture_dump: bool = False) -> List[Dict[str, Any]]:
        """Snapshot all active ICS sharing bindings on the STA COM thread."""

        def _query() -> Tuple[List[Dict[str, Any]], Optional[List[Dict[str, Any]]]]:
            mgr = _create_net_sharing_manager()
            connections = self._enumerate_connections(mgr)
            dump = _dump_connections(connections, attempt=0, stage="pre_hotspot") if capture_dump else None
            bindings: List[Dict[str, Any]] = []
            for _, props, cfg in connections:
                enabled, stype = _safe_sharing_state(cfg)
                if enabled:
                    bindings.append(
                        {
                            "guid": normalize_guid(str(getattr(props, "Guid", ""))),
                            "name": str(getattr(props, "Name", "")),
                            "device_name": str(getattr(props, "DeviceName", "")),
                            "sharing_type": stype,
                        }
                    )
            return bindings, dump

        try:
            bindings, dump = _sta_executor.run(_query)
            if dump is not None:
                self._last_connections_dump = dump
            return bindings
        except Exception as exc:
            log.debug("get_sharing_bindings failed: %s", exc)
            return []

    def verify_sharing_pair(self, vpn_guid: str, hotspot_guid: str) -> Tuple[bool, str]:
        """Confirm ICS currently reports Public (0) on VPN GUID and Private (1) on Hotspot GUID."""
        bindings = self.get_sharing_bindings()
        vpn_key = guid_key(vpn_guid)
        hs_key = guid_key(hotspot_guid)
        vpn_ok = False
        hs_ok = False
        for b in bindings:
            k = guid_key(b.get("guid", ""))
            if k == vpn_key and b.get("sharing_type") == ICSSHARINGTYPE_PUBLIC:
                vpn_ok = True
            if k == hs_key and b.get("sharing_type") == ICSSHARINGTYPE_PRIVATE:
                hs_ok = True

        if vpn_ok and hs_ok:
            return True, "ok"
        return False, f"ICS sharing mismatch (vpn_public={vpn_ok}, hotspot_private={hs_ok}, active={bindings})"

    def has_stale_sharing_state(self) -> bool:
        """Return True if any ICS connection still holds SharingEnabled=True unexpectedly."""
        return len(self.get_sharing_bindings()) > 0

    def _bind_once(
        self,
        vpn_adapter: NetworkAdapter,
        hotspot_adapter: NetworkAdapter,
        attempt: int,
        order: str = "public_first",
    ) -> Tuple[bool, Optional[int], Optional[str], str]:
        """Execute one fresh in-process STA COM bind attempt ('private_first' | 'public_first').

        Returns (ok, hresult, user_error, stage); stage is 'already_bound' when the pair was found
        in place and nothing was written.
        """
        stage = "init_com"

        def _apply() -> Tuple[bool, Optional[int], Optional[str], str]:
            nonlocal stage
            live_hotspot = find_hotspot_virtual_adapter() or hotspot_adapter

            stage = "create_hnetshare"
            mgr = _create_net_sharing_manager()
            connections = self._enumerate_connections(mgr)

            self._last_connections_dump = _dump_connections(connections, attempt=attempt, stage="initial_dump")

            # Resolve targets first (with brief HNetShare lag poll) so we can inspect their
            # existing SharingConnectionType BEFORE calling DisableSharing() anywhere.
            stage = "resolve_connections"
            poll_deadline = time.monotonic() + max(0.0, self._enum_poll_timeout)
            vpn_entry = self._match_connection(connections, vpn_adapter, is_hotspot=False)
            hotspot_entry = self._match_connection(connections, live_hotspot, is_hotspot=True)

            poll_round = 0
            while (vpn_entry is None or hotspot_entry is None) and time.monotonic() < poll_deadline:
                poll_round += 1
                log.info(
                    "[attempt=%d stage=%s] Polling HNetShare lag (poll=%d, vpn_found=%s, hotspot_found=%s)...",
                    attempt,
                    stage,
                    poll_round,
                    vpn_entry is not None,
                    hotspot_entry is not None,
                )
                time.sleep(self._enum_poll_step)
                live_hotspot = find_hotspot_virtual_adapter() or live_hotspot
                mgr = _create_net_sharing_manager()
                connections = self._enumerate_connections(mgr)
                vpn_entry = self._match_connection(connections, vpn_adapter, is_hotspot=False)
                hotspot_entry = self._match_connection(connections, live_hotspot, is_hotspot=True)

            if vpn_entry is None:
                stage = "resolve_public"
                self._last_connections_dump = _dump_connections(connections, attempt=attempt, stage="resolve_public_failed")
                return False, None, f"VPN adapter '{vpn_adapter.friendly_name}' was not found in Windows ICS.", stage

            if hotspot_entry is None:
                stage = "resolve_private"
                self._last_connections_dump = _dump_connections(connections, attempt=attempt, stage="resolve_private_failed")
                return False, None, "Hotspot virtual adapter was not found in Windows ICS.", stage

            _, vpn_props, vpn_cfg = vpn_entry
            _, hs_props, hs_cfg = hotspot_entry
            vpn_guid = normalize_guid(str(vpn_props.Guid))
            hs_guid = normalize_guid(str(hs_props.Guid))

            if guid_key(vpn_guid) == guid_key(hs_guid):
                stage = "validate_pair"
                return False, None, "VPN adapter and hotspot virtual adapter resolved to the same GUID.", stage

            vpn_key = guid_key(vpn_guid)
            hs_key = guid_key(hs_guid)

            # Inspect current sharing states; skip redundant DisableSharing() when target
            # adapter already holds its desired role (e.g., hotspot already PRIVATE=1).
            stage = "disable_existing"
            to_disable: List[Tuple[Any, Any, Optional[int]]] = []
            already_public_ok = False
            already_private_ok = False

            for _, props, cfg in connections:
                enabled, cur_type = _safe_sharing_state(cfg)
                if not enabled:
                    continue
                cur_key = guid_key(str(getattr(props, "Guid", "")))
                if cur_key == vpn_key and cur_type == ICSSHARINGTYPE_PUBLIC:
                    already_public_ok = True
                    log.info(
                        "[attempt=%d stage=%s] Keeping existing PUBLIC (0) binding on '%s' (%s).",
                        attempt,
                        stage,
                        props.Name,
                        normalize_guid(str(props.Guid)),
                    )
                    continue
                if cur_key == hs_key and cur_type == ICSSHARINGTYPE_PRIVATE:
                    already_private_ok = True
                    log.info(
                        "[attempt=%d stage=%s] Keeping existing PRIVATE (1) binding on '%s' (%s) — skipping redundant DisableSharing().",
                        attempt,
                        stage,
                        props.Name,
                        normalize_guid(str(props.Guid)),
                    )
                    continue
                to_disable.append((props, cfg, cur_type))

            if already_public_ok and already_private_ok and not to_disable:
                self._remember_session_pair(vpn_guid, hs_guid)
                log.info(
                    "[attempt=%d] ICS already bound correctly: '%s' (Public=0) -> '%s' (Private=1).",
                    attempt,
                    vpn_props.Name,
                    hs_props.Name,
                )
                return True, None, None, "already_bound"

            if to_disable:
                log.info(
                    "[attempt=%d stage=%s] Clearing %d stale/conflicting sharing binding(s): %s",
                    attempt,
                    stage,
                    len(to_disable),
                    [
                        f"{p.Name} ({normalize_guid(str(p.Guid))}, type={t})"
                        for p, _, t in to_disable
                    ],
                )
            else:
                log.info("[attempt=%d stage=%s] No stale/conflicting SharingEnabled=True bindings to clear.", attempt, stage)

            disabled_any = False
            for props, cfg, prev_type in to_disable:
                guid = normalize_guid(str(props.Guid))
                if not any(guid_key(x["guid"]) == guid_key(guid) for x in self._previous_sharing):
                    self._previous_sharing.append(
                        {
                            "guid": guid,
                            "name": str(getattr(props, "Name", "")),
                            "device_name": str(getattr(props, "DeviceName", "")),
                            "sharing_type": prev_type,
                        }
                    )
                try:
                    log.info(
                        "[attempt=%d stage=%s] DisableSharing() on '%s' (%s, type=%s)",
                        attempt,
                        stage,
                        props.Name,
                        guid,
                        prev_type,
                    )
                    cfg.DisableSharing()
                    disabled_any = True
                except pywintypes.com_error as exc:
                    hr, hex_hr = _extract_com_hresult(exc)
                    log.warning(
                        "[attempt=%d stage=%s] DisableSharing failed on '%s' (%s): %s",
                        attempt,
                        stage,
                        props.Name,
                        guid,
                        hex_hr,
                    )

            if disabled_any:
                log.debug("[attempt=%d stage=%s] Waiting 1.8s after clearing stale bindings...", attempt, stage)
                time.sleep(1.8)
                live_hotspot = find_hotspot_virtual_adapter() or live_hotspot
                mgr = _create_net_sharing_manager()
                connections = self._enumerate_connections(mgr)
                vpn_entry = self._match_connection(connections, vpn_adapter, is_hotspot=False)
                hotspot_entry = self._match_connection(connections, live_hotspot, is_hotspot=True)
                if vpn_entry is None or hotspot_entry is None:
                    stage = "resolve_post_disable"
                    self._last_connections_dump = _dump_connections(connections, attempt=attempt, stage="resolve_post_disable_failed")
                    return False, None, "Adapter disappeared from Windows ICS after clearing stale sharing.", stage
                _, vpn_props, vpn_cfg = vpn_entry
                _, hs_props, hs_cfg = hotspot_entry
                vpn_guid = normalize_guid(str(vpn_props.Guid))
                hs_guid = normalize_guid(str(hs_props.Guid))
                already_public_ok = _safe_sharing_state(vpn_cfg) == (True, ICSSHARINGTYPE_PUBLIC)
                already_private_ok = _safe_sharing_state(hs_cfg) == (True, ICSSHARINGTYPE_PRIVATE)

            log.info(
                "[attempt=%d order=%s] Binding Public='%s' (%s, already=%s) <-> Private='%s' (%s, already=%s)",
                attempt,
                order,
                vpn_props.Name,
                vpn_guid,
                already_public_ok,
                hs_props.Name,
                hs_guid,
                already_private_ok,
            )

            steps = (
                [
                    ("enable_private", hs_props, hs_cfg, ICSSHARINGTYPE_PRIVATE, already_private_ok),
                    ("enable_public", vpn_props, vpn_cfg, ICSSHARINGTYPE_PUBLIC, already_public_ok),
                ]
                if order == "private_first"
                else [
                    ("enable_public", vpn_props, vpn_cfg, ICSSHARINGTYPE_PUBLIC, already_public_ok),
                    ("enable_private", hs_props, hs_cfg, ICSSHARINGTYPE_PRIVATE, already_private_ok),
                ]
            )

            enabled_so_far: List[Tuple[Any, Any]] = []
            try:
                for step_stage, step_props, step_cfg, sharing_type, is_already_ok in steps:
                    stage = step_stage
                    if is_already_ok:
                        log.info(
                            "[attempt=%d stage=%s] Skipping EnableSharing(%d) on '%s' (already active with matching role).",
                            attempt,
                            stage,
                            sharing_type,
                            step_props.Name,
                        )
                        continue
                    log.info(
                        "[attempt=%d stage=%s] EnableSharing(%d) on '%s' (%s)...",
                        attempt,
                        stage,
                        sharing_type,
                        step_props.Name,
                        normalize_guid(str(step_props.Guid)),
                    )
                    step_cfg.EnableSharing(sharing_type)
                    enabled_so_far.append((step_props, step_cfg))
            except Exception:
                # Roll back partial single-side binding we created before retrying alternate order
                for prev_props, prev_cfg in reversed(enabled_so_far):
                    try:
                        log.debug(
                            "[attempt=%d] Reverting partial EnableSharing on '%s'...",
                            attempt,
                            prev_props.Name,
                        )
                        prev_cfg.DisableSharing()
                    except Exception:
                        pass
                raise

            self._remember_session_pair(vpn_guid, hs_guid)
            log.info(
                "[attempt=%d order=%s] ICS bound successfully: '%s' (Public=0) -> '%s' (Private=1)",
                attempt,
                order,
                vpn_props.Name,
                hs_props.Name,
            )
            return True, None, None, "ok"

        try:
            return _sta_executor.run(_apply)
        except pywintypes.com_error as exc:
            hr, hex_hr = _extract_com_hresult(exc)
            # Concise exact error for drac.log; the raw COM object dump stays at DEBUG level.
            log.error(
                "[attempt=%d order=%s stage=%s] Windows ICS rejected the COM call: %s",
                attempt,
                order,
                stage,
                _concise_com_error(exc),
            )
            log.debug("[attempt=%d stage=%s] Raw COM error: %r", attempt, stage, exc)
            return False, hr, _format_ics_user_error(hr, hex_hr), stage
        except Exception as exc:
            log.error(
                "[attempt=%d order=%s stage=%s] Unexpected error binding ICS: %s",
                attempt,
                order,
                stage,
                _concise_com_error(exc),
            )
            log.debug("[attempt=%d stage=%s] Traceback", attempt, stage, exc_info=True)
            return False, None, f"Windows ICS binding failed: {_concise_com_error(exc)}", stage

    def _bind_via_powershell_com(
        self,
        vpn_adapter: NetworkAdapter,
        hotspot_adapter: NetworkAdapter,
        attempt: int,
        order: str = "public_first",
        bitness: Optional[int] = None,
    ) -> Tuple[bool, Optional[int], Optional[str], str]:
        """Bind ICS through an out-of-process Windows PowerShell (-STA) HNetCfg.HNetShare, strictly by GUID.

        bitness=32 runs the script in 32-bit (SysWOW64) Windows PowerShell, so the other-bitness
        in-proc hnetcfg.dll is used without relaunching Drac. The returned stage is the script's
        status ('bound' / 'already_bound') on success.
        """
        engine = _powershell_engine_name(bitness)
        script = build_powershell_ics_bind_script(vpn_adapter.id, hotspot_adapter.id, order=order)
        log.info(
            "[attempt=%d engine=%s order=%s] Binding VPN=%s <-> Hotspot=%s by GUID from out-of-process COM...",
            attempt,
            engine,
            order,
            vpn_adapter.id,
            hotspot_adapter.id,
        )
        t0 = time.monotonic()
        try:
            rc, out, err = run_powershell_encoded(script, timeout=20.0, sta=True, bitness=bitness)
        except Exception as exc:
            log.error(
                "[attempt=%d engine=%s] Could not run Windows PowerShell: %s",
                attempt,
                engine,
                _concise_com_error(exc),
            )
            return False, None, f"Windows ICS binding failed: could not run {engine}.", "ps_com_exec"

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        payload: Dict[str, Any] = {}
        if out:
            for line in reversed(out.splitlines()):
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    payload = parsed
                    break

        if rc == 0 and payload.get("ok"):
            self._remember_session_pair(vpn_adapter.id, hotspot_adapter.id)
            status = str(payload.get("status") or "bound")
            log.info(
                "[timing] [attempt=%d engine=%s order=%s] ICS %s in %.0fms ('%s' -> '%s').",
                attempt,
                engine,
                order,
                status,
                elapsed_ms,
                payload.get("vpn_name") or vpn_adapter.friendly_name,
                payload.get("hotspot_name") or hotspot_adapter.friendly_name,
            )
            return True, None, None, status

        raw_hr = payload.get("hresult_dec")
        hr_int = int(raw_hr) if isinstance(raw_hr, (int, float)) and int(raw_hr) != 0 else None
        hex_hr = (
            str(payload.get("hresult_hex") or f"0x{hr_int & 0xFFFFFFFF:08X}") if hr_int is not None else "no-hresult"
        )
        stage = str(payload.get("stage") or "ps_com_bind")
        raw_err = re.sub(
            r"\s+",
            " ",
            redact_sensitive_text(str(payload.get("error") or err or out or f"Windows PowerShell exited with {rc}")),
        ).strip()[:400]
        log.error(
            "[timing] [attempt=%d engine=%s order=%s stage=%s] Failed in %.0fms (%s / %s): %s",
            attempt,
            engine,
            order,
            stage,
            elapsed_ms,
            hex_hr,
            hr_int,
            raw_err,
        )
        msg = (
            _format_ics_user_error(hr_int, hex_hr)
            if hr_int is not None
            else f"Windows ICS binding failed at stage '{stage}': {raw_err}"
        )
        return False, hr_int, msg, stage

    def wait_for_windows_pairing(
        self,
        vpn_adapter: NetworkAdapter,
        hotspot_adapter: NetworkAdapter,
        timeout: float = 4.0,
        poll_interval: float = 0.4,
        cancel_event: Optional[threading.Event] = None,
    ) -> bool:
        """Wait until Windows itself shares VPN (Public) -> hotspot (Private) and adopt that pairing.

        Mobile Hotspot is started from the VPN connection profile, so icssvc normally configures
        this ICS pair on its own; adopting it means no COM write (and no collision with icssvc).
        """
        deadline = time.monotonic() + max(0.0, float(timeout))
        rounds = 0
        detail = ""
        while True:
            if cancel_event is not None and cancel_event.is_set():
                return False
            rounds += 1
            ok, detail = self.verify_sharing_pair(vpn_adapter.id, hotspot_adapter.id)
            if ok:
                self._remember_session_pair(vpn_adapter.id, hotspot_adapter.id)
                log.info(
                    "Windows has paired ICS itself: '%s' (Public) -> '%s' (Private) [check=%d]; adopting it.",
                    vpn_adapter.friendly_name,
                    hotspot_adapter.friendly_name,
                    rounds,
                )
                return True
            if time.monotonic() >= deadline:
                log.info(
                    "Windows had not paired ICS itself within %.1fs (%d check(s)): %s",
                    timeout,
                    rounds,
                    detail,
                )
                return False
            if not _sleep_cancellable(max(0.05, poll_interval), cancel_event):
                return False

    def reconcile_homenet_ics_flags(self, repair: bool = True) -> Dict[str, Any]:
        """Compare the WMI HomeNet ICS flags with what HNetCfg reports and repair disagreements.

        A flag is stale only when WMI claims a connection is shared while HNetCfg does not report
        that role for the same adapter GUID (this is the documented cause of 0x80040201). Stale
        flags are written back as the HNetCfg role with wbemChangeFlagUpdateOnly, so an instance is
        never created. Best-effort: every problem is captured in the report and never raised.
        """
        started = time.monotonic()
        # Survives a failed _work so the report still carries whatever could be read.
        live: Dict[str, Any] = {"public": None, "private": None, "error": None}

        def _work() -> Dict[str, Any]:
            # Live roles straight from Windows ICS (HNetCfg). Unknown (None) means the enumeration was
            # refused, e.g. a non-elevated `diagnostics.py --dry-run`: then nothing can be proven stale,
            # so nothing is ever written and the WMI flags are only listed.
            shared_public: Optional[set] = set()
            shared_private: Optional[set] = set()
            live_error: Optional[str] = None
            try:
                mgr = _create_net_sharing_manager()
                for _, props, cfg in self._enumerate_connections(mgr):
                    enabled, stype = _safe_sharing_state(cfg)
                    if not enabled:
                        continue
                    key = guid_key(str(getattr(props, "Guid", "")))
                    if stype == ICSSHARINGTYPE_PUBLIC:
                        shared_public.add(key)
                    elif stype == ICSSHARINGTYPE_PRIVATE:
                        shared_private.add(key)
            except Exception as exc:
                shared_public, shared_private = None, None
                live_error = _concise_com_error(exc)
                live.update(public=None, private=None, error=live_error)
            else:
                live.update(
                    public=sorted(shared_public) if shared_public is not None else None,
                    private=sorted(shared_private) if shared_private is not None else None,
                    error=live_error,
                )
            live_known = shared_public is not None and shared_private is not None

            service = win32com.client.Dispatch("WbemScripting.SWbemLocator").ConnectServer(
                ".", HOMENET_WMI_NAMESPACE
            )
            report: Dict[str, Any] = {
                "namespace": HOMENET_WMI_NAMESPACE,
                "repair": bool(repair),
                "flagged": int(service.ExecQuery(_HOMENET_FLAGGED_QUERY).Count),
                "live_public": sorted(shared_public) if shared_public is not None else None,
                "live_private": sorted(shared_private) if shared_private is not None else None,
                "live_error": live_error,
                "flagged_entries": [],
                "stale": [],
                "repaired": 0,
                "remaining_stale": None,
                "error": None,
            }

            def _scan(fix: bool) -> List[Dict[str, Any]]:
                found: List[Dict[str, Any]] = []
                seen: List[Dict[str, Any]] = []
                for obj in service.ExecQuery(_HOMENET_FLAGGED_QUERY):
                    wmi_public = bool(obj.Properties_.Item("IsIcsPublic").Value)
                    wmi_private = bool(obj.Properties_.Item("IsIcsPrivate").Value)
                    # Same key form as shared_public/shared_private (lowercase, no braces): a
                    # mismatch here would mark the really shared pair as stale and clear its flags.
                    guid = guid_key(_homenet_reference_guid(obj.Properties_.Item("Connection").Value))
                    seen.append({"guid": guid, "wmi_public": wmi_public, "wmi_private": wmi_private})
                    if not live_known:
                        continue  # nothing to compare against: never guessed, never repaired
                    expect_public = guid in shared_public
                    expect_private = guid in shared_private
                    if wmi_public == expect_public and wmi_private == expect_private:
                        continue
                    entry: Dict[str, Any] = {
                        "guid": guid,
                        "wmi_public": wmi_public,
                        "wmi_private": wmi_private,
                        "expected_public": expect_public,
                        "expected_private": expect_private,
                        "repaired": False,
                        "error": None,
                    }
                    if fix:
                        try:
                            if wmi_public != expect_public:
                                obj.IsIcsPublic = expect_public
                            if wmi_private != expect_private:
                                obj.IsIcsPrivate = expect_private
                            obj.Put_(_WBEM_CHANGE_FLAG_UPDATE_ONLY)
                            entry["repaired"] = True
                        except Exception as exc:
                            entry["error"] = _concise_com_error(exc)
                    found.append(entry)
                report["flagged_entries"] = seen
                return found

            report["stale"] = _scan(repair)
            report["repaired"] = sum(1 for e in report["stale"] if e["repaired"])
            if report["repaired"]:
                report["remaining_stale"] = len(_scan(False))
            report["elapsed_ms"] = round((time.monotonic() - started) * 1000.0)
            return report

        try:
            report = _sta_executor.run(_work)
        except Exception as exc:
            report = {
                "namespace": HOMENET_WMI_NAMESPACE,
                "repair": bool(repair),
                "flagged": 0,
                "live_public": live["public"],
                "live_private": live["private"],
                "live_error": live["error"],
                "flagged_entries": [],
                "stale": [],
                "repaired": 0,
                "remaining_stale": None,
                "error": _concise_com_error(exc),
                "elapsed_ms": round((time.monotonic() - started) * 1000.0),
            }
        self._last_homenet_report = report

        if report.get("error"):
            log.warning(
                "HomeNet ICS flag check failed (%s) in %dms.",
                report["error"],
                report["elapsed_ms"],
            )
        elif report["live_public"] is None:
            log.info(
                "HomeNet ICS flags: %d flagged; Windows ICS roles unreadable (%s), so they were not compared "
                "(nothing written).",
                report["flagged"],
                report.get("live_error") or "unknown",
            )
        elif report["stale"]:
            log.warning(
                "HomeNet ICS flags: %d flagged, %d stale, %d repaired, %s remaining (%dms): %s",
                report["flagged"],
                len(report["stale"]),
                report["repaired"],
                report["remaining_stale"],
                report["elapsed_ms"],
                [
                    f"{e['guid']} public={e['wmi_public']}->{e['expected_public']} "
                    f"private={e['wmi_private']}->{e['expected_private']}"
                    + (f" ERROR {e['error']}" if e["error"] else "")
                    for e in report["stale"]
                ],
            )
        else:
            log.info(
                "HomeNet ICS flags consistent with Windows ICS (%d flagged, %dms).",
                report["flagged"],
                report["elapsed_ms"],
            )
        return report

    def compare_ics_bind_engines(
        self, vpn_adapter: NetworkAdapter, hotspot_adapter: NetworkAdapter
    ) -> Dict[str, Any]:
        """Diagnostic helper: run the GUI-free bind ladder once and report every step.

        diagnostics.py --test-ics-bind exits 0 only when ok is True.
        """
        ok, err = self.enable_ics(vpn_adapter, hotspot_adapter)
        return {
            "python_bits": struct.calcsize("P") * 8,
            "vpn": vpn_adapter.to_dict(),
            "hotspot": hotspot_adapter.to_dict(),
            "ok": ok,
            "error": err,
            "engine": self._last_bind_engine,
            "hresult_hex": f"0x{self._last_hresult & 0xFFFFFFFF:08X}" if self._last_hresult is not None else None,
            "stage": self._last_failed_stage,
            "attempts": list(self._last_attempts),
            "homenet_ics_flags": self.last_homenet_report,
            "connections": list(self._last_connections_dump),
        }

    def enable_ics(
        self,
        vpn_adapter: NetworkAdapter,
        hotspot_adapter: NetworkAdapter,
        *,
        native_wait_seconds: Optional[float] = None,
        prefer_other_bitness: bool = False,
        cancel_event: Optional[threading.Event] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Bind ICS without any dialog; stop cleanly with the exact HRESULT when every rung fails.

        Ladder: adopt the pairing Windows Mobile Hotspot creates itself -> one in-proc COM bind ->
        (0x80040201 / 0x800700AA only) HomeNet flag repair + one more COM bind -> one
        out-of-process other-bitness COM bind. Nothing else is retried or restarted.
        """
        t0 = time.monotonic()
        log.info(
            "Starting ICS bind: VPN='%s' (%s), Hotspot='%s' (%s)",
            vpn_adapter.friendly_name,
            vpn_adapter.id,
            hotspot_adapter.friendly_name,
            hotspot_adapter.id,
        )
        self._last_hresult = None
        self._last_failed_stage = None
        self._last_failed_engine = None
        self._last_bind_engine = None
        self._last_service_report = []
        self._last_attempts = []
        self._last_homenet_report = None
        attempts = self._last_attempts

        def _cancelled() -> bool:
            return cancel_event is not None and cancel_event.is_set()

        def _ok(engine: str, stage: str) -> Tuple[bool, None]:
            self._last_bind_engine = engine
            # Whatever rung succeeded, teardown must know this pair is Drac's session pair.
            self._remember_session_pair(vpn_adapter.id, hotspot_adapter.id)
            log.info(
                "[timing] enable_ics succeeded via %s (stage=%s) in %.0fms after %d step(s).",
                engine,
                stage,
                (time.monotonic() - t0) * 1000.0,
                len(attempts),
            )
            return True, None

        def _fail(
            hr: Optional[int],
            err: Optional[str],
            stage: str,
            engine: Optional[str],
            snapshot: bool = True,
        ) -> Tuple[bool, Optional[str]]:
            self._last_hresult = hr
            self._last_failed_stage = stage
            self._last_failed_engine = engine
            hex_hr = f"0x{hr & 0xFFFFFFFF:08X}" if hr is not None else "no-hresult"
            message = err or "Windows ICS binding failed."
            if snapshot:
                # Read-only adapter snapshot for drac.log next to the exact error.
                self.snapshot_connections("failed_bind")
            log.error(
                "[timing] ICS binding stopped cleanly after %d step(s) in %.0fms "
                "(engine=%s, stage=%s, hresult=%s): %s",
                len(attempts),
                (time.monotonic() - t0) * 1000.0,
                engine,
                stage,
                hex_hr,
                message,
            )
            return False, f"{message} [stage={stage}, engine={engine}, hresult={hex_hr}]"

        def _wait_native(wait_secs: float) -> bool:
            if cancel_event is None:
                return self.wait_for_windows_pairing(vpn_adapter, hotspot_adapter, timeout=wait_secs)
            try:
                return self.wait_for_windows_pairing(
                    vpn_adapter, hotspot_adapter, timeout=wait_secs, cancel_event=cancel_event
                )
            except TypeError:
                return self.wait_for_windows_pairing(vpn_adapter, hotspot_adapter, timeout=wait_secs)

        if _cancelled():
            return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)

        svc_ok, svc_report, svc_err = log_and_repair_ics_services(state_guard=self._state_guard)
        self._last_service_report = svc_report
        if not svc_ok:
            log.error("[stage=service_check] ICS service inspection/repair failed: %s", svc_err)
            return _fail(None, svc_err, "service_check", "service_check", snapshot=False)

        if _cancelled():
            return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)

        # 1. Adopt the pairing Windows Mobile Hotspot creates by itself (no COM write at all).
        wait_seconds = max(
            0.0, self._native_wait_seconds if native_wait_seconds is None else float(native_wait_seconds)
        )
        started = time.monotonic()
        if _wait_native(wait_seconds):
            attempts.append(_attempt_record("windows_native", True, None, "already_bound", None, started))
            return _ok("windows_native", "already_bound")
        if _cancelled():
            return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)
        attempts.append(
            _attempt_record(
                "windows_native",
                False,
                None,
                "not_paired",
                f"Windows had not paired ICS itself within {wait_seconds:.1f}s",
                started,
            )
        )

        other_bits = 64 if struct.calcsize("P") == 4 else 32
        other_engine = _powershell_engine_name(other_bits)
        if prefer_other_bitness and get_powershell_path(other_bits) is not None:
            if _cancelled():
                return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)
            started = time.monotonic()
            ok, hr, err, stage = self._bind_via_powershell_com(
                vpn_adapter, hotspot_adapter, attempt=3, order="public_first", bitness=other_bits
            )
            attempts.append(_attempt_record(other_engine, ok, hr, stage, None if ok else err, started))
            if ok:
                return _ok(other_engine, stage)
            if _cancelled():
                return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)
            if hr is None:
                return _fail(hr, err, stage, other_engine)

        if _cancelled():
            return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)

        # 2. One in-process HNetCfg bind.
        started = time.monotonic()
        ok, hr, err, stage = self._bind_once(vpn_adapter, hotspot_adapter, attempt=1, order="public_first")
        attempts.append(_attempt_record("com", ok, hr, stage, None if ok else err, started))
        if ok:
            return _ok("windows_native" if stage == "already_bound" else "com", stage)
        if _cancelled():
            return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)

        last_hr, last_err, last_stage, last_engine = hr, err, stage, "com"
        if last_hr is None:
            # The adapter was not found in Windows ICS: no other engine enumerates a different list.
            return _fail(last_hr, last_err, last_stage, last_engine)

        if last_hr in _RETRYABLE_HRESULTS:
            # 3. Windows may have finished its own pairing meanwhile.
            started = time.monotonic()
            if _wait_native(_NATIVE_RECHECK_SECONDS):
                attempts.append(_attempt_record("windows_native", True, None, "already_bound", None, started))
                return _ok("windows_native", "already_bound")
            if _cancelled():
                return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)
            attempts.append(
                _attempt_record("windows_native", False, None, "not_paired", "pair still absent", started)
            )

            # 4. Repair stale ICS flags in the WMI HomeNet store (documented cause of 0x80040201),
            #    then exactly one more in-process COM bind.
            self.reconcile_homenet_ics_flags(repair=True)
            if not _sleep_cancellable(0.5, cancel_event):
                return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)
            started = time.monotonic()
            ok, hr, err, stage = self._bind_once(vpn_adapter, hotspot_adapter, attempt=2, order="public_first")
            attempts.append(
                _attempt_record("com_after_wmi_repair", ok, hr, stage, None if ok else err, started)
            )
            if ok:
                return _ok("windows_native" if stage == "already_bound" else "com_after_wmi_repair", stage)
            if _cancelled():
                return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)
            last_hr, last_err, last_stage, last_engine = hr, err, stage, "com_after_wmi_repair"
            if last_hr is None:
                return _fail(last_hr, last_err, last_stage, last_engine)

        # 5. Last rung: the other-bitness in-proc hnetcfg.dll through a separate Windows PowerShell
        #    process (one attempt, skipped when that PowerShell is not installed).
        if prefer_other_bitness and any(a["engine"] == other_engine for a in attempts):
            return _fail(last_hr, last_err, last_stage, last_engine)
        if get_powershell_path(other_bits) is None:
            attempts.append(
                {
                    "engine": other_engine,
                    "ok": False,
                    "hresult_hex": None,
                    "stage": "unavailable",
                    "error": f"{other_bits}-bit Windows PowerShell not found",
                    "ms": 0,
                }
            )
            # The HRESULT/stage belong to the rung that really failed, not to the skipped one.
            return _fail(last_hr, last_err, last_stage, last_engine)

        if _cancelled():
            return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)
        self.reconcile_homenet_ics_flags(repair=True)
        if _cancelled():
            return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)
        started = time.monotonic()
        ok, hr, err, stage = self._bind_via_powershell_com(
            vpn_adapter, hotspot_adapter, attempt=3, order="public_first", bitness=other_bits
        )
        attempts.append(_attempt_record(other_engine, ok, hr, stage, None if ok else err, started))
        if ok:
            return _ok(other_engine, stage)
        if _cancelled():
            return _fail(None, "Hotspot startup cancelled.", "cancelled", "cancelled", snapshot=False)
        return _fail(hr, err, stage, other_engine)

    def disable_ics(
        self,
        prior_bindings: Optional[List[Dict[str, Any]]] = None,
        *,
        session_guids: Optional[Dict[str, Optional[str]]] = None,
    ) -> bool:
        """Undo Drac's own ICS bindings for this session and restore what was shared before Start.

        Only the pair Drac bound or adopted is disabled (plus session_guids, used when a fresh
        process recovers a crashed session from its snapshot). Any binding that already matched the
        pre-start state is kept -- including a hotspot that was on before Drac, which is left on at
        teardown and must keep working -- and nothing else on the system is touched: no sweep of
        other Wi-Fi Direct virtual adapters, no disable-all. Returns True if any binding was disabled.
        """
        t0 = time.monotonic()
        targets = {guid_key(g) for g in self._bound_guids if g}
        extra = session_guids or {}
        targets |= {guid_key(str(g)) for g in extra.values() if g}
        hotspot_key = guid_key(self._hotspot_guid or str(extra.get("hotspot") or ""))
        restore: Dict[str, Dict[str, Any]] = {}
        for item in [*self._previous_sharing, *(prior_bindings or [])]:
            key = guid_key(str(item.get("guid", "")))
            if key and item.get("sharing_type") in (ICSSHARINGTYPE_PUBLIC, ICSSHARINGTYPE_PRIVATE):
                restore[key] = dict(item)

        def _cleanup() -> bool:
            mgr = _create_net_sharing_manager()
            disabled_any = False
            for _, props, cfg in self._enumerate_connections(mgr):
                enabled, stype = _safe_sharing_state(cfg)
                if not enabled:
                    continue
                guid = normalize_guid(str(getattr(props, "Guid", "")))
                key = guid_key(guid)
                prior = restore.get(key)
                if prior is not None and prior.get("sharing_type") == stype:
                    # Shared exactly like this before Drac started: keep it. This also covers a hotspot
                    # that was already on (it is left on at teardown and must keep working).
                    log.info("[stage=cleanup] Keeping pre-existing ICS type=%s on '%s' (%s).", stype, props.Name, guid)
                    continue
                if key != hotspot_key and key not in targets:
                    log.info(
                        "[stage=cleanup] Leaving ICS type=%s on '%s' (%s) untouched (not bound by Drac).",
                        stype,
                        props.Name,
                        guid,
                    )
                    continue
                try:
                    log.info("[stage=cleanup] Disabling ICS on '%s' (%s, type=%s)...", props.Name, guid, stype)
                    cfg.DisableSharing()
                    disabled_any = True
                except Exception as exc:
                    log.warning(
                        "[stage=cleanup] Failed disabling ICS on '%s' (%s): %s",
                        props.Name,
                        guid,
                        _concise_com_error(exc),
                    )

            if restore:
                if disabled_any:
                    time.sleep(0.5)
                by_guid = {
                    guid_key(str(getattr(p, "Guid", ""))): (p, c)
                    for _, p, c in self._enumerate_connections(_create_net_sharing_manager())
                }
                for key, item in restore.items():
                    # The session hotspot adapter goes away with Mobile Hotspot: never re-share it.
                    if key == hotspot_key:
                        continue
                    found = by_guid.get(key)
                    if found is None:
                        continue
                    p, c = found
                    ptype = item.get("sharing_type")
                    if _safe_sharing_state(c) == (True, ptype):
                        continue
                    try:
                        log.info("Restoring prior ICS type=%s on '%s' (%s).", ptype, p.Name, key)
                        c.EnableSharing(int(ptype))
                    except Exception as exc:
                        log.warning(
                            "Could not restore prior ICS binding on '%s': %s",
                            p.Name,
                            _concise_com_error(exc),
                        )

            self._bound_guids.clear()
            self._hotspot_guid = ""
            self._previous_sharing.clear()
            return disabled_any

        try:
            res = bool(_sta_executor.run(_cleanup))
            log.info("[timing] disable_ics took %.0fms (disabled_any=%s).", (time.monotonic() - t0) * 1000.0, res)
            return res
        except Exception as exc:
            log.warning("ICS cleanup encountered an error: %s", _concise_com_error(exc))
            return False
