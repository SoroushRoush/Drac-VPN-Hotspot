"""Windows Mobile Hotspot controller using WinRT NetworkOperatorTetheringManager."""

from __future__ import annotations

import threading
import time
from typing import Callable, Optional, Tuple, TypeVar

import winrt.windows.networking.connectivity as nc
import winrt.windows.networking.networkoperators as no

from core.adapter_detector import normalize_guid
from core.logger import get_logger

log = get_logger("hotspot")
_T = TypeVar("_T")


def _is_sta_block_error(exc: BaseException) -> bool:
    return "single-threaded apartment" in str(exc).lower()


def _run_in_mta_thread(fn: Callable[[], _T], timeout: float = 25.0) -> _T:
    """Execute WinRT async .get() calls on a clean MTA worker thread when caller is STA."""
    box: dict[str, object] = {}

    def _worker() -> None:
        coinit_done = False
        try:
            import pythoncom  # type: ignore

            pythoncom.CoInitializeEx(pythoncom.COINIT_MULTITHREADED)
            coinit_done = True
        except Exception:
            pass
        try:
            box["result"] = fn()
        except BaseException as exc:  # pragma: no cover - surfaced to caller
            box["error"] = exc
        finally:
            if coinit_done:
                try:
                    pythoncom.CoUninitialize()
                except Exception:
                    pass

    worker = threading.Thread(target=_worker, name="DracWinRTMTA", daemon=True)
    worker.start()
    worker.join(timeout=timeout)
    if worker.is_alive():
        raise TimeoutError("WinRT Mobile Hotspot operation timed out on MTA worker thread.")
    if "error" in box:
        raise box["error"]  # type: ignore[misc]
    return box["result"]  # type: ignore[return-value]

_STATUS_MAP = {
    no.TetheringOperationStatus.SUCCESS: "Success",
    no.TetheringOperationStatus.ALREADY_ON: "Hotspot is already active.",
    no.TetheringOperationStatus.UNKNOWN: "Unknown Mobile Hotspot error.",
    no.TetheringOperationStatus.MOBILE_BROADBAND_DEVICE_OFF: "Mobile broadband device is off.",
    no.TetheringOperationStatus.WI_FI_DEVICE_OFF: "Wi-Fi is turned off. Turn on Wi-Fi and try again.",
    no.TetheringOperationStatus.ENTITLEMENT_CHECK_TIMEOUT: "Carrier entitlement check timed out.",
    no.TetheringOperationStatus.ENTITLEMENT_CHECK_FAILURE: "Carrier entitlement check failed.",
    no.TetheringOperationStatus.OPERATION_IN_PROGRESS: "A hotspot operation is already in progress.",
    no.TetheringOperationStatus.BLUETOOTH_DEVICE_OFF: "Bluetooth device is off.",
    no.TetheringOperationStatus.NETWORK_LIMITED_CONNECTIVITY: "Selected connection has limited connectivity.",
    no.TetheringOperationStatus.BAND_INTERFERENCE: "Wi-Fi band interference prevented starting the hotspot.",
    no.TetheringOperationStatus.RADIO_RESTRICTION: "Wi-Fi radio restriction prevented starting the hotspot.",
}


class HotspotController:
    """Manages Windows 10/11 Mobile Hotspot lifecycle via WinRT APIs."""

    def __init__(self) -> None:
        self._manager: Optional[no.NetworkOperatorTetheringManager] = None

    @staticmethod
    def validate_credentials(ssid: str, password: str) -> Tuple[bool, Optional[str]]:
        """Validate hotspot SSID and WPA2 passphrase before calling Windows APIs."""
        clean_ssid = (ssid or "").strip()
        if not clean_ssid:
            return False, "Network name (SSID) is required."
        if len(clean_ssid.encode("utf-8")) > 32:
            return False, "Network name (SSID) must be 32 bytes or fewer."
        if not password or len(password) < 8:
            return False, "Password must be at least 8 characters."
        if len(password) > 63:
            return False, "Password must be 63 characters or fewer."
        return True, None

    @staticmethod
    def _find_connection_profile(preferred_adapter_id: Optional[str] = None) -> Optional[nc.ConnectionProfile]:
        """Locate a connected ConnectionProfile to initialize NetworkOperatorTetheringManager."""
        target_guid = normalize_guid(preferred_adapter_id) if preferred_adapter_id else ""

        internet_profile = nc.NetworkInformation.get_internet_connection_profile()
        if internet_profile is not None:
            try:
                na = internet_profile.network_adapter
                if na is not None and target_guid:
                    prof_guid = normalize_guid(str(na.network_adapter_id))
                    if prof_guid == target_guid:
                        return internet_profile
            except Exception:
                pass

        try:
            profiles = list(nc.NetworkInformation.get_connection_profiles())
        except Exception as exc:
            log.debug("get_connection_profiles failed: %s", exc)
            profiles = []

        if target_guid:
            for prof in profiles:
                try:
                    na = prof.network_adapter
                    if na is not None and normalize_guid(str(na.network_adapter_id)) == target_guid:
                        return prof
                except Exception:
                    continue

        if internet_profile is not None:
            return internet_profile

        # Fallback: pick any connected profile
        for prof in profiles:
            try:
                if prof.get_network_connectivity_level() != nc.NetworkConnectivityLevel.NONE:
                    return prof
            except Exception:
                continue

        return profiles[0] if profiles else None

    def _get_manager(self, preferred_adapter_id: Optional[str] = None) -> no.NetworkOperatorTetheringManager:
        """Obtain a NetworkOperatorTetheringManager instance."""
        profile = self._find_connection_profile(preferred_adapter_id)
        if profile is None:
            raise RuntimeError("No active Windows network connection profile is available.")

        manager = no.NetworkOperatorTetheringManager.create_from_connection_profile(profile)
        self._manager = manager
        return manager

    def _wait_until_off(
        self, manager: no.NetworkOperatorTetheringManager, timeout: float = 5.0
    ) -> bool:
        """Poll tethering_operational_state until OFF or timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if manager.tethering_operational_state == no.TetheringOperationalState.OFF:
                    return True
            except Exception:
                return False
            time.sleep(0.25)
        try:
            return manager.tethering_operational_state == no.TetheringOperationalState.OFF
        except Exception:
            return False

    def start(self, ssid: str, password: str, preferred_adapter_id: Optional[str] = None) -> Tuple[bool, Optional[str]]:
        """Configure SSID/passphrase and start Windows Mobile Hotspot."""
        valid, err = self.validate_credentials(ssid, password)
        if not valid:
            return False, err

        try:
            return self._start_impl(ssid, password, preferred_adapter_id)
        except RuntimeError as exc:
            if _is_sta_block_error(exc):
                log.debug("Caller thread is STA; retrying Mobile Hotspot start on MTA worker.")
                self._manager = None
                try:
                    return _run_in_mta_thread(lambda: self._start_impl(ssid, password, preferred_adapter_id))
                except Exception as mta_exc:
                    log.error("Exception starting Mobile Hotspot on MTA worker: %s", mta_exc, exc_info=True)
                    return False, f"Failed to start Mobile Hotspot: {mta_exc}"
            log.error("Exception starting Mobile Hotspot: %s", exc, exc_info=True)
            return False, f"Failed to start Mobile Hotspot: {exc}"
        except Exception as exc:
            log.error("Exception starting Mobile Hotspot: %s", exc, exc_info=True)
            return False, f"Failed to start Mobile Hotspot: {exc}"

    def _start_impl(
        self, ssid: str, password: str, preferred_adapter_id: Optional[str] = None
    ) -> Tuple[bool, Optional[str]]:
        clean_ssid = ssid.strip()
        try:
            manager = self._get_manager(preferred_adapter_id)
        except OSError as exc:
            log.error("Failed to obtain TetheringManager: %s", exc)
            return False, "Wi-Fi Direct / Mobile Hotspot service is unavailable on this device."
        except Exception as exc:
            log.error("Failed to obtain TetheringManager: %s", exc)
            return False, str(exc)

        cur_state = manager.tethering_operational_state
        if cur_state != no.TetheringOperationalState.OFF:
            log.info(
                "Hotspot is currently %s; stopping cleanly before applying configuration.",
                cur_state,
            )
            if cur_state == no.TetheringOperationalState.IN_TRANSITION:
                self._wait_until_off(manager, timeout=4.0)
            if manager.tethering_operational_state != no.TetheringOperationalState.OFF:
                manager.stop_tethering_async().get()
                self._wait_until_off(manager, timeout=5.0)
                time.sleep(0.5)

        config = manager.get_current_access_point_configuration()
        config.ssid = clean_ssid
        config.passphrase = password
        # TV-safe 2.4 GHz default (improves compatibility with Smart TVs and older Wi-Fi clients)
        try:
            target_band = no.TetheringWiFiBand.TWO_POINT_FOUR_GIGAHERTZ
            supported = True
            if hasattr(config, "is_band_supported"):
                supported = bool(config.is_band_supported(target_band))
            if supported:
                config.band = target_band
                log.info("Configured Mobile Hotspot band=2.4 GHz (TV-safe default).")
            else:
                log.info("2.4 GHz band reported unsupported; leaving OS default band.")
        except Exception as band_exc:
            log.debug("Could not force 2.4 GHz band (keeping OS default): %s", band_exc)

        log.info("Configuring Mobile Hotspot SSID='%s'...", clean_ssid)
        manager.configure_access_point_async(config).get()

        log.info("Starting Mobile Hotspot...")
        result = manager.start_tethering_async().get()
        if result.status in (
            no.TetheringOperationStatus.SUCCESS,
            no.TetheringOperationStatus.ALREADY_ON,
        ):
            log.info("Mobile Hotspot started successfully (status=%s).", result.status)
            return True, None

        msg = _STATUS_MAP.get(result.status, f"Failed to start hotspot (status={result.status}).")
        if result.additional_error_message:
            msg = f"{msg} ({result.additional_error_message})"
        log.error("start_tethering_async failed: %s", msg)
        return False, msg

    def stop(self, reason: str = "unspecified") -> Tuple[bool, Optional[str]]:
        """Stop Windows Mobile Hotspot cleanly and wait until OFF."""
        try:
            return self._stop_impl(reason)
        except RuntimeError as exc:
            if _is_sta_block_error(exc):
                log.debug("Caller thread is STA; retrying Mobile Hotspot stop on MTA worker (reason=%s).", reason)
                self._manager = None
                try:
                    return _run_in_mta_thread(lambda: self._stop_impl(reason))
                except Exception as mta_exc:
                    log.error("Exception stopping Mobile Hotspot (reason=%s): %s", reason, mta_exc)
                    return False, str(mta_exc)
            log.error("Exception stopping Mobile Hotspot (reason=%s): %s", reason, exc)
            return False, str(exc)
        except Exception as exc:
            log.error("Exception stopping Mobile Hotspot (reason=%s): %s", reason, exc)
            return False, str(exc)

    def _stop_impl(self, reason: str = "unspecified") -> Tuple[bool, Optional[str]]:
        try:
            manager = self._manager
            if manager is None:
                manager = self._get_manager()
        except Exception as exc:
            log.debug("No TetheringManager available on stop (reason=%s): %s", reason, exc)
            return True, None

        state = manager.tethering_operational_state
        if state == no.TetheringOperationalState.OFF:
            log.debug("Mobile Hotspot already OFF (reason=%s).", reason)
            return True, None

        log.info("Stopping Mobile Hotspot (reason=%s, current state=%s)...", reason, state)
        if state == no.TetheringOperationalState.IN_TRANSITION:
            if self._wait_until_off(manager, timeout=4.0):
                log.info("Mobile Hotspot transitioned to OFF (reason=%s).", reason)
                return True, None

        result = manager.stop_tethering_async().get()
        off_ok = self._wait_until_off(manager, timeout=5.0)
        if result.status == no.TetheringOperationStatus.SUCCESS or off_ok:
            log.info("Mobile Hotspot stopped (reason=%s, confirmed_off=%s).", reason, off_ok)
            return True, None

        msg = _STATUS_MAP.get(result.status, f"Stop failed (status={result.status}).")
        log.warning("stop_tethering_async returned (reason=%s): %s", reason, msg)
        return False, msg

    def get_status(self) -> Tuple[str, int]:
        """Return (operational_state_str, client_count).

        operational_state_str is one of: 'Off', 'Starting', 'On', 'Stopping'.
        """
        try:
            manager = self._manager or self._get_manager()
            state = manager.tethering_operational_state
            clients = int(manager.client_count)
            if state == no.TetheringOperationalState.ON:
                return "On", clients
            if state == no.TetheringOperationalState.OFF:
                return "Off", 0
            if state == no.TetheringOperationalState.IN_TRANSITION:
                return "Starting", clients
            return "Off", 0
        except Exception as exc:
            log.debug("Hotspot status query failed: %s", exc)
            return "Off", 0
