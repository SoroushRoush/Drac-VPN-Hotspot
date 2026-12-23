"""Persistent configuration manager for Drac v1.0 with Windows DPAPI encryption."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Optional

import win32crypt

from core.logger import get_logger

log = get_logger("config_manager")

_DPAPI_DESCRIPTION = "DracHotspotConfig"
CONFIG_SCHEMA_VERSION = 2
VALID_CONFIG_DNS_POLICIES = ("full_auto", "auto", "fallback", "none")

DEFAULT_CONFIG: Dict[str, Any] = {
    "config_version": CONFIG_SCHEMA_VERSION,
    "ssid": "Drac-VPN",
    "password": "",
    "mode": "auto",
    "last_adapter_id": "",
    "share_mode": "ics",  # "ics" (Windows ICS, GUI-free; falls back to WinDivert L3 NAT), "nat" (WinDivert only), "ics_only"
    "block_quic": False,
    "target_mtu": 0,  # 0 = Auto / Unchanged (only override when user explicitly opts in)
    "enable_mss_clamp": False,
    "enable_windivert_dns": False,
    "dns_policy": "full_auto",  # "full_auto" (smart auto) | "auto" (Multi-DNS) | "fallback" | "none" (Bypass)
    "preferred_ics_engine": "",
}


def get_default_config_path() -> Path:
    """Return %APPDATA%\\Drac\\config.json."""
    appdata = os.environ.get("APPDATA")
    base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
    return base / "Drac" / "config.json"


def _protect_password(password: str) -> str:
    """Encrypt a plaintext password with Windows DPAPI and return base64 string."""
    if not password:
        return ""
    blob = win32crypt.CryptProtectData(
        password.encode("utf-8"),
        _DPAPI_DESCRIPTION,
        None,
        None,
        None,
        0,
    )
    return base64.b64encode(blob).decode("ascii")


def _unprotect_password(encoded: str) -> str:
    """Decrypt a base64 DPAPI blob back into a plaintext password."""
    if not encoded:
        return ""
    try:
        raw_blob = base64.b64decode(encoded.encode("ascii"), validate=True)
        _, plaintext = win32crypt.CryptUnprotectData(raw_blob, None, None, None, 0)
        return plaintext.decode("utf-8")
    except Exception as exc:
        log.warning("Could not decrypt saved password via DPAPI (ignoring): %s", exc)
        return ""


class ConfigManager:
    """Loads and atomically saves Drac user configuration using Windows DPAPI."""

    def __init__(self, config_path: Optional[Path] = None) -> None:
        self._path = config_path or get_default_config_path()
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def _read_raw_locked(self) -> Dict[str, Any]:
        if not self._path.is_file():
            return {}
        try:
            text = self._path.read_text(encoding="utf-8")
            data = json.loads(text)
            return data if isinstance(data, dict) else {}
        except Exception as exc:
            log.warning("Failed reading config file '%s': %s", self._path, exc)
            return {}

    def _write_payload_locked(self, payload: Dict[str, Any]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(self._path.parent),
                prefix="config_",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                json.dump(payload, tmp_file, indent=2, ensure_ascii=False)
                tmp_file.write("\n")
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

            os.replace(str(tmp_path), str(self._path))
            tmp_path = None
        finally:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def load(self) -> Dict[str, Any]:
        """Load saved settings, decrypting password via DPAPI and running one-time schema migrations."""
        with self._lock:
            raw = self._read_raw_locked()

            has_saved = bool(raw)
            ssid = str(raw.get("ssid") or DEFAULT_CONFIG["ssid"])[:32]
            mode_raw = str(raw.get("mode") or DEFAULT_CONFIG["mode"]).strip().lower()
            mode = mode_raw if mode_raw in ("auto", "manual") else "auto"
            last_adapter_id = str(raw.get("last_adapter_id") or "")

            encoded_pw = str(raw.get("password_dpapi") or "")
            password = _unprotect_password(encoded_pw) if encoded_pw else ""

            share_raw = str(raw.get("share_mode") or "ics").strip().lower()
            share_mode = share_raw if share_raw in ("ics", "nat", "ics_only", "proxy") else "ics"
            block_quic = bool(raw.get("block_quic", False))
            enable_mss_clamp = bool(raw.get("enable_mss_clamp", False))
            enable_windivert_dns = bool(raw.get("enable_windivert_dns", False))

            try:
                raw_ver = int(raw.get("config_version") or 1) if has_saved else CONFIG_SCHEMA_VERSION
            except (TypeError, ValueError):
                raw_ver = 1

            dns_raw = str(raw.get("dns_policy") or DEFAULT_CONFIG["dns_policy"]).strip().lower()
            dns_policy = dns_raw if dns_raw in VALID_CONFIG_DNS_POLICIES else DEFAULT_CONFIG["dns_policy"]
            preferred_ics_engine = str(raw.get("preferred_ics_engine") or "").strip()
            try:
                raw_mtu = int(raw.get("target_mtu", 0))
                target_mtu = 0 if raw_mtu <= 0 else max(576, min(1500, raw_mtu))
            except (TypeError, ValueError):
                target_mtu = 0

            # One-time v1 -> v2 migration: move existing users onto Full Auto once, then persist their future choices.
            if has_saved and raw_ver < CONFIG_SCHEMA_VERSION:
                dns_policy = "full_auto"
                migrated_payload = dict(raw)
                migrated_payload["config_version"] = CONFIG_SCHEMA_VERSION
                migrated_payload["dns_policy"] = dns_policy
                try:
                    self._write_payload_locked(migrated_payload)
                    log.info("Migrated config to schema v%d (dns_policy='full_auto').", CONFIG_SCHEMA_VERSION)
                except Exception as exc:
                    log.warning("Non-fatal config v2 migration write failed: %s", exc)

        return {
            "config_version": CONFIG_SCHEMA_VERSION,
            "ssid": ssid,
            "password": password,
            "mode": mode,
            "last_adapter_id": last_adapter_id,
            "share_mode": share_mode,
            "block_quic": block_quic,
            "target_mtu": target_mtu,
            "enable_mss_clamp": enable_mss_clamp,
            "enable_windivert_dns": enable_windivert_dns,
            "dns_policy": dns_policy,
            "preferred_ics_engine": preferred_ics_engine,
            "has_saved_config": has_saved,
        }

    def save(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Validate, DPAPI-encrypt password, and atomically write config.json."""
        if not isinstance(data, dict):
            raise ValueError("Config payload must be a dictionary.")

        with self._lock:
            existing = self._read_raw_locked()

            if "ssid" in data:
                ssid = str(data.get("ssid") or "").strip()[:32] or DEFAULT_CONFIG["ssid"]
            else:
                ssid = str(existing.get("ssid") or DEFAULT_CONFIG["ssid"])[:32]

            if "mode" in data:
                mode_val = str(data.get("mode") or "auto").strip().lower()
                mode = mode_val if mode_val in ("auto", "manual") else "auto"
            else:
                prev_mode = str(existing.get("mode") or "auto").strip().lower()
                mode = prev_mode if prev_mode in ("auto", "manual") else "auto"

            if "last_adapter_id" in data:
                last_adapter_id = str(data.get("last_adapter_id") or "").strip()
            else:
                last_adapter_id = str(existing.get("last_adapter_id") or "").strip()

            if "password" in data:
                pw_plain = str(data.get("password") or "")
                password_dpapi = _protect_password(pw_plain)
            else:
                password_dpapi = str(existing.get("password_dpapi") or "")

            if "share_mode" in data:
                sm = str(data.get("share_mode") or "ics").strip().lower()
                share_mode = sm if sm in ("ics", "nat", "ics_only", "proxy") else "ics"
            else:
                prev_sm = str(existing.get("share_mode") or "ics").strip().lower()
                share_mode = prev_sm if prev_sm in ("ics", "nat", "ics_only", "proxy") else "ics"

            block_quic = bool(data["block_quic"]) if "block_quic" in data else bool(existing.get("block_quic", False))
            enable_mss_clamp = (
                bool(data["enable_mss_clamp"])
                if "enable_mss_clamp" in data
                else bool(existing.get("enable_mss_clamp", False))
            )
            enable_windivert_dns = (
                bool(data["enable_windivert_dns"])
                if "enable_windivert_dns" in data
                else bool(existing.get("enable_windivert_dns", False))
            )
            if "dns_policy" in data:
                dp = str(data.get("dns_policy") or DEFAULT_CONFIG["dns_policy"]).strip().lower()
                dns_policy = dp if dp in VALID_CONFIG_DNS_POLICIES else DEFAULT_CONFIG["dns_policy"]
            else:
                prev_dp = str(existing.get("dns_policy") or DEFAULT_CONFIG["dns_policy"]).strip().lower()
                dns_policy = prev_dp if prev_dp in VALID_CONFIG_DNS_POLICIES else DEFAULT_CONFIG["dns_policy"]
            if "preferred_ics_engine" in data:
                preferred_ics_engine = str(data.get("preferred_ics_engine") or "").strip()
            else:
                preferred_ics_engine = str(existing.get("preferred_ics_engine") or "").strip()
            if "target_mtu" in data:
                try:
                    raw_mtu = int(data["target_mtu"])
                    target_mtu = 0 if raw_mtu <= 0 else max(576, min(1500, raw_mtu))
                except (TypeError, ValueError):
                    target_mtu = 0
            else:
                try:
                    raw_mtu = int(existing.get("target_mtu", 0))
                    target_mtu = 0 if raw_mtu <= 0 else max(576, min(1500, raw_mtu))
                except (TypeError, ValueError):
                    target_mtu = 0

            payload = {
                "config_version": CONFIG_SCHEMA_VERSION,
                "ssid": ssid,
                "password_dpapi": password_dpapi,
                "mode": mode,
                "last_adapter_id": last_adapter_id,
                "share_mode": share_mode,
                "block_quic": block_quic,
                "target_mtu": target_mtu,
                "enable_mss_clamp": enable_mss_clamp,
                "enable_windivert_dns": enable_windivert_dns,
                "dns_policy": dns_policy,
                "preferred_ics_engine": preferred_ics_engine,
            }

            self._write_payload_locked(payload)

        log.info(
            "Saved config to '%s' (ssid='%s', mode='%s', has_password=%s).",
            self._path,
            ssid,
            mode,
            bool(password_dpapi),
        )
        return {
            "config_version": CONFIG_SCHEMA_VERSION,
            "ssid": ssid,
            "mode": mode,
            "last_adapter_id": last_adapter_id,
            "share_mode": share_mode,
            "block_quic": block_quic,
            "target_mtu": target_mtu,
            "enable_mss_clamp": enable_mss_clamp,
            "enable_windivert_dns": enable_windivert_dns,
            "dns_policy": dns_policy,
            "preferred_ics_engine": preferred_ics_engine,
            "has_saved_config": True,
        }
