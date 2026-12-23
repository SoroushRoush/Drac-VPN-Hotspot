"""Shared Windows networking command and inspection helpers (no hardcoded adapter names)."""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import struct
import subprocess
import tempfile
import winreg
from typing import Any, Dict, List, Optional, Tuple

from core.logger import get_logger

log = get_logger("win_net")

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

# Regex patterns used to redact secrets/keys from diagnostic exports
_REDACT_PATTERNS = (
    re.compile(r"(PrivateKey\s*=\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(PresharedKey\s*=\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(\"password(?:_dpapi)?\"\s*:\s*\")([^\"]*)(\")", re.IGNORECASE),
    re.compile(r"(passphrase[\"']?\s*[:=]\s*[\"']?)([^\"'\s,;]+)", re.IGNORECASE),
)


def redact_sensitive_text(text: str) -> str:
    """Redact WireGuard private/preshared keys and passwords from diagnostic strings."""
    result = text
    result = _REDACT_PATTERNS[0].sub(r"\1<REDACTED>", result)
    result = _REDACT_PATTERNS[1].sub(r"\1<REDACTED>", result)
    result = _REDACT_PATTERNS[2].sub(r"\1<REDACTED>\3", result)
    result = _REDACT_PATTERNS[3].sub(r"\1<REDACTED>", result)
    return result


def ps_quote(value: str) -> str:
    """Escape a value safely for single-quoted PowerShell literals."""
    return "'" + str(value).replace("'", "''") + "'"


def run_powershell(script: str, timeout: float = 15.0) -> Tuple[int, str, str]:
    """Execute a short PowerShell script without spawning a console window."""
    proc = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=_NO_WINDOW,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def run_ps_json(script: str, timeout: float = 15.0) -> Tuple[bool, Any, str]:
    """Execute a PowerShell command that emits JSON and return (ok, parsed_obj, error)."""
    wrapped = f"$ProgressPreference='SilentlyContinue'; {script}"
    try:
        rc, out, err = run_powershell(wrapped, timeout=timeout)
    except Exception as exc:
        return False, None, str(exc)

    if rc != 0:
        return False, None, err or f"PowerShell exited with code {rc}"
    if not out:
        return True, None, ""
    try:
        return True, json.loads(out), ""
    except json.JSONDecodeError as exc:
        return False, None, f"Invalid JSON output: {exc} (raw={out[:200]!r})"


def resolve_interface_alias_by_guid(interface_guid: str) -> Optional[str]:
    """Resolve current NetAdapter friendly Name (InterfaceAlias) from InterfaceGuid."""
    guid = interface_guid.strip().strip("{}").upper()
    if not guid:
        return None
    target = f"{{{guid}}}"
    ok, data, _ = run_ps_json(
        f"$a = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | "
        f"Where-Object {{ $_.InterfaceGuid.ToString().ToUpper() -eq {ps_quote(target)} }} | "
        f"Select-Object -First 1 -ExpandProperty Name; "
        f"if ($a) {{ $a | ConvertTo-Json -Compress }}"
    )
    if ok and isinstance(data, str) and data.strip():
        return data.strip()
    return None


def _normalize_ps_bool_setting(val: Any) -> Optional[str]:
    """Normalize PowerShell enum/string values ('Enabled', 1, True) to 'Enabled'|'Disabled'."""
    if val is None:
        return None
    if isinstance(val, bool):
        return "Enabled" if val else "Disabled"
    s = str(val).strip().lower()
    if s in ("enabled", "1", "true"):
        return "Enabled"
    if s in ("disabled", "0", "false"):
        return "Disabled"
    return str(val).strip()


def parse_netsh_interface_output(
    text: str, interface_guid: str, interface_alias: str, address_family: str
) -> Optional[Dict[str, Any]]:
    """Parse `netsh interface ipv4|ipv6 show interfaces <alias>` output into interface state."""
    kv: Dict[str, str] = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kv[k.strip().lower()] = v.strip()

    if "forwarding" not in kv and "link mtu" not in kv and "ifindex" not in kv:
        return None

    mtu_val: Optional[int] = None
    mtu_raw = kv.get("link mtu", "")
    m_mtu = re.search(r"(\d+)", mtu_raw)
    if m_mtu:
        mtu_val = int(m_mtu.group(1))

    idx_val: Optional[int] = None
    if kv.get("ifindex", "").isdigit():
        idx_val = int(kv["ifindex"])

    return {
        "interface_guid": interface_guid,
        "interface_alias": interface_alias,
        "if_index": idx_val,
        "address_family": address_family,
        "forwarding": _normalize_ps_bool_setting(kv.get("forwarding")),
        "weak_host_send": _normalize_ps_bool_setting(kv.get("weak host sends")),
        "weak_host_receive": _normalize_ps_bool_setting(kv.get("weak host receives")),
        "nl_mtu": mtu_val,
        "connection_state": kv.get("state"),
    }


def get_net_ip_interface_state(
    interface_guid: str,
    address_family: str = "IPv4",
    interface_alias: Optional[str] = None,
    *,
    skip_if_absent: bool = True,
) -> Optional[Dict[str, Any]]:
    """Fast native netsh query for Forwarding, WeakHostSend, WeakHostReceive, and Link MTU."""
    alias = interface_alias or resolve_interface_alias_by_guid(interface_guid)
    if not alias:
        return None

    if skip_if_absent and not adapter_exists(alias):
        log.debug("get_net_ip_interface_state(%s, %s): adapter absent; skipping.", alias, address_family)
        return None

    fam_l = "ipv6" if address_family.upper() == "IPV6" else "ipv4"
    try:
        rc, out, err = run_netsh(["interface", fam_l, "show", "interfaces", alias], timeout=4.0)
        if rc == 0 and out:
            parsed = parse_netsh_interface_output(out, interface_guid, alias, address_family)
            if parsed is not None:
                return parsed
        log.debug("netsh show interfaces (%s, %s) rc=%s: %s", alias, address_family, rc, err or out[:120])
    except Exception as exc:
        log.debug("netsh show interfaces (%s, %s) exception: %s", alias, address_family, exc)
    return None


def set_net_ip_interface(
    interface_alias: str,
    address_family: str = "IPv4",
    *,
    forwarding: Optional[str] = None,
    weak_host_send: Optional[str] = None,
    weak_host_receive: Optional[str] = None,
    nl_mtu: Optional[int] = None,
    policy_store: str = "ActiveStore",
) -> Tuple[bool, str]:
    """Update IP interface settings fast via native netsh (ActiveStore); PS fallback only if needed."""
    fam_l = "ipv6" if address_family.upper() == "IPV6" else "ipv4"
    store_l = "active" if policy_store.lower() == "activestore" else "persistent"

    if_args: List[str] = []
    if forwarding in ("Enabled", "Disabled"):
        if_args.append(f"forwarding={forwarding.lower()}")
    if weak_host_send in ("Enabled", "Disabled"):
        if_args.append(f"weakhostsend={weak_host_send.lower()}")
    if weak_host_receive in ("Enabled", "Disabled"):
        if_args.append(f"weakhostreceive={weak_host_receive.lower()}")

    did_any = False
    if if_args:
        did_any = True
        try:
            rc, out, err = run_netsh(
                ["interface", fam_l, "set", "interface", interface_alias, *if_args, f"store={store_l}"],
                timeout=6.0,
            )
            if rc != 0:
                log.debug("netsh set interface failed (%s); trying PS fallback: %s", interface_alias, err or out)
                # Fall through to PowerShell fallback only when netsh actually fails
                ps_params = [
                    f"-InterfaceAlias {ps_quote(interface_alias)}",
                    f"-AddressFamily {address_family}",
                    f"-PolicyStore {policy_store}",
                ]
                if forwarding in ("Enabled", "Disabled"):
                    ps_params.append(f"-Forwarding {forwarding}")
                if weak_host_send in ("Enabled", "Disabled"):
                    ps_params.append(f"-WeakHostSend {weak_host_send}")
                if weak_host_receive in ("Enabled", "Disabled"):
                    ps_params.append(f"-WeakHostReceive {weak_host_receive}")
                prc, _, perr = run_powershell(f"Set-NetIPInterface {' '.join(ps_params)} -ErrorAction Stop")
                if prc != 0:
                    return False, perr or err or out or f"Set-NetIPInterface exited with code {prc}"
        except Exception as exc:
            return False, str(exc)

    if nl_mtu is not None and 576 <= int(nl_mtu) <= 9000:
        did_any = True
        try:
            rc, out, err = run_netsh(
                ["interface", fam_l, "set", "subinterface", interface_alias, f"mtu={int(nl_mtu)}", f"store={store_l}"],
                timeout=6.0,
            )
            if rc != 0:
                prc, _, perr = run_powershell(
                    f"Set-NetIPInterface -InterfaceAlias {ps_quote(interface_alias)} "
                    f"-AddressFamily {address_family} -PolicyStore {policy_store} "
                    f"-NlMtuBytes {int(nl_mtu)} -ErrorAction Stop"
                )
                if prc != 0:
                    return False, perr or err or out or f"netsh set subinterface exited with code {rc}"
        except Exception as exc:
            return False, str(exc)

    if not did_any:
        return True, ""
    return True, ""


def _netsh_table_has_alias(table_output: str, interface_alias: str) -> bool:
    """Return True when a netsh interface table row ends with exactly this alias.

    The alias is compared literally (no wildcard characters), which matters because Windows
    names Mobile Hotspot adapters 'Local Area Connection* <n>'. The Name is the last column and is
    preceded by at least two padding spaces.
    """
    alias = (interface_alias or "").strip()
    if not alias or not table_output:
        return False
    row = re.compile(r"\s{2,}" + re.escape(alias) + r"\s*$")
    return any(row.search(line) for line in table_output.splitlines())


def get_ipv6_binding_enabled(interface_alias: str) -> Optional[bool]:
    """Return whether ms_tcpip6 (IPv6) is bound on interface_alias; None when it cannot be determined.

    Primary check is the native `netsh interface ipv6 show interfaces` table (~50ms): an adapter
    that exists but is missing from that table has IPv6 unbound. Falls back to Get-NetAdapterBinding
    with a literal name comparison (its -Name parameter treats '*' as a wildcard, and it exits 1 when
    nothing matches, which used to be misread as an unknown state).
    """
    alias = (interface_alias or "").strip()
    if not alias:
        return None
    try:
        rc, out, _err = run_netsh(["interface", "ipv6", "show", "interfaces"], timeout=6.0)
        if rc == 0 and out:
            if _netsh_table_has_alias(out, alias):
                return True
            if adapter_exists(alias):
                return False
    except Exception as exc:
        log.debug("netsh IPv6 interface table failed for '%s': %s", alias, exc)

    script = (
        "$b = Get-NetAdapterBinding -Name * -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | "
        f"Where-Object {{ $_.Name -eq {ps_quote(alias)} }} | Select-Object -First 1; "
        "if ($b) { [bool]$b.Enabled | ConvertTo-Json -Compress }; exit 0"
    )
    ok, data, _ = run_ps_json(script)
    if ok and isinstance(data, bool):
        return data
    return None


def set_ipv6_binding_enabled(interface_alias: str, enabled: bool) -> Tuple[bool, str]:
    """Enable or disable the ms_tcpip6 binding on interface_alias (matched literally, never by wildcard)."""
    cmd = "Enable-NetAdapterBinding" if enabled else "Disable-NetAdapterBinding"
    script = (
        "$b = Get-NetAdapterBinding -Name * -ComponentID ms_tcpip6 -ErrorAction Stop | "
        f"Where-Object {{ $_.Name -eq {ps_quote(interface_alias)} }} | Select-Object -First 1; "
        "if (-not $b) { Write-Output 'DRAC_BINDING_NOT_FOUND'; exit 0 }; "
        f"$b | {cmd} -Confirm:$false -ErrorAction Stop; exit 0"
    )
    try:
        rc, out, err = run_powershell(script)
        if rc != 0:
            return False, err or f"{cmd} exited with code {rc}"
        if "DRAC_BINDING_NOT_FOUND" in (out or ""):
            return False, f"ms_tcpip6 binding not found for '{interface_alias}'."
        return True, ""
    except Exception as exc:
        return False, str(exc)


_CLIXML_SEGMENT_RE = re.compile(r'<S S="(?:Error|Warning)">(.*?)</S>', re.DOTALL)
# First line(s) of the boilerplate PowerShell prints after an error record.
_PS_ERROR_BOILERPLATE = ("At line:", "+", "    + ", "CategoryInfo", "FullyQualifiedErrorId")


def summarize_powershell_error(text: str, limit: int = 400) -> str:
    """Condense PowerShell stderr to the real error text.

    With -EncodedCommand, redirected stderr arrives as CLIXML in which PowerShell first echoes every
    line of the script source as an <S S="Error"> segment and only then reports the actual error.
    """
    if not text:
        return ""
    if "<S S=" in text:
        segments = [
            re.sub(r"\s+", " ", seg.replace("_x000D__x000A_", " ").replace("_x000D_", " ").replace("_x000A_", " ")).strip()
            for seg in _CLIXML_SEGMENT_RE.findall(text)
        ]
        segments = [seg for seg in segments if seg and not seg.startswith(_PS_ERROR_BOILERPLATE)]
        # A script-level failure that reached the end of the script is reported as '} : <message>'.
        for seg in segments:
            if seg.startswith("} : "):
                return seg[4:].strip()[:limit]
        # Otherwise the message is the last segment that is not an echoed source line.
        source_like = ("$", "try", "catch", "}", "{", "if ", "if(", "foreach ", "else", "|", "Out-Null")
        candidates = [
            seg
            for seg in segments
            if (not seg.lstrip().startswith(source_like) and " : " in seg) or seg.rstrip().endswith(".")
        ]
        return (candidates[-1] if candidates else (segments[-1] if segments else ""))[:limit]
    return re.sub(r"\s+", " ", text.replace("#< CLIXML", "")).strip()[:limit]


_MAX_ENCODED_CMD_CHARS = 24000


def get_powershell_path(bitness: Optional[int] = None) -> Optional[str]:
    """Return the Windows PowerShell executable path to use, or None when the requested one is absent.

    bitness=None keeps the default behaviour: whatever 'powershell' resolves to on PATH.
    On 64-bit Windows, bitness=64 and bitness=32 select the System32 and SysWOW64 builds explicitly
    (Sysnative is used by a 32-bit parent, because System32 is redirected to SysWOW64 there).
    """
    root = os.environ.get("SystemRoot") or os.environ.get("SystemWindir") or r"C:\Windows"
    if bitness is None:
        return "powershell"
    rel = r"WindowsPowerShell\v1.0\powershell.exe"
    if bitness == 32:
        candidate = os.path.join(root, "SysWOW64", rel)
        return candidate if os.path.isfile(candidate) else None
    if bitness == 64:
        if struct.calcsize("P") == 4 and os.path.isdir(os.path.join(root, "SysWOW64")):
            candidate = os.path.join(root, "Sysnative", rel)  # 32-bit parent on 64-bit Windows
        else:
            candidate = os.path.join(root, "System32", rel)
        return candidate if os.path.isfile(candidate) else None
    return None


def run_powershell_encoded(
    script: str, timeout: float = 25.0, sta: bool = False, bitness: Optional[int] = None
) -> Tuple[int, str, str]:
    """Run a multi-line PowerShell script safely (native 64-bit System32 unless bitness says otherwise).

    Uses UTF-16LE -EncodedCommand for compact scripts and automatically switches to
    a short-lived UTF-8-BOM temp -File script when Base64 would approach Windows's
    32,767-char CreateProcess limit (preventing WinError 206).
    """
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    args = [get_powershell_path(bitness) or "powershell"]
    if sta:
        args.append("-STA")
    args.extend(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"])

    tmp_path: Optional[str] = None
    try:
        if len(encoded) > _MAX_ENCODED_CMD_CHARS:
            fd, tmp_path = tempfile.mkstemp(prefix="drac_ps_", suffix=".ps1")
            with os.fdopen(fd, "w", encoding="utf-8-sig", newline="\n") as fh:
                fh.write(script)
            args.extend(["-File", tmp_path])
        else:
            args.extend(["-EncodedCommand", encoded])

        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def run_netsh(args: List[str], timeout: float = 6.0) -> Tuple[int, str, str]:
    """Execute native Windows netsh.exe (~30-60ms, no PowerShell cold start)."""
    proc = subprocess.run(
        ["netsh", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=_NO_WINDOW,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def adapter_exists(interface_alias: str) -> bool:
    """Fast native check (~0.1ms) whether an interface alias currently exists via psutil."""
    if not interface_alias:
        return False
    try:
        import psutil

        target = interface_alias.strip().lower()
        return any(name.strip().lower() == target for name in psutil.net_if_addrs())
    except Exception:
        return False


def is_hotspot_ephemeral_adapter(alias: str = "", description: str = "", role: str = "") -> bool:
    """Return True for ephemeral Windows Mobile Hotspot virtual adapters."""
    if role == "hotspot":
        return True
    name_l = (alias or "").strip().lower()
    desc_l = (description or "").strip().lower()
    return "wi-fi direct virtual adapter" in desc_l or name_l.startswith("local area connection*")


def _read_registry_nameserver(interface_guid: str, address_family: str = "IPv4") -> Optional[Tuple[str, List[str]]]:
    """Fast native winreg lookup for DHCP vs static DNS servers (~0.1ms, zero PowerShell)."""
    if not interface_guid:
        return None
    guid_braced = interface_guid if interface_guid.startswith("{") else f"{{{interface_guid}}}"
    sub_root = "Tcpip" if address_family.upper() == "IPV4" else "Tcpip6"
    key_path = rf"SYSTEM\CurrentControlSet\Services\{sub_root}\Parameters\Interfaces\{guid_braced}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as key:
            for val_name, mode in (("NameServer", "static"), ("DhcpNameServer", "dhcp")):
                try:
                    raw, _ = winreg.QueryValueEx(key, val_name)
                except FileNotFoundError:
                    continue
                text = str(raw or "").strip()
                if text:
                    servers = [s.strip() for s in re.split(r"[\s,]+", text) if s.strip()]
                    if servers:
                        return mode, servers
            return "dhcp", []
    except OSError:
        return None


def get_dns_servers_for_interface(
    interface_alias: str, address_family: str = "IPv4", interface_guid: Optional[str] = None
) -> List[str]:
    """Return DNS server addresses (fast winreg path when GUID is provided, PS fallback otherwise)."""
    if interface_guid:
        reg_res = _read_registry_nameserver(interface_guid, address_family)
        if reg_res is not None:
            return reg_res[1]

    script = (
        f"$d = Get-DnsClientServerAddress -InterfaceAlias {ps_quote(interface_alias)} "
        f"-AddressFamily {address_family} -ErrorAction SilentlyContinue | "
        f"Select-Object -ExpandProperty ServerAddresses; "
        f"if ($d) {{ @($d) | ConvertTo-Json -Compress }}"
    )
    ok, data, _ = run_ps_json(script)
    if not ok or data is None:
        return []
    if isinstance(data, str):
        return [data] if data.strip() else []
    if isinstance(data, list):
        return [str(x).strip() for x in data if str(x).strip()]
    return []


def get_dns_client_config(
    interface_guid: str,
    interface_alias: Optional[str] = None,
    address_family: str = "IPv4",
) -> Optional[Dict[str, Any]]:
    """Capture exact IPv4/IPv6 DNS mode ('dhcp' vs 'static') and server list via native winreg."""
    reg_res = _read_registry_nameserver(interface_guid, address_family)
    if reg_res is not None:
        mode, servers = reg_res
        return {"mode": mode, "servers": servers, "address_family": address_family}

    alias = interface_alias or resolve_interface_alias_by_guid(interface_guid) or ""
    if not alias:
        return None

    guid_braced = interface_guid if interface_guid.startswith("{") else f"{{{interface_guid}}}"
    reg_sub = "Tcpip" if address_family.upper() == "IPV4" else "Tcpip6"
    script = (
        f"$ns = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\{reg_sub}\\Parameters\\Interfaces\\{guid_braced}' "
        f"-Name 'NameServer' -ErrorAction SilentlyContinue).NameServer; "
        f"$cur = @(Get-DnsClientServerAddress -InterfaceAlias {ps_quote(alias)} -AddressFamily {address_family} "
        f"-ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses); "
        f"[PSCustomObject]@{{ StaticNameServer=[string]$ns; CurrentServers=$cur }} | ConvertTo-Json -Depth 2 -Compress"
    )
    ok, data, _ = run_ps_json(script)
    if not ok or not isinstance(data, dict):
        return None

    static_raw = str(data.get("StaticNameServer") or "").strip()
    if static_raw:
        servers = [s.strip() for s in re.split(r"[\s,]+", static_raw) if s.strip()]
        return {"mode": "static", "servers": servers, "address_family": address_family}

    cur_raw = data.get("CurrentServers") or []
    cur_list = [str(x).strip() for x in (cur_raw if isinstance(cur_raw, list) else [cur_raw]) if str(x).strip()]
    return {"mode": "dhcp", "servers": cur_list, "address_family": address_family}


def set_dns_client_servers(
    interface_alias: str, servers: List[str], address_family: str = "IPv4"
) -> Tuple[bool, str]:
    """Temporarily assign static DNS servers fast via native netsh (~40ms)."""
    clean = [str(s).strip() for s in servers if str(s).strip()]
    if not clean:
        return False, "No DNS servers provided."
    fam_l = "ipv6" if address_family.upper() == "IPV6" else "ipv4"
    try:
        rc, out, err = run_netsh(
            [
                "interface", fam_l, "set", "dnsservers",
                f"name={interface_alias}", "source=static",
                f"address={clean[0]}", "register=none", "validate=no",
            ],
            timeout=6.0,
        )
        if rc == 0:
            for idx, extra_ip in enumerate(clean[1:], 2):
                run_netsh(
                    [
                        "interface", fam_l, "add", "dnsservers",
                        f"name={interface_alias}", f"address={extra_ip}",
                        f"index={idx}", "validate=no",
                    ],
                    timeout=5.0,
                )
            return True, ""
        log.debug("netsh set dnsservers failed (%s); falling back to PowerShell: %s", interface_alias, err or out)
    except Exception as exc:
        log.debug("netsh set dnsservers exception (%s): %s", interface_alias, exc)

    arr_ps = "@(" + ",".join(ps_quote(s) for s in clean) + ")"
    script = (
        f"Set-DnsClientServerAddress -InterfaceAlias {ps_quote(interface_alias)} "
        f"-ServerAddresses {arr_ps} -ErrorAction Stop"
    )
    try:
        rc, _, err = run_powershell(script)
        if rc != 0:
            return False, err or f"Set-DnsClientServerAddress exited with code {rc}"
        return True, ""
    except Exception as exc:
        return False, str(exc)


def reset_dns_client_to_dhcp(interface_alias: str, address_family: str = "IPv4") -> Tuple[bool, str]:
    """Restore interface_alias DNS configuration back to automatic (DHCP) via fast native netsh."""
    fam_l = "ipv6" if address_family.upper() == "IPV6" else "ipv4"
    try:
        rc, out, err = run_netsh(
            ["interface", fam_l, "set", "dnsservers", f"name={interface_alias}", "source=dhcp"],
            timeout=6.0,
        )
        if rc == 0:
            return True, ""
        log.debug("netsh reset dnsservers failed (%s); falling back to PowerShell: %s", interface_alias, err or out)
    except Exception as exc:
        log.debug("netsh reset dnsservers exception (%s): %s", interface_alias, exc)

    script = (
        f"Set-DnsClientServerAddress -InterfaceAlias {ps_quote(interface_alias)} "
        f"-ResetServerAddresses -ErrorAction Stop"
    )
    try:
        rc, _, err = run_powershell(script)
        if rc != 0:
            return False, err or f"Set-DnsClientServerAddress -ResetServerAddresses exited with code {rc}"
        return True, ""
    except Exception as exc:
        return False, str(exc)


def flush_dns_cache() -> None:
    """Flush the Windows DNS client resolver cache (best effort)."""
    try:
        subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=_NO_WINDOW,
        )
    except Exception:
        pass


def check_port_53_owner(bind_ip: str = "192.168.137.1", *, fast_if_busy: bool = False) -> Dict[str, Any]:
    """Inspect UDP/TCP port 53 ownership on bind_ip (including 0.0.0.0/::) without PowerShell when possible."""
    result: Dict[str, Any] = {
        "udp_listeners": [],
        "tcp_listeners": [],
        "udp_bind_free": False,
        "tcp_bind_free": False,
        "shared_access_owns_53": False,
    }

    # 1. Fast non-destructive bind probe on bind_ip:53 (~0.1ms)
    for sock_type, key in ((socket.SOCK_DGRAM, "udp_bind_free"), (socket.SOCK_STREAM, "tcp_bind_free")):
        sock = socket.socket(socket.AF_INET, sock_type)
        try:
            sock.bind((bind_ip, 53))
            result[key] = True
        except OSError:
            result[key] = False
        finally:
            try:
                sock.close()
            except OSError:
                pass

    # 2. Fast Win32 socket table check via psutil (~2ms, catches svchost on 0.0.0.0:53 too)
    psutil_ok = False
    try:
        import psutil

        proc_cache: Dict[int, str] = {}
        for conn in psutil.net_connections(kind="inet"):
            laddr = getattr(conn, "laddr", None)
            if not laddr or getattr(laddr, "port", None) != 53:
                continue
            is_udp = conn.type == socket.SOCK_DGRAM
            is_tcp_listen = conn.type == socket.SOCK_STREAM and str(getattr(conn, "status", "")).upper() == "LISTEN"
            if not (is_udp or is_tcp_listen):
                continue
            ip = str(getattr(laddr, "ip", ""))
            pid = int(getattr(conn, "pid", 0) or 0)
            if pid not in proc_cache:
                if pid > 0:
                    try:
                        proc_cache[pid] = psutil.Process(pid).name()
                    except Exception:
                        proc_cache[pid] = ""
                else:
                    proc_cache[pid] = ""
            pname = proc_cache[pid]
            entry = {"LocalAddress": ip, "OwningProcess": pid, "Process": pname}
            if is_udp:
                result["udp_listeners"].append(entry)
            else:
                result["tcp_listeners"].append(entry)
            if ip in (bind_ip, "0.0.0.0", "::", "") and ("svchost" in pname.lower() or (pid > 0 and not pname)):
                result["shared_access_owns_53"] = True
        psutil_ok = True
    except Exception as exc:
        log.debug("psutil port 53 check fallback: %s", exc)

    if psutil_ok:
        return result

    if fast_if_busy and not result["udp_bind_free"]:
        result["shared_access_owns_53"] = True
        return result

    ok, data, _ = run_ps_json(
        "$u = @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | "
        "ForEach-Object { [PSCustomObject]@{ LocalAddress=$_.LocalAddress; OwningProcess=[int]$_.OwningProcess; "
        "Process=(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name } }); "
        "$t = @(Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue | "
        "ForEach-Object { [PSCustomObject]@{ LocalAddress=$_.LocalAddress; OwningProcess=[int]$_.OwningProcess; "
        "Process=(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name } }); "
        "[PSCustomObject]@{ udp=$u; tcp=$t } | ConvertTo-Json -Depth 3 -Compress"
    )
    if ok and isinstance(data, dict):
        result["udp_listeners"] = data.get("udp") or []
        result["tcp_listeners"] = data.get("tcp") or []
        all_listeners = [*result["udp_listeners"], *result["tcp_listeners"]]
        for item in all_listeners:
            addr = str(item.get("LocalAddress", ""))
            proc = str(item.get("Process", "")).lower()
            if addr in (bind_ip, "0.0.0.0", "::") and "svchost" in proc:
                result["shared_access_owns_53"] = True

    return result
