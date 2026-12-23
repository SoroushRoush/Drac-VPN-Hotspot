"""Client traffic reliability manager: MTU/PMTUD, DNS leak/DoT guard, IPv6 isolation, QUIC toggle."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
import threading
from typing import Dict, List, Optional, Sequence, Tuple

from core.adapter_detector import (
    HOTSPOT_GATEWAY_IP,
    HOTSPOT_SUBNET_CIDR,
    NetworkAdapter,
    find_hotspot_virtual_adapter,
    get_adapter_ipv4_addresses,
    get_physical_wan_adapters,
)
from core.dns_redirect import DEFAULT_UPSTREAM_DNS, WinDivertDNSRedirector
from core.logger import get_logger
from core.state_guard import StateGuard
from core.win_net import (
    check_port_53_owner,
    flush_dns_cache,
    get_dns_servers_for_interface,
    get_ipv6_binding_enabled,
    get_net_ip_interface_state,
    ps_quote,
    redact_sensitive_text,
    run_powershell_encoded,
    set_dns_client_servers,
    set_ipv6_binding_enabled,
    set_net_ip_interface,
    summarize_powershell_error,
)

log = get_logger("traffic_fix")

RULE_PREFIX = "DracHotspot_"
DEFAULT_TARGET_MTU = 0  # 0 = Auto / Unchanged (leave Windows hotspot MTU untouched unless opted in)
FALLBACK_VPN_DNS = DEFAULT_UPSTREAM_DNS
VALID_DNS_POLICIES = ("full_auto", "auto", "fallback", "none")

_SELF_DNS_PROXY_KEYWORDS = (
    "v2ray",
    "xray",
    "sing-tun",
    "sing-box",
    "singbox",
    "clash",
    "mihomo",
    "nekobox",
    "nekoray",
    "hiddify",
)
_FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")


def is_self_dns_proxy_tunnel(
    vpn_adapter: NetworkAdapter,
    vpn_dns: Optional[Sequence[str]] = None,
) -> bool:
    """Return True when the VPN belongs to a proxy-TUN core (v2rayN/Xray/sing-box/Clash) that manages DNS internally."""
    combined = f"{vpn_adapter.friendly_name} {vpn_adapter.description}".lower()
    if any(kw in combined for kw in _SELF_DNS_PROXY_KEYWORDS):
        return True
    for raw_ip in vpn_dns or ():
        s = str(raw_ip or "").strip()
        if not s:
            continue
        if s == "172.19.0.2":
            return True
        try:
            addr = ipaddress.IPv4Address(s)
        except ValueError:
            continue
        if addr in _FAKE_IP_NET or addr.is_loopback:
            return True
    return False


def build_upstream_dns_list(
    vpn_dns: Optional[Sequence[str]] = None,
    *,
    fallbacks: Sequence[str] = FALLBACK_VPN_DNS,
    max_servers: int = 4,
) -> List[str]:
    """Merge VPN interface DNS servers with public fallback resolvers, deduplicated in order."""
    out: List[str] = []
    seen: set[str] = set()
    for raw in [*(vpn_dns or ()), *fallbacks]:
        item = str(raw or "").strip()
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= max_servers:
            break
    return out or list(FALLBACK_VPN_DNS[:max_servers])
# Windows 10 MSFT_NetFirewallRule rejects '::/0' (0x80070057); split into two /1 prefixes.
IPV6_ALL_PREFIXES_PS = "@('::/1','8000::/1')"
OPTIONAL_IPV6_RULE_NAMES = frozenset(
    {
        f"{RULE_PREFIX}BlockIPv6_Hotspot_In",
        f"{RULE_PREFIX}BlockIPv6_Hotspot_Out",
    }
)
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_MARKER_LINE_RE = re.compile(r"^(RULE_FAILED|RULE_ERROR|SKIPPED|SKIPPED_ERROR)\s*[:=]\s*(.*)$")


def _script_markers(stdout: str) -> Dict[str, List[str]]:
    """Collect the plain marker lines the batched firewall script writes to stdout.

    Both 'NAME=value' and 'NAME: value' spellings are accepted. stderr of -EncodedCommand is CLIXML
    (PowerShell echoes the whole script source there), so the script reports through these stdout
    markers instead.
    """
    markers: Dict[str, List[str]] = {}
    for raw in (stdout or "").splitlines():
        match = _MARKER_LINE_RE.match(raw.strip())
        if match:
            markers.setdefault(match.group(1), []).append(match.group(2).strip())
    return markers


def _failing_rule(markers: Dict[str, List[str]], rule_names: List[str], stderr: str) -> Tuple[str, str]:
    """Return (rule name, concise Windows error) for a failed firewall batch.

    The stdout markers are authoritative; without them fall back to the CLIXML stderr and accept
    only a rule name this batch really created (never the literal '$ruleName' echo).
    """
    failed = (markers.get("RULE_FAILED") or [""])[0].strip()
    if failed in rule_names:
        detail = (markers.get("RULE_ERROR") or [""])[0].strip()
        return failed, detail or summarize_powershell_error(stderr) or "Windows rejected the rule"
    match = re.search(
        r"RULE=(" + "|".join(re.escape(n) for n in rule_names) + r")\s*::\s*([^\r\n<]*)",
        stderr or "",
    )
    if match:
        # Keep only the message after 'RULE=<name> :: '; the rule is already named in the result.
        detail = match.group(2).strip() or summarize_powershell_error(stderr)
        return match.group(1), detail or "Windows rejected the rule"
    return "unknown", summarize_powershell_error(stderr) or "PowerShell exited without naming the rule"


def compute_safe_hotspot_mtu(vpn_nl_mtu: Optional[int], target_mtu: int = DEFAULT_TARGET_MTU) -> int:
    """Align hotspot IPv4 MTU to min(vpn_nl_mtu, target_mtu) bounded to safe IPv4 floor 1280 (or 576)."""
    safe_cap = max(576, min(1500, int(target_mtu)))
    if vpn_nl_mtu is None or vpn_nl_mtu <= 0:
        return safe_cap
    return max(576, min(int(vpn_nl_mtu), safe_cap))


def cleanup_orphan_rules(specific_names: Optional[List[str]] = None) -> None:
    """Remove ONLY DracHotspot_* Windows Firewall rules fast via native netsh (never name=all)."""
    names_to_delete = sorted({n for n in (specific_names or []) if n and n.startswith(RULE_PREFIX)})

    if not names_to_delete:
        try:
            proc = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                creationflags=_NO_WINDOW,
            )
            found = set()
            for line in proc.stdout.splitlines():
                if line.lower().startswith("rule name:"):
                    name = line.split(":", 1)[1].strip()
                    if name.startswith(RULE_PREFIX):
                        found.add(name)
            names_to_delete = sorted(found)
        except Exception as exc:
            log.warning("netsh firewall list failed: %s", exc)
            return

    if not names_to_delete:
        log.debug("No '%s*' firewall rules present.", RULE_PREFIX)
        return

    for name in names_to_delete:
        if not name.startswith(RULE_PREFIX):
            continue
        try:
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                capture_output=True,
                text=True,
                timeout=5,
                creationflags=_NO_WINDOW,
            )
        except Exception:
            pass
    log.debug("Removed %d '%s*' firewall rule(s) via netsh.", len(names_to_delete), RULE_PREFIX)


class MSSClampHook:
    """Optional TCP MSS clamping hook using WinDivert (off by default).

    Plain `netsh` cannot perform iptables-style TCPMSS clamping on Windows ICS NAT.
    This hook only activates when the user explicitly opts into a signed/bundled
    WinDivert driver; otherwise Drac relies on MTU alignment + PMTUD (ICMPv4 3:4).
    """

    def __init__(self, enabled: bool = False, max_mss: int = 1240) -> None:
        self._enabled = enabled
        self._max_mss = max_mss
        self._active = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def is_active(self) -> bool:
        return self._active

    def start(self) -> Tuple[bool, Optional[str]]:
        if not self._enabled:
            return True, None
        try:
            import pydivert  # type: ignore  # noqa: F401
        except ImportError:
            msg = "WinDivert/pydivert not installed; skipping optional TCP MSS clamping."
            log.info(msg)
            return False, msg

        self._stop_event.clear()
        self._active = True
        log.info("MSSClampHook opted in (max_mss=%d). Note: requires signed WinDivert driver.", self._max_mss)
        return True, None

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        self._active = False


class _VPNBoundDNSForwarder:
    """Lightweight UDP DNS forwarder on 192.168.137.1:53 forwarding strictly via VPN source IP."""

    def __init__(
        self,
        bind_ip: str = HOTSPOT_GATEWAY_IP,
        port: int = 53,
        upstream_servers: Optional[List[str]] = None,
        vpn_source_ip: Optional[str] = None,
    ) -> None:
        self._bind_ip = bind_ip
        self._port = port
        self._upstreams = list(upstream_servers or FALLBACK_VPN_DNS)
        self._vpn_source_ip = vpn_source_ip
        self._sock: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._stats_lock = threading.Lock()
        self._rx_count = 0
        self._tx_count = 0
        self._err_count = 0
        self._logged_client_ips: set[str] = set()

    @property
    def is_running(self) -> bool:
        return self._sock is not None and not self._stop_event.is_set()

    def start(self) -> Tuple[bool, Optional[str]]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        try:
            sock.bind((self._bind_ip, self._port))
        except OSError as exc:
            sock.close()
            return False, str(exc)

        self._sock = sock
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve, name="DracDNSForwarder", daemon=True)
        self._thread.start()
        log.info(
            "VPN-bound DNS forwarder listening on %s:%d -> %s (source_ip=%s)",
            self._bind_ip,
            self._port,
            self._upstreams,
            self._vpn_source_ip,
        )
        return True, None

    def _forward_one(self, query: bytes, client_addr: Tuple[str, int]) -> None:
        client_ip = str(client_addr[0])
        with self._stats_lock:
            self._rx_count += 1
            first_from_client = client_ip != self._bind_ip and client_ip not in self._logged_client_ips
            if first_from_client:
                self._logged_client_ips.add(client_ip)
        if first_from_client:
            log.info("VPN-bound DNS forwarder received client query from %s:%d.", client_ip, client_addr[1])

        last_err: Optional[Exception] = None
        for server in self._upstreams:
            up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            up.settimeout(2.5)
            try:
                if self._vpn_source_ip:
                    up.bind((self._vpn_source_ip, 0))
                up.sendto(query, (server, 53))
                resp, _ = up.recvfrom(4096)
                if self._sock is not None:
                    self._sock.sendto(resp, client_addr)
                with self._stats_lock:
                    self._tx_count += 1
                return
            except OSError as exc:
                last_err = exc
                continue
            finally:
                up.close()

        with self._stats_lock:
            self._err_count += 1
        if first_from_client and last_err is not None:
            log.warning("VPN-bound DNS forwarder failed upstream for %s: %s", client_ip, last_err)

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._forward_one, args=(data, addr), daemon=True).start()

    def stop(self) -> None:
        self._stop_event.set()
        had_sock = self._sock is not None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        if had_sock:
            with self._stats_lock:
                log.info(
                    "VPN-bound DNS forwarder stopped (rx=%d, tx=%d, err=%d, clients=%s).",
                    self._rx_count,
                    self._tx_count,
                    self._err_count,
                    sorted(self._logged_client_ips),
                )


class TrafficFixManager:
    """Applies scoped firewall rules, MTU/PMTUD alignment, DNS protection, IPv6 isolation, and QUIC toggle."""

    def __init__(self, state_guard: Optional[StateGuard] = None) -> None:
        self._active = False
        self._state_guard = state_guard
        self._created_rules: List[str] = []
        self._applied_mtu: Optional[int] = None
        self._dns_mode: str = "none"
        self._dns_servers: List[str] = []
        self._dns_forwarder: Optional[_VPNBoundDNSForwarder] = None
        self._dns_redirector: Optional[WinDivertDNSRedirector] = None
        self._dns_redirect_opt_in: bool = False
        self._mss_hook = MSSClampHook(enabled=False)
        self._ipv6_disabled_adapter_name: Optional[str] = None
        self._ipv6_was_enabled: bool = False
        self._rule_warnings: List[str] = []

    @property
    def is_active(self) -> bool:
        return self._active

    def pop_rule_warnings(self) -> List[str]:
        """Non-fatal firewall notes (e.g. optional IPv6 rules Windows rejected) for the UI."""
        warnings = list(self._rule_warnings)
        self._rule_warnings.clear()
        return warnings

    @property
    def applied_mtu(self) -> Optional[int]:
        return self._applied_mtu

    @property
    def dns_mode(self) -> str:
        return self._dns_mode

    @property
    def dns_servers(self) -> List[str]:
        return list(self._dns_servers)

    @property
    def created_rules(self) -> List[str]:
        return list(self._created_rules)

    def _build_rule_commands(
        self,
        *,
        vpn_adapter: NetworkAdapter,
        hotspot_adapter: NetworkAdapter,
        block_quic: bool,
        proxy_ports: Optional[Tuple[int, int]] = None,
        block_hotspot_wan_leak: bool = False,
        include_dns_leak_rules: bool = True,
    ) -> Tuple[List[str], List[str]]:
        """Build strictly scoped DracHotspot_* New-NetFirewallRule commands (Profile=Any)."""
        hs_alias_q = ps_quote(hotspot_adapter.friendly_name)
        subnet_q = ps_quote(HOTSPOT_SUBNET_CIDR)
        cmds: List[str] = []
        names: List[str] = []

        def add_rule(name: str, args: str) -> None:
            full = f"{RULE_PREFIX}{name}"
            nq = ps_quote(full)
            names.append(full)
            cmds.append(
                f"New-NetFirewallRule -Name {nq} -DisplayName {nq} {args} "
                "-Profile Any -Enabled True -ErrorAction Stop | Out-Null"
            )

        # 1. Hotspot DHCP (UDP 67/68), strictly on hotspot interface
        add_rule(
            "AllowDHCP_In",
            f"-Direction Inbound -Action Allow -Protocol UDP -LocalPort 67 -RemotePort 68 -InterfaceAlias {hs_alias_q}",
        )

        # 2. Hotspot local DNS relay (UDP/TCP 53), strictly from 192.168.137.0/24 on hotspot interface
        for proto in ("UDP", "TCP"):
            add_rule(
                f"AllowDNS_{proto}_In",
                f"-Direction Inbound -Action Allow -Protocol {proto} -LocalPort 53 "
                f"-RemoteAddress {subnet_q} -InterfaceAlias {hs_alias_q}",
            )

        # 3. ICMPv4 Fragmentation Needed (Type 3, Code 4) for PMTUD on hotspot interface
        for direction in ("Inbound", "Outbound"):
            add_rule(
                f"AllowPMTUD_{direction}",
                f"-Direction {direction} -Action Allow -Protocol ICMPv4 -IcmpType '3:4' "
                f"-RemoteAddress {subnet_q} -InterfaceAlias {hs_alias_q}",
            )

        # 4. Defense-in-depth IPv6 block on hotspot virtual adapter (ICS is IPv4-only).
        # Windows 10 MSFT_NetFirewallRule rejects '::/0' with 0x80070057; pass split /1
        # prefixes as a PowerShell array scoped strictly by -InterfaceAlias (no IPv4 mix).
        add_rule(
            "BlockIPv6_Hotspot_In",
            f"-Direction Inbound -Action Block -RemoteAddress {IPV6_ALL_PREFIXES_PS} -InterfaceAlias {hs_alias_q}",
        )
        add_rule(
            "BlockIPv6_Hotspot_Out",
            f"-Direction Outbound -Action Block -RemoteAddress {IPV6_ALL_PREFIXES_PS} -InterfaceAlias {hs_alias_q}",
        )

        # 5. Optional Proxy Mode ports strictly from 192.168.137.0/24 on hotspot interface
        if proxy_ports is not None:
            http_p, socks_p = proxy_ports
            add_rule(
                "AllowProxy_TCP_In",
                f"-Direction Inbound -Action Allow -Protocol TCP -LocalPort {int(http_p)},{int(socks_p)} "
                f"-RemoteAddress {subnet_q} -InterfaceAlias {hs_alias_q}",
            )

        # 6. Optional QUIC toggle: block UDP/443 on hotspot interface for clean TCP/HTTPS fallback
        if block_quic:
            add_rule(
                "BlockQUIC_Hotspot_In",
                f"-Direction Inbound -Action Block -Protocol UDP -RemotePort 443 "
                f"-RemoteAddress {subnet_q} -InterfaceAlias {hs_alias_q}",
            )

        # 7. Block direct DNS (53) & DoT (853) leaks on non-VPN physical WAN adapters
        if include_dns_leak_rules or block_hotspot_wan_leak:
            wan_adapters = get_physical_wan_adapters(exclude_adapter_id=vpn_adapter.id)
            for wan in wan_adapters:
                wan_q = ps_quote(wan.friendly_name)
                if include_dns_leak_rules:
                    for proto in ("UDP", "TCP"):
                        for port in (53, 853):
                            add_rule(
                                f"BlockLeak_{port}_{proto}_{wan.if_index}",
                                f"-Direction Outbound -Action Block -Protocol {proto} -RemotePort {port} "
                                f"-InterfaceAlias {wan_q}",
                            )
                if block_hotspot_wan_leak:
                    add_rule(
                        f"BlockSubnetLeak_WAN_{wan.if_index}",
                        f"-Direction Outbound -Action Block -LocalAddress {subnet_q} -InterfaceAlias {wan_q}",
                    )

        return names, cmds

    def _build_batched_rules_script(
        self,
        rule_names: List[str],
        commands: List[str],
        *,
        ipv6_rules_optional: bool,
    ) -> str:
        """Build one PowerShell script creating all rules.

        Results travel on stdout as plain markers: RULE_FAILED=<name> + RULE_ERROR=<message> when a
        required rule is rejected (every DracHotspot_* rule is then removed and the script exits 1),
        SKIPPED:<a,b> + SKIPPED_ERROR=<name> :: <message> for optional IPv6 rules Windows rejected.
        """
        lines = [
            "$ErrorActionPreference = 'Stop'",
            "$ruleName = ''",
            "$skipped = @()",
            "try {",
        ]
        for name, cmd in zip(rule_names, commands):
            nq = ps_quote(name)
            lines.append(f"  $ruleName = {nq}")
            if name in OPTIONAL_IPV6_RULE_NAMES and ipv6_rules_optional:
                lines.append(
                    f"  try {{ {cmd} }} catch {{ $skipped += $ruleName; "
                    "Write-Output ('SKIPPED_ERROR=' + $ruleName + ' :: ' "
                    "+ ($_.Exception.Message -replace '[\\r\\n]+', ' ')) }"
                )
            else:
                lines.append(f"  {cmd}")
        lines.extend(
            [
                "  if ($skipped.Count -gt 0) { Write-Output ('SKIPPED:' + ($skipped -join ',')) }",
                "} catch {",
                "  Write-Output ('RULE_FAILED=' + $ruleName)",
                "  Write-Output ('RULE_ERROR=' + ($_.Exception.Message -replace '[\\r\\n]+', ' '))",
                "  Get-NetFirewallRule -Name 'DracHotspot_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
                "  exit 1",
                "}",
            ]
        )
        return "\n".join(lines)

    def _apply_rules(
        self,
        rule_names: List[str],
        commands: List[str],
        *,
        ipv6_rules_optional: bool,
        hotspot_adapter_name: str,
    ) -> Tuple[bool, Optional[str]]:
        """Apply DracHotspot_* firewall rules in ONE batched script with exact failure reporting."""
        if not commands:
            self._created_rules = []
            return True, None

        script = self._build_batched_rules_script(
            rule_names, commands, ipv6_rules_optional=ipv6_rules_optional
        )
        try:
            rc, out, err = run_powershell_encoded(script, timeout=20.0)
        except Exception as exc:
            log.error("Batched firewall rule script raised exception: %s", exc)
            cleanup_orphan_rules(rule_names)
            return False, f"Failed to apply firewall rules: {exc}"

        markers = _script_markers(out)
        if rc != 0:
            failing, detail = _failing_rule(markers, rule_names, err)
            # Exact concise error for the UI/log; the raw (redacted) stderr stays at DEBUG level.
            log.error("Batched firewall rule '%s' failed (rc=%s): %s", failing, rc, detail)
            log.debug("Batched firewall rule raw stderr: %s", redact_sensitive_text(err or ""))
            cleanup_orphan_rules(rule_names)
            return False, f"Failed to apply firewall rule '{failing}': {detail}"

        skipped_optional = [x.strip() for x in (markers.get("SKIPPED") or [""])[0].split(",") if x.strip()]
        skipped_errors = markers.get("SKIPPED_ERROR") or []

        created = [n for n in rule_names if n not in skipped_optional]
        self._created_rules = created
        if self._state_guard is not None:
            self._state_guard.set_firewall_rules(self._created_rules)
        if skipped_optional:
            log.warning(
                "Applied %d scoped DracHotspot_* firewall rule(s) in 1 batch; Windows rejected %d optional "
                "IPv6 rule(s) on '%s': %s",
                len(created),
                len(skipped_optional),
                hotspot_adapter_name,
                "; ".join(skipped_errors) or ", ".join(skipped_optional),
            )
            self._rule_warnings.append(
                f"Windows rejected the optional IPv6 firewall block on '{hotspot_adapter_name}' "
                "(" + ("; ".join(skipped_errors) or ", ".join(skipped_optional)) + "). "
                "IPv6 on the hotspot is left unfiltered by Drac."
            )
        else:
            log.info("Applied %d scoped DracHotspot_* firewall rule(s) in 1 batch.", len(created))
        return True, None

    def _restore_ipv6_binding(self) -> None:
        """Restore ms_tcpip6 on the hotspot adapter if Drac disabled it during this session."""
        if self._ipv6_disabled_adapter_name and self._ipv6_was_enabled:
            ok, err = set_ipv6_binding_enabled(self._ipv6_disabled_adapter_name, True)
            if ok:
                log.info("Re-enabled ms_tcpip6 on '%s'.", self._ipv6_disabled_adapter_name)
            else:
                log.debug("ms_tcpip6 restore on '%s' returned: %s", self._ipv6_disabled_adapter_name, err)
        self._ipv6_disabled_adapter_name = None
        self._ipv6_was_enabled = False

    def enable(
        self,
        vpn_adapter: NetworkAdapter,
        hotspot_adapter: NetworkAdapter,
        *,
        uplink_adapter: Optional[NetworkAdapter] = None,
        target_mtu: int = DEFAULT_TARGET_MTU,
        vpn_mtu_override: Optional[int] = None,
        block_quic: bool = False,
        enable_mss_clamp: bool = False,
        enable_windivert_dns: bool = False,
        proxy_ports: Optional[Tuple[int, int]] = None,
        l3_nat_active: bool = False,
        dns_policy: str = "auto",
        dns_servers_override: Optional[List[str]] = None,
        skip_orphan_cleanup: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """Apply optional MTU, IPv6 isolation, scoped firewall rules, and Tier 1/2/NAT transparent DNS."""
        if not skip_orphan_cleanup:
            cleanup_orphan_rules()
        self._created_rules.clear()
        self._applied_mtu = None
        policy = str(dns_policy or "auto").strip().lower()
        if policy not in VALID_DNS_POLICIES:
            policy = "auto"
        no_dns_mode = policy == "none"

        # 1. Optional hotspot IPv4 MTU alignment (default 0 = Auto / Unchanged)
        vpn_state = get_net_ip_interface_state(
            vpn_adapter.id, "IPv4", interface_alias=vpn_adapter.friendly_name
        )
        effective_vpn_mtu = vpn_mtu_override or (vpn_state.get("nl_mtu") if vpn_state else None)
        safe_mtu = 1280
        if target_mtu and int(target_mtu) > 0:
            safe_mtu = compute_safe_hotspot_mtu(effective_vpn_mtu, target_mtu=target_mtu)
            mtu_ok, mtu_err = set_net_ip_interface(
                hotspot_adapter.friendly_name, "IPv4", nl_mtu=safe_mtu, policy_store="ActiveStore"
            )
            if mtu_ok:
                self._applied_mtu = safe_mtu
                log.info(
                    "Aligned hotspot '%s' IPv4 NlMtu=%d (vpn_mtu=%s, target=%d).",
                    hotspot_adapter.friendly_name,
                    safe_mtu,
                    effective_vpn_mtu,
                    target_mtu,
                )
            else:
                log.warning("Could not set hotspot MTU=%d on '%s': %s", safe_mtu, hotspot_adapter.friendly_name, mtu_err)
        else:
            log.info("Hotspot MTU left Auto/Unchanged (target_mtu=%s).", target_mtu)

        # 2. Suppress IPv6 (ms_tcpip6) on hotspot virtual adapter before firewall rules, so the
        # optional IPv6 firewall blocks degrade safely when Windows rejects them.
        hs_name = hotspot_adapter.friendly_name
        was_enabled = get_ipv6_binding_enabled(hs_name)
        ipv6_disabled_ok = False
        if was_enabled is True:
            ok_v6, err_v6 = set_ipv6_binding_enabled(hs_name, False)
            if ok_v6:
                self._ipv6_disabled_adapter_name = hs_name
                self._ipv6_was_enabled = True
                ipv6_disabled_ok = True
                log.info("Suppressed ms_tcpip6 on hotspot '%s'.", hs_name)
            else:
                log.warning("Could not disable ms_tcpip6 on '%s': %s", hs_name, err_v6)
        elif was_enabled is False:
            self._ipv6_disabled_adapter_name = hs_name
            self._ipv6_was_enabled = False
            ipv6_disabled_ok = True
            log.debug("ms_tcpip6 was already disabled on hotspot '%s'.", hs_name)
        else:
            log.debug("Could not query ms_tcpip6 state on hotspot '%s'.", hs_name)

        # The two IPv6 block rules are optional whenever IPv6 is (or may be) absent from the
        # hotspot adapter: a Windows rejection is then logged and surfaced as a warning instead
        # of failing the whole Start. They stay mandatory when IPv6 is confirmed enabled.
        ipv6_rules_optional = ipv6_disabled_ok or was_enabled is None

        # 3. Apply scoped DracHotspot_* firewall rules in one batch (Profile=Any)
        rule_names, commands = self._build_rule_commands(
            vpn_adapter=vpn_adapter,
            hotspot_adapter=hotspot_adapter,
            block_quic=block_quic,
            proxy_ports=proxy_ports,
            block_hotspot_wan_leak=l3_nat_active,
            include_dns_leak_rules=not no_dns_mode,
        )
        if commands:
            ok_fw, err_fw = self._apply_rules(
                rule_names,
                commands,
                ipv6_rules_optional=ipv6_rules_optional,
                hotspot_adapter_name=hs_name,
            )
            if not ok_fw:
                self._created_rules.clear()
                if self._state_guard is not None:
                    self._state_guard.set_firewall_rules([])
                self._restore_ipv6_binding()
                return False, err_fw

        # 4. Transparent Multi-DNS for Automatic clients (or bypass completely in No-DNS mode)
        if self._dns_redirector is not None:
            self._dns_redirector.stop()
            self._dns_redirector = None

        if no_dns_mode:
            self._dns_servers = []
            self._dns_redirect_opt_in = False
            self._dns_mode = "none_bypass"
            log.info("DNS policy is 'none' (bypass): skipping uplink DNS override and DNS leak rules.")
        else:
            if dns_servers_override:
                self._dns_servers = build_upstream_dns_list(dns_servers_override)
            else:
                vpn_dns = get_dns_servers_for_interface(
                    vpn_adapter.friendly_name, "IPv4", interface_guid=vpn_adapter.id
                )
                self._dns_servers = build_upstream_dns_list(vpn_dns)

            # Tier 1 (zero-driver): temporarily point physical uplink IPv4 DNS to multi-DNS tunnel pool
            # so SharedAccess stops forwarding client queries to the ISP router (prior config is snapshotted).
            upstream_fix_ok = False
            if uplink_adapter is not None:
                ok_up_dns, err_up_dns = set_dns_client_servers(
                    uplink_adapter.friendly_name, self._dns_servers, "IPv4"
                )
                if ok_up_dns:
                    flush_dns_cache()
                    upstream_fix_ok = True
                    log.info(
                        "Tier 1 upstream_fix: temporarily set uplink '%s' IPv4 DNS to %s (prior config snapshotted).",
                        uplink_adapter.friendly_name,
                        self._dns_servers,
                    )
                else:
                    log.warning(
                        "Tier 1 upstream_fix could not set uplink '%s' IPv4 DNS: %s",
                        uplink_adapter.friendly_name,
                        err_up_dns,
                    )

            # Tier 2 (optional WinDivert DNS fallback) is opt-in and deliberately NOT started here.
            # The native Windows DNS relay on 192.168.137.1:53 serves clients first and the live
            # health gate judges it; api_bridge calls start_dns_redirector() only when that check
            # fails. So the packet driver loads only when it is actually needed, and nothing ever
            # sits between Drac's own 192.168.137.1:53 probe and the relay it is probing.
            self._dns_redirect_opt_in = bool(enable_windivert_dns)
            if l3_nat_active:
                # WinDivertL3NAT intercepts 192.168.137.1:53 <-> tunnel DNS natively at priority 1100
                self._dns_mode = "windivert_l3_nat"
                log.info(
                    "DNS mode active: windivert_l3_nat (%s:53 <-> %s:53 via WinDivert L3 NAT).",
                    HOTSPOT_GATEWAY_IP,
                    self._dns_servers[0],
                )
            else:
                try:
                    port53 = check_port_53_owner(bind_ip=HOTSPOT_GATEWAY_IP, fast_if_busy=True)
                except TypeError:
                    port53 = check_port_53_owner(bind_ip=HOTSPOT_GATEWAY_IP)
                if not port53["shared_access_owns_53"] and port53["udp_bind_free"]:
                    # Only bind a local UDP/53 forwarder when SharedAccess does NOT own port 53
                    vpn_ips = get_adapter_ipv4_addresses(vpn_adapter.friendly_name)
                    vpn_src = vpn_ips[0] if vpn_ips else None
                    fwd = _VPNBoundDNSForwarder(
                        bind_ip=HOTSPOT_GATEWAY_IP,
                        port=53,
                        upstream_servers=self._dns_servers,
                        vpn_source_ip=vpn_src,
                    )
                    ok_fwd, err_fwd = fwd.start()
                    if ok_fwd:
                        self._dns_forwarder = fwd
                        self._dns_mode = "local_forwarder"
                        log.info("DNS mode active: local_forwarder (%s:53 -> %s).", HOTSPOT_GATEWAY_IP, self._dns_servers)
                    else:
                        log.warning("Local DNS forwarder could not bind %s:53 (%s).", HOTSPOT_GATEWAY_IP, err_fwd)
                        self._dns_mode = "upstream_fix" if upstream_fix_ok else "shared_access_relay"
                else:
                    self._dns_mode = "upstream_fix" if upstream_fix_ok else "shared_access_relay"
                    log.info(
                        "Port 53 on %s is owned by SharedAccess (skipping local socket bind to avoid WSAEADDRINUSE); "
                        "DNS mode active: %s (servers=%s).",
                        HOTSPOT_GATEWAY_IP,
                        self._dns_mode,
                        self._dns_servers,
                    )

        # 5. Optional WinDivert TCP MSS clamping hook (off by default)
        self._mss_hook = MSSClampHook(enabled=enable_mss_clamp, max_mss=max(536, safe_mtu - 40))
        if enable_mss_clamp:
            self._mss_hook.start()

        self._active = True
        return True, None

    def start_dns_redirector(
        self,
        *,
        vpn_ip: Optional[str],
        vpn_if_index: int,
        hotspot_if_index: int,
        vpn_mtu: Optional[int] = None,
    ) -> Tuple[bool, Optional[str]]:
        """Start the opt-in Tier 2 WinDivert DNS fallback after the live 192.168.137.1:53 relay check failed.

        Only hotspot client DNS (inbound on the hotspot adapter) is redirected to tunnel DNS;
        host traffic, Drac's own probes and the ICS DNS relay are never intercepted.
        """
        if not self._dns_redirect_opt_in:
            return False, "WinDivert DNS Redirect (Tier 2) is not enabled under Advanced."
        if self._dns_redirector is not None and self._dns_redirector.is_active:
            return True, None
        if not vpn_ip or int(vpn_if_index) <= 0 or int(hotspot_if_index) <= 0:
            return False, "Missing VPN IPv4 address or interface indices for the WinDivert DNS fallback."

        redir = WinDivertDNSRedirector(
            enabled=True,
            gateway_ip=HOTSPOT_GATEWAY_IP,
            hotspot_subnet=HOTSPOT_SUBNET_CIDR,
            upstream_servers=self._dns_servers,
        )
        ok_wd, err_wd = redir.start(
            vpn_ip=str(vpn_ip),
            vpn_if_index=int(vpn_if_index),
            hotspot_if_index=int(hotspot_if_index),
            vpn_mtu=vpn_mtu,
        )
        if not ok_wd:
            log.warning("Tier 2 WinDivert DNS fallback could not start (%s).", err_wd)
            return False, err_wd

        self._dns_redirector = redir
        self._dns_mode = "windivert_redirect"
        log.info(
            "DNS mode active: windivert_redirect (%s:53 <-> %s:53, fallback for the failed ICS DNS relay).",
            HOTSPOT_GATEWAY_IP,
            self._dns_servers[0],
        )
        return True, None

    def retry_upstream_dns(
        self,
        uplink_adapter: Optional[NetworkAdapter],
        *,
        rotate: bool = False,
    ) -> bool:
        """Flush OS DNS cache and optionally rotate primary uplink DNS server before re-probing."""
        if not self._dns_servers:
            return False
        if rotate and len(self._dns_servers) > 1 and uplink_adapter is not None:
            rotated = [*self._dns_servers[1:], self._dns_servers[0]]
            ok_up, err_up = set_dns_client_servers(
                uplink_adapter.friendly_name, rotated, "IPv4"
            )
            if ok_up:
                self._dns_servers = rotated
                log.info(
                    "Rotated Tier 1 upstream DNS priority on '%s' to %s.",
                    uplink_adapter.friendly_name,
                    self._dns_servers,
                )
            else:
                log.debug(
                    "Could not rotate uplink DNS on '%s': %s",
                    uplink_adapter.friendly_name,
                    err_up,
                )
        flush_dns_cache()
        return True

    def switch_to_no_dns_bypass(self, *, keep_uplink_dns: bool = False) -> None:
        """Drop DNS redirectors/WAN leak rules while keeping the hotspot session active."""
        self.stop_helpers()
        leak_rules = [r for r in self._created_rules if r.startswith(f"{RULE_PREFIX}BlockLeak_")]
        if leak_rules:
            cleanup_orphan_rules(leak_rules)
            self._created_rules = [r for r in self._created_rules if r not in leak_rules]
            if self._state_guard is not None:
                self._state_guard.set_firewall_rules(self._created_rules)
        if not keep_uplink_dns and self._state_guard is not None:
            self._state_guard.restore_uplink_dns()
        if not keep_uplink_dns:
            self._dns_servers = []
        self._dns_redirect_opt_in = False
        self._dns_mode = "none_fallback"
        log.warning("Switched active session to No-DNS fallback mode (keep_uplink_dns=%s).", keep_uplink_dns)

    def stop_helpers(self) -> None:
        """Stop WinDivert DNS redirector, local DNS forwarder, and optional MSS hook."""
        if self._dns_redirector is not None:
            self._dns_redirector.stop()
            self._dns_redirector = None
        if self._dns_forwarder is not None:
            self._dns_forwarder.stop()
            self._dns_forwarder = None
        self._mss_hook.stop()

    def reset_state(self) -> None:
        """Reset in-memory state after StateGuard has completed ordered teardown."""
        self._created_rules.clear()
        self._ipv6_disabled_adapter_name = None
        self._ipv6_was_enabled = False
        self._rule_warnings.clear()
        self._applied_mtu = None
        self._dns_mode = "none"
        self._dns_servers.clear()
        self._dns_redirect_opt_in = False
        self._active = False

    def disable(self) -> None:
        """Idempotently stop helpers, restore hotspot ms_tcpip6, and delete DracHotspot_* rules."""
        self.stop_helpers()

        if self._ipv6_disabled_adapter_name:
            self._restore_ipv6_binding()
        else:
            hs = find_hotspot_virtual_adapter()
            if hs is not None:
                set_ipv6_binding_enabled(hs.friendly_name, True)
            self._ipv6_was_enabled = False

        cleanup_orphan_rules(self._created_rules)
        self.reset_state()
