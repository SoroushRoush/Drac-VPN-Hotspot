"""Routing-table-based VPN adapter auto-detection and active adapter enumeration."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import socket
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from core.logger import get_logger

log = get_logger("adapter_detector")

_iphlpapi = ctypes.WinDLL("iphlpapi")

AF_INET = 2
GAA_FLAG_SKIP_UNICAST = 0x0001
GAA_FLAG_SKIP_ANYCAST = 0x0002
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_SKIP_DNS_SERVER = 0x0008
ERROR_BUFFER_OVERFLOW = 111

IF_OPER_STATUS_UP = 1
IF_TYPE_ETHERNET_CSMACD = 6
IF_TYPE_PROP_VIRTUAL = 53
IF_TYPE_IEEE80211 = 71
IF_TYPE_SOFTWARE_LOOPBACK = 24
IF_TYPE_TUNNEL = 131

HOTSPOT_GATEWAY_IP = "192.168.137.1"
HOTSPOT_SUBNET_CIDR = "192.168.137.0/24"

# Virtual LAN / hypervisor / hotspot interfaces that must NEVER be mistaken for an outbound VPN tunnel
_EXCLUDED_NON_VPN_KEYWORDS = (
    "vmware",
    "vmnet",
    "virtualbox",
    "vboxnet",
    "hyper-v",
    "vethernet",
    "radmin",
    "hamachi",
    "zerotier",
    "microsoft wi-fi direct",
    "wi-fi direct virtual",
    "loopback",
    "bluetooth",
    "npcap",
    "teredo",
    "isatap",
    "6to4",
)

# Indicators for VPN / TUN / TAP tunnel adapters
_VPN_TUNNEL_KEYWORDS = (
    "wireguard",
    "wintun",
    "tap-windows",
    "openvpn",
    "dco",
    "sing-tun",
    "sing-box",
    "tun",
    "clash",
    "mihomo",
    "nekobox",
    "v2ray",
    "xray",
    "windscribe",
    "mullvad",
    "proton",
    "nordlynx",
    "nordvpn",
    "surfshark",
    "expressvpn",
    "anyconnect",
    "globalprotect",
    "fortinet",
    "fortissl",
    "pulse secure",
    "avast secureline",
    "hotspotshield",
    "tunnelbear",
    "amnezia",
    "outline",
    "tailscale",
    "vpn",
)


class _IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


_IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", wt.ULONG),
    ("IfIndex", wt.DWORD),
    ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.c_void_p),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", wt.LPWSTR),
    ("Description", wt.LPWSTR),
    ("FriendlyName", wt.LPWSTR),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", wt.DWORD),
    ("Flags", wt.DWORD),
    ("Mtu", wt.DWORD),
    ("IfType", wt.DWORD),
    ("OperStatus", ctypes.c_int),
]


class _MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [
        ("dwForwardDest", wt.DWORD),
        ("dwForwardMask", wt.DWORD),
        ("dwForwardPolicy", wt.DWORD),
        ("dwForwardNextHop", wt.DWORD),
        ("dwForwardIfIndex", wt.DWORD),
        ("dwForwardType", wt.DWORD),
        ("dwForwardProto", wt.DWORD),
        ("dwForwardAge", wt.DWORD),
        ("dwForwardNextHopAS", wt.DWORD),
        ("dwForwardMetric1", wt.DWORD),
        ("dwForwardMetric2", wt.DWORD),
        ("dwForwardMetric3", wt.DWORD),
        ("dwForwardMetric4", wt.DWORD),
        ("dwForwardMetric5", wt.DWORD),
    ]


@dataclass
class NetworkAdapter:
    """Represents a live Windows network interface."""

    id: str  # Normalized GUID string e.g. "{1528B5B8-...}"
    if_index: int
    friendly_name: str
    description: str
    if_type: int
    oper_status: int
    is_vpn: bool
    is_auto: bool = False
    is_hotspot_virtual: bool = False

    @property
    def display_name(self) -> str:
        """Clean 'Friendly Name (Description)' label for UI display."""
        if not self.description or self.description.lower() == self.friendly_name.lower():
            return self.friendly_name
        if self.description.lower() in self.friendly_name.lower():
            return self.friendly_name
        return f"{self.friendly_name} ({self.description})"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.display_name,
            "friendly_name": self.friendly_name,
            "description": self.description,
            "if_index": self.if_index,
            "is_vpn": self.is_vpn,
            "is_auto": self.is_auto,
        }


def normalize_guid(guid: str) -> str:
    """Normalize an adapter GUID string to uppercase '{...}' form."""
    cleaned = guid.strip().strip("{}").upper()
    return f"{{{cleaned}}}" if cleaned else ""


def guid_key(guid: str) -> str:
    """Return lowercase GUID string with braces stripped for case-insensitive matching."""
    return (guid or "").strip().strip("{}").lower()


def _is_hotspot_virtual_adapter(friendly_name: str, description: str) -> bool:
    combined = f"{friendly_name} {description}".lower()
    return "microsoft wi-fi direct virtual adapter" in combined or "wi-fi direct virtual" in combined


def _is_excluded_virtual_adapter(friendly_name: str, description: str) -> bool:
    combined = f"{friendly_name} {description}".lower()
    return any(kw in combined for kw in _EXCLUDED_NON_VPN_KEYWORDS)


def classify_vpn_adapter(friendly_name: str, description: str, if_type: int) -> bool:
    """Return True if the adapter exhibits genuine VPN/TUN/TAP characteristics."""
    if _is_excluded_virtual_adapter(friendly_name, description):
        return False

    combined = f"{friendly_name} {description}".lower()
    if any(kw in combined for kw in _VPN_TUNNEL_KEYWORDS):
        return True

    # Wintun / WireGuard / sing-tun typically register as IF_TYPE_PROP_VIRTUAL (53) or IF_TYPE_TUNNEL (131)
    if if_type in (IF_TYPE_PROP_VIRTUAL, IF_TYPE_TUNNEL):
        return True

    return False


def list_up_adapters(include_hotspot_virtual: bool = False) -> List[NetworkAdapter]:
    """Enumerate all currently Up IPv4 network adapters via Win32 GetAdaptersAddresses."""
    flags = (
        GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER
    )
    size = wt.ULONG(32768)
    buf = ctypes.create_string_buffer(size.value)
    ret = _iphlpapi.GetAdaptersAddresses(AF_INET, flags, None, buf, ctypes.byref(size))
    if ret == ERROR_BUFFER_OVERFLOW:
        buf = ctypes.create_string_buffer(size.value)
        ret = _iphlpapi.GetAdaptersAddresses(AF_INET, flags, None, buf, ctypes.byref(size))

    if ret != 0:
        log.error("GetAdaptersAddresses failed with error code %s", ret)
        return []

    adapters: List[NetworkAdapter] = []
    ptr = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES))
    while ptr:
        row = ptr.contents
        if row.OperStatus == IF_OPER_STATUS_UP and row.IfType != IF_TYPE_SOFTWARE_LOOPBACK:
            raw_guid = row.AdapterName.decode("ascii", errors="ignore") if row.AdapterName else ""
            guid = normalize_guid(raw_guid)
            friendly = (row.FriendlyName or "").strip()
            desc = (row.Description or "").strip()
            is_hotspot = _is_hotspot_virtual_adapter(friendly, desc)

            if include_hotspot_virtual or not is_hotspot:
                adapters.append(
                    NetworkAdapter(
                        id=guid,
                        if_index=int(row.IfIndex),
                        friendly_name=friendly or guid,
                        description=desc,
                        if_type=int(row.IfType),
                        oper_status=int(row.OperStatus),
                        is_vpn=classify_vpn_adapter(friendly, desc, int(row.IfType)),
                        is_hotspot_virtual=is_hotspot,
                    )
                )
        ptr = row.Next

    return adapters


def _dword_to_ipv4(val: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", val))


def get_ipv4_default_route_candidates() -> List[Tuple[int, int, int]]:
    """Return ranked default-route candidates as [(priority_tier, metric1, if_index), ...].

    Supports both standard 0.0.0.0/0 default routes and split-default
    (0.0.0.0/1 + 128.0.0.0/1) routes commonly installed by OpenVPN / sing-tun / WireGuard.
    Lower tuple sorts first (tier 0 = split-default pair, tier 1 = 0.0.0.0/0).
    """
    size = wt.DWORD(0)
    _iphlpapi.GetIpForwardTable(None, ctypes.byref(size), False)
    if size.value == 0:
        return []

    buf = ctypes.create_string_buffer(size.value)
    ret = _iphlpapi.GetIpForwardTable(buf, ctypes.byref(size), False)
    if ret != 0:
        log.error("GetIpForwardTable failed with error code %s", ret)
        return []

    count = struct.unpack_from("I", buf.raw, 0)[0]
    row_size = ctypes.sizeof(_MIB_IPFORWARDROW)

    split_low: Dict[int, int] = {}   # ifIndex -> lowest metric1 for 0.0.0.0/1
    split_high: Dict[int, int] = {}  # ifIndex -> lowest metric1 for 128.0.0.0/1
    default_zero: Dict[int, int] = {}  # ifIndex -> lowest metric1 for 0.0.0.0/0

    for idx in range(count):
        offset = 4 + idx * row_size
        row = _MIB_IPFORWARDROW.from_buffer_copy(buf.raw, offset)
        dest = _dword_to_ipv4(row.dwForwardDest)
        mask = _dword_to_ipv4(row.dwForwardMask)
        if_index = int(row.dwForwardIfIndex)
        metric = int(row.dwForwardMetric1)

        if dest == "0.0.0.0" and mask == "0.0.0.0":
            if if_index not in default_zero or metric < default_zero[if_index]:
                default_zero[if_index] = metric
        elif dest == "0.0.0.0" and mask == "128.0.0.0":
            if if_index not in split_low or metric < split_low[if_index]:
                split_low[if_index] = metric
        elif dest == "128.0.0.0" and mask == "128.0.0.0":
            if if_index not in split_high or metric < split_high[if_index]:
                split_high[if_index] = metric

    ranked: List[Tuple[int, int, int]] = []  # (tier, metric, if_index)
    for if_idx in set(split_low) & set(split_high):
        combined_metric = max(split_low[if_idx], split_high[if_idx])
        ranked.append((0, combined_metric, if_idx))

    for if_idx, metric in default_zero.items():
        ranked.append((1, metric, if_idx))

    ranked.sort(key=lambda item: (item[0], item[1], item[2]))
    return ranked


def get_default_route_if_index(adapters_by_index: Optional[Dict[int, NetworkAdapter]] = None) -> Optional[int]:
    """Return the winning active default-route interface index, or None."""
    if adapters_by_index is None:
        adapters_by_index = {a.if_index: a for a in list_up_adapters()}

    candidates = get_ipv4_default_route_candidates()
    valid = [c for c in candidates if c[2] in adapters_by_index]
    if not valid:
        return None

    # If multiple routes tie on exact (tier, metric), prefer a VPN adapter
    best_tier, best_metric, _ = valid[0]
    tied = [c for c in valid if c[0] == best_tier and c[1] == best_metric]
    for _, _, if_idx in tied:
        if adapters_by_index[if_idx].is_vpn:
            return if_idx
    return valid[0][2]


def detect_adapters() -> Tuple[Optional[NetworkAdapter], List[NetworkAdapter], Optional[str]]:
    """Detect all Up adapters and identify the active default-route VPN tunnel.

    Returns:
        (auto_vpn_adapter, all_up_adapters, error_message)
        Never returns a physical NIC as auto_vpn_adapter.
    """
    adapters = list_up_adapters(include_hotspot_virtual=False)
    if not adapters:
        return None, [], "No active network adapters found."

    by_index = {a.if_index: a for a in adapters}
    winning_if_index = get_default_route_if_index(by_index)

    auto_adapter: Optional[NetworkAdapter] = None
    error_msg: Optional[str] = None

    if winning_if_index is None:
        error_msg = "No active IPv4 default route found."
    else:
        winner = by_index.get(winning_if_index)
        if winner and winner.is_vpn:
            winner.is_auto = True
            auto_adapter = winner
            log.debug("Auto-detected active VPN tunnel: %s (ifIndex=%s)", winner.display_name, winner.if_index)
        else:
            winner_name = winner.display_name if winner else f"ifIndex {winning_if_index}"
            error_msg = (
                f"No active VPN tunnel detected (default route is on {winner_name})."
            )
            log.info(error_msg)

    # Sort Manual dropdown: auto-detected first, then other VPNs, then physical/other adapters
    adapters_sorted = sorted(
        adapters,
        key=lambda a: (not a.is_auto, not a.is_vpn, a.friendly_name.lower()),
    )
    return auto_adapter, adapters_sorted, error_msg


def find_adapter_by_id(adapter_id: str, include_hotspot_virtual: bool = False) -> Optional[NetworkAdapter]:
    """Find an Up adapter by GUID or name."""
    norm = normalize_guid(adapter_id)
    for adapter in list_up_adapters(include_hotspot_virtual=include_hotspot_virtual):
        if norm and adapter.id == norm:
            return adapter
        if adapter.friendly_name.lower() == adapter_id.strip().lower():
            return adapter
    return None


def list_hotspot_virtual_adapters() -> List[NetworkAdapter]:
    """Return all currently Up Microsoft Wi-Fi Direct Virtual Adapter interfaces."""
    return [
        adapter
        for adapter in list_up_adapters(include_hotspot_virtual=True)
        if adapter.is_hotspot_virtual
    ]


def find_hotspot_virtual_adapter() -> Optional[NetworkAdapter]:
    """Return the active Microsoft Wi-Fi Direct Virtual Adapter if Up.

    When multiple virtual adapter siblings exist (e.g., idle '* 10' vs active '* 12'),
    strictly prefer the adapter currently holding 192.168.137.1.
    """
    candidates = list_hotspot_virtual_adapters()
    if not candidates:
        return None
    for adapter in candidates:
        if HOTSPOT_GATEWAY_IP in get_adapter_ipv4_addresses(adapter.friendly_name):
            return adapter
    return candidates[0]


def get_physical_wan_adapters(exclude_adapter_id: Optional[str] = None) -> List[NetworkAdapter]:
    """Return active physical/non-VPN WAN adapters (e.g., Ethernet, Wi-Fi) for DNS leak rules."""
    excluded_norm = normalize_guid(exclude_adapter_id) if exclude_adapter_id else ""
    wan_adapters: List[NetworkAdapter] = []
    for adapter in list_up_adapters(include_hotspot_virtual=False):
        if excluded_norm and adapter.id == excluded_norm:
            continue
        if adapter.is_vpn or _is_excluded_virtual_adapter(adapter.friendly_name, adapter.description):
            continue
        # Real Ethernet (6) or Wi-Fi (71) NICs
        if adapter.if_type in (IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211):
            wan_adapters.append(adapter)
    return wan_adapters


def is_adapter_up(adapter_id: str) -> bool:
    """Return True if the specified adapter is currently Up."""
    return find_adapter_by_id(adapter_id) is not None


def get_adapter_ipv4_addresses(friendly_name: str) -> List[str]:
    """Return non-empty IPv4 unicast addresses assigned to the given interface name."""
    try:
        import psutil

        addrs = psutil.net_if_addrs().get(friendly_name, [])
        return [
            a.address
            for a in addrs
            if a.family == socket.AF_INET and a.address and a.address != "0.0.0.0"
        ]
    except Exception as exc:
        log.debug("get_adapter_ipv4_addresses('%s') failed: %s", friendly_name, exc)
        return []


def is_hotspot_gateway_assigned(adapter: Optional[NetworkAdapter]) -> bool:
    """Return True if the hotspot virtual adapter currently holds 192.168.137.1."""
    if adapter is None:
        return False
    return HOTSPOT_GATEWAY_IP in get_adapter_ipv4_addresses(adapter.friendly_name)


def find_physical_uplink_adapter(
    exclude_adapter_id: Optional[str] = None,
) -> Optional[NetworkAdapter]:
    """Discover the physical uplink NIC dynamically from the non-VPN IPv4 0.0.0.0/0 default route.

    Never hardcodes interface names like 'Wi-Fi' or 'Ethernet'.
    """
    excluded_key = guid_key(exclude_adapter_id) if exclude_adapter_id else ""
    adapters = list_up_adapters(include_hotspot_virtual=False)
    by_index = {a.if_index: a for a in adapters}

    # Check standard 0.0.0.0/0 routes (tier == 1) ranked by lowest metric
    candidates = get_ipv4_default_route_candidates()
    non_vpn_candidates: List[Tuple[int, NetworkAdapter]] = []
    for tier, metric, if_idx in candidates:
        if tier != 1:
            continue
        adapter = by_index.get(if_idx)
        if adapter is None:
            continue
        if excluded_key and guid_key(adapter.id) == excluded_key:
            continue
        if adapter.is_vpn or _is_excluded_virtual_adapter(adapter.friendly_name, adapter.description):
            continue
        non_vpn_candidates.append((metric, adapter))

    if non_vpn_candidates:
        non_vpn_candidates.sort(key=lambda item: item[0])
        return non_vpn_candidates[0][1]

    # Fallback: pick first active physical Ethernet/Wi-Fi adapter if no separate 0.0.0.0/0 route is listed
    wan = get_physical_wan_adapters(exclude_adapter_id=exclude_adapter_id)
    return wan[0] if wan else None


