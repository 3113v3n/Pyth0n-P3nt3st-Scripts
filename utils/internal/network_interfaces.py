"""Network interface helpers used by internal scanning."""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING, List, cast

if TYPE_CHECKING:
    import netifaces
else:
    try:
        import netifaces
    except ModuleNotFoundError:
        netifaces = None


def get_interface_ip(interface: str) -> str | None:
    """Get the IPv4 address of the specified interface."""
    if netifaces is None:
        return None
    try:
        addresses = netifaces.ifaddresses(interface)
        ipv4_entries = addresses.get(netifaces.InterfaceType(netifaces.AF_INET), [])
        for addr in ipv4_entries:
            ip_addr = addr.get("addr")
            if ip_addr and ip_addr != "127.0.0.1" and not ip_addr.startswith("169."):
                return ip_addr
    except (ValueError, KeyError):
        return None
    return None


def get_interface_mac(interface: str) -> str | None:
    """Get the MAC address for the specified interface."""
    if netifaces is None:
        return None
    try:
        addresses = netifaces.ifaddresses(interface)
        link_entries = addresses.get(netifaces.InterfaceType(netifaces.AF_LINK), [])
        for addr in link_entries:
            mac_addr = addr.get("addr")
            if mac_addr:
                return mac_addr.lower()
    except (ValueError, KeyError):
        return None
    return None


def is_interface_active(interface: str, initial_interface_ip: str | None = None) -> bool:
    """Check if the interface is up and, if provided, still on the original IP."""
    current_ip = get_interface_ip(interface)
    if not current_ip:
        return False
    if initial_interface_ip and current_ip != initial_interface_ip:
        return False
    return True


def get_active_interface() -> str | None:
    """Return the default IPv4 interface name if available."""
    if netifaces is None:
        return None
    try:
        gateways_table = cast(
            "dict[str, dict[int, tuple[str, str] | tuple[str, str, bool]]]",
            netifaces.gateways(),
        )
        default_gateway = gateways_table.get("default", {}).get(netifaces.AF_INET)
        if not default_gateway:
            return None
        # Tuple form: (gateway_ip, interface_name, ...)
        return default_gateway[1]
    except (KeyError, IndexError, TypeError, AttributeError):
        return None


def get_network_interfaces() -> List[str]:
    """Get all interface names reported by netifaces."""
    if netifaces is None:
        return []
    return netifaces.interfaces()


def get_interface_prefixlen(interface: str) -> int | None:
    """Return the IPv4 prefix length of *interface*, or None when unavailable.

    Needed to decide whether a target is inside the local broadcast domain: ARP
    only answers on-link, so probing a routed range with it wastes a process per
    host and proves nothing.
    """
    if netifaces is None:
        return None
    try:
        addresses = netifaces.ifaddresses(interface)
        ipv4_entries = addresses.get(netifaces.InterfaceType(netifaces.AF_INET), [])
        for addr in ipv4_entries:
            # netifaces types its entries as a dict of a fixed set of keys and
            # omits `netmask`; the field is present at runtime on a configured
            # interface, which is exactly the case this reads.
            entry = cast("dict[str, str]", addr)
            netmask = entry.get("netmask")
            ip_addr = entry.get("addr")
            if not netmask or not ip_addr or ip_addr == "127.0.0.1":
                continue
            try:
                return ipaddress.ip_network(f"0.0.0.0/{netmask}").prefixlen
            except ValueError:
                continue
    except (ValueError, KeyError):
        return None
    return None
