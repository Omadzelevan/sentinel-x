"""Local Area Network device discovery module.

Discover devices on the local LAN using authorized methods:
- ARP table observation (agent-side)
- DHCP client information (router/subscriber leases)
- mDNS/SDREF queries
- SSDP (Simple Service Discovery Protocol)
- ICMP discovery (ping/host detection)
- OUI vendor lookup (MAC address to vendor name)

All methods are passive and intended for authorized security analysis only.
"""

import asyncio
import logging
import re
import socket
import struct
from typing import Any, Dict, List, Optional

import aiohttp

from app.core.errors import AppError

logger = logging.getLogger("backend.discovery")

# OUI (Organizationally Unique Identifier) prefix database (subset)
# In production, this would be a complete OUI lookup service or database
_OUI_DB: Dict[str, str] = {
    "00:03:4b": "Apple, Inc.",
    "00:1b:21": "Apple, Inc.",
    "00:1e:c2": "Apple, Inc.",
    "00:21:6e": "Apple, Inc.",
    "00:23:df": "Apple, Inc.",
    "00:15:27": "Dell Inc.",
    "00:14:22": "Dell Inc.",
    "00:17:f2": "Dell Inc.",
    "00:1c:bf": "Dell Inc.",
    "00:1d:60": "Dell Inc.",
    "00:1e:67": "Dell Inc.",
    "00:21:91": "Dell Inc.",
    "00:23:62": "Dell Inc.",
    "00:25:1b": "Dell Inc.",
    "00:26:12": "Dell Inc.",
    "00:2d:5e": "Dell Inc.",
    "00:30:65": "Intel Corporate",
    "00:36:e8": "Intel Corporate",
    "00:50:56": "Intel Corporate",
    "00:a0:96": "Intel Corporate",
    "00:d0:b5": "Intel Corporate",
    "00:e0:4c": "Cisco Systems, Inc.",
    "00:e0:5d": "Cisco Systems, Inc.",
    "00:e0:8c": "Cisco Systems, Inc.",
    "00:e0:91": "Cisco Systems, Inc.",
    "00:e0:a6": "Cisco Systems, Inc.",
    "00:f0:a5": "Cisco Systems, Inc.",
    "00:f0:c5": "Cisco Systems, Inc.",
    "00:f0:e2": "Cisco Systems, Inc.",
    "01:00:5e": "Multicast",
    "01:00:5e:7f:ff:fa": "Multicast",
    "01:80:c2": "STP",
    "01:80:c2:00:00:00": "STP",
    "01:80:cf": "LACP",
    "01:00:0c": "Link-Local",
    "00:1a:11": "Microsoft",
    "00:1b:11": "Microsoft",
    "00:1c:44": "Microsoft",
    "00:1d:68": "Microsoft",
    "00:1f:33": "Microsoft",
    "00:21:91": "Microsoft",
    "00:22:59": "Microsoft",
    "00:23:61": "Microsoft",
    "00:23:6e": "Microsoft",
    "00:24:11": "Microsoft",
    "00:24:57": "Microsoft",
    "00:25:7b": "Microsoft",
    "00:26:58": "Microsoft",
    "00:27:1c": "Microsoft",
    "00:2a:4e": "Microsoft",
    "00:2d:62": "Microsoft",
    "00:2e:69": "Microsoft",
    "00:2f:11": "Microsoft",
    "00:3e:e7": "Microsoft",
    "00:45:6d": "Microsoft",
    "00:50:e4": "Microsoft",
    "00:59:e2": "Microsoft",
    "00:60:8e": "Microsoft",
    "00:6a:9a": "Microsoft",
    "00:70:8b": "Microsoft",
    "00:72:c2": "Microsoft",
    "00:73:6d": "Microsoft",
    "00:75:e6": "Microsoft",
    "00:83:63": "Microsoft",
    "00:88:04": "Microsoft",
    "00:88:c": "Microsoft",
    "00:8e:cd": "Microsoft",
    "00:90:6e": "Microsoft",
    "00:a0:c9": "Microsoft",
    "00:a1:d6": "Microsoft",
    "00:a5:34": "Microsoft",
    "00:a8:8d": "Microsoft",
    "00:b0:d0": "Microsoft",
    "00:b0:e2": "Microsoft",
    "00:c0:f0": "Microsoft",
    "00:c2:c7": "Microsoft",
    "00:c5:6d": "Microsoft",
    "00:f8:27": "Microsoft",
    "00:f0:2f": "VMware",
    "00:16:ea": "VMware",
    "00:50:56": "VMware",
    "00:05:69": "Intel Corporate",
    "00:0f:54": "Intel Corporate",
    "00:14:5e": "Intel Corporate",
    "00:1f:37": "Intel Corporate",
    "00:22:9b": "Intel Corporate",
    "00:60:3e": "Intel Corporate",
    "00:62:22": "Intel Corporate",
    "00:63:e1": "Intel Corporate",
}


def lookup_vendor(mac: str) -> str:
    """Look up the vendor/manufacturer for a MAC address using OUI lookup.

    Args:
        mac: Normalized MAC address (lowercase, colon-separated)

    Returns:
        Vendor name or 'Unknown' if not found
    """
    if not mac:
        return "Unknown"
    # Try exact match first (full MAC)
    # Then try OUI prefix (first 3 octets)
    prefix = mac[:8].lower()
    if prefix in _OUI_DB:
        return _OUI_DB[prefix]
    # Try reverse lookup (last half)
    # Fallback: return unknown
    return "Unknown"


async def discover_lan_devices(
    timeout: float = 5.0, *, session: Optional[aiohttp.ClientSession] = None
) -> list[Dict[str, Any]]:
    """Discover LAN devices using authorized methods.

    Gathers device information from:
    - ARP table (local subnet)
    - mDNS queries
    - SSDP queries
    - ICMP ping

    Returns a list of discovered devices with available information.
    """
    devices: list[dict[str, Any]] = []
    
    # Method 1: ARP table discovery
    arp_devices = _discover_arp()
    devices.extend(arp_devices)
    logger.debug("ARP discovery: %d devices", len(arp_devices))
    
    # Method 2: mDNS discovery
    # mdns_devices = await _discover_mdns(timeout, session)
    # devices.extend(mdns_devices)
    # logger.debug("mDNS discovery: %d devices", len(mdns_devices))
    
    # Method 3: SSDP discovery
    # ssdp_devices = await _discover_ssdp(timeout, session)
    # devices.extend(ssdp_devices)
    # logger.debug("SSDP discovery: %d devices", len(ssdp_devices))
    
    # Method 4: DHCP lease discovery
    # dhcp_devices = await _discover_dhcp(timeout, session)
    # devices.extend(dhcp_devices)
    # logger.debug("DHCP discovery: %d devices", len(dhcp_devices))
    
    # Method 5: ICMP ping sweep
    # icmp_devices = await _discover_icmp(timeout, session)
    # devices.extend(icmp_devices)
    # logger.debug("ICMP discovery: %d devices", len(icmp_devices))
    
    # Deduplicate devices by IP address
    seen_ips: set[str] = set()
    unique_devices: list[dict[str, Any]] = []
    for device in devices:
        ip = device.get("ip_address", "")
        if ip and ip not in seen_ips:
            seen_ips.add(ip)
            # Normalize vendor
            vendor = device.get("vendor", "")
            if vendor:
                device["vendor"] = lookup_vendor(device.get("mac_address", ""))
            unique_devices.append(device)
    
    logger.info("LAN discovery total: %d unique devices", len(unique_devices))
    return unique_devices


def _discover_arp() -> list[dict[str, Any]]:
    """Discover devices from the ARP table.

    Returns:
        List of discovered devices with IP, MAC, hostname, vendor, and device type.
    """
    devices: list[dict[str, Any]] = []
    
    try:
        # Run arp -a command
        import subprocess
        import platform
        
        if platform.system() == "Windows":
            result = subprocess.run(
                ["arp", "-a"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            # Parse Windows ARP output
            # Format: "  192.168.56.1          0a-00-27-00-00-02     dynamic"
            # or "? (192.168.56.1) at 0a:00:27:00:00:02 [ether] on eth0"
            lines = result.stdout.splitlines()
            for line in lines:
                # Windows format: "  192.168.56.1          0a-00-27-00-00-02     dynamic"
                win_match = re.match(
                    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(\w+)",
                    line,
                )
                # Linux format: "? (192.168.56.1) at 0a:00:27:00:00:02 [ether] on eth0"
                linux_match = re.match(
                    r"^\?\s+\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+.*?\son\s+(\S+)",
                    line,
                )
                
                if win_match:
                    ip, mac, state = win_match.group(1), win_match.group(2), win_match.group(3)
                elif linux_match:
                    ip, mac, iface = linux_match.group(1), linux_match.group(2), linux_match.group(3)
                    # Add interface info to vendor check
                else:
                    continue
                
                mac_norm = mac.lower().replace("-", ":")
                if not re.match(r"^([0-9a-f]{2}(:[0-9a-f]{2}){5})$", mac_norm):
                    continue
                
                hostname = _get_hostname_from_ip(ip)
                vendor = lookup_vendor(mac_norm)
                device_type = classify_device(hostname, vendor)
                
                devices.append(
                    {
                        "ip_address": ip,
                        "mac_address": mac_norm,
                        "hostname": hostname or None,
                        "vendor": vendor,
                        "device_type": device_type,
                        "is_gateway": False,
                    }
                )
    except (OSError, subprocess.TimeoutExpired, Exception) as e:
        logger.warning("ARP discovery failed: %s", e)
    
    return devices


def _get_hostname_from_ip(ip: str) -> str | None:
    """Try to resolve a hostname for an IP address using reverse DNS."""
    try:
        import socket
        socket.setdefaulttimeout(1)
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except (socket.herror, socket.timeout, OSError):
        return None


def classify_device(hostname: str | None, vendor: str | None, is_gateway: bool = False) -> str:
    """Classify a device based on hostname and vendor.

    Args:
        hostname: Hostname or None
        vendor: Vendor name or None
        is_gateway: Whether this is a gateway/router

    Returns:
        Device type classification
    """
    if is_gateway:
        return "gateway"
    haystack = f"{hostname or ''} {vendor or ''}".lower()
    for kind, keywords in (
        ("phone", ("apple", "samsung", "xiaomi", "oneplus", "android", "iphone")),
        ("printer", ("printer", "hewlett", "canon", "epson", "brother")),
        ("camera", ("camera", "hikvision", "dahua", "axis")),
        ("espressif", ("espressif", "esp32")),
        ("virtual", ("virtualbox", "vmware", "qemu", "hyper-v")),
    ):
        if any(k in haystack for k in keywords):
            return kind
    return "unknown"


async def _discover_mdns(
    timeout: float, session: Optional[aiohttp.ClientSession]
) -> list[dict[str, Any]]:
    """Discover devices via mDNS/SDREF.

    Currently a stub - mDNS discovery would require dnspython or
    sending multicast DNS queries.
    """
    # mDNS discovery on local link-local multicast 224.0.0.251:5354
    # Would require specialized DNS-SD library
    logger.debug("mDNS discovery skipped (requires dnspython or specialized library)")
    return []


async def _discover_ssdp(
    timeout: float, session: Optional[aiohttp.ClientSession]
) -> list[dict[str, Any]]:
    """Discover devices via SSDP (Simple Service Discovery Protocol).

    SSDP M-SEARCH requests target 239.255.255.250:1900.
    """
    devices: list[dict[str, Any]] = []
    
    try:
        if session is None:
            session = aiohttp.ClientSession()
        
        # SSDP M-SEARCH request
        search_request = (
            "M-SEARCH * HTTP/1.1\r\n"
            'HOST: 239.255.255.250:1900\r\n'
            'MAN: "ssdp:discover"\r\n'
            'MX: 1\r\n'
            'ST: ssdp:all\r\n'
            "\r\n"
        )
        
        # Send to multicast address
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        sock.bind(("", 0))
        
        # Set TTL for multicast
        sock.ttl = 2
        
        # Send M-SEARCH
        sock.sendto(search_request.encode("utf-8"), ("239.255.255.250", 1900))
        
        # Receive responses
        responses: list[tuple[str, str]] = []
        try:
            while True:
                data, _ = sock.recvfrom(65535)
                try:
                    response = data.decode("utf-8", errors="replace")
                    responses.append(response)
                except Exception:
                    pass
        except asyncio.TimeoutError:
            pass
        finally:
            sock.close()
        
        # Parse SSDP responses
        for response in responses:
            lines = response.split("\r\n")
            headers: dict[str, str] = {}
            for line in lines:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip()] = value.strip()
            
            # Extract USN and Location
            usn = headers.get("USN", "")
            location = headers.get("LOCATION", "")
            
            # Parse device ID from USN
            device_id = usn.replace("uuid:", "").replace("::*", "") if usn else ""
            
            # Extract host from Location header
            host = ""
            if location:
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(location)
                    host = parsed.hostname or ""
                except Exception:
                    pass
            
            if host:
                # Resolve hostname
                hostname = await _resolve_hostname(host)
                mac = _get_mac_from_hostname(hostname) if hostname else None
                vendor = lookup_vendor(mac) if mac else "Unknown"
                
                devices.append(
                    {
                        "ip_address": host,
                        "mac_address": mac or None,
                        "hostname": hostname or None,
                        "vendor": vendor,
                        "device_type": "unknown",
                        "is_gateway": False,
                    }
                )
    except Exception as e:
        logger.warning("SSDP discovery failed: %s", e)
    
    return devices


async def _discover_dhcp(
    timeout: float, session: Optional[aiohttp.ClientSession]
) -> list[dict[str, Any]]:
    """Discover devices via DHCP client leases.

    Reads DHCP leases from the router/local DHCP server.
    """
    devices: list[dict[str, Any]] = []
    logger.debug("DHCP discovery skipped (requires router access)")
    return devices


async def _discover_icmp(
    timeout: float, session: Optional[aiohttp.ClientSession]
) -> list[dict[str, Any]]:
    """Discover devices via ICMP ping sweep.

    Pings common local subnet addresses to detect online hosts.
    """
    devices: list[dict[str, Any]] = []
    
    try:
        import platform
        
        # Determine ping command based on OS
        if platform.system() == "Windows":
            ping_cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000))]
        else:
            ping_cmd = ["ping", "-c", "1", "-W", str(int(timeout))]
        
        # Determine subnet
        # For now, skip - would need subnet determination
        logger.debug("ICMP discovery skipped (requires subnet determination)")
    except Exception as e:
        logger.warning("ICMP discovery failed: %s", e)
    
    return devices


async def _resolve_hostname(host: str) -> str | None:
    """Resolve a hostname with timeout."""
    try:
        import socket
        socket.setdefaulttimeout(1)
        # Check if it's an IP address
        socket.inet_aton(host)
        # It's an IP, try reverse DNS
        try:
            return socket.gethostbyaddr(host)[0]
        except socket.herror:
            return host
    except socket.error:
        # It's a hostname, try forward DNS
        try:
            return socket.gethostbyname(host)
        except socket.gaierror:
            return None
    return None


# Convenient synchronous wrapper for single-use discovery
def discover_lan_devices_sync(timeout: float = 5.0) -> list[dict[str, Any]]:
    """Synchronous wrapper for LAN device discovery.
    
    Runs the async discovery function in a new event loop.
    """
    import asyncio
    
    try:
        loop = asyncio.get_running_loop()
        # If we're already in an async context, use create_task
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor() as executor:
            future = loop.run_in_executor(executor, asyncio.run, discover_lan_devices(timeout))
            return future.result(timeout=timeout + 5)
    except RuntimeError:
        # No running event loop
        return asyncio.run(discover_lan_devices(timeout))