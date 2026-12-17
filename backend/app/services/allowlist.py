"""Lab-scope enforcement for active security testing.

Hard rules, enforced server-side regardless of what the client sends:

1. Targets must be literal IPv4/IPv6 addresses or CIDR blocks - never hostnames
   (prevents DNS rebinding from turning an allowed name into an arbitrary host).
2. Every expanded host must belong to one of the configured allowlist networks.
3. Expanded host count and port count are capped.
4. Ports must be 1-65535.

Nothing here can reach a host outside the configured lab scope.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from app.core.config import Settings
from app.core.errors import AppError

DEFAULT_PORTS = [22, 80, 443, 445, 3389, 5900, 8080]


@dataclass(frozen=True)
class ValidatedScan:
    targets: list[str]  # as requested (normalised)
    hosts: list[str]  # expanded individual hosts
    ports: list[int]


def parse_networks(entries: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks = []
    for entry in entries:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as exc:
            raise AppError(500, "invalid_allowlist", f"Invalid lab allowlist entry: {entry}") from exc
    if not networks:
        raise AppError(500, "invalid_allowlist", "No lab allowlist networks are configured")
    return networks


def _is_subnet_of(net, parent) -> bool:
    if net.version != parent.version:
        return False
    return net.subnet_of(parent)


def validate_targets(
    targets: list[str], allowlist: list[str], *, max_hosts: int
) -> tuple[list[str], list[str]]:
    networks = parse_networks(allowlist)
    normalised: list[str] = []
    hosts: list[str] = []

    for raw in targets:
        value = raw.strip()
        if not value:
            continue
        try:
            if "/" in value:
                requested = ipaddress.ip_network(value, strict=False)
                single_ip = None
            else:
                addr = ipaddress.ip_address(value)
                requested = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
                single_ip = str(addr)
        except ValueError as exc:
            raise AppError(
                400,
                "invalid_target",
                f"'{value}' is not an IP address or CIDR block. Hostnames are not accepted.",
            ) from exc

        if not any(_is_subnet_of(requested, allowed) for allowed in networks):
            raise AppError(
                403,
                "target_not_allowlisted",
                f"Target '{value}' is outside the authorised lab scope",
                details={"allowlist": allowlist},
            )

        if requested.num_addresses > max_hosts:
            raise AppError(
                400,
                "target_too_large",
                f"Target '{value}' expands to {requested.num_addresses} hosts (limit {max_hosts})",
            )

        if requested.prefixlen == requested.max_prefixlen:
            expanded = [str(requested.network_address)]
        else:
            expanded = [str(host) for host in requested.hosts()]

        if len(hosts) + len(expanded) > max_hosts:
            raise AppError(
                400,
                "too_many_hosts",
                f"Scan would touch more than {max_hosts} hosts; narrow the target list",
            )

        normalised.append(str(requested.network_address) if single_ip is None else single_ip)
        for host in expanded:
            if host not in hosts:
                hosts.append(host)

    if not hosts:
        raise AppError(400, "invalid_target", "At least one target is required")
    return normalised, hosts


def parse_port_spec(
    ports: list[int] | None,
    port_range: str | None,
    *,
    max_ports: int,
    default_ports: list[int] | None = None,
) -> list[int]:
    if ports:
        result = sorted(set(ports))
    elif port_range:
        result = _parse_port_string(port_range)
    elif default_ports:
        result = sorted(set(default_ports))
    else:
        result = list(DEFAULT_PORTS)

    if not result:
        raise AppError(400, "invalid_port_spec", "No ports specified")
    if len(result) > max_ports:
        raise AppError(
            400, "too_many_ports", f"Port list exceeds the limit of {max_ports} entries"
        )
    for port in result:
        if not 1 <= port <= 65535:
            raise AppError(400, "invalid_port_spec", f"Port {port} is outside 1-65535")
    return result


def _parse_port_string(spec: str) -> list[int]:
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            parts = chunk.split("-", 1)
            try:
                start, end = int(parts[0]), int(parts[1])
            except ValueError as exc:
                raise AppError(400, "invalid_port_spec", f"Invalid port range '{chunk}'") from exc
            if start < 1 or end > 65535 or start > end:
                raise AppError(400, "invalid_port_spec", f"Invalid port range '{chunk}'")
            if end - start > 65535:
                raise AppError(400, "invalid_port_spec", "Port range is too wide")
            ports.update(range(start, end + 1))
        else:
            try:
                ports.add(int(chunk))
            except ValueError as exc:
                raise AppError(400, "invalid_port_spec", f"Invalid port '{chunk}'") from exc
    return sorted(ports)


def validate_scan_request(
    settings: Settings,
    targets: list[str],
    ports,
    port_range,
    *,
    default_ports: list[int] | None = None,
) -> ValidatedScan:
    normalised, hosts = validate_targets(
        targets, settings.lab_allowlist_entries, max_hosts=settings.scan_max_hosts
    )
    parsed_ports = parse_port_spec(
        ports, port_range, max_ports=settings.scan_max_ports, default_ports=default_ports
    )
    probes = len(hosts) * len(parsed_ports)
    if probes > settings.scan_max_probes:
        raise AppError(
            400,
            "too_many_probes",
            f"Scan would probe {probes} host:port combinations (limit {settings.scan_max_probes}); "
            "narrow the targets or ports",
        )
    return ValidatedScan(targets=normalised, hosts=hosts, ports=parsed_ports)
