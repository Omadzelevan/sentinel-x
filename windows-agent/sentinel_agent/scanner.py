"""Safe, bounded active checks for explicitly allowlisted lab targets."""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from collections.abc import Iterable

from sentinel_agent.errors import AgentError

DEFAULT_TIMEOUT = 0.75
# Kept in step with the backend defaults (scan_max_ports=1024, scan_max_hosts=256)
# so a request the server accepts never fails here for a lower local limit.
MAX_PORTS = 1024
MAX_TARGETS = 256
# Total host:port probes per request. This is the same cap the backend enforces
# (scan_max_probes) and keeps a single scan bounded within the RPC timeout.
MAX_PROBES = 2048


def _validate_targets(value: object) -> list[str]:
    if not isinstance(value, list):
        raise AgentError("invalid_params", "targets must be a list")
    targets = [str(item).strip() for item in value if isinstance(item, str) and str(item).strip()]
    if not targets:
        raise AgentError("invalid_params", "At least one target is required")
    if len(targets) > MAX_TARGETS:
        raise AgentError("invalid_params", f"At most {MAX_TARGETS} targets are allowed")
    for target in targets:
        try:
            socket.inet_pton(socket.AF_INET6 if ":" in target else socket.AF_INET, target)
        except OSError as exc:
            raise AgentError("invalid_params", f"Target '{target}' must be an IP address") from exc
    return list(dict.fromkeys(targets))


def _validate_ports(value: object) -> list[int]:
    if not isinstance(value, list):
        raise AgentError("invalid_params", "ports must be a list")
    ports: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
            raise AgentError("invalid_params", "ports must contain integers from 1 to 65535")
        if item not in ports:
            ports.append(item)
    if not ports:
        raise AgentError("invalid_params", "At least one port is required")
    if len(ports) > MAX_PORTS:
        raise AgentError("invalid_params", f"At most {MAX_PORTS} ports are allowed")
    return ports


def _validate_probe_budget(target_count: int, port_count: int) -> None:
    probes = target_count * port_count
    if probes > MAX_PROBES:
        raise AgentError(
            "invalid_params",
            f"Scan would probe {probes} host:port combinations (limit {MAX_PROBES})",
        )


async def port_scan(targets: Iterable[str], ports: Iterable[int], timeout: float = DEFAULT_TIMEOUT) -> dict:
    target_list = _validate_targets(list(targets))
    port_list = _validate_ports(list(ports))
    _validate_probe_budget(len(target_list), len(port_list))
    started = time.monotonic()
    semaphore = asyncio.Semaphore(32)

    async def probe(target: str, port: int) -> dict | None:
        async with semaphore:
            try:
                _reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(target, port), timeout=max(0.1, timeout)
                )
                writer.close()
                await writer.wait_closed()
                return {
                    "target": target,
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": _guess_service(port),
                    "version": None,
                    "risk": "info",
                    "detail": "TCP connection accepted",
                    "recommendation": "Confirm this service is required in the lab.",
                }
            except (OSError, TimeoutError):
                return None

    tasks = [probe(target, port) for target in target_list for port in port_list]
    found = [item for item in await asyncio.gather(*tasks) if item is not None]
    return {
        "results": found,
        "hosts_scanned": len(target_list),
        "ports_scanned": len(target_list) * len(port_list),
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
    }


async def vuln_assessment(targets: Iterable[str], ports: Iterable[int], timeout: float = DEFAULT_TIMEOUT) -> dict:
    target_list = _validate_targets(list(targets))
    port_list = _validate_ports(list(ports))
    _validate_probe_budget(len(target_list), len(port_list))
    started = time.monotonic()
    semaphore = asyncio.Semaphore(16)

    async def assess(target: str, port: int) -> list[dict]:
        async with semaphore:
            return await _assess_endpoint(target, port, timeout)

    nested = await asyncio.gather(*(assess(target, port) for target in target_list for port in port_list))
    findings = [finding for group in nested for finding in group]
    return {
        "results": findings,
        "hosts_scanned": len(target_list),
        "ports_scanned": len(target_list) * len(port_list),
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
    }


async def _assess_endpoint(target: str, port: int, timeout: float) -> list[dict]:
    findings: list[dict] = []
    banner = await _read_banner(target, port, timeout)
    if banner:
        findings.append({
            "target": target,
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "service": _guess_service(port),
            "version": banner[:128],
            "risk": "low",
            "detail": f"Service banner observed: {banner[:400]}",
            "recommendation": "Confirm banner/version exposure is appropriate for the lab.",
        })

    if port in (443, 8443, 9443):
        tls_result = await _tls_observation(target, port, timeout)
        if tls_result:
            findings.append(tls_result)
    return findings


async def _read_banner(target: str, port: int, timeout: float) -> str:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(target, port), timeout=max(0.1, timeout))
        if port in (80, 8080, 8000):
            writer.write(b"HEAD / HTTP/1.0\r\nHost: lab\r\n\r\n")
        elif port in (22, 25, 21, 110, 143):
            pass
        else:
            writer.close()
            await writer.wait_closed()
            return ""
        await writer.drain()
        data = await asyncio.wait_for(reader.read(512), timeout=max(0.1, timeout))
        writer.close()
        await writer.wait_closed()
        return data.decode("utf-8", "replace").strip().replace("\r", " ").replace("\n", " ")
    except (OSError, TimeoutError):
        return ""


async def _tls_observation(target: str, port: int, timeout: float) -> dict | None:
    def inspect() -> dict | None:
        context = ssl.create_default_context()
        try:
            with socket.create_connection((target, port), timeout=max(0.1, timeout)) as sock, context.wrap_socket(
                sock, server_hostname=target
            ) as tls:
                version = tls.version() or ""
                cipher = tls.cipher()
                cipher_name = cipher[0] if cipher else ""
                weak = version in ("TLSv1", "TLSv1.1")
                if weak:
                    return {
                        "target": target,
                        "port": port,
                        "protocol": "tls",
                        "state": "open",
                        "service": "https",
                        "version": version,
                        "risk": "medium",
                        "detail": f"Legacy TLS protocol observed; cipher={cipher_name}",
                        "recommendation": "Require TLS 1.2 or newer on lab services.",
                    }
        except (OSError, ssl.SSLError):
            return None
        return None

    return await asyncio.to_thread(inspect)


def _guess_service(port: int) -> str | None:
    return {
        21: "ftp",
        22: "ssh",
        25: "smtp",
        80: "http",
        110: "pop3",
        143: "imap",
        443: "https",
        445: "smb",
        3389: "rdp",
        5900: "vnc",
        8000: "http-alt",
        8080: "http-alt",
        8443: "https-alt",
    }.get(port)
