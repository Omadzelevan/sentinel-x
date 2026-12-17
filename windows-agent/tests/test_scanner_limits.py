from __future__ import annotations

import pytest

from sentinel_agent import scanner
from sentinel_agent.errors import AgentError


def test_limits_are_aligned_with_backend_defaults():
    assert scanner.MAX_PORTS == 1024
    assert scanner.MAX_TARGETS == 256
    assert scanner.MAX_PROBES == 2048


def test_port_and_target_validation_accept_backend_limits():
    ports = scanner._validate_ports(list(range(1, 1025)))
    assert len(ports) == 1024
    targets = scanner._validate_targets([f"10.0.{i // 250}.{i % 250 + 1}" for i in range(256)])
    assert len(targets) == 256


def test_probe_budget_rejects_oversized_scans_before_any_probe():
    with pytest.raises(AgentError) as info:
        scanner._validate_probe_budget(3, 700)
    assert info.value.code == "invalid_params"
    assert "2048" in info.value.message

    scanner._validate_probe_budget(1, 1024)
    scanner._validate_probe_budget(256, 8)


async def test_port_scan_rejects_over_budget_without_network():
    with pytest.raises(AgentError) as info:
        await scanner.port_scan(["127.0.0.1", "127.0.0.2", "127.0.0.3"], range(1, 700))
    assert info.value.code == "invalid_params"
