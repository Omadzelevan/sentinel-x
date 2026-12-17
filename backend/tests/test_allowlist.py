from __future__ import annotations

import pytest

from app.core.errors import AppError
from app.services.allowlist import (
    DEFAULT_PORTS,
    parse_port_spec,
    validate_scan_request,
    validate_targets,
)
from tests.conftest import register_device

ALLOW = ["127.0.0.1/32", "::1/128", "10.20.0.0/24"]


def _err(exc_info) -> AppError:
    assert isinstance(exc_info.value, AppError)
    return exc_info.value


def test_single_ip_inside_allowlist():
    targets, hosts = validate_targets(["127.0.0.1"], ALLOW, max_hosts=256)
    assert targets == ["127.0.0.1"]
    assert hosts == ["127.0.0.1"]


def test_ipv6_loopback_allowed():
    _, hosts = validate_targets(["::1"], ALLOW, max_hosts=256)
    assert hosts == ["::1"]


def test_duplicate_targets_are_deduplicated():
    _, hosts = validate_targets(["127.0.0.1", "127.0.0.1/32"], ALLOW, max_hosts=256)
    assert hosts == ["127.0.0.1"]


def test_public_ip_is_rejected():
    with pytest.raises(AppError) as info:
        validate_targets(["8.8.8.8"], ALLOW, max_hosts=256)
    err = _err(info)
    assert err.status_code == 403
    assert err.code == "target_not_allowlisted"


def test_cidr_partially_outside_allowlist_is_rejected():
    with pytest.raises(AppError) as info:
        validate_targets(["10.20.0.0/23"], ALLOW, max_hosts=1024)
    assert _err(info).code == "target_not_allowlisted"


def test_default_route_is_rejected():
    with pytest.raises(AppError) as info:
        validate_targets(["0.0.0.0/0"], ALLOW, max_hosts=256)
    assert _err(info).status_code == 403


def test_hostnames_are_rejected():
    with pytest.raises(AppError) as info:
        validate_targets(["localhost"], ALLOW, max_hosts=256)
    err = _err(info)
    assert err.status_code == 400
    assert err.code == "invalid_target"


def test_garbage_is_rejected():
    with pytest.raises(AppError) as info:
        validate_targets(["999.1.1.1"], ALLOW, max_hosts=256)
    assert _err(info).code == "invalid_target"


def test_cidr_expands_to_usable_hosts():
    targets, hosts = validate_targets(["10.20.0.0/30"], ALLOW, max_hosts=256)
    assert targets == ["10.20.0.0"]
    assert hosts == ["10.20.0.1", "10.20.0.2"]


def test_host_limit_enforced():
    with pytest.raises(AppError) as info:
        validate_targets(["10.20.0.0/24"], ALLOW, max_hosts=100)
    err = _err(info)
    assert err.status_code == 400
    assert err.code == "target_too_large"


def test_combined_host_limit_enforced():
    with pytest.raises(AppError) as info:
        validate_targets(["10.20.0.0/30", "10.20.0.4/30", "10.20.0.8/30"], ALLOW, max_hosts=5)
    assert _err(info).code == "too_many_hosts"


def test_empty_target_list():
    with pytest.raises(AppError) as info:
        validate_targets(["  "], ALLOW, max_hosts=256)
    assert _err(info).code == "invalid_target"


def test_port_spec_variants():
    assert parse_port_spec(None, None, max_ports=1024) == DEFAULT_PORTS
    assert parse_port_spec([443, 80, 80], None, max_ports=1024) == [80, 443]
    assert parse_port_spec(None, "22,80,443,8000-8002", max_ports=1024) == [22, 80, 443, 8000, 8001, 8002]


@pytest.mark.parametrize("spec", ["0", "70000", "8000-7000", "abc", "80-", "1-70000"])
def test_invalid_port_specs(spec):
    with pytest.raises(AppError) as info:
        parse_port_spec(None, spec, max_ports=1024)
    assert _err(info).code == "invalid_port_spec"


def test_port_count_limit():
    with pytest.raises(AppError) as info:
        parse_port_spec(None, "1-1025", max_ports=1024)
    assert _err(info).code == "too_many_ports"


def test_validate_scan_request(settings):
    request = validate_scan_request(settings, ["192.168.56.10"], None, "22,80")
    assert request.hosts == ["192.168.56.10"]
    assert request.ports == [22, 80]


def test_scan_endpoint_enforces_allowlist(client, operator_headers):
    response = client.post(
        "/api/security/scan",
        json={"kind": "port", "targets": ["8.8.8.8"], "ports": [53]},
        headers=operator_headers,
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "target_not_allowlisted"


def test_scan_endpoint_rejects_hostname_and_limits(client, operator_headers):
    hostname = client.post(
        "/api/security/scan",
        json={"kind": "port", "targets": ["example.com"], "ports": [80]},
        headers=operator_headers,
    )
    assert hostname.status_code == 400
    assert hostname.json()["error"]["code"] == "invalid_target"

    too_many = client.post(
        "/api/security/scan",
        json={"kind": "port", "targets": ["127.0.0.1"], "port_range": "1-2000"},
        headers=operator_headers,
    )
    assert too_many.status_code == 400
    assert too_many.json()["error"]["code"] == "too_many_ports"

    both = client.post(
        "/api/security/scan",
        json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80], "port_range": "80"},
        headers=operator_headers,
    )
    assert both.status_code == 422


def test_scan_requires_online_agent(client, admin_headers, operator_headers):
    register_device(client, admin_headers)
    response = client.post(
        "/api/security/scan",
        json={"kind": "port", "targets": ["127.0.0.1"], "ports": [80]},
        headers=operator_headers,
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "agent_offline"
