"""
Regression tests for ping_sweep.

The tool must not pass --open: when no common ports are open, nmap omits the
<host> element entirely, so hosts that are up are reported as empty.
"""
from __future__ import annotations

import asyncio
import json

import pytest

import main


def test_ping_sweep_does_not_use_open_flag(monkeypatch):
    captured = {}

    async def fake_arun(target, flags, **kwargs):
        captured["flags"] = flags
        return "{}"

    monkeypatch.setattr(main, "_arun", fake_arun)

    asyncio.run(main.ping_sweep("192.168.1.1"))

    flags = captured["flags"]
    assert "--open" not in flags, (
        "ping_sweep must not use --open: with no open ports nmap omits the <host> "
        "element and responsive hosts are lost"
    )
    assert "-sT" in flags
    assert "-Pn" in flags
    assert "--reason" in flags
    assert "22,80,443,445,3389" in flags or "-p" in flags


# ---------------------------------------------------------------------------
# All scan tools must not pass --open (same bug pattern)
# ---------------------------------------------------------------------------
def _capture_flags(monkeypatch):
    captured = []

    async def fake_arun(target, flags, **kwargs):
        captured.append(list(flags))
        return json.dumps({
            "scan_id": "test", "label": "test", "target": target,
            "timestamp": "2026-12-01T00:00:00+00:00", "elapsed_seconds": 0.01,
            "command": "nmap", "return_code": 0, "hosts": [],
            "raw_stdout": "", "stderr": None,
            "summary": {"total_hosts": 0, "hosts_up": 0, "open_ports": 0, "services": {}},
        })

    monkeypatch.setattr(main, "_arun", fake_arun)
    return captured


@pytest.mark.parametrize("tool_name", [
    "quick_scan", "full_port_scan", "service_scan", "ipv6_scan", "get_host_summary",
])
def test_no_open_flag_simple_tools(monkeypatch, tool_name):
    captured = _capture_flags(monkeypatch)
    tool = getattr(main, tool_name)
    asyncio.run(tool("192.168.1.1"))
    for flags in captured:
        assert "--open" not in flags, f"{tool_name} must not use --open: {flags}"


def test_no_open_flag_top_ports_scan(monkeypatch):
    captured = _capture_flags(monkeypatch)
    asyncio.run(main.top_ports_scan("192.168.1.1", 100))
    for flags in captured:
        assert "--open" not in flags


def test_no_open_flag_udp_scan(monkeypatch):
    captured = _capture_flags(monkeypatch)
    asyncio.run(main.udp_scan("192.168.1.1", "53,67,68"))
    for flags in captured:
        assert "--open" not in flags


def test_no_open_flag_syn_stealth_scan(monkeypatch):
    captured = _capture_flags(monkeypatch)
    asyncio.run(main.syn_stealth_scan("192.168.1.1", "1-1024"))
    for flags in captured:
        assert "--open" not in flags


def test_no_open_flag_network_inventory(monkeypatch):
    # network_inventory calls _arun twice: inv_sweep (-sn) then inv_service (-sV).
    # The sweep must return a live host, otherwise inv_service is never called
    # and the assertion would be vacuous.
    captured = []

    async def fake_arun(target, flags, **kwargs):
        captured.append(list(flags))
        if "-sn" in flags:
            hosts = [{
                "status": "up", "ip": "192.168.1.1", "mac": "", "mac_vendor": "",
                "hostnames": [], "os": [], "ports": [], "scripts": [],
                "traceroute": [], "uptime": "", "distance": "",
            }]
        else:
            hosts = []
        return json.dumps({
            "scan_id": "test", "label": "test", "target": target,
            "timestamp": "2026-12-01T00:00:00+00:00", "elapsed_seconds": 0.01,
            "command": "nmap", "return_code": 0, "hosts": hosts,
            "raw_stdout": "", "stderr": None,
            "summary": {"total_hosts": len(hosts), "hosts_up": len(hosts),
                        "open_ports": 0, "services": {}},
        })

    monkeypatch.setattr(main, "_arun", fake_arun)

    asyncio.run(main.network_inventory("192.168.1.0/24"))

    assert len(captured) == 2, f"expected 2 _arun calls, got {captured}"
    for flags in captured:
        assert "--open" not in flags
