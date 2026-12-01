"""
Error-handling regression tests:

- _summarise must ignore error dicts (e.g. XML parse errors), not count them
  as hosts.
- network_inventory must propagate the sweep error instead of silently
  reporting "0 live hosts".
"""
from __future__ import annotations

import asyncio
import json

import main


def test_summarise_ignores_error_entries():
    hosts = [
        {"status": "up", "ip": "192.168.1.1", "ports": [{"state": "open", "service": "http"}]},
        {"error": "XML parse error: ..."},
    ]
    summary = main._summarise(hosts)
    assert summary["total_hosts"] == 1
    assert summary["hosts_up"] == 1
    assert summary["open_ports"] == 1
    assert summary["services"] == {"http": 1}


def test_summarise_all_errors_returns_zero():
    summary = main._summarise([{"error": "XML parse error: ..."}])
    assert summary["total_hosts"] == 0
    assert summary["hosts_up"] == 0
    assert summary["open_ports"] == 0


def test_network_inventory_propagates_sweep_error(monkeypatch):
    async def fake_arun(target, flags, **kwargs):
        return json.dumps({
            "error": "Public target '192.168.0.0/16' blocked. Set NMAP_ALLOW_PUBLIC=1 to enable.",
            "label": "inv_sweep",
            "target": target,
            "command": "nmap",
        })

    monkeypatch.setattr(main, "_arun", fake_arun)

    raw = asyncio.run(main.network_inventory("192.168.0.0/16"))
    data = json.loads(raw)
    assert "error" in data
    assert "live_hosts" not in data
    assert "inventory" not in data


def test_network_inventory_empty_sweep_is_valid_result(monkeypatch):
    # A successful but empty sweep (no live hosts) must still return a valid
    # empty inventory, not an error.
    async def fake_arun(target, flags, **kwargs):
        return json.dumps({
            "scan_id": "test", "label": "inv_sweep", "target": target,
            "timestamp": "2026-12-01T00:00:00+00:00", "elapsed_seconds": 0.01,
            "command": "nmap", "return_code": 0, "hosts": [],
            "raw_stdout": "", "stderr": None,
            "summary": {"total_hosts": 0, "hosts_up": 0, "open_ports": 0, "services": {}},
        })

    monkeypatch.setattr(main, "_arun", fake_arun)

    raw = asyncio.run(main.network_inventory("192.168.1.0/24"))
    data = json.loads(raw)
    assert data["live_hosts"] == 0
    assert data["inventory"] == []
