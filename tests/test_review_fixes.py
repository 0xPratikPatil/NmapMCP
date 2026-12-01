"""
Regression tests for the post-review fixes:

- _build_cmd passes each target as a separate argv element (nmap does not
  split a single argv element on spaces).
- network_inventory propagates inv_service errors and sweep XML-parse failures.
- get_host_summary filters error entries instead of printing a bogus host.
- -p range-checks port endpoints and rejects the inline -p=<value> form.
- ports parameters are validated in the tools that accept them directly.
"""
from __future__ import annotations

import asyncio
import json

import main


# ---------------------------------------------------------------------------
# _build_cmd: multi-target argv splitting
# ---------------------------------------------------------------------------
def test_build_cmd_splits_targets_into_separate_argv_elements():
    cmd = main._build_cmd("192.168.1.1 192.168.1.2", ["-sn"], "/tmp/x.xml", True)
    assert cmd == ["/usr/bin/nmap", "-sn", "-oX", "/tmp/x.xml", "192.168.1.1", "192.168.1.2"]


def test_build_cmd_single_target():
    cmd = main._build_cmd("192.168.1.1", [], "/tmp/x.xml", False)
    assert cmd == ["/usr/bin/nmap", "192.168.1.1"]


# ---------------------------------------------------------------------------
# network_inventory: error propagation
# ---------------------------------------------------------------------------
def test_network_inventory_propagates_inv_service_error(monkeypatch):
    async def fake_arun(target, flags, **kwargs):
        if "-sn" in flags:
            hosts = [{
                "status": "up", "ip": "192.168.1.1", "mac": "", "mac_vendor": "",
                "hostnames": [], "os": [], "ports": [], "scripts": [],
                "traceroute": [], "uptime": "", "distance": "",
            }]
            return json.dumps({
                "scan_id": "t", "label": "inv_sweep", "target": target,
                "timestamp": "2026-12-01T00:00:00+00:00", "elapsed_seconds": 0.01,
                "command": "nmap", "return_code": 0, "hosts": hosts,
                "raw_stdout": "", "stderr": None,
                "summary": {"total_hosts": 1, "hosts_up": 1, "open_ports": 0, "services": {}},
            })
        # inv_service fails (timeout)
        return json.dumps({"error": "Scan timed out after 1800 s", "command": "nmap"})

    monkeypatch.setattr(main, "_arun", fake_arun)

    raw = asyncio.run(main.network_inventory("192.168.1.0/24"))
    data = json.loads(raw)
    assert "error" in data
    assert data["live_hosts"] == 1
    assert "inventory" not in data or data["inventory"] == []


def test_network_inventory_sweep_xml_parse_error_propagates(monkeypatch):
    async def fake_arun(target, flags, **kwargs):
        return json.dumps({
            "scan_id": "t", "label": "inv_sweep", "target": target,
            "timestamp": "2026-12-01T00:00:00+00:00", "elapsed_seconds": 0.01,
            "command": "nmap", "return_code": 0,
            "hosts": [{"error": "XML parse error: unclosed tag"}],
            "raw_stdout": "", "stderr": None,
            "summary": {"total_hosts": 0, "hosts_up": 0, "open_ports": 0, "services": {}},
        })

    monkeypatch.setattr(main, "_arun", fake_arun)

    raw = asyncio.run(main.network_inventory("192.168.1.0/24"))
    data = json.loads(raw)
    assert "error" in data
    assert "XML parse error" in data["error"]
    assert data["live_hosts"] == 0


def test_network_inventory_inv_service_all_error_entries_reported(monkeypatch):
    async def fake_arun(target, flags, **kwargs):
        if "-sn" in flags:
            hosts = [{
                "status": "up", "ip": "192.168.1.1", "mac": "", "mac_vendor": "",
                "hostnames": [], "os": [], "ports": [], "scripts": [],
                "traceroute": [], "uptime": "", "distance": "",
            }]
            return json.dumps({
                "scan_id": "t", "label": "inv_sweep", "target": target,
                "timestamp": "2026-12-01T00:00:00+00:00", "elapsed_seconds": 0.01,
                "command": "nmap", "return_code": 0, "hosts": hosts,
                "raw_stdout": "", "stderr": None,
                "summary": {"total_hosts": 1, "hosts_up": 1, "open_ports": 0, "services": {}},
            })
        # inv_service: XML parse failure inside the hosts list
        return json.dumps({
            "scan_id": "t", "label": "inv_service", "target": target,
            "timestamp": "2026-12-01T00:00:00+00:00", "elapsed_seconds": 0.01,
            "command": "nmap", "return_code": 0,
            "hosts": [{"error": "XML parse error: bad tag"}],
            "raw_stdout": "", "stderr": None,
            "summary": {"total_hosts": 0, "hosts_up": 0, "open_ports": 0, "services": {}},
        })

    monkeypatch.setattr(main, "_arun", fake_arun)

    raw = asyncio.run(main.network_inventory("192.168.1.0/24"))
    data = json.loads(raw)
    assert "error" in data
    assert data["live_hosts"] == 1
    assert data["inventory"] == []


# ---------------------------------------------------------------------------
# get_host_summary: error entries are not printed as hosts
# ---------------------------------------------------------------------------
def test_get_host_summary_filters_error_entries(monkeypatch):
    async def fake_arun(target, flags, **kwargs):
        return json.dumps({
            "scan_id": "t", "label": "host_summary", "target": target,
            "timestamp": "2026-12-01T00:00:00+00:00", "elapsed_seconds": 0.01,
            "command": "nmap", "return_code": 0,
            "hosts": [{"error": "XML parse error: unclosed tag"}],
            "raw_stdout": "", "stderr": None,
            "summary": {"total_hosts": 0, "hosts_up": 0, "open_ports": 0, "services": {}},
        })

    monkeypatch.setattr(main, "_arun", fake_arun)

    raw = asyncio.run(main.get_host_summary("192.168.1.1"))
    assert "Error: XML parse error" in raw
    assert "Host : ?" not in raw


# ---------------------------------------------------------------------------
# -p validation: range + inline form rejection
# ---------------------------------------------------------------------------
def test_p_rejects_out_of_range_port():
    try:
        main.validate_flags("-p 99999")
        raise AssertionError("expected ValueError")
    except ValueError:
        pass


def test_p_rejects_out_of_range_range_endpoint():
    try:
        main.validate_flags("-p 1-70000")
        raise AssertionError("expected ValueError")
    except ValueError:
        pass


def test_p_accepts_valid_range_and_list():
    assert main.validate_flags("-p 80,443,8000-8100") == ["-p", "80,443,8000-8100"]


def test_p_inline_form_rejected():
    try:
        main.validate_flags("-p=80")
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert "separate" in str(exc)


# ---------------------------------------------------------------------------
# ports parameters in tools are validated
# ---------------------------------------------------------------------------
def _run_tool(monkeypatch, tool_name, *args):
    async def fake_arun(target, flags, **kwargs):
        return json.dumps({
            "scan_id": "t", "label": "t", "target": target,
            "timestamp": "2026-12-01T00:00:00+00:00", "elapsed_seconds": 0.01,
            "command": "nmap", "return_code": 0, "hosts": [],
            "raw_stdout": "", "stderr": None,
            "summary": {"total_hosts": 0, "hosts_up": 0, "open_ports": 0, "services": {}},
        })
    monkeypatch.setattr(main, "_arun", fake_arun)
    return asyncio.run(getattr(main, tool_name)(*args))


def test_udp_scan_rejects_invalid_ports(monkeypatch):
    raw = _run_tool(monkeypatch, "udp_scan", "192.168.1.1", "99999")
    data = json.loads(raw)
    assert "error" in data


def test_syn_stealth_scan_rejects_malformed_ports(monkeypatch):
    raw = _run_tool(monkeypatch, "syn_stealth_scan", "192.168.1.1", "1-2-3")
    data = json.loads(raw)
    assert "error" in data


def test_banner_grab_rejects_invalid_ports(monkeypatch):
    raw = _run_tool(monkeypatch, "banner_grab", "192.168.1.1", "abc")
    data = json.loads(raw)
    assert "error" in data


def test_ssl_scan_rejects_out_of_range_ports(monkeypatch):
    raw = _run_tool(monkeypatch, "ssl_scan", "192.168.1.1", "0")
    data = json.loads(raw)
    assert "error" in data


def test_http_enum_rejects_out_of_range_ports(monkeypatch):
    raw = _run_tool(monkeypatch, "http_enum", "192.168.1.1", "65536")
    data = json.loads(raw)
    assert "error" in data


def test_script_scan_rejects_invalid_ports(monkeypatch):
    raw = _run_tool(monkeypatch, "script_scan", "192.168.1.1", "http-title", "1-2-3")
    data = json.loads(raw)
    assert "error" in data
