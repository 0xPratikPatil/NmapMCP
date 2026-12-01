"""
Unit tests for main.validate_flags()
"""
from __future__ import annotations

import pytest

import main


# ---------------------------------------------------------------------------
# Flags that are in ALLOWED_FLAGS and carry no value — should pass
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("flags_str,expected", [
    ("-F -T4",        ["-F", "-T4"]),
    ("-sV",           ["-sV"]),
    ("-sT -Pn --reason",["-sT", "-Pn", "--reason"]),
    ("-A",            ["-A"]),
    ("-6 -n",         ["-6", "-n"]),
    ("-v -vv",        ["-v", "-vv"]),
    ("--reason",      ["--reason"]),
])
def test_allowed_flags_no_value(flags_str, expected):
    result = main.validate_flags(flags_str)
    # The function returns the list; just confirm it does not raise
    # and returns a non-empty list of strings
    assert isinstance(result, list)
    assert len(result) > 0
    assert all(isinstance(f, str) for f in result)


# ---------------------------------------------------------------------------
# Flags in FLAGS_WITH_VALUES correctly paired with their argument
# ---------------------------------------------------------------------------
def test_flag_with_value_paired():
    result = main.validate_flags("-p 22,80,443")
    assert result == ["-p", "22,80,443"]


def test_top_ports_with_value():
    result = main.validate_flags("--top-ports 100")
    assert result == ["--top-ports", "100"]


def test_script_with_value():
    result = main.validate_flags("--script vuln")
    assert result == ["--script", "vuln"]


def test_version_intensity_with_value():
    result = main.validate_flags("--version-intensity 5")
    assert result == ["--version-intensity", "5"]


def test_flag_with_value_inline_equals():
    # When value is attached with = sign, no skip_next should fire
    result = main.validate_flags("--script=banner")
    assert result == ["--script=banner"]


# ---------------------------------------------------------------------------
# Flags NOT in ALLOWED_FLAGS must raise ValueError
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad_flags", [
    "-Z",                        # made-up flag
    "--evil",                    # made-up flag
    "--script-injection",        # not in allowlist
    "-sY",                       # not a real nmap flag, not in allowlist
    "--badopt",                  # not in allowlist
])
def test_disallowed_flags_raise(bad_flags):
    with pytest.raises(ValueError, match="not in allowlist"):
        main.validate_flags(bad_flags)


# ---------------------------------------------------------------------------
# Path-traversal / injection attempts must be caught
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("injection", [
    "--output-file=../../etc/passwd",   # unknown flag
    "-oZ /tmp/evil",                    # -oZ is not in allowlist
    "--script=../../etc/passwd",        # path traversal in --script value
])
def test_path_traversal_flag_check(injection):
    # --output-file and -oZ are not in ALLOWED_FLAGS → must raise;
    # --script is in the allowlist but its value is validated against the
    # NSE selector rules, so path traversal must be rejected too.
    with pytest.raises(ValueError):
        main.validate_flags(injection)


# ---------------------------------------------------------------------------
# Value-flag at end of string (missing value) must raise ValueError
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("incomplete", [
    "-p",
    "--top-ports",
    "--script",
    "--version-intensity",
    "--min-rate",
])
def test_value_flag_missing_value_raises(incomplete):
    with pytest.raises(ValueError, match="Missing value"):
        main.validate_flags(incomplete)


# ---------------------------------------------------------------------------
# Mixed valid + invalid raises on the invalid part
# ---------------------------------------------------------------------------
def test_mixed_valid_then_invalid():
    with pytest.raises(ValueError, match="not in allowlist"):
        main.validate_flags("-sV --evil-flag")


# ---------------------------------------------------------------------------
# Empty string returns empty list (no crash)
# ---------------------------------------------------------------------------
def test_empty_flags():
    result = main.validate_flags("")
    assert result == []



# ---------------------------------------------------------------------------
# --open is rejected: it makes nmap omit the <host> element entirely when
# no ports are open, losing host-discovery info.
# ---------------------------------------------------------------------------
def test_open_flag_rejected():
    with pytest.raises(ValueError):
        main.validate_flags("--open")


def test_open_flag_rejected_in_combination():
    with pytest.raises(ValueError):
        main.validate_flags("-sT -Pn --open")


def test_open_flag_with_value_rejected():
    with pytest.raises(ValueError):
        main.validate_flags("--open=true")


# ---------------------------------------------------------------------------
# Positional tokens must be rejected: they would reach nmap's argv verbatim
# and could be interpreted as extra targets, bypassing the target validator.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("positional", [
    "8.8.8.8",
    "-F 8.8.8.8",
    "192.168.1.1",
    "scan target 192.168.1.1",
])
def test_positional_tokens_rejected(positional):
    with pytest.raises(ValueError, match="positional"):
        main.validate_flags(positional)


def test_value_flag_consumes_flag_like_value_rejected():
    # "-p -F": -F starts with "-", so it must NOT be consumed as a port spec.
    with pytest.raises(ValueError, match="Missing value"):
        main.validate_flags("-p -F")


def test_top_ports_consumes_flag_like_value_rejected():
    with pytest.raises(ValueError, match="Missing value"):
        main.validate_flags("--top-ports -sV")


# ---------------------------------------------------------------------------
# Value validation for security-sensitive value-flags
# ---------------------------------------------------------------------------
def test_p_rejects_invalid_port_spec():
    with pytest.raises(ValueError, match="Invalid port spec"):
        main.validate_flags("-p 80;rm -rf /")


def test_p_accepts_valid_port_spec():
    assert main.validate_flags("-p 22,80,443,8000-8100") == ["-p", "22,80,443,8000-8100"]


def test_top_ports_rejects_out_of_range():
    with pytest.raises(ValueError, match="--top-ports"):
        main.validate_flags("--top-ports 70000")


def test_top_ports_rejects_non_numeric():
    with pytest.raises(ValueError, match="--top-ports"):
        main.validate_flags("--top-ports abc")


def test_version_intensity_rejects_out_of_range():
    with pytest.raises(ValueError, match="--version-intensity"):
        main.validate_flags("--version-intensity 10")


def test_script_rejects_shell_metachars():
    with pytest.raises(ValueError, match="--script"):
        main.validate_flags("--script vuln;rm -rf /")


def test_script_rejects_path_traversal():
    with pytest.raises(ValueError, match="--script"):
        main.validate_flags("--script=../../etc/passwd")


def test_script_accepts_valid_selector():
    assert main.validate_flags("--script http-*") == ["--script", "http-*"]


def test_inline_value_is_validated():
    with pytest.raises(ValueError, match="--top-ports"):
        main.validate_flags("--top-ports=99999")
