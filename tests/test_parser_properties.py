"""Parser robustness checks using generated and adversarial offline inputs."""

import json
from unittest.mock import patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from koaf.checks import firefox, network
from koaf.models import CheckOutcome
from koaf.shell import CmdResult

_JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=40),
    lambda children: st.lists(children, max_size=5)
    | st.dictionaries(st.text(max_size=12), children, max_size=5),
    max_leaves=15,
)


@settings(max_examples=150, derandomize=True, deadline=None)
@given(linkinfo=_JSON, addresses=_JSON, destination=_JSON)
def test_network_parser_handles_nested_json(linkinfo, addresses, destination):
    rows = [{"ifname": "fixture0", "linkinfo": linkinfo, "addr_info": addresses}]
    routes = [{"dst": destination}]

    def command(argv):
        data = rows if "address" in argv else routes
        return CmdResult(0, json.dumps(data), "")

    with patch.object(network, "run_cmd", command):
        findings = network.check_network()
    assert {f.control_id for f in findings} == {"NET-001", "NET-002", "NET-003"}
    assert all(f.outcome in CheckOutcome for f in findings)
    if not isinstance(destination, str):
        assert next(f for f in findings if f.control_id == "NET-002").outcome == (
            CheckOutcome.UNKNOWN
        )


@pytest.mark.parametrize("records", [None, {}, [{"family": "inet6", "local": []}],
                                     [{"family": "inet6", "local": 12}], [None]])
def test_invalid_address_records_remain_unknown(records):
    def command(argv):
        data = [{"ifname": "fixture0", "addr_info": records}] if "address" in argv else []
        return CmdResult(0, json.dumps(data), "")

    with patch.object(network, "run_cmd", command):
        findings = network.check_network()
    assert next(f for f in findings if f.control_id == "NET-003").outcome == (
        CheckOutcome.UNKNOWN
    )


@settings(max_examples=100, derandomize=True, deadline=None)
@given(st.text(max_size=300))
def test_firefox_parser_handles_arbitrary_text(value):
    parsed = firefox._parse_prefs(value)
    assert isinstance(parsed, dict)
    assert all(isinstance(key, str) and isinstance(item, str) for key, item in parsed.items())


def test_unterminated_comment_does_not_create_preference():
    text = '/* unfinished\nuser_pref("webgl.disabled", true);\n'
    assert firefox._parse_prefs(text) == {}


@pytest.mark.parametrize("value", ['"true"', "null", "[]", "1"])
def test_firefox_boolean_type_mismatch_is_unknown(tmp_path, monkeypatch, value):
    profile = tmp_path / ".mozilla" / "firefox" / "fixture.default"
    profile.mkdir(parents=True)
    (profile / "prefs.js").write_text(
        f'user_pref("webgl.disabled", {value});', encoding="utf-8",
    )
    monkeypatch.setattr(firefox.platform, "system", lambda: "Linux")
    monkeypatch.setattr(firefox.Path, "home", lambda: tmp_path)
    result = next(f for f in firefox.check_firefox() if f.control_id == "BRW-008")
    assert result.outcome == CheckOutcome.UNKNOWN



def test_structured_network_accepts_valid_route_and_slave_metadata():
    rows = [
        {"ifname": "fixture0", "linkinfo": {"info_slave_kind": "bridge"}, "addr_info": []},
        {"ifname": "fixture1", "linkinfo": {"info_kind": "wireguard"}, "addr_info": []},
    ]

    def command(argv):
        data = rows if "address" in argv else [{"dst": "default"}]
        return CmdResult(0, json.dumps(data), "")

    with patch.object(network, "run_cmd", command):
        findings = {f.control_id: f for f in network.check_network()}
    assert findings["NET-001"].status == "Tunnel-type interface observed"
    assert findings["NET-002"].status == "1 IPv4 default route(s)"
    assert all(f.outcome == CheckOutcome.INFO for f in findings.values())
