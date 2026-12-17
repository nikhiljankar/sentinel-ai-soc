"""H4 part 2: MITRE ATT&CK coverage view."""
import pytest
from test_api_security import auth

import test_suricata_collector as sensor
from backend.detections.mitre import TACTICS, TECHNIQUES, coverage, parent
from backend.detections.rules import all_rules

BASE = "/api/v1/tenants/tenant_default/detection-coverage"


def test_reference_data_is_consistent():
    tactic_ids = {t for t, _ in TACTICS}
    assert len(TACTICS) == 14
    for technique, (name, tactics) in TECHNIQUES.items():
        assert technique.startswith("T") and "." not in technique and name
        assert tactics and set(tactics) <= tactic_ids, technique


def test_every_mapped_rule_technique_is_in_the_reference():
    own = [rule for rule in all_rules() if not rule.origin]  # SENTINEL's own rules: always in the core reference
    mapped = {parent(t) for rule in own for t in (rule.mitre or ())}
    assert mapped <= set(TECHNIQUES), mapped - set(TECHNIQUES)
    # imported Sigma rules may name techniques beyond the named sets: listed under "Other", never guessed
    assert set(coverage(all_rules())["summary"]["outside_reference"]) <= {"T1685", "T1686"}


def test_statuses_gap_covered_detected():
    result = coverage(all_rules(), rule_alerts={"drl_sentinel_proc_reverse_shell": 2}, observed={"T1595": 1})
    status = {t["id"]: t["status"] for tactic in result["tactics"] for t in tactic["techniques"]}
    assert status["T1059"] == "detected"         # a rule for it fired
    assert status["T1110"] == "covered"          # rules exist, nothing fired
    assert status["T1041"] == "gap"              # exfiltration over the C2 channel: no rule yet
    assert status["T1595"] == "detected"         # seen in a network signature's MITRE tag
    shell = next(t for tactic in result["tactics"] for t in tactic["techniques"] if t["id"] == "T1059")
    assert "T1059.004" in shell["sub_techniques"] and any(r["alerts"] == 2 for r in shell["rules"])
    summary = result["summary"]
    assert summary["reference_techniques"] == len(TECHNIQUES) and 0 < summary["covered"] < summary["reference_techniques"]
    assert summary["rules_mapped"] >= 29


def test_coverage_api_counts_alerts_and_ids_techniques(api_env, tmp_path):
    sensor.test_network_events_through_the_api(api_env, tmp_path)  # sqlmap signature carries T1595 + scan T1046
    client, token, _ = api_env
    response = client.get(BASE, params={"days": 30}, headers=auth(token("subject-a")))
    assert response.status_code == 200, response.text
    status = {t["id"]: t for tactic in response.json()["tactics"] for t in tactic["techniques"]}
    assert status["T1595"]["status"] == "detected" and status["T1595"]["ids_signature_hits"] == 1
    assert status["T1046"]["status"] == "detected"


@pytest.mark.parametrize("days", [0, 5, 365])
def test_coverage_api_rejects_other_periods(api_env, days):
    client, token, _ = api_env
    assert client.get(BASE, params={"days": days}, headers=auth(token("subject-a"))).status_code == 422


def test_coverage_api_needs_sign_in_and_own_tenant(api_env):
    client, token, _ = api_env
    assert client.get(BASE).status_code == 401
    assert client.get(BASE, headers=auth(token("subject-b"), tenant="tenant_b")).status_code in (403, 404)


def test_a_rule_naming_several_sub_techniques_is_listed_once():
    from types import SimpleNamespace
    rule = SimpleNamespace(rule_id="r1", title="t", alert_severity="high", enabled=True, mitre=("T1059.001", "T1059.003"))
    shell = next(t for tactic in coverage([rule])["tactics"] for t in tactic["techniques"] if t["id"] == "T1059")
    assert [r["rule_id"] for r in shell["rules"]] == ["r1"] and shell["sub_techniques"] == ["T1059.001", "T1059.003"]
    ids = [r["rule_id"] for tactic in coverage(all_rules())["tactics"] for t in tactic["techniques"] for r in t["rules"]
           if t["id"] == "T1059" and tactic["id"] == "TA0002"]
    assert len(ids) == len(set(ids))
