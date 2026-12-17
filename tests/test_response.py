from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import sqlite3

from test_api_security import auth
from test_event_ingestion import _body, _credential, _db, _signed_headers

from backend.response import service


def test_synthetic_alert_to_independent_response_approval(api_env, tmp_path, monkeypatch):
    client, token, database_path = api_env
    author = auth(token("subject-a"))
    reviewer = auth(token("subject-ro"))
    peer = auth(token("subject-b"), tenant="tenant_b")
    root = "/api/v1/tenants/tenant_default"
    collector, key = _credential(tmp_path)
    evidence = _body()
    event = client.post(f"{root}/events", content=evidence,
                        headers=_signed_headers(collector["key_id"], key, "tenant_default", evidence))
    assert event.status_code == 202, event.text
    with closing(_db(database_path)) as connection:
        alert_id = connection.execute("SELECT alert_id FROM detection_alerts").fetchone()[0]
        connection.execute(
            "INSERT INTO role_permissions(role_id,permission_code) VALUES('role_default_read_only','cases:read')"
        )
        connection.commit()

    draft = client.post(f"{root}/cases", headers=author, json={"title": "Synthetic alert review"}).json()
    case = f"{root}/cases/{draft['case_id']}"
    link = client.request("PUT", f"{case}/alerts/{alert_id}", headers=author,
                          json={"reason": "Alert initiated review"})
    assert link.status_code == 200, link.text
    for revision, status in enumerate(("open", "closed"), start=1):
        transition = client.post(f"{case}/transitions", headers=author,
                                 json={"status": status, "revision": revision, "reason": "Analyst review"})
        assert transition.status_code == 200, transition.text

    proposal = {"recommendation": "Review the synthetic account's session policy"}
    assert client.post(f"{case}/recommendations", headers=reviewer, json=proposal).status_code == 403
    created = client.post(f"{case}/recommendations", headers=author, json=proposal)
    assert created.status_code == 201, created.text
    recommendation = created.json()
    assert recommendation["approval"] is None
    url = f"{case}/recommendations/{recommendation['recommendation_id']}"
    approval_url = f"{url}/approval"
    approval = {"reason": "Reviewed the linked alert and analyst disposition"}
    assert client.post(approval_url, headers=author, json=approval).status_code == 403
    assert client.post(approval_url, headers=reviewer, json=approval).status_code == 403
    assert client.post(approval_url.replace("/tenant_default/", "/tenant_b/"),
                       headers=peer, json=approval).status_code == 404
    assert client.get(url.replace(draft["case_id"], "cas_missing"), headers=author).status_code == 404
    with closing(_db(database_path)) as connection:
        connection.execute(
            "INSERT INTO role_permissions(role_id,permission_code) VALUES('role_default_read_only','response:approve')"
        )
        connection.commit()

    review_case, = client.get(f"{root}/cases", headers=reviewer).json()
    assert review_case["case_id"] == draft["case_id"] and review_case["status"] == "closed"
    assert client.get(f"{root}/cases?offset=1", headers=reviewer).json() == []
    listing = f"{case}/recommendations"
    assert client.get(listing, headers=reviewer).json() == [recommendation]
    assert client.get(f"{listing}?offset=1", headers=reviewer).json() == []
    assert client.get(listing.replace("/tenant_default/", "/tenant_b/"), headers=peer).status_code == 404

    def fail_audit(*args, **kwargs):
        raise sqlite3.IntegrityError("controlled approval audit failure")

    with monkeypatch.context() as patch:
        patch.setattr(service, "append_event_audit", fail_audit)
        assert client.post(approval_url, headers=reviewer, json=approval).status_code == 503

    def submit(_):
        return client.post(approval_url, headers=reviewer, json=approval)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, range(2)))
    assert sorted(result.status_code for result in results) == [201, 409]
    accepted = next(result.json() for result in results if result.status_code == 201)
    assert accepted["approved_by"] == "user_ro"
    assert client.get(url, headers=reviewer).json() == {**recommendation, "approval": accepted}
    assert client.get(listing, headers=reviewer).json() == [{**recommendation, "approval": accepted}]
    with closing(_db(database_path)) as connection:
        actions = connection.execute(
            """SELECT action, actor_id FROM audit_events WHERE resource_id=?
               AND action IN ('response.recommended','response.approved')""",
            (recommendation["recommendation_id"],),
        ).fetchall()
        assert {tuple(row) for row in actions} == {
            ("response.recommended", "user_a"), ("response.approved", "user_ro"),
        }
        assert len(actions) == 2
