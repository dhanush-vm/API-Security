from contextlib import closing
from dataclasses import asdict
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from security02 import lab
from security02.__main__ import git_provenance, main, render_comparison, render_report
from security02.checks import CHECKS, LOCAL_PROFILE, SUITE_VERSION, owner_headers, run_check
from security02.dashboard import create_dashboard
from security02.lab import MAX_TICKET_ID, create_app, initialize_fixture
from security02.passive import LAB_ORIGIN, capture_passive_traffic


@pytest.fixture
def scratch_dir(request):
    with TemporaryDirectory(prefix=".pytest-work-", dir=request.config.rootpath) as folder:
        yield Path(folder)


@pytest.fixture
def ticket_db(scratch_dir):
    db_path = scratch_dir / "tickets.sqlite3"
    initialize_fixture(db_path)
    return db_path


@pytest.mark.parametrize("check", CHECKS, ids=[check.id for check in CHECKS])
def test_local_security_contract(check):
    result = run_check(check)
    assert result.status == "pass", f"{result.expected} expected, observed {result.observed}"


def test_ticket_id_must_fit_sqlite_integer(ticket_db):
    with TestClient(create_app(ticket_db)) as client:
        response = client.get(f"/tickets/{MAX_TICKET_ID + 1}", headers=owner_headers())
    assert response.status_code == 422


@pytest.mark.parametrize("allowed", [True, False], ids=["policy-permits", "policy-denies"])
@pytest.mark.parametrize(
    ("method", "ticket_id", "owner", "original_title", "payload"),
    [
        ("GET", 1, "alice", "Printer setup", {}),
        ("PATCH", 2, "bob", "Account setup", {"title": "Updated title"}),
    ],
    ids=["read", "edit"],
)
def test_ticket_route_enforces_policy(ticket_db, method, ticket_id, owner, original_title, payload, allowed):
    path = f"/tickets/{ticket_id}"
    headers = {"Authorization": f"Bearer {lab.SESSION_TOKENS[owner]}"}

    with TestClient(create_app(ticket_db)) as client:
        with patch.object(lab, "can_access_ticket", wraps=lab.can_access_ticket) as policy:
            if not allowed:
                policy.return_value = False
            response = client.request(method, path, headers=headers, json=payload if payload else None)
            policy.assert_called_once_with(owner, owner)

        expected_title = payload.get("title", original_title) if allowed else original_title
        if allowed:
            assert response.status_code == 200
            assert response.json() == {"id": ticket_id, "title": expected_title}
        else:
            assert response.status_code == 404
            assert response.json() == {"detail": "Ticket unavailable"}

        readback = client.get(path, headers=headers)
        assert readback.status_code == 200
        assert readback.json() == {"id": ticket_id, "title": expected_title}


def test_comparison_requires_passing_owner_controls():
    results = [asdict(run_check(check)) for check in CHECKS]
    before_results = [dict(result) for result in results]
    ownership = next(result for result in before_results if result["check_id"] == "OWN-02")
    ownership["status"] = "fail"
    common = {"profile": "support-tickets", "suite": "v1", "fixture": "v1", "timestamp": "test"}
    before = dict(common, id=1, revision="baseline", results=json.dumps(before_results))
    after = dict(common, id=2, revision="fixed", results=json.dumps(results))
    assert "| OWN-02 | fail | pass | resolved |" in render_comparison(before, after)

    owner_control = next(result for result in results if result["check_id"] == "CTRL-01")
    owner_control["status"] = "error"
    after["results"] = json.dumps(results)
    report = render_comparison(before, after)
    assert "| CTRL-01 | pass | error | inconclusive |" in report
    assert "| OWN-02 | fail | pass | inconclusive (owner control did not pass) |" in report
    assert "CTRL-01 is inconclusive" in render_report(after)

    after["fixture"] = "v2"
    with pytest.raises(ValueError, match="fixture differs"):
        render_comparison(before, after)


@pytest.mark.skipif(shutil.which("git") is None, reason="Git is required for the checkout test")
def test_git_provenance_detects_changes(scratch_dir):
    def git(*args):
        return subprocess.run(
            ["git", "-C", str(scratch_dir), *args], check=True, capture_output=True, text=True,
        ).stdout.strip()

    git("init", "--template=")
    assert git_provenance(scratch_dir) == (None, "unavailable")
    tracked = scratch_dir / "README.md"
    tracked.write_text("First version\n", encoding="utf-8")
    git("add", "README.md")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-m", "First version")
    commit = git("rev-parse", "HEAD")
    assert git_provenance(scratch_dir) == (commit, "clean")
    (scratch_dir / "draft.txt").write_text("Untracked draft\n", encoding="utf-8")
    assert git_provenance(scratch_dir) == (commit, "dirty")


def test_cli_preserves_legacy_runs_and_saves_provenance(scratch_dir, monkeypatch, capsys):
    db_path = scratch_dir / "legacy.sqlite3"
    results = [asdict(run_check(check)) for check in CHECKS]
    with closing(sqlite3.connect(db_path)) as db, db:
        db.execute("""CREATE TABLE runs (
            id INTEGER PRIMARY KEY, profile TEXT, revision TEXT, suite TEXT,
            fixture TEXT, timestamp TEXT, results TEXT
        )""")
        db.execute(
            "INSERT INTO runs VALUES (1, ?, 'old', ?, ?, 'legacy-time', ?)",
            (LOCAL_PROFILE, SUITE_VERSION, lab.FIXTURE_VERSION, json.dumps(results)),
        )

    def invoke(*args):
        monkeypatch.setattr(sys, "argv", ["security02", "--db", str(db_path), *args])
        assert main() == 0
        return capsys.readouterr().out

    assert "Git provenance — not recorded" in invoke("report", "1")
    commit = "1" * 40
    monkeypatch.setattr("security02.__main__.git_provenance", lambda _: (commit, "clean"))
    new_report = invoke("run")
    assert "Run label — `unlabeled`" in new_report
    assert f"Git commit — `{commit}` · Working tree — clean" in new_report
    comparison = invoke("compare", "1", "2")
    assert "Baseline — Git provenance — not recorded" in comparison
    assert f"Verification — Git commit — `{commit}`" in comparison
    for token in lab.SESSION_TOKENS.values():
        assert token not in new_report
        assert token not in comparison
        assert token.encode() not in db_path.read_bytes()


def test_passive_capture_contains_only_synthetic_reads_and_omits_credentials(scratch_dir):
    output = scratch_dir / "traffic.har"
    capture_passive_traffic(output)
    contents = output.read_text(encoding="utf-8")
    entries = json.loads(contents)["log"]["entries"]
    assert [(entry["request"]["method"], entry["request"]["url"]) for entry in entries] == [
        ("GET", f"{LAB_ORIGIN}/openapi.json"), ("GET", f"{LAB_ORIGIN}/tickets/1"),
    ]
    assert all(entry["response"]["status"] == 200 for entry in entries)
    assert all(entry["response"]["content"]["mimeType"] == "application/json" for entry in entries)
    assert all(header["name"] == "Accept" for entry in entries for header in entry["request"]["headers"])
    assert all(token not in contents for token in lab.SESSION_TOKENS.values())


def test_dashboard_saves_runs_and_compares_them(scratch_dir):
    app_client = TestClient(create_dashboard(scratch_dir / "reports"), base_url="http://localhost")
    with app_client as client:
        home = client.get("/")
        assert home.status_code == 200
        assert home.headers["cache-control"] == "no-store"
        assert "Run checks" in home.text
        assert 'href="#ticket-results"' in home.text
        assert 'id="ticket-results"' in home.text
        script_url = re.search(r'<script src="([^"]+)" defer', home.text)[1]
        assert re.fullmatch(r"/assets/dashboard\.js\?v=[0-9a-f]{16}", script_url)
        assert "/api/ticket-trial" in client.get(script_url).text
        assert client.get("/api/runs").json() == []
        assert client.post("/api/runs").status_code == 403
        assert client.post("/api/runs", headers={
            "Host": "other.example", "X-Security02-Dashboard": "run",
        }).status_code == 400
        for expected_id in (1, 2):
            response = client.post("/api/runs", headers={"X-Security02-Dashboard": "run"})
            assert response.status_code == 201
            assert response.json()["id"] == expected_id
        assert [run["id"] for run in client.get("/api/runs").json()] == [2, 1]
        assert "SECURITY-02 run 1" in client.get("/api/report?id=1").text
        comparison = client.get("/api/compare?before=1&after=2")
        assert comparison.status_code == 200
        assert {row["change"] for row in comparison.json()["checks"]} == {"passing"}
        assert client.get("/api/compare?before=2&after=1").status_code == 422
        assert client.get("/api/passive").json() == {"available": False}


def test_dashboard_ticket_trial_reports_actual_saved_title(scratch_dir):
    with TestClient(create_dashboard(scratch_dir / "reports"), base_url="http://localhost") as client:
        body = {"title": "New laptop charger"}
        assert client.post("/api/ticket-trial", json=body).status_code == 403
        headers = {"X-Security02-Dashboard": "run"}
        accepted = client.post("/api/ticket-trial", headers=headers, json=body).json()
        assert accepted["before"]["title"] == "Printer setup"
        assert accepted["status"] == 200
        assert accepted["response"] == accepted["saved"] == {"id": 1, "title": body["title"]}
        rejected = client.post("/api/ticket-trial", headers=headers, json={"title": "   "}).json()
        assert rejected["status"] == 422
        assert rejected["saved"] == rejected["before"] == accepted["before"]
        assert client.get("/api/runs").json() == []
