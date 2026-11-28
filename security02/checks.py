from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from .lab import SESSION_TOKENS, can_access_ticket, create_app, initialize_fixture


SUITE_VERSION = "security02-v1"
LOCAL_PROFILE = "support-tickets"


@dataclass(frozen=True)
class Check:
    id: str
    name: str
    severity: str
    severity_reason: str
    remediation: str
    expected: str
    observe: Callable[[TestClient], str]


@dataclass(frozen=True)
class Result:
    check_id: str
    name: str
    severity: str
    severity_reason: str
    remediation: str
    expected: str
    observed: str
    status: str


def owner_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {SESSION_TOKENS['alice']}"}


def owner_update(client: TestClient) -> str:
    response = client.patch("/tickets/1", headers=owner_headers(), json={"title": "Updated title"})
    if response.status_code != 200:
        return f"HTTP {response.status_code}"
    readback = client.get("/tickets/1", headers=owner_headers())
    if readback.status_code == 200 and readback.json() == {"id": 1, "title": "Updated title"}:
        return "Updated title persists"
    return f"Update could not be verified (read HTTP {readback.status_code})"


CHECKS = (
    Check("AUTH-01", "Protected reads require authentication", "high",
          "Missing authentication risks disclosure of protected ticket data.",
          "Require the authentication dependency on the ticket read route.", "HTTP 401",
          lambda client: f"HTTP {client.get('/tickets/1').status_code}"),
    Check("OWN-01", "Ownership policy permits the owner", "high",
          "Incorrect denial breaks legitimate ticket access.",
          "Evaluate the authenticated principal against the stored owner of the ticket.", "Permit",
          lambda _: "Permit" if can_access_ticket("alice", "alice") else "Deny"),
    Check("OWN-02", "Ownership policy denies outside the owner boundary", "high",
          "An incorrect permission decision can expose private ticket data.",
          "Enforce the ownership policy for every action on a ticket.", "Deny",
          lambda _: "Permit" if can_access_ticket("alice", "bob") else "Deny"),
    Check("CTRL-01", "Authorized owner update persists", "medium",
          "Broken owner updates prevent users from managing their own tickets.",
          "Preserve valid owner access and verify that the update commits.", "Updated title persists",
          owner_update),
    Check("INPUT-01", "Whitespace-only titles are rejected", "medium",
          "Blank titles undermine ticket data quality.",
          "Trim whitespace and reject empty titles using the request schema.", "HTTP 422",
          lambda client: f"HTTP {client.patch('/tickets/1', headers=owner_headers(), json={'title': '  '}).status_code}"),
)


def run_check(check: Check) -> Result:
    try:
        with TemporaryDirectory() as folder:
            db_path = Path(folder) / "tickets.sqlite3"
            initialize_fixture(db_path)
            with TestClient(create_app(db_path)) as client:
                observed = check.observe(client)
        status = "pass" if observed == check.expected else "fail"
    except Exception as error:
        observed = f"Execution error ({type(error).__name__})"
        status = "error"
    return Result(check.id, check.name, check.severity, check.severity_reason,
                  check.remediation, check.expected, observed, status)
