import argparse
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from .checks import CHECKS, LOCAL_PROFILE, SUITE_VERSION, run_check
from .lab import FIXTURE_VERSION, create_app
from .passive import capture_passive_traffic


def git_provenance(project_dir: Path) -> tuple[str | None, str]:
    def git(*args: str) -> str | None:
        try:
            completed = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(project_dir), *args],
                capture_output=True, timeout=5, check=True,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return completed.stdout.decode("utf-8", errors="replace").strip()

    commit = git("rev-parse", "--verify", "HEAD")
    if commit is None or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
        return None, "unavailable"
    changes = git("status", "--porcelain=v1", "--untracked-files=normal")
    if changes is None:
        return commit, "unavailable"
    return commit, "dirty" if changes else "clean"


def connect(path: Path, *, writable: bool) -> sqlite3.Connection:
    if not writable:
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        db.row_factory = sqlite3.Row
        return db

    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY,
                    profile TEXT NOT NULL,
                    revision TEXT NOT NULL,
                    suite TEXT NOT NULL,
                    fixture TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    results TEXT NOT NULL,
                    git_commit TEXT,
                    git_state TEXT
                )"""
            )
            columns = {row[1] for row in db.execute("PRAGMA table_info(runs)")}
            if "git_commit" not in columns:
                db.execute("ALTER TABLE runs ADD COLUMN git_commit TEXT")
            if "git_state" not in columns:
                db.execute("ALTER TABLE runs ADD COLUMN git_state TEXT")
    except sqlite3.Error:
        db.close()
        raise
    db.row_factory = sqlite3.Row
    return db


def load_run(db: sqlite3.Connection, run_id: int) -> sqlite3.Row:
    row = db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if row is None:
        raise ValueError(f"Run {run_id} was not found.")
    return row


def source_details(run: sqlite3.Row) -> str:
    fields = dict(run)
    commit = fields.get("git_commit")
    state = fields.get("git_state") or "not recorded"
    return f"Git commit — `{commit}` · Working tree — {state}" if commit else f"Git provenance — {state}"


def render_report(run: sqlite3.Row) -> str:
    results = json.loads(run["results"])
    lines = [
        f"# SECURITY-02 run {run['id']}", "",
        f"- Profile — {run['profile']}",
        f"- Run label — `{run['revision']}`",
        f"- {source_details(run)}",
        f"- Suite and fixture — `{run['suite']}`, `{run['fixture']}`",
        f"- Time (UTC) — {run['timestamp']}", "",
        "| Check | Outcome | Expected | Observed |",
        "| --- | --- | --- | --- |",
    ]
    for result in results:
        lines.append(f"| {result['check_id']} | {result['status']} | {result['expected']} | {result['observed']} |")
    for result in results:
        if result["status"] == "fail":
            lines.extend([
                "", f"## {result['check_id']} — {result['name']}", "",
                f"Severity — **{result['severity']}**. {result['severity_reason']}", "",
                f"Remediation — {result['remediation']}",
            ])
        elif result["status"] == "error":
            lines.extend(["", f"**{result['check_id']} is inconclusive.** Inspect the local test setup and rerun."])
    return "\n".join(lines)


def comparison_rows(before: sqlite3.Row, after: sqlite3.Row) -> list[dict[str, str]]:
    if before["id"] >= after["id"]:
        raise ValueError("Choose an earlier run as the baseline and a later run for verification.")
    for field in ("profile", "suite", "fixture"):
        if before[field] != after[field]:
            raise ValueError(f"Runs are incompatible because their {field} differs.")
    previous = {result["check_id"]: result for result in json.loads(before["results"])}
    current = {result["check_id"]: result for result in json.loads(after["results"])}
    if previous.keys() != current.keys() or any(
        previous[key]["expected"] != current[key]["expected"] for key in previous
    ):
        raise ValueError("Runs are incompatible because their check definitions differ.")

    transitions = {
        ("pass", "pass"): "passing",
        ("pass", "fail"): "new finding",
        ("fail", "pass"): "resolved",
        ("fail", "fail"): "persistent finding",
    }
    rows = []
    for key in sorted(previous):
        old, new = previous[key]["status"], current[key]["status"]
        change = transitions.get((old, new), "inconclusive")
        if key == "OWN-02" and change == "resolved":
            controls_pass = all(
                results[control]["status"] == "pass"
                for results in (previous, current)
                for control in ("OWN-01", "CTRL-01")
            )
            if not controls_pass:
                change = "inconclusive (owner control did not pass)"
        rows.append({"check_id": key, "before": old, "after": new, "change": change})
    return rows


def render_comparison(before: sqlite3.Row, after: sqlite3.Row) -> str:
    rows = comparison_rows(before, after)
    lines = [
        "# SECURITY-02 run comparison", "",
        f"Run {before['id']} (`{before['revision']}`) to run {after['id']} (`{after['revision']}`)", "",
        f"- Baseline — {source_details(before)}",
        f"- Verification — {source_details(after)}",
        f"- Profile and versions — `{before['profile']}`, `{before['suite']}`, `{before['fixture']}`", "",
        "| Check | Before | After | Change |",
        "| --- | --- | --- | --- |",
    ]
    for row in rows:
        lines.append(f"| {row['check_id']} | {row['before']} | {row['after']} | {row['change']} |")
    return "\n".join(lines)


def save_run(path: Path, revision: str, profile: str = LOCAL_PROFILE) -> sqlite3.Row:
    commit, state = git_provenance(Path(__file__).resolve().parent.parent)
    results = [asdict(run_check(check)) for check in CHECKS]
    with closing(connect(path, writable=True)) as db:
        with db:
            cursor = db.execute(
                """INSERT INTO runs (profile, revision, suite, fixture, timestamp, results, git_commit, git_state)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (profile, revision, SUITE_VERSION, FIXTURE_VERSION,
                 datetime.now(timezone.utc).isoformat(), json.dumps(results), commit, state),
            )
        return load_run(db, cursor.lastrowid)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run and compare local API security regression checks.")
    parser.add_argument("--db", type=Path, default=Path("reports/runs.sqlite3"))
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Run the built-in in-process fixture suite.")
    run.add_argument("--profile", choices=[LOCAL_PROFILE], default=LOCAL_PROFILE)
    run.add_argument("--revision", default="unlabeled", help="Optional label for this run.")
    commands.add_parser("report", help="Render one run as Markdown.").add_argument("id", type=int)
    compare = commands.add_parser("compare", help="Render before and after results as Markdown.")
    compare.add_argument("before", type=int)
    compare.add_argument("after", type=int)
    commands.add_parser("openapi", help="Write the local lab API contract as JSON.")
    capture = commands.add_parser("capture-passive", help="Save synthetic lab traffic for offline passive review.")
    capture.add_argument("--output", type=Path, default=Path("reports/phase4/lab.har"))
    args = parser.parse_args()
    if args.command == "openapi":
        print(json.dumps(create_app(Path(":memory:")).openapi(), indent=2))
        return 0
    if args.command == "run" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", args.revision):
        parser.error("--revision must contain 1–80 letters, digits, dots, underscores, or hyphens.")

    try:
        if args.command == "capture-passive":
            capture_passive_traffic(args.output)
            print(f"Saved the lab traffic archive to {args.output}.")
            return 0
        if args.command == "run":
            saved = save_run(args.db, args.revision, args.profile)
            print(render_report(saved))
            statuses = {result["status"] for result in json.loads(saved["results"])}
            return 2 if "error" in statuses else int("fail" in statuses)
        with closing(connect(args.db, writable=False)) as db:
            if args.command == "report":
                print(render_report(load_run(db, args.id)))
            else:
                print(render_comparison(load_run(db, args.before), load_run(db, args.after)))
    except (ValueError, OSError, sqlite3.Error) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
