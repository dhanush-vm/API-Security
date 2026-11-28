# BrainReef SECURITY-02

Run a fixed security regression suite on a synthetic support-ticket API. The CLI exercises the FastAPI application in process, stores results in SQLite, and renders Markdown reports and run comparisons. The `support-tickets` profile begins each check with a fresh fixture.

## Run locally

Install Python 3.14 and make its `python.exe` available on your PATH, or use the full path to your Python 3.14 executable for the first command.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -X utf8 -m security02 run --profile support-tickets --revision initial
.\.venv\Scripts\python.exe -X utf8 -m security02 run --revision repeat
.\.venv\Scripts\python.exe -X utf8 -m security02 report 1
.\.venv\Scripts\python.exe -X utf8 -m security02 compare 1 2
.\.venv\Scripts\python.exe -X utf8 -m security02 openapi > openapi.json
```

Use the run IDs printed by the CLI. The default database is `reports/runs.sqlite3`. Pass `--db PATH` before the subcommand to use a separate database. The `run` command exits with 0 when every check passes, 1 when a check fails, and 2 when execution is inconclusive. The comparison of two untouched runs should show passing checks.

Each run records the current Git commit and working-tree state when available. A commit identifies a saved snapshot. A clean working tree matches that snapshot, while a dirty working tree has local changes or untracked files. For mentor evidence, run from a clean checkout so the commit identifies the code under test. `--revision` is an optional human-readable run label. Reports show Git provenance as unavailable outside a checkout or when Git is missing, and as not recorded for runs saved before this feature.

## Open the browser dashboard

From the project folder, start the dashboard and keep the PowerShell window open.

```powershell
.\.venv\Scripts\python.exe -m uvicorn security02.dashboard:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser. Submit a title in **Try ticket API** to see the original value, the API response, and the read-back in **Ticket results**. The latest manual result stays available in the same browser tab. **Run checks** saves to the same SQLite history as the CLI. The dashboard also opens the saved Phase 3 comparison and Phase 4 passive review when those evidence files are present. Press **Ctrl+C** in PowerShell to stop a server you launched in PowerShell.

## Run in Docker

```powershell
docker build -t brainreef-security02 .
docker volume create security02-reports
docker run --rm --network none --mount source=security02-reports,target=/app/reports brainreef-security02 run --revision initial
docker run --rm --network none --mount source=security02-reports,target=/app/reports brainreef-security02 report 1
```

## Glossary

| Term | Meaning |
| --- | --- |
| Principal | The identity whose permission is being evaluated. |
| Owned resource | A record whose access depends on the relationship between the principal and the record. |
| Check | A named assertion about expected security behavior. |
| Finding | A check failure that identifies the rule violated and records evidence for review. |
| Verification run | A repeat of the checks after a change to determine whether a finding is resolved. |

## Ticket access rules

- A ticket request with missing or invalid credentials receives `401 Authentication required`.
- An authenticated ticket owner can read their ticket with `GET` and update its title with `PATCH`.
- Both routes use the same ownership policy. When the ticket is missing or the policy denies access, the route returns `404 Ticket unavailable`.
- An update must pass the ownership policy before the database writes the title. A denied update leaves the stored title intact.

The Phase 1 pytest cases send ordinary owner requests to the in-process app. For each route, one test observes the real policy decision and another makes the policy return deny for that test only. This checks that the route supplies the authenticated identity and stored owner, follows the policy decision, and preserves the database on denial. Run just these cases with `.venv\Scripts\python.exe -m pytest -v -k ticket_route_enforces_policy`.

## Mentor review

The [mentor demo guide](MENTOR_DEMO.md) walks through the submission evidence and the demo commands.

The ownership check evaluates the same policy function that the ticket routes call. The positive controls cover the owner policy decision and a valid update that persists. Preserve the suite and fixture versions across revisions. The comparison marks an ownership finding resolved only when both owner controls pass in both runs. The comparison test uses synthetic results to exercise the failure-to-pass transition. A mentor evidence package requires actual baseline and fixed runs.

Reports store status codes, policy decisions, and fixture observations. Each CLI invocation generates fresh in-process credentials.

## Passive review with OWASP ZAP

Export the lab's OpenAPI response and one ordinary ticket-owner read to a HAR file (HTTP Archive). Both calls run inside the synthetic FastAPI app. The archive omits the bearer token and cookies.

```powershell
.\.venv\Scripts\python.exe -X utf8 -m security02 capture-passive
```

In a fresh ZAP session, select **Import → Import HAR** and open `reports/phase4/lab.har`. Leave **Send Requests** unchecked. After the passive queue finishes, use **Report → Generate Report** with the Traditional JSON template. For headless ZAP, set `SECURITY02_PHASE4_DIR` to the absolute path of `reports/phase4` and launch ZAP with `-cmd -silent -autorun zap/passive.yaml`. The plan imports `lab.har` and writes `zap-passive.json` in that directory.

Record the rule ID, affected response, and a short reason for each disposition. Use **confirmed** when the response shows a real gap for an applicable rule, **false positive** when the reported condition does not hold, and **needs evidence** when the capture is insufficient to decide. Keep these observations alongside the regression evidence in the mentor submission. [ZAP HAR import documentation](https://www.zaproxy.org/docs/desktop/addons/import-export/)
