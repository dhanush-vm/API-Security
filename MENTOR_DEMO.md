# BrainReef SECURITY-02 mentor demo

The application runs from PowerShell. It creates a synthetic support-ticket database in process, runs five named security checks, and saves the results in SQLite.

## Prepare the project

Extract the submission ZIP, then open PowerShell in the extracted `BrainReef-SECURITY-02` folder. Use Python 3.14. Run `python --version` to check your version, or use the full path to your Python 3.14 executable in the first command.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Demo sequence

1. Run the full tests and the local application.

   ```powershell
   .\.venv\Scripts\python.exe -m pytest -q
   .\.venv\Scripts\python.exe -X utf8 -m security02 run --revision mentor-demo
   ```

   Point out the authentication, ownership, owner update, and input validation results. The run prints its ID and saves a report in `reports/runs.sqlite3`.

2. Open the archived remediation comparison.

   ```powershell
   .\.venv\Scripts\python.exe -X utf8 -m security02 --db reports/phase3/runs.sqlite3 compare 1 2
   ```

   `OWN-01` and `CTRL-01` change from fail to pass. `OWN-02` passes in both runs. The baseline denied legitimate owners. The fix restored the owner-only rule. The same tests and sample data were used for both runs. [Remediation note](reports/phase3/remediation.md)

3. Show the passive ZAP review.

   ```powershell
   Get-Content -LiteralPath 'reports\phase4\review.md'
   ```

   Explain that ZAP examined two recorded, credential-redacted responses. It reported one low-risk missing-header alert, confirmed from the recorded ticket response. [Passive review](reports/phase4/review.md)

## Evidence and scope

| Item | Evidence |
| --- | --- |
| Clean setup and test output | [Verification log](reports/verification.txt) |
| API contract | [OpenAPI JSON](reports/openapi.json) |
| Before-and-after results | [Baseline](reports/phase3/before.md), [fixed](reports/phase3/after.md), [comparison](reports/phase3/comparison.md), [source diff](reports/phase3/fix.diff) |
| Source history | `security02-source.bundle` contains the lab baseline, fix, and submission source. If Git is available, run `git clone .\security02-source.bundle .\security02-source` to inspect it. |
| Passive evidence | [Review](reports/phase4/review.md), [raw ZAP output](reports/phase4/zap-passive.json), [recorded traffic](reports/phase4/lab.har) |

The lab baseline triggered both expected owner-access failures. The original brief describes an unauthorized-access scenario, so this score applies only to the demonstrated owner-denial baseline. Mentor acceptance of that substitution is pending. Docker instructions are included in the README. The local clean-copy verification uses Python.
