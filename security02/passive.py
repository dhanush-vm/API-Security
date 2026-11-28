"""Export ordinary in-process lab traffic for offline passive review."""

from datetime import datetime, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from fastapi.testclient import TestClient

from .checks import owner_headers
from .lab import create_app, initialize_fixture


LAB_ORIGIN = "http://127.0.0.1:8765"
RESPONSE_HEADERS = {
    "cache-control", "content-length", "content-security-policy", "content-type",
    "expires", "pragma", "referrer-policy", "x-content-type-options", "x-frame-options",
}


def capture_passive_traffic(output: Path) -> None:
    entries = []
    with TemporaryDirectory() as folder:
        db_path = Path(folder) / "tickets.sqlite3"
        initialize_fixture(db_path)
        with TestClient(create_app(db_path), base_url=LAB_ORIGIN) as client:
            for path, auth in (("/openapi.json", {}), ("/tickets/1", owner_headers())):
                started = datetime.now(timezone.utc).isoformat()
                start = perf_counter()
                response = client.get(path, headers={**auth, "Accept": "application/json"})
                response.raise_for_status()
                duration_ms = round((perf_counter() - start) * 1000, 3)
                entries.append({
                    "startedDateTime": started,
                    "time": duration_ms,
                    "request": {
                        "method": "GET", "url": f"{LAB_ORIGIN}{path}", "httpVersion": "HTTP/1.1",
                        "cookies": [], "queryString": [], "headersSize": -1, "bodySize": 0,
                        "headers": [{"name": "Accept", "value": "application/json"}],
                    },
                    "response": {
                        "status": response.status_code, "statusText": response.reason_phrase,
                        "httpVersion": "HTTP/1.1", "cookies": [], "redirectURL": "",
                        "headers": [
                            {"name": name, "value": value}
                            for name, value in response.headers.multi_items()
                            if name in RESPONSE_HEADERS
                        ],
                        "content": {
                            "size": len(response.content), "mimeType": response.headers["content-type"],
                            "text": response.text,
                        },
                        "headersSize": -1, "bodySize": len(response.content),
                    },
                    "cache": {},
                    "timings": {"send": 0, "wait": duration_ms, "receive": 0},
                })
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"log": {
        "version": "1.2", "creator": {"name": "BrainReef SECURITY-02", "version": "1"},
        "entries": entries,
    }}, indent=2) + "\n", encoding="utf-8")
