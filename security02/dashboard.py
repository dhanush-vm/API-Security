from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from typing import Annotated, Literal

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .__main__ import comparison_rows, connect, load_run, render_report, save_run, source_details
from .checks import owner_headers
from .lab import create_app, initialize_fixture


ASSETS = Path(__file__).with_name("web")
RunId = Annotated[int, Query(gt=0, le=2**63 - 1)]


class TicketTrial(BaseModel):
    title: str


def run_data(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["results"] = json.loads(data["results"])
    data["source"] = source_details(row)
    return data


def create_dashboard(reports: Path) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    app.mount("/assets", StaticFiles(directory=ASSETS), name="assets")
    history_db = reports / "runs.sqlite3"
    demo_db = reports / "phase3" / "runs.sqlite3"
    asset_version = sha256(
        (ASSETS / "dashboard.css").read_bytes() + (ASSETS / "dashboard.js").read_bytes()
    ).hexdigest()[:16]
    page = (ASSETS / "index.html").read_text(encoding="utf-8").replace("__ASSET_VERSION__", asset_version)

    @app.get("/", response_class=HTMLResponse)
    def home():
        return HTMLResponse(page, headers={"Cache-Control": "no-store"})

    @app.get("/api/runs")
    def history():
        if not history_db.is_file():
            return []
        with closing(connect(history_db, writable=False)) as db:
            return [run_data(row) for row in db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 50")]

    @app.post("/api/runs", status_code=201)
    def start_run(x_security02_dashboard: Annotated[str | None, Header()] = None):
        if x_security02_dashboard != "run":
            raise HTTPException(403, "Use the Run checks button on the local dashboard.")
        return run_data(save_run(history_db, "dashboard"))

    @app.post("/api/ticket-trial")
    def try_ticket(trial: TicketTrial, x_security02_dashboard: Annotated[str | None, Header()] = None):
        if x_security02_dashboard != "run":
            raise HTTPException(403, "Use the manual ticket form on the local dashboard.")
        with TemporaryDirectory() as folder:
            db_path = Path(folder) / "tickets.sqlite3"
            initialize_fixture(db_path)
            with TestClient(create_app(db_path)) as client:
                headers = owner_headers()
                path = "/tickets/1"
                before = client.get(path, headers=headers)
                edit = client.patch(path, headers=headers, json={"title": trial.title})
                after = client.get(path, headers=headers)
                return {
                    "before": before.json(),
                    "status": edit.status_code,
                    "response": edit.json(),
                    "saved": after.json(),
                }

    @app.get("/api/compare")
    def compare(before: RunId, after: RunId, source: Literal["saved", "demo"] = "saved"):
        path = demo_db if source == "demo" else history_db
        if not path.is_file():
            raise HTTPException(404, "The requested run history is unavailable.")
        with closing(connect(path, writable=False)) as db:
            try:
                first = load_run(db, before)
                second = load_run(db, after)
            except ValueError as error:
                raise HTTPException(404, str(error)) from error
        try:
            return {"before": run_data(first), "after": run_data(second), "checks": comparison_rows(first, second)}
        except ValueError as error:
            raise HTTPException(422, str(error)) from error

    @app.get("/api/report", response_class=PlainTextResponse)
    def report(id: RunId):
        if not history_db.is_file():
            raise HTTPException(404, "No runs have been saved.")
        with closing(connect(history_db, writable=False)) as db:
            try:
                return render_report(load_run(db, id))
            except ValueError as error:
                raise HTTPException(404, str(error)) from error

    @app.get("/api/passive")
    def passive():
        review = reports / "phase4" / "review.md"
        if not review.is_file():
            return {"available": False}
        return {"available": True, "review": review.read_text(encoding="utf-8")}

    @app.get("/api/passive/report", response_class=PlainTextResponse)
    def passive_report():
        path = reports / "phase4" / "zap-passive.json"
        if not path.is_file():
            raise HTTPException(404, "The raw ZAP report is unavailable.")
        return FileResponse(path, media_type="application/json", filename="zap-passive.json")

    return app


app = create_dashboard(Path.cwd() / "reports")
