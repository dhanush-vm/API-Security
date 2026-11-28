from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path as RoutePath
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, StringConstraints


FIXTURE_VERSION = "tickets-v1"
MAX_TICKET_ID = 2**63 - 1
TicketId = Annotated[int, RoutePath(gt=0, le=MAX_TICKET_ID)]
SESSION_TOKENS = {"alice": secrets.token_urlsafe(32), "bob": secrets.token_urlsafe(32)}
TICKETS = [(1, "alice", "Printer setup"), (2, "bob", "Account setup")]
bearer = HTTPBearer(auto_error=False)


class TicketEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]


class Ticket(BaseModel):
    id: int
    title: str


def can_access_ticket(principal: str, owner: str) -> bool:
    return principal == owner


def initialize_fixture(db_path: Path) -> None:
    with closing(sqlite3.connect(db_path)) as db, db:
        db.execute("CREATE TABLE tickets (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL)")
        db.executemany("INSERT INTO tickets VALUES (?, ?, ?)", TICKETS)


def authenticated_user(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> str:
    if credentials and credentials.credentials.isascii():
        for name, token in SESSION_TOKENS.items():
            if secrets.compare_digest(credentials.credentials, token):
                return name
    raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})


def create_app(db_path: Path) -> FastAPI:
    app = FastAPI(title="BrainReef Support Tickets", version="0.1.0")

    def owned_ticket(db: sqlite3.Connection, ticket_id: int, principal: str) -> tuple[str, str]:
        ticket = db.execute("SELECT owner, title FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
        if ticket is None or not can_access_ticket(principal, ticket[0]):
            raise HTTPException(404, "Ticket unavailable")
        return ticket

    @app.get("/tickets/{ticket_id}", response_model=Ticket)
    def read_ticket(
        ticket_id: TicketId,
        principal: Annotated[str, Depends(authenticated_user)],
    ) -> Ticket:
        with closing(sqlite3.connect(db_path)) as db:
            _, title = owned_ticket(db, ticket_id, principal)
            return Ticket(id=ticket_id, title=title)

    @app.patch("/tickets/{ticket_id}", response_model=Ticket)
    def edit_ticket(
        ticket_id: TicketId,
        principal: Annotated[str, Depends(authenticated_user)],
        edit: TicketEdit,
    ) -> Ticket:
        with closing(sqlite3.connect(db_path, isolation_level=None)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            owned_ticket(db, ticket_id, principal)
            db.execute("UPDATE tickets SET title = ? WHERE id = ?", (edit.title, ticket_id))
            return Ticket(id=ticket_id, title=edit.title)

    return app
