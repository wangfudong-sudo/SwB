"""Task records for direct dispatches, independent of inbox read positions."""

from __future__ import annotations

import json
import secrets
from typing import TYPE_CHECKING, Any

from .audit import iso
from .trust import neutralize

if TYPE_CHECKING:
    from .auth import Principal
    from .inbox import Inbox


TRANSITIONS = {
    "queued": {"working"},
    "working": {"progress", "blocked", "done", "failed"},
    "blocked": {"progress", "working", "done", "failed"},
    "done": set(),
    "failed": set(),
    "cancelled": set(),
}


def task_record(row: Any) -> dict[str, Any]:
    return {
        **{field: row[field] for field in ("id", "handle", "agent", "state", "progress")},
        "created_at": iso(row["created_at"]),
        "updated_at": iso(row["updated_at"]),
    }


class TaskLedger:
    def __init__(self, inbox: Inbox):
        self.inbox = inbox
        self.store = inbox.store
        self.store.tx(self._initialize)

    def _initialize(self, db: Any) -> None:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'conversation_tasks'").fetchone():
            return
        db.execute("""CREATE TABLE conversation_tasks (
            handle TEXT NOT NULL REFERENCES handles(handle),
            id TEXT NOT NULL UNIQUE,
            inbox_id INTEGER NOT NULL,
            agent TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('queued', 'working', 'blocked', 'done', 'failed', 'cancelled')),
            progress TEXT,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            PRIMARY KEY(handle, inbox_id)
        )""")
        db.execute("CREATE INDEX conversation_tasks_recent ON conversation_tasks(updated_at DESC, id DESC)")
        # Reconstruct pending dispatches from older databases while leaving mail and cursors untouched.
        rows = db.execute("""SELECT i.* FROM inbox i JOIN handles h ON h.handle = i.handle AND h.owner = i.owner
            WHERE i.kind IN ('message', 'telegram_event', 'slack_event', 'discord_event')
            AND json_extract(h.meta, '$.owner_archived') IS NOT 1
            AND h.status IS NOT 'cancelled' AND NOT (h.destination = 'mailbox' AND h.status IS 'answered')
            AND NOT EXISTS (SELECT 1 FROM inbox_cursors c WHERE c.owner = i.owner
                AND c.handle IN ('*', i.handle) AND c.cursor >= i.id)
            ORDER BY i.id""")
        for row in rows:
            self.record_dispatch(db, row, row["id"], row["kind"], json.loads(row["data"]), row["at"])

    def record_dispatch(self, db: Any, handle: Any, cursor: int, kind: str, data: dict[str, Any], at: float) -> str | None:
        agent = handle["owner"]
        sender = data.get("from")
        if not agent or data.get("in_reply_to") or (isinstance(sender, dict) and sender.get("agent") == agent):
            return None
        mailbox = kind == "message" and handle["destination"] == "mailbox"
        direct_event = (kind in {"telegram_event", "slack_event", "discord_event"}
                        and data.get("trust") == "owner" and data.get("addressed_to_us") is True
                        and data.get("target_kind") == "agent" and data.get("target") in (agent, f"agent:{agent}"))
        if mailbox or direct_event:
            task_id = "task_" + secrets.token_hex(12)
            inserted = db.execute("""INSERT INTO conversation_tasks(handle, id, inbox_id, agent, state, created_at, updated_at)
                SELECT handle, ?, ?, owner, 'queued', ?, ? FROM handles
                WHERE handle = ? AND owner = ? AND status IS NOT 'cancelled'
                ON CONFLICT(handle, inbox_id) DO NOTHING""", (task_id, cursor, at, at, handle["handle"], agent))
            if inserted.rowcount:
                return task_id
        return None

    def cancel(self, db: Any, handle: str, at: float) -> None:
        db.execute("""UPDATE conversation_tasks SET state = 'cancelled', updated_at = ?
            WHERE handle = ? AND state IN ('queued', 'working', 'blocked')""", (at, handle))

    def visible(self, principal: Principal, *, handle: str | None = None, task_id: str | None = None,
                limit: int = 20) -> list[dict[str, Any]]:
        scope, args = self.inbox.scope_filter("h.project", principal.scopes)
        where, values = [scope], list(args)
        if not principal.is_unrestricted_owner:
            where.append("(t.agent = ? OR (h.destination = 'mailbox' AND h.ref = ?))")
            values.extend((principal.source, principal.source))
        if handle is not None:
            where.append("t.handle = ?")
            values.append(handle)
        if task_id is not None:
            where.append("t.id = ?")
            values.append(task_id)
        return self._list(where, values, limit=limit, by_dispatch=handle is not None)

    def owner_recent(self, *, state: str | None, limit: int) -> list[dict[str, Any]]:
        return self._list(["t.state = ?"], [state], limit=limit) if state is not None else self._list([], [], limit=limit)

    def _list(self, where: list[str], values: list[str], *, limit: int, by_dispatch: bool = False) -> list[dict[str, Any]]:
        order = "t.inbox_id DESC" if by_dispatch else "t.updated_at DESC, t.id DESC"
        conditions = " AND ".join(["json_extract(h.meta, '$.owner_archived') IS NOT 1", *where])
        rows = self.store.q(f"SELECT t.* FROM conversation_tasks t JOIN handles h ON h.handle = t.handle "
                            f"WHERE {conditions} ORDER BY {order} LIMIT ?", (*values, limit))
        return [task_record(row) for row in rows]

    def update(self, principal: Principal, handle: str, action: str, *, progress: str | None = None,
               message_id: str | None = None, task_id: str | None = None) -> dict[str, Any]:
        scope, args = self.inbox.scope_filter("h.project", principal.scopes)

        def write(db: Any) -> dict[str, Any]:
            conversation = db.execute(f"""SELECT h.status, h.destination FROM handles h WHERE h.handle = ? AND h.owner = ?
                AND json_extract(h.meta, '$.owner_archived') IS NOT 1 AND {scope}""", (handle, principal.source, *args)).fetchone()
            if conversation is None:
                raise ValueError("no conversation assigned to this agent")
            cursor = None
            if message_id is not None:
                # Validate the specific item using the same agent cursors as an ordinary unread inbox call.
                cursor = self.inbox.message_cursor(message_id)
                item = db.execute("""SELECT NOT EXISTS (SELECT 1 FROM inbox_cursors c
                    WHERE c.owner = i.owner AND c.handle IN ('*', i.handle) AND c.cursor >= i.id) AS unread
                    FROM inbox i WHERE i.id = ? AND i.handle = ? AND i.owner = ?""",
                                  (cursor, handle, principal.source)).fetchone()
                if item is None:
                    raise ValueError("message does not belong to this conversation and agent")
                if conversation["status"] == "cancelled":
                    return {"claim": "cancelled"}
                if conversation["destination"] == "mailbox" and conversation["status"] == "answered":
                    return {"claim": "answered"}
                if not item["unread"]:
                    return {"claim": "already_read"}

            task = db.execute("""SELECT * FROM conversation_tasks WHERE handle = ? AND agent = ?
                AND (? IS NULL OR inbox_id = ?) AND (? IS NULL OR id = ?)
                ORDER BY inbox_id DESC LIMIT 1""", (handle, principal.source, cursor, cursor, task_id, task_id)).fetchone()
            if message_id is not None:
                if task is None:
                    return {"claim": "untracked"}
                if task["state"] != "queued":
                    return {"claim": "already_claimed"}

            if task is None:
                raise ValueError("no task assigned to this agent for this conversation")
            state = task["state"]
            if conversation["status"] == "cancelled" or action not in TRANSITIONS[state]:
                raise ValueError(f"cannot apply {action} to a {state} task")
            next_state = state if action == "progress" else action
            note = task["progress"] if progress is None else neutralize(progress.strip())
            changed = db.execute("""UPDATE conversation_tasks SET state = ?, progress = ?, updated_at = ?
                WHERE id = ? RETURNING *""", (next_state, note, self.store.clock(), task["id"])).fetchone()
            return {"task": task_record(changed), **({"claim": "claimed"} if message_id is not None else {})}

        return self.store.tx(write)
