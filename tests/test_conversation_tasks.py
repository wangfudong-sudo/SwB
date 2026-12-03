from contextlib import closing

from conftest import STATIC_KEY, Clock, base_config, call, error_text, payload
from switchboard.auth import Principal
from switchboard.inbox import Inbox
from switchboard.store import Store


def test_task_lifecycle_visibility_and_recent_list(make):
    clock = Clock()
    _, client = make(config=base_config(version=2, blocks={"mcp": {}}), clock=clock)

    def pair(agent):
        issued = payload(call(client, STATIC_KEY, "connect_code", {"agent": agent}))
        response = client.post("/connect", json={"code": issued["code"]})
        response.raise_for_status()
        return response.json()["key"]

    worker = pair("worker")
    other = pair("other")

    def send(agent):
        return payload(call(client, STATIC_KEY, "send", {"to": f"agent:{agent}", "task": "Test work"}))["handle"]

    first, second = send("worker"), send("other")
    args = {"conversation": first}
    initial = payload(call(client, STATIC_KEY, "task_get", args))["task"]
    assert initial["handle"] == first
    assert initial["id"].startswith("task_")
    assert initial["agent"] == "worker"
    assert initial["state"] == "queued"
    assert initial["progress"] is None
    assert "Conversation not found" in error_text(call(client, other, "task_get", args))
    assert "no conversation assigned" in error_text(call(client, other, "task_claim", args))
    assert "no conversation assigned" in error_text(call(client, STATIC_KEY, "task_claim", args))
    assert "queued" in error_text(call(client, worker, "task_update", {**args, "action": "done"}))

    clock.t += 1
    assert payload(call(client, worker, "task_claim", args))["task"]["state"] == "working"
    assert "working" in error_text(call(client, worker, "task_claim", args))
    assert "short note" in error_text(call(client, worker, "task_update", {**args, "action": "progress"}))
    update = {**args, "action": "progress", "progress": "Started implementation"}
    assert payload(call(client, worker, "task_update", update))["task"]["progress"] == "Started implementation"
    blocked = {**args, "action": "blocked", "progress": "Waiting for input"}
    assert payload(call(client, worker, "task_update", blocked))["task"]["state"] == "blocked"
    assert payload(call(client, worker, "task_claim", args))["task"]["state"] == "working"

    clock.t += 1
    done = payload(call(client, worker, "task_update", {**args, "action": "done"}))["task"]
    assert done["state"] == "done"
    assert done["id"] == initial["id"]
    assert done["created_at"] == initial["created_at"]
    assert done["updated_at"] > initial["updated_at"]
    assert done["progress"] == "Waiting for input"
    assert "done" in error_text(call(client, worker, "task_update", {**args, "action": "failed"}))
    assert payload(call(client, worker, "status", args))["status"] == "delivered"
    unread = payload(call(client, worker, "inbox", {**args, "peek": True}))["items"]
    assert [row["handle"] for row in unread] == [first]

    recent = payload(call(client, STATIC_KEY, "task_list"))["tasks"]
    assert [row["handle"] for row in recent] == [first, second]
    assert payload(call(client, STATIC_KEY, "task_list", {"limit": 1}))["tasks"] == [done]
    assert payload(call(client, worker, "task_list"))["tasks"] == [done]
    assert [row["handle"] for row in payload(call(client, other, "task_list"))["tasks"]] == [second]

    payload(call(client, STATIC_KEY, "cancel", args))
    assert payload(call(client, STATIC_KEY, "task_get", args))["task"] == done


def test_task_claim_checks_global_read_cursor_and_preserves_cancelled_terminal(make):
    _, client = make(config=base_config(version=2, blocks={"mcp": {}}))
    issued = payload(call(client, STATIC_KEY, "connect_code", {"agent": "worker"}))
    worker = client.post("/connect", json={"code": issued["code"]}).json()["key"]
    sent = payload(call(client, STATIC_KEY, "send", {"to": "agent:worker", "task": "Test work"}))
    args = {"conversation": sent["handle"]}
    item = payload(call(client, worker, "inbox", {"peek": True}))["items"][0]
    call(client, worker, "inbox_ack", {"cursor": item["cursor"]})
    assert payload(call(client, worker, "task_claim", {**args, "message_id": item["message_id"]})) == {"claim": "already_read"}

    payload(call(client, STATIC_KEY, "cancel", args))
    assert payload(call(client, worker, "task_claim", {**args, "message_id": item["message_id"]})) == {"claim": "cancelled"}
    assert "cancelled" in error_text(call(client, worker, "task_claim", args))
    assert payload(call(client, STATIC_KEY, "task_get", args))["task"]["state"] == "cancelled"


def test_upgrade_reconstructs_only_pending_dispatches(tmp_path):
    worker = Principal("worker", "test-worker", "connect")
    with closing(Store(tmp_path / "state.sqlite", clock=Clock())) as store:
        for handle, status in (("h_read", "delivered"), ("h_cancelled", "cancelled"),
                               ("h_answered", "answered"), ("h_pending", "delivered")):
            store.x("""INSERT INTO handles(handle, owner, destination, ref, status, created_at, open)
                VALUES (?, 'worker', 'mailbox', 'sender', ?, ?, 0)""", (handle, status, store.clock()))
            store.x("""INSERT INTO inbox(owner, handle, destination, kind, data, at)
                VALUES ('worker', ?, 'mailbox', 'message', '{}', ?)""", (handle, store.clock()))
        store.x("INSERT INTO inbox_cursors(owner, handle, cursor) VALUES ('worker', '*', 1)")

        inbox = Inbox(store)
        tasks = inbox.tasks.visible(worker)
        assert [(task["handle"], task["state"]) for task in tasks] == [("h_pending", "queued")]
        assert inbox.head() == 4
        assert inbox.read(owner="worker", advance=False)["items"][0]["handle"] == "h_cancelled"
        assert Inbox(store).tasks.visible(worker) == tasks
