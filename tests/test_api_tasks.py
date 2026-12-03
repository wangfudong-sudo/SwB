from conftest import OWNER, STATIC_KEY, Clock, base_config, call, payload


def test_owner_tasks_match_mcp_and_filter_before_limiting(make):
    clock = Clock()
    core, client = make(base_config(version=2, blocks={"mcp": {}}), clock=clock)
    keys = {}
    for agent in ("worker", "reviewer"):
        pairing = payload(call(client, STATIC_KEY, "connect_code", {"agent": agent}))
        keys[agent] = client.post("/connect", json={"code": pairing["code"]}).json()["key"]

    def dispatch(agent, title):
        clock.t += 1
        return payload(call(client, STATIC_KEY, "send", {"to": f"agent:{agent}", "task": title, "title": title}))["handle"]

    def board(**params):
        response = client.get("/api/tasks", headers=OWNER, params=params)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        return response.json()["tasks"]

    done = dispatch("worker", "Finish the review")
    queued = dispatch("reviewer", "Check the new release")
    cancelled = dispatch("worker", "Review the older release")
    archived = dispatch("worker", "An archived conversation")
    core.store.x("UPDATE handles SET meta = json_set(meta, '$.owner_archived', 1) WHERE handle = ?", (archived,))

    clock.t += 1
    payload(call(client, STATIC_KEY, "cancel", {"conversation": cancelled}))
    clock.t += 1
    payload(call(client, keys["worker"], "task_claim", {"conversation": done}))
    payload(call(client, keys["worker"], "task_update", {
        "conversation": done, "action": "done", "progress": "Review complete",
    }))

    rows = board()
    assert [row["handle"] for row in rows] == [done, cancelled, queued]
    assert rows == payload(call(client, STATIC_KEY, "task_list"))["tasks"]
    assert set(rows[0]) == {"id", "handle", "agent", "state", "progress", "created_at", "updated_at"}
    assert rows[0]["progress"] == "Review complete"
    assert rows[0]["created_at"] < rows[0]["updated_at"]
    assert board(limit=1) == rows[:1]
    assert board(state="queued", limit=1) == [rows[2]]
    assert board(state="cancelled", limit=50) == [rows[1]]
    assert board(state="working") == []
    assert not core.store.q("SELECT 1 FROM inbox_cursors")

    for params, error in (({"state": "unknown"}, "invalid state"), ({"limit": 0}, "invalid limit"),
                          ({"limit": 51}, "invalid limit")):
        response = client.get("/api/tasks", headers=OWNER, params=params)
        assert response.status_code == 400
        assert response.json() == {"error": error}
