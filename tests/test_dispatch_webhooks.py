import asyncio
import hmac
import json

import pytest
from aiohttp import web

from conftest import STATIC_KEY, acall, base_config, default_env, eventually, payload
from switchboard import dispatch_webhooks
from switchboard.auth import Principal
from switchboard.notice_title import NoticeTitle


@pytest.fixture
async def receiver():
    requests = []
    accept = asyncio.Event()
    accept.set()
    app = web.Application()

    async def post(request):
        requests.append((request.path, dict(request.headers), await request.read()))
        await accept.wait()
        return web.Response(status=int(request.match_info["status"]))

    app.router.add_post("/{status}", post)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        yield f"http://127.0.0.1:{runner.addresses[0][1]}", requests, accept
    finally:
        accept.set()
        await runner.cleanup()


def subscription(url, **kwargs):
    return {"name": "dispatch-receiver", "url": url, "events": ["dispatch"], **kwargs}


def config(*subscriptions, enabled=True, **blocks):
    return base_config(version=2, blocks={"mcp": {}, **blocks},
                       webhooks={"enabled": enabled, "subscriptions": list(subscriptions)})


async def send(client, agent="claude", text="Check the rollout.", **kwargs):
    return payload(await acall(client, STATIC_KEY, "send", {"to": f"agent:{agent}", "task": text, **kwargs}))


async def finished(core):
    await eventually(lambda: not any(task.get_name() == "dispatch-webhook" for task in core._tasks))


async def test_dispatch_posts_signed_preview_without_waiting_for_receiver(amake, receiver):
    url, requests, accept = receiver
    secret = "example-signing-material"
    core, client = await amake(
        config(subscription(url + "/202", secret="DISPATCH_HMAC", agents=["agent:claude"])),
        {**default_env(), "DISPATCH_HMAC": secret},
    )
    text = f"先核对 {secret}。" + "验证通过。" * 140 + "正文末尾。"
    accept.clear()
    try:
        sent = await asyncio.wait_for(send(client, text=text, title="上线核对",
                                           files=[{"name": "brief.md", "text": "private file contents"}]), timeout=2)
        assert sent["delivered"]
        await eventually(lambda: len(requests) == 1)
        path, headers, body = requests[0]
        task, = core.inbox.tasks.owner_recent(state=None, limit=10)
        assert path == "/202"
        assert headers["Content-Type"] == "application/json"
        assert headers["X-SwB-Signature"] == "sha256=" + hmac.digest(secret.encode(), body, "sha256").hex()
        event = json.loads(body)
        assert event == {
            "event": "dispatch", "handle": sent["handle"], "task_id": task["id"], "agent": "claude",
            "from": "capy", "title": "上线核对", "text_preview": text.replace(secret, "[redacted]")[:499].rstrip() + "…",
            "created_at": task["created_at"],
        }
        for private in (secret, "正文末尾。", "brief.md", "private file contents"):
            assert private not in body.decode()
    finally:
        accept.set()
    await finished(core)
    assert len(requests) == 1


async def test_dispatch_filters_agents_and_skips_invalid_subscriptions(amake, receiver, caplog):
    url, requests, _ = receiver
    core, client = await amake(config(
        subscription(url + "/202", agents=["claude"]),
        subscription("https://invalid-inline-value@invalid.test/hook", name="bad-url"),
        subscription(url + "/500", name="missing-key", secret="MISSING_SIGNING_VAR"),
    ))
    assert (await send(client, agent="chatgpt"))["delivered"]
    sent = await send(client)
    await finished(core)
    (_, headers, body), = requests
    event = json.loads(body)
    assert "X-SwB-Signature" not in headers
    assert event["handle"] == sent["handle"]
    assert event["title"] is None
    assert event["text_preview"] == "Check the…"
    assert "Check the rollout." not in body.decode()
    assert "Skipping webhooks.subscriptions #2" in caplog.text
    assert "Skipping webhooks.subscriptions #3" in caplog.text
    assert "invalid-inline-value" not in caplog.text


async def test_dispatch_scrubs_credential_text_and_omits_system_notices(amake, receiver):
    url, requests, _ = receiver
    core, client = await amake(config(subscription(url + "/202")))
    await send(client, text="配对码 ABCDE-FGHJK", title="Authorization: Bearer pasted-test-value")
    adjacent_key = "swb_fixture-key"
    second = await send(client, text=f"甲{adjacent_key}乙请处理。核对内容后回信给我。", title="处理测试")
    core.delivery_notice("test-notice", "claude", NoticeTitle("test", "Test notice"),
                         "Agent notice.", "Owner notice.", wake=False)
    await finished(core)
    events = {json.loads(body)["handle"]: body for _, _, body in requests}
    second_body = events.pop(second["handle"])
    assert "[redacted]" in json.loads(second_body)["text_preview"]
    assert adjacent_key not in second_body.decode()
    body, = events.values()
    assert json.loads(body)["title"] is None
    assert json.loads(body)["text_preview"] == ""
    assert "pasted-test-value" not in body.decode()
    assert "ABCDE-FGHJK" not in body.decode()


async def test_preview_summarizes_message_inside_trust_frame(amake, receiver):
    url, requests, _ = receiver
    core, _ = await amake(config(subscription(url + "/202")))
    sender = Principal("capy", "test-client", "connect", trust="external")
    message = "Read the confidential brief."
    sent = await core.agent_send(sender, to="claude", text=message)
    await finished(core)
    (_, _, body), = requests
    event = json.loads(body)
    assert event["handle"] == sent["handle"]
    assert event["text_preview"] == "Read the confi…"
    assert event["title"] is None and message not in body.decode()
    assert "swb-untrusted" not in body.decode()


@pytest.mark.parametrize(("message", "title", "preview"), [
    ("私下确认…", None, "私下…"),
    ("……", None, ""),
    ("好", None, ""),
    ("先核对\n再回复", "提醒：先核对 再回复", "先核对…"),
    ("先核对。再回复。完。" * 50, None, "先核对。再回复。完。" * 25 + "…"),
])
async def test_dispatch_omits_short_body_from_preview_and_title(amake, receiver, message, title, preview):
    url, requests, _ = receiver
    core, client = await amake(config(subscription(url + "/202")))
    sent = await send(client, text=message, **({"title": title} if title else {}))
    await finished(core)
    (_, _, body), = requests
    event = json.loads(body)
    assert event["handle"] == sent["handle"]
    assert event["text_preview"] == preview
    assert len(preview) < len(message)
    assert event["title"] is None


async def test_dispatch_retries_three_times_and_recovers_independently(amake, receiver, monkeypatch, caplog):
    url, requests, _ = receiver
    monkeypatch.setattr(dispatch_webhooks, "DELAYS_S", (0, 0, 0, 0))
    core, client = await amake(config(subscription(url + "/500?query=hidden-value", secret="DISPATCH_HMAC")),
                               {**default_env(), "DISPATCH_HMAC": "fake-signing-material"})
    sent = await send(client, text="Check the candidate.", title="Candidate run")
    assert sent["delivered"]
    await finished(core)
    assert len(requests) == 4
    assert len({(headers["X-SwB-Signature"], body) for _, headers, body in requests}) == 1
    task, = core.inbox.tasks.owner_recent(state="queued", limit=10)
    assert task["handle"] == sent["handle"]
    assert caplog.text.count("event=dispatch host=127.0.0.1 status=500 attempts=4") == 1
    for private in ("hidden-value", "fake-signing-material", "Check the candidate", "Candidate run"):
        assert private not in caplog.text


async def test_timed_out_delivery_does_not_delay_another_subscription(amake, receiver, monkeypatch, caplog):
    url, requests, _ = receiver
    monkeypatch.setattr(dispatch_webhooks, "TIMEOUT_S", 0.15)
    monkeypatch.setattr(dispatch_webhooks, "DELAYS_S", (0, 0, 0, 0))
    core, client = await amake(config(
        subscription("https://unreachable.example.test/dispatch"),
        subscription(url + "/202", name="healthy"),
    ))
    post_json = dispatch_webhooks.post_json
    timed_out = asyncio.Event()

    async def post(session, target, body, headers):
        if target.host == "unreachable.example.test":
            await timed_out.wait()
        return await post_json(session, target, body, headers)

    monkeypatch.setattr(dispatch_webhooks, "post_json", post)
    assert (await send(client))["delivered"]
    await eventually(lambda: len(requests) == 1)
    await finished(core)
    assert "event=dispatch host=unreachable.example.test status=timeout attempts=4" in caplog.text


@pytest.mark.parametrize("mode", ["absent", "disabled", "empty"])
async def test_dispatch_webhooks_inactive_preserve_mailbox(amake, receiver, mode):
    url, requests, _ = receiver
    cfg = config(subscription(url + "/202"), enabled=False) if mode == "disabled" else config()
    if mode == "absent":
        cfg.pop("webhooks")
    core, client = await amake(cfg)
    sent = await send(client)
    item, = core.inbox.read(owner="claude", advance=False)["items"]
    task, = core.inbox.tasks.owner_recent(state="queued", limit=10)
    assert item["text"] == "Check the rollout."
    assert item["handle"] == task["handle"] == sent["handle"]
    assert sent["delivered"] and core.inbox.on_dispatch is None and not requests


async def test_webhook_follows_committed_direct_event_without_duplicating_on_rollback(amake, receiver):
    url, requests, _ = receiver
    core, _ = await amake(config(subscription(url + "/202")))
    handle = core.inbox.open_handle(owner="claude", destination="telegram", ref="original",
                                    project=None, title="Work item", meta={})
    item = {"trust": "owner", "addressed_to_us": True, "target_kind": "agent", "target": "claude",
            "from": {"user_name": "Sender", "kind": "telegram"}, "text": "Read the new brief."}

    def abort(db):
        core.inbox._add(core.inbox.handle(handle), "telegram_event", item, connection=db)
        raise RuntimeError("abort dispatch")

    with pytest.raises(RuntimeError, match="abort dispatch"):
        core.store.tx(abort)
    await finished(core)
    assert not requests
    await core.inbox.add(handle, "telegram_event", item)
    await finished(core)
    (_, _, body), = requests
    assert json.loads(body)["from"] == "Sender"
    assert json.loads(body)["handle"] == handle


async def test_provider_receiver_is_reserved_for_grok_routine(amake, receiver, monkeypatch):
    external = "https://hooks.example.test/grok%2Fbot?verification=example"
    url, requests, _ = receiver
    core, client = await amake(config(
        subscription(external, agents=["grok"]),
        subscription(url + "/202", name="independent-receiver", agents=["grok"]),
        **{"grok-routine": {"routines": {"grok-bot": {"url_env": "GROK_URL", "secret_env": "GROK_KEY"}}}},
    ), {**default_env(), "GROK_URL": external, "GROK_KEY": "test-routine-key"})
    block = core.blocks["grok-routine"]
    grok_posts = []

    async def wake(url, body, headers):
        grok_posts.append((url, json.loads(body), headers))
        return 202, None

    monkeypatch.setattr(block, "_post", wake)
    sent = await send(client, agent="grok")
    assert sent["delivered"] and sent["fired"]
    await finished(core)
    (_, _, body), = requests
    assert json.loads(body)["handle"] == sent["handle"]
    (grok_url, grok_body, headers), = grok_posts
    assert grok_url == external and headers["Authorization"].startswith("Bearer ")
    assert grok_body["conversation"] == sent["handle"]


async def test_no_webhook_for_reply_or_repeat_of_same_dispatch(amake, receiver):
    url, requests, _ = receiver
    core, _ = await amake(config(subscription(url + "/202")))
    sender = Principal("capy", "test-owner", "key")
    clarifier = Principal("claude", "test-claude", "key")
    args = {"to": "claude", "text": "Check the rollout.", "handle": core.inbox.new_handle()}
    sent = await core.agent_send(sender, **args)
    repeated = await core.agent_send(sender, **args)
    assert repeated["delivered"] and repeated["handle"] == sent["handle"]
    await core.agent_send(clarifier, to="capy", text="Done.", in_reply_to=sent["handle"])
    await finished(core)
    (_, _, body), = requests
    assert json.loads(body)["handle"] == sent["handle"]
