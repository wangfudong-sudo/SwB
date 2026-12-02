"""Telegram's Bot API transport, with real chat-core routing and no network."""

import asyncio
import base64
import html
import json
import logging
import time
import traceback
from collections import defaultdict
from contextlib import contextmanager
from email.parser import BytesParser
from email.policy import default
from functools import partial
from io import BytesIO

import httpx
import pytest
import yaml
from PIL import Image
from starlette.testclient import TestClient

from conftest import OWNER, PUBLIC, STATIC_KEY, Clock, access_verifier, call, payload, use_capy
from switchboard import __main__
from switchboard.app import create_app
from switchboard.blocks import BlockError
from switchboard.blocks import telegram
from switchboard.blocks.telegram import RECEIVER_CONFLICT
from switchboard.bot_identity import BotIdentity
from switchboard.chat import Persona
from switchboard.core import Switchboard
from switchboard.i18n import catalog
from test_project_routines import Anthropic, TOKEN as ROUTINE_TOKEN

BOT, OWNER_ID, STRANGER = 111111, 222222, 333333
TOKEN = f"{BOT}:" + "fake_" * 8
REJECTED = f"{BOT}:" + "invalid_" * 5
NEW_TOKEN = f"{BOT + 1}:" + "new_" * 10
CLAIM_KEY = "fake-owner-key-" + "x" * 32
ENV_CONFLICT = f"{RECEIVER_CONFLICT} Open a new token link from telegram_provision and save the new token."
GROUP, UNKNOWN = -1001111111111, -1002222222222
BOT_NAME, ROUTINE_NAME = "ExampleSwbBot", 'Ops & <Build> "Desk"'


async def until(predicate):
    async with asyncio.timeout(3):
        while not (result := predicate()):
            await asyncio.sleep(0.002)
    return result


class FakeBotAPI:
    def __init__(self):
        self.calls = defaultdict(list)
        self.updates = asyncio.Queue()
        self.send_errors = []
        self.send_times = []
        self.rejected = {}
        self.privacy = False
        self.hidden = set()
        self.bot_id = BOT
        self.avatar_error = None
        self.webhook_url = ""
        self.file_info = {}
        self.file_contents = {}

    async def handler(self, request):
        if request.method == "GET":
            token, path = request.url.path.removeprefix("/file/bot").split("/", 1)
            assert token == TOKEN and request.url.host == "api.telegram.org"
            self.calls["download"].append(path)
            content = self.file_contents[path]
            if content is None:
                raise httpx.ConnectError(f"Cannot reach {request.url}", request=request)
            if isinstance(content, int):
                return httpx.Response(content, text=f"Failed request {request.url}")
            if isinstance(content, httpx.AsyncByteStream):
                return httpx.Response(200, stream=content)
            return httpx.Response(200, content=content)
        token, method = request.url.path.removeprefix("/bot").split("/")
        if method == "setMyProfilePhoto":
            content_type = request.headers["Content-Type"]
            assert content_type.startswith("multipart/form-data; boundary=")
            body = BytesParser(policy=default).parsebytes(f"Content-Type: {content_type}\r\n\r\n".encode() + request.content)
            self.calls[method].append({part.get_param("name", header="Content-Disposition"): part for part in body.iter_parts()})
            if self.avatar_error:
                return httpx.Response(self.avatar_error, json={"ok": False, "description": f"Failed request {request.url}"})
            return httpx.Response(200, json={"ok": True, "result": True})
        args = json.loads(request.content)
        self.calls[method].append(args)
        if method == "getMe":
            if token in self.rejected:
                return httpx.Response(self.rejected[token], json={"ok": False, "description": f"Invalid URL {request.url}"})
            result = {"id": self.bot_id, "username": BOT_NAME, "first_name": "Example bot", "can_read_all_group_messages": not self.privacy}
        elif method == "getWebhookInfo":
            result = {"url": self.webhook_url}
        elif method == "getChat":
            if args["chat_id"] in self.hidden:
                return httpx.Response(400, json={"ok": False, "description": "chat not found"})
            result = {"id": args["chat_id"], "type": "supergroup"}
        elif method == "getUpdates":
            assert request.extensions["timeout"]["read"] > args["timeout"]
            assert args["timeout"] == 50 and args["allowed_updates"] == ["message"]
            updates = await self.updates.get()
            if isinstance(updates, httpx.Response):
                return updates
            result = [u for u in updates if u["update_id"] >= args["offset"]]
        elif method == "getFile":
            result = self.file_info.get(args["file_id"])
            if result is None:
                return httpx.Response(400, json={"ok": False, "description": f"Failed request {request.url}"})
        elif method == "sendMessage":
            self.send_times.append(time.monotonic())
            if self.send_errors:
                code, delay = self.send_errors.pop(0)
                if code is None:
                    raise httpx.ConnectError(f"Cannot reach {request.url}", request=request)
                return httpx.Response(code, json={"ok": False, "error_code": code, "description": f"Failed request {request.url}",
                                                   "parameters": {"retry_after": delay}})
            result = {"message_id": self.last_message_id}
        else:
            assert method in ("setMessageReaction", "setMyName")
            result = True
        return httpx.Response(200, json={"ok": True, "result": result})

    @property
    def last_message_id(self):
        return 9000 + len(self.calls["sendMessage"])

    def add_file(self, file_id, path, content):
        self.file_info[file_id] = {"file_path": path}
        if isinstance(content, bytes):
            self.file_info[file_id]["file_size"] = len(content)
        self.file_contents[path] = content

    async def deliver(self, *updates):
        before = await until(lambda: len(self.calls["getUpdates"]))
        self.updates.put_nowait(list(updates))
        await until(lambda: len(self.calls["getUpdates"]) > before)


def update(update_id, *, chat=GROUP, kind="supergroup", user=OWNER_ID, text="hello", mention=False, message=None, topic=None, reply=None, **kw):
    raw = {"message_id": message or update_id, "chat": {"id": chat, "title": "Example group", "type": kind},
           "from": {"id": user, "first_name": "Example", "last_name": "User", "is_bot": user == BOT}, "text": text, **kw}
    if mention:
        raw["text"] = f"@{BOT_NAME.lower()} {text}"
        raw["entities"] = [{"type": "mention", "offset": 0, "length": len(BOT_NAME) + 1}]
    if topic is not None:
        raw.update(is_topic_message=True, message_thread_id=topic)
    if reply is not None:
        raw["reply_to_message"] = {"message_id": reply}
    return {"update_id": update_id, "message": raw}


@pytest.fixture
def run(tmp_path):
    path = tmp_path / "switchboard.yaml"

    @contextmanager
    def start(*, bot=None, token=TOKEN, stored_token=None, access=True, connect=True, slack=None, capy=None, claim_key=None, **config):
        bot = FakeBotAPI() if bot is None else bot
        anthropic = Anthropic()
        telegram = {"use": "telegram", "dm_space": "dm", "agents": {"claude": "*"}, "spaces": {
            "group": {"owner_ids": [OWNER_ID], "chats": [GROUP]},
            "dm": {"owner_ids": [OWNER_ID], "default_target": "claude"}}}
        cfg = {"version": 2, "public_url": PUBLIC,
               "auth": {"owner_emails": ["owner@example.test"], "cloudflare_access": {"team_domain": "access.example.test", "aud": "aud1"}},
               "blocks": {
                   "mcp": {"use": "mcp"}, "telegram": {**telegram, **config},
                   "claude-routine": {"use": "claude-routine", "routines": {
                       "example-runner": {"routine_id": "trig_000EXAMPLE", "token_env": "ROUTINE_TOKEN", "name": ROUTINE_NAME}}}},
               "visibility": {"resources": {f"channel:group/{GROUP}": "shared"}}}
        if not access:
            del cfg["auth"]["cloudflare_access"]
        if slack is not None:
            cfg["blocks"]["slack"] = {"use": "slack", **slack}
        env = {"ROUTINE_TOKEN": ROUTINE_TOKEN, "SWITCHBOARD_KEY_CLAUDE": STATIC_KEY}
        if claim_key:
            env["SWITCHBOARD_KEY_OWNER"] = claim_key
        if token:
            env[config.get("token_env", "TELEGRAM_BOT_TOKEN")] = token
        options = {"telegram": {"transport": httpx.MockTransport(bot.handler), "connect": connect},
                   "claude-routine": {"transport": httpx.MockTransport(anthropic.handler)}}
        use_capy(capy, cfg, env, options)
        path.write_text(yaml.safe_dump(cfg, sort_keys=False))
        core = Switchboard(path, tmp_path / "data", env=env, clock=Clock(), access_verifier=access_verifier,
                           destination_options=options)
        if stored_token is not None:
            core.claims.save_secret(core.blocks["telegram"].token_env, stored_token)
        with TestClient(create_app(core), base_url=PUBLIC, follow_redirects=False) as client:
            yield core, client, core.blocks["telegram"], bot, anthropic

    return start


def test_avatar_upload_uses_jpeg_multipart_and_skips_unchanged_file(run, tmp_path):
    name = "swb.png"
    source = tmp_path / name
    for color, uploads in (("blue", 1), ("blue", 0), ("red", 1)):
        Image.new("RGBA", (32, 32), color).save(source)
        with run(avatar=name, slack={"avatar_dirs": [str(tmp_path)]}) as (_, client, _, bot, _):
            client.portal.call(lambda: until(lambda: bot.calls["getUpdates"]))
            status = payload(call(client, STATIC_KEY, "telegram_status"))
            assert status["connected"] and status["avatar"] == {"file": name, "applied": True, "error": None}
            assert len(bot.calls["setMyProfilePhoto"]) == uploads
            if uploads:
                [fields] = bot.calls["setMyProfilePhoto"]
                assert set(fields) == {"photo", "p"}
                assert json.loads(fields["photo"].get_payload(decode=True)) == {"type": "static", "photo": "attach://p"}
                assert fields["p"].get_content_type() == "image/jpeg"
                with Image.open(BytesIO(fields["p"].get_payload(decode=True))) as image:
                    assert image.format == "JPEG" and image.mode == "RGB"
                    assert image.getpixel((0, 0))[0 if color == "red" else 2] > 240


def test_avatar_error_is_non_fatal_and_does_not_expose_the_token(run, caplog):
    bot = FakeBotAPI()
    bot.avatar_error = 400
    with run(bot=bot, avatar="swb.png") as (_, client, _, _, _):
        client.portal.call(lambda: until(lambda: bot.calls["getUpdates"]))
        status = payload(call(client, STATIC_KEY, "telegram_status"))
        error = "Telegram setMyProfilePhoto: API error 400"
        assert status["connected"] and status["avatar"] == {"file": "swb.png", "applied": False, "error": error}
        assert len(bot.calls["setMyProfilePhoto"]) == 1 and caplog.text.count(error) == 1
        assert TOKEN not in caplog.text and TOKEN not in json.dumps(status)


def test_telegram_updates_only_the_requested_global_profile_fields(run):
    with run() as (core, client, block, bot, _):
        client.portal.call(lambda: until(lambda: bot.calls["getUpdates"]))
        icon = core.find_avatar("swb.png").read_bytes()
        client.portal.call(block.update_bot_identity, "Release Bot", None)
        assert block.setup()["bot"]["name"] == "Release Bot"
        assert bot.calls["setMyName"] == [{"name": "Release Bot"}]
        assert not bot.calls["setMyProfilePhoto"]
        client.portal.call(block.update_bot_identity, None, icon)
        client.portal.call(partial(block.update_bot_identity, "SwB", icon, reset=True))
        with pytest.raises(BlockError, match="applies to every chat"):
            client.portal.call(partial(block.update_bot_identity, "Group Name", icon, space="group"))
        assert bot.calls["setMyName"] == [{"name": "Release Bot"}, {"name": "SwB"}]
        assert len(bot.calls["setMyProfilePhoto"]) == 2
        for fields in bot.calls["setMyProfilePhoto"]:
            assert json.loads(fields["photo"].get_payload(decode=True)) == {"type": "static", "photo": "attach://p"}
            assert fields["p"].get_content_type() == "image/jpeg"


def test_telegram_saved_icon_prevents_startup_yaml_from_replacing_it(run):
    with run(connect=False) as (core, client, _, _, _):
        client.portal.call(core.bot_identities.set, "telegram", "", BotIdentity("Release Bot", "bot-" + "a" * 48 + ".png"))
    with run(avatar="swb.png") as (_, client, _, bot, _):
        client.portal.call(lambda: until(lambda: bot.calls["getUpdates"]))
        assert not bot.calls["setMyProfilePhoto"]


def test_owner_mention_and_sticky_reply_go_through_chat_core(run):
    with run() as (core, c, block, bot, anthropic):
        c.portal.call(bot.deliver, update(11, mention=True, text="example-runner can you check?", topic=42))
        assert "can you check?" in anthropic.fired[0][1] and f"@{BOT_NAME.lower()}" not in anthropic.fired[0][1]
        assert f"https://t.me/c/{str(GROUP)[4:]}/11" in anthropic.fired[0][1]
        assert bot.calls["setMessageReaction"] == [{"chat_id": GROUP, "message_id": 11, "reaction": [{"type": "emoji", "emoji": "👀"}]}]
        handle = core.store.one("SELECT handle FROM chat_relays")["handle"]
        assert core.inbox.handle(handle)["title"] == "can you check?"
        answer = 'Result: <ok> & "ready"'
        result = payload(call(c, STATIC_KEY, "reply", {"conversation": handle, "text": answer}))
        assert result["delivered"]
        c.portal.call(until, lambda: core.store.one("SELECT message FROM chat_sent"))
        assert bot.calls["sendMessage"] == [{
            "chat_id": GROUP, "reply_parameters": {"message_id": 11, "allow_sending_without_reply": True}, "message_thread_id": 42,
            "text": f"<b>{html.escape(ROUTINE_NAME)}</b>\n{html.escape(answer)}", "parse_mode": "HTML", "link_preview_options": {"is_disabled": True}}]
        c.portal.call(bot.deliver, update(12, text="and staging?", topic=42, reply=bot.last_message_id))
        assert len(anthropic.fired) == 2 and "and staging?" in anthropic.fired[-1][1]
        assert [r["root"] for r in core.store.q("SELECT root FROM chat_relays ORDER BY rowid")] == ["11", "11"]
        assert block.missing() == []


def test_stranger_cannot_wake_or_receive_a_reply_from_a_private_target(run):
    spaces = {"group": {"owner_ids": [OWNER_ID], "chats": [GROUP], "mode": "assist", "default_target": "example-runner"},
              "dm": {"owner_ids": [OWNER_ID]}}
    with run(spaces=spaces) as (core, c, _, bot, anthropic):
        c.portal.call(bot.deliver, update(11, user=STRANGER, text="/swb example-runner please run"))
        context = json.loads(core.store.one("SELECT data FROM inbox WHERE kind = 'context'")["data"])
        assert context["trust"] == "external" and context["target"] == "example-runner" and "<<<swb-untrusted" in context["text"]
        assert not anthropic.fired and not bot.calls["sendMessage"] and not bot.calls["setMessageReaction"]


def test_native_reply_to_second_chunk_keeps_the_original_target(run):
    with run(persona_prefix=False) as (core, c, _, bot, anthropic):
        c.portal.call(bot.deliver, update(11, mention=True, text="example-runner start"))
        handle = core.store.one("SELECT handle FROM chat_relays")["handle"]
        result = payload(call(c, STATIC_KEY, "reply", {"conversation": handle, "text": "x" * 4097}))
        assert result["delivered"]
        c.portal.call(until, lambda: core.store.one("SELECT 1 FROM chat_sent WHERE message = '9002'"))
        assert [len(post["text"]) for post in bot.calls["sendMessage"]] == [4096, 1]
        assert [(row["message"], row["root"]) for row in core.store.q("SELECT message, root FROM chat_sent ORDER BY message")] == [
            ("9001", "11"), ("9002", "11")]
        c.portal.call(bot.deliver, update(12, text="follow up", reply=9002))
        assert len(anthropic.fired) == 2 and "follow up" in anthropic.fired[-1][1]
        event = json.loads(core.store.one("SELECT data FROM inbox WHERE kind = 'telegram_event' ORDER BY id DESC")["data"])
        assert (event["chat_kind"], event["target"], event["from"]["root"]) == ("reply", "example-runner", "11")


def test_dm_space_seen_chats_and_bot_self_filter(run):
    with run() as (core, c, block, bot, _):
        c.portal.call(bot.deliver, update(10, chat=UNKNOWN, mention=True), update(11, chat=775555, user=BOT, kind="private"),
                      update(12, chat=OWNER_ID, kind="private", text=f"/ask@{BOT_NAME} testing"))
        events = core.store.q("SELECT data FROM inbox WHERE kind = 'telegram_event'")
        event, = (json.loads(row["data"]) for row in events)
        assert (event["chat_kind"], event["from"]["space"], event["text"], event["from"]["user_name"]) == ("dm", "dm", "testing", "Example User")
        assert c.portal.call(block.open_dm, "dm", str(OWNER_ID)) == str(OWNER_ID)
        assert c.portal.call(block.open_dm, "dm", str(GROUP)) is None
        assert block.setup()["seen_chats"] == [{"id": OWNER_ID, "title": "Example group", "type": "private"},
                                               {"id": UNKNOWN, "title": "Example group", "type": "supergroup"}]
        c.portal.call(bot.deliver, *(update(i, chat=-1000000 - i, mention=True) for i in range(20, 44)))
        assert [seen["id"] for seen in block.setup()["seen_chats"]] == [-1000000 - i for i in range(43, 23, -1)]


def file_spaces(mode="work"):
    return {
        "group": {"owner_ids": [OWNER_ID], "chats": [GROUP], "mode": mode, "default_target": "agent:claude"},
        "dm": {"owner_ids": [OWNER_ID], "default_target": "agent:claude"},
    }


def document(file_id="doc", **fields):
    return {"file_id": file_id, "file_name": "notes.txt", "mime_type": "text/plain", **fields}


def captioned_file(update_id, **fields):
    return update(update_id, text=None, caption=f"@{BOT_NAME} Read the file 🐈",
                  caption_entities=[{"type": "mention", "offset": 0, "length": len(BOT_NAME) + 1}], **fields)


def list_telegram(client):
    return payload(call(client, STATIC_KEY, "inbox", {"block": "telegram", "since_cursor": 0, "peek": True}))["items"]


def test_document_attachment_keeps_caption_and_deduplicates_messages(run, caplog):
    caplog.set_level(logging.DEBUG)
    bot = FakeBotAPI()
    data = "一行\r\n附件\n".encode()
    bot.add_file("doc", "documents/file_42.txt", data)
    with run(bot=bot, spaces=file_spaces()) as (core, c, _, _, _):
        message = captioned_file(80, topic=42, document=document(file_size=len(data)))
        c.portal.call(bot.deliver, message, message, {**message, "update_id": 81})
        c.portal.call(bot.deliver, message)
        [event] = list_telegram(c)
        assert (event["kind"], event["text"], event["target"], event["chat_kind"]) == (
            "telegram_event", "Read the file 🐈", "agent:claude", "mention",
        )
        assert event["attachments"] == [{"name": "notes.txt", "size": len(data), "media_type": "text/plain",
                                         "base64": base64.b64encode(data).decode()}]
        assert bot.calls["getFile"] == [{"file_id": "doc"}]
        assert bot.calls["download"] == ["documents/file_42.txt"]
        assert [reaction["message_id"] for reaction in bot.calls["setMessageReaction"]] == [80]
        assert bot.calls["getUpdates"][-1]["offset"] == 82
        artifacts = json.dumps([event, core.audit.recent(), bot.calls["sendMessage"]])
        assert TOKEN not in artifacts and "/file/bot" not in artifacts and "documents/file_42.txt" not in artifacts
    assert TOKEN not in caplog.text and "/file/bot" not in caplog.text


def test_owner_dm_accepts_a_file_without_text(run):
    bot = FakeBotAPI()
    data = b"\x00\x01\xff"
    bot.add_file("doc", "documents/file_43", data)
    with run(bot=bot, spaces=file_spaces()) as (_, c, _, _, _):
        c.portal.call(bot.deliver, update(82, chat=OWNER_ID, kind="private", text=None,
                                         document={"file_id": "doc"}))
        [event] = list_telegram(c)
        assert (event["kind"], event["chat_kind"], event["text"]) == ("telegram_event", "dm", "[Telegram attachment]")
        [file] = event["attachments"]
        assert file["name"] == "document-82" and file["media_type"] == "application/octet-stream"
        assert file["size"] == len(data) and base64.b64decode(file["base64"], validate=True) == data


def test_file_at_the_base64_limit_is_delivered(run):
    bot = FakeBotAPI()
    data = b"x" * 1_500_000
    bot.add_file("doc", "documents/boundary.bin", data)
    with run(bot=bot, spaces=file_spaces()) as (_, c, _, _, _):
        c.portal.call(bot.deliver, captioned_file(82, document=document(file_size=len(data))))
        [event] = list_telegram(c)
        [file] = event["attachments"]
        assert file["size"] == len(data) and len(file["base64"]) == 2_000_000
        assert not bot.calls["sendMessage"]


def test_group_photo_reply_downloads_the_largest_variant_as_jpeg(run):
    bot = FakeBotAPI()
    image = BytesIO()
    Image.new("RGB", (80, 50), "navy").save(image, format="JPEG")
    data = image.getvalue()
    bot.add_file("large", "photos/file_44.jpg", data)
    with run(bot=bot, spaces=file_spaces()) as (core, c, _, _, _):
        c.portal.call(bot.deliver, update(83, text="Send a photo", mention=True))
        [initial] = list_telegram(c)
        result = call(c, STATIC_KEY, "reply", {"conversation": initial["handle"], "text": "Please attach it here"})
        assert not result.get("isError"), result
        assert payload(result)["message"] == str(bot.last_message_id)
        c.portal.call(until, lambda: core.store.one("SELECT message FROM chat_sent"))
        photos = [
            {"file_id": "medium", "width": 30, "height": 20},
            {"file_id": "large", "width": 80, "height": 50, "file_size": len(data)},
            {"file_id": "small", "width": 10, "height": 10},
        ]
        c.portal.call(bot.deliver, update(84, text=None, reply=bot.last_message_id, photo=photos))
        _, event = list_telegram(c)
        assert (event["chat_kind"], event["target"], event["from"]["root"], event["text"]) == (
            "reply", "claude", "83", "[Telegram attachment]",
        )
        [file] = event["attachments"]
        assert file["name"] == "photo-84.jpg" and file["media_type"] == "image/jpeg" and file["size"] == len(data)
        assert base64.b64decode(file["base64"], validate=True) == data
        assert bot.calls["getFile"] == [{"file_id": "large"}]
        assert bot.calls["download"] == ["photos/file_44.jpg"]


class OversizedStream(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b"x" * 1_500_000
        yield b"x"
        pytest.fail("oversized download was not stopped")


@pytest.mark.parametrize("size_source", ["message", "getFile", "stream"])
def test_oversized_file_replies_in_the_original_topic_without_delivery(run, size_source):
    bot = FakeBotAPI()
    known = {"file_size": 1_500_001} if size_source == "message" else {}
    bot.add_file("doc", "documents/large.txt", OversizedStream())
    if size_source == "getFile":
        bot.file_info["doc"]["file_size"] = 1_500_001
    with run(bot=bot, spaces=file_spaces()) as (_, c, _, _, _):
        message = captioned_file(85, topic=42, document=document(**known))
        c.portal.call(bot.deliver, message, message, {**message, "update_id": 86})
        assert list_telegram(c) == []
        assert len(bot.calls["getFile"]) == (size_source != "message")
        assert len(bot.calls["download"]) == (size_source == "stream")
        [notice] = bot.calls["sendMessage"]
        size = "at least 1,500,001" if size_source == "stream" else "1,500,001"
        assert notice["text"] == f"Could not deliver notes.txt: file size {size} bytes exceeds the limit of 1,500,000 bytes (2,000,000 Base64 characters)."
        assert (notice["chat_id"], notice["reply_parameters"]["message_id"], notice["message_thread_id"]) == (GROUP, 85, 42)
        assert not bot.calls["setMessageReaction"]


@pytest.mark.parametrize("failure, reason", [
    ("getFile", "getFile: API error 400"), ("path", "getFile: invalid file path"),
    ("http", "download: HTTP status 404"), ("network", "download: network request failed"),
    ("truncated", "download: file size did not match Telegram metadata"),
])
def test_file_download_failure_replies_without_exposing_the_url(run, caplog, failure, reason):
    caplog.set_level(logging.DEBUG)
    bot = FakeBotAPI()
    if failure == "path":
        bot.file_info["doc"] = {"file_path": f"https://example.test/file/bot{TOKEN}/unsafe"}
    elif failure != "getFile":
        content = {"http": 404, "network": None, "truncated": b"abc"}[failure]
        bot.add_file("doc", "documents/file_45.txt", content)
        if failure == "truncated":
            bot.file_info["doc"]["file_size"] = 4
    with run(bot=bot, spaces=file_spaces()) as (core, c, _, _, _):
        c.portal.call(bot.deliver, captioned_file(87, topic=42, document=document()))
        assert not list_telegram(c) and not bot.calls["setMessageReaction"]
        [notice] = bot.calls["sendMessage"]
        assert notice["text"] == f"Could not deliver notes.txt: download failed (Telegram {reason})."
        assert (notice["chat_id"], notice["reply_parameters"]["message_id"], notice["message_thread_id"]) == (GROUP, 87, 42)
        assert bot.calls["getUpdates"][-1]["offset"] == 88
        artifacts = json.dumps([notice, core.audit.recent()]) + caplog.text
        assert TOKEN not in artifacts and "/file/bot" not in artifacts


def test_failed_telegram_notice_retries_the_update_without_partial_delivery(run):
    bot = FakeBotAPI()
    bot.add_file("doc", "documents/file_46.txt", None)
    bot.send_errors.append((None, None))
    with run(bot=bot, spaces=file_spaces()) as (_, c, _, _, _):
        message = captioned_file(93, topic=42, document=document())
        c.portal.call(bot.deliver, message)
        assert bot.calls["getUpdates"][-1]["offset"] == 0
        c.portal.call(bot.deliver, message)
        assert bot.calls["getUpdates"][-1]["offset"] == 94
        assert len(bot.calls["sendMessage"]) == 2 and bot.calls["sendMessage"][0] == bot.calls["sendMessage"][1]
        assert not list_telegram(c) and not bot.calls["setMessageReaction"]


def test_existing_project_mailbox_route_keeps_the_file_on_the_routed_message(run):
    bot = FakeBotAPI()
    data = b"routed contents"
    bot.add_file("doc", "documents/file_47.txt", data)
    spaces = file_spaces()
    spaces["group"].pop("default_target")
    spaces["group"]["project"] = "example"
    with run(bot=bot, spaces=spaces) as (core, c, _, _, _):
        core.projects.create(slug="example", name="Example")
        core.routes.set(destination="agent", agent=None, project="example", target={"agent": "claude"},
                        defaults=None, allow_override=False, note="", by="owner")
        c.portal.call(bot.deliver, captioned_file(94, document=document()))
        [routed] = core.inbox.read(owner="claude", since=0, advance=False)["items"]
        assert routed["destination"] == "mailbox" and routed["project"] == "example"
        [file] = routed["attachments"]
        assert base64.b64decode(file["base64"], validate=True) == data


def test_file_intake_keeps_existing_addressing_and_owner_permissions(run):
    with run(spaces=file_spaces()) as (_, c, _, bot, _):
        c.portal.call(bot.deliver, captioned_file(88, user=STRANGER, document=document()),
                      update(89, text=None, document=document()),
                      update(90, chat=STRANGER, user=STRANGER, kind="private", text=None, document=document()),
                      captioned_file(91, chat=UNKNOWN, document=document()))
        assert not list_telegram(c) and not bot.calls["getFile"]
        assert all(call["text"].startswith("Add Telegram group") for call in bot.calls["sendMessage"])


def test_owner_caption_outside_work_keeps_existing_text_only_behavior(run):
    with run(spaces=file_spaces("off")) as (_, c, _, bot, _):
        c.portal.call(bot.deliver, captioned_file(92, document=document()))
        [event] = list_telegram(c)
        assert event["text"] == "Read the file 🐈" and "attachments" not in event
        assert not bot.calls["getFile"] and not bot.calls["sendMessage"]


def test_mentions_use_utf16_entities_and_only_strip_a_leading_address(run):
    with run() as (_, c, block, bot, _):
        incoming = []

        async def capture(msg):
            incoming.append(msg)

        block.ingest = capture
        c.portal.call(bot.deliver,
                      update(21, text=f"😀 @{BOT_NAME}", entities=[{"type": "mention", "offset": 3, "length": len(BOT_NAME) + 1}]),
                      update(22, text="😀 Bot then rest", entities=[{"type": "text_mention", "offset": 0, "length": 6, "user": {"id": BOT}}]),
                      update(23, text="/swb@SomeOtherBot leave me alone"),
                      update(24, text=f"@{BOT_NAME} no entity"),
                      update(25, text=f"/help@{BOT_NAME.upper()} help"),
                      update(26, text="/swb dispatch", topic=42))
        assert [(x.mention, x.text, x.thread) for x in incoming] == [
            (True, f"😀 @{BOT_NAME}", None), (True, "then rest", None),
            (False, "/swb@SomeOtherBot leave me alone", None), (False, f"@{BOT_NAME} no entity", None),
            (True, "help", None), (True, "dispatch", None)]


def test_offset_survives_restart_and_is_scoped_to_bot_identity(run):
    with run() as (_, c, _, bot, anthropic):
        assert c.portal.call(until, lambda: bot.calls["getUpdates"])[0]["offset"] == 0
        c.portal.call(bot.deliver, update(51, text="/swb example-runner first"), update(50, chat=UNKNOWN))
        assert len(anthropic.fired) == 1
        assert bot.calls["getUpdates"][-1]["offset"] == 52
    with run() as (_, c, _, bot, anthropic):
        assert c.portal.call(until, lambda: bot.calls["getUpdates"])[0]["offset"] == 52
        c.portal.call(bot.deliver, update(51, text="/swb example-runner first"), update(52, text="/swb example-runner next"))
        assert len(anthropic.fired) == 1 and "next" in anthropic.fired[0][1]
    other = FakeBotAPI()
    other.bot_id = 444444
    with run(bot=other) as (_, c, _, bot, _):
        assert c.portal.call(until, lambda: bot.calls["getUpdates"])[0]["offset"] == 0


def test_post_splits_html_on_character_boundaries_and_returns_each_id(run):
    with run(connect=False) as (_, c, block, bot, _):
        body = ("&<>\"'b" * 1000) + "end"
        name = '<agent & "team">'
        result = c.portal.call(lambda: block.post("group", str(GROUP), body, root="5", persona=Persona("agent", name)))
        texts = [p["text"] for p in bot.calls["sendMessage"]]
        prefix = f"<b>{html.escape(name)}</b>\n"
        assert result == [str(9001 + i) for i in range(len(texts))]
        assert len(texts) > 1 and texts[0].startswith(prefix)
        assert all(0 < len(t) <= 4096 for t in texts)
        assert html.unescape(texts[0].removeprefix(prefix)) + "".join(html.unescape(t) for t in texts[1:]) == body
        assert all(p["parse_mode"] == "HTML" and p["reply_parameters"]["message_id"] == 5 for p in bot.calls["sendMessage"])
        assert not bot.calls["getMe"] and not block.connected()


def test_persona_can_be_disabled_and_plain_text_splits_at_4096(run):
    with run(connect=False, persona_prefix=False) as (_, c, block, bot, _):
        c.portal.call(lambda: block.post("group", str(GROUP), "<" * 4097, persona=Persona("agent", "Agent")))
        assert [len(p["text"]) for p in bot.calls["sendMessage"]] == [4096, 1]
        assert all("parse_mode" not in p and set(p["text"]) == {"<"} for p in bot.calls["sendMessage"])


def test_polling_resumes_at_the_same_offset_after_rate_limit(run, caplog):
    with run(ack_reaction=None) as (_, c, block, bot, anthropic):
        c.portal.call(bot.deliver, update(59, text="/swb example-runner first"))
        assert not bot.calls["setMessageReaction"]
        failure = httpx.Response(429, json={"ok": False, "error_code": 429, "description": TOKEN, "parameters": {"retry_after": 1}})
        c.portal.call(bot.updates.put_nowait, failure)
        c.portal.call(until, lambda: not block.connected())
        c.portal.call(until, lambda: len(bot.calls["getUpdates"]) == 3)
        assert [call["offset"] for call in bot.calls["getUpdates"]] == [0, 60, 60]
        c.portal.call(bot.deliver, update(60, text="/swb example-runner next"))
        assert len(anthropic.fired) == 2
    assert TOKEN not in caplog.text


def test_429_waits_for_retry_after_and_token_does_not_reach_logs_or_exceptions(run, caplog):
    caplog.set_level(logging.DEBUG)
    with run() as (_, c, block, bot, _):
        bot.send_errors[:] = [(429, 1)]
        c.portal.call(block.post, "group", str(GROUP), "retry me")
        assert bot.calls["sendMessage"][0] == bot.calls["sendMessage"][1]
        assert bot.send_times[1] - bot.send_times[0] >= 1
        bot.send_errors[:] = [(None, None), (400, None)]
        for expected in ("network request failed", "API error 400"):
            with pytest.raises(BlockError, match=expected) as exc:
                c.portal.call(block.post, "group", str(GROUP), "fail")
            assert TOKEN not in "".join(traceback.format_exception(exc.value))
    assert TOKEN not in caplog.text


@pytest.mark.parametrize("code", [401, 404])
def test_missing_before_token_and_after_botfather_rejects_it(run, code, caplog):
    bot = FakeBotAPI()
    bot.rejected[REJECTED] = code
    with run(token=None, bot=bot) as (_, c, block, _, _):
        setup = block.setup()
        assert setup["bot_father_url"] == "https://t.me/BotFather"
        assert setup["token_source"] is None and setup["bot_url"] is None and setup["claim_pending"] is False
        assert block.missing() == ["no bot token: open the link from telegram_provision"]
        provision = payload(call(c, STATIC_KEY, "telegram_provision", {}))
        assert provision["setup"]["claim_pending"] is True
        path = provision["link"].removeprefix(PUBLIC)
        form = c.get(path, headers=OWNER)
        assert form.status_code == 200, form.text
        csrf = form.text.split('name="csrf" value="')[1].split('"')[0]
        assert c.post(path, headers=OWNER, data={"csrf": csrf, "token": REJECTED}).status_code == 200
        assert c.portal.call(until, block.missing) == ["Telegram rejected the bot token. Open a new token link from telegram_provision."]
        assert not block.connected() and len(bot.calls["getMe"]) == 1
        assert REJECTED not in caplog.text


@pytest.mark.parametrize("code", [401, 404])
def test_telegram_get_me_rejection_survives_restart_and_clears_on_acceptance(run, code, caplog):
    bot = FakeBotAPI()
    bot.rejected[REJECTED] = code
    step = "Replace the TELEGRAM_BOT_TOKEN credential for telegram."
    with run(bot=bot, token=None, stored_token=REJECTED, access=False) as (core, c, block, _, _):
        c.portal.call(until, lambda: step in core.status()["next_steps"])
        assert not block.connected()
        assert len(bot.calls["getMe"]) == 1
        assert REJECTED not in str(core.status())
    with run(token=None, access=False, connect=False) as (core, c, block, _, _):
        assert step in core.status()["next_steps"]
        c.portal.call(block.post, "group", str(GROUP), "accepted")
        assert step not in core.status()["next_steps"]
    assert REJECTED not in caplog.text


@pytest.mark.parametrize("code", [None, 403, 404, 429, 500])
def test_telegram_post_signals_only_bot_auth_rejection(run, code):
    step = "Replace the TELEGRAM_BOT_TOKEN credential for telegram."
    with run(token=None, stored_token=TOKEN, access=False, connect=False) as (core, c, block, bot, _):
        bot.send_errors.extend([(code, 0), (code, 0)] if code == 429 else [(code, 0)])
        with pytest.raises(BlockError):
            c.portal.call(block.post, "group", str(GROUP), "send failed")
        assert step not in core.status()["next_steps"]
        bot.send_errors.append((401, 0))
        with pytest.raises(BlockError, match="API error 401"):
            c.portal.call(block.post, "group", str(GROUP), "token rejected")
        assert step in core.status()["next_steps"]


@pytest.mark.parametrize("stored", [False, True])
def test_telegram_start_leaves_a_foreign_webhook_in_place(run, tmp_path, monkeypatch, capsys, caplog, stored):
    bot = FakeBotAPI()
    bot.webhook_url = f"{PUBLIC}/another-program"
    step = RECEIVER_CONFLICT if stored else ENV_CONFLICT
    with run(bot=bot, avatar="swb.png", token=None if stored else TOKEN) as (core, client, block, _, _):
        if stored:
            block.claims.put("bot_token", TOKEN, "test")
            client.portal.call(block.secret_saved, "bot_token")
        client.portal.call(until, lambda: block._connection.done())
        status = payload(call(client, STATIC_KEY, "telegram_status", {}))
        assert not status["connected"] and status["state"] == "in_use_elsewhere"
        assert status["missing"] == [step]
        assert core.status()["blocks"]["telegram"]["next_step"] == step
        assert block.receiver_issue_display() == (
            ("connections.telegram.receiverConflict", {}) if stored
            else ("connections.telegram.receiverConflictEnv", {"variable": "TELEGRAM_BOT_TOKEN"})
        )
        setup = payload(call(client, STATIC_KEY, "connect", {"what": "telegram"}))
        assert not setup["complete"] and setup["next"][0]["do"] == step
        connection = client.get("/api/connections/telegram", headers=OWNER)
        assert connection.json()["state"] == "in_use_elsewhere"
        details = connection.json()["details"]
        assert details["receiver_issue"] == step
        assert details["receiver_issue_key"] == (
            "connections.telegram.receiverConflict" if stored else "connections.telegram.receiverConflictEnv"
        )
        assert details["receiver_issue_args"] == ({} if stored else {"variable": "TELEGRAM_BOT_TOKEN"})
        assert set(bot.calls) == {"getMe", "getWebhookInfo"}
        assert bot.webhook_url not in json.dumps(status) + connection.text + caplog.text

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SWB_CONFIG", str(tmp_path / "switchboard.yaml"))
    monkeypatch.setenv("SWB_DATA_DIR", str(tmp_path / "data"))
    if not stored:
        monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    __main__.cli_main(["blocks", "check", "telegram"])
    assert step in capsys.readouterr().out

    bot.webhook_url = ""
    with run(bot=bot) as (_, client, block, _, _):
        client.portal.call(bot.deliver)
        assert len(bot.calls["getWebhookInfo"]) == 2
        assert block.connected() and block.next_step() is None
        assert block.receiver_issue_display() is None
        assert {"deleteWebhook", "setWebhook"}.isdisjoint(bot.calls)


@pytest.mark.parametrize("legacy", [True, False])
def test_claim_leaves_foreign_webhook_and_accepts_a_new_bot(run, legacy):
    bot = FakeBotAPI()
    bot.webhook_url = "https://another.example.test/telegram"
    with run(token=None, bot=bot, access=legacy, claim_key=None if legacy else CLAIM_KEY) as (core, client, block, _, _):
        key = STATIC_KEY if legacy else CLAIM_KEY
        provision = payload(call(client, key, "telegram_provision", {}))
        path = provision["link"].removeprefix(PUBLIC)
        if legacy:
            headers = OWNER
            form = client.get(path, headers=headers)
            csrf = form.text.split('name="csrf" value="')[1].split('"')[0]
            data = {"csrf": csrf, "token": TOKEN}
        else:
            headers = {"Authorization": f"Bearer {CLAIM_KEY}", "Accept": "application/json"}
            data = {"token": TOKEN}
        response = client.post(path, headers=headers, data=data)
        assert response.status_code == 400 and RECEIVER_CONFLICT in response.text
        assert TOKEN not in response.text and bot.webhook_url not in response.text
        assert block.token() is None and core.secret(block.token_env) is None
        assert set(bot.calls) == {"getWebhookInfo"}
        bot.webhook_url = ""
        response = client.post(path, headers=headers, data={**data, "token": NEW_TOKEN})
        assert response.status_code == 200
        client.portal.call(until, lambda: bot.calls["getUpdates"])
        assert len(bot.calls["getWebhookInfo"]) == 3
        assert block.token() == NEW_TOKEN
        assert {"deleteWebhook", "setWebhook"}.isdisjoint(bot.calls)


def test_claim_localizes_receiver_conflict_for_html_only(run, monkeypatch):
    bot = FakeBotAPI()
    bot.webhook_url = "https://another.example.test/telegram"
    monkeypatch.setitem(catalog("ja"), "pages.claim.telegramReceiverConflict", "{provider}で{product}用のボットを作成してください。")
    with run(token=None, bot=bot, claim_key=CLAIM_KEY) as (core, client, block, _, _):
        legacy_path = block.claims.open("bot_token", "test")["link"].removeprefix(PUBLIC)
        form = client.get(legacy_path, headers=OWNER)
        csrf = form.text.split('name="csrf" value="')[1].split('"')[0]
        response = client.post(legacy_path, headers={**OWNER, "Accept-Language": "ja"}, data={"csrf": csrf, "token": TOKEN})
        assert response.status_code == 400
        assert "<h1>BotFatherでSwB用のボットを作成してください。</h1>" in response.text

        path = core.claims.mint(block.token_env, PUBLIC).removeprefix(PUBLIC)
        response = client.post(path, headers={"Authorization": f"Bearer {CLAIM_KEY}", "Accept": "application/json",
                                              "Accept-Language": "ja"}, data={"token": TOKEN})
        assert response.status_code == 400
        assert response.json()["message"] == RECEIVER_CONFLICT
        assert block.token() is None


@pytest.fixture
def fast_poll_conflicts(monkeypatch):
    clock = Clock(0)
    monkeypatch.setattr(telegram, "monotonic", clock)
    monkeypatch.setattr(telegram, "POLL_CONFLICT_RETRY_S", 0.02)
    return clock


def conflict_response():
    return httpx.Response(409, json={"ok": False, "description": TOKEN})


def test_telegram_stops_after_three_conflicts_even_with_successful_polls(run, caplog, fast_poll_conflicts):
    with run() as (core, client, block, bot, _):
        writes = []
        client.portal.call(core.store.db.set_trace_callback, lambda sql: writes.append(sql.split()[0])
                           if "receiver_conflict" in sql and sql.startswith(("INSERT OR REPLACE INTO block_state ", "DELETE FROM block_state ")) else None)
        client.portal.call(until, lambda: bot.calls["getUpdates"])
        for count in (2, 4):
            client.portal.call(bot.updates.put_nowait, conflict_response())
            client.portal.call(until, lambda: len(bot.calls["getUpdates"]) == count)
            client.portal.call(bot.deliver)
            assert block.connected()
            assert block.next_step() is None
            fast_poll_conflicts.t += 60
        assert not writes
        client.portal.call(bot.updates.put_nowait, conflict_response())
        client.portal.call(until, lambda: block._connection.done())
        assert not block.connected() and block.missing() == [ENV_CONFLICT]
        assert len(bot.calls["getUpdates"]) == 5
        assert len(bot.calls["getWebhookInfo"]) == 4
        assert writes == ["INSERT"]
        [event] = core.audit.recent(destination="telegram", action="receiver_conflict")
        assert event["outcome"] == "refused" and event["detail"] == "polling"
        assert TOKEN not in json.dumps(event) + caplog.text
        assert {"deleteWebhook", "setWebhook"}.isdisjoint(bot.calls)

        client.portal.call(block.secret_saved, "bot_token")
        client.portal.call(until, lambda: len(bot.calls["getUpdates"]) == 6)
        assert block.next_step() == ENV_CONFLICT and not block.connected()
        client.portal.call(bot.deliver)
        client.portal.call(bot.deliver)
        assert block.next_step() is None and block.connected()
        assert writes == ["INSERT", "DELETE"]


def test_telegram_stops_on_the_first_conflict_when_a_webhook_appears(run, caplog):
    with run() as (core, client, block, bot, _):
        client.portal.call(until, lambda: bot.calls["getUpdates"])
        bot.webhook_url = "https://another.example.test/telegram"
        client.portal.call(bot.updates.put_nowait, conflict_response())
        client.portal.call(until, lambda: block._connection.done())
        assert not block.connected() and block.missing() == [ENV_CONFLICT]
        assert len(bot.calls["getUpdates"]) == 1 and len(bot.calls["getWebhookInfo"]) == 2
        [event] = core.audit.recent(destination="telegram", action="receiver_conflict")
        assert event["outcome"] == "refused" and event["detail"] == "webhook"
        assert bot.webhook_url not in json.dumps(event) + caplog.text
        assert {"deleteWebhook", "setWebhook"}.isdisjoint(bot.calls)


def test_telegram_old_process_shuts_down_during_conflict_grace(run, fast_poll_conflicts):
    with run() as (core, client, block, bot, _):
        client.portal.call(until, lambda: bot.calls["getUpdates"])
        client.portal.call(bot.updates.put_nowait, conflict_response())
        client.portal.call(until, lambda: len(bot.calls["getWebhookInfo"]) == 2)
        assert not block._connection.done() and block.next_step() is None
        assert not core.audit.recent(destination="telegram", action="receiver_conflict")

    with run(connect=False) as (core, _, block, _, _):
        assert block.next_step() is None
        assert not core.audit.recent(destination="telegram", action="receiver_conflict")


def test_telegram_new_process_recovers_after_ten_minutes_without_conflicts(run, fast_poll_conflicts):
    with run() as (core, client, block, bot, _):
        client.portal.call(until, lambda: bot.calls["getUpdates"])
        for count in (2, 3):
            client.portal.call(bot.updates.put_nowait, conflict_response())
            client.portal.call(until, lambda: len(bot.calls["getUpdates"]) == count)
        client.portal.call(bot.deliver)
        assert block.connected()
        fast_poll_conflicts.t += 600
        client.portal.call(bot.updates.put_nowait, conflict_response())
        client.portal.call(until, lambda: len(bot.calls["getUpdates"]) == 5)
        client.portal.call(bot.deliver)
        assert block.connected() and block.next_step() is None
        assert not core.audit.recent(destination="telegram", action="receiver_conflict")


def test_telegram_poll_detects_revocation(run):
    step = "Replace the TELEGRAM_BOT_TOKEN credential for telegram."
    with run(token=None, stored_token=TOKEN, access=False) as (core, c, block, bot, _):
        async def poll():
            await until(lambda: bot.calls["getUpdates"])
            assert step not in core.status()["next_steps"]
            bot.updates.put_nowait(httpx.Response(401, json={"ok": False, "error_code": 401}))
            await until(lambda: step in core.status()["next_steps"])
            assert not block.connected()
        c.portal.call(poll)


def test_claim_saves_token_and_reconnects_and_status_orders_remaining_setup(run):
    bot = FakeBotAPI()
    bot.privacy, bot.hidden = True, {GROUP}
    spaces = {"group": {"chats": [GROUP], "listen": [GROUP]}, "dm": {"owner_ids": [OWNER_ID]}}
    with run(token=None, bot=bot, spaces=spaces) as (core, c, block, _, _):
        assert block.missing() == ["no bot token: open the link from telegram_provision",
                                   "set blocks.telegram.spaces.group.owner_ids (DM the bot and look up your id in telegram_status)"]
        provision = payload(call(c, STATIC_KEY, "telegram_provision", {}))
        path = provision["link"].removeprefix(PUBLIC)
        form = c.get(path, headers=OWNER)
        assert form.status_code == 200, form.text
        csrf = form.text.split('name="csrf" value="')[1].split('"')[0]
        response = c.post(path, headers=OWNER, data={"csrf": csrf, "token": TOKEN})
        assert response.status_code == 200 and TOKEN not in response.text
        c.portal.call(until, block.connected)
        status = payload(call(c, STATIC_KEY, "telegram_status", {}))
        assert status["missing"] == ["in @BotFather: /setprivacy, choose the bot, Disable, then remove and re-add the bot to the group",
                                     f"add the bot to group chat {GROUP}",
                                     "set blocks.telegram.spaces.group.owner_ids (DM the bot and look up your id in telegram_status)"]
        setup = status["setup"]
        assert setup["privacy_mode"] is True and setup["token_source"] == "stored" and setup["claim_pending"] is False
        assert setup["bot_url"] == f"https://t.me/{BOT_NAME}" and setup["add_to_group_url"] == f"https://t.me/{BOT_NAME}?startgroup=swb"
        assert "/swb@<bot username>" in setup["steps"][2]
        assert TOKEN not in core.store.one("SELECT sealed FROM block_secrets")["sealed"]


def test_rejected_access_token_uses_existing_claim_and_reconnects(run):
    bot = FakeBotAPI()
    bot.rejected[REJECTED] = 401
    with run(token=None, bot=bot) as (core, client, block, _, _):
        provision = payload(call(client, STATIC_KEY, "telegram_provision", {}))
        path = provision["link"].removeprefix(PUBLIC)

        def save(path, token):
            form = client.get(path, headers=OWNER)
            assert form.status_code == 200
            csrf = form.text.split('name="csrf" value="')[1].split('"')[0]
            assert client.post(path, headers=OWNER, data={"csrf": csrf, "token": token}).status_code == 200

        save(path, REJECTED)
        client.portal.call(until, lambda: core.store.one("SELECT 1 FROM credential_rejections"))
        [notice] = core.inbox.read(owner="claude", since=0, advance=False)["items"]
        replacement = notice["text"].splitlines()[-1].removeprefix(PUBLIC)
        assert replacement.startswith("/claims/telegram/") and replacement != path
        save(replacement, TOKEN)
        client.portal.call(until, block.connected)
        assert client.get(replacement, headers=OWNER).status_code == 410
        assert notice["subject"] not in payload(call(client, STATIC_KEY, "switchboard_status", {}))["next_steps"]


@pytest.mark.parametrize("config,path", [
    ({"spaces": {"group": {"chats": [1]}, "dm": {}}}, "spaces.group.chats"),
    ({"spaces": {"group": {"chats": [str(GROUP)]}, "dm": {}}}, "spaces.group.chats"),
    ({"spaces": {"group": {"chats": [GROUP]}, "dm": {"chats": [GROUP]}}}, "spaces.dm.chats"),
    ({"dm_space": "unknown"}, "dm_space"),
    ({"persona_prefix": "false"}, "persona_prefix"),
    ({"ack_reaction": False}, "ack_reaction"),
    ({"token_env": 42}, "token_env"),
    ({"avatar": "https://example.test/icon.png"}, "avatar"),
])
def test_invalid_config_reports_precise_path(run, config, path):
    with pytest.raises(BlockError, match=rf"blocks\.telegram\.{path}"):
        with run(token=None, **config):
            pytest.fail("invalid config accepted")
