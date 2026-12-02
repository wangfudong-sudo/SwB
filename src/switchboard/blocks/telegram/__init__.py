"""Telegram messages in via long polling, and Bot API replies out. Telegram topics stay transport metadata."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import html
import json
import logging
import mimetypes
import re
from collections import deque
from dataclasses import dataclass, replace
from functools import partial
from hashlib import sha256
from io import BytesIO
from pathlib import PurePosixPath
from time import monotonic
from typing import Any, AsyncIterator, Iterator

from PIL import Image

from ...chat import RETENTION_S, ChatBlock, Incoming, Persona
from ...chat_routing import COMMAND_DESCRIPTIONS, ChannelCaps, TransportHealth, channel_notice, problem_key
from ...core import ATTACHMENT_MAX_FILE_CHARS, CoreError, Switchboard, checked_attachments
from ...env import env_value
from ...i18n import owner_locale, t
from ...notice_title import NoticeTitle
from .. import BlockError, Manifest
from .api import BotAPI, TelegramError, TelegramFileTooLarge

log = logging.getLogger("switchboard.blocks.telegram")
COMMAND = re.compile(r"/([a-z0-9_]+)(?:@([a-z0-9_]+))?(?=\s|$)", re.I)
USERNAME = re.compile(r"[A-Za-z0-9_]{1,32}")
OFFSET_TTL_S = 6 * 86400
MAX_TEXT = 4096
POLL_CONFLICT_RETRY_S = 36
POLL_CONFLICT_WINDOW_S = 10 * 60
RECEIVER_CONFLICT = "This bot already sends messages to another program. Create a new bot for SwB in BotFather."
MAX_FILE_BYTES = ATTACHMENT_MAX_FILE_CHARS // 4 * 3
SCHEMA = """
CREATE TABLE IF NOT EXISTS telegram_offsets (block TEXT NOT NULL, bot INTEGER NOT NULL, next_id INTEGER NOT NULL,
  at REAL NOT NULL, PRIMARY KEY (block, bot));
CREATE TABLE IF NOT EXISTS telegram_topics (block TEXT NOT NULL, chat TEXT NOT NULL, message TEXT NOT NULL,
  topic INTEGER NOT NULL, at REAL NOT NULL, PRIMARY KEY (block, chat, message));
CREATE TABLE IF NOT EXISTS telegram_topic_names (block TEXT NOT NULL, chat TEXT NOT NULL, topic INTEGER NOT NULL,
  name TEXT NOT NULL, PRIMARY KEY (block, chat, topic));
"""


def _address(text: str, entities: list[dict[str, Any]], bot_id: int, username: str) -> tuple[bool, str]:
    stripped = text.lstrip()
    command = COMMAND.match(stripped)
    if command:
        name, bot = command.groups()
        matching_bot = not bot or bot.casefold() == username.casefold()
        native_entity = any(isinstance(e, dict) and e.get("type") == "bot_command" and e.get("offset") == len(text) - len(stripped)
                            and e.get("length") == command.end() for e in entities)
        if name.casefold() in COMMAND_DESCRIPTIONS and matching_bot:
            return bool(bot or native_entity), stripped
        if (bot or "").lower() == username.lower() or (bot is None and name.lower() == "swb"):
            return True, stripped[command.end():].lstrip()
    if not entities:
        return False, text
    encoded = text.encode("utf-16-le")
    leading = len(encoded) - len(stripped.encode("utf-16-le"))
    mention = False
    for entity in entities:
        if not isinstance(entity, dict) or (kind := entity.get("type")) not in ("mention", "text_mention"):
            continue
        offset, length = entity.get("offset"), entity.get("length")
        if type(offset) is not int or type(length) is not int or offset < 0 or length <= 0:
            continue
        start, end = 2 * offset, 2 * (offset + length)
        if kind == "mention":
            ours = encoded[start:end].decode("utf-16-le", errors="ignore").lower() == f"@{username.lower()}"
        else:
            user = entity.get("user")
            ours = isinstance(user, dict) and user.get("id") == bot_id
        if ours:
            mention = True
            if start == leading:
                return True, encoded[end:].decode("utf-16-le", errors="ignore").lstrip()
    return mention, text


def _chunks(text: str, prefix: str | None) -> Iterator[str]:
    if prefix is None:
        for i in range(0, len(text), MAX_TEXT):
            yield text[i:i + MAX_TEXT]
        return
    chunk, size = [prefix], len(prefix)
    for char in text:
        escaped = html.escape(char)
        if size + len(escaped) > MAX_TEXT:
            yield "".join(chunk)
            chunk, size = [], 0
        chunk.append(escaped)
        size += len(escaped)
    yield "".join(chunk)


@dataclass(frozen=True)
class IncomingFile:
    id: str
    name: str
    media_type: str
    size: int | None


def _positive_int(value: Any) -> int:
    return value if type(value) is int and value > 0 else 0


def _incoming_file(raw: dict[str, Any], message: int) -> IncomingFile | None:
    if isinstance(file := raw.get("document"), dict):
        name = file.get("file_name")
        name = PurePosixPath(name.replace("\\", "/")).name.strip() if isinstance(name, str) else ""
        name = name or f"document-{message}"
        mime = file.get("mime_type")
        if not isinstance(mime, str) or not re.fullmatch(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+", mime):
            mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
    elif isinstance(photos := raw.get("photo"), list) and (sizes := [photo for photo in photos if isinstance(photo, dict)]):
        file = max(sizes, key=lambda p: (_positive_int(p.get("width")) * _positive_int(p.get("height")), _positive_int(p.get("file_size"))))
        name, mime = f"photo-{message}.jpg", "image/jpeg"
    else:
        return None
    file_id = file.get("file_id")
    size = file.get("file_size")
    return IncomingFile(file_id if isinstance(file_id, str) else "", name, mime, size if type(size) is int and size >= 0 else None)


class TelegramBlock(ChatBlock):
    platform = "telegram"
    caps = ChannelCaps(dm=True, groups=True, threads=True, mentions=True, native_commands="telegram", edit=True,
                       reactions=True, attachments_in=False, attachments_out=False, typing=True, persona=False,
                       owner_only=False, max_text=MAX_TEXT)
    typing_interval = 4.5
    connect_kinds = ("telegram",)
    manifest = Manifest(id="telegram", title="Telegram", kind="both", level_out="L3", level_in="events",
                        verbs={"reply": "reply"}, tools=("post", "status", "provision"),
                        secrets=("TELEGRAM_BOT_TOKEN",), network=("api.telegram.org",))
    token_re = re.compile(r"[0-9]{5,16}:[A-Za-z0-9_-]{30,64}")
    token_hint = "From @BotFather: /newbot (or /token for an existing bot), then copy the HTTP API token."

    def __init__(self, core: "Switchboard", config: dict[str, Any]):
        super().__init__(core, config)
        where = f"blocks.{self.name}"
        if "token_env" in config and (not isinstance(config["token_env"], str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", config["token_env"])):
            raise BlockError(f"{where}.token_env: expected an environment variable name")
        self.ack_reaction = config.get("ack_reaction", "👀")
        if self.ack_reaction is not None and (not isinstance(self.ack_reaction, str) or not self.ack_reaction.strip()):
            raise BlockError(f"{where}.ack_reaction: expected an emoji or null")
        self.persona_prefix = config.get("persona_prefix", True)
        if not isinstance(self.persona_prefix, bool):
            raise BlockError(f"{where}.persona_prefix: expected true or false")
        self.dm_space = config.get("dm_space", next(iter(self.spaces), None))
        if "dm_space" in config and (not isinstance(self.dm_space, str) or self.dm_space not in self.spaces):
            raise BlockError(f"{where}.dm_space: expected a configured space label")
        self._groups: dict[int, str] = {}
        for label, raw in (self.config.get("spaces") or {}).items():
            key = f"{where}.spaces.{label}.chats"
            ids = raw.get("chats", [])
            if not isinstance(ids, list) or any(type(chat) is not int or chat >= 0 for chat in ids):
                raise BlockError(f"{key}: expected a list of negative integer Telegram group chat ids")
            for chat in ids:
                if chat in self._groups:
                    raise BlockError(f"{key}: chat {chat} is already listed in {self._groups[chat]}")
                self._groups[chat] = label
        core.store.db.executescript(SCHEMA)
        conflict = core.store.one("SELECT value FROM block_state WHERE block = ? AND key = 'receiver_conflict'", (self.name,))
        self._receiver_conflict = conflict["value"] if conflict else None
        self._api = BotAPI(config.get("transport"), self._credential_result)
        self._bot: dict[str, Any] | None = None
        self._privacy: bool | None = None
        self._online = self._rejected = self._running = False
        self._unseen: set[int] = set()
        self._seen: dict[int, dict[str, Any]] = {}
        self._group_names: dict[int, str] = {}
        self._connection: asyncio.Task[None] | None = None
        self._connection_lock = asyncio.Lock()
        self._poll_health = TransportHealth(core, self.name, "connection", "poll")

    @property
    def token_env(self) -> str:
        return self.config.get("token_env", "TELEGRAM_BOT_TOKEN")

    def connected(self) -> bool:
        return self._online

    def _credential_result(self, token: str, accepted: bool) -> None:
        if (not accepted or self._rejected) and token == self.token():
            self._rejected = not accepted
        self.report_bot_credential(token, accepted)

    def missing(self) -> list[str]:
        if issue := self.next_step():
            return [issue]
        steps = []
        if not self.token():
            steps.append(f"no bot token: open the link from {self.name}_provision")
        if self._rejected:
            steps.append(f"Telegram rejected the bot token. Open a new token link from {self.name}_provision.")
        if self._privacy and any(self.core.modes.resolve(self.name, label, str(chat))[0] in ("watch", "assist", "triage")
                                 for chat, label in self._groups.items()):
            steps.append("in @BotFather: /setprivacy, choose the bot, Disable, then remove and re-add the bot to the group")
        steps.extend(f"add the bot to {label} chat {chat}" for chat, label in self._groups.items() if chat in self._unseen)
        steps.extend(f"set blocks.{self.name}.spaces.{s.label}.owner_ids (DM the bot and look up your id in {self.name}_status)"
                     for s in self.spaces.values() if not s.owner_ids)
        return steps

    def next_step(self) -> str | None:
        issue = self.receiver_issue_display()
        if issue is None:
            return None
        _, args = issue
        if args.get("variable"):
            return f"{RECEIVER_CONFLICT} Open a new token link from {self.name}_provision and save the new token."
        return RECEIVER_CONFLICT

    def _has_receiver_conflict(self) -> bool:
        return bool(self._receiver_conflict and (token := self.token()) and self._receiver_conflict == sha256(token.encode()).hexdigest())

    def receiver_issue_display(self) -> tuple[str, dict[str, str]] | None:
        if not self._has_receiver_conflict():
            return None
        if env_value(self.core.cfg.env, self.token_env):
            return "connections.telegram.receiverConflictEnv", {"variable": self.token_env}
        return "connections.telegram.receiverConflict", {}

    def status(self) -> dict[str, Any]:
        status = super().status()
        status["transport_health"] = self._poll_health.status()
        if self._has_receiver_conflict():
            status["connected"] = False
            status["state"] = "in_use_elsewhere"
        return status

    async def _has_webhook(self, token: str) -> bool:
        info = await self._api.call(token, "getWebhookInfo", retry=False)
        if not isinstance(info, dict) or not isinstance(info.get("url"), str):
            raise TelegramError("getWebhookInfo", "invalid webhook info")
        return bool(info["url"])

    async def token_claim_error(self, token: str) -> str | None:
        try:
            return RECEIVER_CONFLICT if await self._has_webhook(token) else None
        except TelegramError as exc:
            if exc.code in (401, 404):
                return None
            return "Try the token link again when Telegram is available."

    def _stop_for_receiver_conflict(self, token: str, receiver: str) -> None:
        self._online = False
        if not self._running:
            return
        fingerprint = sha256(token.encode()).hexdigest()
        self.core.store.x("INSERT OR REPLACE INTO block_state (block, key, value) VALUES (?, 'receiver_conflict', ?)",
                          (self.name, fingerprint))
        self._receiver_conflict = fingerprint
        self.core.audit.record(origin="system", source=self.name, client="telegram", destination=self.name,
                               action="receiver_conflict", outcome="refused", detail=receiver)

    def get_token_steps(self) -> list[str]:
        return ["Create a bot in @BotFather with /newbot."]

    def setup(self) -> dict[str, Any]:
        url = f"https://t.me/{self._bot['username']}" if self._bot else None
        return {"bot_father_url": "https://t.me/BotFather", "bot_url": url,
                "add_to_group_url": f"{url}?startgroup=swb" if url else None, "bot": dict(self._bot) if self._bot else None,
                "privacy_mode": self._privacy, "token_source": "env" if env_value(self.core.cfg.env, self.token_env) else
                ("stored" if self.token() else None), "claim_pending": self.claim_pending(),
                "seen_chats": list(reversed(self._seen.values())),
                "steps": [*self.get_token_steps(),
                          f"Open the token link from {self.name}_provision and paste the token.",
                          f"Add the bot to the group, send /swb@<bot username>, then copy the id from {self.name}_status into chats.",
                          f"DM the bot, find your id in {self.name}_status, and add it to owner_ids."]}

    def space_candidates(self, project: str | None) -> list[dict[str, Any]]:
        from ...targets import slugify

        out = []
        for chat in reversed(self._seen.values()):
            if chat["type"] == "private" or chat["id"] in self._groups or chat["id"] >= 0:
                continue
            name = chat.get("title") or str(chat["id"])
            raw = {"chats": [chat["id"]], **({"project": project} if project else {})}
            out.append({"name": name, "settings": {"spaces": {slugify(name) or f"group{-chat['id']}": raw}}})
        return out

    def owner_candidates(self) -> list[tuple[str, str | None]]:
        return [(str(chat["id"]), chat.get("title")) for chat in reversed(self._seen.values()) if chat["type"] == "private"]

    @contextlib.asynccontextmanager
    async def _telegram_lifespan(self) -> AsyncIterator[None]:
        try:
            async with super().lifespan():
                self._running = bool(self.config.get("connect", True))
                await self.secret_saved("bot_token")
                try:
                    yield
                finally:
                    self._running = False
                    await self.secret_saved("bot_token")
        finally:
            await self._api.aclose()

    def lifespan(self) -> contextlib.AbstractAsyncContextManager[None]:
        return self._telegram_lifespan()

    async def secret_saved(self, name: str) -> None:
        if name != "bot_token":
            return
        async with self._connection_lock:
            if self._connection is not None:
                self._connection.cancel()
                await asyncio.gather(self._connection, return_exceptions=True)
                self._connection = None
            self._bot, self._privacy = None, None
            self._online = self._rejected = False
            self._unseen.clear()
            if self._running and (token := self.token()):
                self._connection = asyncio.create_task(self._connect(token), name=f"{self.name}-poll")

    async def _connect(self, token: str) -> None:
        await self.core.updates.wait_until_live()
        if not self.token_re.fullmatch(token):
            self._rejected = True
            self._poll_health.failure()
            return
        delay, next_check = 1, 0.0
        clock = asyncio.get_running_loop().time
        conflicts: deque[float] = deque()
        while self._running:
            try:
                if self._bot is None:
                    me = await self._api.call(token, "getMe")
                    if not isinstance(me, dict) or type(me.get("id")) is not int:
                        raise TelegramError("getMe", "invalid bot identity")
                    username = me.get("username")
                    if not isinstance(username, str) or not USERNAME.fullmatch(username):
                        raise TelegramError("getMe", "invalid bot username")
                    if await self._has_webhook(token):
                        self._poll_health.failure()
                        self._stop_for_receiver_conflict(token, "webhook")
                        return
                    self._bot = {"id": me["id"], "username": username, "name": me.get("first_name")}
                    self._privacy = not me.get("can_read_all_group_messages", False)
                    identity = self.core.bot_identities.get(self.name)
                    if not identity or not identity.icon:
                        await self.apply_avatar(me["id"], partial(self._set_avatar, token))
                    with contextlib.suppress(Exception):
                        await self.register_commands()
                    next_check = 0
                if clock() >= next_check:
                    for chat in self._groups:
                        try:
                            await self._api.call(token, "getChat", chat_id=chat)
                        except TelegramError as exc:
                            if exc.credential_rejected:
                                raise
                            self._unseen.add(chat)
                        else:
                            self._unseen.discard(chat)
                    self.core.store.x("DELETE FROM telegram_topics WHERE block = ? AND at < ?", (self.name, self.core.clock() - RETENTION_S))
                    next_check = clock() + 60
                if self.refreshed_at is None:
                    await self.refresh()
                if not conflicts and self.next_step() is None:
                    self._online = True
                count = await self._poll(token, self._bot["id"], self._bot["username"])
                self._poll_health.success()
                self._online = self._running
                delay = 1
                if not count:
                    await asyncio.sleep(0.1)
            except TelegramError as exc:
                self._online = False
                self._poll_health.failure()
                if exc.method == "getUpdates" and exc.code == 409:
                    now = monotonic()
                    with contextlib.suppress(TelegramError):
                        if await self._has_webhook(token):
                            self._stop_for_receiver_conflict(token, "webhook")
                            return
                    while conflicts and now - conflicts[0] >= POLL_CONFLICT_WINDOW_S:
                        conflicts.popleft()
                    conflicts.append(now)
                    if len(conflicts) >= 3:
                        self._stop_for_receiver_conflict(token, "polling")
                        return
                    await asyncio.sleep(POLL_CONFLICT_RETRY_S)
                    continue
                if exc.code in (401, 404):
                    self._bot, self._privacy = None, None
                if exc.credential_rejected:
                    return
                log.warning("%s connection: %s", self.name, exc)
                await asyncio.sleep(max(delay, exc.retry_after or 0))
                delay = min(2 * delay, 60)
            except Exception:
                self._online = False
                self._poll_health.failure()
                log.warning("%s connection: update processing failed", self.name)
                await asyncio.sleep(delay)
                delay = min(2 * delay, 60)

    async def _set_avatar(self, token: str, data: bytes) -> None:
        out = BytesIO()
        with Image.open(BytesIO(data)) as image:
            image.convert("RGB").save(out, "JPEG", quality=92)
        await self._api.multipart(token, "setMyProfilePhoto", data={"photo": json.dumps({"type": "static", "photo": "attach://p"})},
                                  files={"p": ("avatar.jpg", out.getvalue(), "image/jpeg")})

    async def update_bot_identity(self, name: str | None, icon: bytes | None, *,
                                  space: str | None = None, reset: bool = False) -> None:
        if space is not None:
            raise BlockError("Telegram bot identity applies to every chat.")
        async with self._connection_lock:
            token = self.token()
            if not token:
                raise BlockError("Connect a Telegram bot token.")
            if name is not None:
                await self._api.call(token, "setMyName", retry=False, name=name)
                if self._bot is not None:
                    self._bot["name"] = name
            if icon is not None:
                await self._set_avatar(token, icon)

    async def _poll(self, token: str, bot_id: int, username: str) -> int:
        row = self.core.store.one("SELECT next_id FROM telegram_offsets WHERE block = ? AND bot = ? AND at > ?",
                                  (self.name, bot_id, self.core.clock() - OFFSET_TTL_S))
        offset = row["next_id"] if row else 0
        updates = await self._api.call(token, "getUpdates", retry=False, offset=offset, timeout=50, allowed_updates=["message"])
        if not isinstance(updates, list):
            raise TelegramError("getUpdates", "invalid update list")
        if self._running and self._receiver_conflict:
            self.core.store.x("DELETE FROM block_state WHERE block = ? AND key = 'receiver_conflict' AND value = ?",
                              (self.name, self._receiver_conflict))
            self._receiver_conflict = None
        batch = sorted((u for u in updates if isinstance(u, dict) and type(u.get("update_id")) is int), key=lambda u: u["update_id"])
        for update in batch:
            if update["update_id"] < offset:
                continue
            if isinstance(update.get("message"), dict):
                await self._receive(update["message"], bot_id, username)
            offset = update["update_id"] + 1
            self.core.store.x("INSERT OR REPLACE INTO telegram_offsets(block, bot, next_id, at) VALUES (?,?,?,?)",
                              (self.name, bot_id, offset, self.core.clock()))
        return len(batch)

    async def _receive(self, raw: dict[str, Any], bot_id: int, username: str) -> None:
        sender, chat = raw.get("from"), raw.get("chat")
        if not isinstance(chat, dict):
            return
        sender = sender if isinstance(sender, dict) else {}
        user, channel, mid = sender.get("id"), chat.get("id"), raw.get("message_id")
        if user == bot_id or type(channel) is not int or type(mid) is not int or mid <= 0:
            return
        kind = chat.get("type")
        dm = kind == "private"
        if (dm and channel != user) or (not dm and kind not in ("group", "supergroup")):
            return
        space = self.dm_space if dm else self._groups.get(channel)
        if dm or space is None:
            self._seen.pop(channel, None)
            self._seen[channel] = {"id": channel, "title": chat.get("title") or chat.get("first_name"), "type": kind}
            if len(self._seen) > 20:
                self._seen.pop(next(iter(self._seen)))
        if space and not dm:
            created, edited = raw.get("forum_topic_created"), raw.get("forum_topic_edited")
            topic_info = created or edited
            topic = raw.get("message_thread_id", mid if created else None)
            if isinstance(topic_info, dict) and isinstance(name := topic_info.get("name"), str) and name.strip() and type(topic) is int and topic > 0:
                self.core.store.x("INSERT INTO telegram_topic_names(block, chat, topic, name) VALUES (?,?,?,?) "
                                  "ON CONFLICT(block, chat, topic) DO UPDATE SET name = excluded.name",
                                  (self.name, str(channel), topic, name.strip()[:128]))
        text = raw.get("text") or raw.get("caption")
        if type(user) is not int or user <= 0:
            return
        file = _incoming_file(raw, mid)
        if not isinstance(text, str):
            text = ""
        if not text.strip() and file is None:
            return
        attachment_only = not text.strip()
        original = text
        forwarded = "forward_origin" in raw or "forward_date" in raw
        if forwarded:
            mention, addressed_command, raw_text = False, None, None
        else:
            entities = raw.get("entities") or raw.get("caption_entities")
            mention, text = _address(original, entities if isinstance(entities, list) else [], bot_id, username)
            addressed_command = COMMAND.match(original.lstrip())
            raw_text = original if addressed_command else text
        topic = raw.get("message_thread_id")
        mode_channel = f"{channel}:{topic}" if raw.get("is_topic_message") and type(topic) is int and topic > 1 else None
        reply = raw.get("reply_to_message")
        reply_to = reply.get("message_id") if isinstance(reply, dict) else None
        replied_to = reply.get("from") if isinstance(reply, dict) else None
        bot_reply = type(reply_to) is int and isinstance(replied_to, dict) and replied_to.get("id") == bot_id
        if not sender.get("is_bot") and (dm or mention or (bot_reply and not forwarded)):
            key = problem_key(self.name, "dm" if dm else str(channel), "placement")
            if space is not None:
                self.core.owner_notice_clear(key)
            elif any(str(user) in self.owners(s) for s in self.spaces.values()):
                hint, args = ("owner.telegram.placementDm", {}) if dm else ("owner.telegram.placementGroup", {"channel": channel})
                if channel_notice(self.core, key, NoticeTitle("telegramSpaceSetup", "Telegram space setup"), t(hint, locale="en", **args)):
                    with contextlib.suppress(BlockError):
                        if private := await self.open_dm("", str(user)):
                            await self.post("", private, t(hint, locale=owner_locale(self.core), **args))
        if space is None:
            return
        name = " ".join(n for n in (sender.get("first_name"), sender.get("last_name")) if n) or sender.get("username")
        internal = str(channel).removeprefix("-100") if kind == "supergroup" else ""
        link = f"https://t.me/c/{internal}/{mid}" if internal.isdecimal() else None
        msg = Incoming(space=space, channel=str(channel), message=str(mid), user=str(user), text=text, user_name=name,
                       channel_name=chat.get("title"), is_bot=bool(sender.get("is_bot")), mention=mention, dm=dm,
                       reply_to=str(reply_to) if type(reply_to) is int else None, link=link, mode_channel=mode_channel,
                       thread=str(topic) if mode_channel and not (addressed_command and addressed_command[1].casefold() == "swb") else None,
                       raw_text=raw_text, bot_handle=username, forwarded=forwarded)
        if file is None:
            await self.ingest(msg)
        else:
            await self.ingest(msg, load_attachments=partial(self._load_attachment, msg, file), attachment_only=attachment_only)

    def caps_for(self, chat: str) -> ChannelCaps:
        return replace(self.caps, reactions=self.ack_reaction is not None)

    async def register_commands(self) -> None:
        if token := self.token():
            locale = owner_locale(self.core)
            await self._api.call(token, "setMyCommands", retry=False,
                                 commands=[{"command": name, "description": t(key, locale=locale)} for name, key in COMMAND_DESCRIPTIONS.items()])

    async def typing(self, space: str, chat: str) -> None:
        channel, _, topic = chat.partition(":")
        if token := self.token():
            await self._api.call(token, "sendChatAction", retry=False, chat_id=int(channel), action="typing",
                                 **({"message_thread_id": int(topic)} if topic else {}))

    async def _load_attachment(self, msg: Incoming, file: IncomingFile) -> list[dict[str, Any]] | None:
        token = self.token()
        if not token or not self.token_re.fullmatch(token):
            raise BlockError("Telegram needs a valid bot token")
        name = file.name.replace(token, "[redacted]")
        try:
            data = await self._api.download(token, file.id, size=file.size, limit=MAX_FILE_BYTES)
            return checked_attachments([{"name": name, "media_type": file.media_type, "base64": base64.b64encode(data).decode("ascii")}])
        except TelegramFileTooLarge as exc:
            size = f"{'at least ' if exc.partial else ''}{exc.size:,} bytes"
            reason = f"file size {size} exceeds the limit of {MAX_FILE_BYTES:,} bytes ({ATTACHMENT_MAX_FILE_CHARS:,} Base64 characters)."
        except TelegramError as exc:
            reason = f"download failed ({exc})."
        except CoreError as exc:
            reason = str(exc)
        await self.post(msg.space, msg.channel, f"Could not deliver {name}: {reason}", reply_to=msg.message)
        return None

    def record_message(self, msg: Incoming) -> None:
        if msg.channel_name and not msg.dm:
            self._group_names[int(msg.channel)] = msg.channel_name
        if msg.mode_channel:
            self._save_topic(msg.channel, msg.message, int(msg.mode_channel.rsplit(":", 1)[1]))

    def _save_topic(self, channel: str, message: str, topic: int) -> None:
        self.core.store.x("INSERT OR REPLACE INTO telegram_topics(block, chat, message, topic, at) VALUES (?,?,?,?,?)",
                          (self.name, channel, message, topic, self.core.clock()))

    def topic_name(self, chat: str, topic: int) -> str | None:
        row = self.core.store.one("SELECT name FROM telegram_topic_names WHERE block = ? AND chat = ? AND topic = ?",
                                  (self.name, chat, topic))
        return row["name"] if row else None

    async def post(self, space: str, channel: str, text: str, *, root: str | None = None, reply_to: str | None = None,
                   persona: Persona | None = None, require_reply: bool = False) -> str | list[str]:
        token = self.token()
        if not token or not self.token_re.fullmatch(token):
            raise BlockError("Telegram needs a valid bot token")
        ref = reply_to or root
        try:
            chat_id, reply_id = int(channel), int(ref) if ref else None
        except ValueError:
            raise BlockError("Telegram chat and message ids must be integers") from None
        params: dict[str, Any] = {"chat_id": chat_id, "link_preview_options": {"is_disabled": True}}
        topic = None
        if reply_id is not None:
            params["reply_parameters"] = {"message_id": reply_id, "allow_sending_without_reply": not require_reply}
            found = self.core.store.one("SELECT topic FROM telegram_topics WHERE block = ? AND chat = ? AND message IN (?,?) ORDER BY message = ? DESC",
                                        (self.name, str(chat_id), str(reply_id), root, str(reply_id)))
            if found:
                topic = found["topic"]
                params["message_thread_id"] = topic
        prefix = None
        if self.persona_prefix and persona is not None:
            prefix = f"<b>{html.escape(persona.name)}</b>\n"
            if len(prefix) >= MAX_TEXT:
                raise BlockError("Telegram persona name is too long")
            params["parse_mode"] = "HTML"
        ids = []
        for chunk in _chunks(text, prefix):
            if not chunk.strip():
                continue
            result = await self._api.call(token, "sendMessage", text=chunk, **params)
            if not isinstance(result, dict) or type(result.get("message_id")) is not int:
                raise TelegramError("sendMessage", "invalid message id")
            mid = str(result["message_id"])
            if topic:
                self._save_topic(channel, mid, topic)
            ids.append(mid)
        if not ids:
            raise BlockError("Telegram message text is empty")
        return ids[0] if len(ids) == 1 else ids

    async def open_dm(self, space: str, user: str) -> str | None:
        return user if re.fullmatch(r"[1-9][0-9]{0,23}", user) else None

    async def ack(self, msg: Incoming) -> None:
        if self.ack_reaction and (token := self.token()) and self.token_re.fullmatch(token):
            with contextlib.suppress(TelegramError):
                await self._api.call(token, "setMessageReaction", retry=False, chat_id=int(msg.channel), message_id=int(msg.message),
                                     reaction=[{"type": "emoji", "emoji": self.ack_reaction}])
