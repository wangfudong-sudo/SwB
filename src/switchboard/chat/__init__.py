"""Chat blocks: one platform-neutral core for chat platforms that are both a way in and a way out (Discord, Telegram).

A chat block subclasses ChatBlock and implements its transport: connect and turn platform events into Incoming
messages (ingest), post text (post), open a DM with the owner (open_dm) and optionally acknowledge (ack). Everything
about who a message is from and where it may go lives here, the same rules as the Slack block:

- Owner trust comes from platform ids (spaces.<label>.owner_ids). Known ids affect admission, while every non-owner's
  text is wrapped in switchboard's untrusted header and delimiters.
- A message is addressed to switchboard when it mentions the bot, is a DM, or replies in a thread switchboard started
  or answered. "@swb <slug> ..." picks a target; otherwise the thread's earlier target, else the space's default_target.
- Visibility: the owner reaches everything; anyone else only a channel and target that are both shared. A non-owner's
  message to something private is filed as context, never delegated or answered.
- Channel modes decide what to drop, store for a digest, or dispatch to a restricted handle.
- Outgoing posts: replies relay the final answer back in the thread under the target's persona where the platform
  allows it. A private target in a shared channel answers in the owner's DM unless the owner asked in that thread.
  bot_posts_per_hour caps bot posts per thread, and every routed message and reply counts toward the core's turn_cap.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import asdict, dataclass, replace
from functools import partial
from typing import TYPE_CHECKING, Any

from ..auth import Principal
from ..blocks import Action, Address, Block, BlockError, Call
from ..chat_routing import (Agents, Ambiguous, ChannelCaps, Hit, Literal, Miss, OneOff, RoutingStore, Selection, TransportHealth, Use, Who as WhoCommand,
                            ambiguous_answer, answer_command, away_answer, channel_notice, continue_conversation, migrate as migrate_routing,
                            no_route_answer, parse_command, problem_key, relay_batch, relay_followup, relay_handle, resolve_name, resolve_target, target_for, wake_outcome)
from ..claims import CLAIM_TTL_S
from ..deployment import OWNER_KEY
from ..env import env_value
from ..i18n import owner_locale, t as translate
from ..inbox import CONTEXT_NOTE
from ..modes import PROVIDERS, ChatDrop, chat_target_drop
from ..notice_title import NoticeTitle
from ..slack.config import AVATAR_RE
from ..subject import display_subject, subject, wake_text
from ..targets import CAPTAIN_SLUG, captain_selection_error
from ..trust import frame_sender
from ..visibility import Who
from .claims import ClaimError, Claims

if TYPE_CHECKING:
    from ..core import Switchboard

log = logging.getLogger("switchboard.chat")

LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,79}")
SLUG_RE = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9-]{0,39})(?:[:,]|\s+|$)")
SCHEMA = """
CREATE TABLE IF NOT EXISTS chat_events (block TEXT NOT NULL, space TEXT NOT NULL, channel TEXT NOT NULL, message TEXT NOT NULL, at REAL NOT NULL,
  PRIMARY KEY (block, space, channel, message));
CREATE TABLE IF NOT EXISTS chat_threads (block TEXT NOT NULL, space TEXT NOT NULL, channel TEXT NOT NULL, root TEXT NOT NULL, target TEXT NOT NULL,
  at REAL NOT NULL, PRIMARY KEY (block, space, channel, root));
CREATE TABLE IF NOT EXISTS chat_sent (block TEXT NOT NULL, space TEXT NOT NULL, channel TEXT NOT NULL, message TEXT NOT NULL, root TEXT NOT NULL,
  part INTEGER NOT NULL DEFAULT 0, at REAL NOT NULL, PRIMARY KEY (block, space, channel, message));
CREATE TABLE IF NOT EXISTS chat_relays (handle TEXT PRIMARY KEY, block TEXT NOT NULL, space TEXT NOT NULL, channel TEXT NOT NULL, root TEXT NOT NULL,
  reply_to TEXT, target TEXT NOT NULL, trust TEXT NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS chat_mailbox_replies (handle TEXT NOT NULL, root TEXT NOT NULL, message TEXT NOT NULL, target TEXT NOT NULL,
  trust TEXT NOT NULL, prefix_first INTEGER NOT NULL, PRIMARY KEY (handle, message));
CREATE TABLE IF NOT EXISTS block_state (block TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (block, key));
"""
RETENTION_S = 14 * 86400
TERMINAL_RELAY_STATES = frozenset({"final", "error", "cancelled", "canceled", "expired", "failed", "closed", "complete", "completed", "done"})


def migrate(store: Any) -> None:
    store.db.executescript(SCHEMA)
    if "part" not in {r["name"] for r in store.q("PRAGMA table_info(chat_sent)")}:
        store.x("ALTER TABLE chat_sent ADD COLUMN part INTEGER NOT NULL DEFAULT 0")
    migrate_routing(store)


@dataclass(frozen=True)
class Space:
    """One connected server, group set or bot account on a platform, under a label of the owner's choosing."""

    label: str
    owner_ids: frozenset[str]
    known: dict[str, str]
    listen: frozenset[str]
    default_target: str | None
    project: str | None
    channel_projects: dict[str, str | None]
    bot_posts_per_hour: int
    match: dict[str, str]
    command_senders: frozenset[str] = frozenset()


@dataclass
class Incoming:
    """A platform message, as the transport saw it. The transport strips the bot's own mention from text and sets
    mention/dm from platform data; the core decides trust, routing and visibility."""

    space: str
    channel: str
    message: str
    user: str
    text: str
    user_name: str | None = None
    channel_name: str | None = None
    is_bot: bool = False
    mention: bool = False
    dm: bool = False
    thread: str | None = None
    reply_to: str | None = None
    link: str | None = None
    mode_channel: str | None = None
    raw_text: str | None = None
    bot_handle: str | None = None
    forwarded: bool = False


@dataclass(frozen=True)
class Persona:
    id: str
    name: str
    icon_url: str | None = None
    avatar: str | None = None


class ChatBlock(Block):
    platform = ""
    caps: ChannelCaps | None = None
    typing_interval = 0.0
    """The platform name: the agent name events come from, the prefix of visibility ids (discord:<user id>)."""
    id_re = re.compile(r"^-?[0-9]{1,24}$")

    def __init__(self, core: "Switchboard", config: dict[str, Any]):
        super().__init__(core, config)
        avatar = config.get("avatar")
        if avatar is not None and (not isinstance(avatar, str) or not AVATAR_RE.fullmatch(avatar)):
            raise BlockError(f"blocks.{self.name}.avatar must be a file name like swb.png")
        self._avatar_status = {"file": avatar, "applied": False, "error": None}
        migrate(core.store)
        self.routing = RoutingStore(core.store)
        self._refresh_health = TransportHealth(core, self.name, "targets", "refresh")
        self.spaces = {label: self._space(label, raw) for label, raw in (config.get("spaces") or {}).items()}
        grants = config.get("agents") or {}
        if not isinstance(grants, dict):
            raise BlockError(f"blocks.{self.name}.agents must map agent name -> [space labels] or '*'")
        self.grants = {str(a).lower(): ("*",) if s == "*" else tuple(str(x) for x in (s or ())) for a, s in grants.items()}
        for agent, labels in self.grants.items():
            for label in labels:
                if label != "*" and label not in self.spaces:
                    raise BlockError(f"blocks.{self.name}.agents.{agent}: unknown space {label!r}")
        self.principal = Principal(source=self.platform, client_id=f"{self.platform}-block", kind=self.platform, origin=self.platform)
        self.claims = Claims(core, self.name)
        self.targets_by_slug: dict[str, dict[str, Any]] = {}
        self.captain_error = partial(captain_selection_error, (), {})
        self.refresh_s = float(config.get("refresh_minutes", 30)) * 60
        self.refreshed_at: float | None = None
        self._senders: dict[str, list[float]] = {}
        self._refresh_lock = asyncio.Lock()
        self._typing_tasks: dict[tuple[str, str, str], asyncio.Task[None]] = {}
        self._mailbox_reply_lock = asyncio.Lock()
        core.change_listeners.append(self.refresh)

    def _space(self, label: str, raw: Any) -> Space:
        where = f"blocks.{self.name}.spaces.{label}"
        if not LABEL_RE.match(label) or not isinstance(raw, dict):
            raise BlockError(f"{where}: the label must match {LABEL_RE.pattern} and the value must be a mapping")

        def ids(key: str) -> list[str]:
            values = raw.get(key)
            if values is not None and not isinstance(values, (list, tuple, set, frozenset)):
                raise BlockError(f"{where}.{key}: expected a list of {self.platform} ids")
            got = [str(x) for x in values or ()]
            bad = [x for x in got if not self.id_re.fullmatch(x)]
            if bad:
                raise BlockError(f"{where}.{key}: {', '.join(bad)} is not a {self.platform} id")
            return got

        known = raw.get("known") or {}
        if not isinstance(known, dict) or any(not self.id_re.match(str(k)) for k in known):
            raise BlockError(f"{where}.known must map {self.platform} user ids to names")
        cap = raw.get("bot_posts_per_hour", 20)
        if not isinstance(cap, int) or isinstance(cap, bool) or cap < 1:
            raise BlockError(f"{where}.bot_posts_per_hour must be an integer >= 1")
        channels = raw.get("channel_projects") or {}
        return Space(label=label, owner_ids=frozenset(ids("owner_ids")), known={str(k): str(v) for k, v in known.items()},
                     listen=frozenset(ids("listen")), default_target=str(raw["default_target"]).lower() if raw.get("default_target") else None,
                     project=str(raw["project"]) if raw.get("project") else None,
                     channel_projects={str(k): (str(v) if v else None) for k, v in channels.items()}, bot_posts_per_hour=cap,
                     match={str(k): str(v) for k, v in (raw.get("match") or {}).items()},
                     command_senders=frozenset(ids("command_senders")))

    # Transport, implemented per platform -------------------------------------------------------

    async def post(self, space: str, channel: str, text: str, *, root: str | None = None, reply_to: str | None = None,
                   persona: Persona | None = None) -> str | list[str]:
        """Post text and return the new message id, or every id in order when the platform split it. root is the thread
        to post in (the platform decides how)."""
        raise NotImplementedError

    async def open_dm(self, space: str, user: str) -> str | None:
        """The DM channel with a user, or None when the platform can't open one."""
        return None

    async def ack(self, msg: Incoming) -> None:
        """Optional: acknowledge an addressed message (a reaction)."""

    def caps_for(self, chat: str) -> ChannelCaps | None:
        return self.caps

    async def typing(self, space: str, chat: str) -> None:
        raise NotImplementedError

    async def register_commands(self) -> None:
        raise NotImplementedError

    def can_reply_to(self, space: str, channel: str, message: str) -> bool:
        return True

    def record_message(self, msg: Incoming) -> None:
        """Optional: record platform metadata for an admitted message."""

    def connected(self) -> bool:
        return False

    def missing(self) -> list[str]:
        """What the owner still has to do before this block works, in plain steps. Empty when ready."""
        return []

    def setup(self) -> dict[str, Any]:
        """Provisioning details for status: invite URLs, bot name, the claim link if one is open."""
        return {}

    def get_token_steps(self) -> list[str]:
        return []

    # Secrets -------------------------------------------------------------------------------------

    def secret(self, name: str, env: str | None) -> str | None:
        """A token from the environment (env names it) or, failing that, the one the owner entered through a claim link."""
        return (env_value(self.core.cfg.env, env) if env else None) or self.claims.get(name)

    async def secret_saved(self, name: str) -> None:
        """Called after the owner saves a token through a claim link: reconnect with it."""

    async def token_claim_error(self, token: str) -> str | None:
        """Return setup guidance when the owner needs a different token."""
        return None

    async def apply_avatar(self, bot_id: str | int, upload: Callable[[bytes], Awaitable[None]]) -> None:
        file = self._avatar_status["file"]
        if file is None:
            return
        error = "could not apply avatar"
        with contextlib.suppress(Exception):
            try:
                path = self.core.find_avatar(file)
                if path is None:
                    raise BlockError("avatar file not found")
                data = path.read_bytes()
                digest = hashlib.sha256(data).hexdigest()
                store, key = self.core.store, f"avatar:{bot_id}"
                row = store.one("SELECT value FROM block_state WHERE block = ? AND key = ?", (self.name, key))
                if row is None or row["value"] != digest:
                    await upload(data)
                    store.x("INSERT OR REPLACE INTO block_state (block, key, value) VALUES (?, ?, ?)", (self.name, key, digest))
            except BlockError as exc:
                error = str(exc)
            else:
                error = None
        if error is not None:
            log.warning("%s avatar %s: %s", self.name, file, error)
        self._avatar_status.update(applied=error is None, error=error)

    # Status ----------------------------------------------------------------------------------

    def problems(self) -> list[str]:
        out = [f"{self.name}: {m}" for m in self.missing()]
        if not self.spaces:
            out.append(f"{self.name}: no spaces configured (blocks.{self.name}.spaces)")
        for s in self.spaces.values():
            if not self.owners(s):
                out.append(f"{self.name} space {s.label}: no owner_ids, so nobody's messages are trusted as the owner's")
        return out

    def status(self) -> dict[str, Any]:
        return {"platform": self.platform, "connected": self.connected(), "missing": self.missing(), "setup": self.setup(),
                "avatar": dict(self._avatar_status),
                "spaces": {s.label: {"owners": len(self.owners(s)), "listen": sorted(s.listen), "default_target": s.default_target, "project": s.project}
                           for s in self.spaces.values()},
                "targets": len(self.targets_by_slug), "refreshed_at": self.refreshed_at,
                "refresh_health": self._refresh_health.status(),
                "modes": self.core.modes.status(block=self.name), **self.core.modes.chat_drop_status(self.name)}

    @property
    def online(self) -> bool:
        return self.connected()

    def page_rows(self) -> list[tuple[str, str, str, bool | None]]:
        missing = self.missing()
        return [(self.manifest.title, "; ".join(missing) or "connected" if self.connected() else "; ".join(missing) or "connecting",
                 "ready" if not missing and self.connected() else "needs setup" if missing else "offline", not missing and self.connected())]

    # Targets ---------------------------------------------------------------------------------

    @contextlib.asynccontextmanager
    async def _run(self) -> AsyncIterator[None]:
        tasks = [asyncio.create_task(self._refresh_loop(), name=f"{self.name}-targets"),
                 asyncio.create_task(self._relay_loop(), name=f"{self.name}-relay")]
        if self.caps:
            tasks.append(asyncio.create_task(self._pending_loop(), name=f"{self.name}-pending"))
        try:
            yield
        finally:
            tasks.extend(self._typing_tasks.values())
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def lifespan(self) -> contextlib.AbstractAsyncContextManager[None] | None:
        return self._run()

    async def _refresh_loop(self) -> None:
        while True:
            try:
                await self.refresh()
                self._refresh_health.success()
                self.core.store.x("DELETE FROM chat_events WHERE block = ? AND at < ?", (self.name, self.core.clock() - RETENTION_S))
            except asyncio.CancelledError:
                raise
            except Exception:
                self._refresh_health.failure()
                log.warning("%s targets refresh failed", self.name)
            await asyncio.sleep(self.refresh_s)

    async def refresh(self) -> None:
        async with self._refresh_lock:
            found = await self.core.targets(refresh=True)
            aliases = {str(k).lower(): str(v).lower() for k, v in (self.config.get("target_aliases") or {}).items()}
            self.targets_by_slug = {s: t for s, t in self.core.slug_map(found, aliases).items() if t.get("block") != self.name}
            if CAPTAIN_SLUG not in self.targets_by_slug:
                self.captain_error = partial(captain_selection_error, found, self.targets_by_slug)
            self.refreshed_at = self.core.clock()

    def persona_for(self, target: dict[str, Any] | None) -> Persona | None:
        if not target:
            return None
        if target["kind"] == "project":
            routed = self.core.route_address(self.platform, target["id"])
            target = next((t for t in self.targets_by_slug.values() if routed and t["address"] == str(routed)), None)
            if target is None:
                return None
        p = target.get("persona") or {}
        name = p.get("name") or target.get("name") or p.get("id")
        return Persona(id=p.get("id") or target["id"], name=str(name), icon_url=p.get("icon_url"), avatar=p.get("avatar_file")) if name else None

    # Intake ----------------------------------------------------------------------------------

    def owners(self, space: Space) -> frozenset[str]:
        return space.owner_ids

    def trust_of(self, space: Space, user: str) -> str:
        return "owner" if user in self.owners(space) else "known" if user in space.known else "external"

    def who(self, space: Space, user: str, trust: str) -> Who:
        return Who(owner=trust == "owner", id=f"{self.platform}:{user}", workspace=space.label)

    def channel_resources(self, space: str, channel: str, name: str | None) -> list[str]:
        alias = (name or "").lower()
        return [f"channel:{space}/{channel}", *([f"channel:{space}/#{alias}"] if NAME_RE.fullmatch(alias) else [])]

    def _root(self, msg: Incoming) -> tuple[str, bool]:
        """The thread a message belongs to, and whether switchboard started or answered it."""
        q = self.core.store.one
        if msg.reply_to:
            row = q("SELECT root FROM chat_sent WHERE block = ? AND space = ? AND channel = ? AND message = ?", (self.name, msg.space, msg.channel, msg.reply_to))
            if row is not None:
                return row["root"], True
        if scope := self._scope(msg):
            key = (self.name, msg.space, msg.channel, scope)
            ours = q("SELECT 1 FROM chat_threads WHERE block = ? AND space = ? AND channel = ? AND root = ? "
                     "UNION ALL SELECT 1 FROM chat_sent WHERE block = ? AND space = ? AND channel = ? AND message = ? LIMIT 1",
                     (*key, *key))
            return msg.message if self.platform == "telegram" else scope, ours is not None
        return msg.message, False

    def _scope(self, msg: Incoming) -> str:
        if self.caps is None:
            return msg.thread or ""
        if not self.caps.threads:
            return ""
        return msg.thread or (msg.mode_channel.rsplit(":", 1)[1] if self.platform == "telegram" and msg.mode_channel else "")

    def _drop(self, msg: Incoming, reason: ChatDrop, *, setup: str | None = None, project: str | None = None) -> None:
        self.core.modes.chat_drop(self.name, msg.space, msg.mode_channel or msg.thread or msg.channel, reason,
                                  dm=msg.dm, setup=setup, project=project)

    def may_command(self, space: Space, user: str) -> bool:
        return user in self.owners(space) or bool(self.caps and not self.caps.owner_only and user in space.command_senders)

    def _visible_target(self, who: Who, selector: str) -> bool:
        resources = self.core.target_visibility_resources(selector, slugs=self.targets_by_slug)
        return self.core.visibility.allows(who, *resources) if resources else False

    def _project(self, space: Space, msg: Incoming) -> str | None:
        return space.channel_projects.get(msg.channel, space.channel_projects.get(f"#{msg.channel_name}", space.project))

    def command_candidates(self, space: Space, user: str) -> dict[str, dict[str, Any]]:
        trust = self.trust_of(space, user)
        if trust == "owner":
            return self.targets_by_slug
        who = self.who(space, user, trust)
        return {slug: target for slug, target in self.targets_by_slug.items() if self._visible_target(who, slug)}

    def _selector(self, space: Space, msg: Incoming, project: str | None, *, explicit: str | None = None,
                  reply: str | None = None, sticky: bool = True) -> Selection:
        scope = self._scope(msg) if sticky else ""
        args = (self.name, msg.space, msg.channel)
        row = self.core.store.one("SELECT target FROM chat_threads WHERE block=? AND space=? AND channel=? AND root=?",
                                  (*args, scope)) if scope else None
        return resolve_target(self.core, block=self.name, space=msg.space, chat=msg.channel, candidates=self.targets_by_slug,
                              explicit=explicit, reply=reply, sticky=row["target"] if row else None,
                              default_target=space.default_target, project=project)

    def _target_name(self, selector: str) -> str:
        target = target_for(self.core, self.targets_by_slug, selector)
        persona = self.persona_for(target)
        return persona.name if persona else (target or {}).get("name") or selector

    async def _answer(self, msg: Incoming, text: str, *, root: str, respond: Callable[[str], Awaitable[None]] | None = None) -> None:
        with contextlib.suppress(BlockError):
            if respond:
                await respond(text)
            else:
                post_root = msg.thread if self.platform == "discord" else root
                await self.send_text(msg.space, msg.channel, text, root=post_root, reply_to=msg.message)

    async def _tell_owner(self, msg: Incoming, text: str, *, respond: Callable[[str], Awaitable[None]] | None = None) -> bool:
        with contextlib.suppress(Exception):
            if msg.dm:
                if respond:
                    await respond(text)
                else:
                    await self.post(msg.space, msg.channel, text, reply_to=msg.message)
                return True
            if dm := await self.open_dm(msg.space, msg.user):
                await self.post(msg.space, dm, text)
                return True
        return False

    def _start_typing(self, msg: Incoming, handle: str, *, offline: bool = False) -> None:
        if not self.caps or not self.caps.typing:
            return
        if offline:
            self._stop_typing(handle)
            return
        key = msg.space, msg.channel, self._scope(msg)
        if (existing := self._typing_tasks.get(key)) and not existing.done():
            existing.handles.add(handle)
            return

        async def run() -> None:
            try:
                async with asyncio.timeout(600):
                    while True:
                        with contextlib.suppress(Exception):
                            chat = (msg.thread if self.platform == "discord" else msg.mode_channel if self.platform == "telegram" else None)
                            await self.typing(msg.space, chat or msg.channel)
                        await asyncio.sleep(self.typing_interval)
            except TimeoutError:
                pass
            finally:
                if self._typing_tasks.get(key) is asyncio.current_task():
                    self._typing_tasks.pop(key, None)

        task = asyncio.create_task(run(), name=f"{self.name}-typing")
        task.handles = {handle}
        self._typing_tasks[key] = task

    def _stop_typing(self, handle: str) -> None:
        for key, task in tuple(self._typing_tasks.items()):
            if handle not in task.handles:
                continue
            task.handles.discard(handle)
            if not task.handles:
                task.cancel()
                self._typing_tasks.pop(key, None)

    async def _away(self, msg: Incoming, root: str, target: str, name: str, *, offline: bool) -> None:
        key = self.name, msg.space, msg.channel, f"away:{target}"
        if offline:
            if self.routing.notice(*key):
                await self._answer(msg, away_answer(name, locale=owner_locale(self.core)), root=root)
        else:
            self.routing.clear_notice(*key)

    async def ingest(self, msg: Incoming, *, respond: Callable[[str], Awaitable[None]] | None = None,
                     load_attachments: Callable[[], Awaitable[list[dict[str, Any]] | None]] | None = None,
                     attachment_only: bool = False) -> dict[str, Any] | None:
        """Classify, dedupe, stamp trust, route and fan out one platform message. Returns the event, or None if dropped."""
        key = self.name, msg.space, msg.channel, msg.message
        claimed = False

        def claim() -> bool:
            nonlocal claimed
            claimed = bool(self.core.store.n("INSERT OR IGNORE INTO chat_events(block, space, channel, message, at) VALUES (?,?,?,?,?)",
                                             (*key, self.core.clock())))
            return claimed

        try:
            return await self._ingest(msg, claim, respond=respond, load_attachments=load_attachments,
                                      attachment_only=attachment_only)
        except BaseException:
            if claimed:
                self.core.store.x("DELETE FROM chat_events WHERE block=? AND space=? AND channel=? AND message=?", key)
            raise

    async def _ingest(self, msg: Incoming, claim: Callable[[], bool], *,
                      respond: Callable[[str], Awaitable[None]] | None,
                      load_attachments: Callable[[], Awaitable[list[dict[str, Any]] | None]] | None = None,
                      attachment_only: bool = False) -> dict[str, Any] | None:
        space = self.spaces.get(msg.space)
        if space is None or not msg.user:
            return None
        root, ours = self._root(msg)
        addressed = msg.mention or msg.dm or ours or bool(self.caps and self.caps.direct_only)
        listened = msg.channel in space.listen or (msg.thread or "") in space.listen
        sender_class = self.trust_of(space, msg.user)
        name = space.known.get(msg.user) or msg.user_name
        policy = self.core.modes if self.platform in PROVIDERS else None
        channel = msg.mode_channel or msg.thread or msg.channel
        project = self._project(space, msg)
        allowed = self.may_command(space, msg.user) and not msg.is_bot
        native = self.caps.native_commands if self.caps else None
        command = None
        if addressed and self.caps and not msg.forwarded:
            command = parse_command(msg.raw_text if msg.raw_text is not None else msg.text, native=native, bot_handle=msg.bot_handle)
            if command is None and msg.raw_text is not None:
                command = parse_command(msg.text, native=native, bot_handle=msg.bot_handle)
        control = isinstance(command, (Use, WhoCommand, Agents))
        one_off = resolve_name(command.name, self.targets_by_slug) if isinstance(command, OneOff) else None
        refused = not allowed and (control or isinstance(command, Literal) or isinstance(one_off, Hit))
        if self.caps and not (msg.is_bot and sender_class == "external"):
            self.routing.observe_chat(self.name, msg.space, msg.channel, msg.channel_name, msg.dm)
        if control or refused:
            if not claim():
                return None
            event_id = f"{msg.space}:{msg.channel}:{msg.message}"
            if not allowed:
                self.core.audit.record(origin=self.platform, source=f"{self.platform}:{msg.user}", client=self.principal.client_id,
                                       destination=self.name, action="command_refused", outcome="refused", ref=event_id)
                if control and respond:
                    await self._answer(msg, translate("owner.chat.command.refused", locale=owner_locale(self.core)), root=root, respond=respond)
                return None
            who = self.who(space, msg.user, sender_class)
            if not self.core.visibility.allows(who, *self.channel_resources(msg.space, msg.channel, msg.channel_name)):
                self._drop(msg, ChatDrop.CHANNEL_RESTRICTED)
                return None
            self.record_message(msg)
            if policy is not None:
                project = policy.project(self.name, msg.space, channel, project, parent=msg.channel, name=msg.channel_name)

            def current() -> Selection:
                main = self._selector(space, msg, project)
                if main.target and sender_class != "owner" and not self._visible_target(who, main.target):
                    return Selection(None, None)
                return main

            def set_target(value: str) -> Selection:
                if scope := self._scope(msg):
                    self.core.store.x("INSERT OR REPLACE INTO chat_threads VALUES (?,?,?,?,?,?)",
                                      (self.name, msg.space, msg.channel, scope, value, self.core.clock()))
                else:
                    target = target_for(self.core, self.targets_by_slug, value)
                    self.routing.set_main(self.name, msg.space, "" if self.caps.direct_only else msg.channel,
                                          target["address"] if target else value, msg.user)
                self.core.audit.record(origin=self.platform, source=f"{self.platform}:{msg.user}", client=self.principal.client_id,
                                       destination=self.name, action="chat_main_set", outcome="ok", ref=event_id, target=value or None)
                return current()

            candidates = self.command_candidates(space, msg.user)
            if isinstance(command, Use):
                command = replace(command, scope=self._scope(msg))
                if sender_class != "owner" and isinstance(hit := resolve_name(command.name, self.targets_by_slug), Hit) and hit.slug not in candidates:
                    candidates = {}
            answer = answer_command(command, candidates=candidates, main=current(), native=native,
                                    set_target=set_target, name_for=self._target_name, locale=owner_locale(self.core))
            await self._answer(msg, answer, root=root, respond=respond)
            return None
        owner_work = sender_class == "owner" and addressed
        owner_routing = self.caps is not None and owner_work and allowed
        channel_mode = None
        work_target = None
        route = None
        if policy is not None:
            mode, _, actions, selected, project = policy.policy(self.name, msg.space, channel, project,
                                                                parent=msg.channel, name=msg.channel_name, include_route=False)
            owner_work = sender_class == "owner" and addressed
            if load_attachments is not None and not (owner_work and (msg.dm or mode == "work")):
                if attachment_only:
                    return None
                load_attachments = None
            if owner_work and mode != "work":
                selected = space.default_target
            route = policy.project_route(self.name, project) if not selected else None
            if route:
                selected = str(route)
            if owner_work:
                work_target = selected
            else:
                if msg.dm:
                    mode, _ = policy.dm(self.name)
                if mode in ("off", "work"):
                    if addressed:
                        self._drop(msg, ChatDrop.OFF if mode == "off" else ChatDrop.OWNER_REQUIRED)
                    return None
                if msg.is_bot and sender_class == "external":
                    if addressed or mode in ("assist", "triage"):
                        self._drop(msg, ChatDrop.EXTERNAL_BOT)
                    return None
                if mode == "watch":
                    if policy.watch(self.name, msg.space, channel, msg.message, msg.user, name, msg.text or "", msg.link, selected,
                                    project=project, dm=msg.dm):
                        self.record_message(msg)
                    return None
                channel_mode = policy.meta(self.name, msg.space, channel, mode, actions, project, msg.link, selected)
                channel_mode.update(parent=msg.channel, channel_name=msg.channel_name, dm=msg.dm)
        elif not addressed and not listened:
            return None
        if not claim():
            return None
        self.record_message(msg)
        text, slug = msg.text or "", None
        explicit = legacy = False
        selection = None
        if owner_routing:
            if isinstance(command, OneOff):
                match one_off:
                    case Hit(value):
                        slug, explicit, text = value, True, command.rest
                    case Ambiguous(names):
                        await self._answer(msg, ambiguous_answer(names, locale=owner_locale(self.core)), root=root)
                        return None
            elif isinstance(command, Literal):
                text = command.text
            elif msg.mention and not msg.forwarded and (m := SLUG_RE.match(text)) and (
                m[1].lower() in self.targets_by_slug or m[1].casefold() == CAPTAIN_SLUG
            ):
                slug, explicit, legacy, text = m[1].lower(), True, True, text[m.end():].strip()
            sent = self.core.store.one("SELECT target FROM chat_sent WHERE block=? AND space=? AND channel=? AND message=?",
                                       (self.name, msg.space, msg.channel, msg.reply_to)) if msg.reply_to else None
            reply = sent["target"] if sent else None
            if reply:
                reply = next((alias for alias, t in self.targets_by_slug.items() if t["address"] == reply), reply)
            selection = self._selector(space, msg, project, explicit=slug, reply=reply)
        elif (channel_mode and allowed and isinstance(command, OneOff)
              and self.core.visibility.allows(self.who(space, msg.user, sender_class), *self.channel_resources(msg.space, msg.channel, msg.channel_name))):
            candidates = self.command_candidates(space, msg.user)
            visible = resolve_name(command.name, candidates)
            match one_off if isinstance(visible, Miss) and isinstance(one_off, Hit) else visible:
                case Hit(value):
                    slug, explicit = value, True
                    if value in candidates:
                        text = command.rest
                    channel_mode["target"] = slug
                case Ambiguous(names):
                    await self._answer(msg, ambiguous_answer(names, locale=owner_locale(self.core)), root=root)
                    return None
        elif not self.caps and addressed and channel_mode is None:
            m = SLUG_RE.match(text)
            if m and (m.group(1).lower() in self.targets_by_slug or m.group(1).casefold() == CAPTAIN_SLUG):
                slug, explicit, text = m.group(1).lower(), True, text[m.end():].strip()
        sticky = self.core.store.one("SELECT target FROM chat_threads WHERE block = ? AND space = ? AND channel = ? AND root = ?",
                                     (self.name, msg.space, msg.channel, root))
        slug = (selection.target if selection else channel_mode["target"] if channel_mode
                else slug or (sticky["target"] if sticky else None) or work_target or space.default_target)
        if (slug or "").casefold() == CAPTAIN_SLUG and CAPTAIN_SLUG not in self.targets_by_slug:
            self._drop(msg, ChatDrop.CAPTAIN_TARGET)
            if owner_work and not msg.is_bot and self.routing.notice(self.name, msg.space, "", "captain", 3600):
                if await self._tell_owner(msg, self.captain_error(locale=owner_locale(self.core)), respond=respond):
                    self.core.owner_notice_clear(problem_key(self.name, msg.space, "captain"))
                else:
                    channel_notice(self.core, problem_key(self.name, msg.space, "captain"), NoticeTitle("needsCaptain", f"{self.name} needs a Captain", block=self.name),
                                   f"{self.name} space {msg.space}. Choose a Captain by alias or full address.", project=project)
            return None
        if selection and selection.level in ("project", "instance") and slug:
            if selection.level == "instance":
                route = self.core.route_address(None, None)
            else:
                route = self.core.modes.project_route(self.name, project)
        routed = route is not None and not explicit and slug == str(route) and (not selection or selection.level in ("project", "instance"))
        target = target_for(self.core, self.targets_by_slug, slug)
        if routed and target is None and route.block != "agent":
            target = {"address": slug, "block": route.block, "kind": route.kind, "id": route.id}
        if target is None and slug and slug.startswith("agent:") and (agent := slug.removeprefix("agent:")) in self.core.known_agents():
            target = {"address": slug, "block": "agent", "kind": "agent", "id": agent}
        agents = {a for a, labels in self.grants.items() if "*" in labels or msg.space in labels}
        if load_attachments is not None and not (agents or (addressed and target and target["kind"] == "agent")):
            if attachment_only:
                return None
            load_attachments = None
        if load_attachments is not None and not text.strip():
            text = f"[{self.manifest.title} attachment]"
        place = f"#{msg.channel_name}" if msg.channel_name else msg.channel
        trust, framed = frame_sender(text, name, f"{self.platform}:{msg.user}", f"in {self.platform} {msg.space} {place}",
                                    owner=sender_class == "owner")
        sender = {"kind": self.platform, "space": msg.space, "channel": msg.channel, "channel_name": msg.channel_name, "user": msg.user, "user_name": name,
                  **({"thread": msg.thread} if msg.thread else {}),
                  "is_bot": msg.is_bot, "trust": trust, "message": msg.message, "root": root, "link": msg.link}
        event = {"event_id": f"{msg.space}:{msg.channel}:{msg.message}", "chat_kind": "dm" if msg.dm else "mention" if msg.mention else "reply" if ours else "listen",
                 "addressed_to_us": addressed, "text": framed,
                 "subject": subject(name or msg.user, self.manifest.title, place, text, trust=trust),
                 "target": slug if target else None, "target_kind": target["kind"] if target else None, "trust": trust, "from": sender}
        if trust == "owner" and channel_mode is None and not msg.forwarded:
            event["raw_text"] = text if explicit or isinstance(command, Literal) or msg.raw_text is None else msg.raw_text
        if selection and selection.level:
            event["route_level"] = selection.level
        who = self.who(space, msg.user, trust)
        address = Address(target["block"], target["kind"], target["id"]) if target else None
        target_resources = self.core.target_visibility_resources(slug or "", address, slugs=self.targets_by_slug)
        channel_reaches = self.core.visibility.allows(who, *self.channel_resources(msg.space, msg.channel, msg.channel_name))
        target_reaches = not channel_reaches or target is None or bool(target_resources and self.core.visibility.allows(who, *target_resources))
        if channel_mode:
            event.update({"mode": channel_mode["mode"], "actions": channel_mode["actions"], "note": policy.wake_note(channel_mode)})
            if not channel_reaches or not target_reaches or target is None:
                if not channel_reaches:
                    reason = ChatDrop.CHANNEL_RESTRICTED
                elif not target_reaches:
                    reason = ChatDrop.TARGET_RESTRICTED
                else:
                    reason = chat_target_drop(channel_mode["mode"], bool(slug))
                admitted = False
                if address is None or address.block != "agent":
                    admitted = await self.note_context(space, msg, event, target)
                setup = (f"Set an available {channel_mode['mode']} target for {self.name} space {msg.space}."
                         if addressed and sender_class == "known" and not msg.is_bot and admitted else None)
                self._drop(msg, reason, setup=setup, project=project)
            elif explicit and (target["id"] if target["kind"] == "project" else target.get("project")) not in (None, project):
                self._drop(msg, ChatDrop.PROJECT_MISMATCH)
            elif explicit and target["kind"] == "project" and not (
                (routed_address := policy.project_route(self.name, project)) and self._visible_target(who, str(routed_address))
            ):
                self._drop(msg, ChatDrop.TARGET_RESTRICTED)
                await self.note_context(space, msg, event, target)
            elif self._admit_sender(msg, event, audit=False):
                self.core.modes.chat_target_ready(self.name, msg.space, msg.channel)
                await self.delegate(space, msg, event, target, root, channel_mode, route_project=project if routed else None)
            else:
                self._drop(msg, ChatDrop.SENDER_LIMIT)
            return event
        if not channel_reaches or not target_reaches:
            if addressed:
                self._drop(msg, ChatDrop.CHANNEL_RESTRICTED if not channel_reaches else ChatDrop.TARGET_RESTRICTED)
            await self.note_context(space, msg, event, target)
            return event
        if load_attachments is not None:
            try:
                attachments = await load_attachments()
            except BaseException:
                # Retry this update if intake stopped before any inbox event or Telegram notice was delivered.
                self.core.store.x("DELETE FROM chat_events WHERE block = ? AND space = ? AND channel = ? AND message = ?",
                                  (self.name, msg.space, msg.channel, msg.message))
                raise
            if attachments is None:
                return None
            event["attachments"] = attachments
        if addressed and target is None:
            reason = chat_target_drop("work", bool(slug))
            setup = None
            if owner_work and not msg.is_bot:
                hint = no_route_answer(native, locale=owner_locale(self.core))
                kind = reason.name.lower()
                if self.routing.notice(self.name, msg.space, msg.channel, kind, 3600):
                    if await self._tell_owner(msg, hint, respond=respond):
                        self.core.owner_notice_clear(problem_key(self.name, msg.space, kind))
                    else:
                        setup = hint
            self._drop(msg, reason, setup=setup, project=project)
            if owner_routing:
                return event
        if addressed and target is not None and not msg.is_bot:
            self.core.modes.chat_target_ready(self.name, msg.space, msg.channel)
            if (slug or "").casefold() == CAPTAIN_SLUG or target["kind"] == "captain":
                self.core.owner_notice_clear(problem_key(self.name, msg.space, "captain"))
        if owner_routing and (scope := self._scope(msg)) and target:
            self.core.store.x("INSERT OR IGNORE INTO chat_threads VALUES (?,?,?,?,?,?)",
                              (self.name, msg.space, msg.channel, scope, "", self.core.clock()))
        elif owner_routing and legacy and self.platform == "discord" and not msg.dm and target:
            self.core.store.x("INSERT OR IGNORE INTO chat_threads VALUES (?,?,?,?,?,?)",
                              (self.name, msg.space, msg.channel, root, slug, self.core.clock()))
        if not self.caps and addressed and target is not None and (explicit or not (sticky and sticky["target"])):
            self.core.store.x("INSERT INTO chat_threads(block, space, channel, root, target, at) VALUES (?,?,?,?,?,?) ON CONFLICT(block, space, channel, root) "
                              "DO UPDATE SET target = excluded.target, at = excluded.at", (self.name, msg.space, msg.channel, root, slug, self.core.clock()))
        if addressed:
            with contextlib.suppress(Exception):
                await self.ack(msg)
        agents = {a for a, labels in self.grants.items() if "*" in labels or msg.space in labels}
        if owner_routing and target:
            # Copies to configured listeners remain context. The chosen agent gets the replyable conversation.
            if target["kind"] == "agent":
                agents.discard(target["id"])
            for agent in sorted(agents):
                await self.routing.add_event(self.core.inbox, self._handle(agent, msg.space), f"{self.platform}_event", event)
            if target["kind"] == "agent" and not routed:
                await self._deliver_mailbox(space, msg, event, target, root, project)
            else:
                await self.delegate(space, msg, event, target, root, route_project=project if routed and selection.level == "project" else None,
                                    global_route=routed and selection.level == "instance", rolling=True)
            return event
        wake_agent = None
        if target is not None and target["kind"] == "agent" and addressed:
            if routed:
                agents.discard(target["id"])
            elif self._count_turn(self._thread_key(msg.space, msg.channel, root)):
                wake_agent = target["id"]
                agents.add(wake_agent)
            else:
                self._drop(msg, ChatDrop.PAUSED)
        for agent in sorted(agents):
            thread = (msg.channel, root) if addressed else None
            handle = self._handle(agent, msg.space, thread)
            cursor = await self.routing.add_event(self.core.inbox, handle, f"{self.platform}_event", event)
            if agent == wake_agent:
                await self.routing.wake(self.core, replace(self.principal, trust=trust, visibility_who=who), self.name, msg.space, handle, cursor)
        if addressed and target is not None and (routed or target["kind"] != "agent"):
            await self.delegate(space, msg, event, target, root, route_project=project if routed else None)
        return event

    def _handle(self, agent: str, space: str, thread: tuple[str, str] | None = None, *, project: str | None = None,
                rolling: bool = False) -> str:
        """An agent's conversation for one thread it was addressed in (so reply answers exactly that thread), or for
        the space as a whole (listen events and context, which are never answered by handle)."""
        ref = f"{space}:{thread[0]}:{thread[1]}" if thread else space
        query = "SELECT handle FROM handles WHERE owner = ? AND destination = ? AND ref = ?"
        args = (agent, self.name, ref)
        if rolling:
            query += " AND project IS ? AND json_extract(meta, '$.chat_conversation') = 1 AND json_extract(meta, '$.owner_archived') IS NOT 1"
            args += (project,)
        row = self.core.store.one(f"{query} LIMIT 1", args)
        if row is not None:
            return row["handle"]
        meta = {"space": space, **({"channel": thread[0], "root": thread[1]} if thread else {}),
                **({"chat_conversation": True} if rolling else {})}
        return self.core.inbox.open_handle(owner=agent, destination=self.name, ref=ref, project=project if rolling else self.spaces[space].project,
                                           title=None, meta=meta, status="following")

    async def _deliver_mailbox(self, space: Space, msg: Incoming, event: dict[str, Any], target: dict[str, Any], root: str,
                               project: str | None) -> None:
        if not self._count_turn(self._thread_key(msg.space, msg.channel, root)):
            self._drop(msg, ChatDrop.PAUSED)
            return
        scope = self._scope(msg)
        handle = self._handle(target["id"], msg.space, (msg.channel, scope or "chat"), project=project, rolling=True)
        self.routing.set_conversation(self.name, msg.space, msg.channel, scope, target["address"], handle)
        implicit_wechat_grant = self.platform == "wechat" and target["id"] in self.grants and event.get("route_level") == "instance"
        self._track_mailbox_reply(handle, root, msg.message, event, prefix_first=not implicit_wechat_grant)
        cursor = await self.routing.add_event(self.core.inbox, handle, f"{self.platform}_event", event)
        principal = replace(self.principal, trust=event["trust"], visibility_who=self.who(space, msg.user, event["trust"]))
        wake = await self.routing.wake(self.core, principal, self.name, msg.space, handle, cursor)
        offline = self.core.mailbox_offline(target["id"])
        self._start_typing(msg, handle, offline=offline)
        await self._away(msg, root, target["address"], self._target_name(event["target"]), offline=offline)
        self.core.audit.record(origin=self.platform, source=self.platform, client=self.principal.client_id, destination=self.name,
                               action="routed", outcome=wake_outcome(wake) if wake else "queued",
                               ref=handle, target=event["target"], detail=event.get("route_level"))

    def _track_mailbox_reply(self, handle: str, root: str, message: str, event: dict[str, Any], *, prefix_first: bool = True) -> None:
        self.core.store.x("INSERT OR IGNORE INTO chat_mailbox_replies VALUES (?,?,?,?,?,?)",
                          (handle, root, message, event["target"], event["trust"], int(prefix_first)))

    def _finish_mailbox_reply(self, handle: str, message: str) -> None:
        self.core.store.x("DELETE FROM chat_mailbox_replies WHERE handle=? AND message=?", (handle, message))
        if not self.core.store.one("SELECT 1 FROM chat_mailbox_replies WHERE handle=?", (handle,)):
            self._stop_typing(handle)

    def _pending_mailbox_reply(self, space: str, channel: str, handle: str) -> Any:
        for row in self.core.store.q("SELECT * FROM chat_mailbox_replies WHERE handle=? ORDER BY rowid", (handle,)):
            if self.can_reply_to(space, channel, row["message"]):
                return row
            self._relay_problem(space, handle, "context expired")
            self._finish_mailbox_reply(handle, row["message"])
        return None

    async def note_context(self, space: Space, msg: Incoming, event: dict[str, Any], target: dict[str, Any] | None) -> bool:
        """A non-owner's message to something private: a context item for the agents behind its target. It wakes
        nobody, is never delegated or answered, and is rate limited per sender."""
        if not self._admit_sender(msg, event):
            return False
        agents = self.core.target_agents(Address(target["block"], target["kind"], target["id"])) if target is not None else set()
        if not agents:
            agents = {a for a, labels in self.grants.items() if "*" in labels or msg.space in labels}
        item = {**event, "note": CONTEXT_NOTE}
        item.pop("raw_text", None)
        for agent in sorted(agents):
            await self.routing.add_event(self.core.inbox, self._handle(agent, msg.space), "context", item)
        self.core.audit.record(origin=self.platform, source=f"{self.platform}:{msg.user}", client=self.principal.client_id, destination=self.name, action="context_noted",
                               outcome="ok", ref=event["event_id"], target=event.get("target"))
        return True

    def _admit_sender(self, msg: Incoming, event: dict[str, Any], *, audit: bool = True) -> bool:
        now = self.core.clock()
        hits = [t for t in self._senders.get(msg.user, []) if now - t < 600]
        if len(hits) >= 5:
            if audit:
                self.core.audit.record(origin=self.platform, source=f"{self.platform}:{msg.user}", client=self.principal.client_id,
                                       destination=self.name, action="context_rate_limited", outcome="refused", ref=event["event_id"])
            return False
        self._senders[msg.user] = [*hits, now]
        return True

    def _count_turn(self, key: str) -> bool:
        """One more turn on a chat thread for the core's turn_cap. False (and the owner told once) when it is paused."""
        from ..core import ConversationPaused

        before = self.core.store.one("SELECT paused_at FROM conversation_turns WHERE root = ?", (key,))
        space = key.split(":", 2)[1]
        try:
            self.core.turn(key, self.principal)
            return True
        except ConversationPaused as exc:
            if before is None or before["paused_at"] is None:
                task = asyncio.ensure_future(self._tell_turn_cap(space, key, exc.owner_message(owner_locale(self.core))))
                task.add_done_callback(lambda t: t.exception())
            return False

    async def _tell_turn_cap(self, space: str, root: str, text: str) -> None:
        with contextlib.suppress(Exception):
            if await self.dm_owner(text):
                return
        channel_notice(self.core, problem_key(self.name, space, "turn_cap"), NoticeTitle("conversationPaused", f"{self.name} conversation paused", block=self.name),
                       f"A conversation in {self.name} space {space} reached the turn limit. Start a new conversation.", paused_root=root)

    async def dm_owner(self, text: str) -> bool:
        for destination in self.spaces.values():
            for owner in sorted(self.owners(destination)):
                with contextlib.suppress(Exception):
                    channel = await self.open_dm(destination.label, owner)
                    if channel:
                        await self.post(destination.label, channel, text)
                        return True
        return False

    def _thread_key(self, space: str, channel: str, root: str) -> str:
        return f"{self.name}:{space}:{channel}:{root}"

    def _route_snapshot(self, project: str | None, global_route: bool) -> dict[str, Any] | None:
        route, _ = self.core.routes.resolve(destination=self.core.route_destinations(),
                                            agent="" if global_route else self.principal.source, project=project)
        return route.as_dict() if route else None

    async def delegate(self, space: Space, msg: Incoming, event: dict[str, Any], target: dict[str, Any], root: str,
                       mode: dict[str, Any] | None = None, *, route_project: str | None = None,
                       global_route: bool = False, rolling: bool = False, retry: bool = False,
                       reserved: str | None = None, dispatch: dict[str, Any] | None = None) -> bool:
        if not retry and not self._count_turn(self._thread_key(msg.space, msg.channel, root)):
            self._drop(msg, ChatDrop.PAUSED)
            return False
        name = (self.persona_for(target) or Persona(target["id"], target.get("name") or target["id"])).name
        title = event["subject"]
        tail = event["note"] if mode else f"Your final reply is posted back in that {self.manifest.title} thread as {name}."
        task = wake_text(title, event["text"], msg.link, tail)
        project = route_project or self._project(space, msg)
        trust = event["trust"]
        kw: dict[str, Any] = {"task": task, "title": title,
                              "handle_meta": {"chat_trust": trust, "display_subject": display_subject(None, event["text"], ""),
                                              "chat_wake_block": self.name,
                                              "display_from": event["from"], **({"boundary": project} if project else {}),
                                              **({"chat_raw_text": event["raw_text"]} if "raw_text" in event else {})}}
        if mode:
            kw["handle_meta"].update(channel_mode=mode)
            if mode["project"]:
                kw["handle_meta"]["boundary"] = mode["project"]
        if dispatch is not None:
            kw = dispatch
        elif route_project:
            kw["project"] = route_project
            if target["kind"] == "agent" and event.get("attachments"):
                route = self.core.modes.project_route(self.name, route_project)
                if route is not None and route.block == "agent":
                    kw["files"] = event["attachments"]
        elif not global_route and target["kind"] == "project":
            kw["project"] = target["id"]
        elif not global_route:
            kw["to"] = target["address"]
            if project and trust == "owner" and target["kind"] == "routine" and not target.get("project"):
                kw["project"] = project
            if mode and mode["project"] and not target.get("project"):
                kw["project"] = mode["project"]
        scope = self._scope(msg)
        conv = self.name, msg.space, msg.channel, scope, target["address"]
        prior = self.routing.conversation(*conv) if rolling and not retry else None
        principal = replace(self.principal, trust=trust, visibility_who=self.who(space, msg.user, trust),
                            route_agent="" if global_route else None)
        if prior and (row := self.core.inbox.handle(prior)) and row["project"] == kw.get("project") and row["status"] != "cancelled":
            if target["block"] == "agent" and row["destination"] == "mailbox":
                self._track_mailbox_reply(prior, root, msg.message, event)
                cursor = await self.routing.add_event(self.core.inbox, prior, "message", {**event, "text": task, "project": project})
                wake = await self.routing.wake(self.core, principal, self.name, msg.space, prior, cursor)
                self.core.audit.record(origin=self.platform, source=self.platform, client=self.principal.client_id, destination=self.name,
                                       action="routed", outcome=wake_outcome(wake) if wake else "queued",
                                       ref=prior, target=event["target"], detail=event.get("route_level"))
                offline = self.core.mailbox_offline(target["id"])
                self._start_typing(msg, prior, offline=offline)
                await self._away(msg, root, target["address"], name, offline=offline)
                return True
            if target["kind"] != "routine":
                previous = self.core.store.one("SELECT * FROM chat_relays WHERE handle=?", (prior,))
                self.core.store.x("UPDATE chat_relays SET root=?, reply_to=?, target=?, at=? WHERE handle=?",
                                  (root, msg.message, event["target"], self.core.clock(), prior))
                if outcome := await continue_conversation(self.core, principal, prior, task):
                    self._start_typing(msg, prior, offline=outcome != "ok")
                    await self._away(msg, root, target["address"], name, offline=outcome != "ok")
                    self.core.audit.record(origin=self.platform, source=self.platform, client=self.principal.client_id, destination=self.name,
                                           action="routed", outcome=outcome, ref=prior, target=event["target"], detail=event.get("route_level"))
                    return True
                if previous:
                    self.core.store.x("UPDATE chat_relays SET root=?, reply_to=?, target=?, at=? WHERE handle=?",
                                      (previous["root"], previous["reply_to"], previous["target"], previous["at"], prior))
        handle = reserved or self.core.inbox.new_handle()
        route_snapshot = (self._route_snapshot(kw.get("project"), global_route)
                          if rolling and not retry and "to" not in kw else None)
        self.core.store.x("INSERT OR REPLACE INTO chat_relays(handle, block, space, channel, root, reply_to, target, trust, at) VALUES (?,?,?,?,?,?,?,?,?)",
                          (handle, self.name, msg.space, msg.channel, root, msg.message, event["target"], trust, self.core.clock()))
        if retry and self.core.store.one("SELECT 1 FROM inbox WHERE handle=? LIMIT 1", (handle,)):
            self.routing.set_conversation(*conv, handle)
            self.routing.dequeue(self.name, msg.space, msg.channel, msg.message)
            return True
        if rolling and target["block"] == "agent":
            self._track_mailbox_reply(handle, root, msg.message, event)
        try:
            out = await self.core.send(principal, handle=handle, **kw)
        except Exception:
            if rolling and self.core.store.one("SELECT 1 FROM inbox WHERE handle=? LIMIT 1", (handle,)):
                if retry:
                    self.routing.dequeue(self.name, msg.space, msg.channel, msg.message)
                self.routing.set_conversation(*conv, handle)
                self.core.audit.record(origin=self.platform, source=self.platform, client=self.principal.client_id, destination=self.name,
                                       action="routed", outcome="queued", ref=handle, target=event["target"])
                return True
            self.core.store.x("DELETE FROM chat_relays WHERE handle = ?", (handle,))
            self.core.store.x("DELETE FROM chat_mailbox_replies WHERE handle = ?", (handle,))
            log.warning("%s %s: routing %s to %s failed", self.name, msg.space, msg.message, event["target"])
            self._drop(msg, ChatDrop.DELIVERY_FAILED)
            if trust == "owner":
                channel_notice(self.core, problem_key(self.name, msg.space, "dispatch"), NoticeTitle("deliveryPending", f"{self.name} delivery pending", block=self.name),
                               f"Delivery to {event['target']} for {self.name} space {msg.space} failed. Handle {handle}.", project=project)
            if rolling and not retry:
                self.routing.queue(self.name, msg.space, msg.channel, msg.message,
                                   {"msg": asdict(msg), "event": event, "target": target, "root": root, "route_project": route_project,
                                    "global_route": global_route, "reserved": handle, "route_snapshot": route_snapshot, "dispatch": kw})
                self.core.audit.record(origin=self.platform, source=self.platform, client=self.principal.client_id, destination=self.name,
                                       action="delivery_queued", outcome="pending", ref=event["event_id"], target=event["target"])
                await self._away(msg, root, target["address"], name, offline=True)
            return False
        if out["handle"] != handle:
            self.core.store.x("UPDATE OR REPLACE chat_relays SET handle = ? WHERE handle = ?", (out["handle"], handle))
            self.core.store.x("UPDATE OR REPLACE chat_mailbox_replies SET handle = ? WHERE handle = ?", (out["handle"], handle))
        if retry:
            self.routing.dequeue(self.name, msg.space, msg.channel, msg.message)
        if rolling:
            self.routing.set_conversation(*conv, out["handle"])
            offline = target["block"] == "agent" and self.core.mailbox_offline(target["id"])
            self._start_typing(msg, out["handle"], offline=offline)
            await self._away(msg, root, target["address"], name, offline=offline)
        outcome = wake_outcome(out)
        self.core.audit.record(origin=self.platform, source=self.platform, client=self.principal.client_id, destination=self.name, action="routed",
                               outcome=outcome,
                               ref=out["handle"], target=event["target"], detail=event.get("route_level"))
        if outcome == "ok":
            self.core.owner_notice_clear(problem_key(self.name, msg.space, "dispatch"))
        return True

    async def _retry_pending(self) -> None:
        for row in self.routing.wake_retries(self.name):
            handle, cursor = row["handle"], row["cursor"]
            item = self.core.inbox.item(cursor)
            if item and (space := self.spaces.get(item["from"]["space"])):
                sender, trust = item["from"], item["trust"]
                who = self.who(space, sender["user"], trust)
                if ((self.trust_of(space, sender["user"]) == "owner") == (trust == "owner")
                        and self._visible_target(who, item["target"])
                        and self.core.visibility.allows(who, *self.channel_resources(space.label, sender["channel"], sender["channel_name"]))):
                    await self.routing.retry_wake(self.core, replace(self.principal, trust=trust, visibility_who=who),
                                                  self.name, space.label, handle, cursor)
                    continue
            self.routing.drop_wake_retry(handle, cursor)
        for row, payload in self.routing.pending(self.name):
            msg = Incoming(**payload.pop("msg"))
            space = self.spaces.get(msg.space)
            event, target = payload["event"], payload["target"]
            route_project, global_route = payload["route_project"], payload["global_route"]
            saved_route = payload.pop("route_snapshot", None)
            if not space or event["trust"] != "owner" or self.trust_of(space, msg.user) != event["trust"]:
                self._drop(msg, ChatDrop.ROUTE_CHANGED)
            else:
                who = self.who(space, msg.user, event["trust"])
                current_target = target_for(self.core, self.targets_by_slug, event["target"])
                project = self._project(space, msg)
                if self.platform in PROVIDERS:
                    project = self.core.modes.project(self.name, msg.space, msg.mode_channel or msg.thread or msg.channel,
                                                      project, parent=msg.channel, name=msg.channel_name)
                routed_project = route_project or (target["id"] if target["kind"] == "project" else None)
                route_changed = bool(route_project and route_project != project)
                if routed_project or global_route:
                    current_route = self._route_snapshot(None if global_route else routed_project, global_route)
                    route_changed |= current_route != saved_route
                if global_route and project and (self._route_snapshot(project, False) or {}).get("level") in ("project", "agent+project"):
                    route_changed = True
                if (route_changed or not current_target or current_target["address"] != target["address"]
                    or not self.core.visibility.allows(who, *self.channel_resources(msg.space, msg.channel, msg.channel_name))
                    or not self._visible_target(who, event["target"])):
                    self._drop(msg, ChatDrop.ROUTE_CHANGED)
                elif not await self.delegate(space, msg, **payload, rolling=True, retry=True):
                    continue
            self.routing.dequeue(self.name, row["space"], row["chat"], row["message"])

    async def _pending_loop(self) -> None:
        while True:
            await asyncio.sleep(60)
            try:
                await self._retry_pending()
            except Exception:
                log.exception("%s pending delivery failed", self.name)

    # Relay -----------------------------------------------------------------------------------

    async def _relay_loop(self) -> None:
        while True:
            try:
                await relay_batch(self.core, self.platform, f"{self.name}-relay", self.relay, on_error=self._relay_failed)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.warning("%s relay failed", self.name)
                await asyncio.sleep(5)

    def channel_shared(self, space: str, channel: str) -> bool:
        return self.core.visibility.rule(*self.channel_resources(space, channel, None)) != "private"

    async def reply_place(self, space: str, channel: str, root: str, target: str | None, trust: str) -> tuple[str, str | None, bool] | None:
        """(channel, root, to_dm). The thread itself, unless a private target would answer a non-owner in a shared
        channel: then the owner's DM, or None to withhold it."""
        resources = self.core.target_visibility_resources(target or "", slugs=self.targets_by_slug)
        private = not resources or self.core.visibility.rule(*resources) == "private"
        if trust == "owner" or not private or not self.channel_shared(space, channel):
            return channel, root, False
        owner = next(iter(sorted(self.owners(self.spaces[space]))), None)
        dm = await self.open_dm(space, owner) if owner else None
        return (dm, None, True) if dm else None

    def _guard(self, space: str, channel: str, root: str | None) -> bool:
        """The per-thread bot post cap: False when this thread already had bot_posts_per_hour posts in the last hour."""
        if root is None:
            return True
        n = self.core.store.one("SELECT COUNT(*) AS n FROM chat_sent WHERE block = ? AND space = ? AND channel = ? AND root = ? AND part = 0 AND at > ?",
                                (self.name, space, channel, root, self.core.clock() - 3600))["n"]
        return n < self.spaces[space].bot_posts_per_hour

    async def send_text(self, space: str, channel: str, text: str, *, root: str | None = None, reply_to: str | None = None,
                        persona: Persona | None = None, strict: bool = False, target: str | None = None) -> dict[str, Any]:
        """Every bot post goes through here: the loop guard, then the platform, then the record that makes replies to it
        part of the thread."""
        if not self._guard(space, channel, root):
            self.core.audit.record(origin=self.platform, source=self.platform, client=self.principal.client_id, destination=self.name, action="loop_guard",
                                   outcome="refused", ref=f"{space}:{channel}:{root}", detail=f"{self.spaces[space].bot_posts_per_hour} bot posts in the last hour")
            raise BlockError(f"loop guard: {self.spaces[space].bot_posts_per_hour} bot posts in this thread in the last hour")
        sent = await self.post(space, channel, text, root=root, reply_to=reply_to, persona=persona,
                               **({"require_reply": True} if strict and self.platform == "telegram" else {}))
        ids = [sent] if isinstance(sent, str) else list(sent)
        mid = ids[0]
        for part, i in enumerate(ids):
            self.core.store.x("INSERT OR REPLACE INTO chat_sent(block, space, channel, message, root, part, at, target) VALUES (?,?,?,?,?,?,?,?)",
                              (self.name, space, channel, i, root or mid, part, self.core.clock(), target))
        if root:
            self.core.store.x("INSERT OR IGNORE INTO chat_threads(block, space, channel, root, target, at) VALUES (?,?,?,?,?,?)",
                              (self.name, space, channel, root, "", self.core.clock()))
        return {"message": mid, "channel": channel, "root": root or mid}

    async def _send_answer(self, space: str, channel: str, text: str, *, root: str | None, reply_to: str | None,
                           selector: str, strict: bool = False, prefix_first: bool = True) -> dict[str, Any]:
        target = target_for(self.core, self.targets_by_slug, selector)
        address = (target or {}).get("address") or selector
        persona = self.persona_for(target)
        caps = self.caps_for(channel)
        if caps and persona and not caps.persona:
            previous = self.core.store.one("SELECT target FROM chat_sent WHERE block=? AND space=? AND channel=? AND target IS NOT NULL "
                                           "ORDER BY at DESC, rowid DESC LIMIT 1", (self.name, space, channel))
            changed = previous["target"] != address if previous else prefix_first
            if changed and self.platform != "telegram":
                text = f"{persona.name}\n{text}"
            if not changed or self.platform != "telegram":
                persona = None
        return await self.send_text(space, channel, text, root=root, reply_to=reply_to, persona=persona, strict=strict, target=address)

    async def relay(self, item: dict[str, Any]) -> str | None:
        """Post a final reply to a routed message back in its thread, as the target's persona."""
        kind = item.get("kind")
        data = item.get("data") if isinstance(item.get("data"), dict) else item
        if not (handle := relay_handle(item)):
            return
        final = (kind in TERMINAL_RELAY_STATES or data.get("status") in TERMINAL_RELAY_STATES
                 or (kind == "message" and data.get("final", True)))
        if kind in ("final", "message"):
            result = None
            try:
                result = await self._relay_answer(handle, item, data, final=final)
                return result
            finally:
                if final or result != "sent":
                    self._stop_typing(handle)
        elif final or kind not in ("status", "reply", "ask", "progress"):
            self._stop_typing(handle)

    def _relay_problem(self, space: str, handle: str, reason: str, *, disposition: str = "withheld") -> str:
        row = self.core.inbox.handle(handle)
        self.core.audit.record(origin=self.platform, source=self.platform, client=self.principal.client_id, destination=self.name,
                               action=f"reply_{disposition}", outcome="refused", ref=handle, detail=reason)
        channel_notice(self.core, problem_key(self.name, space, f"reply_{disposition}"), NoticeTitle(f"reply{disposition.capitalize()}", f"{self.name} reply {disposition}", block=self.name),
                       f"Reply for {self.name} space {space} and handle {handle}. Reason {reason}.",
                       project=row["project"] if row else None)
        return disposition

    def _clear_relay_problems(self, space: str) -> None:
        for disposition in ("withheld", "failed"):
            self.core.owner_notice_clear(problem_key(self.name, space, f"reply_{disposition}"))

    def _relay_failed(self, item: dict[str, Any]) -> None:
        if handle := relay_handle(item):
            if row := self.core.store.one("SELECT space FROM chat_relays WHERE handle=? AND block=?", (handle, self.name)):
                self._relay_problem(row["space"], handle, "relay processing failed", disposition="failed")

    async def _relay_answer(self, handle: str, item: dict[str, Any], data: dict[str, Any], *, final: bool) -> str | None:
        r = self.core.store.one("SELECT * FROM chat_relays WHERE handle = ? AND block = ?", (handle, self.name))
        text = data.get("raw_text") or item.get("text") or ""
        if r is None or not text.strip():
            return None
        space = r["space"]
        if space not in self.spaces:
            return self._relay_problem(space, handle, "space removed")
        pending = self._pending_mailbox_reply(space, r["channel"], handle)
        if pending:
            r = {**dict(r), "root": pending["root"], "reply_to": pending["message"], "target": pending["target"], "trust": pending["trust"]}
        if r["reply_to"] and not self.can_reply_to(space, r["channel"], r["reply_to"]):
            return self._relay_problem(space, handle, "context expired")
        if target_row := target_for(self.core, self.targets_by_slug, r["target"]):
            self.routing.clear_notice(self.name, r["space"], r["channel"], f"away:{target_row['address']}")
        h = self.core.inbox.handle(handle)
        mode = h["meta"].get("channel_mode") if h else None
        if mode:
            if mode.get("dm"):
                current, actions = self.core.modes.dm(self.name)[0], tuple(mode["actions"])
            else:
                current, _, actions, _ = self.core.modes.resolve(self.name, mode["space"], mode["channel"], mode["project"],
                                                                parent=mode.get("parent"), name=mode.get("channel_name"))
            if current not in ("assist", "triage") or (current == "triage" and "reply" not in actions):
                return self._relay_problem(space, handle, f"channel is now {current}")
            mode = {**mode, "mode": current, "actions": list(actions)}
        if not self._count_turn(self._thread_key(r["space"], r["channel"], r["root"])):
            return self._relay_problem(space, handle, "conversation paused")
        try:
            place = await self.reply_place(space, r["channel"], r["root"], r["target"], r["trust"])
        except BlockError:
            return self._relay_problem(space, handle, "private reply destination unavailable")
        if place is None:
            return self._relay_problem(space, handle, "private target, shared channel, no owner DM")
        channel, root, to_dm = place
        target = target_for(self.core, self.targets_by_slug, r["target"])
        if mode and mode["mode"] == "assist":
            text = text[:self.core.modes.assist_max_chars]
        if to_dm:
            text = translate("owner.chat.sharedChannelReply", locale=owner_locale(self.core),
                             name=(target or {}).get("name") or r["target"], text=text)
        try:
            await self._send_answer(r["space"], channel, text, root=root, reply_to=None if to_dm else r["reply_to"],
                                    selector=r["target"], strict=bool(mode))
        except BlockError:
            return self._relay_problem(space, handle, "provider post failed", disposition="failed")
        if pending and final:
            with relay_followup(self.name, handle):
                self._finish_mailbox_reply(handle, pending["message"])
                await self.core.finish_wake(self.principal, handle)
        with relay_followup(self.name, handle):
            self._clear_relay_problems(space)
            if mode and item.get("kind") == "final":
                self.core.modes.audit_action(self.principal, mode, "reply")
        return "sent"

    # Out: actions and tools ----------------------------------------------------------------

    def granted(self, principal: Principal, space: str) -> None:
        if principal.trust != "owner":
            raise BlockError(f"{self.name} posts are private to the owner's own agents")
        labels = self.grants.get(principal.source, ())
        if "*" not in labels and space not in labels:
            raise BlockError(f"agent {principal.source} has no grant on {self.name} space {space!r} (blocks.{self.name}.agents)")

    async def _post(self, call: Call, space: str, channel: str, text: str, thread: str = "", persona: str = "") -> dict[str, Any]:
        self.granted(call.principal, space)
        if not self.id_re.match(channel):
            raise BlockError(f"channel must be a {self.platform} channel or chat id")
        if not (text or "").strip():
            raise BlockError("text is empty")
        found = self.targets_by_slug.get(persona.lower()) if persona else None
        p = self.persona_for(found) if found else Persona(call.principal.source, call.principal.source)
        call.note(target=f"{space}/{channel}", excerpt=text)
        if thread and not self._count_turn(self._thread_key(space, channel, thread)):
            raise BlockError(f"this {self.manifest.title} thread is paused: it reached the turn cap")
        return await self.send_text(space, channel, text, root=thread or None, persona=p)

    async def _reply(self, call: Call, ref: str, text: str, final: bool = True) -> dict[str, Any]:
        """ref is an inbox conversation handle (its newest addressed event is answered in its thread) or
        <space>:<channel>[:<root>]."""
        handle = self.core.inbox.handle(ref or "")
        if handle is not None and handle["destination"] == self.name:
            if handle["owner"] != call.principal.source:
                raise BlockError("you can only reply in a conversation from your own inbox")
            meta = handle["meta"]
            if not meta.get("channel"):
                raise BlockError(f"conversation {ref} is a whole {self.manifest.title} space; reply with ref <space>:<channel>:<root> from the event")
            if meta.get("chat_conversation"):
                scope = f"project:{handle['project']}" if handle["project"] else "general"
                if not call.principal.allows_routing_scope(scope):
                    raise BlockError("Reply to a conversation in your project")
                async with self._mailbox_reply_lock:
                    space, channel = meta["space"], meta["channel"]
                    pending = self._pending_mailbox_reply(space, channel, ref)
                    if pending is None:
                        raise BlockError("Reply to a recent message in this conversation")
                    if not self._count_turn(self._thread_key(space, channel, pending["root"])):
                        raise BlockError(f"This {self.manifest.title} conversation reached the turn limit")
                    place = await self.reply_place(space, channel, pending["root"], pending["target"], pending["trust"])
                    if not place:
                        raise BlockError("Reply in the owner's direct conversation")
                    destination, root, to_dm = place
                    result = await self._send_answer(space, destination, text, root=root, reply_to=None if to_dm else pending["message"],
                                                     selector=pending["target"], prefix_first=bool(pending["prefix_first"]))
                    self._clear_relay_problems(space)
                    if final:
                        self._finish_mailbox_reply(ref, pending["message"])
                    self.routing.clear_notice(self.name, space, channel, f"away:agent:{handle['owner']}")
                if final:
                    await self.core.finish_wake(self.principal, ref)
                return result
            result = await self._post(call, meta["space"], meta["channel"], text, meta["root"])
            if final:
                await self.core.finish_wake(self.principal, ref)
            return result
        space, _, rest = (ref or "").partition(":")
        channel, _, root = rest.partition(":")
        if not (space and channel):
            raise BlockError(f"ref looks like <space>:<channel>[:<thread>] (the from.space, from.channel and from.root of a {self.platform} event)")
        return await self._post(call, space, channel, text, root)

    async def _spaces(self, call: Call) -> dict[str, Any]:
        return {**self.status_for(call.principal), "modes": self.core.modes.status(call.principal, self.name),
                "you": {"agent": call.principal.source, "spaces": list(self.grants.get(call.principal.source, ()))}}

    def status_for(self, principal: Principal) -> dict[str, Any]:
        if principal.is_unrestricted_owner:
            return self.status()
        grants = self.grants.get(principal.source, ())
        return {"platform": self.platform, "connected": self.connected(),
                "spaces": {space.label: {"project": space.project} for space in self.spaces.values()
                           if "*" in grants or space.label in grants}}

    async def _provision(self, call: Call) -> dict[str, Any]:
        if not call.principal.is_unrestricted_owner:
            raise BlockError("provisioning is the owner's")
        claim = self.claim_link(call.principal.source)
        return {"missing": self.missing(), "setup": self.setup(), **claim}

    token_re = re.compile(r"\S{20,200}")
    token_hint = "The bot token."

    @property
    def token_env(self) -> str:
        return str(self.config.get("token_env") or f"{self.name.upper().replace('-', '_')}_BOT_TOKEN")

    def token(self) -> str | None:
        if not self.core.cfg.access_team_domain:
            return self.core.secret(self.token_env) or self.claims.get("bot_token")
        return self.secret("bot_token", self.token_env)

    def credential_version(self, name: str) -> bytes | None:
        if name == self.token_env and not self.core.cfg.access_team_domain and (tag := super().credential_version(name)) is not None:
            return tag
        if name == "bot_token":
            return self._legacy_token_tag()
        return None

    def _legacy_token_tag(self, value: str | None = None) -> bytes | None:
        if self.core.cfg.owner_sign_in and not env_value(self.core.cfg.env, self.token_env) and (
            self.core.cfg.access_team_domain or self.core.credential_tag(self.token_env) is None
        ):
            return self.claims.credential_tag("bot_token", value)
        return None

    def replacement_credential_claim(self, name: str, *, connection: Any) -> str:
        try:
            return self.claims.open(name, "system:SwB", replacement_tag=self.credential_version(name), connection=connection)["link"]
        except ClaimError as exc:
            raise BlockError(str(exc)) from exc

    def report_bot_credential(self, token: str, accepted: bool) -> None:
        if (tag := self._legacy_token_tag(token)) is not None:
            name, kind = "bot_token", None
        elif not self.core.cfg.access_team_domain:
            name, tag, kind = self.token_env, self.core.credential_tag(self.token_env, token), "token"
        else:
            return
        if tag is None:
            return
        if accepted:
            self.core.credential_accepted(self, name, tag)
        else:
            self.core.credential_rejected(self, name, tag, kind=kind, label=f"{self.manifest.title} bot token")

    def claim_pending(self) -> bool:
        if not self.core.cfg.access_team_domain:
            return self.core.claims.pending(self.token_env)
        return self.claims.pending("bot_token")

    async def connect_steps(self, kind: str, principal: Principal, project: str | None, choose: dict[str, Any] | None) -> dict[str, Any]:
        token = bool(self.token())
        title = self.manifest.title
        done = [f"Configured space {s.label}." for s in self.spaces.values()]
        if token:
            done.append(f"{title} bot token saved.")
        if self.connected():
            done.append(f"{title} bot connected.")
        if not token:
            if not principal.is_unrestricted_owner:
                return {"done": done, "next": [{"by": "person", "do": f"Ask the owner to connect {self.manifest.title} from their own sign-in."}]}
            steps = " ".join([*self.get_token_steps(), "Paste the token at this link."])
            return {"done": done, "next": [{"by": "person", "do": steps, "link": self.claim_link(principal.source)["link"]}]}
        steps = [step for step in self.missing() if ".owner_ids" not in step and "spaces." not in step]
        approvals: list[dict[str, Any]] = []
        candidates = self.space_candidates(project) if principal.is_unrestricted_owner else []
        if not self.spaces:
            if candidates:
                pick = candidates[0]
                settings = {**pick["settings"], "agents": {principal.routing_identity: list(pick["settings"]["spaces"])}}
                approvals.append(self.core.registrations.request(principal, block=self.name, kind="space", target={"settings": settings},
                                                                 label=f"{pick['name']} as a {title} space"))
            else:
                steps.append(f"Add the {title} bot to a server or group and send it a message. Run connect again.")
        unowned = [s for s in self.spaces.values() if not self.owners(s)]
        owners = self.owner_candidates() if unowned and principal.is_unrestricted_owner else []
        for space in unowned:
            if owners:
                user, name = owners[0]
                approvals.append(self.core.registrations.request(
                    principal, block=self.name, kind="owner", target={"settings": {"spaces": {space.label: {"owner_ids": [user]}}}},
                    label=f"{name or user} as the owner of {space.label}"))
            else:
                steps.append(f"Send the {title} bot a direct message. Run connect again.")
        if not self.connected() and not steps and not approvals:
            steps.append(f"Wait for the {title} bot to connect. Run connect again.")
        next_steps = [*approvals, *({"by": "person", "do": step} for step in steps)]
        if self.connected() and not steps and self.platform != "telegram":
            from ..chat_setup import main_setup_step

            next_steps.extend(await main_setup_step(self.core, principal, self))
        if self.connected() and self._avatar_status["file"] is None:
            next_steps.append({"by": "person", "do": f"Set blocks.{self.name}.avatar to an image file to give the bot an icon.", "optional": True})
        return {"done": done, "next": next_steps}

    def space_candidates(self, project: str | None) -> list[dict[str, Any]]:
        """Servers or groups the bot can see that no space covers yet, as settings to approve."""
        return []

    def owner_candidates(self) -> list[tuple[str, str | None]]:
        """People who sent the bot a direct message, newest first, as (user id, name)."""
        return []

    def owner_hint(self) -> str:
        return f"DM the bot once, then copy your id from {self.name}_status into owner_ids."

    def claim_link(self, actor: str) -> dict[str, Any]:
        """A one-time link where the signed-in owner enters or rotates the bot token."""
        if not self.core.cfg.access_team_domain and env_value(self.core.cfg.env, OWNER_KEY):
            return {"link": self.core.claims.mint(self.token_env, self.core.base_url), "expires_in_s": CLAIM_TTL_S, "secret": "bot_token",
                    "next": "Use swb claim with this link to save the token from your terminal."}
        try:
            return self.claims.open("bot_token", actor)
        except ClaimError as e:
            raise BlockError(str(e)) from e

    def routes(self) -> list[Any]:
        return self.claims.routes(f"{self.manifest.title} bot token", lambda name: self.token_hint, lambda v: bool(self.token_re.fullmatch(v)),
                                  self.token_claim_error, self.secret_saved)

    def actions(self) -> list[Action]:
        return [
            Action("post", f"Post to {self.manifest.title}", "Post as the bot (persona where the platform allows it) to a channel or thread.", self._post, capped=True),
            Action("reply", f"Reply in {self.manifest.title}", "Reply in a thread by its ref <space>:<channel>:<root>.", self._reply, capped=True),
            Action("spaces", f"{self.manifest.title} status", "Connection, spaces, what is missing and setup links.", self._spaces, read_only=True),
            Action("provision", f"Provision {self.manifest.title}", "Owner only: what is missing, the invite URL and a one-time token link.", self._provision,
                   read_only=True, audited=True),
        ]

    def verb_args(self, verb: str, ref: str, extra: dict[str, Any]) -> dict[str, Any]:
        return {"ref": ref, "text": extra.get("text") or extra.get("message") or "",
                **({"final": extra["final"]} if verb == "reply" and "final" in extra else {})}

    def mcp_tools(self, mcp: Any, kit: Any) -> None:
        from .mcp_tools import register

        register(self, mcp, kit)
