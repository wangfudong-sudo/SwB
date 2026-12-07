"""Best-effort notifications for newly committed task records."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import aiohttp
from yarl import URL

from .audit import iso
from .blocks._routine_http import post_json
from .claims import NAME_RE, valid_webhook_url
from .config import LOOPBACK_HOSTS, SLUG_RE
from .connect import AGENT_RE, CODE_ALPHABET
from .env import env_value
from .signing import hmac_sha256
from .subject import display_subject
from .trust import CLOSE, OPEN

if TYPE_CHECKING:
    from .core import Switchboard

log = logging.getLogger(__name__)
TIMEOUT_S = 5
DELAYS_S = (0, 1, 4, 16)
PREVIEW_LIMIT = 500
SIGNATURE_HEADER = "X-SwB-Signature"
_ENV_CREDENTIAL = re.compile(r"(?:^|_)(?:key|token|secret|password|credential|bearer|code)(?:_|$)", re.I)
_CREDENTIAL_TEXT = re.compile(
    r"\b(?:bearer|basic)\s+\S+|\b(?:api[\s_-]*key|private[\s_-]*key|"
    r"token|secret|password|credential|pairing|(?:setup|claim)[\s_-]*(?:key|code|link))\b"
    r"|密钥|密鑰|令牌|口令|密码|密碼|配对码|配對碼|私钥|私鑰", re.I,
)
_OPAQUE_TEXT = re.compile(
    rf"(?i:https?)://[^\s<>]+|(?a:\b[{CODE_ALPHABET}]{{5}}-[{CODE_ALPHABET}]{{5}}\b)|"
    r"(?a:\b)(?:swb_|whsec_|gh[pousr]_|github_pat_|xox[baprs]-|sk-)[A-Za-z0-9_-]+|"
    r"(?<![A-Za-z0-9_+/-])[A-Za-z0-9_+/-]{24,}={0,2}(?![A-Za-z0-9_+/-])",
)


@dataclass(frozen=True)
class Subscription:
    url: URL
    agents: frozenset[str] | None
    secret: str | None = field(repr=False)


def _receiver_url(value: object) -> URL:
    if not isinstance(value, str):
        raise ValueError("url must be an HTTPS URL or an HTTP loopback URL")
    url = URL(value)
    candidate = value
    if value.startswith("http://") and url.host in LOOPBACK_HOSTS:
        candidate = "https://" + value.removeprefix("http://")
    if not valid_webhook_url(candidate, allow_private=True):
        raise ValueError("url must be an HTTPS URL or an HTTP loopback URL")
    return url


class DispatchWebhooks:
    def __init__(self, core: Switchboard):
        self.core = core
        self.http: aiohttp.ClientSession | None = None
        self.subscriptions = self._subscriptions(core.cfg.webhooks)
        self.credentials = tuple(sorted({
            *(sub.secret for sub in self.subscriptions if sub.secret),
            *(value for name, value in core.cfg.env.items() if len(value) >= 8 and _ENV_CREDENTIAL.search(name)),
        }, key=len, reverse=True)) if self.subscriptions else ()

    def _subscriptions(self, config: object) -> tuple[Subscription, ...]:
        if config is None:
            return ()
        if not isinstance(config, dict) or type(config.get("enabled", False)) is not bool:
            log.warning("Dispatch webhooks disabled: webhooks must be a mapping with a boolean enabled")
            return ()
        if not config.get("enabled", False):
            return ()
        rows = config.get("subscriptions", [])
        if not isinstance(rows, list):
            log.warning("Dispatch webhooks disabled: webhooks.subscriptions must be a list")
            return ()
        subscriptions, names = [], set()
        for index, row in enumerate(rows, 1):
            try:
                if not isinstance(row, dict) or row.keys() - {"name", "url", "events", "agents", "secret"}:
                    raise ValueError("expected name, url, events, and optional agents and secret")
                name = row.get("name")
                if not isinstance(name, str) or not SLUG_RE.fullmatch(name) or name in names:
                    raise ValueError("name must be a unique slug")
                events = row.get("events")
                if not isinstance(events, list) or not events or any(event != "dispatch" for event in events):
                    raise ValueError("events must be a list containing dispatch")
                agents = row.get("agents")
                if agents is not None and (
                    not isinstance(agents, list) or any(
                        not isinstance(agent, str) or not AGENT_RE.fullmatch(agent.removeprefix("agent:")) for agent in agents
                    )
                ):
                    raise ValueError("agents must be a list of agent names")
                secret_name = row.get("secret")
                secret = None
                if secret_name is not None:
                    if not isinstance(secret_name, str) or not NAME_RE.fullmatch(secret_name):
                        raise ValueError("secret must be an environment variable name")
                    secret = env_value(self.core.cfg.env, secret_name)
                    if not secret:
                        raise ValueError("the signing secret environment variable is missing")
                try:
                    url = _receiver_url(row.get("url"))
                except (ValueError, UnicodeError):
                    raise ValueError("url must be an HTTPS URL or an HTTP loopback URL") from None
            except ValueError as exc:
                log.warning("Skipping webhooks.subscriptions #%d: %s", index, exc)
                continue
            names.add(name)
            subscriptions.append(Subscription(url, None if agents is None else frozenset(
                agent.removeprefix("agent:") for agent in agents
            ), secret))
        return tuple(subscriptions)

    def schedule(self, task_id: str) -> None:
        # Inbox writes are synchronous. The worker checks the committed row, so a rolled-back write cannot send.
        asyncio.get_running_loop()
        self.core.spawn(self._dispatch(task_id), name="dispatch-webhook")

    def _safe_text(self, value: str) -> str:
        if _CREDENTIAL_TEXT.search(value):
            return ""
        for credential in self.credentials:
            value = value.replace(credential, "[redacted]")
        return _OPAQUE_TEXT.sub("[redacted]", value)

    async def _dispatch(self, task_id: str) -> None:
        row = self.core.store.one(
            """SELECT t.handle, t.agent, t.created_at, h.title, i.data FROM conversation_tasks t
               JOIN handles h ON h.handle = t.handle JOIN inbox i ON i.id = t.inbox_id WHERE t.id = ?""",
            (task_id,),
        )
        if row is None:
            return
        matches = [sub for sub in self.subscriptions if sub.agents is None or row["agent"] in sub.agents]
        if not matches:
            return
        data = json.loads(row["data"])
        sender = data.get("from") or {}
        if not isinstance(sender, dict) or sender.get("kind") == "system" or data.get("trust") == "system":
            return
        reserved = {URL(url) for block in self.core.blocks.values() for url in block.routine_webhook_urls()}
        subscriptions = [sub for sub in matches if sub.url not in reserved]
        if not subscriptions:
            return
        raw_text = data.get("raw_text") or data.get("text") or ""
        if data.get("trust") != "owner":
            _, _, framed = raw_text.partition(f"\n{OPEN}\n")
            message, closed, _ = framed.partition(f"\n{CLOSE}\n")
            raw_text = message if closed else ""
        raw_text = raw_text.strip()
        safe_text = self._safe_text(raw_text).strip()
        body_length = min(len(raw_text), len(safe_text))
        preview_limit = PREVIEW_LIMIT - 1  # Reserve one character for the ellipsis.
        if body_length <= PREVIEW_LIMIT:
            # Leave out at least half of a short body and keep the preview shorter even with the ellipsis.
            preview_limit = max(0, min(body_length // 2, body_length - 2))
        preview = safe_text[:preview_limit].rstrip()
        title = row["title"]
        if title:
            inferred_title = display_subject(None, raw_text, "")
            plain_body = display_subject(raw_text, None, "")
            if not raw_text or title == inferred_title or raw_text in title or (
                plain_body and plain_body.casefold() in title.casefold()
            ):
                title = None
        sender_name = sender.get("agent") or sender.get("user_name") or sender.get("label") or sender.get("kind") or ""
        body = json.dumps({
            "event": "dispatch", "handle": row["handle"], "task_id": task_id, "agent": row["agent"],
            "from": self._safe_text(str(sender_name)) or None, "title": self._safe_text(title or "") or None,
            "text_preview": preview + "…" if preview else "", "created_at": iso(row["created_at"]),
        }, ensure_ascii=False, separators=(",", ":")).encode()
        if self.http is None:
            self.http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=TIMEOUT_S),
                                              cookie_jar=aiohttp.DummyCookieJar())
        await asyncio.gather(*(self._deliver(self.http, sub, body) for sub in subscriptions))

    async def _deliver(self, http: aiohttp.ClientSession, sub: Subscription, body: bytes) -> None:
        headers = {"Content-Type": "application/json"}
        if sub.secret is not None:
            headers[SIGNATURE_HEADER] = f"sha256={hmac_sha256(sub.secret, body)}"
        status: int | str = "unreachable"
        for delay in DELAYS_S:
            if delay:
                await asyncio.sleep(delay)
            try:
                async with asyncio.timeout(TIMEOUT_S):
                    status, _ = await post_json(http, sub.url, body, headers)
            except TimeoutError:
                status = "timeout"
            except (aiohttp.ClientError, OSError):
                status = "unreachable"
            else:
                if 200 <= status < 300:
                    return
        host = self._safe_text(sub.url.host or "") or "[redacted]"
        log.warning("Webhook delivery abandoned: event=dispatch host=%s status=%s attempts=%d",
                    host, status, len(DELAYS_S))

    async def aclose(self) -> None:
        if self.http is not None:
            await self.http.close()
