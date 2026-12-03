"""The MCP block: MCP clients (Claude, ChatGPT, Gemini, Claude Code, Capy, ...), signed in with OAuth, a bearer key or a
pairing-code key, calling the core through tools.

Generic tools come first: send, reply, wait, inbox, status, result, cancel and targets go to whichever block owns the
target or conversation. Each block adds its own tools, named <block>_<tool>. The old capy_* names stay listed as
deprecated aliases while mcp.legacy_aliases is on (the default this release); every call to one is counted.
The server instructions start with the shared guide baseline.
"""

from __future__ import annotations

import contextvars
from contextlib import AbstractAsyncContextManager
from typing import TYPE_CHECKING, Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, InputRequiredResult, TextContent, ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field, ValidationError, create_model, model_validator
from starlette.routing import BaseRoute, Mount

from ... import __version__
from ...audit import CONVERSATION_RE
from ...auth import Principal
from ...chat_admin import ChatRoutingAdmin
from ...chat_routing import ChannelCaps
from ...doc_links import rewrite_doc_links
from ...guard import MCP_BODY_LIMIT
from ...guidance import GuideTrigger, guide_bundle, guide_for
from ...issue_report import report as issue_report
from ...issue_report import save_draft as save_issue_draft
from ...memory import GENERAL, SYNC_SOURCE_LABELS, MemoryError_, since_time
from ...modes import ChannelModes
from ...projects import Project, ProjectError
from ...refusals import PROJECT_LINK_REQUIRED, ROUTE_TARGET_KIND, PolicyRefusal
from ...routes import RouteError
from ...targets import CAPTAIN_SLUG, LEGACY_KINDS
from ...trust import memory_label
from .. import Block, Manifest
from .events import EventsExtension, advertise_events
from .policy import (BLOCK_ROLES, CONVERSATION_CONFLICT, CONVERSATION_REQUIRED, MEMORY_NOT_FOUND, OWNER_REQUIRED,
                     ROUTE_REQUIRED, SCOPE_REQUIRED, TARGET_REQUIRED, TOOL_REQUIRED, ReadPolicy, Role, can_read_project, catalog_refusal,
                     default_memory_scopes, granted_memory_scopes, mutation_roles, read_refusal, read_roles)
from .push import InboxPush
from .tasks import TasksExtension

if TYPE_CHECKING:
    from ...core import Switchboard

PRINCIPAL_SCOPE = "switchboard.principal"
TASK_MODE: contextvars.ContextVar[bool] = contextvars.ContextVar("switchboard_task_mode", default=False)

READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
READ_REMOTE = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
WRITE_IDEMPOTENT = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)
SEND = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True)
DELETE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False)

Scope = Annotated[str, Field(description="A granted scope: 'project:<slug>', 'agent:<name>' or 'general'")]
ProjectArg = Annotated[str | None, Field(description="Project slug (project_list). Memory reads add general only when granted")]
Namespace = Annotated[str, Field(description="Inside the scope: profile, decisions, notes, or e.g. notes/meetings; lowercase, up to 3 levels")]
ScopesArg = Annotated[list[str] | None, Field(description="Exact granted scopes, e.g. ['agent:notes-bot'] or ['project:example', 'general']")]


class FileIn(BaseModel):
    name: str = Field(description="File name, e.g. spec.md")
    text: str | None = Field(default=None, description="File content as text")
    base64: str | None = Field(default=None, description="File content as base64, for binary files")
    media_type: str | None = Field(default=None, description="MIME type, e.g. text/markdown")


class MemorySyncItem(BaseModel):
    source_key: str = Field(description="Stable native memory ID or path")
    title: str = ""
    body: str = ""
    scope: str | None = None
    namespace: str | None = None
    tags: list[str] | None = None
    deleted: bool = False


class ProjectLinks(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def supported_keys(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.keys() - cls.model_fields.keys():
            raise PolicyRefusal(PROJECT_LINK_REQUIRED)
        return data


class RouteDefaults(BaseModel):
    model: str | None = Field(default=None, description="Model id for new work on the target, e.g. anthropic/claude-opus-5-5")
    repos: list[str] | None = Field(default=None, description="Repos every task on this route concerns")
    mode: Literal["captain_thread", "new_thread"] | None = Field(default=None, description="For a Captain: message its thread (default) or start a crew thread")
    delivery: Literal["queue", "steer", "interrupt"] | None = Field(default=None, description="How a message reaches a busy thread")


Links: Any = None  # the project links model, built per server from the link keys its blocks and agents provide


def principal_of(request: Any) -> Principal | None:
    p = request.scope.get(PRINCIPAL_SCOPE) if request is not None else None
    return p if isinstance(p, Principal) else None


class LimitedServer(MCPServer):
    """Apply the same tool and role policy to discovery and dispatch."""

    modes: ChannelModes
    roles: dict[str, Role]
    read_roles: dict[str, ReadPolicy]
    github_actions: dict[str, str]

    def _audit_refusal(self, p: Principal | None, tool: str | None, reason: str, arguments: dict[str, Any] | None = None) -> None:
        arguments = arguments or {}
        conversation = next((value for key in ("conversation", "handle", "forward", "in_reply_to", "ref")
                             if isinstance(value := arguments.get(key), str) and CONVERSATION_RE.fullmatch(value)), None)
        core = self.modes.core
        if conversation and not core.store.one("SELECT 1 FROM handles WHERE handle = ?", (conversation,)):
            conversation = None
        core.audit.record(origin=p.origin if p else "mcp", source=p.source if p else "-",
                          client=p.client_id if p else "-", destination="mcp", action="tool_refused",
                          outcome="refused", target=tool, conversation=conversation, detail=reason)

    async def call_tool(self, name: str, arguments: dict[str, Any], context: Context | None = None) -> CallToolResult | InputRequiredResult:
        request_context = getattr(context, "request_context", None)
        p = principal_of(getattr(request_context, "request", None))
        tool = next((t for t in await self.list_tools() if t.name == name), None)
        role = self.roles.get(name)
        reason = catalog_refusal(p, name, tool, role, self.read_roles.get(name))
        if reason is None and p is not None:
            if name in self.github_actions and (conversation := arguments.get("conversation")) is not None:
                handle = arguments.get("handle")
                if handle is not None and handle != conversation:
                    reason = CONVERSATION_CONFLICT
                elif isinstance(conversation, str):
                    arguments = {**arguments, "handle": conversation}
                    del arguments["conversation"]
            if reason is None:
                reason = await self._argument_refusal(p, name, role, arguments)
        if reason:
            if reason.startswith("Error: The path "):
                self._audit_refusal(p, tool.name if tool else None, MEMORY_NOT_FOUND, arguments)
                return CallToolResult(content=[TextContent(type="text", text=reason)], is_error=True)
            message = reason
            if reason == OWNER_REQUIRED and p is not None and p.kind == "connect":
                message = f"This key belongs to a connected agent. {reason}"
            elif reason == TOOL_REQUIRED and p is not None:
                message = f"the {p.source} key may call only {', '.join(p.tools or ()) or 'no tools'}"
            refusal = PolicyRefusal(reason, message)
            self._audit_refusal(p, tool.name if tool else None, refusal.reason, arguments)
            refusal.audited = True
            raise ToolError(str(refusal)) from refusal
        if role and p is not None and name not in ("wait", "inbox", "capy_wait", "capy_inbox", "slack_wait", "task_claim", "task_update"):
            self._check_mode(p, name, arguments)
        if p is not None and tool is not None:
            self.modes.core.owner_delivery.record_activity(p)
        try:
            return await super().call_tool(name, arguments, context)
        except ToolError as exc:
            cause: BaseException | None = exc
            while cause is not None:
                if isinstance(cause, PolicyRefusal):
                    if not cause.audited:
                        self._audit_refusal(p, name, cause.reason, arguments)
                        cause.audited = True
                    if isinstance(cause, MemoryError_):
                        return CallToolResult(content=[TextContent(type="text", text=str(cause))], is_error=True)
                    raise ToolError(str(cause)) from cause
                if isinstance(cause, MemoryError_):
                    return CallToolResult(content=[TextContent(type="text", text=str(cause))], is_error=True)
                cause = cause.__cause__
            if isinstance(exc, UnexpectedToolError) or not isinstance(error := exc.__cause__, ValidationError):
                raise
            properties = (self._tool_input_schema(name) or {}).get("properties", {})
            parts, missing, invalid = [], [], []
            for issue in error.errors(include_input=False, include_context=False, include_url=False):
                loc = issue["loc"]
                if name == "inbox" and loc == ("limit",) and issue["type"] in ("greater_than_equal", "less_than_equal"):
                    limits = properties["limit"]
                    parts.append(f"Use a limit from {limits['minimum']} to {limits['maximum']}.")
                elif loc and loc[0] in properties:
                    (missing if issue["type"] == "missing" else invalid).append(loc[0])
            if missing:
                parts.append(f"Provide {', '.join(dict.fromkeys(missing))}.")
            if invalid:
                parts.append(f"Check {', '.join(dict.fromkeys(invalid))}.")
            raise ToolError(" ".join(parts) or "Check the tool arguments.") from error

    async def _argument_refusal(self, p: Principal, name: str, role: Role | None, arguments: dict[str, Any]) -> str | None:
        if read_role := self.read_roles.get(name):
            return read_refusal(self.modes.core, p, name, arguments, read_role)
        owner = p.is_unrestricted_owner
        if role == "route" and not owner:
            agent = arguments.get("agent")
            if not isinstance(agent, str) or agent.strip().lower() != p.source:
                return ROUTE_REQUIRED
            project = arguments.get("project")
            scope = "project:" + project.strip().lower().removeprefix("project:") if isinstance(project, str) and project.strip() else None
            if not p.allows_routing_scope(scope or "general"):
                return SCOPE_REQUIRED
            if name == "routes_set" and p.targets is not None and isinstance(target := arguments.get("target"), str):
                from ...core import CoreError

                try:
                    await self.modes.core.check_target(p, target, scope.removeprefix("project:") if scope else None)
                except CoreError:
                    return TARGET_REQUIRED
        if role == "self" and name in ("reply", "cancel", "capy_reply", "capy_cancel"):
            ref = arguments.get("conversation" if name in ("reply", "cancel") else "thread_id" if name == "capy_reply" else "handle")
            if isinstance(ref, str):
                ref = ref.strip()
                core = self.modes.core
                if ref.startswith("h_"):
                    handle = core.inbox.handle(ref)
                    if handle and handle["destination"] == "mailbox":
                        if name == "reply":
                            return None if core.inbox.participant(handle, p.source) else CONVERSATION_REQUIRED
                        if name == "cancel":
                            return None if p.source == handle["ref"] else CONVERSATION_REQUIRED
                    own = bool(handle and handle["owner"] == p.source)
                else:
                    own = bool(core.store.one("SELECT 1 FROM handles WHERE owner = ? AND ref = ?", (p.source, ref)))
                if not owner and not own:
                    return CONVERSATION_REQUIRED
        return None

    async def _handle_list_tools(self, ctx: Any, params: Any) -> Any:
        out = await super()._handle_list_tools(ctx, params)
        p = principal_of(getattr(ctx, "request", None))
        out.tools = [t for t in out.tools if catalog_refusal(p, t.name, t, self.roles.get(t.name), self.read_roles.get(t.name)) is None]
        return out

    def _check_mode(self, p: Principal, name: str, arguments: dict[str, Any]) -> None:
        repo = None
        if name in self.github_actions:
            action = self.github_actions[name]
            ref, repo = arguments.get("handle"), arguments.get("repo")
        else:
            ref = next((arguments[k] for k in ("conversation", "handle", "forward", "in_reply_to", "ref")
                        if isinstance(arguments.get(k), str)), None)
            action = name
            if (action == "reply" and arguments.get("to_owner") is True) or (action == "agent_send" and ref):
                action = "notify_owner"
            elif action == "send" and arguments.get("forward"):
                action = "forward"
        if action == "notify_owner":
            return
        try:
            self.modes.check(p, ref if isinstance(ref, str) else None, action, repo if isinstance(repo, str) else None)
        except PolicyRefusal as refusal:
            self._audit_refusal(p, name, refusal.reason, arguments)
            refusal.audited = True
            raise ToolError(str(refusal)) from refusal


class WaitCaps:
    """wait limits per agent. Hosted Claude allows 240 s per call; Claude Code by default fails a request with no response byte in 60 s."""

    def __init__(self, raw: dict[str, Any] | None):
        raw = raw or {}
        self.default_s = float(raw.get("default_s", 60))
        self.max_s = float(raw.get("max_s", 200))
        self.agents = {str(k).lower(): dict(v or {}) for k, v in (raw.get("agents") or {"claude-code": {"default_s": 45, "max_s": 55}}).items()}

    def for_agent(self, agent: str) -> tuple[float, float]:
        a = self.agents.get(agent.lower(), {})
        mx = float(a.get("max_s", self.max_s))
        return min(float(a.get("default_s", self.default_s)), mx), mx

    def clamp(self, agent: str, asked: float | None) -> float:
        default, mx = self.for_agent(agent)
        return max(0.0, min(mx, default if asked is None else float(asked)))


class MCPBlock(Block):
    manifest = Manifest(id="mcp", title="MCP", kind="source", level_in="mcp", speaks=("message",),
                        config_schema={"type": "object", "properties": {"legacy_aliases": {"type": "boolean"}, "wait": {"type": "object"}}})

    def __init__(self, core: "Switchboard", config: dict[str, Any]):
        super().__init__(core, config)
        self.wait_caps = WaitCaps(config.get("wait"))
        self.legacy_aliases = bool(config.get("legacy_aliases", True))
        self.mcp: MCPServer | None = None
        self.app: Any = None
        self.events = EventsExtension(self, **(config.get("_events") or {}))
        self.push = InboxPush(core)

    def bind(self) -> None:
        self.mcp = self.build()
        self.app = self.mcp.streamable_http_app(
            stateless_http=True,
            json_response=True,
            max_request_body_size=MCP_BODY_LIMIT,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )

    def routes(self) -> list[BaseRoute]:
        return [Mount("/", app=self.app)]

    def status(self) -> dict[str, Any]:
        if not (self.core.cfg.public_url or "").startswith("https://"):
            return {"manual_steps": ["Give SwB a public HTTPS address for hosted MCP clients."]}
        return {}

    def lifespan(self) -> AbstractAsyncContextManager[None]:
        return self.app.router.lifespan_context(self.app)

    async def start(self) -> None:
        self.events.start()
        self.push.start()

    async def aclose(self) -> None:
        await self.events.close()

    def instructions(self) -> str:
        parts = [guide_bundle()["guides"]["baseline"]["text"].strip()]
        parts.extend(b.manifest.instructions.strip() for b in self.core.blocks.values() if b.manifest.instructions)
        return rewrite_doc_links("\n\n".join(parts), self.core.cfg.public_url)

    def build(self) -> MCPServer:
        core = self.core
        task_destinations = {b.name for b in core.blocks.values() if b.manifest.id == "capy"}
        extensions = [self.events, TasksExtension(self, task_destinations)] if task_destinations else [self.events]
        mcp = LimitedServer(name="swb", title="SwB", version=__version__, instructions=self.instructions(), extensions=extensions,
                            subscriptions=self.push.bus)
        mcp.modes = core.modes
        mcp.roles = mutation_roles(core)
        mcp.read_roles = read_roles(core)
        mcp.github_actions = {f"{b.name}_{action}": action for b in core.blocks.values() if b.manifest.id == "github"
                              for action in BLOCK_ROLES["github"]}
        mcp.middleware.append(advertise_events)

        async def memory_instructions(ctx: Any, call_next: Any) -> Any:
            result = await call_next(ctx)
            if ctx.method == "initialize" and result.get("instructions"):
                result["instructions"] += "\n" + core.memory_sync_status()
            return result

        mcp.middleware.append(memory_instructions)
        global Links
        link_keys = tuple(dict.fromkeys(core.projects.link_keys))
        Links = create_model("Links", __base__=ProjectLinks,
                             repos=(list[str] | None, Field(default=None, description="owner/repo names that belong to the project")),
                             **{k: (str | None, Field(default=None, description=f"The matching {k.removesuffix('_project').replace('_', ' ')} project (id or name)"))
                                for k in link_keys})

        def who(ctx: Context) -> Principal:
            p = principal_of(ctx.request_context.request)
            if p is None:
                raise ToolError("unauthenticated")
            return p

        @mcp.tool(title="Read the SwB guide", description="Read SwB guidance and skill install commands for your role and server version. Set include_docs to read related docs.", annotations=READ)
        async def swb_guide(ctx: Context, trigger: GuideTrigger = "wake", include_docs: bool = False) -> dict[str, Any]:
            return guide_for(who(ctx), core.agents, core.projects, core.cfg.public_url, trigger, include_docs)

        @mcp.tool(title="Report an SwB issue", description=(
            "Draft a GitHub bug report for an SwB bug that blocks your work. SwB adds the version, install, "
            "deployment, block state, notices and a short log tail, removes secrets and personal data, and returns a "
            "prefilled GitHub issue link. Give the link to the user. The user reviews the issue on GitHub and submits it."),
            annotations=WRITE)
        async def report_issue(
            ctx: Context,
            title: Annotated[str, Field(description="Short issue title, e.g. 'Slack replies stop after a reconnect'")],
            what_happened: Annotated[str, Field(description="What SwB did, with tool names and error text")],
            expected: Annotated[str, Field(description="What you expected SwB to do")],
            steps: Annotated[str, Field(description="Steps that show the bug, one per line")] = "",
            summary: Annotated[str, Field(description="One or two sentences for the issue summary. Defaults to the title")] = "",
            notes: Annotated[str, Field(description="Other facts that help, such as a workaround")] = "",
            notice: Annotated[str | None, Field(description="The SwB notice key or conversation handle the bug came from")] = None,
        ) -> dict[str, Any]:
            p = who(ctx)
            request = ctx.request_context.request
            raw = {"title": title, "summary": summary or title, "what_happened": what_happened, "expected": expected,
                   "steps": steps, "notes": notes, "notice": notice}
            out = issue_report(core, p, raw, user_agent=request.headers.get("user-agent") if request is not None else None,
                               drafted_by=p.routing_identity)
            draft_id = save_issue_draft(core, p.routing_identity, out["fields"], out["notice"])
            review = f"{core.base_url.rstrip('/')}/settings?report={draft_id}"
            return {"draft_id": draft_id, "issue_url": out["url"], "review_url": review, "trimmed": out["trimmed"],
                    "fields": out["fields"], "diagnostics": out["diagnostics"],
                    "next": ("Give the user issue_url. It opens GitHub with every field filled in, and the user reviews it there "
                             "and submits. The user can also review the draft in the SwB console at review_url."
                             + (" The log tail was trimmed to fit the link. Paste diagnostics into the issue if the user asks."
                                if out["trimmed"] else ""))}

        def sync(fn: Any, *a: Any, **kw: Any) -> Any:
            try:
                return fn(*a, **kw)
            except (MemoryError_, ProjectError, RouteError) as e:
                raise ToolError(str(e)) from e

        def need_routing(p: Principal, scope: str) -> None:
            if not p.allows_routing_scope(scope):
                raise PolicyRefusal(SCOPE_REQUIRED, f"the {p.source} key is limited to {', '.join(p.scopes or ())}; {scope} is outside it")

        def pscope(slug: str) -> str:
            return "project:" + slug.strip().lower().removeprefix("project:")

        def reading(p: Principal, project: str | None, include_general: bool, scopes: list[str] | None, what: str) -> tuple[list[str], str | None]:
            note = None
            if scopes:
                granted = granted_memory_scopes(core, p, scopes)
                if not granted:
                    raise PolicyRefusal(MEMORY_NOT_FOUND)
                ss = sync(core.memory.explicit_scopes, granted, project)
                if len(granted) < len(scopes):
                    note = "Skipped scopes outside this key's grants."
            elif not project:
                ss = default_memory_scopes(core, p)
            else:
                ss = granted_memory_scopes(core, p, sync(core.memory.read_scopes, project, include_general))
            if not ss:
                raise PolicyRefusal(MEMORY_NOT_FOUND)
            cross = [s for s in ss if s != GENERAL and (not project or s != pscope(project))]
            if cross:
                core.audit_memory(p, "cross_read", ",".join(cross), f"{what} while working in {project or 'general'}")
            return ss, note

        async def run(coro: Any) -> Any:
            from ...blocks import BlockError as DestinationError
            from ...companions import DeviceActionError
            from ...core import CoreError

            try:
                return await coro
            except DeviceActionError as e:
                raise ToolError(e.display) from None
            except (CoreError, DestinationError, MemoryError_, ProjectError, RouteError, PermissionError) as e:
                raise ToolError(str(e)) from e

        @mcp.tool(title="Channel modes", description="Read the modes and targets for channels and repositories you can see. See which agent handles triage.", annotations=READ)
        async def modes_status(ctx: Context) -> dict[str, Any]:
            p = who(ctx)
            await core.modes.refresh(p)
            return core.modes.status(p, slugs=await core.modes.status_slugs(p))

        @mcp.tool(title="Set a channel mode", description="Owner only. Set a space or channel override. Choose a target listed by targets, such as agent:beta. Omit target to keep the binding. Pass an empty target to clear it. Use inherit to clear the override. The triage agent can reply by default.", annotations=WRITE)
        async def space_mode(ctx: Context, block: str, space: str, mode: str, channel: str = "",
                             actions: list[str] | None = None, project: str | None = None, target: str | None = None) -> dict[str, Any]:
            try:
                return await core.modes.set(who(ctx), block, space, mode, channel, actions, project, target)
            except (ValueError, PermissionError) as e:
                raise ToolError(str(e)) from e

        async def chat_main(ctx: Context, block: str | None = None, space: str | None = None,
                            chat: str | None = None) -> dict[str, Any]:
            admin = await ChatRoutingAdmin.load(core, who(ctx))
            return admin.status(block, space, chat)

        async def chat_main_set(ctx: Context, block: str, space: str, target: str, chat: str = "") -> dict[str, Any]:
            admin = await ChatRoutingAdmin.load(core, who(ctx))
            try:
                return admin.set(block, space, chat, target)
            except (ValueError, PermissionError) as e:
                raise ToolError(str(e)) from e

        if any(isinstance(getattr(provider, "caps", None), ChannelCaps) for provider in core.blocks.values()):
            mcp.tool(title="Read chat main agents",
                     description="Read who answers in the blocks, spaces and chats you can see. Omit chat for every chat or pass an empty chat for the whole space.",
                     annotations=READ)(chat_main)
            mcp.tool(title="Set a chat main agent",
                     description="Owner only. Choose a target from targets. Pass an empty chat for the whole space. Pass an empty target to restore the inherited main agent.",
                     annotations=WRITE_IDEMPOTENT)(chat_main_set)

        # Memory and projects ------------------------------------------------------------------

        @mcp.tool(
            title="Save to shared memory",
            description="Save memory in a granted scope. Use 'project:<slug>' for project facts or 'agent:<name>' for agent memory. With a general grant, pass confirm_general=true after the owner agrees. Update an entry you wrote by ID or by scope, namespace and key. The owner can update any entry.",
            annotations=WRITE,
        )
        async def memory_write(
            ctx: Context,
            scope: Scope,
            namespace: Namespace,
            title: Annotated[str, Field(description="Short title")],
            body: Annotated[str, Field(description="Markdown content, max 20k chars")],
            key: Annotated[str | None, Field(description="Optional stable slug; the same scope+namespace+key updates that entry")] = None,
            tags: Annotated[list[str] | None, Field(description="Optional tags")] = None,
            id: Annotated[str | None, Field(description="Update the entry with this id instead")] = None,
            mode: Literal["replace", "append"] = "replace",
            project: Annotated[str | None, Field(description="The project you are working in. A project scope that differs from it is rejected")] = None,
            confirm_general: Annotated[bool, Field(description="Required for scope 'general': the owner agreed this applies to every project")] = False,
        ) -> dict[str, Any]:
            return sync(core.write_memory, who(ctx), scope=scope, namespace=namespace, title=title, body=body, key=key, tags=tags, id=id,
                        mode=mode, confirm_general=confirm_general, project=project)

        @mcp.tool(title="Search shared memory", description="Search granted scopes. Pass project for that project, or scopes for exact scopes such as agent:<name>. General is included only when granted. For a private project, use its project name.", annotations=READ)
        async def memory_search(
            ctx: Context,
            query: str,
            project: ProjectArg = None,
            include_general: bool = True,
            namespace: Annotated[str | None, Field(description="Namespace prefix filter")] = None,
            limit: Annotated[int, Field(ge=1, le=50)] = 10,
            scopes: ScopesArg = None,
        ) -> dict[str, Any]:
            ss, note = reading(who(ctx), project, include_general, scopes, f"search {query!r}")
            out = sync(core.memory.search, query=query, scopes=ss, namespace=namespace, limit=limit, framed=True)
            return {**out, "note": note} if note else out

        @mcp.tool(title="Read a memory", description="Read a memory by path, ID, or scope, namespace and key.", annotations=READ)
        async def memory_read(ctx: Context, id: str | None = None, scope: str | None = None, namespace: str | None = None,
                              key: str | None = None, path: str | None = None) -> dict[str, Any]:
            return sync(core.read_memory, who(ctx), id=id, scope=scope, namespace=namespace, key=key, path=path)

        @mcp.tool(title="List memories", description="List memories newest first with per-namespace counts. project works as in memory_search.", annotations=READ)
        async def memory_list(
            ctx: Context,
            project: ProjectArg = None,
            include_general: bool = True,
            namespace: str | None = None,
            limit: Annotated[int, Field(ge=1, le=200)] = 50,
            offset: Annotated[int, Field(ge=0)] = 0,
            scopes: ScopesArg = None,
            since: Annotated[str | None, Field(description="List changes since this ISO date or time")] = None,
        ) -> dict[str, Any]:
            ss, note = reading(who(ctx), project, include_general, scopes, "list")
            out = sync(core.memory.list, scopes=ss, namespace=namespace, limit=limit, offset=offset,
                       since=sync(since_time, since) if since is not None else None)
            for item in out["items"]:
                item["title"] = memory_label(item["title"])
            return {**out, "note": note} if note else out

        @mcp.tool(title="Delete a memory", description="Delete an entry you wrote within your grants. The owner can delete any entry. SwB keeps the history.", annotations=DELETE)
        async def memory_delete(ctx: Context, id: str | None = None, path: str | None = None) -> dict[str, Any]:
            return sync(core.delete_memory, who(ctx), id, path=path)

        @mcp.tool(title="Move a memory to another scope", description="Move an entry you wrote between granted project or agent scopes. The owner can move any entry. SwB keeps its ID and history.", annotations=WRITE_IDEMPOTENT)
        async def memory_move(ctx: Context, id: str, to_scope: Annotated[str, Field(description="'project:<slug>' or 'agent:<name>'")]) -> dict[str, Any]:
            return sync(core.move_memory, who(ctx), id, to_scope)

        @mcp.tool(title="Promote a memory to general", description="Use the owner's sign-in to move an entry to general. SwB keeps its ID and history.", annotations=WRITE_IDEMPOTENT)
        async def memory_promote(ctx: Context, id: str, to: Literal["general"] = "general") -> dict[str, Any]:
            return sync(core.move_memory, who(ctx), id, to, promote=True)

        @mcp.tool(title="View memory files", description="List a folder or read a file with line numbers under /memories.", annotations=READ)
        async def memory_view(ctx: Context, path: str = "/memories", view_range: list[int] | None = None) -> str:
            return sync(core.view_memory, who(ctx), path, view_range)

        @mcp.tool(title="Create a memory file", description="Create a file in a topic folder under /memories.", annotations=WRITE)
        async def memory_create(ctx: Context, path: str, file_text: str, tags: list[str] | None = None, confirm_general: bool = False,
                                overwrite: bool = False) -> str | dict[str, Any]:
            return sync(core.create_memory, who(ctx), path, file_text, tags, confirm_general, overwrite)

        @mcp.tool(title="Replace text in a memory file", description="Replace one exact match in a memory file.", annotations=WRITE)
        async def memory_str_replace(ctx: Context, path: str, old_str: str, new_str: str = "") -> str:
            return sync(core.replace_memory_text, who(ctx), path, old_str, new_str)

        @mcp.tool(title="Insert text in a memory file", description="Insert text after a line. Use 0 for the start of the file.", annotations=WRITE)
        async def memory_insert(ctx: Context, path: str, insert_line: int, insert_text: str) -> str:
            return sync(core.insert_memory_text, who(ctx), path, insert_line, insert_text)

        @mcp.tool(title="Rename memory files", description="Rename or move a file or topic folder between granted scopes.", annotations=WRITE_IDEMPOTENT)
        async def memory_rename(ctx: Context, old_path: str, new_path: str) -> str:
            return sync(core.rename_memory, who(ctx), new_path, old_path=old_path)

        @mcp.tool(title="Read memory history", description="List revisions for a memory by path or ID.", annotations=READ)
        async def memory_history(ctx: Context, id: str | None = None, path: str | None = None, limit: int = 20) -> dict[str, Any]:
            return sync(core.memory_history, who(ctx), id=id, path=path, limit=limit)

        @mcp.tool(title="Restore a memory revision", description="Restore a revision by path or ID and keep the current scope.", annotations=WRITE_IDEMPOTENT)
        async def memory_restore(ctx: Context, rev: int, id: str | None = None, path: str | None = None) -> dict[str, Any]:
            return sync(core.restore_memory, who(ctx), rev, id=id, path=path)

        @mcp.tool(title="Summarize memory", description="List recent memory paths and titles in granted scopes.", annotations=READ)
        async def memory_summary(ctx: Context, project: ProjectArg = None, scopes: ScopesArg = None,
                                 limit_chars: Annotated[int, Field(ge=1)] = 6000) -> str:
            return sync(core.memory_summary, who(ctx), project, scopes, limit_chars)

        @mcp.tool(title="Sync native memory",
                  description=f"Copy up to 50 native memories. Keep each source key stable. Use one of these memory sources {SYNC_SOURCE_LABELS}.",
                  annotations=WRITE)
        async def memory_sync(ctx: Context, source: str, items: list[MemorySyncItem], project: ProjectArg = None,
                              scope: str | None = None) -> dict[str, Any]:
            return sync(core.sync_memory, who(ctx), source, [item.model_dump() for item in items], project, scope)

        @mcp.tool(title="Set memory sync", description="Read or set the owner's memory sync switch.", annotations=WRITE_IDEMPOTENT)
        async def memory_settings(ctx: Context, sync: bool | None = None) -> dict[str, Any]:
            if sync is None:
                return core.memory_settings()
            return core.set_memory_setting(who(ctx), sync)
        from .memory_backup_tools import register as register_memory_backup

        register_memory_backup(mcp, core, who, sync)

        @mcp.tool(
            title="Session briefing",
            description="Read granted memory and your conversations in progress. Pass a project for its links or scopes to select memory. Paired keys default to their grants. The owner's sign-in includes the routed Captain's digest and crew activity.",
            annotations=READ_REMOTE,
        )
        async def context_pack(ctx: Context, project: ProjectArg = None, scopes: ScopesArg = None) -> str:
            p = who(ctx)
            ss, note = reading(p, project, True, scopes, "briefing")
            out = await run(core.context_pack(p, project, ss))
            return f"{out}\n\n{note}" if note else out

        @mcp.tool(title="List projects", description="List public projects and private projects you have a named grant to see. The owner sees every project. Pass hint to find a project by repository or name. pending_projects lists new slugs waiting for a routine registration.", annotations=READ)
        async def project_list(ctx: Context, include_archived: bool = False, hint: str | None = None) -> dict[str, Any]:
            p = who(ctx)
            block = next((b for b in core.blocks.values() if b.manifest.id == "claude-routine"), None)
            pending = block.pending_projects() if block is not None else []

            def visible(project: Project) -> bool:
                return can_read_project(p, project)

            if hint:
                return {"matches": sync(core.projects.resolve, hint, visible=visible), "pending_projects": pending}
            return {"projects": [project.as_dict() for project in core.projects.list(include_archived) if visible(project)],
                    "pending_projects": pending}

        @mcp.tool(title="Create a project", description="Create a project, a memory scope 'project:<slug>'. Do this only when the owner starts a genuinely new project. Pass its repos: SwB then links it to its counterpart in each block (a Capy project, say) and routes it (result.auto); ambiguous matches come back as candidates to ask the owner about.", annotations=WRITE)
        async def project_create(ctx: Context, slug: Annotated[str, Field(description="lowercase-dashed, e.g. switchboard")], name: str,
                                 description: str = "", links: Links | None = None,
                                 private: Annotated[bool, Field(description="Require a named project grant for non-owner reads")] = False) -> dict[str, Any]:
            p = who(ctx)
            out = sync(core.projects.create, slug=slug, name=name, description=description, links=links.model_dump(exclude_none=True) if links else None,
                       private=private).as_dict()
            core.audit.record(origin=p.origin, source=p.source, client=p.client_id, destination="core",
                              action="project_create", outcome="ok", target=out["slug"], detail="Created project.")
            out["auto"] = await run(core.project_sync(p, out["slug"]))
            return out

        @mcp.tool(title="Update a project", description="Rename (new_slug moves its memories and routes), describe, relink, archive or restore a project, or mark it private. links merge: a field set to empty clears it. While a block's link is empty, it tries to link and route the project (result.auto).", annotations=WRITE_IDEMPOTENT)
        async def project_update(ctx: Context, slug: str, name: str | None = None, description: str | None = None, links: Links | None = None,
                                 new_slug: str | None = None, archived: bool | None = None, private: bool | None = None,
                                 force: Annotated[bool, Field(description="Let the automatic link and route replace existing ones")] = False) -> dict[str, Any]:
            p = who(ctx)
            out = sync(core.projects.update, slug, name=name, description=description, links=links.model_dump(exclude_unset=True) if links else None,
                       new_slug=new_slug, archived=archived, private=private).as_dict()
            changes = [
                "Renamed project." if name is not None or new_slug is not None else None,
                "Updated description." if description is not None else None,
                "Updated links." if links is not None else None,
                ("Archived project." if archived else "Restored project.") if archived is not None else None,
                ("Set project to private." if private else "Set project privacy to standard.") if private is not None else None,
            ]
            core.audit.record(origin=p.origin, source=p.source, client=p.client_id, destination="core",
                              action="project_update", outcome="ok", target=out["slug"],
                              detail=" ".join(change for change in changes if change) or "Updated project.")
            if new_slug:
                core.memory.schedule_mirror()
            given = links.model_dump(exclude_unset=True) if links else {}
            linked_now = any(v for k, v in given.items() if k != "repos")
            unlinked = any(not out["links"].get(k) for b in core.blocks.values() for k in b.manifest.link_keys)
            if not out["archived"] and (force or linked_now or unlinked):
                out["auto"] = await run(core.project_sync(p, out["slug"], force=force))
            return out

        @mcp.tool(title="Sync projects with blocks", description="Link projects to their counterparts in each block (an exact repo match beats a name match) and route each where that block suggests (for Capy: its project's only Captain). One project or all. Never replaces an existing link or route unless force. Reports what changed and the candidates when a match is ambiguous.", annotations=WRITE_IDEMPOTENT)
        async def project_sync(ctx: Context, slug: str | None = None, force: bool = False) -> dict[str, Any]:
            p = who(ctx)
            return await run(core.project_sync(p, slug, force=force))

        # Routes ---------------------------------------------------------------------------

        def route_destinations(block: str | None) -> str | tuple[str, ...]:
            names = core.route_destinations()
            if not block:
                return names
            if block not in names:
                raise ToolError(f"Choose a routing destination from {', '.join(names)}.")
            return block

        @mcp.tool(title="List routes", description="Where send goes without to, per agent and project. Resolution: agent+project, then project, then agent, then global.", annotations=READ)
        async def routes_list(ctx: Context) -> dict[str, Any]:
            who(ctx)
            return {"routes": [r.as_dict() for r in core.routes.list()]}

        @mcp.tool(
            title="Set a route",
            description="Route sends from an agent, a project, both, or all callers. Use agent:<name> for a mailbox or a block address such as capy:captain:<name>. For Capy, allow_override lets callers pass an explicit target. Audited.",
            annotations=WRITE_IDEMPOTENT,
        )
        async def routes_set(ctx: Context, target: str, project: str | None = None, agent: str | None = None, defaults: RouteDefaults | None = None,
                             allow_override: bool = False, note: str = "") -> dict[str, Any]:
            p = who(ctx)
            name, parsed = await route_target(target)
            return await run(core.set_route(p, destination=name, agent=agent, project=project, target=parsed,
                                            defaults=defaults.model_dump(exclude_none=True) if defaults else {}, allow_override=allow_override, note=note))

        async def route_target(text: str) -> tuple[str, dict[str, Any]]:
            text = text.strip()
            if text.casefold() == CAPTAIN_SLUG:
                address = await run(core.resolve_to(text))
                return address.block, {CAPTAIN_SLUG: address.id}
            prefix, sep, rest = text.partition(":")
            head = prefix.lower()
            if head == "agent" and sep:
                return "agent", {"agent": rest}
            b = core.blocks.get(head)
            if b is not None:
                route_destinations(b.name)
                kind, kind_sep, _ = rest.partition(":")
                if kind_sep and not any(k.kind == kind.strip().lower() for k in b.manifest.targets):
                    raise PolicyRefusal(ROUTE_TARGET_KIND, f"Choose a supported route target kind for {text[:120]!r}.")
                return b.name, b.parse_route_target(rest)
            owner = core._kind_owner(head) if head in LEGACY_KINDS else None
            if owner is not None:
                b = core.blocks[owner]
                return b.name, b.parse_route_target(text)
            if sep:
                raise PolicyRefusal(ROUTE_TARGET_KIND, f"Choose a supported route target kind for {text[:120]!r}.")
            name = core.route_destinations()[0]
            if name == "agent":
                raise ToolError("Use agent:<name> for a mailbox or enable a block that takes routes.")
            b = core.blocks[name]
            return b.name, b.parse_route_target(text)

        @mcp.tool(title="Remove a route", description="Remove the route for this exact agent and project. Omit both for the global route. Pass block to select a destination when several match. Audited.", annotations=DELETE)
        async def routes_remove(ctx: Context, project: str | None = None, agent: str | None = None, block: str | None = None) -> dict[str, Any]:
            p = who(ctx)
            return sync(core.remove_route, p, destination=route_destinations(block), agent=agent, project=project)

        @mcp.tool(title="Explain a route", description="Show the route that send would use for an agent and project. The agent defaults to you. Pass block to check one destination.", annotations=READ)
        async def routes_resolve(ctx: Context, project: str | None = None, agent: str | None = None, block: str | None = None) -> dict[str, Any]:
            p = who(ctx)
            return core.explain_route(agent or p.source, project, route_destinations(block))

        @mcp.tool(title="SwB status", description="Who you are signed in as (your agent name for routes), your wait limits, the blocks and their levels, and what is configured or degraded.", annotations=READ)
        async def switchboard_status(ctx: Context) -> dict[str, Any]:
            p = who(ctx)
            await core.modes.refresh(p)
            default, mx = self.wait_caps.for_agent(p.source)
            health = core.health(p, mode_slugs=await core.modes.status_slugs(p))
            if "companions" in health:
                health["companions"] = [frame_companion(row) for row in health["companions"]]
            return {"you": {"agent": p.source, "auth": p.kind, "origin": p.origin, **({"scopes": list(p.scopes)} if p.scopes is not None else {})},
                    "wait": {"default_s": default, "max_s": mx}, "capy_wait": {"default_s": default, "max_s": mx},
                    **health,
                    "agents": core.known_agents(),
                    "connected": (sorted(set(core.connections.agents())) if p.is_unrestricted_owner else [p.source] if p.kind == "connect" else [])}

        kit = Kit(self, who, run, need_routing, pscope)
        kit.register_generic(mcp)
        self.push.register(mcp, who)
        from .setup import register

        register(mcp, kit)
        for b in (core._on_demand | core.blocks).values():
            b.mcp_tools(mcp, kit)
        core.block_added.append(lambda b: b.mcp_tools(mcp, kit))
        return mcp



from .kit import Kit, frame_companion  # noqa: E402
