# 在 macOS 上轮询唤醒 Codex

LaunchAgent 每 30 秒检查一次 `agent:codex` 信箱。收到机主可信、直接发给 Codex 的新任务时，在指定工作区运行非交互式 Codex CLI。轮询件把最终答复发回原会话，再仅标记已处理的那条消息。扇出副本、未明确寻址的平台消息、外部来信和任务回复维持原有已读状态。

新版轮询件需要提供 `inbox_head`、`task_claim` 和 `task_update` 的 SwB 服务。新投递的直达任务进入 `queued`，升级时还会为未读、未结束的直达任务补建记录。服务端检查会话状态和邮件的已读位置，然后在同一事务中将可执行任务置为 `working`。最终答复送达后任务进入 `done`，CLI 失败后进入 `failed`，答复投递结果不明时进入 `blocked`。可以用 `task_get(conversation=...)` 或 `task_list` 查询。

同一聊天会话里每次派单都有自己的任务 ID。轮询件按领取到的 ID 记录结果，`task_get` 默认返回最新派单，传入 `task_id` 可查看指定任务。

## 安装

在 Mac 桌面以同一账户执行。先用 `codex login status` 确认登录，并备好支持 `codex exec --ephemeral --output-last-message` 的 CLI。选定一个允许 Codex 处理受托任务的 Git 工作区。

填入既有的 `agent:codex` 配对凭据文件路径。文件使用 [SwB 配对回执格式](https://swb.one/docs/setup/mcp-client)，轮询件读取 `key` 和 `mcp_url` 并校验配对身份。文件由当前账户持有且权限为 `0600`。若尚无专用凭据，按配对指南将该身份的配对回执直接保存在机主选定的私有位置。plist 只记录文件路径。

在包含本交付件的 checkout 根目录运行以下命令，将工作区和凭据路径替换成实际绝对路径。

```bash
install_checkout="$(pwd -P)"
workspace="/absolute/path/to/allowed/git/workspace"
pairing_file="/absolute/path/to/existing/codex-pairing.json"
codex_cli="$(command -v codex)"
state_dir="$HOME/Library/Application Support/SwB/CodexInbox"
label="uk.relaynest.swb.codex-inbox"
plist="$HOME/Library/LaunchAgents/$label.plist"

umask 077
mkdir -p "$HOME/Library/LaunchAgents" "$state_dir"
chmod 700 "$state_dir"
UV_PROJECT_ENVIRONMENT="$state_dir/venv" uv sync --locked --no-install-project
swb_python="$state_dir/venv/bin/python"

"$swb_python" - "$install_checkout" "$workspace" "$pairing_file" "$codex_cli" "$state_dir" "$plist" <<'PY'
import os
import plistlib
import sys
from pathlib import Path

checkout, workspace, pairing_file, codex, state, destination = map(Path, sys.argv[1:])
source = checkout / "integrations/codex"
with (source / "uk.relaynest.swb.codex-inbox.plist").open("rb") as file:
    plist = plistlib.load(file)
values = {
    "__PYTHON__": sys.executable,
    "__SCRIPT__": str(source / "inbox_wake.py"),
    "__CODEX__": str(codex),
    "__WORKSPACE__": str(workspace),
    "__PAIRING_FILE__": str(pairing_file),
    "__STATE_DIR__": str(state),
}
if any(not Path(value).is_absolute() for value in values.values()):
    raise SystemExit("Set absolute paths for workspace, Codex and the pairing file.")
plist["ProgramArguments"] = [values.get(value, value) for value in plist["ProgramArguments"]]
plist["EnvironmentVariables"]["PATH"] = str(codex.parent) + ":" + os.environ["PATH"]
plist["StandardOutPath"] = plist["StandardErrorPath"] = str(state / "poll.log")
with destination.open("wb") as file:
    plistlib.dump(plist, file)
destination.chmod(0o600)
PY

/usr/bin/plutil -lint "$plist"
launchctl bootstrap "gui/$(id -u)" "$plist"
launchctl print "gui/$(id -u)/$label"
```

## 验收、日志与停用

- 首次启动将本地游标写到当前可见信箱的最新邮件，再从该位置接收后续投递。升级时从已有游标接续。验收时用隔离实例、测试信和测试工作区。首轮结束后发一封要求用固定文本回复的测试信到 `agent:codex`，用 `task_get` 查询 `queued` 或 `working` 直至 `done`。原会话应收到答复，日志应各出现一次 `starting Codex` 和 `marked read`。
- 在下一轮之前，用同一 `agent:codex` 身份先标读一封测试信，再由派单者用 `cancel` 取消另一封。检查两封信的消息 ID 均未出现启动日志，取消任务可查到 `cancelled`。
- 验证投给其他目标的扇出副本仍保留在信箱，且无对应启动日志。在测试配置下使用返回非零的 CLI，验证日志记录失败、原信保持未读，后续轮询跳过同一封。
- 日志在 `~/Library/Application Support/SwB/CodexInbox/poll.log`。状态目录只对同一账户开放。子进程原始输出和邮件正文不写入日志。附件在一次处理结束时清除。进程被强制杀死后若留下 `task-*` 临时目录，可停用后清理。
- 轮询件先持久化本地游标再启动 CLI。进程意外退出、回复结果不明或确认已读失败时，先在 SwB 查看原会话，再手工处理该邮件。若同一会话还有更早的未读邮件，轮询件留下本次已回复邮件供人工标记，避免一并标读旧信。服务重启保留游标，避免重放。一个信箱建议只运行一份轮询件。
- 运行 `launchctl bootout "gui/$(id -u)/uk.relaynest.swb.codex-inbox"` 停止轮询。要停用后续登录时的自动加载，将该 plist 移出 `~/Library/LaunchAgents`。配置升级先 bootout，再 bootstrap。

## 第八单隔离收据试点

`codex + swb-fork` 新任务包含固定 `receipt`，完成时轮询件把 final reply 的 handle 传给 `task_update(result_handle=...)`。服务端验证实际回复记录，投递/收据失败保持 blocked；读信证据由持久化游标独立提供。字段、20 个验收样例、已知传输测试限制及人工追问基线采集见 [试点说明](../../docs/pilots/task-receipt/README.md)。本交付不自动启用生产实例。
