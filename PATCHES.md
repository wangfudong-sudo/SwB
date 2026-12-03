# SwB fork 补丁

`rumi/v1.0.0-1` 指向阶段 0 开工时 `rumi/main` 上的 `52cc7d91`，包含两组现役补丁。回归测试、本文和 Mac 回滚脚本随阶段 0 PR 提交。

## Authorization 请求头兼容

- 这组补丁兼容某些 MCP 客户端发送的 `单字符 Bearer 令牌`。提取的候选令牌仍由原有验真逻辑校验，标准 `Bearer 令牌` 继续可用。
- 补丁修改了 `src/switchboard/app.py` 中的 `BearerGate`。回归测试在 `tests/test_auth.py`，通过 `/mcp` 验证真实 OAuth 令牌的来源身份以及无效令牌的 HTTP 401。
- Rebase 到 1.1.2 时，先移植请求头兼容，再跑鉴权测试。按新版 `BearerGate` 的流程接入候选提取，核对 OAuth 发现、失败限流、审计脱敏及 Companion 凭证隔离。迁移实例配置时检查 `agents:`。如果已有非空 `agents:` 映射，需要列全仍要启用的预设 agent，并保留定制的 CIMD 和 redirect 匹配。

## 信箱附件

- 这组补丁让 agent 信箱的 `send`、`reply` 和旧 `agent_send` 接收 `files`，随信入库，由收件方 `inbox` 在 `attachments` 字段读回。文本和 Base64 字符串保留原样。每封最多 10 个附件，单个最多 2,000,000 字符，总计最多 6,000,000 字符。二进制限额按编码后的 Base64 字符数计算，返回的 `size` 是解码后的字节数。
- `src/switchboard/blocks/mcp/kit.py` 接收和传递工具参数，`src/switchboard/core.py` 验证附件并写入信箱条目。生成的 `docs/inventory.json` 记录了工具参数。`tests/test_mailbox_attachments.py` 覆盖三条投递路径、Unicode 文本和二进制读回，以及三种超限时的报错和投递结果。
- Rebase 到 1.1.2 时，先核对上游 `v1.1.2` 的 MCP 工具签名和 `Switchboard.agent_send`。该版本的 `send` 已有 `files` 参数，agent 信箱分支仍需传入并持久化。把附件接到新版的 agent 路由、回复和旧工具入口，保留新版的收件人权限、会话和任务行为。检查旧信件和已有 `attachments` 的信件都能直接读回。

## 超长正文完整保存

`send`、`reply` 和旧 `agent_send` 向 agent 信箱投递时，超过 20,000 个 Unicode 字符的正文会完整保存为 Markdown 附件 `body-full.md`。以附件内容为原文，开头和末尾的空白、换行均保留。恰好 20,000 字符的正文仍按原方式内联返回。

预览取正文去掉首尾空白后的前 500 个 Unicode 字符，接两个换行和 `[Full message is in body-full.md.]`。提示会使用实际附件名。如果用户附件已占用同名文件（按现有文件名清理规则取 basename，再忽略大小写比较），全文附件依次尝试 `body-full-2.md`、`body-full-3.md`，直到名字可用。预览继续经过原有信任标记处理。

`src/switchboard/core.py` 在入库前把全文附件与用户附件一起校验。它计入单文件、附件数量和总字符数上限，超限由投递工具返回具体错误。`tests/test_mailbox_attachments.py` 覆盖三种写入入口、正文边界、命名冲突及合并计数。

## 附件按需读取

`inbox` 和 `wait` 默认仍内联附件。传 `include_attachment_content: false` 后，每条消息的 `attachments` 只返回已有的 `name`、`size`、`media_type`，保留附件顺序。`size` 是 UTF-8 文本或 Base64 解码后的字节数。

从同一条消息取 `message_id`，用 `get_message` 的可选 `attachment_index` 参数读取一个附件。序号从 0 开始，与列表顺序一致，即使附件重名也能按各自的序号读取。返回值等于原内联的单个附件对象。省略序号仍读取整条消息。超出序号范围或附件没有已存内容时返回 `attachment not found`。

```json
{"name":"inbox","arguments":{"include_attachment_content":false,"peek":true}}
{"name":"get_message","arguments":{"message_id":"msg_123","attachment_index":0}}
```

列表读取在 `src/switchboard/inbox.py` 按参数选取附件字段。`src/switchboard/blocks/mcp/kit.py` 和 `src/switchboard/blocks/mcp/events.py` 暴露可选参数，按需读取沿用 `get_message` 的会话权限与项目范围检查。

## Telegram 收文件

现有 Telegram 长轮询在工作群的机主寻址路径和机主私聊分支接收 `document` 与 `photo`。工作群沿用 @ 机器人或回复机器人消息的寻址规则，纯文件可通过后者投递。caption 经原有寻址逻辑处理后作为正文，无正文时使用 `[Telegram attachment]`。照片按像素面积取最大档，同面积选文件大小较大的版本，以 `image/jpeg` 保存。文档保留 Telegram 提供的文件名和媒体类型，缺失时生成文件名并按扩展名推断媒体类型。

`src/switchboard/blocks/telegram/__init__.py` 解析消息并回复下载失败，`src/switchboard/blocks/telegram/api.py` 通过既有 Bot API transport 做有界下载，`src/switchboard/chat/__init__.py` 在路由与权限检查后把附件写入 `telegram_event`。现有项目路由若把目标直接送入 agent 信箱，附件也随该投递保留。Telegram 的每条文件消息选取一个文件，继续使用现有附件校验。单文件 2,000,000 个 Base64 字符等于 1,500,000 原始字节，每封最多 10 个附件，总计最多 6,000,000 个字符。已知超限会提前拒绝，大小未知时下载到超过限额即中止。超限、下载失败与长度不符均在原会话回复，论坛消息保留话题位置。失败文件不会生成信箱条目。下载地址和令牌仅由 transport 使用，信箱保存 Base64 字节和文件元数据。

Rebase 到官方 1.1.2 时核对新版 Telegram 接收流程的附件能力、Owner 路由、话题与 update 去重。该版本默认关闭 Telegram 文件接收。迁移时把有界下载和附件投递接入现有轮询，并重跑 `tests/test_telegram.py` 与信箱附件回归。实机验收先比较信箱附件的 SHA-256，再检查接收 agent 能否实际看到照片。

## 第四单 CI 与唤醒适配器

- `.github/workflows/ci.yml` 的 PR 触发目标为 `rumi/main`，push 触发为单层 `rumi/*` 分支。沿用原测试套件和手动运行入口。
- [Codex 轮询件](integrations/codex/README.md) 包含脚本、LaunchAgent 与安装验收步骤。使用既有配对凭据，按可信发送者和投递目标筛选，用本地游标防止重复启动，回复成功后按会话标记已读。Mac 实测由 Rumi 执行。
- [Claude Routine 准备包](integrations/claude/README.md) 包含配置片段和机主操作步骤，等待机主建 Routine 与 Rumi 验收。
- Muse 继续使用已通的 hook。ChatGPT 的 dots 推送由平台任务服务拒绝，继续使用口令「SwB 查看信箱」。

## 回归验证

在仓库根目录运行以下两条命令。

```sh
uv sync --extra test --group dev --locked
uv run --no-sync pytest -q tests/test_auth.py tests/test_mailbox_attachments.py tests/test_mcp_read_policy.py
```

## 在 Mac 上回滚到原官方安装

脚本使用 `~/swb-trial/switchboard-pkg-backup-20261202` 中备份的 `switchboard` Python 包。目录可以直接包含 `__init__.py`、`entrypoint.py` 等包文件，也可以包含一层 `switchboard/`。使用 launchd 当前运行 SwB 的虚拟环境 Python 和当前实例目录。默认服务是 `gui/$(id -u)/uk.relaynest.swb`。若服务用其他域，传 `--service`。若服务用自定义本机地址，传 `--status-url`。

```sh
swb_python=/实际服务虚拟环境/bin/python
instance_dir=/实际实例目录
"$swb_python" -I scripts/rollback-mac.py --instance-dir "$instance_dir"
```

脚本在这个虚拟环境的 `site-packages` 暂存并启用官方包，核对 Python 的导入位置，再用 `launchctl kickstart -k` 重启。它确认服务进程已换新，且 `swb status` 可通过对应实例的所有者认证。`Status: degraded` 表示服务已响应，仍需查看下方的模块状态和提示。脚本的文件操作限于虚拟环境包目录。服务应直接使用该虚拟环境，启动命令若会先同步 editable 安装或通过 `PYTHONPATH` 优先加载 fork 源码，需先核实启动方式。

回滚验证后，使用脚本打印的两个路径恢复 fork。把 `live` 和 `stage` 换成「当前包目录」和「回滚暂存目录」。如果此前是普通 editable 安装，`stage/previous` 可能不存在，此时移开官方包便会重新使用 editable 源码。

```sh
live=/脚本打印的当前包目录
stage=/脚本打印的回滚暂存目录
mv "$live" "$stage/official"
if [ -e "$stage/previous" ] || [ -L "$stage/previous" ]; then
    mv "$stage/previous" "$live"
fi
"$swb_python" -I -c 'import switchboard; print(switchboard.__file__)'
launchctl kickstart -k "gui/$(id -u)/uk.relaynest.swb"
"${swb_python%/*}/swb" status --dir "$instance_dir"
```

确认导入路径回到 fork，再核对 `status` 的模块状态。实际使用了 `--service` 或 `--status-url` 时，恢复 fork 也用同一服务目标或本机地址。
