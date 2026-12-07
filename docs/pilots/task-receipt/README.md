# 第八单：任务闭环收据隔离试点

范围为 `agent=codex`、`project=swb-fork` 的新派单。仅复用现有六个 task_ledger 状态，`progress` 仍只是操作。其他 agent/project 不返回收据，沿用既有行为。旧台账只加 nullable `receipt` 列，不伪造历史领取、阻塞或终态；旧任务不追补收据。本次不部署、不合并，不涉及第二唤醒器、自动重发或 V0.2 观察服务。

## 固定记录与证据

`task_get` / `task_list` / owner `/api/tasks` 返回试点任务的 `receipt`：

- `version=1`、`assigned_to`、`message_id`：领取前也可定位执行者和派单。
- `claims[] = {by, at}`：每次领取/恢复的执行者和 UTC 时间；同事务写入 working。
- `blocks[] = {reason, at}`：每次阻塞原因及时间，恢复后保留；blocked/failed 必须提供非空原因。
- `terminal = {state, at, by?, reason, result_handle}`：done/failed 与执行者更新同事务；取消通过现有取消路径同事务写入，reason 为 Conversation cancelled，by 缺省（既有取消接口没有传入操作者，不推定执行者取消）。
- `read_evidence`：查询时从该执行者的持久化 inbox cursor 取得 `{cursor, message_id}`，否则 null；这是已确认游标覆盖的证据，不代表理解内容，不推定领取或完成。
- `reply_evidence[]`：查询时列出派单之后该执行者写入原会话的回复 `{message_id, handle, at}`，包括中间回复；它们是会话内证据，不能自动归因于某一次并发派单，更不能推定完成。

`task_update(action=done, result_handle=...)` 对试点要求：handle 指向数据库内存在的、该执行者在派单后发出的、关联原会话的非空 final 回复；不能重复用于另一个已完成派单。校验和完成写入在同一事务。收据保留的是可通过原会话 `result` / 回复 handle 查核的本地回执；不验证回复正文中的业务结论或外部链接可用性。

Codex 轮询件从 reply 返回值取回 handle，显式写入 done。CLI 失败写 failed；回复失败/结果不明写 blocked；已回复但完成收据写失败写 blocked，避免把回复与完成混为一谈；完成后 ack 失败保留 done，read_evidence 仍为空。进程突然退出可能停在 working，需人工检查，未加入自动重试。

本轮可核完成凭据覆盖 mailbox 回复；其他渠道若没有返回可核本地回复 handle，安全停在 blocked，未声称验证渠道传输链。

Rumi 仅使用获授权的 task 查询或 owner 导出的脱敏快照，报告缺 claim、done 缺 result、回复/读游标与任务状态不一致等事实，不代执行者 claim/update/ack。没有放宽任何 observer 权限。测试对比查询前后 cursor、heartbeat 和任务内容不变。不要把最多 50 条 task_list 当作全量。无需调用 inbox(peek) 或 hook 链接。

## 验收与复跑

```sh
.venv/bin/python -m pytest tests/test_task_receipt_pilot.py tests/test_codex_receipt_wake.py -q
```

20 个独立临时数据库样例，每项都断言负责人、task ID 和最后状态：queued、claimed、blocked、resumed、done、read_only、reply_only、failed、cancel_queued、cancel_working、cancel_blocked、reply_failed、missing_result、wrong_result、interim_result、other_sender、blank_reason、terminal_immutable、observer_readonly、restart。

另含列迁移测试，以及 6 个本地 HTTP 服务上的 poll 编排样例：成功、CLI 失败、回复失败、执行中取消、完成收据失败、已完成但 ack 失败。编排样例用真实服务 MCP tool 路由，替换原生 ClientSession 传输和 Codex worker；无真实模型调用、无生产连接。其结果不能替代原生传输实测。

现有 `tests/test_codex_inbox_wake.py` 原生 ClientSession 子进程测试在首次初始化/调用阶段报 MCPError(-32601, Not Found)，尚未执行 worker。将轮询脚本还原为基线 HEAD 再跑，同样失败。保留此限制，不顺带修改协议/依赖。

## 人工追问基线（采集，不承诺下降）

`manual-followups.json` 为真实观察数据入口，当前空数组，before/after 均为 0 个已观察任务，频率为 null；这是数据缺口，不是零追问。隔离样例没有人类参与，不能用于证明真实改善。未读取生产邮箱/历史对话去补数。

采集窗口建议各 20 单或 7 天。每单记录 `{phase: "before"|"after", task_id, followups: 整数或null, source: 脱敏记录位置}`；一次人工主动追问状态/催结果算一次，任务初始指令和 agent 自动消息不计，同一人工消息不重复计。未观察任务必须 null，不能填零。使用一致窗口/口径比较，每十单 = 人工追问总数 / 已观察任务数 × 10，样本数量和未知数同时公开。

```sh
.venv/bin/python scripts/task_receipt_baseline.py docs/pilots/task-receipt/manual-followups.json
```

50% 只保留为目标。真实前后窗口尚未采集，不能报告达标。

最终本地结果：49 passed，2 个已在完整未修改基线上复现的失败样例单列（原生 Codex MCP 连接与 reply_back 的 SSE 后配对调用，分别 Not Found / HTTP 404）。没有通过跳过来声称全绿；原始全选相关回归为 49 passed / 2 failed。Ruff、inventory --check、git diff --check 通过。机器可读用例清单见 acceptance.json。
