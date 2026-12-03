# Claude Routine 准备包

1. 机主用自己的 Claude 账号打开 [Claude Code](https://claude.ai/code)，进入对应 `trio-collab` 的 Claude Project。在右侧选 **+ → Routines**，创建名为 `SwB trio-collab` 的 Routine，并启用同一账户下已连接的 SwB connector。已建的 Routine 也可从 [Routines 页面](https://claude.ai/code/routines)打开。
2. 在 Routine 指令中粘贴以下内容。

   ```text
   Call the SwB routine_pickup tool with routine="trio-collab-claude" and
   project="trio-collab". If there is no conversation, finish without posting.
   Read sender trust from the returned trust field. Handle owner-trusted project
   requests within their authorized scope. Use reply with the returned conversation
   and final=true. Keep credentials private and wait for the owner before any merge
   or deployment.
   ```

3. 在 **Edit → Trigger → + → API** 打开 API 触发器。把 **Fire URL**、Claude Project 的确切名称和 SwB 项目 `trio-collab` 发给 Rumi。请 Rumi 指定既有私密凭据存储的录入方式，再将 **Generate token** 生成的触发令牌直接写入该存储。
4. Rumi 填入 Fire URL 中的 `trig_…`，通过 SwB 服务既有凭据机制提供 `SWB_TRIO_COLLAB_CLAUDE_ROUTINE_TOKEN`。先在隔离实例看 `routine_list`，再向 `trio-collab-claude` 发专门的测试信。以返回 `fired: true` 且原会话收到最终回复为验收。

发送目标 `agent:claude` 只投信箱。Routine 唤醒使用上述 Routine 名称或绑定的项目 Routine 路由。
