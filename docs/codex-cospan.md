# Codex 与 Cospan 编排

## 使用边界

受管任务通过本机 `acct run codex <ALIAS> -- <COMMAND...>` 运行。显式 alias 或 default 决定新任务启动时的独立目录；Cospan 任务记录已捕获的 job ID、目录和可确认的账号身份。后续 `acct run codex --for-job <JOB_ID> -- cospan continue --id <JOB_ID> --wait --prompt "Continue"` 必须仍是相同目录和相同账号。旧无身份绑定可读但不得猜测后续身份。未使用 acct 启动的外部程序不受槽锁保护。

按已授权的节点分别完成原生登录，不复制刷新凭据。在需要排查重合时，主动调用以下只读汇总工具（节点需明确授权并采用已知 SSH 主机密钥）：

```text
python scripts/codex/grant_audit.py --acct <local-acct-path> --ssh <label>=<known-ssh-host>
```

工具仅报告一次性采样发现的重合及未确认项，不能证明所有设备未来无竞争。不得以一次诊断替代独立授权。

## 合成联调

Windows 示例（路径按本地 checkout 修改）：

```text
python -B scripts/cospan/codex-smoke.py --acct target/release/acct.exe --cospan <Cospan-checkout>/bin/cospan.mjs
python -B scripts/cospan/smoke.py --acct target/release/acct.exe --cospan <Cospan-checkout>/bin/cospan.mjs
python -B scripts/codex/test_grant_audit.py
```

Codex 脚本使用真实本地 Cospan 调度程序与临时合成替身，覆盖 ask、后台任务发送和按 job 绑定继续、变更默认账号后固定绑定、restart、两轮 flow、stdio MCP 的 ask 及代理回环地址保留。AGY 脚本使用合成原生替身，覆盖流式及 JSON、超时、受控重试和适用平台的取消行为。两者均不使用真实账号、登录、模型服务或安装程序。Windows 合成结果不是 Linux/WSL 或真正四端实机运行的证明；正式移除旧 Cospan account 机制仍须达到原有真实四端验收要求。
