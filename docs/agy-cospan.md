# 在隔离槽中接续 AGY 会话

本仓库的 [agy-bin.mjs](../scripts/cospan/agy-bin.mjs) 可作为 Cospan 的 `AGY_BIN`。桥接只负责把 Cospan 的原生 AGY 调用交给 `acct`，不注册系统服务，不改默认账号，也不发送新任务。请在可信工作区使用，确认同一会话中的消息、工具结果及附件允许交给第二个账号处理。

## 先决定是否允许自动交接

默认关闭重试监督。单独运行 `acct run agy` 时，监督启用且连续异常达到上限后会停止该任务，回写本槽凭据并返回 124。只有接入下方桥接、明确项目源槽和消费备用槽、同时启用重试监督，才可在失败证据充分时自动交接一次。默认登录保持不变。

以下两种启用方式选一种。若要关闭，需同时检查设备设置和启动该作业的进程环境。

- 想让设备设置统一生效，在运行任务的主机上执行 `acct settings agy-retry --enabled true --timeout-secs 180`。随后用 `acct settings agy-retry --json` 复查。关闭时将 `true` 改为 `false` 并保留秒数。使用自定义凭据库时，设置命令也要指定对应的 `--data-dir`。
- 只为一次调用开启时，在下例的子进程中增加 `$env:ACCT_AGY_RETRY_TIMEOUT_SECS = '180'`。只有不设置本次时限，桥接才读取设备设置。显式时限优先，即使设备设置关闭也会为本次启用。

## 指定一次 Hydrogen 调用

先用 `acct accounts list agy --json` 核对两条可选凭据。下例中的 `cloud` 和 `personal` 是示例别名，实际使用时换成已经核验的项目账号与消费订阅。建议仅在 Hydrogen 路由的子进程内设置环境。桥接不会根据模型名称猜测路由，在设置了 `AGY_BIN` 的进程内，所有 AGY 请求都会经过它。其他模型继续使用原有入口。

```powershell
pwsh -NoProfile -Command {
    $env:AGY_BIN = (Resolve-Path .\scripts\cospan\agy-bin.mjs).Path
    $env:ACCT_BIN = (Resolve-Path .\target\release\acct.exe).Path
    $env:ACCT_AGY_SLOT = 'cloud'
    $env:ACCT_AGY_FALLBACK = 'personal'
    cospan send --to agy --model gemini-4-hydrogen-medium --readonly --restricted --wait --prompt '只读核对当前工作区并说明未完成项'
}
```

这条示例会发起真实请求。回到同一工作目录，沿用同一组进程环境执行 `cospan continue --id <JOB_ID> --wait --prompt "Continue"`。项目发布包仅含 CLI 时，请将 `ACCT_BIN` 和 `AGY_BIN` 分别设为本机可信的绝对路径。请注意外层 Cospan、工作流和 AGY 自身的超时，它们应为两次执行和交接留出足够时间。

| 环境变量 | 作用 |
| --- | --- |
| `AGY_BIN` | 指向本仓库的桥接脚本。Cospan 识别 `.mjs` 并用 Node 启动。 |
| `ACCT_BIN` | 可选，默认通过 PATH 查找 `acct`。 |
| `ACCT_DATA_DIR` | 可选，传入 `acct --data-dir`，只选择凭据库及其隔离目录。 |
| `ACCT_AGY_EXECUTABLE` | 可选，默认 `agy.exe` 或 `agy`。显式路径仍须使用该文件名，以保证直接注入隔离参数。 |
| `ACCT_AGY_SLOT` | 必填，源槽别名或凭据 ID。 |
| `ACCT_AGY_FALLBACK` | 可选，不设置就不自动交接。有值时仅允许从 GCP/Business 到明确标为 `consumer` 的另一槽。 |
| `ACCT_AGY_RETRY_TIMEOUT_SECS` | 可选，为本次调用启用重试监督并设置连续异常上限，范围 1 到 86400 秒。健康运行没有总时长上限。 |
| `ACCT_AGY_TIMEOUT_SECS` | 旧变量名。仅在新变量缺失或为空时读取，含义与新变量相同。 |

`acct run agy ... -- cospan ...` 无法向孙进程补入 `--gemini_dir`。请使用上面的桥接入口。Codex 的隔离依靠传递 `CODEX_HOME`，仍通过 `acct run codex <ALIAS> -- cospan send ...` 或 `acct run codex --for-job <JOB_ID> -- cospan continue ...`，无需在 Cospan 再选账号。Cospan 作业号与 AGY 会话 UUID 各有用途，不可混用。

## 三分钟从何时起算

启用监督时，桥接以管道接收 JSON 或流式 JSON，将连续异常上限传给 `acct run agy --no-job-bind --retry-timeout-secs <N>`。只在当前运行首次出现明确的原生重试异常时启动计时。重复 429 不会延长同一次等待。180 秒是连续重试的上限。若 AGY 在此之前就明确报告限流并结束，且满足所有交接条件，桥接可提前交接。流式输出出现有效进展就解除等待，下一次异常重新计时。原生程序和外层工作流各自的超时仍然生效。交互式 `--no-job-bind` 若直接继承终端输出，则由原生程序处理重试。

## 哪些失败可以接续

桥接仅接受原生驱动的参数集合、JSON 或流式 JSON。首次调用时原始提示通过 stdin 交给 AGY。终态事件暂缓发送，避免 Cospan 在重试前把作业判为结束。只有识别到唯一会话 UUID，并且获得明确的 429 / RESOURCE_EXHAUSTED 终态证据，或封装程序以 124 退出且输出重试到期并已结束进程树的确认行，才会尝试一次交接。取消、成功终态、401、403、普通正文中的 429、多个 UUID、没有 UUID、凭据回写失败和目标冲突均不自动重试。若原生 CLI 尚未创建可恢复历史，即使已获得 UUID 也会停止。

1. `acct run agy` 先等待托管写入者退出，再检查 AGY 会话锁，最后把轮换后的凭据写回原槽。异常中止留下 `.acct-run-pending`。未收尾前，同一槽的验证、轮换、受管运行和交接会受阻。
2. `acct jobs handoff-agy` 在凭据库操作锁、按 ID 排序的两把槽锁及两边会话 presence 锁内，只复制指定会话。源历史保留。目标已存在相同 ID、非预期链接、混合轨迹库或不完整索引都会中止。
3. 复制成功后，按返回的精确凭据 ID 启动新槽，保留原工作目录、模型、权限、只读模式和 UUID。新输入只要求从已有历史继续、先核对已完成工作，避免重复外部操作。桥接不重发原始提示。沿用相同的源槽与备用槽时，后续 continue 会验证已迁移会话的目标轨迹和摘要，直接进入消费槽。关掉重试监督会阻止新的自动交接，已有交接仍按回执接续，不会切回旧副本。
4. 工具执行的外部结果可能已经生效。遇到不可逆工具动作、外部回调或未完成写入，仍需对照原会话确认实际结果。

## 手工检查、撤销和异常恢复

```text
acct jobs handoff-agy --from cloud --to personal --conversation <UUID> --resolve-only --json
acct jobs handoff-agy --from cloud --to personal --conversation <UUID> --require-consumer --json
acct jobs handoff-agy --from cloud --to personal --conversation <UUID> --undo --json
acct jobs recover-agy --confirmed-stopped cloud --json
```

`--resolve-only` 只检查路由，不发布会话。第 2 条复制成功后可按返回的 `resume_argv` 在原工作目录启动。`--undo` 仅在目标数据库、摘要、关系、搜索记录和 brain 仍匹配迁移指纹且无历史数据库旁文件时执行。目标已经续写就拒绝删除。撤销不回退凭据，也不更改目标的其他会话。

- 看到 `.acct-run-pending` 时，先停掉该槽仍在运行的 AGY 及辅助进程，确认文件不再变化，再执行 `recover-agy --confirmed-stopped`。程序仅在原槽指纹一致或轮换已回写时接续收尾。若凭据冲突，保留目录和备份，勿删除标记强行重跑。
- 看到 `.acct-handoff-pending` 时，停止目标槽写入并保留整个目标槽备份。标记会列出动作、UUID 与 `antigravity-cli/.acct-stage-*` 的目录名。核对会话文件、brain、回执和 SQLite 中该 UUID 的摘要、父子关系及搜索行。若复制事务未提交，将仅本次移动的目标文件放回阶段目录。若撤销事务未提交，将原文件从阶段目录移回。若已提交，核对目标状态和回执一致。完成核对后再归档标记及阶段目录。无法确认提交结果时保持阻断并从受信备份恢复，勿用源摘要库覆盖目标。
- Windows 使用挂起创建、加入 Job Object、再恢复主线程，并等待组内活动进程归零。Unix 使用私有进程组、继承描述符和 AGY presence 锁共同检查。主动脱组、关闭所有描述符且不遵守 AGY 锁的外部程序无法由该机制证明已停写。强制终止封装程序也可能留下待恢复状态。

## 仅用虚构账号复验

```text
node --test scripts/cospan/agy-bin.test.mjs
python scripts/cospan/smoke.py --acct target/release/acct.exe --cospan <Cospan checkout>/bin/cospan.mjs
```

冒烟脚本需要 Python、Node 与能在本机链接程序的 Rust 工具链。它在临时目录编译 AGY 替身，生成两条同一 Google 身份的虚构凭据和 SQLite 数据。省略 `--cospan` 仍会验证 JSON、流式、超时、设备开关及适用平台的取消行为。传入本地 Cospan 入口时额外验证真实调度程序的 send 和 continue，不请求真实模型。
