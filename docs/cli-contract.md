# `acct` CLI 与 `--json` 契约规范

桌面端和编排脚本调用 `acct --json`，根据退出码、错误码和账号级结果判断下一步。以下命令也可以直接在终端使用。

## 1. 全局选项与输出约定

```text
acct [GLOBAL OPTIONS] <COMMAND> [ARGS]
```

| 选项 | 说明 |
| :--- | :--- |
| `--json` | 将结果以单行合法 JSON 写至 stdout；进度与诊断信息仅写至 stderr |
| `--data-dir <PATH>` | 覆盖默认数据目录（Windows 默认 `%LOCALAPPDATA%\AccountSwitcher`，Unix 默认 `~/.local/share/account-switcher`） |
| `--codex-home <PATH>` | 覆盖 Codex 默认桌面目录（用于桌面切号或单目录检查） |
| `--config <PATH>` | 指定额外配置文件路径（如 Magpie 标注文件） |
| `-v, --verbose` | 向 stderr 输出脱敏后的详细诊断日志 |

未指定 `--json` 时，所有查询与管理命令输出面向终端阅读的精简表格；`acct run` 作为子进程包装器始终透传子进程原始 stdout、stderr 与退出码。

### 统一 JSON 信封

`acct run` 透传子进程输出。`acct web` 只接受交互终端启动，拒绝 `--json`。其余命令使用 `--json` 时返回统一信封，当前 `schema_version = 1`。

```json
{
  "schema_version": 1,
  "ok": true,
  "command": "quota",
  "host": {
    "hostname": "HOST",
    "os": "windows",
    "arch": "x86_64"
  },
  "generated_at": "2026-12-10T06:00:00Z",
  "data": {},
  "warnings": [],
  "error": null
}
```

失败时 `ok` 为 `false`，`error` 填充结构化对象：

```json
{
  "code": "PREFLIGHT_BLOCKED",
  "message": "Codex desktop process is currently running",
  "details": {
    "pids": [12345]
  }
}
```

### 退出码

| 退出码 | 含义 | 典型场景 |
| :---: | :--- | :--- |
| `0` | 成功 | 命令完整执行且无错误 |
| `1` | 通用错误 | 文件 IO 失败、外部命令异常、未知内部错误 |
| `2` | 参数或配置错误 | 未知子命令、非法别名、配置文件格式错误 |
| `3` | 安全门禁拦截 | Codex 桌面进程运行中、AGY 会话忙碌、存在未恢复的 `pending` 事务 |
| `4` | 凭据不可用 | `refresh_token` 被吊销、已失效，或本次登录未产生新凭据（`LOGIN_NO_CREDENTIAL`） |
| `5` | 部分失败 | 批量查额或预热中个别账号失败，stdout 仍包含其余成功账号的完整 JSON |

## 2. 状态、查额与环境诊断

### `acct status [--overview] [--provider-errors] [--json]`

桌面状态刷新使用 `acct --json status --overview --provider-errors`。`data.cli_version` 为版本号，`data.accounts` 为账号列表，隔离槽的 `active` 表示默认槽。`--provider-errors` 需要同时启用 `--json`、`--overview`：遇到明确的 AGY 凭据错误时，正常 Codex 名单仍可返回，`data.providers.agy.error` 表示 AGY 当前状态和名单未取得；禁止把它解释成未登录或空名单。客户端应阻断受影响提供方的操作。此模式跳过会话数据库、绑定表、额度查询和体检，`active_sessions` 为空不代表没有运行任务。

省略 `--overview` 时保留完整状态与会话摘要。默认 `status --overview` 及 `accounts list` 保持原有严格错误语义；只有明确拒绝新选项的旧版远端才回退到既有查询，连接失败或凭据错误不触发兼容重试。


输出本机各 Provider 的当前活跃账号、已注册无头目录、服务/进程健康状态、当前发现的可恢复或运行中会话（`active_sessions`），以及是否存在待恢复事务（`recovery_required`）。`active_sessions` 为 `SessionSummary[]`，只读汇总 Codex `jobs.json` 与 AGY 桌面/CLI 会话摘要（`provider`、`pid`、`cwd`、`conversation_id`、`title`、`job_id`、`alias`、`resume_command`、`restart_hint`、`interrupted`）。`providers.agy` 含 `active` 与可选 `linger_enabled`：Linux/WSL 先执行 `loginctl show-user <user> -p Linger --value`，命令不可用或输出无法解析时回退到 `/var/lib/systemd/linger/<user>` 标记文件；Windows 与探测失败时省略该字段。`providers.magpie` 除保留 `configured`、`gateway`、`error` 外，在配置了网关时通过 `gateways: [{ url, name? }]` 列出当前节点的全部 Magpie 网关。AGY 会话的 `resume_command` 只在对话 ID 可安全拼接且能解析出工作目录时给出 `agy --conversation <ID>`；绑定作业的 `resume_command` 与 `restart_hint` 按 `acct jobs list` 的同一套派生规则生成。

### `acct quota [codex|agy|magpie|all] [OPTIONS]`

| 选项 | 说明 |
| :--- | :--- |
| `[target]` | 查询范围，默认 `all` |
| `--account <ALIAS>` | 可以重复。直接查额只接受指定提供方和明确别名。兼容模式下，`all` 只过滤 Codex，`agy` 保留活跃账号并过滤其他账号 |
| `--gateway <URL>` | 用于 `magpie` 或 `all`，按归一化 URL 选择已配置的 Magpie 网关（可重复传参） |
| `--scope <all\|headless\|desktop>` | 仅作用于 `codex`，过滤无头目录或桌面目录，默认 `all` |
| `--direct` | 按所选账号直接读取额度。与 `--offline` 互斥，详见下表 |
| `--offline` | 仅作用于 `codex`，跳过 `codex app-server` RPC，直接读取本地最新 rollout 快照 |
| `--timeout-secs <N>` | 单账号实时查额的超时秒数，也是 Magpie 所有请求共用的时间预算，默认 `15` |

#### 按账号刷新

```text
acct --json quota codex --direct --scope desktop --account personal
acct --json quota codex --direct --scope headless --account work
acct --json quota agy --direct --account cloud
acct --json quota magpie --gateway https://gateway.example/v1
```

| 入口 | 查询与副作用 |
| --- | --- |
| Codex 共用登录 | 当前账号使用实际登录快照，其他已保存账号核对凭据库中的账号所有者后直接读取。不会安装或刷新令牌，不改默认登录，不启动 Codex。当前文件损坏时仍可单查其他保存完整的账号。 |
| Codex 隔离槽 | 读取所选目录的 `auth.json`。已登记的槽缺少登录时，该行返回 `CREDENTIAL_INVALID`。选择器找不到或跨作用域同名时，在联网前返回 `INVALID_ARGS`。 |
| AGY | `--direct` 只查询选定别名；项目计费返回 `source=project_billing`，消费额度不适用。原生查额可能更新凭据，无法安全查询当前共用登录的消费额度，返回 `PREFLIGHT_BLOCKED`（`details.reason=shared_login_quota_unsafe`），而非未登录或零额度。独立授权的非共用账号可查；同一设备批量查询复用版本检查，按序完成查询及轮换回写。与共用登录共享同一轮换凭据的槽不得另行刷新。 |
| Magpie | 只调用所选网关。若省略 `--gateway`，读取该设备配置的网关。 |

`quota all --direct` 可以查询全部提供方；指定 `--account` 时必须选择 Codex 或 AGY，允许重复指定明确账号。桌面单行不查询其他账号；同设备、provider 和作用域的批量查额可合并，部分失败按行返回。额度结果可带不含凭据的 `quota_identity`，只在可证明实际查询身份时返回；客户端仅在它与当前账号条目一致时持久化白名单额度读数和采样时间。旧远端拒绝 `--direct` 时需升级，不自动改用会启动 Codex 的兼容查询。

Codex 直接查额向固定 HTTPS 地址 `https://chatgpt.com/backend-api/wham/usage` 发出 GET。请求使用对应的访问令牌和账号 ID，禁止重定向。响应提供账号或用户标识时必须匹配。若有可用重置卡但缺少明细，剩余预算允许时读取同站点的 `/backend-api/wham/rate-limit-reset-credits`。明细不可用时保留总数。不调用兑换或预留额度接口，不把令牌、响应正文或兑换 ID 写入错误信息。

| 直接查额错误码 | 含义 |
| --- | --- |
| `CREDENTIAL_INVALID` | 缺少登录、身份不符或 HTTP 401 |
| `QUOTA_FORBIDDEN` | HTTP 403，当前登录无权读取 |
| `QUOTA_RATE_LIMITED` | HTTP 429，稍后重试 |
| `QUOTA_TIMEOUT` / `QUOTA_NETWORK` | 超时或网络请求失败 |
| `QUOTA_RESPONSE` | 其他 HTTP 错误、响应无法解析或未提供支持的额度窗口 |

HTTP 错误另带 `details.http_status`。直接查询失败不会自动扫描其他目录。桌面配置允许时，仅在网络失败或超时后读取同名同路径隔离槽的历史快照。共用账号只可保留自身已读回的数据。

#### 返回结构

下面的 `data` 示例使用兼容查询。


```json
{
  "codex": [
    {
      "alias": "primary",
      "scope": "headless",
      "codex_home": "/home/example/.codex-accounts/primary",
      "email": "user@example.test",
      "plan": "plus",
      "source": "live_rpc",
      "snapshot_at": "2026-12-10T06:00:00Z",
      "ordinary_usage_allowed": true,
      "windows": {
        "5h": {
          "remaining_pct": 82.0,
          "reset_at": "2026-12-10T09:15:00Z",
          "reset_in_secs": 11700
        },
        "7d": {
          "remaining_pct": 64.0,
          "reset_at": "2026-12-15T00:00:00Z",
          "reset_in_secs": 410400
        }
      },
      "fallback_reason": null,
      "error": null
    }
  ],
  "agy": [
    {
      "alias": "isolated",
      "active": false,
      "source": "agy_usage_cli",
      "agy_version": "1.5.27",
      "snapshot_at": "2026-12-10T06:00:00Z",
      "buckets": {
        "gemini_5h": { "remaining_pct": 76.5, "reset_at": "2026-12-10T08:13:57Z", "reset_in_secs": 8037 },
        "gemini_weekly": { "remaining_pct": 12.2, "reset_at": "2026-12-14T11:11:53Z", "reset_in_secs": 364313 },
        "third_party_5h": { "remaining_pct": 100.0, "reset_at": null, "reset_in_secs": null },
        "third_party_weekly": { "remaining_pct": 50.0, "reset_at": "2026-12-14T11:15:20Z", "reset_in_secs": 364520 }
      },
      "error": null
    }
  ],
  "magpie": {
    "gateway": "http://<gateway-host>:3425/v1",
    "gateway_name": "Example Gateway",
    "models": [
      "auto/deepseek-v4.1-flash",
      "auto/glm-5.4",
      "auto/kimi-k3.1-pro"
    ],
    "quotas": [
      {
        "provider": "workbuddy-ai",
        "name": "pool-1",
        "kind": "pool",
        "plan": "standard",
        "read_at": "2026-12-10T05:59:10Z",
        "windows": [
          {
            "name": "24h-promo",
            "used": 5000000,
            "remaining": 95000000,
            "limit": 100000000,
            "unit": "tokens",
            "display": "95M / 100M",
            "resets_at": "2026-12-11T00:00:00Z",
            "aside": false
          }
        ],
        "error": null
      }
    ],
    "annotations": [
      {
        "model": "auto/deepseek-v4.1-flash",
        "multiplier": "0x",
        "promo_until": "2026-12-14",
        "note": "Limited-time promo",
        "source": "annotated"
      }
    ],
    "error": null
  },
  "magpie_gateways": [
    {
      "gateway": "http://<gateway-host>:3425/v1",
      "gateway_name": "Example Gateway",
      "models": [
        "auto/deepseek-v4.1-flash",
        "auto/glm-5.4",
        "auto/kimi-k3.1-pro"
      ],
      "quotas": [
        {
          "provider": "workbuddy-ai",
          "name": "pool-1",
          "kind": "pool",
          "plan": "standard",
          "read_at": "2026-12-10T05:59:10Z",
          "windows": [
            {
              "name": "24h-promo",
              "used": 5000000,
              "remaining": 95000000,
              "limit": 100000000,
              "unit": "tokens",
              "display": "95M / 100M",
              "resets_at": "2026-12-11T00:00:00Z",
              "aside": false
            }
          ],
          "error": null
        }
      ],
      "annotations": [
        {
          "model": "auto/deepseek-v4.1-flash",
          "multiplier": "0x",
          "promo_until": "2026-12-14",
          "note": "Limited-time promo",
          "source": "annotated"
        }
      ],
      "error": null
    }
  ]
}
```

- `quota all` 按提供方隔离错误。Codex 或 AGY 无法枚举账号、读取凭据库或取得操作锁时，分别返回可选的 `data.codex_error`、`data.agy_error`（`ErrorInfo`），对应数组为空。Magpie 标注或网关配置错误保留在 `data.magpie.error`。其他提供方照常返回，单个账号的错误留在其 `error` 内。显式查询单一提供方时，配置和门禁错误直接返回。
- 成功与失败并存时退出码为 `5`，`ok` 为 `false`，顶层错误为 `PARTIAL_FAILURE`。全部失败时依次优先报告凭据失效（`4`）、需要恢复或门禁拦截（`3`）、参数或配置错误（`2`）、通用错误（`1`）。空账号列表不算一次成功。
- `codex[].source` 的 `live_http` 表示直接查额，`live_rpc` 表示原生 `account/rateLimits/read`，`rollout_cache` 表示离线或降级读取的历史记录。
- `codex[].rate_limit_reset_credits` 是可选的只读重置卡摘要。`available_count` 取自原生 `availableCount` 或 HTTPS 返回的 `available_count`，包括显式的零。`credits` 可为空、缺失或被截断，不能用列表长度覆盖总数。逐卡项可含显示名称、说明、类型、状态、授予和到期时间。明确永久有效、未提供、无法识别分别标注；不输出兑换 ID。可选 `total_earned_count` 是累计获得数，不是可用数。另一次明细查询成功时采用该次响应自身的总数与逐项并记录 `details_snapshot_at`；失败时保留用量端点的已知资料，`details_error` 只含规范错误类别和可用的 HTTP 状态。两个接口都没有摘要时省略字段，不将其译为零。
- `agy[].buckets.*.reset_at` 在满额（`remaining_pct == 100.0`）时可为 `null`。`AgyQuotaEntry` 另可携带 `auth_method`、`project_id`、`location`、`user_tier` 与 `billing_note`。当 `auth_method` 为 `"business"` 或 `"gcp"`（GCP / Business 项目计费）且消费级配额接口返回空配额摘要时，保留槽位有效并标记 `billing_note: "GCP project billing (fallback)"`，不误判为凭据失效。
- 非活跃 AGY 账号且拥有独立授权时，才在 `<data-dir>/verify/` 下的临时目录（前缀 `quota-`）以 `agy --gemini_dir=<dir> usage --json` 查询。当身份或计费路由不一致时拒绝写回；查询中轮换出的凭据先确认并落库再丢弃目录，落库失败则保留目录并在错误信息中给出路径。不同平台核对各自的实际原生布局。Windows 按当前生效存储模式检查相应来源及原生写入进程条件；纯文件模式不读取、修改、清理或迁移 WCM 条目。隔离 Windows 进程注入 `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`。无法确认生效模式或相应来源时不启动原生查额。
- `magpie.annotations` 来自可选本地配置文件 `magpie-annotations.toml`（文件不存在时返回空数组），每条记录固定标注 `source: "annotated"`。
- `magpie_gateways` 返回按归一化 URL 去重后的网关结果，默认查询来自 `<data-dir>/magpie-gateways.toml` 和 `~/.pi/agent/{models,auth}.json` 的全部已配置网关。传入 `--gateway` 时仅查询匹配项，`magpie` 对应首个返回的网关结果。未配置 Magpie 时，`quota all --json` 在 `magpie.error` 中报告配置问题。

### `acct doctor [--json]`

只读检查本机运行前提：`codex` 与 `agy` 二进制版本（Windows 使用 AGY 1.6.x；Linux/WSL 核对用量命令所需版本及已验证的生效凭据布局）、各无头 `CODEX_HOME` 的 `config.toml` 是否已配置 `cli_auth_credentials_store = "file"`、桌面端 SQLite Schema 版本、Magpie 配置与标注文件，以及是否存在遗留冲突工具或未恢复事务。未安装工具或未配置 Magpie 时，对应依赖项返回 `status: "skipped"`（不计入失败）；不兼容版本、配置文件损坏或未恢复事务返回 `fail`。

## 3. 无头编排与防串号包装

### `acct warmup codex --manual [<ALIAS>... | --all] [--json]`

用户明确发起的即时预热使用 --manual，不参与系统定时计划的去重。对指定无头 Codex 账号去重，按选择返回结果。系统计划使用内部一次性/绑定凭据，旧无绑定计划只可检查或停用，须重新明确启用，不能自动将当前同名账号绑定进去。每个账号发起一次可能消耗额度的真实请求。确认原生进程树及本轮完整 JSON 成功回执后，才向原账号回查 5h/7d 窗口。仅退出码为零、缓存读数或作业号不足以确认本次预热。已发起的请求或随后的授权、查额结果仍不明时保留恢复证据，不自动重放。服务端决定重置时间。仅想读取额度时使用 `acct quota`。

### `acct run codex (<ALIAS> | --for-job <JOB_ID>) [--no-job-bind] -- <COMMAND...>`

在隔离环境中启动子进程，行为约定如下：

1. 根据 `<ALIAS>` 或本地绑定表中的 `<JOB_ID>` 定位对应的隔离 `CODEX_HOME`。别名 `default` 指向 `acct switch codex --scope headless-default` 选定的默认无头账号。
2. 启动前确保目标目录的 `config.toml` 包含 `cli_auth_credentials_store = "file"`，并在子进程环境中注入 `CODEX_HOME` 同时移除可能干扰订阅鉴权的变量（`OPENAI_API_KEY`、`CODEX_API_KEY`、`CODEX_ACCESS_TOKEN`）。
3. 透传子进程的 stdin、stdout、stderr 与退出码，不修改子进程输出内容。若授权使用、进程树结束或绑定写回不明，另在 stderr 给出诊断；非零退出或只有作业编号不能证明原授权安全可复用。
4. 默认启用作业绑定捕获（可用 `--no-job-bind` 关闭）：旁路解析子进程 stdout 与 stderr（`cospan` 在 stderr 上宣告作业启动），识别顶层 JSON `job_id`、`[cospan] job <id> started` 与 `Restarted <old> as new job <new>`，将 `job_id -> { provider, alias, home_dir, codex_owner, created_at }` 写入本地 `jobs.json`。
5. `--for-job` 只接受 `provider` 为 `codex` 且带有可确认的 `codex_owner` 的绑定。当前目录、登录身份须与记录一致；同名槽重新登录另一身份、缺少登录或旧版无 owner 记录时均拒绝。旧作业仍可查阅，但不猜测可续接身份。

### `acct settings agy-retry`

`acct settings agy-retry --json` 读取当前设备、当前 `--data-dir` 下的 `{ enabled, timeout_secs }`。初始值为 `false` 和 `180`。修改时必须同时给出两个字段，秒数范围为 1 到 86400。下例依次演示开启和关闭。

```bash
acct settings agy-retry --enabled true --timeout-secs 180
acct settings agy-retry --enabled false --timeout-secs 180
```

关闭后，未额外指定时限的运行沿用 AGY 自己的重试行为。开启后只监督通过 `acct run agy` 启动的任务。这个设置不影响正在运行的任务，也不指定备用账号。

### `acct run agy (<ALIAS> | --for-job <JOB_ID>) [--retry-timeout-secs <N>] [--no-job-bind] -- <COMMAND...>`

按 AGY 账号在隔离目录中启动子进程，行为约定如下：

1. `<ALIAS>` 按 AGY 账号解析（凭据 ID、别名或唯一邮箱），对应由凭据 ID 哈希派生的隔离目录 `<data-dir>/agy-homes/slot-<hash>`。`--for-job` 根据绑定记录中的 `home_dir` 定位目录，校验规范单层子目录与绑定身份。相同凭据且布局一致的旧别名目录可迁移至空哈希目录；若 Windows 检测到旧凭据布局、已有目标内容或不明确的归属，停止并保留目录和作业绑定，不创建第二份运行状态。
2. 启动前在单槽位运行锁保护下使用当前槽的凭据：Windows AGY 1.6.x 使用 `<dir>/antigravity-cli/antigravity-oauth-token-unified`，Linux/WSL 根据已确认的原生版本及唯一生效文件布局，选用 `<dir>/antigravity-cli/antigravity-oauth-token` 或 `<dir>/antigravity-cli/antigravity-oauth-token-unified`；新旧混用或布局未知时停止。退出后处理轮换，若运行期间 vault 发生并发变更则保留冲突快照并报错，避免覆盖。未知授权结果保留本次围栏，无法确认身份与计费路线时不直接替换原槽或绑定新会话。
3. 子命令为 `agy` / `agy.exe` 时，自动在子命令之前注入 `--gemini_dir=<dir>`（`agy.exe` 只接受子命令前的该参数）；子进程参数自带 `--gemini_dir` 时直接返回 `INVALID_ARGS`（退出码 `2`）以免绕过隔离。Windows 同时注入 `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`，使子进程使用文件令牌而非 Credential Manager。
4. 透传子进程的标准输入、输出和错误。默认捕获作业绑定，规则与 `run codex` 一致。`--no-job-bind` 关闭绑定，退出后的令牌轮换回写照常执行。
5. `--retry-timeout-secs` 接受正整数，旧拼写 `--timeout-secs` 使用相同语义。显式参数只对本次生效，优先于设备设置。省略参数时，仅在设备启用重试监督后采用所设秒数。**健康任务没有总运行时限。** 首条可确认的本次原生重试异常启动计时，后续重复异常不延长。有效 `step_update`、终态或拒绝重试的原生错误解除旧计时。普通正文、提示词、以往日志中的 429 不会启动计时。
6. 直接运行 `agy` 或 `agy.exe` 时，监督器读取原生 `AGY_ERROR` 结构化诊断和本次隔离日志新增的生成重试行。匹配 429 与 `RESOURCE_EXHAUSTED`，或明确可重试的 500、503、504。401 和 403 不触发等待。使用 `--no-job-bind` 且标准输出连接交互终端时，保留终端，由原生程序处理重试。桥接使用管道输出，仍执行监督。
7. 连续异常达到预算后，先清理进程树，再回写轮换凭据并返回 124。停止和回写需要额外时间。Unix 的 SIGINT、SIGTERM 在清理后分别返回 130、143。无法确认停写时留下恢复标记，阻止再次运行和交接。
8. 直接子命令为 Cospan 时，封装不能给孙进程追加隔离参数。使用[独立的 AGY_BIN 入口](agy-cospan.md)，明确指定项目源槽、消费备用槽，并通过设备设置或进程变量启用重试监督后，才允许一次自动交接。原生提前报告明确限流终态时可提前交接。单独使用 `acct run agy` 不自动换号。

### `acct jobs`

```bash
acct jobs list [--limit <N>] [--json]
acct jobs resume <JOB_ID> [--offline] [--timeout-secs <N>] [--json]
acct jobs handoff-agy --from <SOURCE> --to <DEST> --conversation <UUID> [--require-consumer] [--resolve-only | --undo] [--json]
acct jobs recover-agy --confirmed-stopped <SLOT> [--json]
```

`handoff-agy` 复制一个已停写的会话及其摘要、关系和 brain，返回 `action`、`slot`、`conversation_id` 与 `resume_argv`。源会话和双方凭据保留。`--require-consumer` 要求项目源槽与明确的消费目标槽。`--resolve-only` 核对迁移回执和所选轨迹，返回 `slot` 与 `migrated`，不发布内容。`--undo` 仅撤销尚未发生变动的目标副本。目标冲突、未知阶段或检测到运行中写入者时拒绝覆盖。

`recover-agy` 仅用于中断的运行。确认该槽全部写入者已停止后，显式提供 `--confirmed-stopped`。程序校验槽指纹、核对会话占用并尝试回写隔离凭据。跨文件发布中断需按[交接恢复步骤](agy-cospan.md)核对阶段目录。

`acct jobs list` 列出 `jobs.json` 中已记录的作业绑定，供排障或编排脚本确认作业归属。`data.bindings` 按 `created_at` 倒序排列（同一时间按 `job_id` 升序），每项含 `job_id`、`provider`、`alias`、`home_dir`、`created_at` 及派生只读字段 `resume_command`、`restart_hint`（不写回 `jobs.json`）；`--limit` 截断为最新 N 条。

`acct jobs resume <JOB_ID>` 结合 `jobs.json` 与 `acct quota`（传入 `--offline` 时只读本地快照、不执行 `agy usage`，默认 RPC 超时 15 秒）输出 `JobResumePlan`，包含当前绑定槽位可用性（`slot_available`）、剩余比例、`earliest_reset_at`、`wait_secs`、原槽位续跑命令 `resume_command`、可选替代槽位 `alternative_alias` 与跨号重开提示 `restart_hint`。

派生命令按 Provider 区分，且都经过 `acct` 的隔离环境启动：

| 字段 | Codex | AGY |
| :--- | :--- | :--- |
| `resume_command` | 带可确认 owner 的绑定才提供 `acct run codex --for-job <JOB_ID> -- cospan continue --id <JOB_ID> --wait --prompt "Continue"` | 不提供（`null`）：`acct run agy --for-job <JOB_ID> -- agy` 只会开一个空白会话 |
| `restart_hint` | 有替代槽位时为 `acct run codex <ALIAS> -- cospan restart <JOB_ID>`，无替代槽位时为 `null` | 有替代槽位时为 `acct run agy <ALIAS> -- agy`，无替代槽位时为 `null` |

`cospan continue` 需要显式提示词，Cospan 0.2.4 及以上直接沿用 `acct` 注入的 `CODEX_HOME`。继续使用 `--wait`，使 Cospan 在当前调用中等待作业结果，而不是仅启动后台作业。后台分离可能改变启动输出和进程归属，不能靠启动提示判断真实作业已绑定或授权已经释放。LoginFerry 按实际作业编号、原隔离目录和已确认账号身份核对绑定，受管授权使用还须匹配本次取得的授权围栏代际。作业终态缺失、原生结果不确定或授权回写未确认时，不将启动输出、包装进程退出或已有绑定当作请求成功；先核对原作业和授权，不重复提交。AGY 作业没有对应的续跑命令：`acct run agy` 只在直接子进程是 `agy` 时注入 `--gemini_dir`，而 `acct run agy --for-job <JOB_ID> -- agy` 只会开一个空白会话；要重开已有对话需在对应工作目录执行 `agy --conversation <CONVERSATION_ID>`，该命令只在 `acct status` 的 `active_sessions` 里、且对话 ID 可安全拼接并带有工作目录时给出。`restart_hint` 也只在已知具体替代槽位时给出，不会输出 `<ALT_ALIAS>` 这类占位符（shell 会把它当成重定向）。`<JOB_ID>` 与替代别名都先按严格字符集校验（非空、长度不超过 128、仅限 ASCII 字母数字与 `- _ . :`，且不以 `-` 开头），不合法时 `resume_command` 为 `null`（`jobs resume` 的 `JobResumePlan.resume_command` 为 `""`，文本表格显示 `-`）、`restart_hint` 为 `null`，避免把不可信 ID 拼进 shell 命令。绑定槽位的 `home_dir` 与当前注册目录不一致（账号已移动、重命名或删除）时，`slot_available` 为 `false`，不再借用同名账号的额度。

### 切换后继续桌面会话

**在桌面继续。** 使用 `acct switch codex <TARGET> --scope desktop` 切换共用登录后，可重新打开桌面端，在原项目中检查会话并手动继续。切号保留同一 home 中的项目、侧栏和置顶线程索引，更新目标账号的工作区视图及登录文件，不更改线程创建者和历史内容。`--source-owner` 选择工作区视图来源，不能指定某个线程的创建者。是否能打开并继续某条会话取决于桌面客户端和服务端。隔离槽的 `CODEX_HOME` 独立，切换默认槽不会把这些会话搬到共用目录。

**让本工具通过 CLI 接续一次。** 在切换前列出可选轮次。只选择已确认中断、允许在目标账号继续处理的工作。保持桌面端关闭，切号成功后十分钟内，使用所选行原样返回的三个字段提交一次。此操作会用目标账号发起真实任务。

```text
acct jobs desktop-plan <TARGET> --json
acct switch codex <TARGET> --scope desktop --json
acct jobs desktop-resume <TARGET> --thread <THREAD_ID> --turn <TURN_ID> --confirmation <CONFIRMATION> --json
```

- `desktop-plan` 只读最近 24 小时更新的最多 32 个本地会话文件。结果含 `target_alias`、`candidates` 和可选的 `skipped`。可选项含 `thread_id`、`turn_id`、`cwd`、`interrupted_at`、`reason`、`confirmation`。结果不含对话正文。
- 本工具要求桌面根线程的两个创建者字段同时匹配切换前或目标账号中的一个，工作目录可用，且有相同轮次的开始事件和明确的 `turn_aborted/interrupted`。结尾只允许附加用量或设置记录。身份缺失、只匹配其他账号、状态不明、之前已提交等情况会跳过，并在 `skipped` 给出原因。仍可到桌面核对。若桌面也无法继续，可以在新线程中手工填写交接模板。
- `account_scoped` 单独不足以判断可否接续。原生 CLI [按明确线程编号提交](https://github.com/openai/codex/blob/51be6bfbd50a59c1e502b00853c6feb2c7907785/codex-rs/exec/src/lib.rs#L2527-L2532)与按最近记录查找使用不同路径。该版本的 [CLI 账号检查](https://github.com/openai/codex/blob/51be6bfbd50a59c1e502b00853c6feb2c7907785/codex-rs/app-server/src/request_processors/thread_resume_account.rs#L12-L45) 若启用，会按新登录与原创建者逐项核对，跨号时可能被拒绝。[该提交中的默认值](https://github.com/openai/codex/blob/51be6bfbd50a59c1e502b00853c6feb2c7907785/codex-rs/features/src/lib.rs#L1267-L1272)为关闭，实际结果取决于安装版本和生效策略。`acct` 不更改该开关或原线程身份。
- `desktop-resume` 核对当前登录、最近切换记录、原线程与计划指纹。通过后先登记回执，再通过 `codex exec resume` 给原线程发一条固定的后续指令，要求先核对进度、避免重复操作。它不会重发原输入，也不调用桌面原生恢复接口。返回的 `confirmed=true` 只表示已观察到新轮次开始。若为 `false` 或提交状态不明，请先查看原线程，不要重复发送。查看到新轮次不等于其成功完成，也不意味着原授权已允许复用。

原进程或续接回执不明时，在原设备、原数据目录、原共用目录运行：

~~~text
acct jobs resume-lease-inspect --json
acct jobs resume-lease-release <REVIEW_BINDING> --confirmed-stopped --json
~~~

只读检查分别显示阶段、实际观察的新轮次、进程树是否结束、确认的原生成功、授权释放资格及实际释放结果。仅在检查返回 `can_release=true` 与当前 `review_binding` 时，才能明确确认停止并释放受管续接占用；发现仍在运行的写入者时拒绝。历史 PID 仅供核对，不作为停止进程的授权。释放占用不是原生请求成功证明，也不自动清除不确定 OAuth 授权；不得据此重发原轮次。

### `acct schedule warmup`

```bash
acct schedule warmup status [--json]
acct schedule warmup fleet <primary|主设备编号|leave> --expect-instance <本设备编号> --expect-authority <none|原主设备编号> [--json]
acct schedule warmup enable [--interval-mins <N> | --cron <EXPR> | --after-reset] [--jitter-mins <N>] [--accounts <ALIAS>... | --all] [--json]
acct schedule warmup disable [--json]
acct schedule warmup recovery-ack --expect-instance <本设备编号> --transition-id <未决操作编号> [--json]
```

若修改系统计划的命令已启动，但不能确认操作完成或回滚，返回 `RECOVERY_REQUIRED` 并持久记录未决操作及撤销派发权。仅客户端进程退出不能证明操作系统的计划任务管理服务已结束请求。普通启用、停用和 fleet 变更不会覆盖这笔未决操作；查看状态可获取设备、原数据目录和操作编号。按[恢复定时预热](maintenance.md#恢复定时预热未决操作)核对原设备并使用 `recovery-ack`，仅清理核准的记录，不恢复旧计划，也不重新提交原请求。

封装操作系统原生定时任务按计划触发 `acct warmup codex`，不依赖常驻后台守护进程：

- **Windows**：通过 `schtasks.exe` 管理用户级任务 `AccountSwitcher-Warmup-Codex`。新创建/重新配置的任务使用与 `acct.exe` 同目录、同版本的 `acct-scheduled.exe`；缺少或不匹配时报告错误，不回退到可见控制台。既有直接执行 `acct.exe` 的任务仍可读取、关闭或由用户重新配置，不自动修改。
- **Linux / WSL**：优先管理 `systemctl --user` timer/service，不可用时回退管理用户 `crontab` 中带标记的段落。
- 严格校验 `interval_mins`、`cron` 与账号别名格式，不向任务定义或日志写入凭据；未指定 --accounts 与 --all 时默认选择配置当时的注册无头账号集合；--all 同样是静态集合。执行前核对已确认的账号主体与目录，未核实、同名换号、目录变化或后续新加入的账号不会自动派发。重新读取账号并明确更新/启用计划后方可绑定新目标。
- `--jitter-mins` 可选，取 0 到 1440，按间隔调度时须小于间隔。默认 0，状态结果在零值时省略 `jitter_mins`。非零时，每次在操作系统触发后随机等待 0 到 N 分钟。等待结束前复核任务是否仍启用、目标及计划是否一致。`next_run_at` 指系统触发时间。随机延迟从计划触发时起算，未追踪服务端实际重置时间。
- `--after-reset` 是主动启用的另一种模式，不能与 interval 或 cron 同时指定；须明确选择账号或 `--all`，随机延迟上限 300 分钟。定时系统每 5 分钟只读检查。只有已观察到同一授权主体用过的 5h 窗口及未来重置时间，之后又直接查实窗口恢复至 100%、7d 额度可用且当前允许请求，才会在保存的一次性随机延迟之后进行一次预热。全新满额或未知窗口不触发。重启不重新抽样或补发已申领而未确认的动作；失败先核对，不自动重试。
- 该计划只支持 Codex。AGY 独立授权的非共用账号可通过隔离的原生 `agy usage` 查询消费额度；共用登录暂不可安全查额，项目计费不请求消费额度。尚未实现 AGY 预热。请通过官方入口执行有实际用途的任务，并核对 [Antigravity 条款第 6 条](https://antigravity.google/terms/) 及适用的组织政策。
- 既有系统任务可能仍安装，但旧计划缺少账号身份确认时不会派发；状态 warning 给出具体原因和重新启用指引。返回 `ScheduleWarmupData`：`enabled`、`backend`（`schtasks` / `systemd_user` / `crontab`）、`task_name`、`interval_mins`、`cron`、`all`、`accounts`、`next_run_at`、`last_run_at`、`command`、`warning`。

### `acct wakeup plan`

```bash
acct wakeup plan [--offline] [--timeout-secs <N>] [--json]
```

汇总所有已注册账号的可用窗口（`WakeupAccountStatus`）与全部已绑定作业的恢复建议（`JobResumePlan`），计算全局最早恢复时间 `earliest_reset_at` 与等待秒数 `wait_secs`，供编排器或定时任务消费。

`--offline` 与 `acct jobs resume --offline` 语义一致：只读本地快照（Codex rollout 缓存与 AGY 快照），不执行 `codex app-server` RPC，也不执行 `agy usage`。被阻塞账号的恢复时间取全部已耗尽窗口中最晚的重置时间；只要有一个已耗尽窗口完全没有重置时间，该账号的 `reset_at` 与 `reset_in_secs` 就留空。查询失败（鉴权或 RPC 报错）的账号不继承其他窗口的重置时间。

作业与槽位的对应按精确绑定判定：Codex 绑定必须同时匹配 `alias` 与 `home_dir`（绑定未记录 `home_dir` 时直接视为不可用），不会因为别名被新目录复用就借用同名账号的额度；AGY 绑定要先在凭据库里解析出记录的 `credential_id` / `sub` 与隔离目录，凭据被吊销、目录被移动或记录不匹配时，该作业的 `slot_available` 为 `false`、`remaining_pct`、`earliest_reset_at`、`wait_secs` 全部为空——即使同一账号还有另一个健康槽位。账号级 `accounts` 状态不受单个作业绑定影响，仍按账号本身汇总。

`--offline` 下 AGY 快照读取失败（例如存在无关的 AGY 待恢复事务或凭据库不可读）不会让整个计划失败：AGY 账号状态回退为空，相关 AGY 作业按不可用且无重置时间处理，Codex 缓存结果与 Codex 作业计划照常输出。

`<data-dir>/jobs.json` 为 `job_id -> 绑定` 的对象，两种 Provider 共用同一份：

```json
{
  "<JOB_ID>": {
    "job_id": "<JOB_ID>",
    "provider": "codex",
    "alias": "primary",
    "home_dir": "/home/example/.codex-accounts/primary",
    "created_at": "2026-12-11T00:00:00Z"
  }
}
```

`provider` 取 `codex` 或 `agy`；`home_dir` 为 Codex 的 `CODEX_HOME` 或 AGY 隔离目录。AGY 绑定可额外携带可选字段 `credential_id` 与 `sub` 锁定账号身份。旧版只写 `codex_home` 的记录仍可读取：`provider` 缺省为 `codex`，`home_dir` 取 `codex_home` 的值，写回时统一为新字段。重命名或删除账号（Codex 无头与 AGY 槽位）会同步改写或清理对应绑定，同一 `job_id` 不可被跨 Provider 或不同槽位静默覆盖。绑定写入失败不会改变子进程退出码，仅在 stderr 追加一行提示。

## 4. 账号槽位、切号与恢复

### 账号管理

```bash
acct accounts list [codex|agy] [--json]
acct accounts login <codex|agy> <ALIAS> [--scope desktop|headless] [--json]
acct accounts login codex <ALIAS> --scope desktop|headless --codex-device-auth
acct accounts login codex <新别名> --scope desktop --expect-new [--json]
acct accounts login codex <原别名> --scope desktop --expected-owner <已核实的身份> [--json]
acct accounts login agy <ALIAS> --agy-billing subscription [--agy-expected-identity <原凭据ID>] [--json]
acct accounts login agy <ALIAS> --agy-billing gcp --agy-project <PROJECT_ID> [--agy-location global|us|eu] [--agy-expected-identity <原凭据ID>]
acct accounts save <codex|agy> <ALIAS> [--scope desktop|headless] [--expected-login <BINDING>] [--json]
acct accounts save-if-new <codex|agy> [--json]
acct accounts import <codex|agy> <PATH> [--alias <ALIAS>] [--json]
acct accounts verify <codex|agy> <ALIAS> [--scope desktop|headless] [--json]
acct accounts rename <codex|agy> <OLD> <NEW> [--scope desktop|headless] [--json]
acct accounts remove <codex|agy> <ALIAS> [--scope desktop|headless] [--json]
```

- 新 AGY 登录选项绑定希望保存的计费路线。带 --agy-billing 且无 --agy-expected-identity 表示创建新别名，不能借此重授已有账号；带原凭据 ID 才允许重授原槽，持锁核对该 ID 和旧路线。项目模式必须在可交互终端执行（不支持 JSON）；使用私有目录中的原厂交互登录及 --no-server，而非把 AGY 的会话 --project 当计费项目。项目 ID 是核验目标，不是传给原厂的未公开参数；在原厂选择对应项目和区域；需要按量计费时选择原厂提供的 Gemini platform API / Pay As You Go；若原厂不提供对应选项或确认依据，不自动保存其他路线。项目匹配不证明已采用 PAYG 或 Enterprise 子型。授权完成后 /exit。只有明确原生认证类型、确切项目/指定地区和账号身份匹配才写入，成功回执 login_identity 为 AGY 保存槽的真实 ID。旧的无选项命令仍保持原行为，不用于 GCP 受控添加。在旧端升级 acct 后再使用新选项。
- Windows 使用本地统一布局解析当前 AGY 身份，不执行原生 `login --status`。来源冲突或 Credential Manager 会话不可访问属于显式错误，不等同于没有登录。Linux/WSL 的项目或混合渠道可按既有规则尝试 `login --status` 的已知输出作显示辅助；该辅助不验证凭据有效性。`--data-dir` 改变凭据库和隔离目录，不切换默认 AGY 用户目录。
- `accounts list` 返回 `AccountEntry[]`；AGY 另有可选 `auth_method`、`project_id`、`location`、`user_tier`。具备可核实查额身份时返回可选的不透明 `quota_identity`（不是令牌或凭据指纹）；`reauth_identity` 独立表示可唯一确认的重授权目标，允许显示已撤销或待应用的明确账号，不等于可查额。`reauth_pending` 表示已验证但尚待用户明确应用的新授权。旧客户端无相应字段不应推测。当前本地记录显示使用中不等于提供方在线认证一定有效。
- 桌面端新增 Codex 共用登录必须用 `--expect-new` 防止同名项在授权前变成重新授权；重新授权原账号使用 `--expected-owner` 固定账号和工作区。新账号经独立目录授权，不停止正在使用另一个账号的客户端，也不替换共用登录。已有身份请在原记录重新授权；共用登录和已保存记录若是同身份的两份独立授权，普通切换不会凭时间戳覆盖任一份。
- 共用登录的 `login_save_state` 可为 `unsaved`、`saved`、`changed`、`account_only` 或 `pending_reauth`。缺少该字段表示状态未证实。程序化保存可写状态时应使用该行短期 `login_save_binding` 作为 `--expected-login`；不要缓存、记录、跨机转用或去掉该参数重试。更新沿用原别名，旧端不支持时先升级。
- `accounts save-if-new` 在操作锁内复核当前登录。只为尚未纳管的身份新增，正常无新增或读取期间状态变化不记为保存失败，不将共用登录复制到隔离槽；已验证的新授权也不被旧活跃快照覆盖。
- 浏览器回调成功后，原生工具还需完成本次凭据的收集和保存。`LOGIN_PROVIDER_START_FAILED` 表示程序未启动，`LOGIN_PROVIDER_EXIT` 表示原生程序未正常完成，`LOGIN_NO_CREDENTIAL` 表示未发现本次的新凭据，`LOGIN_SAVE_FAILED` 表示保存失败。Windows `AGY_CREDENTIAL_SESSION_UNAVAILABLE` 表示当前登录会话无法访问 Credential Manager（1312）；不是未登录。桌面区分本次登录回执与账号列表核对；已验证回执后仅列表失败时可重试刷新，旧同名账号不证明本次成功。
- `accounts login codex <ALIAS> --scope desktop|headless` 先使用本次隔离的 file-only 原生授权，再验证目标账号身份并保存。已有别名仅允许同身份重授权，失败/取消保留旧槽。共用登录的新授权先保存在 vault，不自动替换另一活跃登录；如目标为当前同账号且有待应用授权，通过明确切换确认及进程/事务保护应用，不能让旧共用登录覆盖新授权。隔离槽重授直接更新对应独立目录，但禁止复用另一目录的同一轮换凭据。
- `--codex-device-auth` 仅限真实交互终端中的 Codex 登录（不可与 `--json` 同用），使用目标设备原厂 `codex login --device-auth`。SSH / WSL 的桌面引导会在打开终端前核对所选 acct 是否支持该参数；不支持时先更新该设备的 acct、刷新状态再重试。账号或组织须明确允许设备码授权，旧 Codex 也须更新；验证码由原厂终端直接显示，不由 LoginFerry 保存、转发或记录。失败时不自动回退到浏览器或启动第二次授权。若设备码不可用，可在目标设备走原厂登录，或按 [Codex 官方远程登录说明](https://developers.openai.com/codex/auth#login-on-headless-devices) 使用已核实的单次 SSH loopback 转发；不要复制或重放之前的 localhost 回调。
- `accounts save` / `import` 均检查 `last_refresh` 时间戳，拒绝用更旧的凭据快照覆盖同一 `owner` 的较新凭据；AGY 保存、导入、验证与切号过程完整往返保留 `StoredToken` 中的 `auth_method`、`project_id`、`location`、`user_tier`、`writer_id`、`wif_provider`、`license_type` 及未知扩展字段。
- AGY `accounts import` 成功提交后返回可选的 `imported_aliases` 数组，包含各实际保存的精确别名；旧版本省略该字段。不能从兼容字段 `alias` 的拼接文本反推清单。多账号导入不能指定一个统一别名。
- Codex 桌面槽与无头槽同别名并存时，`verify` / `rename` / `remove` 可显式传入 `--scope desktop|headless` 精确锁定目标（省略时默认优先匹配已登记的无头槽）。
- AGY `login` / `verify` 与非活跃账号查额使用 `<data-dir>/verify/` 下的临时私有目录。Windows 1.6.x 设置文件模式并使用统一文件名，不访问共用 Credential Manager 或默认 AGY 目录；Linux/WSL 保留原布局。已存在别名重授权须核对原账号与原计费路由，不能以新身份覆盖。正在作为共用登录使用的同一轮换凭据禁止另行交给隔离运行/刷新。旧布局和过期记录不能被推定为有效登录；实际授权由提供方决定。
- `accounts verify agy` 正常通过时返回 `verified: true`。Google 要求用户处理账号时，命令返回 `verified: false`，账号标记为 `validation_required`，凭据槽位保留。`action_email` 在有账号邮箱时返回，`action_url` 仅在找到符合安全策略的 Google HTTPS 处置链接时返回。查额遇到此类情况会提供 `reason: "action_required"` 及可选的 `action_url`。单独出现的 `invalid_grant` 仍会吊销被校验或被隔离查额的凭据槽，包括尚未验证的导入凭据。
- `accounts remove agy` 先从哈希隔离目录以及与凭据匹配的旧版别名或作业目录中删除隔离令牌，并清理空目录，再删除凭据库中的槽位与作业绑定。清理失败时保留凭据库记录和作业绑定，可修复文件系统问题后重试。

### 安全切号与恢复

```bash
acct switch codex <ALIAS> [--scope desktop|headless-default] [--source-owner <OWNER>] [--state-backend sqlite|json] [--dry-run] [--json]
acct switch agy <ALIAS> [--force-stop-external] [--dry-run] [--json]
acct recover [codex|agy] [--json]
```

- `switch` 返回 `SwitchData`（`dry_run`、`actions`、`rollback_available` 与关联会话列表 `sessions: Vec<SessionSummary>`，用于切换后提示原位续聊或跨号重开）。
- `--dry-run` 执行全部前置检查与目标计划推演，不写入目标文件。
- `switch codex --scope desktop` 默认使用 `sqlite` 状态后端（`.codex-global-state.sqlite`），存在运行中的 Codex 桌面进程时返回退出码 `3`。
- `switch agy` 在未满足前置条件时返回退出码 `3`。Windows 1.6.x 按当前会话存储模式处理统一文件与 Credential Manager；纯文件模式需确认用户配置、外部进程安全边界及残留状态，1312 或来源冲突不得被当作已清理。先正常退出可能反写的外部应用，不会依靠强制停止参数绕过模式核验。切换在事务保护下同步桌面登录标志；失败或回滚时恢复原状态。Linux/WSL 保留原有活跃会话和外部进程保护。
- 上次切号留下未清理事务时，后续写操作返回退出码 `3`。用 `acct recover` 核对并恢复当前存储模式对应的事务；Windows 旧布局、模式未知或不一致的记录保留原状并阻断，不能按新版路径盲目回放。

### 加密备份与补回缺失凭据

```text
acct backup list [--json]
acct backup create <codex|agy> --passphrase-stdin [--json]
acct backup check <NAME.acctbak> --passphrase-stdin [--json]
acct backup restore <NAME.acctbak> --passphrase-stdin [--json]
```

1. 在要备份的机器上结束相关槽的写入，确认当前想保留的登录已保存。口令是 12 到 1024 个 UTF-8 字节的非空单行文本。通过私有管道传入，勿写到命令行、环境变量、脚本或日志。下面的 Bash 示例在关闭命令跟踪的终端中使用，不回显口令。
2. `list` 返回 `directory` 和 `files`，每项含 `name`、`bytes`、`modified_at`。备份位于 `<data-dir>/backups/`。跨设备时将加密文件安全复制到目标设备的相应目录，使用原文件名。单独妥善保管口令。口令丢失无法恢复。
3. 先用 `check` 验证口令和文件完整性，确认来源与已有记录冲突数，再决定是否执行 `restore`。两者只接受目录中的文件名。结果含 `name`、`provider`、`created_at`、`accounts`、`skipped`、`restored`。检查时 `restored` 为零，可补回数为 `accounts - skipped`。

```bash
read -r -s -p '请输入备份口令 ' backup_secret
printf '
'
printf '%s
' "$backup_secret" | acct backup create codex --passphrase-stdin --json
unset backup_secret
```

- 归档使用随机盐、PBKDF2-HMAC-SHA256（600000 次）和 AES-256-GCM。加密文件包含可用凭据，需作为敏感数据保管。归档不含会话、桌面布局、浏览器资料、调度或当前登录选择。
- Codex 包含已保存的共用账号与已登记隔离槽中的登录文件。恢复时跳过冲突别名、已有身份与已有目录，不切换活跃登录。导入多槽期间如发生磁盘写入失败，部分槽可能已成功，重新 `check` 后再补缺。
- AGY 的 `accounts` 按保存的凭据槽计数，同一身份的消费账号、多个项目、同一渠道的备用凭据、停用和撤销记录均可保留。恢复不重启停用或撤销的凭据。未归档到槽的待处理轮换需先核验。备份不证明旧令牌仍有效，也不适宜用来维持多台设备同时轮换同一份令牌。

### 手机浏览器

使用 `acct web` 或 `acct web --port <PORT>` 在当前终端前台启动。服务仅监听 IPv4 回环地址，手机须通过可信 SSH 客户端建立本地端口转发。详见[配对、查额、确认切号和停用步骤](mobile-web.md)。

### 服务控制

```bash
acct service agy <status|start|stop|restart|logs|upgrade|enable-linger> [--lines <N>] [--json]
acct service codex <status|start|stop> [--json]
```

提供给桌面应用与运维脚本的标准 `--json` 入口，`data` 统一为 `ServiceData`：`action`、`service.{name, running}`、`version`、`logs`、`details`。

`acct service agy` 在 Linux/WSL 上管控 `antigravity-cli-daemon.service`：

| 平台 / action | 行为与 `details` |
| :--- | :--- |
| Linux `status` | 不取操作锁；`service.name` 为 `antigravity-cli-daemon.service`，`version` 为 `agy --version`，`details` 含 `systemd`（`ActiveState` / `SubState` / `MainPID` / `LoadState`）、`activity`（`no_active_instances` / `idle` / `busy` / `unknown`）、`external_process_count`、`linger_enabled` |
| Linux `logs` | 不取操作锁；`logs` 为 `journalctl` 最近 N 行，`--lines` 默认 `200` |
| Linux `start` / `stop` / `restart` / `upgrade` | 取操作锁并要求无未恢复事务；`upgrade` 先确认会话空闲，再执行 `agy update`，回读版本后对原本运行中的服务重新 `restart`，重启被阻塞时返回退出码 `3`，重启后未保持 active 也报错，`details` 附 `previous_version` |
| Linux `enable-linger` | 通过 `id -un` 解析有效用户名并执行 `loginctl enable-linger <user>`，随后重新探测 linger 状态；命令失败或探测结果不为 `true` 时返回错误，`details` 含 `linger_enabled: true` |
| Windows `status` | 只读诊断：`service.name` 为 `antigravity-desktop`，`details.processes` 为进程分组；`credential_sync` 包含 `mode`（`file_only` / `credential_manager`）、`active_state`、`credential_manager`、`credential_manager_error`、`jetski` / `cli_token` 的状态、`in_sync`、`files_in_sync`、`residual_keyring`、`user_file_mode`、`matches_user_mode` 与 `running_cli_mode` / `running_desktop_mode`。状态可为有效、缺失、无效、不一致、当前会话不可访问或未知；无法确认的一致性为 `null`，已运行的外部进程模式为 `unknown`。在 `mode="file_only"` 时，`credential_manager="not_checked"`、`credential_manager_error=null`，`residual_keyring=null` 表明未提供残留条目检查结果，不能解释为无 WCM 条目或已清理；纯文件操作不读取、修改、清理或迁移 WCM。凭据管理器模式如实报告所选原生来源状态，访问失败不能当成缺失。不输出凭据数据或原始环境变量。 |
| Windows 其他 action | `enable-linger` 返回 `NOT_IMPLEMENTED`（退出码 `1`），其余 action 返回 `INVALID_ARGS`（退出码 `2`），并提示在 Windows 上改用 `acct service agy status` 或 `agy update` |

`acct service codex` 管理 Codex 桌面进程：

- `status`：`details.pids` 为当前 Codex 桌面进程 PID 列表，`details.sources` 与 `details.json_state.sources` 分别列出 SQLite 与 JSON 状态中的账号来源候选（汇总全部已存储 owner，每项含 `owner`、`alias`、`email`、`local_projects`、`remote_projects`），读取失败时 `sources` 为空并附 `warnings`；`version` 来自 `codex --version`。
- `stop`：终止前复核桌面进程身份，仅向确认匹配的 Codex 桌面进程发信号；`details.stopped_pids` 记录被终止的进程，`details.pids` 为复查后的剩余进程；等待 8 秒后仍有进程时返回退出码 `3` 并在 `details.pids` 中列出。
- `start`：校验并拉起本地 Codex 桌面应用启动器（未找到桌面启动器时报错，不静默回退到无头 CLI），最多等待 2 秒确认进程运行后返回 `details.pids`。
- 其余 action 返回 `INVALID_ARGS`。

## 5. Magpie 可选配置与标注文件格式

默认路径为 `<data-dir>/magpie-annotations.toml`（可选，不存在时静默忽略）：

```toml
[[annotations]]
model = "auto/deepseek-v4.1-flash"
multiplier = "0x"
promo_until = "2026-12-14"
note = "Limited-time promo"
```

可选多网关配置文件 `<data-dir>/magpie-gateways.toml`（不配置时仍自动只读兼容 `~/.pi/agent/{models,auth}.json`）：

```toml
[[gateways]]
name = "Example Gateway" # 可选
url = "http://gateway.example:3425/v1"
api_key = "..."         # 可选；省略时不发送 Authorization 头
```

### `acct --json accounts audit-codex-grants`

这是主动发起的一次性只读诊断，不是常规账号列表。仅接受通过标准输入传入的 32 字节随机挑战（64 个十六进制字符），在同一次挑战内比较本设备当前桌面和已注册独立槽的刷新授权重合情况。返回逐槽临时证明或未确认原因；不输出原凭据，不创建账户或刷新授权。不同挑战的证明不可直接比较。使用 `scripts/codex/grant_audit.py` 在已获授权、SSH 主机密钥可信的节点间汇总结果，脚本只报告重合及未确认项。此机制不是跨设备锁；每个设备和独立槽仍应分别进行原生授权。


### Windows AGY 凭据冲突修复（候选 0.4.1）

~~~text
acct --json credentials agy-repair-targets
acct --json credentials agy-repair-prepare --credential <EXACT_SAVED_SLOT>
acct --json credentials agy-repair-apply --confirm <REVIEWED_BINDING>
acct --json recover agy
~~~

- agy-repair-targets：读取本机已保存的候选列表（不要求当前原厂凭据一致）。每项含确切本地槽选择值、可展示账号、已知计费方式/项目/地区、本地授权状态、可否修复及原因；不返回 OAuth 内容或原文件。
- agy-repair-prepare：要求 Windows 纯文件模式与当前同一用户一致、凭据管理器原厂项为空、相关进程全部退出、确切统一文件冲突及有效保存记录；返回安全来源冲突类别和一次性短时确认值。只做预览。
- agy-repair-apply：仅当本机/用户/确切选择/原始来源未变化时消费确认，并按事务顺序保存不同授权、写回和核对。不得重复提交同一确认；未知状态保留待恢复事务。此操作不发起 OAuth、不返回登录凭据、不验证服务器授权活性。
- recover agy：仅在有既存未结事务时恢复或核实已提交状态，未知来源变化时保留 journal。不要通过再次修复覆盖未完成事务。
- 保持原厂 AGY Desktop、CLI 和语言服务停止直至完成；不支持对独立原厂进程启动的全局锁定、非 Windows 或非核实纯文件布局的自动修复。详见 [AGY 恢复与体检指引](maintenance.md)。

账号备份检查与恢复会返回逐槽 details；预览阶段的 eligible/would-restore 不是实际写入数，旧端不返回完整明细时不能伪造。不同明确 GCP 项目/地区/计费路线分开恢复；本机已撤销或待轮换的重叠授权不复活。
