# LoginFerry 架构设计

每台设备保管自己的登录凭据。桌面端负责选择设备和账号，设备上的 `acct` 执行查询、切换和运行。

## 1. 分层架构

编排脚本可直接调用本机 `acct --json`。Windows 桌面端通过 `acct-transport` 在本机或远端调用相同命令，复用 CLI 的账号管理、切换、查额、预热和隔离逻辑。

```mermaid
flowchart TD
    subgraph Callers["上层调用方"]
        A["本机编排脚本"]
        B["Windows 桌面端"]
        C["其他外部客户端 / 通道"]
    end

    subgraph Transport["跨机 Transport 层（acct-transport）"]
        T1["Local Exec"]
        T2["SSH / WSL Exec"]
        T3["可扩展远端适配器"]
    end

    subgraph Core["单文件 CLI：acct / acct.exe"]
        P["共享 JSON 协议与错误码"]
        V["Vault / Lock / Journal / Redact"]
        PC["Provider: Codex"]
        PA["Provider: AGY"]
        PM["Provider: Magpie"]
    end

    A --> Core
    B --> Transport
    C --> Transport
    Transport --> Core
    P -.编译期共享结构体.-> B
```

### 核心设计边界

1. **单向依赖**：`acct-core` 独立于 `acct-transport` 与桌面框架。`acct-cli` 与桌面应用在编译期共享 `acct-protocol` 数据模型，保证 JSON 契约一致。
2. **一端一槽的凭据持有模型**：各节点及同一台机器上物理隔离的目录（如 Codex 桌面 `~/.codex` 与无头 `~/.codex-accounts/<alias>`）各自独立登录并持有独立的凭据槽，跨节点与跨目录之间不拷贝同一份 `auth.json` 或 `refresh_token`。全局多端视图与统一操作由桌面应用聚合各节点 `acct --json` 提供。
3. **短生命周期与显式操作**：`acct` 按需启动并在执行后退出，不常驻后台。默认 AGY 登录仅按明确操作切换。项目计费行直接读取项目元数据；只有具备独立授权的非共用消费账号才使用隔离的原生 `agy usage --json`，共用登录暂不查额。
4. **AGY 隔离运行与统一作业绑定**：`acct run agy` 为每个账号准备由凭据 ID 哈希派生的 `<data-dir>/agy-homes/slot-<hash>`（并可安全迁移校验一致的旧 `<alias>` 目录），在单槽位运行锁下写入 `refresh_token` 并以 `--gemini_dir=<dir>` 交给子进程（同时拒绝调用方重复传入 `--gemini_dir`），退出后结合 vault 变更快照校验回写轮换结果。Windows 通过 `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` 让原生 CLI 使用文件令牌而非 Credential Manager，因此隔离运行不触碰本机活跃凭据。Codex 与 AGY 的 `job_id -> { provider, alias, home_dir, created_at, ... }` 绑定共用同一份 `<data-dir>/jobs.json`，`acct run ... --for-job` 据此恢复并校验作业所属账号与隔离目录。

## 2. Cargo Workspace 结构

```text
LoginFerry/
├── Cargo.toml                  # Workspace 根配置
├── crates/
│   ├── acct-protocol/          # 共享 JSON 信封、退出码、错误码与各 Provider 输出类型（纯数据结构，无 OS/IO 依赖）
│   ├── acct-core/              # 本地核心能力与平台适配
│   │   ├── vault.rs            # 凭据静态保护（Windows DPAPI / Unix 0600）、原子写、文件锁、符号链接校验
│   │   ├── journal.rs          # 两阶段与三阶段事务日志及故障恢复
│   │   ├── redact.rs           # 双向敏感信息脱敏器
│   │   ├── sqlite_readonly.rs  # 一致性私有只读 SQLite 快照读取器（0700/0600 临时副本，不触碰宿主目录）
│   │   ├── schedule.rs         # 原生定时预热调度（Windows schtasks / Linux systemd --user timer / crontab 回退）
│   │   ├── codex/
│   │   │   ├── identity.rs     # JWT payload 解析、owner 哈希与 last_refresh 防降级校验
│   │   │   ├── state_db.rs     # .codex-global-state.sqlite 行级 CAS 事务（内置 SQLite，校验 user_version=1）
│   │   │   ├── workspace.rs    # 桌面工作区共享/私有状态过滤、来源 owner 选择、云项目清理与 config.toml 只读保护
│   │   │   ├── quota.rs        # 兼容 app-server RPC 与 rollout 缓存
│   │   │   ├── quota/direct.rs # 桌面按账号直接通过 HTTPS 读取额度和重置卡
│   │   │   ├── headless.rs     # 隔离 CODEX_HOME 管理、warmup、run 环境注入、jobs.json 绑定（Codex/AGY 共用）与 wakeup plan 恢复规划
│   │   │   ├── service.rs      # 桌面槽位检视、来源候选（source owner）与 service_codex 进程管控
│   │   │   └── platform.rs     # 按平台检测 Codex 进程、启停桌面程序与实例范围
│   │   ├── agy/
│   │   │   ├── quota.rs        # 消费账号通过 agy usage 查额，项目计费行返回项目元数据
│   │   │   ├── linux.rs        # systemd user daemon 管控、/proc 进程判定、SQLite WAL 只读空闲检查、linger 探测与启用、app_storage.json 同步与三阶段回滚
│   │   │   ├── windows.rs      # AGY 1.6.x Windows 统一凭据布局、纯文件 / Credential Manager 模式与事务恢复
│   │   │   └── slots.rs        # 本地 1:N 凭据槽管理（保留 auth_method/project_id/location/user_tier/writer_id）、隔离 login/verify 与令牌轮换回写
│   │   ├── app/
│   │   │   └── diagnostics.rs  # 只读 doctor 诊断与本地会话摘要发现（Codex jobs.json / AGY 会话库）
│   │   └── magpie/
│   │       ├── client.rs       # 复用 Pi 配置文件请求 GET /v1/magpie/quotas 与 /v1/models
│   │       └── overlay.rs      # 可选本地倍率与活动期标注叠加（区分 live 与 annotated 来源）
│   ├── acct-cli/               # 单文件二进制入口（acct / acct.exe）：命令行解析、表格渲染与 JSON 输出
│   └── acct-transport/         # 跨机编排库
│       ├── discovery.rs        # 本机、~/.ssh/config 别名与 wsl -l 的只读发现及平台探测
│       ├── client.rs           # 类型化 acct --json 调用（保留退出码与完整信封）
│       ├── fleet.rs            # 多端并发聚合快照（单端失败只标记自身）
│       ├── install.rs          # 选择同版随附包或 GitHub Release，校验 SHA-256 并原子安装
│       ├── chrome.rs           # Chrome Profile 发现与安全深度链接打开
│       ├── terminal.rs         # 为受管节点打开交互式终端
│       ├── redact.rs           # 跨机输出与错误文本的敏感信息脱敏
│       └── process.rs          # 隐藏控制台的进程执行与跨平台命令行转义
├── apps/
│   └── desktop-native/         # Windows 原生 CPUI Rust 桌面，消费 acct-transport
├── scripts/release/            # 手动多平台打包脚本（PowerShell + bash，不依赖 CI）
└── docs/                       # 架构与契约文档
```

## 3. 本机数据布局与安全边界

### 目录约定

| 数据类别 | Windows | Linux / WSL | 说明 |
| :--- | :--- | :--- | :--- |
| **`acct` 数据目录** | `%LOCALAPPDATA%\AccountSwitcher` | `~/.local/share/account-switcher` | 保存凭据库、配置、`jobs.json`（Codex/AGY 共用的作业绑定）、事务日志、备份与操作锁，独立于 `CODEX_HOME` 与 `.gemini` |
| **Codex 桌面目录** | `%USERPROFILE%\.codex` | `~/.codex` | 仅桌面切号模式读写；保留 `config.toml` 与 `state_5.sqlite` 原样 |
| **Codex 无头目录** | `%USERPROFILE%\.codex-accounts\<alias>` | `~/.codex-accounts/<alias>` | 与桌面端物理隔离；初始化时确保 `config.toml` 写入 `cli_auth_credentials_store = "file"` |
| **Magpie 配置源** | `%USERPROFILE%\.pi\agent\{models,auth}.json` | `~/.pi/agent/{models,auth}.json` | 只读复用既有 Pi 网关地址与密钥，不在 `acct` 内重复存放 |
| **AGY 隔离目录** | `<data-dir>\agy-homes\slot-<hash>` | `<data-dir>/agy-homes/slot-<hash>` | `acct run agy` 使用；Windows 使用 AGY 1.6.x 的统一文件名，Linux/WSL 沿用原文件名。只有已核验布局与凭据一致的旧别名目录才可迁移；Windows 旧凭据布局保留并阻断再次启动。 |
| **AGY 临时隔离目录** | `<data-dir>\verify\<prefix>-*` | `<data-dir>/verify/<prefix>-*` | `login-` / `verify-` / `quota-` 前缀的一次性私有目录，结束即删除，令牌落库失败时保留 |

### 事务与凭据安全机制

- **凭据静态保护与文件锁**：Windows 使用当前用户绑定的 DPAPI（`CryptProtectData` / `CryptUnprotectData`）加密账号库与事务日志，通过 Rust 标准库文件锁协调进程，持锁时禁止替换锁文件；Linux/WSL 采用 `0700` 目录与 `0600` 文件权限配合 `flock`。所有读写路径先校验非符号链接与非目录联接点（junction），写入通过同目录临时文件 `fsync` 后原子替换。
- **Codex 桌面切号边界**：严格沿用既有保护机制——切号前核实当前用户无运行中的 Codex 桌面进程；对 `.codex-global-state.sqlite` 校验 `PRAGMA user_version = 1` 与 `settings(scope, key, value)` 结构，以 `BEGIN IMMEDIATE` 做行级 CAS 增量更新并保留未知 scope；切号前后比对 `config.toml` 内容与修改时间；记录两阶段恢复日志，异常中断后若目标文件未被外部改写则精确回滚。
- **AGY 切号边界**：
  - Linux/WSL：操作锁内先通过 `/proc` 与只读 SQLite WAL 检查（避免只读打开生成辅助文件）确认会话空闲；隔离刷新产生新 `refresh_token` 后先持久化再核验身份；停 `antigravity-cli-daemon.service`、原子替换令牌并同步 `app_storage.json` 登录标志（`agy.onboarding.lastLoginUsername` / `agy.onboarding.lastLoginIsGcpTos`）、按三阶段事务重启或回滚。
  - Windows（AGY 1.6.x）：按当前会话的 `AGY_CLI_FORCE_FILE_TOKEN_STORAGE` 区分纯文件与 Credential Manager 模式。统一文件布局为 `antigravity-cli/antigravity-oauth-token-unified` 和 `jetski-standalone-oauth-token-unified`，Credential Manager 目标为 `gemini:antigravity-unified`。仅 Credential Manager 模式使用 2,560 字节约束；纯文件模式独立校验文件。存储不一致、当前与用户配置冲突或无法核验影响切换的残留时停止操作。使用按模式区分的事务及桌面登录状态保护；旧布局事务不能直接按新路径恢复。运行中的外部进程的凭据模式未知时，先退出相关应用再执行纯文件切换。
- **零常驻定时预热与唤醒规划**：`acct schedule warmup` 注册 Windows `schtasks`、Linux `systemd --user` timer 或用户级 `crontab`。Windows 新任务由同版本、同目录的 GUI 子系统 `acct-scheduled.exe` 按固定参数启动受控后台 CLI；历史任务仍可识别、关闭或由用户重新配置，不自动迁移。Linux 保留现有入口。任务定义不含凭据；恢复规划结合 `jobs.json` 与已有状态。
- **AGY 隔离操作边界**：`acct run agy`、`accounts login agy`、`accounts verify agy` 与非活跃账号查额在独立目录中运行原生 CLI，`--gemini_dir=<dir>` 必须位于 Windows AGY 子命令之前。Windows 启动隔离命令时设置 `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`，采用统一文件布局；Linux/WSL 使用原隔离布局。隔离路径不访问共用 Credential Manager 或当前用户的默认 `.gemini` 目录。轮换后的凭据先完成受控写回；无法安全回写时保留目录，交接制品排除凭据文件。
- **脱敏输出**：日志、错误详情与 `--json` 输出统一经 `redact` 过滤令牌、JWT 与授权头。

- **桌面端存储**：`desktop.lock` 在多个桌面实例之间串行化节点编辑、默认配置初始化和时间线更新。桌面端在同目录写入临时文件，同步后原子替换。操作时间线保留最近 200 条有效记录，读取时跳过损坏的行并重新脱敏。

### AGY 凭据与会话边界

Google `sub` 标识身份，`credential_id` 标识凭据与隔离目录，`selector` 为额外计费渠道的可选别名。同一身份的消费订阅与不同 GCP 项目可各自选择、改名或删除。旧库首次读取按原顺序保留主路由并生成确定的备选名称。缺少 `sub` 的临时身份经过验证后再归并。同一邮箱无法唯一解析时用明确别名。原生 `location` 优先，`region` 作为显示回退，写回不丢弃扩展字段。

`acct run agy` 对每次运行建立槽锁与持久待收尾标记。Windows 使用挂起启动的 Job Object，Unix 使用私有进程组和受限的管道排空时间。无法确认停写时保持标记。持有槽锁完成轮换回写后才可交接。跨槽操作按凭据 ID 排序持有两把锁，附加两边的会话锁，固定复制唯一 UUID 对应的数据库、关系、搜索行与 brain。SQLite 备份包含已提交的 WAL 页面，目标摘要保存逻辑目录名 `antigravity-cli`。

发布使用同卷阶段目录、SQLite 事务、文件移动和失败补偿。跨资源提交没有崩溃原子性保证，阶段指针记录待核对内容。迁移指纹约束撤销，已续写的会话只允许核对路由。详见[正式接入与恢复办法](agy-cospan.md)。

0.3.0 的 AGY 重试监督器默认关闭。启用后按原生异常连续等待计时，初始值 180 秒，设备设置范围为 1 到 86400 秒。显式命令行参数优先。受管 AGY 的标准错误和隔离日志只接受已知结构。启动前记录日志文件长度，避免旧记录触发等待。有效进展会清除计时并越过已排队的旧诊断。连续等待超时后清理进程树，确认停写并处理轮换。[AGY 桥接](agy-cospan.md)在显式选择备用槽并满足条件时可尝试一次同会话交接。显式关闭绑定并继承交互终端时，重试交由原生程序处理。

## 4. 桌面状态与查额

新桌面在读取设备状态时使用 `acct --json status --overview --provider-errors`。账号与可核实的当前身份来自同一批登录记录。若遇到已分类的 AGY 凭据读取错误且 Codex 正常，返回 Codex 名单与 AGY 专属错误，AGY 名单未取得而不是空；客户端显示部分失败并阻断 AGY 操作，允许查阅凭据体检。旧版本仅在明确拒绝新参数时采用原有严格查询。该路径跳过会话表、作业绑定、额度和工具版本查询。

请求指定的 CLI 路径优先，其次是本机偏好。未设置时依次查找运行程序同目录的 CLI、PATH 和按用户安装的副本。显式路径无效时直接报错。后台调用通过隐藏进程运行，Windows 使用 `CREATE_NO_WINDOW`，远端非交互 PowerShell 使用 `CreateNoWindow`。用户明确打开的终端保留交互环境。


`quota all` 分别收集各提供方的结果与错误。Codex、Magpie 及明确隔离的操作按原有并发预算；AGY 直接批量查额在同设备操作锁内复用版本检查，各独立凭据按顺序执行和保存查询产生的轮换。正在隔离运行或与共用登录共享同一轮换凭据的槽不能再作为独立刷新源。桌面只合并同设备、提供方、作用域下用户所选的账号，保留每行身份、时间与错误。

### Codex

桌面使用 `quota codex --direct`。CLI 在持有凭据的设备上向固定 HTTPS 地址读取用量。当前登录、凭据库中按所有者匹配的共用账号、隔离目录中的登录分别选取。服务端返回身份时必须与所选账号相符。请求禁止重定向，不安装或刷新登录，不启动提供方程序。可用重置卡详情只使用同一账号剩余的查询预算。直接读数标为 `live_http`。

保留的兼容命令 `quota codex` 使用原生 `account/rateLimits/read` RPC，标为 `live_rpc`。指定 `--offline` 或兼容查询失败时，可从对应目录的 rollout 读取 `token_count`，标为 `rollout_cache`。桌面按行读取的缓存限制见[命令契约](cli-contract.md)。

### AGY 与 Magpie

AGY 的 `--direct` 只查询明确选择的账号。项目计费行返回 `project_billing`，消费额度不适用；凭据有效性仍由单独验证检查。Windows 适用 AGY 1.6.x 统一布局，Linux/WSL 消费账号需要支持 `usage --json` 的 AGY，并核实具体版本及原生凭据布局；未知布局不发起写入。仅独立授权的非共用账号使用临时隔离目录查额；Windows 查额前核对当前生效的存储模式及相应原生来源。在纯文件模式下只核对可识别的文件来源、当前模式和原生写入进程条件，不读取、修改、清理或迁移 Windows Credential Manager（WCM）条目。凭据管理器模式按实际可访问的原生来源核对，访问失败不是缺失。隔离进程注入纯文件模式。正常退出前验证身份并保存轮换结果，无法安全回写时保留目录供恢复。原生 `agy usage` 可能写入凭据，共用登录也不能复制后刷新，故共用消费账号返回明确的安全门禁而非启动原生 CLI。无法确认存储时同样不发起查额。

[官方额度命令](https://antigravity.google/docs/cli/commands/usage/)说明了主动刷新与脚本输出，并未承诺查询不会触及本地授权；[官方认证说明](https://antigravity.google/docs/install/?tab=cli)明确本地多个客户端共用认证层。现阶段从已登录的原生客户端查看额度，而不是从 LoginFerry 启动第二个共享授权刷新器。

Magpie 从设备配置读取网关和密钥，对归一化地址去重，再请求 `GET /v1/magpie/quotas` 和 `GET /v1/models`。桌面按选中网关过滤实际请求，旧 CLI 不支持过滤时提示升级而不扩大范围；共享网关的读数保留来源设备，不能据 URL 推断不同设备的授权相同，也不跨重启持久化未知授权身份的读数。可选的倍率、活动期和备注来自 `magpie-annotations.toml`，输出中分别标注实时和人工来源。

## 5. 服务管控与运行检查

- **linger 探测**：Linux/WSL 通过 `id -un` 解析有效用户名后执行 `loginctl show-user <user> -p Linger --value`，命令不可用或输出无法解析时回退到 `/var/lib/systemd/linger/<user>` 标记文件；结果进入 `acct status` 的 `providers.agy.linger_enabled` 与 `acct service agy status` 的 `details.linger_enabled`。Windows 不探测，字段省略。`acct service agy enable-linger` 执行 `loginctl enable-linger <user>` 后重新探测，只有探测到 `true` 才报告成功。
- **AGY 服务状态**：Linux/WSL 通过 `systemctl --user show antigravity-cli-daemon.service` 读取服务状态，结合 `/proc` 与只读 SQLite WAL 判定 `activity` 和外部进程数；服务控制在操作锁内执行并等待状态收敛。Windows 的 `service agy status` 查询进程状态和统一布局下的凭据模式、一致性与可访问性，不运行原生登录或查额，也不输出凭据值。公钥 SSH 返回 1312 表示当前会话无法访问 Credential Manager，不是未登录。当前会话和用户级配置可分别判断；已运行的外部 CLI/Desktop 模式标为未知。字段见 [CLI 契约](cli-contract.md#服务控制)。
- **Codex 服务**：`acct service codex status` 汇总桌面进程 `details.pids`、SQLite `details.sources` 与 JSON `details.json_state.sources`（覆盖各存储中的全部 owner 候选，供 `acct switch codex --source-owner <OWNER>` 选择共享工作区来源，工作区读取失败时附 `warnings`）。`start` 校验并拉起 Codex 桌面应用启动器并确认进程存活，`stop` 复核桌面进程身份后终止并在 8 秒内复查，仍有残留时返回门禁错误。

### 原生桌面状态与宿主

Windows 桌面位于 `apps/desktop-native`，固定 CPUI 0.4.3，由原生控件和 CPU 渲染实现；不依赖浏览器运行时。普通 Rust 服务层保留 `acct-protocol` / `acct-transport` 调用边界，不直接依赖 `acct-core` 或读取提供方登录凭据。同步服务在后台线程运行；以每个设备的操作许可及全局安装排他许可管理并发，回执按完整连接、供应商、账号和已验证的身份重新核对。

生产桌面数据和持久化文件继续使用原 Windows 用户路径，默认数据根为 `%LOCALAPPDATA%\AccountSwitcher`，桌面偏好位于其 `desktop` 子目录；数据位置与安装产品名和程序目录相互独立。原生额度历史仅保存经过确认身份的时间、数值和摘要；没有可信身份的结果不持久化。旧版界面缓存不直接读取，新应用首次可重新查额；刷新失败时保留旧读数为未确认状态，而不是可操作的新名单。

`cpui-desktop` 提供托盘及单实例。固定版本附带上游 #671 Windows 管道安全回移；访问可能仍在被旧桌面程序使用的数据目录前须确认旧实例已退出。旧实例检测是防止并发使用账号数据的安全措施，不表示支持旧安装器升级。隔离 `--demo` 仅使用合成节点，异名副本可用于与正式程序并行演示。

## 6. 发布打包与安装

桌面安装包同时包含本机 CLI 和可分发的离线归档。使用受信的源码和干净的输出目录，避免把其他版本遗留的文件混入发布包。

1. 在 x86_64 与 aarch64 Linux 分别执行 `bash scripts/release/build-release.sh --out-dir <目录>`。默认采用当前架构的 `*-unknown-linux-musl` 目标。脚本检查 ELF 无 `INTERP` 与 `NEEDED`，在本机架构上运行 `acct --version`，生成含根级 `acct` 和四份许可材料的归档、同名 `.info` 和 SHA-256 清单。`.info` 记录版本与归档摘要，供 Windows 打包核对。
2. 在 Windows 执行 `pwsh -File scripts/release/build-release.ps1 -OutDir <目录>`。也可传 `-WslDistro` 或 `-SshLinuxHosts` 取得 Linux 归档。远端仓库默认位于 `$HOME/AccountSwitcher`，可用 `-SshRepoPath` 指定。仅构建 CLI 时使用 `-SkipDesktop`。
3. 脚本核对工作区版本、Windows CLI 和静默任务辅助程序的版本、桌面版本与 Linux 包摘要。Windows x64 采用固定官方 NSIS 3.13 直接生成 LoginFerry 的独立用户安装包 `LoginFerry_<版本>_x64-setup.exe`。程序位于 `%LOCALAPPDATA%\Programs\LoginFerry\app`，同目录包含 `account-switcher-desktop.exe`、`acct.exe`、`acct-scheduled.exe`，`licenses/` 附项目及依赖许可和清单。Windows ZIP 同时含两个同版 CLI 文件；`offline/<版本>/` 包含归档及对应摘要。新链路在同卷 `app.next` 暂存完整目录，经核对后将旧 `app` 转至 `app.previous`，再切换新 `app`；失败尝试恢复原目录，若无法确认回滚则保留现存文件并提示人工核对。安装器不终止进程。固定实际程序路径不随应用版本变化；同版覆盖和降级不允许。`version.txt` 保存实际安装版本。构建缓存可用 `CARGO_TARGET_DIR`、`ACCT_DESKTOP_TARGET_DIR` 分别设置。
4. 最终输出目录的 `SHA256SUMS.txt` 覆盖归档及安装器。摘要校验用于发现文件损坏，不能代替签名。正式桌面版还需两个 Linux 架构的归档、固定 HTTPS 更新源 `LOGIN_FERRY_UPDATE_ENDPOINT` 和标准两行 Minisign 公钥文本 `LOGIN_FERRY_UPDATE_PUBLIC_KEY`。独立受信签名工具生成含安装包签名的 `loginferry-update.json`，不生成单独的 `.sig`。更新清单使用 schema 1，包含版本和 `windows_x86_64: {url, signature}`，签名为原始四行 Minisign 格式，其可信注释为 `version:<v>\tfile:<name>`（其中 `\t` 表示制表符）。新安装目录中的 `update-config.json` 按 `{schema_version:1,version,endpoint,public_key}` 保存版本及公开配置，并与构建时固定的公钥、更新地址核对；只有 `install-kind.txt` 标记为 `loginferry-nsis-v1` 的新安装渠道使用本链路，更新以 `/LFUPDATE` 启动可见安装流程，用户完成后手动重开应用。普通 CI 只构建和验证未签名候选制品，不接收签名或发布秘密。确认标签、构建来源、签名、资产及新链路升级验收后才公开发布草稿。配置见[安装与更新](install-and-update.md)。

### 设备纳管与安装

手填与扫描导入均在写入前检查实际端点、可执行文件和支持的客户端。探测只查看路径和元数据，单独一条版本字符串不能证明可执行文件存在。修改现有连接的名称或分组不触发设备探测。未指定路径的 SSH 别名使用用户 SSH 配置，显式路径按目标系统的字面量处理。

1. `InstallAcctRequest` 指定目标、操作系统和架构。普通 WSL 使用 Linux 归档。Windows 可直接用 Windows OpenSSH 的目标用户连接。仅显式选择 `wsl-windows` 时，才把同一个 SSH 别名作为 Windows 的另一条管理路径。该路径需要 WSL 互操作和可启动的 Windows PowerShell，探测失败不改装 Linux 版。SSH 目标缺少平台信息时先重新检测。支持 Linux 和 Windows 的 x86_64、aarch64，实际可安装性取决于现有归档。
2. 未指定仓库或标签时，优先选择运行程序同目录下 `offline/<版本>/` 中匹配的归档。找不到时按显式仓库、环境变量、GitHub origin 的顺序解析远端来源。下载限于 HTTPS 的 GitHub Release 域。先校验清单和归档摘要，离线文件损坏时停止，不改用其他来源覆盖。
3. 内置解析器核对归档中的唯一程序 `acct` / `acct.exe`，以及 `LICENSE`、`THIRD-PARTY-NOTICES.txt`、`THIRD-PARTY-MANIFEST.json` 和对应系统的 `Rust-平台-LICENSE.html`。这些条目都位于归档根目录。校验完整解压内容与条目长度，不依赖外部解压命令。
4. 先把四份许可材料写入目标程序同级的 `acct-licenses/<归档 SHA-256>/` 目录，再安装程序。本地 Windows 写入 `%LOCALAPPDATA%\AccountSwitcher\bin\acct.exe`，本地 Unix 写入 `$HOME/.local/bin/acct`（`0755`）。WSL 与 Linux SSH 使用目标目录的独占临时文件，Windows SSH 通过 PowerShell 和标准输入传输。执行前核对临时程序与归档中程序的 SHA-256，执行 `--version` 自检后再替换。POSIX 侧使用 `mv -T` 或 `rename(2)` 原子替换，复核目标路径仍是可执行常规文件。
5. 安装后立即按实际安装路径重新探测设备。本地直接检查该路径下的 `acct`，远端须回报同一路径。路径不符，或 `ok` 与 `acct_available` 任一为假，安装就会报错。

## 7. 历史分阶段计划

下表保留初始规划和当时的验收目标。当前范围与待验收项见[验证范围与发布前检查](implementation-ledger.md)。安装或更新不会自动迁移其他设备，也不改写外部编排配置。

| 阶段 | 交付范围 | 完成标志 |
| :--- | :--- | :--- |
| **Phase 0：工程骨架** | 初始化 Rust Cargo Workspace（`acct-protocol`、`acct-core`、`acct-cli`、`acct-transport`）与构建测试基线 | Windows 单文件 `acct.exe` 可构建运行，`cargo test` 全绿 |
| **Phase 1：Codex 完整闭环与统一查额** | 移植 `CodexSwitcher` 核心（身份、SQLite CAS、工作区过滤、DPAPI、两阶段回滚）；实现 Codex 无头隔离、`app-server` 查额与 rollout 降级、`warmup`、`run` 与 `--for-job` 绑定；实现 AGY `agy usage --json` 查额与 Magpie 查额及标注叠加 | 覆盖原 `CodexSwitcher` 核心单测场景；四端部署 `acct` 并接入多模型编排查额与派单 |
| **Phase 2：AGY 全量切号与 WorkBuddy 收口** | 将 Linux/WSL 事务切号与服务管控迁入 `acct-core/agy`；实现 Windows `CredWriteW` 与热切；补齐 Windows 隔离 login/verify/查额与 Linux linger 探测/启用；核实并落实 WorkBuddy 独立自动签到 | Linux/WSL 对齐历史 `test_backend` 核心用例；Windows 实机验证热切与回滚；四端退役 `aswap` 并停用 `Antigravity Tools` |
| **Phase 3：Windows 桌面应用与跨机 Transport** | 落地 `acct-transport`（Local/SSH/WSL 调度、设备发现、GitHub Release 安装器与手动多平台打包脚本）；原桌面端完成统一管理；原生 CPUI 桌面延续该服务边界（覆盖 Codex/AGY/Magpie 四端视图、引导补登、人工切号与 Chrome Profile 联动） | 桌面端可单界面管理四端状态与切号，自身零业务硬编码 |
| **Phase 4：`cospan --account` 剥离与收口** | 四端以 `acct` 承接 Codex 编排连续稳定运行 7 天（或累计不少于 20 次跨号/续聊/flow 作业）无串号、无刷新冲突后，从个人 `cospan` fork 移除 `--account` 并清理 `legacy/` | `cospan` fork 瘦身并同步四端，仓库文档与测试收敛定版 |

### Codex 授权独立与重置事件

刷新授权相同即存在本机竞争风险，不以邮箱、别名或账号 owner 的不同替代授权比较。当前共用登录及其保存归档、登记的独立槽共同参与原生操作准入。仅直接 HTTP 与离线读数不启动原生客户端；外部未受管客户端与远端不遵守本机槽锁，各端独立登录仍是必要条件。跨端一次性诊断按随机挑战比较可核实刷新授权，不复制原始凭据，不提供跨端排他锁。

受管 Codex 作业在稳定身份与目录均确认时记录绑定；历史未记录身份的作业不自动续跑。按重置事件预热保存经直接读数确认的未来 5h 窗口、随机延迟和一次性申领状态；信号不完整、迟到、额度不足或保护门禁阻断时不发送。桌面批量切号预检复用每台设备只读预检并隔离回执，不提供原子提交。
