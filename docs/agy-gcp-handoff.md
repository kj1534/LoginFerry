# AGY 项目计费凭据兼容性排查交接

2026-12-12 · Windows · 历史排查记录

> 2026-12-15 更新。原四组问题及当前验证边界见[实施台账](implementation-ledger.md)。本页保留当时的现象和待办，便于区分早期复现与当前版本。

## 已复现

AGY CLI 1.5.18 通过 Google Cloud 登录并选择 Pay As You Go 后，凭据包含以下字段（项目 ID 已替换，仅列出相关元数据）。

```json
{"auth_method":"gcp","project_id":"example-project","region":"global"}
```

1. 用新版切号器在独立数据目录执行 `accounts import agy`、`accounts verify agy` 和 `switch agy`，均成功。AGY App 2.40.0 显示 Agent Platform、正确项目和 global。CLI 1.5.29 和桌面端均能推理。
2. 在主库执行 `accounts save agy` 后，`accounts list agy --json` 显示活跃账号为 `gcp`，项目 ID 正确，`location` 缺失。原始凭据仍保留 `region`。
3. 同一凭据运行原生 `agy usage --json` 返回 `no quota summary is available for this account`。需补测 `acct quota agy` 对该错误的处理。

## 同邮箱的订阅与 GCP 凭据

同一邮箱下已有双别名往返切换成功的案例。两次实测使用了不同的账号和录入方式，仍需确认哪些条件决定账号归并。下表用 A、B 代替真实账号，别名也已替换。

| 案例 | 操作 | 结果 |
| --- | --- | --- |
| A | 同邮箱另取别名登录，随后用 `accounts save agy` 保存当前 GCP 登录 | 另取别名登录时更新了账号级别名。保存后列表只显示一条 GCP 记录，原订阅凭据是否仍可选待查。 |
| B | 已有 Consumer 别名 `personal`，用 `accounts import agy` 导入隔离登录生成的 GCP 凭据 | 复用 `personal` 返回 `AGY account alias is already in use`。改用 `personal-gcp` 后，列表同时显示同邮箱的两条记录。 |

案例 B 依次执行 `acct switch agy personal-gcp` → `acct switch agy personal` → `acct switch agy personal-gcp`。每次用 `agy login --status` 核对，依次显示目标 Google Cloud 项目、Google OAuth、原目标项目，全程无需重新授权。

## 修复与验收

- [凭据解析](../crates/acct-core/src/agy/slots.rs) 目前只将 `business` 识别为项目计费。兼容 `gcp`，区域优先读取 `location`，缺失时读取 `region`。覆盖已有库与新导入凭据，保留原生字段和扩展字段，验证保存、重启、切换后仍能读回项目与区域。
- [查额](../crates/acct-core/src/agy/quota.rs) 和 [桌面登录状态](../crates/acct-core/src/agy/mod.rs) 需统一项目计费判断。覆盖两种字段组合，确保缺少消费级配额摘要时显示项目计费，仍能识别授权失效与账号验证要求。检查 `agy.onboarding.lastLoginIsGcpTos`、桌面展示和 [CLI 契约](cli-contract.md)。
- 在 [账号归并逻辑](../crates/acct-core/src/agy/slots.rs) 中沿 `token_sub`、`check_alias`、`ensure_account` 核对两次实测。分别查清同邮箱两份凭据的 `sub` 是否一致、是否使用临时身份，以及登录、保存、导入各自如何选择账号和凭据槽。区分账号改名、列表聚合和凭据被替换。
- 在 [凭据槽测试](../crates/acct-core/src/agy/slots/tests.rs) 中固定同一组凭据，分别走登录、保存和导入路径。覆盖同邮箱同 `sub`、不同 `sub` 和缺失 `sub`，核对别名冲突后的原记录、重载后的可选凭据及往返切换后的认证方式和项目 ID。根据复现结果决定是否需要新增多凭据选择功能。
