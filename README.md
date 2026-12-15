# LoginFerry（号渡）

用 Windows 桌面端或单文件命令 `acct` 管理本机、WSL 和 SSH 设备上的 Codex 与 AGY 登录。先在设备列表核对当前账号，按需查询额度，再确认切换。可以把桌面和普通命令行共用的登录与自动化任务的隔离槽分开管理。

![LoginFerry 的设备侧栏、共用登录和隔离槽额度](docs/images/overview.png)

*账号、设备和额度均为演示数据。*

## 安装与使用

从 [LoginFerry 发布页](https://github.com/kj1534/LoginFerry/releases)下载安装包，按[安装与更新](docs/install-and-update.md)核对摘要。Windows 安装器和系统应用列表仍显示原名 `AccountSwitcher`，方便沿用旧版安装位置和用户数据。从 0.2.0 升级需要手动运行一次与原版本同类型的 0.3.0 安装包。桌面端附带同版 `acct.exe`，系统搜索路径或偏好设置里另行指定的 `acct.exe` 需要单独核对。Linux x86_64 与 ARM64 提供静态 musl 命令行包。

| 想做的事 | 从这里开始 |
| --- | --- |
| 保存登录、添加隔离槽、切换后回到原对话 | [桌面操作](apps/desktop/DESIGN.md#选择账号) |
| 连接另一台 Windows 或 Linux，升级多台设备 | [设备接入和批量维护](apps/desktop/DESIGN.md#添加设备和登录) |
| 设置查额周期、保存新登录、保留托盘和计划预热 | [自动化](apps/desktop/DESIGN.md#自动化与后台运行) |
| 独立备份、校验和恢复账号 | [本机账号备份](apps/desktop/DESIGN.md#本机账号备份) |
| 从手机访问本机服务 | [手机与 Web](docs/mobile-web.md) |
| 让 AGY 受管任务在备用槽尝试一次原会话交接 | [AGY 与 Cospan](docs/agy-cospan.md) |

下面三条命令分别查看设备状态、列出账号、向服务端查询一个共用账号的额度。请把 `personal` 替换为已保存的别名。

```text
acct --json status --overview
acct --json accounts list codex
acct --json quota codex --direct --scope desktop --account personal
```

[0.3.0 发布说明](docs/release-0.3.0.md)列出本次变化和限制。[命令与 JSON 契约](docs/cli-contract.md)、[架构设计](docs/architecture.md)和[验收记录](docs/implementation-ledger.md)说明实现细节及现场验证边界。

## 开发与验证

从仓库根目录执行。请使用隔离的测试用户目录和工具搜索路径，避免测试进程发现日常使用的客户端。正式使用时，体检会探测提供方版本，部分兼容查额流程会启动原生程序。

```powershell
cargo --config build.incremental=false fmt --all -- --check
cargo --config build.incremental=false clippy --workspace --all-targets --locked -- -D warnings
cargo --config build.incremental=false test --workspace --locked
node --test scripts/cospan/agy-bin.test.mjs scripts/release/sign-updates.test.mjs scripts/release/collect-licenses.test.mjs
npm --prefix apps/desktop ci
npm --prefix apps/desktop run build
npm --prefix apps/desktop test
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml --locked --lib
```

桌面测试需要 Windows 构建环境和 Chromium 内核浏览器。[发布构建](docs/install-and-update.md#构建与发布)说明跨架构 CLI、测试安装包、正式签名与 GitHub Actions 的区别。项目代码遵循 [MIT 许可](LICENSE)。随包分发的依赖请查阅[第三方许可通知](docs/install-and-update.md#许可与第三方通知)。
