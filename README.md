# LoginFerry

用 Windows 桌面端或单文件命令 `acct` 管理本机、WSL 和 SSH 设备上的 Codex 与 AGY 登录。先在设备列表核对当前账号，按需查询额度，再确认切换。可以把桌面和普通命令行共用的登录与自动化任务的隔离槽分开管理。

以下内容描述 0.4.1 候选实现；正式发布以发布页为准。

## 安装与使用

从 [LoginFerry 发布页](https://github.com/kj1534/LoginFerry/releases)下载安装包，按[安装与更新](docs/install-and-update.md)核对摘要。Windows 安装器和系统应用列表仍显示原名 `AccountSwitcher`，用于沿用旧版安装位置和用户数据。从 0.2.0 升级需要手动运行一次同类型安装包。0.4.1 候选安装包附带同版 `acct.exe` 与 Windows 静默计划任务辅助程序 `acct-scheduled.exe`；系统搜索路径或偏好中另行指定的 CLI 需要单独核对两者版本。Linux x86_64 与 ARM64 仍提供静态 musl 命令行包。

| 想做的事 | 从这里开始 |
| --- | --- |
| 保存登录、添加隔离槽、切换后回到原对话 | [桌面操作](apps/desktop-native/DESIGN.md#选择账号) |
| 连接另一台 Windows 或 Linux，升级多台设备 | [设备接入和批量维护](apps/desktop-native/DESIGN.md#添加设备和登录) |
| 设置查额周期、保存新登录、保留托盘和计划预热 | [自动化](apps/desktop-native/DESIGN.md#自动化与后台运行) |
| 独立备份、校验和恢复账号 | [本机账号备份](apps/desktop-native/DESIGN.md#本机账号备份) |
| 从手机访问本机服务 | [手机与 Web](docs/mobile-web.md) |
| 主动纳管没有 SSH 的设备、SSH 自动接入和手机集中查看 | [Host / Agent](docs/host-agent.md) |
| 检查 Codex、AGY、Pi CLI 更新、活动状态及 AGY 凭据布局 | [CLI 维护](docs/maintenance.md) |
| 让 AGY 受管任务在备用槽尝试一次原会话交接 | [AGY 与 Cospan](docs/agy-cospan.md) |
| Codex 作业按已确认账号续接、授权重叠诊断与合成联调 | [Codex 与 Cospan](docs/codex-cospan.md) |

下面三条命令分别查看设备状态、列出账号、向服务端查询一个共用账号的额度。请把 `personal` 替换为已保存的别名。

```text
acct --json status --overview
acct --json accounts list codex
acct --json quota codex --direct --scope desktop --account personal
```

[0.3.0 发布说明](docs/release-0.3.0.md)记录已发布版本。本工作树准备 [0.4.1 候选版](docs/release-0.4.1.md)，尚未发布。此前的 0.4.0 是内部候选，未正式发布。[命令与 JSON 契约](docs/cli-contract.md)、[架构设计](docs/architecture.md)和[验证范围与待验收项](docs/implementation-ledger.md)说明实现细节及现场验证边界。

## 开发与验证

从仓库根目录执行。完整 Rust 测试须使用不含日常登录的独立系统用户或虚拟机，并隔离 HOME、USERPROFILE、APPDATA、LOCALAPPDATA 及工具搜索路径；仅更改 HOME 不能隔离 Windows Credential Manager。普通开发账号中先运行编译检查和经过核验的模拟存储、模拟进程定向测试。体检会探测提供方版本，部分查额流程会启动原生工具，不能将其视为严格只读凭据探针。

```powershell
cargo --config build.incremental=false fmt --all -- --check
cargo --config build.incremental=false clippy --workspace --all-targets --locked -- -D warnings
cargo --config build.incremental=false test --workspace --locked -- --test-threads=1
node --test scripts/cospan/agy-bin.test.mjs scripts/release/sign-updates.test.mjs scripts/release/collect-licenses.test.mjs
cargo fmt --manifest-path apps/desktop-native/Cargo.toml -- --check
cargo clippy --manifest-path apps/desktop-native/Cargo.toml --all-targets --locked -- -D warnings
cargo build --manifest-path apps/desktop-native/Cargo.toml --locked --release
cargo test --manifest-path apps/desktop-native/Cargo.toml --locked --lib
```

桌面端使用 CPUI 原生 Rust 界面及 Windows 构建环境，不需要 WebView2 或浏览器测试环境。离屏界面测试使用合成设备和账号；可用 `--demo` 运行独立演示，演示不会访问真实凭据或管理设备。与正式程序并行演示时，请使用异名的演示可执行文件副本；升级前须退出所有旧版桌面程序，不要同时运行旧 Tauri 与原生桌面程序。[发布构建](docs/install-and-update.md#构建与发布)说明跨架构 CLI、测试安装包、正式签名、Forgejo CI 与 GitHub 发布的区别。项目代码遵循 [MIT 许可](LICENSE)。随包分发的依赖请查阅[第三方许可通知](docs/install-and-update.md#许可与第三方通知)。
