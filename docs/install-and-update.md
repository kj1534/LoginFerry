# 安装与更新

## 选择 Windows 安装包

从 [LoginFerry 发布页](https://github.com/kj1534/LoginFerry/releases)下载同一已发布版本的安装包和 `SHA256SUMS.txt`。下文的 0.4.1 构建与升级说明适用于候选版验收，尚未对外发布。此前的 0.4.0 仅为内部候选。为兼容 0.2.0，安装包文件名、安装向导和 Windows 的“已安装的应用”继续显示 `AccountSwitcher`。程序仍叫 `account-switcher-desktop.exe`，打开后窗口和托盘显示新名称。

在下载目录打开 PowerShell，核对安装包的 SHA-256 与清单中同名文件的摘要。核对无误后再运行安装包。

```powershell
Get-FileHash .\AccountSwitcher_0.3.0_x64-setup.exe -Algorithm SHA256
Select-String -Path .\SHA256SUMS.txt -SimpleMatch 'AccountSwitcher_0.3.0_x64-setup.exe'
```

| 当前情况 | 要做的事 |
| --- | --- |
| 第一次安装 | 通常选 Windows x64 的 `-setup.exe`。NSIS 提供简体中文和英文，按系统语言选用。 |
| 已用 `-setup.exe` 安装 0.2.0 | 退出程序，包括可能仍在运行的托盘窗口。运行同类型 0.3.0 安装包，沿用原目录并按提示升级，无需先手动卸载。 |
| 原来使用 Windows Installer | 继续选择 `.msi`，按管理员或组织的安装策略升级。不要同时安装两种包。 |
| 提示应用正在运行、文件被占用或安装器冲突 | 先确认旧进程已退出。检查 Windows 的“已安装的应用”中是否同时存在不同安装渠道或更高的版本。保留数据，不要反复运行两个安装器。 |

桌面偏好默认保存在 `%LOCALAPPDATA%\AccountSwitcher\desktop`，本机账号数据默认位于 `%LOCALAPPDATA%\AccountSwitcher`。升级时沿用原 Windows 用户和数据路径。若指定过数据目录，请先核对该路径。已有独立备份功能时，可在升级前按提供方[备份账号](../apps/desktop-native/DESIGN.md#本机账号备份)。备份不含桌面偏好。

### 检查版本

重新打开应用，查看窗口右上角的“桌面更新”确认应用版本，在“设置 → 桌面偏好”核对本机 `acct` 路径。安装包附带同版 `acct.exe`。手动填入的路径、远端程序和命令行搜索路径中的另一份 CLI 都可能仍指向旧版。命令行用户可用下面两条命令核对。

```powershell
Get-Command acct -All
acct --version
```

Windows 的 CLI 包和桌面安装包同时提供同版本的 acct.exe 与 acct-scheduled.exe。后者仅供 Windows 计划任务使用，可避免已启用的任务在后台等待或运行时弹出控制台；正常命令行仍使用 acct.exe。若通过手动解压或复制安装 Windows CLI，请将这两个文件保存在同一目录。重新配置预热计划时会检查伴随程序和版本；缺少或不匹配时停止并提示更新，不会自动改写已有计划。旧计划仍可查看、停用或删除；需要改用无窗口入口时，由用户在确认升级后重新配置。Linux CLI 不变。

0.2.0 没有内置升级入口。装好已配置签名更新源的 0.3.0 后，可在“自动化”中控制启动时检查更新。检测到新版本时，先确认版本，再点下载安装。应用会验证下载文件的签名和签名绑定的版本。校验失败时保留当前版本，别从其他地址下载同名文件替代。

内置更新需要能通过 HTTPS 读取签名发布清单和安装包。浏览器已登录私有仓库时，应用也可能无法访问。可以登录仓库后按上面的方法手动升级。未配置更新源或公钥的测试安装包不会启用更新。桌面偏好里指定的发布仓库用于安装设备 CLI，不能改写桌面更新源。

## Linux 与 WSL 的 CLI

在目标系统运行 `uname -m`。`x86_64` 选择 `acct-x86_64-unknown-linux-musl.tar.gz`，`aarch64` 选择 `acct-aarch64-unknown-linux-musl.tar.gz`。在桌面端添加设备时也可直接选择安装 `acct`。手动安装示例使用当前账号的 `~/.local/bin`，会替换该目录下同名的旧 CLI。请先下载对应压缩包与 `SHA256SUMS.txt`。

```bash
set -e
archive="acct-$(uname -m)-unknown-linux-musl.tar.gz"
grep -F "  $archive" SHA256SUMS.txt | sha256sum -c -
test "$(tar -tzf "$archive")" = "$(printf '%s\n' acct LICENSE THIRD-PARTY-NOTICES.txt THIRD-PARTY-MANIFEST.json Rust-Linux-LICENSE.html)"
stage=$(mktemp -d)
tar xzf "$archive" -C "$stage"
"$stage/acct" --version
install -D -m 755 "$stage/acct" "$HOME/.local/bin/acct"
for name in LICENSE THIRD-PARTY-NOTICES.txt THIRD-PARTY-MANIFEST.json Rust-Linux-LICENSE.html; do
  install -D -m 644 "$stage/$name" "$HOME/.local/share/licenses/AccountSwitcher/$name"
  rm "$stage/$name"
done
rm "$stage/acct"
rmdir "$stage"
```

这两个 Linux 包包含静态 CLI 和许可材料，启动时无需目标机的 glibc 2.39。系统仍需满足对应架构和内核要求。SSH、系统任务、证书及各提供方的客户端由目标机提供。本次未发布 Linux 桌面包。

## 许可与第三方通知

Windows 桌面安装目录下的 `licenses` 文件夹包含本项目许可、依赖声明和两种系统的 Rust 标准库版权原文。每个 CLI 压缩包根目录同时提供 `LICENSE`、依赖声明、清单和相应系统的 Rust 版权原文。用桌面端为设备安装 CLI 时，这四份文件会一起写入目标设备，在 `acct` 或 `acct.exe` 旁边的 `acct-licenses/<压缩包 SHA-256>/` 目录中可以找到。

发布页另提供项目许可 `AccountSwitcher-LICENSE.txt`、依赖声明 `THIRD-PARTY-NOTICES.txt` 和机器可读清单 `THIRD-PARTY-MANIFEST.json`。两套 Rust 标准库的版权原文分别放在 `Rust-Linux-LICENSE.html` 和 `Rust-Windows-LICENSE.html`，取自构建所用工具链。它们和安装包、命令行压缩包一同列入 `SHA256SUMS.txt`。离线转交程序时请保留这些文件。项目的 MIT 许可不替代第三方组件各自的许可条件。

## 构建与发布

[Forgejo CI](../.forgejo/workflows/ci.yml) 仅对受控主分支的推送或手动触发执行检查；GitHub 只保留公开源码镜像及发布下载，不运行 GitHub Actions。工作流配置 Linux、Windows 完整测试和严格检查，Linux 构建 x86_64 与 ARM64 静态 CLI（ARM64 交叉构建后用 QEMU 检查版本），Windows 校验离线归档并构建 NSIS、MSI 测试包。部署者应核对 Forgejo 服务与 Runner 的安全及隔离状态，并实际验证两种架构与制品传输。普通检查不接收签名私钥或发布令牌，也不发布。工作流不接受外部 PR 执行。

准备正式版时，在经 CI 验收的同一提交核对版本号、原生桌面版本及 `docs/release-版本号.md`。在独立受信签名环境，准备两个 Linux 归档及相应 `.info`，设置非秘密的 `TAURI_UPDATER_ENDPOINT`（GitHub 公开发布的 `latest.json` 地址）和与已发布更新器配对的 `TAURI_SIGNING_PUBLIC_KEY`，通过 `build-release.ps1 -PrepareUpdates -OutDir dist/artifacts -Repo kj1534/LoginFerry` 构建签名就绪安装包。仅在该环境安全提供现有更新签名私钥与必要密码，使用 `scripts/release/sign-updates.mjs` 生成签名和更新清单；普通 CI Runner 不接收这些材料。生成的 Minisign 签名用于原生更新器验证，不等同于 Windows Authenticode 签名。

签名后核对安装包、版本、两份签名、`latest.json` 和摘要清单。只把经审核的源码提交及对应标签同步至 GitHub 公开仓库，再使用该仓库的最小权限发布凭据创建待核验的草稿。确认标签指向构建提交、公开资产完整并完成实际升级验收后才发布。已存在的发布不覆盖；失败时先检查同名草稿、标签及错误日志。

本地构建前先准备 Rust、Windows MSVC/SDK 以及仅打包和签名脚本使用的 Node.js 24。LoginFerry 桌面程序本身只包含原生 Rust/CPUI，不依赖 WebView2；安装器仍由固定版本的兼容打包工具生成，以保留原 NSIS/MSI 安装身份与升级路径。CI 的常规 Rust 检查及 Windows 构建固定 1.100.1；Linux 静态发布包继续使用 Rust 1.95.0 和相应的 musl 目标，以保持既有静态运行库与许可约束。该版本的[静态运行库](https://github.com/rust-lang/rust/blob/1.95.0/src/ci/docker/scripts/musl.sh#L28-L90)以 musl 1.2.5 为基础并包含补丁。使用 musl 编译器和 `readelf` 检查静态链接，归档包含实际构建工具链的 Rust 标准库版权。更换工具链时同时核对静态链接与随包许可。在各 Linux 架构上运行以下命令，脚本默认选择当前架构。每次打包 CLI 时，脚本都会调用 Node.js 收集目标架构的依赖声明。

```bash
RUSTUP_TOOLCHAIN=1.95.0 bash scripts/release/build-release.sh --out-dir dist/artifacts
```

把两份 `.tar.gz`、对应的 `.info` 和同版 `Rust-Linux-LICENSE.html` 复制到 Windows 仓库的 `dist\artifacts`。下面的命令先打印计划，移除 `-DryRun` 才会构建，不会上传。

```powershell
npm ci --prefix scripts/release
pwsh -File scripts/release/build-release.ps1 -OutDir dist/artifacts -DryRun
```

技术细节参见[打包流程](architecture.md#6-发布打包与安装)、[Tauri Windows 安装器](https://v2.tauri.app/distribute/windows-installer/)与[更新签名格式](https://v2.tauri.app/plugin/updater/)。


### 发布与升级验收

发布前检查内网 CI 的冻结提交及 unsigned 测试制品、两个 Linux 架构的 CLI、两种 Windows 安装包，再在独立签名环境构建正式资产。GitHub 不执行 CI，仅承载已经签名、校验的草稿与最终发布。先核对精确提交、标签、签名清单及同包型升级验收后，再公开该草稿。不要把测试包改名上传或重复创建 tag。本地 PowerShell 的 `-Publish` 和 Linux 脚本的 `--publish` 会在上传后直接公开，不用于候选验收。

从 0.3.0 升级时，继续使用原来的 NSIS 或 MSI 包型。此前安装 0.4.0 内测包的用户请在正式 0.4.1 发布后升级：未配置更新源或公钥的测试包不会自动提示，须退出旧版并手动运行原包型的正式安装包，核对应用、acct 和 acct-scheduled 的实际版本及路径。若有尚未核对的 SSH 配对或本机 Host 正在运行，先用当前版本核对原目标，安排停止 Host 的维护窗口，再升级管理端和 Host。已写入新版配对状态后，不要仅替换为旧可执行文件来降级。若存在定时预热未决操作，先在原设备按[恢复定时预热未决操作](maintenance.md#恢复定时预热未决操作)核对；未决期间不要降级或混用旧版应用、CLI 与计划任务助手。
