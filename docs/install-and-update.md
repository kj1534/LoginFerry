# 安装与更新

## 选择 Windows 安装包

从 [LoginFerry（号渡）发布页](https://github.com/kj1534/LoginFerry/releases)下载同一版本的安装包和 `SHA256SUMS.txt`。为兼容 0.2.0，安装包文件名、安装向导和 Windows 的“已安装的应用”继续显示 `AccountSwitcher`。程序仍叫 `account-switcher-desktop.exe`，打开后窗口和托盘显示新名称。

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

桌面偏好默认保存在 `%LOCALAPPDATA%\AccountSwitcher\desktop`，本机账号数据默认位于 `%LOCALAPPDATA%\AccountSwitcher`。升级时沿用原 Windows 用户和数据路径。若指定过数据目录，请先核对该路径。已有独立备份功能时，可在升级前按提供方[备份账号](../apps/desktop/DESIGN.md#本机账号备份)。备份不含桌面偏好。

### 检查版本

重新打开应用，到“设备与设置”检查桌面版本和本机 `acct` 路径。安装包附带同版 `acct.exe`。手动填入的路径、远端程序和命令行搜索路径中的另一份 CLI 都可能仍指向旧版。命令行用户可用下面两条命令核对。

```powershell
Get-Command acct -All
acct --version
```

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

[GitHub Actions](../.github/workflows/release.yml) 对推送和拉取请求进行检查。两台 Linux 运行器各自构建并执行本机架构的 CLI。Windows 运行器校验归档版本及摘要，构建包含同版 `acct.exe` 与离线归档的 NSIS、MSI 测试包。普通检查没有签名私钥，也不发布。

准备正式版时，在默认分支核对工作区、桌面、前端版本号和 `docs/release-版本号.md`。仓库管理员通过 Actions 的秘密配置提供 `TAURI_SIGNING_PUBLIC_KEY`、`TAURI_SIGNING_PRIVATE_KEY` 和 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`。手动运行工作流并勾选 `publish`。安装包内固定目标仓库的更新源和公钥。只有独立签名步骤接收更新私钥。生成的签名供 Tauri 更新器校验，不等同于 Windows Authenticode 签名。

工作流先验证安装包签名、版本、`latest.json` 与清单摘要，再把整套文件上传到草稿。上传成功后才公开该版本，已存在的发布不会被覆盖。失败时先检查同名草稿和错误日志。不要直接替换已发布的安装包。

本地构建前先准备 Rust、Node.js 24、[Tauri 的 Windows 构建依赖](https://v2.tauri.app/start/prerequisites/)和已安装的前端依赖。Linux 发布包使用 Rust 1.95.0 和对应的 musl 目标，还需要 musl 编译器与 `readelf`。该版本的[静态运行库](https://github.com/rust-lang/rust/blob/1.95.0/src/ci/docker/scripts/musl.sh#L28-L90)以 musl 1.2.5 为基础并包含补丁。更换工具链时须同时核对随包许可材料。在各 Linux 架构上运行以下命令，脚本默认选择当前架构。每次打包 CLI 时，脚本都会调用 Node.js 收集目标架构的依赖声明。

```bash
RUSTUP_TOOLCHAIN=1.95.0 bash scripts/release/build-release.sh --out-dir dist/artifacts
```

把两份 `.tar.gz`、对应的 `.info` 和同版 `Rust-Linux-LICENSE.html` 复制到 Windows 仓库的 `dist\artifacts`。下面的命令先打印计划，移除 `-DryRun` 才会构建，不会上传。

```powershell
npm --prefix apps/desktop ci
pwsh -File scripts/release/build-release.ps1 -OutDir dist/artifacts -DryRun
```

技术细节参见[打包流程](architecture.md#6-发布打包与安装)、[Tauri Windows 安装器](https://v2.tauri.app/distribute/windows-installer/)与[更新签名](https://v2.tauri.app/plugin/updater/)。
