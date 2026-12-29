# 安装与更新

## 安装 Windows 桌面端

从 [LoginFerry 发布页](https://github.com/kj1534/LoginFerry/releases)下载同一已发布版本的安装包和 `SHA256SUMS.txt`。下文描述 0.4.1 新安装与更新契约；实际可下载版本及正式资产以发布页为准。0.3.0 已发布版本及 0.4.0 内测包使用旧安装链路，下述新安装包不沿用旧安装身份。

新 Windows x64 安装包文件名为 `LoginFerry_0.4.1_x64-setup.exe`，安装向导和 Windows 的“已安装的应用”显示 LoginFerry。安装范围为当前 Windows 用户，程序位于 `%LOCALAPPDATA%\Programs\LoginFerry\app`，桌面程序文件名仍为 `account-switcher-desktop.exe`。安装器为新产品建立用户级卸载入口；卸载只管理新安装目录，不删除账号数据。

在下载目录打开 PowerShell，核对安装包的 SHA-256 与清单中同名文件的摘要。以下以正式 0.4.1 资产的文件名举例；版本变化时使用实际下载的文件名。核对无误后再运行安装包。

```powershell
Get-FileHash .\LoginFerry_0.4.1_x64-setup.exe -Algorithm SHA256
Select-String -Path .\SHA256SUMS.txt -SimpleMatch 'LoginFerry_0.4.1_x64-setup.exe'
```

| 当前情况 | 要做的事 |
| --- | --- |
| 第一次安装 | 运行 LoginFerry 的 Windows x64 安装包。 |
| 以前安装过 0.3.0 或 0.4.0 内测包 | 自行退出旧桌面程序（包括托盘），核对原设备状态，手动运行新安装包。新安装器不会自动卸载旧版或终止进程，也不沿用旧内置更新。 |
| 已安装新安装链路的 LoginFerry | 退出相关程序并完成下方维护核对后，使用版本更高的新正式安装包或应用的签名更新入口。同版覆盖与降级不受支持。 |
| 提示程序仍在运行、文件被占用或安装失败 | 自行确认相关程序已退出，核对安装失败说明后重试；不要删除数据目录或强制覆盖仍在使用的文件。 |

桌面偏好默认保存在 `%LOCALAPPDATA%\AccountSwitcher\desktop`，本机账号数据默认位于 `%LOCALAPPDATA%\AccountSwitcher`。新安装位置与数据目录分开，保留原数据，不迁移、不删除。继续使用原 Windows 用户；若指定过数据目录，请先核对该路径。安装前可按提供方[备份账号](../apps/desktop-native/DESIGN.md#本机账号备份)，备份不含桌面偏好。

### 检查版本与维护状态

重新打开应用，查看窗口右上角的“桌面更新”确认应用版本，在“设置 → 桌面偏好”核对本机 `acct` 路径。安装包附带同版 `acct.exe`。手动填入的路径、远端程序和命令行搜索路径中的另一份 CLI 都可能仍指向旧版。命令行用户可用下面两条命令核对。

```powershell
Get-Command acct -All
acct --version
```

Windows 未指定 CLI 路径时，本机优先使用当前程序同目录的 `acct.exe`；找不到同目录 CLI 或通过 Windows SSH 自动发现时，依次检查独立 CLI 安装位置 `%LOCALAPPDATA%\AccountSwitcher\bin\acct.exe`、新桌面附带路径 `%LOCALAPPDATA%\Programs\LoginFerry\app\acct.exe`，最后搜索 PATH。手动指定的 CLI 路径优先。

Windows CLI 包和桌面安装包同时提供同版本的 `acct.exe` 与 `acct-scheduled.exe`。后者仅供 Windows 计划任务使用，正常命令行仍使用 `acct.exe`。若手动安装 Windows CLI，请将这两个文件保存在同一目录。新安装链路的 `app` 路径不随版本改变，但从旧安装链路转入时，已有计划任务可能仍指向旧文件；新安装器不会自动改写或停用任务。先核对任务路径，确认升级后再由用户按需重新配置。同版伴随程序缺少或不匹配时，重新配置预热计划会停止并提示更新。Linux CLI 不变。

安装或更新前，若有尚未核对的 SSH 配对，请先在原设备核对原目标；本机 Host 正在运行时安排维护窗口，明确停止后再安装。若存在定时预热未决操作，先按[恢复定时预热未决操作](maintenance.md#恢复定时预热未决操作)处理。未决期间不要降级或混用旧版应用、CLI 与计划任务助手。

### 新安装链路的签名更新

仅安装目录中的 `install-kind.txt` 标记为 `loginferry-nsis-v1` 且配置了正式更新源、公钥的应用可使用新签名更新。检测到新版本时，先确认版本，再点下载和安装。更新器重新校验固定 HTTPS 发布清单、包的签名与安装前置条件；校验失败保留原版本。应用以 `/LFUPDATE` 启动可见安装流程，安装完成后由用户手动打开新版本，不自动重开应用。完整的新安装目录先在同卷 `app.next` 暂存，再将旧 `app` 转至 `app.previous` 并切换新 `app`；切换失败尝试恢复原目录。若无法确认回滚或清理完成，安装器保留文件并显示提示。请先退出应用并保留 `app`、`app.previous`、`app.next` 中现存的文件，核对提示后再重试，不要自行删除账号数据或强制覆盖运行中的目录。

内置更新需要能通过 HTTPS 读取 `loginferry-update.json` 和安装包。浏览器已登录私有仓库时，应用也可能无法访问。可以登录仓库后按上面的方法手动安装。未配置更新源或公钥的测试安装包不会启用更新。桌面偏好里指定的发布仓库用于安装设备 CLI，不能改写桌面更新源。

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

发布页另提供项目许可 `LoginFerry-LICENSE.txt`、依赖声明 `THIRD-PARTY-NOTICES.txt` 和机器可读清单 `THIRD-PARTY-MANIFEST.json`。两套 Rust 标准库的版权原文分别放在 `Rust-Linux-LICENSE.html` 和 `Rust-Windows-LICENSE.html`，取自构建所用工具链。它们和安装包、命令行压缩包一同列入 `SHA256SUMS.txt`。离线转交程序时请保留这些文件。项目的 MIT 许可不替代第三方组件各自的许可条件。

## 构建与发布

[Forgejo CI](../.forgejo/workflows/ci.yml) 仅对受控主分支的推送或手动触发执行检查；GitHub 只保留公开源码镜像及发布下载，不运行 GitHub Actions。工作流配置 Linux、Windows 完整测试和严格检查，Linux 构建 x86_64 与 ARM64 静态 CLI（ARM64 交叉构建后用 QEMU 检查版本），Windows 校验离线归档并使用固定官方 NSIS 3.13 直接构建 LoginFerry x64 测试安装包。部署者应核对 Forgejo 服务与 Runner 的安全及隔离状态，并实际验证两种架构与制品传输。普通 CI 只构建未签名候选包，不接收签名私钥或发布令牌，也不执行发布。工作流不接受外部 PR 执行。 Linux 作业的预置工具链和离线依赖由[项目专用 CI 镜像](ci-linux-image.md)提供；更新根锁文件时须先重建镜像及更新工作流引用。

本地构建前先准备 Rust、Windows MSVC/SDK 以及许可收集脚本使用的 Node.js 24。桌面程序使用原生 Rust/CPUI 0.4.3，构建脚本下载并核对官方 NSIS 3.13 的固定 SHA-256 后直接生成安装包。CI 的常规 Rust 检查及 Windows 构建固定 1.100.1；Linux 静态发布包继续使用 Rust 1.95.0 和相应的 musl 目标。该版本的[静态运行库](https://github.com/rust-lang/rust/blob/1.95.0/src/ci/docker/scripts/musl.sh#L28-L90)以 musl 1.2.5 为基础并包含补丁。使用 musl 编译器和 `readelf` 检查无 `INTERP` 与 `NEEDED`，归档包含实际构建工具链的 Rust 标准库版权。更换工具链时同时核对静态链接与随包许可。每次打包 CLI 时，脚本都会调用 Node.js 收集目标架构的依赖声明。

在各 Linux 架构上运行以下命令，脚本默认选择当前架构。

```bash
RUSTUP_TOOLCHAIN=1.95.0 bash scripts/release/build-release.sh --out-dir dist/artifacts
```

把两份 `.tar.gz`、对应的 `.info` 和同版 `Rust-Linux-LICENSE.html` 复制到 Windows 仓库的干净输出目录（示例为 `dist\artifacts`）。不要混入先前的签名或更新配置。在源码版本与两份归档对应时构建测试安装包。下面的命令先打印构建计划。

```powershell
pwsh -File scripts/release/build-release.ps1 -OutDir dist/artifacts -DryRun
```

### 正式签名与发布验收

正式发布使用经 CI 验收的同一提交，核对 Rust 工作区、原生桌面版本及 `docs/release-版本号.md`。普通 CI 制品没有配置正式更新链路，不能将其改名或补签后冒充正式更新安装包。

在受信本机先构建独立签名工具，不向编译过程提供签名秘密。以下命令使用默认 Cargo 构建目录；若设置了自定义目标目录，请对应调整工具路径。之后直接运行构建好的签名工具生成新的密钥对，不迁移旧更新密钥。在仓库外准备由签名者控制的密钥目录；以下命令用新文件名创建密钥，拒绝覆盖已存在的文件，并要求两次隐藏输入非空密码。公钥可作为公开配置，私钥妥善备份且不得提交到仓库。

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
cargo build --locked -p loginferry-release-sign
$signer = Resolve-Path -LiteralPath '.\target\debug\loginferry-release-sign.exe'
$keyDir = Read-Host '仓库外的签名密钥目录'
$secretKey = Join-Path $keyDir 'loginferry-update.key'
$publicKey = Join-Path $keyDir 'loginferry-update.pub'
& $signer keygen --secret $secretKey --public $publicKey
```

在独立受信的发布环境中，准备两个 Linux 归档及相应 `.info` 到独立的干净输出目录，设置公开的固定更新地址和标准 Minisign 公钥文本（含 untrusted comment 与公钥行），构建签名就绪的安装包。以下以项目公开发布仓库为例；普通 CI 构建不提供更新配置，更不接收私钥或密码。构建脚本既不签名也不上传。

```powershell
$env:LOGIN_FERRY_UPDATE_ENDPOINT = 'https://github.com/kj1534/LoginFerry/releases/latest/download/loginferry-update.json'
$env:LOGIN_FERRY_UPDATE_PUBLIC_KEY = Get-Content -Raw -LiteralPath $publicKey
pwsh -File scripts/release/build-release.ps1 -PrepareUpdates -OutDir dist/artifacts -Repo kj1534/LoginFerry
```

签名工具核对同目录的 `update-config.json` 和精确的 `SHA256SUMS.txt`，独立从私钥导出公钥并确认与构建时固定的公钥一致。输出须为与安装包同目录的 `loginferry-update.json`，拒绝覆盖。在受信签名环境中，将私钥文件路径仅提供给独立签名工具，然后在隐藏密码提示中授权本次签名。

```powershell
$env:LOGIN_FERRY_UPDATE_SECRET_KEY_FILE = $secretKey
try {
    & $signer sign --installer dist/artifacts/LoginFerry_0.4.1_x64-setup.exe --repo kj1534/LoginFerry --output dist/artifacts/loginferry-update.json
} finally {
    Remove-Item Env:LOGIN_FERRY_UPDATE_SECRET_KEY_FILE
}
```

`loginferry-update.json` 包含原始四行 Minisign 签名，不生成单独的 `.sig` 文件。签名后重新核对并生成完整发布资产的摘要清单，纳入更新清单。更新签名用于应用验签，不等同于 Windows Authenticode 签名。

签名后核对安装包、版本、签名、更新清单和完整资产摘要。使用对应源码标签创建待核验草稿；确认标签指向精确构建提交、资产完整并完成新安装、新链路更新、保留数据及失败恢复的隔离验收后才公开。不要覆盖已经存在的发布或重复创建标签。详细验证范围见[发布前检查](implementation-ledger.md)，技术细节见[发布打包与安装](architecture.md#6-发布打包与安装)。
