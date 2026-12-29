# Forgejo Linux CI 预置镜像

LoginFerry 的 Linux 检查和两个静态 CLI 构建使用项目专用本地 Docker 镜像。公网不稳定时，普通作业不再每次下载 Rust 与 Cargo 依赖。Windows 作业继续使用隔离宿主工具链；不改变全局 Runner 标签、宿主挂载、权限或网络，不把私钥或发布凭据放入 CI。

## 镜像契约

- 基础镜像固定官方 Node 24 Bookworm digest（见 `scripts/release/ci-linux-image.Dockerfile`）；镜像构建时通过 Debian 签名软件源安装本机和 ARM64 musl、QEMU、tini 等工具。
- Rust 1.100.1 + Clippy/Rustfmt 用于 Linux 验证；Rust 1.95.0（双 musl std）用于静态发行包。二者独立，原静态 ELF 与运行自检保留。
- `Cargo.lock` 的全部 crates.io 依赖以精确版本 vendored，核对 registry package SHA 和各文件 checksum；每次 CI 使用独立临时 Cargo home，source replacement 指向镜像内 vendor。镜像库存锁 SHA 与实际源码不匹配则拒绝执行，请重建镜像。
- NSIS 3.13 便携 ZIP 是公开、固定 SHA-256 的工具链输入；Linux 检查成功后上传，Windows 打包再次校验。正式更新私钥不属于镜像范围。
- 当前 `container.image` 是 `localhost/loginferry-ci:rust1001-950-lock86da1c5e2b95-r1`。本地 Docker daemon 必须实际存在该镜像。不要改写其他项目共用的基础镜像标签，也不覆盖旧 tag。Forgejo v15 支持 job 的 `container.image`；若管理员配置强制拉取导致本地 tag 不可用，应由维护者确认 Runner 镜像可用性，不通过开放宿主卷、Docker socket 或改变网络隔离绕过限制。

## 准备/更新镜像

在可信 Linux x86_64 开发机，取得对应源码和官方 NSIS 3.13 便携 ZIP（[发布文件](https://downloads.sourceforge.net/project/nsis/NSIS%203/3.13/nsis-3.13.zip)，SHA-256 固定为 `ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`）。先在新建项目专用目录准备独立 Rustup、Cargo home；下载官方 Rustup bootstrap 及官方 SHA 校验，再安装固定版本的工具链：

```bash
# 以下在新建、隔离 RUSTUP_HOME/CARGO_HOME 中执行，而非用户日常目录。
rustup toolchain install 1.100.1 --profile minimal --component clippy --component rustfmt --no-self-update
rustup toolchain install 1.95.0 --profile minimal \
  --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl --no-self-update
cargo +1.100.1 vendor --locked --versioned-dirs /path/to/context/vendor
```

Cargo 须使用独立配置及缓存，用官方发布源，不复制用户 home、凭据或现有全局配置。核对每个 registry archive SHA 与根 `Cargo.lock`，并核对 Cargo 生成的 `.cargo-checksum.json` 的 package 和各文件摘要。两套已验证工具链和 public NSIS ZIP 加入 context：

```text
context/
  Dockerfile                       # 精确复制 ci-linux-image.Dockerfile
  toolchains/
    1.100.1-x86_64-unknown-linux-gnu/
    1.95.0-x86_64-unknown-linux-gnu/
  vendor/                          # 完整锁定的依赖源码
  cargo-config.toml
  Cargo.lock.sha256                # "<64 hex>  Cargo.lock"
  nsis-3.13.zip
```

生成配置：

```toml
[source.crates-io]
replace-with = "loginferry-vendor"
[source.loginferry-vendor]
directory = "/opt/loginferry/vendor"
[net]
offline = true
```

在仓库根目录执行 `sha256sum Cargo.lock > /path/to/context/Cargo.lock.sha256`；核对基础镜像实际 digest 后，使用当前精确 tag 建立项目镜像：

```bash
docker build --pull=false -t localhost/loginferry-ci:rust1001-950-lock86da1c5e2b95-r1 /path/to/context
docker image inspect --format '{{.Id}}' localhost/loginferry-ci:rust1001-950-lock86da1c5e2b95-r1
```

实际 `Cargo.lock` 改变时，重新准备/核验新镜像，tag 中改用新锁摘要前12位，更新工作流两处镜像引用和两处完整 `lock_sha=` 校验值。若工具链、镜像构建内容变更而锁不变，则增加镜像修订号（如 r2）。保留精确镜像 ID、lock SHA 和实际验证结果，不能凭镜像 tag 宣称测试已通过。不要把签名、注册令牌、个人文件或整个 Cargo home 加入 context。

## 验收

1. 镜像构建后在隔离容器核对精确工具链、两种目标 std、实际 linker/QEMU、锁摘要与 NSIS 公共 ZIP。
2. 使用无外网运行的临时项目容器核实同源源码离线解析及编译，确认两套工具链、全套测试与静态产物验证能继续，无宿主私密目录挂载，不运行真实 OAuth 或账号操作。
3. 提交经审查的工作流，核对 Forgejo 真实 job 日志使用指定镜像与实际 source SHA；完整 Linux/Windows 验证、安装器及资产检查仍为发布门。普通 CI 生成未签名候选，正式签名另在受信环境完成。
