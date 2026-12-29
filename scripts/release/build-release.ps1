<#
.SYNOPSIS
Build the Windows and Linux `acct` release artifacts and optionally publish them.

.DESCRIPTION
Produces, in -OutDir:
  acct-<arch>-pc-windows-msvc.zip     the `acct.exe` CLI
  *.msi / *-setup.exe                 native CPUI desktop installers (unless -SkipDesktop)
  acct-<arch>-unknown-linux-musl.tar.gz
                                      Linux archives, built inside WSL and/or over SSH
  SHA256SUMS.txt                      lowercase SHA-256 of every artifact above

Use -PrepareUpdates for a release build. Supply TAURI_SIGNING_PUBLIC_KEY and
TAURI_UPDATER_ENDPOINT. Run sign-updates.mjs separately with the private signing credentials.
Without -PrepareUpdates the installer cannot check for or install updates.
Nothing is uploaded unless -Publish is set, and -DryRun prints the whole plan without
building, packaging or uploading anything. The release repository is never hardcoded: pass
-Repo owner/repo or set ACCT_RELEASE_REPO.

.EXAMPLE
scripts/release/build-release.ps1 -DryRun

.EXAMPLE
scripts/release/build-release.ps1 -PrepareUpdates -OutDir dist/artifacts -Repo owner/repo
#>
[CmdletBinding()]
param(
    [string]$Tag,
    [string]$OutDir,
    [string]$Repo,
    [string]$WslDistro,
    [string[]]$SshLinuxHosts = @(),
    [string]$SshRepoPath,
    [switch]$SkipDesktop,
    [switch]$PrepareUpdates,
    [switch]$Publish,
    [switch]$DiagnoseMsiLink,
    [Alias('dry-run')]
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).ProviderPath
$CargoTargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $RepoRoot 'target' }
$CargoManifest = Join-Path $RepoRoot 'Cargo.toml'
$DesktopRoot = Join-Path $RepoRoot 'apps\desktop-native'
$DesktopTargetDir = if ($env:ACCT_DESKTOP_TARGET_DIR) {
    $env:ACCT_DESKTOP_TARGET_DIR
} elseif ($env:CARGO_TARGET_DIR) {
    $env:CARGO_TARGET_DIR
} else {
    Join-Path $DesktopRoot 'target'
}
$CargoTargetDir = [IO.Path]::GetFullPath($CargoTargetDir)
$DesktopTargetDir = [IO.Path]::GetFullPath($DesktopTargetDir)
$DesktopBundleRoot = Join-Path $DesktopTargetDir 'release\bundle'

function Get-WorkspaceVersion {
    $match = Select-String -LiteralPath $CargoManifest -Pattern '^version = "([^"]+)"' | Select-Object -First 1
    if (-not $match) { throw "Could not read the workspace version from $CargoManifest" }
    $match.Matches[0].Groups[1].Value
}

function Get-ReleaseRepository {
    param([string]$Requested)
    $value = $Requested
    if (-not $value) { $value = $env:ACCT_RELEASE_REPO }
    if (-not $value) {
        throw 'Publishing needs -Repo owner/repo (or the ACCT_RELEASE_REPO environment variable).'
    }
    $value = $value.Trim().TrimEnd('/')
    if ($value -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
        throw "Invalid repository '$value'; expected owner/repo."
    }
    $value
}

# Run a native command and fail the script on a non-zero exit code.
function Invoke-Checked {
    param([string]$Display, [scriptblock]$Action)
    Write-Host "+ $Display"
    & $Action
    if ($LASTEXITCODE -ne 0) { throw "Command failed with exit code ${LASTEXITCODE}: $Display" }
}

# Quote one value as a POSIX shell literal for `bash -c` on the remote side.
function ConvertTo-BashLiteral {
    param([string]$Value)
    "'" + ($Value -replace "'", "'\''") + "'"
}

# The default remote checkout keeps `$HOME` outside the quoting, so the remote POSIX shell
# expands it instead of PowerShell or a literal `$` reaching the remote side.
function ConvertTo-RemoteRepoWord {
    param([string]$Path)
    if ($Path) { ConvertTo-BashLiteral $Path } else { '"$HOME"/AccountSwitcher' }
}

# The remote output directory is a POSIX word for the same reason.
function ConvertTo-RemoteOutWord {
    param([string]$Path)
    if ($Path) {
        ConvertTo-BashLiteral "$Path/dist/release/$Tag"
    } else {
        '"$HOME"/AccountSwitcher/dist/release/' + (ConvertTo-BashLiteral $Tag)
    }
}

# Reject an argument that a downstream CLI or shell would read as an option.
function Assert-SafeArgument {
    param(
        [string]$Name,
        [string]$Value,
        [string]$Pattern = '^[A-Za-z0-9._-]+$'
    )
    if ($Value.StartsWith('-') -or $Value -notmatch $Pattern) {
        throw "Invalid ${Name} '$Value'; it must not start with '-' and must match ${Pattern}."
    }
    $Value
}

function Get-LinuxBuildCommand {
    param([string]$RepositoryWord, [string]$OutputWord)
    "cd $RepositoryWord && " +
    "bash scripts/release/build-release.sh --tag $(ConvertTo-BashLiteral $Tag) " +
    "--out-dir $OutputWord"
}

# Lowercase SHA-256 of one file.
#
# `Get-FileHash` is the normal path. A machine whose PSModulePath prefers a PowerShell 7
# utility module cannot resolve it from 5.1, so fall back to the same hash from .NET.
function Get-Sha256Hex {
    param([string]$Path)
    if (Get-Command Get-FileHash -ErrorAction SilentlyContinue) {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $stream = [IO.File]::OpenRead($Path)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $bytes = $sha.ComputeHash($stream)
            return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
        } finally { $sha.Dispose() }
    } finally { $stream.Dispose() }
}

$Version = Get-WorkspaceVersion
if ($DiagnoseMsiLink -and ($PrepareUpdates -or $Publish -or $SkipDesktop)) { throw 'MSI diagnostics are only for unsigned desktop test builds.' }
if (-not $Tag) { $Tag = 'v' + $Version }
if ($Publish -and -not $SkipDesktop) { $PrepareUpdates = $true }
if ($PrepareUpdates -and ($SkipDesktop -or $Tag -ne "v$Version")) { throw "A signed desktop release requires tag v$Version." }
$Tag = Assert-SafeArgument -Name 'tag' -Value $Tag
if ($WslDistro) { $null = Assert-SafeArgument -Name 'WSL distribution' -Value $WslDistro }
foreach ($LinuxHost in $SshLinuxHosts) {
    $null = Assert-SafeArgument -Name 'SSH host' -Value $LinuxHost -Pattern '^[A-Za-z0-9._:-]+$'
}
if (-not $OutDir) { $OutDir = Join-Path $RepoRoot (Join-Path 'dist\release' $Tag) }
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)

$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
$WindowsAsset = "acct-$Arch-pc-windows-msvc.zip"
$SumsPath = Join-Path $OutDir 'SHA256SUMS.txt'
# `~` is expanded by the remote shell for scp, so the display path works for both sides.
$RemoteRepoDisplay = if ($SshRepoPath) { $SshRepoPath } else { '~/AccountSwitcher' }
$RemoteOutDisplay = "$RemoteRepoDisplay/dist/release/$Tag"

if ($DryRun) {
    Write-Host "Release plan for $Tag (dry run: nothing is built, packaged or uploaded)"
    Write-Host "  out dir:  $OutDir"
    if ($Repo -or $env:ACCT_RELEASE_REPO) {
        Write-Host "  repo:     $(if ($Repo) { $Repo } else { $env:ACCT_RELEASE_REPO })"
    } else {
        Write-Host "  repo:     <set -Repo or ACCT_RELEASE_REPO when publishing>"
    }
    Write-Host '  steps:'
    Write-Host "    cargo build --release -p acct-cli --manifest-path $CargoManifest"
    Write-Host "    collect Windows CLI notices; Compress-Archive <acct.exe, acct-scheduled.exe and licenses> -DestinationPath $OutDir\$WindowsAsset"
    if ($WslDistro) {
        Write-Host "    wsl -d $WslDistro -- wslpath -a <repo> ; wsl -d $WslDistro -- bash -c <build-release.sh>"
    }
    foreach ($linuxHost in $SshLinuxHosts) {
        Write-Host "    ssh $linuxHost bash -lc <build-release.sh --out-dir $RemoteOutDisplay>"
        Write-Host "    scp Linux archives, metadata and Rust-Linux-LICENSE.html from $linuxHost"
    }
    if (-not $SkipDesktop -or $Publish) {
        Write-Host "    include Rust-Windows-LICENSE.html and the Linux runtime notice when applicable"
        Write-Host "    node scripts/release/collect-licenses.mjs --out-dir $OutDir <actual targets>"
        Write-Host "    include project license, dependency notices and manifest"
    }
    if (-not $SkipDesktop) {
        Write-Host "    verify acct $Version and Linux .tar.gz.info, bundle acct.exe, acct-scheduled.exe, licenses/ and offline/$Version"
        Write-Host "    cargo build --release --manifest-path $DesktopRoot/Cargo.toml; bundle-only packaging with pinned release tools"
        Write-Host "    copy *.msi / *-setup.exe from $DesktopBundleRoot to $OutDir"
        if ($PrepareUpdates) {
            Write-Host '    configure fixed HTTPS endpoint and public key. Sign both installers with sign-updates.mjs.'
        } else { Write-Host '    build a test installer without an updater' }
    }
    Write-Host "    Get-FileHash -Algorithm SHA256 <artifacts> > $SumsPath"
    if ($Publish) {
        $repository = Get-ReleaseRepository -Requested $Repo
        Write-Host "    gh release view $Tag --repo $repository"
        Write-Host "    abort if $Tag already exists"
        Write-Host "    gh release create $Tag <verified assets and checksums> --repo $repository --draft"
        Write-Host "    gh release edit $Tag --repo $repository --draft=false --latest=$((-not $SkipDesktop).ToString().ToLowerInvariant())"
    }
    return
}

if ($PrepareUpdates) {
    $SourceRepo = Get-ReleaseRepository -Requested $Repo
    $Endpoint = "https://github.com/$SourceRepo/releases/latest/download/latest.json"
    if ($env:TAURI_UPDATER_ENDPOINT -cne $Endpoint -or -not $env:TAURI_SIGNING_PUBLIC_KEY) {
        throw "Set a matching TAURI_UPDATER_ENDPOINT and TAURI_SIGNING_PUBLIC_KEY before building."
    }
    $PublicKey = $env:TAURI_SIGNING_PUBLIC_KEY.Trim()
    $Decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PublicKey))
    if ($Decoded -notmatch '(?m)^RW[A-Za-z0-9+/]{54}\r?$') { throw "Invalid Tauri public key" }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
# Private key material is only needed by the isolated signer after the build.
$PrivateKey = $env:TAURI_SIGNING_PRIVATE_KEY
$PrivatePassword = $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD
$env:TAURI_SIGNING_PRIVATE_KEY = $null
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $null
try {

# 1. The Windows CLI archive carries its own notices.
$RustSysroot = (& rustc --print sysroot | Out-String).Trim()
if ($LASTEXITCODE -or -not $RustSysroot) { throw 'Cannot locate the Windows Rust toolchain.' }
$RustNotice = Join-Path $RustSysroot 'share/doc/rust/COPYRIGHT-library.html'
if (-not (Test-Path -LiteralPath $RustNotice -PathType Leaf)) { throw 'Missing Windows Rust library copyright.' }
Invoke-Checked "cargo build --release -p acct-cli" {
    & cargo --config build.incremental=false build --locked --release -p acct-cli --manifest-path $CargoManifest --target-dir $CargoTargetDir
}
$AcctExe = Join-Path $CargoTargetDir 'release\acct.exe'
$ScheduledExe = Join-Path $CargoTargetDir 'release\acct-scheduled.exe'
if (-not (Test-Path -LiteralPath $AcctExe -PathType Leaf)) { throw "The build did not produce $AcctExe" }
if (-not (Test-Path -LiteralPath $ScheduledExe -PathType Leaf)) { throw "The build did not produce $ScheduledExe" }
$CliVersion = (& $AcctExe --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $CliVersion -ne "acct $Version") { throw "Unexpected CLI version at $AcctExe" }
$ScheduledVersion = (& $ScheduledExe --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $ScheduledVersion -ne "acct-scheduled $Version") { throw "Unexpected scheduler companion version at $ScheduledExe" }
$Staging = Join-Path ([IO.Path]::GetTempPath()) ('acct-release-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Staging | Out-Null
try {
    Copy-Item -LiteralPath $AcctExe -Destination (Join-Path $Staging 'acct.exe') -Force
    Copy-Item -LiteralPath $ScheduledExe -Destination (Join-Path $Staging 'acct-scheduled.exe') -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'LICENSE') -Destination $Staging
    Copy-Item -LiteralPath $RustNotice -Destination (Join-Path $Staging 'Rust-Windows-LICENSE.html')
    Invoke-Checked 'collect Windows CLI notices' {
        & node (Join-Path $PSScriptRoot 'collect-licenses.mjs') --out-dir $Staging --cli-only --target "$Arch-pc-windows-msvc"
    }
    $WindowsZip = Join-Path $OutDir $WindowsAsset
    $Payload = foreach ($Name in @('acct.exe', 'acct-scheduled.exe', 'LICENSE', 'THIRD-PARTY-NOTICES.txt', 'THIRD-PARTY-MANIFEST.json', 'Rust-Windows-LICENSE.html')) {
        Join-Path $Staging $Name
    }
    Compress-Archive -LiteralPath $Payload -DestinationPath $WindowsZip -Force
    Write-Host "packaged $WindowsZip"
} finally {
    Remove-Item -LiteralPath $Staging -Recurse -Force -ErrorAction SilentlyContinue
}

# 2. Linux archives from WSL, which writes straight into the Windows out dir.
if ($WslDistro) {
    # wsl.exe drops backslashes from forwarded arguments, so hand wslpath forward slashes.
    $WslRepo = (& wsl -d $WslDistro -- wslpath -a ($RepoRoot -replace '\\', '/') | Out-String).Trim()
    $WslOut = (& wsl -d $WslDistro -- wslpath -a ($OutDir -replace '\\', '/') | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $WslRepo -or -not $WslOut) {
        throw "Could not map the repository path into the WSL distribution '$WslDistro'."
    }
    $WslCommand = Get-LinuxBuildCommand `
        -RepositoryWord (ConvertTo-BashLiteral $WslRepo) `
        -OutputWord (ConvertTo-BashLiteral $WslOut)
    Invoke-Checked "wsl -d $WslDistro -- bash -c <build-release.sh>" {
        & wsl -d $WslDistro -- bash -c $WslCommand
    }
}

# 3. Linux archives from remote hosts that already hold a checkout.
foreach ($LinuxHost in $SshLinuxHosts) {
    $RemoteCommand = Get-LinuxBuildCommand `
        -RepositoryWord (ConvertTo-RemoteRepoWord $SshRepoPath) `
        -OutputWord (ConvertTo-RemoteOutWord $SshRepoPath)
    Invoke-Checked "ssh $LinuxHost bash -lc <build-release.sh>" {
        & ssh $LinuxHost "bash -lc $(ConvertTo-BashLiteral $RemoteCommand)"
    }
    Invoke-Checked "scp ${LinuxHost}:$RemoteOutDisplay/acct-*.tar.gz $OutDir" {
        & scp "${LinuxHost}:$RemoteOutDisplay/acct-*.tar.gz*" "${LinuxHost}:$RemoteOutDisplay/Rust-Linux-LICENSE.html" $OutDir
    }
}

# CLI-only runs include requested Linux archives too. Check the version and digest before uploading.
$LinuxArchives = @()
if (-not $SkipDesktop -or $WslDistro -or $SshLinuxHosts.Count) {
    $LinuxArchives = @(Get-ChildItem -LiteralPath $OutDir -File | Where-Object { $_.Name -match '^acct-(x86_64|aarch64)-unknown-linux-musl\.tar\.gz$' })
    if (-not $LinuxArchives.Count) { throw "No Linux musl archive was built in $OutDir." }
    foreach ($Archive in $LinuxArchives) {
        $Info = Get-Content -Raw -LiteralPath ($Archive.FullName + '.info')
        $Hash = Get-Sha256Hex -Path $Archive.FullName
        if ($Info.Trim() -ne "$Version $Hash") { throw "Wrong version or SHA-256 for $($Archive.Name)" }
        $Entries = @(& tar -tzf $Archive.FullName)
        $Expected = @('acct', 'LICENSE', 'THIRD-PARTY-NOTICES.txt', 'THIRD-PARTY-MANIFEST.json', 'Rust-Linux-LICENSE.html')
        if ($LASTEXITCODE -or ($Entries -join '|') -cne ($Expected -join '|')) {
            throw "Rebuild $($Archive.Name) with the license files included."
        }
    }
}

# Collect the combined notices before Tauri snapshots installer resources.
$NoticeFiles = @()
if (-not $SkipDesktop -or $Publish) {
    Copy-Item -LiteralPath $RustNotice -Destination (Join-Path $OutDir 'Rust-Windows-LICENSE.html') -Force
    $Notices = @('AccountSwitcher-LICENSE.txt', 'Rust-Windows-LICENSE.html', 'THIRD-PARTY-NOTICES.txt', 'THIRD-PARTY-MANIFEST.json')
    if ($LinuxArchives.Count) { $Notices += 'Rust-Linux-LICENSE.html' }
    $NoticeArgs = @('--out-dir', $OutDir, '--target', "$Arch-pc-windows-msvc")
    if ($SkipDesktop) { $NoticeArgs += '--cli-only' }
    foreach ($file in $LinuxArchives) {
        $NoticeArgs += @('--target', ($file.Name -replace '^acct-|\.tar\.gz$', ''))
    }
    Invoke-Checked 'collect third-party license notices for the bundled targets' {
        & node (Join-Path $PSScriptRoot 'collect-licenses.mjs') @NoticeArgs
    }
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'LICENSE') -Destination (Join-Path $OutDir 'AccountSwitcher-LICENSE.txt') -Force
    $NoticeFiles = @(foreach ($Name in $Notices) {
        $Notice = Get-Item -LiteralPath (Join-Path $OutDir $Name)
        if (-not $Notice.Length) { throw "Missing release notice $Name" }
        $Notice
    })
}

# 4. Include the same CLI build and verified archives in the desktop installers.
if (-not $SkipDesktop) {
    $BundleConfig = Join-Path $DesktopRoot 'installer/tauri.conf.json'
    $DesktopVersion = (Get-Content -Raw -LiteralPath $BundleConfig | ConvertFrom-Json).version
    $NativeManifest = Join-Path $DesktopRoot 'Cargo.toml'
    $NativeVersion = [regex]::Match((Get-Content -Raw -LiteralPath $NativeManifest), '(?m)^version\s*=\s*"([^"]+)"').Groups[1].Value
    if ($NativeVersion -ne $DesktopVersion) { throw 'Native Cargo and installer metadata versions differ.' }
    if ($DesktopVersion -ne $Version) { throw "Desktop $DesktopVersion does not match acct $Version" }
    if ($PrepareUpdates -and $LinuxArchives.Name -notcontains 'acct-aarch64-unknown-linux-musl.tar.gz') {
        throw "The release also needs the Linux aarch64 musl archive and its .info file."
    }
    if (-not ($LinuxArchives.Name -contains 'acct-x86_64-unknown-linux-musl.tar.gz')) {
        throw "Build the Linux x86_64 archive in $OutDir with build-release.sh first, or pass -WslDistro."
    }
    $Staging = Join-Path ([IO.Path]::GetTempPath()) ('acct-bundle-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $Staging | Out-Null
    $PreviousTargetDir = $env:CARGO_TARGET_DIR
    try {
        $Offline = "offline/$Version"
        $Resources = @{}
        $BundledCli = Join-Path $Staging 'acct.exe'
        Copy-Item -LiteralPath $AcctExe -Destination $BundledCli
        $Resources[$BundledCli] = 'acct.exe'
        $BundledScheduler = Join-Path $Staging 'acct-scheduled.exe'
        Copy-Item -LiteralPath $ScheduledExe -Destination $BundledScheduler
        $Resources[$BundledScheduler] = 'acct-scheduled.exe'
        foreach ($Notice in $NoticeFiles) {
            $FileName = if ($Notice.Name -eq 'AccountSwitcher-LICENSE.txt') { 'LICENSE' } else { $Notice.Name }
            $Resources[$Notice.FullName] = "licenses/$FileName"
        }
        $Archives = @((Get-Item -LiteralPath $WindowsZip)) + $LinuxArchives
        $ArchiveSums = foreach ($Archive in $Archives) {
            $Hash = Get-Sha256Hex -Path $Archive.FullName
            $Resources[$Archive.FullName] = "$Offline/$($Archive.Name)"
            "$Hash  $($Archive.Name)"
        }
        $OfflineSums = Join-Path $Staging 'SHA256SUMS.txt'
        [IO.File]::WriteAllLines($OfflineSums, [string[]]$ArchiveSums, [Text.UTF8Encoding]::new($false))
        $Resources[$OfflineSums] = "$Offline/SHA256SUMS.txt"
        # The pinned legacy installer generator only packages the native CPUI binary.
        $Tool = Join-Path $PSScriptRoot 'node_modules/@tauri-apps/cli/tauri.js'
        if (-not (Test-Path -LiteralPath $Tool -PathType Leaf)) { throw 'Run npm ci --prefix scripts/release first.' }
        $env:CARGO_TARGET_DIR = $DesktopTargetDir
        $PreviousEndpoint = $env:TAURI_UPDATER_ENDPOINT
        $PreviousPublicKey = $env:TAURI_SIGNING_PUBLIC_KEY
        try {
            if (-not $PrepareUpdates) {
                $env:TAURI_UPDATER_ENDPOINT = $null
                $env:TAURI_SIGNING_PUBLIC_KEY = $null
            }
            Invoke-Checked 'build native desktop' { & cargo build --locked --release --manifest-path $NativeManifest }
        } finally {
            $env:TAURI_UPDATER_ENDPOINT = $PreviousEndpoint
            $env:TAURI_SIGNING_PUBLIC_KEY = $PreviousPublicKey
        }
        $NativeExe = Join-Path $DesktopTargetDir 'release/account-switcher-desktop.exe'
        if (-not (Test-Path -LiteralPath $NativeExe -PathType Leaf)) { throw 'Native desktop executable missing.' }
        $PackRoot = Join-Path $Staging 'package'
        $PackProject = Join-Path $PackRoot 'src-tauri'
        New-Item -ItemType Directory -Force (Join-Path $PackProject 'src') | Out-Null
        Copy-Item -LiteralPath (Join-Path $DesktopRoot 'icons') -Destination $PackProject -Recurse
        $ManifestText = "[package]`nname = `"account-switcher-desktop`"`nversion = `"$Version`"`nedition = `"2021`"`nlicense = `"MIT`"`n[workspace]`n"
        [IO.File]::WriteAllText((Join-Path $PackProject 'Cargo.toml'), $ManifestText, [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $PackProject 'src/main.rs'), 'fn main() { panic!("Packaging-only metadata project: never build"); }', [Text.UTF8Encoding]::new($false))
        $PackTarget = Join-Path $Staging 'package-target'
        $PackRelease = Join-Path $PackTarget 'release'
        New-Item -ItemType Directory -Force $PackRelease | Out-Null
        $PackExe = Join-Path $PackRelease 'account-switcher-desktop.exe'
        Copy-Item -LiteralPath $NativeExe -Destination $PackExe
        $NativeHash = Get-Sha256Hex -Path $NativeExe
        $env:CARGO_TARGET_DIR = $PackTarget
        $Installers = @()
        $Marker = Join-Path $Staging 'install-kind.txt'
        $Resources[$Marker] = 'install-kind.txt'
        foreach ($Kind in @('nsis', 'msi')) {
            [IO.File]::WriteAllText($Marker, $Kind, [Text.UTF8Encoding]::new($false))
            $Overlay = Get-Content -Raw -LiteralPath $BundleConfig | ConvertFrom-Json
            $Overlay.bundle | Add-Member -MemberType NoteProperty -Name resources -Value $Resources
            $Overlay.bundle.targets = @($Kind)
            [IO.File]::WriteAllText((Join-Path $PackProject 'tauri.conf.json'), ($Overlay | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
            Push-Location $PackRoot
            try {
                Invoke-Checked "package native desktop ($Kind)" {
                    & node $Tool bundle --bundles $Kind --ci --no-sign --no-binary-patching
                }
            } catch {
                $OriginalFailure = $_
                if ($DiagnoseMsiLink -and $Kind -eq 'msi' -and $Arch -eq 'x86_64') {
                    try {
                        & (Join-Path $PSScriptRoot 'diagnose-msi-link.ps1') -StagingRoot $Staging -Version $Version
                    } catch {
                        $Reason = $_.Exception.Message
                        if ($Reason -cnotmatch '^MSI_DIAGNOSTIC:[A-Z_]+$') { $Reason = 'MSI_DIAGNOSTIC:UNCLASSIFIED' }
                        Write-Host "MSI_DIAGNOSTIC_INCONCLUSIVE reason=$Reason; original failure preserved"
                    }
                }
                throw $OriginalFailure
            } finally { Pop-Location }
            if ((Get-Sha256Hex -Path $PackExe) -cne $NativeHash) { throw 'The packaging-only bundler altered the native executable.' }
            $Output = Join-Path $PackRelease "bundle/$Kind"
            $ArchName = if ($Arch -eq 'aarch64') { 'arm64' } else { 'x64' }
            $Name = if ($Kind -eq 'nsis') { "AccountSwitcher_$($Version)_$($ArchName)-setup.exe" } else { "AccountSwitcher_$($Version)_$($ArchName)_zh-CN.msi" }
            $Installer = Get-Item -LiteralPath (Join-Path $Output $Name) -ErrorAction Stop
            if (-not $Installer.Length) { throw "Empty installer: $Name" }
            $Destination = Join-Path $OutDir $Name
            Copy-Item -LiteralPath $Installer.FullName -Destination $Destination -Force
            $Installers += Get-Item -LiteralPath $Destination
            Write-Host "copied $Name"
        }
        if ($PrepareUpdates) {
            $Metadata = @{ version = $Version; arch = $Arch; pubkey = $PublicKey; endpoint = $Endpoint }
            [IO.File]::WriteAllText((Join-Path $OutDir 'update-config.json'), ($Metadata | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
        }
    } finally {
        $env:CARGO_TARGET_DIR = $PreviousTargetDir
        $TempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar)
        $ResolvedStaging = (Resolve-Path -LiteralPath $Staging -ErrorAction Stop).Path
        if ([IO.Path]::GetDirectoryName($ResolvedStaging) -ieq $TempRoot -and [IO.Path]::GetFileName($ResolvedStaging) -match '^acct-bundle-[0-9a-f]{32}$') {
            Remove-Item -LiteralPath $ResolvedStaging -Recurse -Force -ErrorAction SilentlyContinue
        } else { throw 'Refusing to remove an unexpected staging directory.' }
    }
}

# 5. Only include products of this build. Other files in a shared output directory stay private.
$Artifacts = @((Get-Item -LiteralPath $WindowsZip)) + $LinuxArchives + $NoticeFiles
if (-not $SkipDesktop) {
    $Artifacts += foreach ($installer in $Installers) { Get-Item -LiteralPath (Join-Path $OutDir $installer.Name) }
}
$Lines = foreach ($file in ($Artifacts | Sort-Object Name)) {
    "$(Get-Sha256Hex -Path $file.FullName)  $($file.Name)"
}
[IO.File]::WriteAllText($SumsPath, (($Lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
Write-Host "wrote $SumsPath"

# 6. A failed upload leaves a draft. Never overwrite an existing release.
if ($Publish) {
    $Repository = Get-ReleaseRepository -Requested $Repo
    if (-not $SkipDesktop) {
        try {
            $env:TAURI_SIGNING_PRIVATE_KEY = $PrivateKey
            $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $PrivatePassword
            Invoke-Checked 'sign and verify NSIS and MSI update signatures' {
                & node (Join-Path $PSScriptRoot 'sign-updates.mjs') $OutDir $Repository
            }
        } finally {
            $env:TAURI_SIGNING_PRIVATE_KEY = $null
            $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $null
        }
        $Artifacts += foreach ($installer in $Installers) { Get-Item -LiteralPath (Join-Path $OutDir ($installer.Name + '.sig')) }
        $Artifacts += Get-Item -LiteralPath (Join-Path $OutDir 'latest.json')
    }
    & gh release view $Tag --repo $Repository *> $null
    if ($LASTEXITCODE -eq 0) { throw "Release $Tag already exists. Its files have not been changed." }
    $Upload = @($Artifacts.FullName) + $SumsPath
    Invoke-Checked "gh release create $Tag --draft --repo $Repository" {
        & gh release create $Tag @Upload --repo $Repository --draft --title $Tag --notes "acct $Tag"
    }
    $Latest = '--latest=' + (-not $SkipDesktop).ToString().ToLowerInvariant()
    Invoke-Checked "gh release edit $Tag --draft=false --repo $Repository" {
        & gh release edit $Tag --repo $Repository --draft=false $Latest
    }
    Write-Host "published $Tag to $Repository"
}

Write-Host ''
Write-Host "Release $Tag"
foreach ($file in $Artifacts) { Write-Host "  $($file.FullName)" }
Write-Host "  $SumsPath"
} finally {
    $env:TAURI_SIGNING_PRIVATE_KEY = $PrivateKey
    $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $PrivatePassword
    $PrivateKey = $null
    $PrivatePassword = $null
}
