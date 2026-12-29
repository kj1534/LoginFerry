<#
.SYNOPSIS
Build Windows and Linux LoginFerry release artifacts for separate signing and publication.

.DESCRIPTION
Produces, in -OutDir:
  acct-<arch>-pc-windows-msvc.zip     the `acct.exe` CLI
  LoginFerry_<version>_x64-setup.exe   native CPUI desktop installer (unless -SkipDesktop)
  acct-<arch>-unknown-linux-musl.tar.gz
                                      Linux archives, built inside WSL and/or over SSH
  SHA256SUMS.txt                      lowercase SHA-256 of every artifact above

Use -PrepareUpdates with the fixed LOGIN_FERRY_UPDATE_ENDPOINT and
LOGIN_FERRY_UPDATE_PUBLIC_KEY (raw standard Minisign two-line public key text).
This script never signs or uploads. A separate trusted signer and publication
step verifies the finished products. -DryRun builds and changes nothing.
.EXAMPLE
scripts/release/build-release.ps1 -DryRun

.EXAMPLE
scripts/release/build-release.ps1 -PrepareUpdates -OutDir dist/artifacts -Repo kj1534/LoginFerry
#>
[CmdletBinding()]
param(
    [string]$Tag,
    [string]$OutDir,
    [string]$Repo,
    [string]$WslDistro,
    [string[]]$SshLinuxHosts = @(),
    [string]$SshRepoPath,
    [string]$NsisArchive,
    [switch]$SkipDesktop,
    [switch]$PrepareUpdates,
    [Alias('dry-run')]
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
# Packaging must not inherit signer-only credentials. Sign separately after the build.
if ((Test-Path Env:LOGIN_FERRY_UPDATE_SECRET_KEY_FILE) -or (Test-Path Env:LOGIN_FERRY_UPDATE_SECRET_KEY_PASSWORD)) {
    throw 'Remove signing credentials from the build process before packaging. Use the separately built signer afterward.'
}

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

function Remove-PrivateBuildStage {
    param([string]$Path)
    $TempRoot = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath()) -ErrorAction Stop).ProviderPath.TrimEnd([IO.Path]::DirectorySeparatorChar)
    $Resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    $item = Get-Item -LiteralPath $Resolved -Force
    if ([IO.Path]::GetDirectoryName($Resolved) -ine $TempRoot -or
        [IO.Path]::GetFileName($Resolved) -cnotmatch '^(acct-release|loginferry-bundle)-[0-9a-f]{32}$' -or
        -not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing to remove an unexpected staging directory.'
    }
    Remove-Item -LiteralPath $Resolved -Recurse -Force -ErrorAction SilentlyContinue
}

function Get-WorkspaceVersion {
    $match = Select-String -LiteralPath $CargoManifest -Pattern '^version = "([^"]+)"' | Select-Object -First 1
    if (-not $match) { throw "Could not read the workspace version from $CargoManifest" }
    $match.Matches[0].Groups[1].Value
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

function Assert-InstallerPayload {
    param([string]$Installer, [string]$Payload, [string]$Extract)
    $SevenZip = (Get-Command 7z.exe -ErrorAction SilentlyContinue).Source
    if (-not $SevenZip) { $SevenZip = Join-Path $env:ProgramFiles '7-Zip\7z.exe' }
    if (-not (Test-Path -LiteralPath $SevenZip -PathType Leaf)) { throw '7-Zip is required to verify the generated installer payload.' }
    Invoke-Checked 'extract and verify generated NSIS installer' {
        & $SevenZip x -y "-o$Extract" $Installer | Out-Null
    }
    $ExtractedTop = @(Get-ChildItem -LiteralPath $Extract -Force)
    if ($ExtractedTop.Count -ne 2 -or
        ($ExtractedTop.Name -notcontains 'app.next') -or
        ($ExtractedTop.Name -notcontains '$PLUGINSDIR')) { throw 'Unexpected installer top-level entries.' }
    $PluginFiles = @(Get-ChildItem -LiteralPath (Join-Path $Extract '$PLUGINSDIR') -Recurse -File -Force)
    if ($PluginFiles.Count -ne 1 -or $PluginFiles[0].Name -cne 'System.dll') { throw 'Unexpected installer plugin entries.' }
    $ActualRoot = Join-Path $Extract 'app.next'
    $Expected = @(Get-ChildItem -LiteralPath $Payload -Recurse -File -Force)
    $Actual = @(Get-ChildItem -LiteralPath $ActualRoot -Recurse -File -Force)
    if ($Actual.Count -ne ($Expected.Count + 1) -or -not (Test-Path -LiteralPath (Join-Path $ActualRoot 'uninstall.exe') -PathType Leaf)) {
        throw 'Unexpected installer payload entries.'
    }
    foreach ($File in $Expected) {
        $Relative = [IO.Path]::GetRelativePath($Payload, $File.FullName)
        $Extracted = Join-Path $ActualRoot $Relative
        if (-not (Test-Path -LiteralPath $Extracted -PathType Leaf) -or
            (Get-Sha256Hex -Path $Extracted) -cne (Get-Sha256Hex -Path $File.FullName)) {
            throw "Installer payload mismatch: $Relative"
        }
    }
    Write-Host "Verified all $($Expected.Count) payload files byte-for-byte plus generated uninstaller."
}
$Version = Get-WorkspaceVersion
if (-not $Tag) { $Tag = 'v' + $Version }
if ($PrepareUpdates -and ($SkipDesktop -or $Tag -ne "v$Version")) { throw "An updater-enabled desktop build requires tag v$Version." }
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
    if (-not $SkipDesktop) {
        Write-Host "    include Rust-Windows-LICENSE.html and the Linux runtime notice when applicable"
        Write-Host "    node scripts/release/collect-licenses.mjs --out-dir $OutDir <actual targets>"
        Write-Host "    include project license, dependency notices and manifest"
    }
    if (-not $SkipDesktop) {
        Write-Host "    verify acct $Version and Linux .tar.gz.info, bundle acct.exe, acct-scheduled.exe, licenses/ and offline/$Version"
        Write-Host "    cargo build --release --manifest-path $DesktopRoot/Cargo.toml"
        Write-Host '    download and SHA-256 verify pinned official NSIS 3.13; package LoginFerry_<version>_x64-setup.exe'
        if ($PrepareUpdates) {
            Write-Host '    embed fixed HTTPS endpoint and raw public key; emit update-config.json for separate signing'
        } else { Write-Host '    build a test installer without an updater' }
    }
    Write-Host "    Get-FileHash -Algorithm SHA256 <artifacts> > $SumsPath"
    return
}
if (-not $SkipDesktop -and $Arch -ne 'x86_64') { throw 'The direct Windows installer currently supports x64 only.' }
if ($Version -cnotmatch '^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$' -or
    @($Version.Split('.') | Where-Object { [int]$_ -gt 65535 }).Count) { throw 'Expected a stable three-component release version.' }
if ($Repo -and $Repo -cne 'kj1534/LoginFerry') { throw 'The desktop update origin is fixed to kj1534/LoginFerry.' }
if ($PrepareUpdates) {
    $Endpoint = 'https://github.com/kj1534/LoginFerry/releases/latest/download/loginferry-update.json'
    if ($env:LOGIN_FERRY_UPDATE_ENDPOINT -cne $Endpoint -or -not $env:LOGIN_FERRY_UPDATE_PUBLIC_KEY) {
        throw 'Set the fixed LOGIN_FERRY_UPDATE_ENDPOINT and LOGIN_FERRY_UPDATE_PUBLIC_KEY before building.'
    }
    $PublicKey = $env:LOGIN_FERRY_UPDATE_PUBLIC_KEY.Trim()
    $KeyLines = @($PublicKey -split '\r?\n')
    if ($KeyLines.Count -ne 2 -or $KeyLines[0] -cnotmatch '^untrusted comment: ' -or $KeyLines[1] -cnotmatch '^RW[A-Za-z0-9+/]{54}$') { throw 'Invalid Minisign public key.' }
    $Decoded = [Convert]::FromBase64String($KeyLines[1])
    if ($Decoded.Length -ne 42 -or $Decoded[0] -ne 69 -or $Decoded[1] -ne 100) { throw 'Invalid Minisign public key.' }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
# Do not mix a previous signed release with this unsigned build's output.
foreach ($Name in @('loginferry-update.json', "LoginFerry_$($Version)_x64-setup.exe.sig", 'update-config.json')) {
    if (Test-Path -LiteralPath (Join-Path $OutDir $Name)) { throw "Use a clean release output directory: $Name already exists." }
}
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
    Remove-PrivateBuildStage $Staging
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

# Collect combined notices before packaging installer resources.
$NoticeFiles = @()
if (-not $SkipDesktop) {
    Copy-Item -LiteralPath $RustNotice -Destination (Join-Path $OutDir 'Rust-Windows-LICENSE.html') -Force
    $Notices = @('LoginFerry-LICENSE.txt', 'Rust-Windows-LICENSE.html', 'THIRD-PARTY-NOTICES.txt', 'THIRD-PARTY-MANIFEST.json')
    if ($LinuxArchives.Count) { $Notices += 'Rust-Linux-LICENSE.html' }
    $NoticeArgs = @('--out-dir', $OutDir, '--target', "$Arch-pc-windows-msvc")
    if ($SkipDesktop) { $NoticeArgs += '--cli-only' }
    foreach ($file in $LinuxArchives) {
        $NoticeArgs += @('--target', ($file.Name -replace '^acct-|\.tar\.gz$', ''))
    }
    Invoke-Checked 'collect third-party license notices for the bundled targets' {
        & node (Join-Path $PSScriptRoot 'collect-licenses.mjs') @NoticeArgs
    }
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'LICENSE') -Destination (Join-Path $OutDir 'LoginFerry-LICENSE.txt') -Force
    $NoticeFiles = @(foreach ($Name in $Notices) {
        $Notice = Get-Item -LiteralPath (Join-Path $OutDir $Name)
        if (-not $Notice.Length) { throw "Missing release notice $Name" }
        $Notice
    })
}

# 4. Package the exact native desktop, CLI, companion, verified offline archives, and notices.
if (-not $SkipDesktop) {
    $NativeManifest = Join-Path $DesktopRoot 'Cargo.toml'
    $NativeVersion = [regex]::Match((Get-Content -Raw -LiteralPath $NativeManifest), '(?m)^version\s*=\s*"([^"]+)"').Groups[1].Value
    if ($NativeVersion -cne $Version) { throw "Native desktop and CLI versions differ." }
    foreach ($Target in @('x86_64','aarch64')) {
        if ($LinuxArchives.Name -notcontains "acct-$Target-unknown-linux-musl.tar.gz") { throw "Missing verified offline Linux $Target archive." }
    }
    $Staging = Join-Path ([IO.Path]::GetTempPath()) ('loginferry-bundle-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $Staging | Out-Null
    $PreviousTargetDir = $env:CARGO_TARGET_DIR
    $PreviousEndpoint = $env:LOGIN_FERRY_UPDATE_ENDPOINT
    $PreviousPublicKey = $env:LOGIN_FERRY_UPDATE_PUBLIC_KEY
    try {
        $PayloadDir = Join-Path $Staging 'payload'
        $LicenseDir = Join-Path $PayloadDir 'licenses'
        $OfflineDir = Join-Path $PayloadDir "offline/$Version"
        New-Item -ItemType Directory -Force -Path $LicenseDir, $OfflineDir | Out-Null
        Copy-Item -LiteralPath $AcctExe -Destination (Join-Path $PayloadDir 'acct.exe')
        Copy-Item -LiteralPath $ScheduledExe -Destination (Join-Path $PayloadDir 'acct-scheduled.exe')
        foreach ($Notice in $NoticeFiles) {
            $FileName = if ($Notice.Name -eq 'LoginFerry-LICENSE.txt') { 'LICENSE' } else { $Notice.Name }
            Copy-Item -LiteralPath $Notice.FullName -Destination (Join-Path $LicenseDir $FileName)
        }
        $Archives = @((Get-Item -LiteralPath $WindowsZip)) + $LinuxArchives
        $ArchiveSums = foreach ($Archive in $Archives) {
            Copy-Item -LiteralPath $Archive.FullName -Destination (Join-Path $OfflineDir $Archive.Name)
            "$(Get-Sha256Hex -Path $Archive.FullName)  $($Archive.Name)"
        }
        [IO.File]::WriteAllLines((Join-Path $OfflineDir 'SHA256SUMS.txt'), [string[]]$ArchiveSums, [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $PayloadDir 'install-kind.txt'), 'loginferry-nsis-v1', [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $PayloadDir 'version.txt'), $Version, [Text.UTF8Encoding]::new($false))
        if ($PrepareUpdates) {
            $env:LOGIN_FERRY_UPDATE_ENDPOINT = $Endpoint
            $env:LOGIN_FERRY_UPDATE_PUBLIC_KEY = $PublicKey
            $Metadata = [ordered]@{ schema_version = 1; version = $Version; endpoint = $Endpoint; public_key = $PublicKey }
            [IO.File]::WriteAllText((Join-Path $PayloadDir 'update-config.json'), ($Metadata | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
        } else {
            $env:LOGIN_FERRY_UPDATE_ENDPOINT = $null
            $env:LOGIN_FERRY_UPDATE_PUBLIC_KEY = $null
        }
        $env:CARGO_TARGET_DIR = $DesktopTargetDir
        Invoke-Checked 'build native desktop' { & cargo build --locked --release --manifest-path $NativeManifest }
        $NativeExe = Join-Path $DesktopTargetDir 'release/account-switcher-desktop.exe'
        if (-not (Test-Path -LiteralPath $NativeExe -PathType Leaf)) { throw 'Native desktop executable missing.' }
        Copy-Item -LiteralPath $NativeExe -Destination (Join-Path $PayloadDir 'account-switcher-desktop.exe')
        $NativeHash = Get-Sha256Hex -Path $NativeExe

        $Nsis = & (Join-Path $PSScriptRoot 'get-nsis.ps1') -ToolRoot (Join-Path $Staging 'tool') -Archive $NsisArchive
        $Name = "LoginFerry_$($Version)_x64-setup.exe"
        $Package = Join-Path $Staging $Name
        $NsisFile = Join-Path $PSScriptRoot 'loginferry.nsi'
        $Icon = Join-Path $DesktopRoot 'icons/icon.ico'
        Invoke-Checked 'package native desktop using direct NSIS' {
            & $Nsis /V3 /WX "/DVERSION=$Version" "/DPAYLOAD=$PayloadDir" "/DOUTFILE=$Package" "/DAPPICON=$Icon" $NsisFile
        }
        Assert-InstallerPayload -Installer $Package -Payload $PayloadDir -Extract (Join-Path $Staging 'extracted')
        if ((Get-Sha256Hex -Path (Join-Path $PayloadDir 'account-switcher-desktop.exe')) -cne $NativeHash) { throw 'Packaging altered the native executable.' }
        $Installer = Get-Item -LiteralPath $Package
        if (-not $Installer.Length) { throw 'Empty installer.' }
        $Destination = Join-Path $OutDir $Name
        Copy-Item -LiteralPath $Installer.FullName -Destination $Destination -Force
        $Installers = @(Get-Item -LiteralPath $Destination)
        if ($PrepareUpdates) { Copy-Item -LiteralPath (Join-Path $PayloadDir 'update-config.json') -Destination $OutDir }
        Write-Host "packaged $Name"
    } finally {
        $env:CARGO_TARGET_DIR = $PreviousTargetDir
        $env:LOGIN_FERRY_UPDATE_ENDPOINT = $PreviousEndpoint
        $env:LOGIN_FERRY_UPDATE_PUBLIC_KEY = $PreviousPublicKey
        Remove-PrivateBuildStage $Staging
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

Write-Host ''
Write-Host "Release $Tag"
foreach ($file in $Artifacts) { Write-Host "  $($file.FullName)" }
Write-Host "  $SumsPath"
