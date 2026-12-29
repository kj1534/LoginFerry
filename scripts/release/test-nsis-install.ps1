[CmdletBinding()]
param([Parameter(Mandatory)][string]$NsisArchive, [switch]$AllowLocalFixture)
$ErrorActionPreference = 'Stop'
$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if (-not $AllowLocalFixture -and $Identity.Name -ine "$env:COMPUTERNAME\forgejo-runner") {
        throw 'Fixture requires the dedicated local forgejo-runner account or explicit -AllowLocalFixture.'
    }
} finally { $Identity.Dispose() }
$Temp = if (-not $AllowLocalFixture -and $env:RUNNER_TEMP) { [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\') } else { [IO.Path]::GetTempPath().TrimEnd('\') }
if (-not (Test-Path -LiteralPath $Temp -PathType Container)) { throw 'Fixture temp folder does not exist.' }
$Id = [guid]::NewGuid().ToString('N')
$Root = Join-Path $Temp "LoginFerry.InstallFixture.$Id"
$Install = Join-Path $Root 'install'
$RegName = "Software\LoginFerry.InstallFixture.$Id"
$Reg = "HKCU:\$RegName"
if (Test-Path -LiteralPath $Root) { throw 'Fixture root already exists.' }
if (Test-Path -LiteralPath $Reg) { throw 'Fixture key already exists.' }
New-Item -ItemType Directory -Path $Root | Out-Null
[IO.File]::WriteAllText((Join-Path $Root 'outside-sentinel.txt'), $Id)
try {
    $Tool = & (Join-Path $PSScriptRoot 'get-nsis.ps1') -ToolRoot (Join-Path $Root 'tool') -Archive $NsisArchive
    $Icon = Join-Path $PSScriptRoot '../../apps/desktop-native/icons/icon.ico'
    $Script = Join-Path $PSScriptRoot 'loginferry.nsi'

    function New-FixturePackage {
        param([string]$Version, [string]$Name, [switch]$FailActivation)
        $Payload = Join-Path $Root "payload-$Name"
        $License = Join-Path $Payload 'licenses'
        $Offline = Join-Path $Payload "offline/$Version"
        New-Item -ItemType Directory -Force -Path $License, $Offline | Out-Null
        # Synthetic executables, no authentic app, account, process, or credential data.
        # The stub System32 ping copy only sends loopback requests in the active process test.
        foreach ($Exe in @('account-switcher-desktop.exe','acct.exe','acct-scheduled.exe')) {
            Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32/ping.exe') -Destination (Join-Path $Payload $Exe)
        }
        foreach ($File in @('LICENSE','THIRD-PARTY-NOTICES.txt','THIRD-PARTY-MANIFEST.json','Rust-Windows-LICENSE.html','Rust-Linux-LICENSE.html')) {
            [IO.File]::WriteAllText((Join-Path $License $File), "synthetic $Version $File")
        }
        foreach ($File in @('acct-x86_64-pc-windows-msvc.zip','acct-x86_64-unknown-linux-musl.tar.gz','acct-aarch64-unknown-linux-musl.tar.gz','SHA256SUMS.txt')) {
            [IO.File]::WriteAllText((Join-Path $Offline $File), "synthetic $Version $File")
        }
        [IO.File]::WriteAllText((Join-Path $Payload 'install-kind.txt'), 'loginferry-nsis-v1')
        [IO.File]::WriteAllText((Join-Path $Payload 'version.txt'), $Version)
        if ($Version -eq '0.2.0') {
            # Verify optional config is installed as ordinary bytes, never parsed or used.
            [IO.File]::WriteAllText((Join-Path $Payload 'update-config.json'), '{"synthetic":true}')
        }
        $Output = Join-Path $Root "setup-$Name.exe"
        $Args = @('/V2', '/WX', "/DVERSION=$Version", "/DPAYLOAD=$Payload", "/DOUTFILE=$Output", "/DAPPICON=$Icon", "/DLF_FIXTURE_ROOT=$Install", "/DLF_FIXTURE_KEY=$RegName")
        if ($FailActivation) { $Args += '/DLF_FIXTURE_FAIL_ACTIVATE' }
        & $Tool @Args $Script | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Fixture compile failed: $Name" }
        [pscustomobject]@{ Setup = $Output; Payload = $Payload; Version = $Version }
    }

    function Run-Fixture {
        param([string]$File, [string[]]$Flags = @('/S'), [int]$Expected)
        # Every executed installer was compiled with the fixed fixture root and key.
        if (-not $File.StartsWith($Root + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Not a fixture executable.' }
        $Process = Start-Process -FilePath $File -ArgumentList $Flags -WindowStyle Hidden -PassThru -Wait
        if ($Process.ExitCode -ne $Expected) { throw "Fixture exit $($Process.ExitCode), expected $Expected." }
    }

    function Assert-AppPayload {
        param($Package, [string]$App)
        $Files = @(Get-ChildItem -LiteralPath $Package.Payload -Recurse -File -Force)
        $Actual = @(Get-ChildItem -LiteralPath $App -Recurse -File -Force)
        if ($Actual.Count -ne $Files.Count + 1 -or -not (Test-Path -LiteralPath (Join-Path $App 'uninstall.exe') -PathType Leaf)) { throw 'Wrong installed file count.' }
        foreach ($File in $Files) {
            $Name = [IO.Path]::GetRelativePath($Package.Payload, $File.FullName)
            $Path = Join-Path $App $Name
            if ((Get-FileHash -LiteralPath $Path).Hash -ne (Get-FileHash -LiteralPath $File.FullName).Hash) { throw "Wrong installed bytes: $Name" }
        }
    }
    function Assert-Installed {
        param($Package)
        $App = Join-Path $Install 'app'
        Assert-AppPayload $Package $App
        foreach ($Name in @('app.next','app.previous')) {
            if (Test-Path -LiteralPath (Join-Path $Install $Name)) { throw "Unexpected residue $Name" }
        }
        $Receipt = Get-ItemProperty -LiteralPath $Reg
        if ($Receipt.InstallLocation -cne $Install -or $Receipt.DisplayVersion -cne $Package.Version -or
            $Receipt.UninstallString -cne ('"' + (Join-Path $App 'uninstall.exe') + '"')) { throw 'Wrong fixture registry metadata.' }
        $Shell = New-Object -ComObject WScript.Shell
        try {
            $Link = $Shell.CreateShortcut((Join-Path $Install 'LoginFerry.lnk'))
            if ($Link.TargetPath -ine (Join-Path $App 'account-switcher-desktop.exe')) { throw 'Wrong stable shortcut target.' }
        } finally {
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($Shell)
        }
    }

    $A = New-FixturePackage -Version 0.1.0 -Name A
    $B = New-FixturePackage -Version 0.2.0 -Name B
    $Fail = New-FixturePackage -Version 0.2.0 -Name Fail -FailActivation

    Run-Fixture -File $B.Setup -Flags @('/S','/LFUPDATE') -Expected 1
    if ((Test-Path -LiteralPath $Reg) -or (Test-Path -LiteralPath (Join-Path $Install 'app'))) { throw 'Update unexpectedly performed a fresh install.' }
    Write-Host 'PASS update requires existing installation'

    Run-Fixture -File $A.Setup -Flags @('/S', "/D=$Root\wrong-install") -Expected 0
    Assert-Installed $A
    if (Test-Path -LiteralPath (Join-Path $Root 'wrong-install')) { throw 'Runtime /D unexpectedly changed fixture root.' }
    Write-Host 'PASS initial install, exact payload, fixture registry, fixed path and stable link'

    Run-Fixture -File $A.Setup -Expected 1
    Assert-Installed $A
    Write-Host 'PASS same-version refusal'

    $Lock = [IO.File]::Open((Join-Path $Install 'installer.lock'), 'Open','ReadWrite','None')
    try {
        Run-Fixture -File $B.Setup -Flags @('/S','/LFUPDATE') -Expected 1
    } finally { $Lock.Dispose() }
    Assert-Installed $A
    Write-Host 'PASS concurrent installer refused'

    $Active = Start-Process -FilePath (Join-Path $Install 'app/account-switcher-desktop.exe') -ArgumentList @('-n','45','127.0.0.1') -WindowStyle Hidden -PassThru
    try {
        Start-Sleep -Milliseconds 250
        if ($Active.HasExited) { throw 'Synthetic active process exited early.' }
        $Timer = [Diagnostics.Stopwatch]::StartNew()
        Run-Fixture -File $B.Setup -Flags @('/S','/LFUPDATE') -Expected 1
        $Timer.Stop()
        if ($Timer.Elapsed.TotalSeconds -lt 25 -or $Timer.Elapsed.TotalSeconds -gt 45) { throw 'Active process wait was not bounded as expected.' }
        if ($Active.HasExited) { throw 'Installer terminated the synthetic process.' }
        Assert-Installed $A
        Write-Host "PASS active synthetic executable blocked update ($([int]$Timer.Elapsed.TotalSeconds)s), prior payload intact"
    } finally {
        # Do not terminate even a synthetic process; it exits naturally.
        $null = $Active.WaitForExit(25000)
        $Active.Dispose()
    }

    $LockedArchive = Join-Path $Install 'app/offline/0.1.0/acct-x86_64-unknown-linux-musl.tar.gz'
    # A common shared read handle allows reads but not deletion.
    $Lock = [IO.File]::Open($LockedArchive, 'Open','Read','Read')
    try {
        Run-Fixture -File $B.Setup -Flags @('/S','/LFUPDATE') -Expected 1
    } finally { $Lock.Dispose() }
    Assert-Installed $A
    Write-Host 'PASS offline archive lock refuses update before displacement, no payload deleted'

    Run-Fixture -File $Fail.Setup -Flags @('/S','/LFUPDATE') -Expected 1
    Assert-Installed $A
    Write-Host 'PASS activation failure restored complete old payload and metadata'

    # Model a power interruption after displacement, before the new app was activated.
    [IO.Directory]::Move((Join-Path $Install 'app'), (Join-Path $Install 'app.previous'))
    Run-Fixture -File $A.Setup -Expected 1
    Assert-Installed $A
    Write-Host 'PASS interrupted displacement restores prior payload'

    $PreviousComplete = Join-Path $Root 'old-complete'
    Copy-Item -LiteralPath (Join-Path $Install 'app') -Destination $PreviousComplete -Recurse
    Run-Fixture -File $B.Setup -Flags @('/S','/LFUPDATE') -Expected 0
    Assert-Installed $B
    Write-Host 'PASS update activated exact new payload, stable path and clean metadata'

    # Model interruption after successful activation but before old cleanup.
    $OldBackup = Join-Path $Install 'app.previous'
    Copy-Item -LiteralPath $PreviousComplete -Destination $OldBackup -Recurse
    $OldUninstallHash = (Get-FileHash -LiteralPath (Join-Path $OldBackup 'uninstall.exe')).Hash
    $Lock = [IO.File]::Open((Join-Path $OldBackup 'licenses/THIRD-PARTY-NOTICES.txt'), 'Open','Read','Read')
    try {
        Run-Fixture -File $B.Setup -Expected 1
    } finally { $Lock.Dispose() }
    Assert-AppPayload $A $OldBackup
    Assert-AppPayload $B (Join-Path $Install 'app')
    if ((Get-FileHash -LiteralPath (Join-Path $OldBackup 'uninstall.exe')).Hash -cne $OldUninstallHash) { throw 'Partial previous cleanup deleted or changed the uninstaller.' }
    if ((Get-ItemPropertyValue -LiteralPath $Reg -Name DisplayVersion) -cne $B.Version) { throw 'Current registration changed on blocked cleanup.' }
    Write-Host 'PASS locked prior notice prevents all previous backup deletion'
    Run-Fixture -File $B.Setup -Expected 1
    Assert-Installed $B
    Write-Host 'PASS committed update cleanup resumes after lock release, preserves new payload'

    Run-Fixture -File $A.Setup -Expected 1
    Assert-Installed $B
    Write-Host 'PASS downgrade refusal'

    $Lock = [IO.File]::Open((Join-Path $Install 'app/acct-scheduled.exe'), 'Open','ReadWrite','None')
    try {
        # NSIS first launcher self-copies and may return 0 before the worker exits.
        # Run the same generated uninstaller from an isolated copy using its
        # documented _?= switch to capture the worker's actual error code.
        $UnWorker = Join-Path $Root 'uninstall-worker.exe'
        Copy-Item -LiteralPath (Join-Path $Install 'app/uninstall.exe') -Destination $UnWorker
        Run-Fixture -File $UnWorker -Flags @('/S', "_?=$Install\app") -Expected 1
    } finally { $Lock.Dispose() }
    Assert-Installed $B
    Write-Host 'PASS blocked uninstall preserves complete installed payload'

    $Lock = [IO.File]::Open((Join-Path $Install 'app/licenses/THIRD-PARTY-NOTICES.txt'), 'Open','Read','Read')
    try {
        Run-Fixture -File $UnWorker -Flags @('/S', "_?=$Install\app") -Expected 1
    } finally { $Lock.Dispose() }
    Assert-Installed $B
    Write-Host 'PASS locked notice refuses uninstall before displacement; marker/uninstaller and full payload retained'

    Run-Fixture -File (Join-Path $Install 'app/uninstall.exe') -Expected 0
    if ((Test-Path -LiteralPath $Reg) -or (Test-Path -LiteralPath $Install)) { throw 'Uninstall left fixture registration or installation.' }
    if ([IO.File]::ReadAllText((Join-Path $Root 'outside-sentinel.txt')) -cne $Id) { throw 'Uninstall touched outside data.' }
    Write-Host 'PASS uninstall removes only fixture app and registry, leaves outside sentinel'
} finally {
    # Delete only the random key created for this fixture and only if ownership matches.
    if (Test-Path -LiteralPath $Reg) {
        $Location = Get-ItemPropertyValue -LiteralPath $Reg -Name InstallLocation -ErrorAction SilentlyContinue
        if ($Location -cne $Install) { throw "Refusing to clean an unrecognized fixture key: $RegName" }
        Remove-Item -LiteralPath $Reg -Force
    }
    $Resolved = (Resolve-Path -LiteralPath $Root).Path
    if ([IO.Path]::GetDirectoryName($Resolved) -ine $Temp -or [IO.Path]::GetFileName($Resolved) -cne "LoginFerry.InstallFixture.$Id") { throw 'Unexpected fixture cleanup path.' }
    Remove-Item -LiteralPath $Resolved -Recurse -Force
}
