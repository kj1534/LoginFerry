[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ToolRoot,
    [string]$Archive
)
$ErrorActionPreference = 'Stop'
$Version = '3.13'
# Published file digest: https://sourceforge.net/projects/nsis/files/NSIS%203/3.13/nsis-3.13.zip/download
$Expected = 'ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8'
if (Test-Path -LiteralPath $ToolRoot) { throw 'NSIS tool destination must be new.' }
New-Item -ItemType Directory -Path $ToolRoot | Out-Null
$Zip = Join-Path $ToolRoot "nsis-$Version.zip"
if ($Archive) {
    Copy-Item -LiteralPath $Archive -Destination $Zip
} else {
    $Urls = @(
        "https://downloads.sourceforge.net/project/nsis/NSIS%203/$Version/nsis-$Version.zip",
        "https://downloads.sourceforge.net/project/nsis/NSIS%203/$Version/nsis-$Version.zip?use_mirror=netix"
    )
    $Downloaded = $false
    foreach ($Url in $Urls) {
        & curl.exe -fLsS --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 90 -o $Zip $Url
        if ($LASTEXITCODE -eq 0) { $Downloaded = $true; break }
    }
    if (-not $Downloaded) { throw 'Cannot download pinned NSIS. Retry or supply the exact verified portable zip.' }
}
if ((Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Expected) {
    throw 'Official NSIS archive SHA-256 mismatch.'
}
$Extract = Join-Path $ToolRoot 'portable'
Expand-Archive -LiteralPath $Zip -DestinationPath $Extract
$ExpectedExe = Join-Path $Extract "nsis-$Version/makensis.exe"
if (-not (Test-Path -LiteralPath $ExpectedExe -PathType Leaf)) { throw 'Pinned NSIS archive has unexpected layout.' }
$Actual = (& $ExpectedExe /VERSION | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $Actual -cne "v$Version") { throw 'Unexpected NSIS compiler version.' }
Write-Host "Verified official NSIS $Version ($Expected)"
$ExpectedExe
