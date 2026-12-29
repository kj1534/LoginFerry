# Diagnostic-only replay of the pinned Tauri 2.13.0 WiX linker. Never a release artifact.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$StagingRoot,
    [Parameter(Mandatory)][string]$Version
)
$ErrorActionPreference = 'Stop'

# Use bytes, not StreamReader.ReadLine: WiX 3 writes localized OEM/ANSI errors
# to stdout. Tauri's UTF-8-only line reader can discard the entire error line.
function Invoke-BoundedMsiProcess {
    param([Diagnostics.ProcessStartInfo]$StartInfo, [int]$TimeoutMs = 120000, [int]$Limit = 262144)
    if (-not ('LoginFerry.MsiLinkDiagnostic' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
namespace LoginFerry {
    public sealed class MsiLinkDiagnostic {
        [DllImport("kernel32.dll")] public static extern uint GetACP();
        [DllImport("kernel32.dll")] public static extern uint GetOEMCP();
        public sealed class Channel {
            public byte[] Bytes;
            public long Length;
            public string Sha256;
        }
        public sealed class Result {
            public int ExitCode;
            public bool TimedOut;
            public Channel Stdout, Stderr;
        }
        private static async Task<Channel> Read(Stream stream, int limit, CancellationToken cancel) {
            byte[] buffer = new byte[8192];
            using (var retained = new MemoryStream())
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256)) {
                long total = 0;
                int count;
                while ((count = await stream.ReadAsync(buffer, 0, buffer.Length, cancel).ConfigureAwait(false)) != 0) {
                    hash.AppendData(buffer, 0, count);
                    total += count;
                    int keep = Math.Min(count, limit - (int)retained.Length);
                    if (keep > 0) retained.Write(buffer, 0, keep);
                }
                return new Channel { Bytes = retained.ToArray(), Length = total,
                    Sha256 = BitConverter.ToString(hash.GetHashAndReset()).Replace("-", "").ToLowerInvariant() };
            }
        }
        public static Result Run(ProcessStartInfo info, int timeout, int limit) {
            using (var child = new Process { StartInfo = info })
            using (var cancel = new CancellationTokenSource()) {
                if (!child.Start()) throw new InvalidOperationException("Diagnostic linker did not start");
                var stdout = Read(child.StandardOutput.BaseStream, limit, cancel.Token);
                var stderr = Read(child.StandardError.BaseStream, limit, cancel.Token);
                bool timedOut = !child.WaitForExit(timeout);
                if (timedOut) {
                    if (!child.HasExited) child.Kill(true);
                    if (!child.WaitForExit(5000)) { cancel.Cancel(); throw new TimeoutException("Diagnostic linker exit unconfirmed"); }
                }
                if (!Task.WaitAll(new Task[] {stdout, stderr}, 10000)) {
                    cancel.Cancel();
                    throw new TimeoutException("Diagnostic linker pipe EOF unconfirmed");
                }
                return new Result { ExitCode = child.ExitCode, TimedOut = timedOut,
                    Stdout = stdout.Result, Stderr = stderr.Result };
            }
        }
    }
}
"@ -ErrorAction Stop
    }
    [LoginFerry.MsiLinkDiagnostic]::Run($StartInfo, $TimeoutMs, $Limit)
}

function Get-MsiDiagnosticText {
    param([byte[]]$Bytes, [int]$AnsiCodePage, [int]$OemCodePage)
    if ($Bytes.Length -eq 0) { return @{ decoder = 'empty'; text = '' } }
    try {
        return @{ decoder = 'utf8'; text = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes) }
    } catch [Text.DecoderFallbackException] {}
    [Text.Encoding]::RegisterProvider([Text.CodePagesEncodingProvider]::Instance)
    foreach ($candidate in @(@('ansi', $AnsiCodePage), @('oem', $OemCodePage))) {
        try {
            $encoding = [Text.Encoding]::GetEncoding($candidate[1], [Text.EncoderFallback]::ExceptionFallback, [Text.DecoderFallback]::ExceptionFallback)
            return @{ decoder = "$($candidate[0])-$($candidate[1])"; text = $encoding.GetString($Bytes) }
        } catch [Text.DecoderFallbackException] {}
    }
    @{ decoder = 'unrecognized'; text = '' }
}

function Get-CheckedItem {
    param([string]$Path, [bool]$Directory = $false, [long]$MaxSize = 2097152)
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { throw 'MSI_DIAGNOSTIC:MISSING_INPUT' }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.PSIsContainer -ne $Directory) {
        throw 'MSI_DIAGNOSTIC:INPUT_TYPE'
    }
    if (-not $Directory -and ($item.Length -le 0 -or $item.Length -gt $MaxSize)) {
        throw 'MSI_DIAGNOSTIC:INPUT_SIZE'
    }
    $item
}

if ($Version -cnotmatch '^\d+\.\d+\.\d+$') { throw 'MSI_DIAGNOSTIC:VERSION' }
$root = [IO.Path]::GetFullPath($StagingRoot)
$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar)
if ([IO.Path]::GetDirectoryName($root) -ine $temp -or [IO.Path]::GetFileName($root) -cnotmatch '^acct-bundle-[0-9a-f]{32}$') {
    throw 'MSI_DIAGNOSTIC:STAGE_PATH'
}
$null = Get-CheckedItem $root $true
foreach ($part in @('package', 'package/src-tauri', 'package-target', 'package-target/release', 'package-target/release/wix', 'package-target/release/wix/x64')) {
    $null = Get-CheckedItem (Join-Path $root $part) $true
}
$release = Join-Path $root 'package-target/release'
$cwd = Join-Path $release 'wix/x64'
$configFile = Get-CheckedItem (Join-Path $root 'package/src-tauri/tauri.conf.json')
$config = Get-Content -Raw -LiteralPath $configFile.FullName | ConvertFrom-Json
if ($config.version -cne $Version -or $config.productName -cne 'AccountSwitcher' -or
    $config.identifier -cne 'io.github.account-switcher.desktop' -or $config.bundle.targets.Count -ne 1 -or
    $config.bundle.targets[0] -cne 'msi' -or $config.bundle.windows.wix.language -cne 'zh-CN' -or
    $config.bundle.windows.wix.fragmentPaths -or $config.bundle.windows.wix.template -or $config.bundle.useLocalToolsDir -or
    $config.bundle.createUpdaterArtifacts -ne $false) { throw 'MSI_DIAGNOSTIC:CONFIG' }
# Refuse to guess if the expected linker stage was never reached, or if the
# finished artifact already exists (e.g., a later packaging step failed).
$main = Get-CheckedItem (Join-Path $cwd 'main.wxs')
$object = Get-CheckedItem (Join-Path $cwd 'main.wixobj')
$locale = Get-CheckedItem (Join-Path $cwd 'locale.wxl')
$objects = @(Get-ChildItem -LiteralPath $cwd -Filter '*.wixobj' -Force)
if ($objects.Count -ne 1 -or $objects[0].Name -cne 'main.wixobj' -or
    (Test-Path -LiteralPath (Join-Path $release "bundle/msi/AccountSwitcher_${Version}_x64_zh-CN.msi"))) {
    throw 'MSI_DIAGNOSTIC:LINK_STAGE'
}
# Parse the generated localization rather than depending on attribute order or
# an optional XML declaration. Do not resolve DTDs or external resources.
$xmlSettings = [Xml.XmlReaderSettings]::new()
$xmlSettings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
$xmlSettings.XmlResolver = $null
$xmlSettings.MaxCharactersInDocument = 2097152
try {
    $reader = [Xml.XmlReader]::Create($locale.FullName, $xmlSettings)
    try {
        $null = $reader.MoveToContent()
        if ($reader.LocalName -cne 'WixLocalization' -or
            $reader.NamespaceURI -cne 'http://schemas.microsoft.com/wix/2006/localization' -or
            $reader.GetAttribute('Culture') -cne 'zh-cn') { throw 'Unexpected localization' }
        while ($reader.Read()) {}
    } finally { $reader.Dispose() }
} catch { throw 'MSI_DIAGNOSTIC:LOCALE' }
$local = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ([string]::IsNullOrEmpty($local)) { throw 'MSI_DIAGNOSTIC:TOOL_CACHE' }
$tools = Join-Path $local 'tauri/WixTools-3.14.1'
$null = Get-CheckedItem (Join-Path $local 'tauri') $true
$null = Get-CheckedItem $tools $true
# Exact 3.14.1.8722 files from the pinned WiX archive inspected on DEV-WIN.
$hashes = [ordered]@{
    'light.exe' = '8ee3d7fa5592511152a4d1fc605780eae1b27ac7b41d75d518c958515de39529'
    'light.exe.config' = 'dbf8f3305aeab43f340b315dc344007c6b22e218143500e2a8ffb8b1fe07ec30'
    'WixUIExtension.dll' = 'c6b8227782a7268b54c0c161ca300fae869a53ce9889d19c16b6b900ac468dc3'
    'WixUtilExtension.dll' = 'bf55a3072b449d0e99a9f9af48bba7f07689833935024c90b2f8a13e167c9e0a'
    'wix.dll' = 'a2c897a03f9f4795426ee058ea386a6891acb9a8179b77060515a6ba6525e242'
    'wconsole.dll' = '34fec83d34227e76a26add455052a79a50d44bbb22ab4e874ff8080ec28ca4a5'
    'winterop.dll' = '5ee45a965aa6bd6c00c795bdb394b9a8d911fbc8961ef62e55014f53efe64f9f'
    'darice.cub' = '4b2448832dddcd59fa3881524e0052e2502b47a03684361e889143cf95b91a18'
}
foreach ($name in $hashes.Keys) {
    $file = Get-CheckedItem (Join-Path $tools $name) $false 8388608
    if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hashes[$name]) {
        throw 'MSI_DIAGNOSTIC:TOOL_HASH'
    }
}
$light = Join-Path $tools 'light.exe'
if ([Diagnostics.FileVersionInfo]::GetVersionInfo($light).FileVersion -cne '3.14.1.8722') { throw 'MSI_DIAGNOSTIC:TOOL_VERSION' }
# The original failed output is not overwritten. Only the output name differs
# when a partial output.msi was left by WiX; neither output is publishable.
$output = Join-Path $cwd 'output.msi'
if (Test-Path -LiteralPath $output) { $output = Join-Path $cwd 'diagnostic-output.msi' }
if (Test-Path -LiteralPath $output) { throw 'MSI_DIAGNOSTIC:OUTPUT_EXISTS' }
$psi = [Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $light
$psi.WorkingDirectory = $cwd
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.Environment.Clear()
foreach ($name in @('SYSTEMROOT','TMP','TEMP')) {
    $value = [Environment]::GetEnvironmentVariable($name, [EnvironmentVariableTarget]::Process)
    if (-not [string]::IsNullOrEmpty($value)) { $psi.Environment[$name] = $value }
}
$psi.Environment['TAURI_CLI_VERBOSITY'] = '1'
# Pinned Tauri's extension order is a HashSet iteration; the set and all other
# linker arguments match the generated default config. No validation flags.
foreach ($arg in @('-ext',(Join-Path $tools 'WixUIExtension.dll'),'-ext',(Join-Path $tools 'WixUtilExtension.dll'),
                   '-o',$output,'-cultures:zh-cn;en-us','-loc',$locale.FullName,'*.wixobj')) {
    $psi.ArgumentList.Add($arg)
}
foreach ($inputFile in @($main,$object,$locale)) {
    Write-Host "MSI_DIAGNOSTIC_INPUT $($inputFile.Name) sha256=$((Get-FileHash -LiteralPath $inputFile.FullName).Hash.ToLowerInvariant())"
}
Write-Host "MSI_DIAGNOSTIC_REPLAY tool=WiX-3.14.1.8722 light_sha256=$($hashes['light.exe']) cwd=package-target/release/wix/x64 cultures=zh-cn;en-us output=$([IO.Path]::GetFileName($output))"
try { $result = Invoke-BoundedMsiProcess $psi } catch { throw 'MSI_DIAGNOSTIC:CAPTURE' }
Write-Host "MSI_DIAGNOSTIC_EXIT code=$($result.ExitCode) timeout=$($result.TimedOut) (original build remains failed)"
$diagnosticLines = 0
foreach ($entry in @(@('stdout',$result.Stdout), @('stderr',$result.Stderr))) {
    $channel = $entry[1]
    # Keep bounded raw evidence only in the packaging staging directory. Its
    # normal outer finally removes it; no raw stream is uploaded or echoed.
    $raw = Join-Path $root "diagnostic-$($entry[0]).bin"
    if (Test-Path -LiteralPath $raw) { throw 'MSI_DIAGNOSTIC:STREAM_PATH' }
    [IO.File]::WriteAllBytes($raw, $channel.Bytes)
    $decoded = Get-MsiDiagnosticText $channel.Bytes ([LoginFerry.MsiLinkDiagnostic]::GetACP()) ([LoginFerry.MsiLinkDiagnostic]::GetOEMCP())
    Write-Host "MSI_DIAGNOSTIC_STREAM $($entry[0]) bytes=$($channel.Length) sha256=$($channel.Sha256) retained=$($channel.Bytes.Length) decoder=$($decoded.decoder)"
    foreach ($line in ($decoded.text -split '\r?\n')) {
        if ($diagnosticLines -ge 12) { break }
        if ($line -notmatch '\bLGHT\d{4}\b') { continue }
        $code = $Matches[0]
        $safe = $line.Replace($root, '<staging>', [StringComparison]::OrdinalIgnoreCase).Replace($tools, '<wix-tools>', [StringComparison]::OrdinalIgnoreCase)
        foreach ($path in @($temp,$local)) { if ($path) { $safe = $safe.Replace($path, '<runner-path>', [StringComparison]::OrdinalIgnoreCase) } }
        $safe = $safe -replace '[\x00-\x1f\x7f]',' ' -replace 'https?://\S+','<url omitted>'
        if ($safe -match '(?i)\b(password|token|secret|api[_-]?key|authorization)\s*[:=]') { $safe = '<redacted diagnostic line>' }
        if ($safe.Length -gt 2048) { $safe = $safe.Substring(0,2048) + '…' }
        Write-Host "MSI_DIAGNOSTIC_LINE code=$code $($entry[0]): $safe"
        $diagnosticLines++
    }
}
if ($diagnosticLines -eq 0) { Write-Host 'MSI_DIAGNOSTIC_INCONCLUSIVE no decoded LGHT diagnostic line; receipt does not identify the cause' }
