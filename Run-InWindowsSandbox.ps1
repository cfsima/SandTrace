<#
.SYNOPSIS
    Launches a program inside Windows Sandbox with automated Procmon, Firewall, and DNS logging.
.DESCRIPTION
    Creates an isolated run directory under logs\, generates a .wsb configuration mapping
    tools, guest scripts, and the target read-only, runs the target inside Windows Sandbox
    with outbound internet blocked by default (unless -AllowNetwork is specified), and
    automatically parses the exported logs into summary.md when the sandbox closes.
.PARAMETER TargetPath
    Path to the executable, installer (.msi), or script to test.
.PARAMETER Arguments
    Optional command-line arguments passed to the target inside the sandbox.
.PARAMETER AllowNetwork
    Allow outbound internet access inside the sandbox while still logging connections and DNS queries.
.PARAMETER MapParentFolder
    Map the target's entire parent folder (read-only) instead of staging only the single target file.
    Use this for portable apps that depend on DLLs or data files in the same folder.
.PARAMETER MemoryMB
    Memory limit in MB for Windows Sandbox (default: 4096).
.PARAMETER KeepPml
    Keep the filtered capture.pml file after summary.md and capture_sandbox.csv are generated.
    By default, raw capture.pml and raw capture.csv are deleted to save disk space.
.PARAMETER IncludeReads
    Also capture ReadFile and RegQueryValue events in Procmon (off by default to keep captures small).
.EXAMPLE
    .\Run-InWindowsSandbox.ps1 -TargetPath "C:\Downloads\SomeInstaller.exe"
.EXAMPLE
    .\Run-InWindowsSandbox.ps1 -TargetPath "C:\Tools\MyApp\MyApp.exe" -MapParentFolder -AllowNetwork
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$TargetPath,

    [Parameter(Mandatory = $false)]
    [string]$Arguments = '',

    [switch]$AllowNetwork,

    [switch]$MapParentFolder,

    [int]$MemoryMB = 4096,

    [switch]$KeepPml,

    [switch]$IncludeReads
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RootDir = $PSScriptRoot
$ToolsDir = Join-Path $RootDir 'tools'
$GuestDir = Join-Path $RootDir 'guest'
$LogsRoot = Join-Path $RootDir 'logs'
$ProcmonExe = Join-Path $ToolsDir 'Procmon64.exe'
$WsbExe = 'C:\Windows\System32\WindowsSandbox.exe'

if (-not (Test-Path $WsbExe)) {
    throw "WindowsSandbox.exe not found. Run setup\Install-Prerequisites.ps1 as Administrator and reboot first."
}
if (-not (Test-Path $ProcmonExe)) {
    throw "Procmon64.exe not found at $ProcmonExe. Run setup\Install-Prerequisites.ps1 -ToolsOnly first."
}

Import-Module (Join-Path $RootDir 'sandboxie\TargetHelpers.psm1') -Force
$targetInfo = Resolve-TargetPath -Path $TargetPath
$resolvedTarget = if ($targetInfo.IsNetworkPath -and $targetInfo.UncPath) { $targetInfo.UncPath } else { $targetInfo.ResolvedPath }

if ($MapParentFolder -and $targetInfo.IsNetworkPath) {
    throw "Windows Sandbox cannot mount network share folders directly via -MapParentFolder ('$resolvedTarget'). Use Run-InSandboxie.ps1 -AllowParentFolder to run large network-share programs in-place without copying."
}

$targetFileName = Split-Path -Leaf $resolvedTarget
$safeAppName = ($targetFileName -replace '[^a-zA-Z0-9._-]', '_')
$timestamp = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'
$runDir = Join-Path $LogsRoot "${timestamp}_${safeAppName}_wsb"

New-Item -ItemType Directory -Path $runDir -Force | Out-Null

# Decide what folder to mount read-only as C:\SandboxTarget
if ($MapParentFolder) {
    $hostTargetFolder = Split-Path -Parent $resolvedTarget
}
else {
    $hostTargetFolder = Join-Path $runDir '_target_stage'
    New-Item -ItemType Directory -Path $hostTargetFolder -Force | Out-Null
    Copy-Item -Path $resolvedTarget -Destination (Join-Path $hostTargetFolder $targetFileName) -Force
}

# Write run configuration read by guest\sandbox-bootstrap.ps1
$runConfig = [ordered]@{
    Mode           = 'WindowsSandbox'
    Timestamp      = $timestamp
    HostTargetPath = $resolvedTarget
    TargetFileName = $targetFileName
    Arguments      = $Arguments
    AllowNetwork   = [bool]$AllowNetwork
    KeepPml        = [bool]$KeepPml
    IncludeReads   = [bool]$IncludeReads
}
$runConfigPath = Join-Path $runDir 'run-config.json'
$runConfig | ConvertTo-Json -Depth 4 | Set-Content -Path $runConfigPath -Encoding UTF8

# Generate capture-time .pmc filter inside $runDir (mounted as C:\SandboxLogs\filter.pmc)
$pmcPath = Join-Path $runDir 'filter.pmc'
$filterGenerator = Join-Path $ToolsDir 'New-ProcmonFilter.py'
$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if ($pythonCmd -and (Test-Path $filterGenerator)) {
    $pyArgs = @($filterGenerator, '--output', $pmcPath)
    if ($IncludeReads) { $pyArgs += '--include-reads' }
    & $pythonCmd.Source @pyArgs
}

function Escape-Xml([string]$Value) {
    return [System.Security.SecurityElement]::Escape($Value)
}

# Note: <Networking>Enable</Networking> is kept ON so the virtual NIC exists.
# Offline blocking is enforced by Windows Firewall inside the guest so that
# blocked IPs/ports and DNS queries are still logged!
$wsbContent = @"
<Configuration>
  <VGpu>Default</VGpu>
  <Networking>Enable</Networking>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <MemoryInMB>$MemoryMB</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$(Escape-Xml $ToolsDir)</HostFolder>
      <SandboxFolder>C:\SandboxTools</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$(Escape-Xml $GuestDir)</HostFolder>
      <SandboxFolder>C:\SandboxGuest</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$(Escape-Xml $hostTargetFolder)</HostFolder>
      <SandboxFolder>C:\SandboxTarget</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$(Escape-Xml $runDir)</HostFolder>
      <SandboxFolder>C:\SandboxLogs</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\SandboxGuest\sandbox-bootstrap.ps1</Command>
  </LogonCommand>
</Configuration>
"@

$wsbFile = Join-Path $runDir 'session.wsb'
Set-Content -Path $wsbFile -Value $wsbContent -Encoding UTF8

$netLabel = if ($AllowNetwork) { 'ALLOWED (logged)' } else { 'BLOCKED by guest firewall (attempts logged)' }
Write-Host "=== Launching Windows Sandbox ===" -ForegroundColor Cyan
Write-Host "  Target  : $resolvedTarget"
Write-Host "  Network : $netLabel"
Write-Host "  Logs    : $runDir"
Write-Host "`nWaiting for Windows Sandbox to close..." -ForegroundColor Yellow

$proc = Start-Process -FilePath $WsbExe -ArgumentList "`"$wsbFile`"" -PassThru
$proc.WaitForExit()

# Clean up temporary staging folder if we created one
if (-not $MapParentFolder) {
    $stageDir = Join-Path $runDir '_target_stage'
    if (Test-Path $stageDir) {
        Remove-Item -Path $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "`n[*] Windows Sandbox closed. Parsing captured logs..." -ForegroundColor Cyan
$parserScript = Join-Path $RootDir 'Parse-SandboxLog.ps1'
if (Test-Path $parserScript) {
    & $parserScript -RunDir $runDir
}
else {
    Write-Warning "Parse-SandboxLog.ps1 not found. Raw logs are in: $runDir"
}

# Clean up raw Procmon artifacts after summary.md & capture_sandbox.csv are written
$csvPath = Join-Path $runDir 'capture.csv'
$pmlPath = Join-Path $runDir 'capture.pml'
foreach ($tmpFile in @($csvPath, $pmcPath)) {
    if (Test-Path $tmpFile) {
        Remove-Item -Path $tmpFile -Force -ErrorAction SilentlyContinue
    }
}
if (-not $KeepPml -and (Test-Path $pmlPath)) {
    Remove-Item -Path $pmlPath -Force -ErrorAction SilentlyContinue
    Write-Host "[*] Removed raw capture.pml (pass -KeepPml to retain it)." -ForegroundColor DarkGray
}
