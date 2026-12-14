<#
.SYNOPSIS
    Launches a program inside a hardened Sandboxie-Plus box with post-run file diff & optional Procmon logging.
.DESCRIPTION
    Uses the privacy-hardened AuditOffline (default) or AuditOnline (-AllowNetwork) box
    configured in Sandboxie.ini. Supports running executables directly from network shares
    (without copying to local disk) by resolving mapped drives to UNC and granting a temporary
    read-only ReadFilePath rule that is removed automatically on exit.
.PARAMETER TargetPath
    Path to the executable, installer (.msi), or script to test (local or network share).
.PARAMETER Arguments
    Optional command-line arguments passed to the target.
.PARAMETER AllowNetwork
    Run inside the AuditOnline box (allows internet) instead of AuditOffline (blocks internet).
.PARAMETER AllowParentFolder
    When running a target on a network share, grant temporary read-only access to the target's
    parent folder instead of only the single executable (use for multi-file portable apps/installers).
.PARAMETER AllowAdminInBox
    Temporarily disable DropAdminRights for this run (restored automatically on exit).
    Use only for stubborn installers that still fail under FakeAdminRights=y.
.PARAMETER CleanBefore
    Delete previous contents of the sandbox box before launching.
.PARAMETER CleanAfter
    Delete the sandbox box contents after capturing the file diff report.
.PARAMETER WithProcmon
    Also run host-side Procmon64.exe during the session (requires an elevated PowerShell prompt).
.PARAMETER KeepPml
    Keep the filtered capture.pml file after summary.md and capture_sandbox.csv are generated.
    By default, raw capture.pml and raw capture.csv are deleted to save disk space.
.PARAMETER IncludeReads
    Also capture ReadFile and RegQueryValue events in Procmon (off by default to keep captures small).
.EXAMPLE
    .\Run-InSandboxie.ps1 -TargetPath "C:\Downloads\SomeTool.exe" -CleanBefore
.EXAMPLE
    .\Run-InSandboxie.ps1 -TargetPath "N:\MyApp\setup.exe" -AllowParentFolder -CleanBefore -WithProcmon
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$TargetPath,

    [Parameter(Mandatory = $false)]
    [string]$Arguments = '',

    [switch]$AllowNetwork,

    [switch]$AllowParentFolder,

    [switch]$AllowAdminInBox,

    [switch]$CleanBefore,

    [switch]$CleanAfter,

    [switch]$WithProcmon,

    [switch]$KeepPml,

    [switch]$IncludeReads
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RootDir = $PSScriptRoot
$LogsRoot = Join-Path $RootDir 'logs'
$ProcmonExe = Join-Path $RootDir 'tools\Procmon64.exe'

Import-Module (Join-Path $RootDir 'sandboxie\SandboxieHelpers.psm1') -Force
Import-Module (Join-Path $RootDir 'sandboxie\TargetHelpers.psm1') -Force
$StartExe = Get-SbieTool -Name Start

$boxName = if ($AllowNetwork) { 'AuditOnline' } else { 'AuditOffline' }

# Make sure the box exists before doing anything else
if (-not (Test-SbieBox -BoxName $boxName)) {
    Write-Host "Sandbox box [$boxName] is not configured in Sandboxie-Plus." -ForegroundColor Red
    Write-Host "Create it by running this once in an Administrator PowerShell:" -ForegroundColor Yellow
    Write-Host "  Start-Process pwsh -Verb RunAs -ArgumentList '-NoExit','-File','$(Join-Path $RootDir 'setup\Install-Prerequisites.ps1')','-SandboxieBoxesOnly'" -ForegroundColor Cyan
    exit 1
}

# Resolve target (including mapped network drives hidden from elevated prompts)
$targetInfo = Resolve-TargetPath -Path $TargetPath
$launchTarget = if ($targetInfo.IsNetworkPath -and $targetInfo.UncPath) { $targetInfo.UncPath } else { $targetInfo.ResolvedPath }
if ($targetInfo.OriginalPath -ine $launchTarget) {
    Write-Host "[*] Resolved target: $($targetInfo.OriginalPath) -> $launchTarget" -ForegroundColor DarkGray
}

$sandboxBoxDir = Get-SbieBoxRoot -BoxName $boxName
$targetFileName = Split-Path -Leaf $launchTarget
$safeAppName = ($targetFileName -replace '[^a-zA-Z0-9._-]', '_')
$timestamp = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'
$runDir = Join-Path $LogsRoot "${timestamp}_${safeAppName}_sbie"

New-Item -ItemType Directory -Path $runDir -Force | Out-Null

# Write run metadata
$runConfig = [ordered]@{
    Mode           = 'Sandboxie-Plus'
    BoxName        = $boxName
    Timestamp      = $timestamp
    HostTargetPath = $launchTarget
    OriginalPath   = $targetInfo.OriginalPath
    IsNetworkPath  = $targetInfo.IsNetworkPath
    TargetFileName  = $targetFileName
    Arguments       = $Arguments
    AllowNetwork    = [bool]$AllowNetwork
    AllowAdminInBox = [bool]$AllowAdminInBox
    KeepPml         = [bool]$KeepPml
    IncludeReads    = [bool]$IncludeReads
}
$runConfig | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $runDir 'run-config.json') -Encoding UTF8

if ($CleanBefore) {
    Write-Host "[*] Cleaning sandbox box [$boxName] before launch..." -ForegroundColor Yellow
    & $StartExe "/box:$boxName" /terminate
    Start-Sleep -Milliseconds 500
    & $StartExe "/box:$boxName" delete_sandbox
    Start-Sleep -Milliseconds 500
}

# Optional host-side Procmon capture
$procmonStarted = $false
$pmlPath = Join-Path $runDir 'capture.pml'
$csvPath = Join-Path $runDir 'capture.csv'
$pmcPath = Join-Path $runDir 'filter.pmc'
$sandboxPidsPath = Join-Path $runDir 'sandbox_pids.txt'
$filterGenerator = Join-Path $RootDir 'tools\New-ProcmonFilter.py'
$helperModulePath = Join-Path $RootDir 'sandboxie\SandboxieHelpers.psm1'
$tempReadPath = $null
$adminRightsTemporarilyEnabled = $false
$pidPoller = $null
$pidStopEvent = $null
$trackedProcs = [System.Collections.Concurrent.ConcurrentDictionary[string, byte]]::new([System.StringComparer]::OrdinalIgnoreCase)

try {
    # If the target lives on a network share, grant temporary read-only access to it (no local copy)
    if ($targetInfo.IsNetworkPath) {
        $tempReadPath = if ($AllowParentFolder) { Split-Path -Parent $launchTarget } else { $launchTarget }
        Write-Host "[*] Granting temporary read-only share access: $tempReadPath" -ForegroundColor Yellow
        Add-SbieTempReadPath -BoxName $boxName -Path $tempReadPath
    }

    if ($AllowAdminInBox) {
        Write-Host "[*] Temporarily disabling DropAdminRights on [$boxName] for this run..." -ForegroundColor Yellow
        Set-SbieSetting -BoxName $boxName -Key 'DropAdminRights' -Value 'n'
        $adminRightsTemporarilyEnabled = $true
    }

    if ($WithProcmon) {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            Write-Warning "-WithProcmon requires an elevated (Administrator) PowerShell prompt. Skipping Procmon capture."
        }
        elseif (-not (Test-Path $ProcmonExe)) {
            Write-Warning "Procmon64.exe not found at $ProcmonExe. Run setup\Install-Prerequisites.ps1 -ToolsOnly first."
        }
        else {
            # Generate capture-time .pmc filter (DestructiveFilter=1 + host noise exclusions)
            $pmcLoaded = $false
            $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
            if ($pythonCmd -and (Test-Path $filterGenerator)) {
                $pyArgs = @($filterGenerator, '--output', $pmcPath, '--exclude-host-noise')
                if ($IncludeReads) { $pyArgs += '--include-reads' }
                & $pythonCmd.Source @pyArgs
                if ($LASTEXITCODE -eq 0 -and (Test-Path $pmcPath)) {
                    $pmcLoaded = $true
                }
            }

            $readsLabel = if ($IncludeReads) { 'mutations + network + reads' } else { 'mutations + network only' }
            if ($pmcLoaded) {
                Write-Host "[*] Starting filtered host-side Procmon64 ($readsLabel, excluding host noise)..." -ForegroundColor Cyan
                Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula /Quiet /Minimized /LoadConfig `"$pmcPath`" /BackingFile `"$pmlPath`""
            }
            else {
                Write-Warning "Could not generate filter.pmc; falling back to unfiltered Procmon64 capture."
                Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula /Quiet /Minimized /BackingFile `"$pmlPath`""
            }
            Start-Sleep -Seconds 2
            $procmonStarted = $true
        }
    }

    $netLabel = if ($AllowNetwork) { 'ALLOWED (AuditOnline)' } else { 'BLOCKED by Sandboxie WFP (AuditOffline)' }
    Write-Host "=== Launching in Sandboxie-Plus ===" -ForegroundColor Cyan
    Write-Host "  Box     : $boxName"
    Write-Host "  Target  : $launchTarget"
    Write-Host "  Network : $netLabel"
    Write-Host "  Logs    : $runDir"
    Write-Host "  Box dir : $sandboxBoxDir"
    Write-Host "  Tip     : Open SandMan.exe -> View -> Trace Logging to watch real-time access attempts." -ForegroundColor DarkGray

    # Start in-process Sandboxie PID poller (via SbieDll.dll, zero Start.exe spawns) when Procmon is active
    if ($procmonStarted) {
        $pidStopEvent = [System.Threading.ManualResetEventSlim]::new($false)
        $pidPoller = [PowerShell]::Create()
        [void]$pidPoller.AddScript({
            param($HelperPath, $Box, $StopEvent, $ProcMap)
            Import-Module $HelperPath -Force
            while (-not $StopEvent.IsSet) {
                try {
                    foreach ($boxedPid in (Get-SbieBoxPids -BoxName $Box)) {
                        try {
                            $p = [System.Diagnostics.Process]::GetProcessById($boxedPid)
                            $key = "$boxedPid,$($p.ProcessName).exe"
                            [void]$ProcMap.TryAdd($key, [byte]1)
                        }
                        catch {
                            [void]$ProcMap.TryAdd("$boxedPid,", [byte]1)
                        }
                    }
                }
                catch { }
                [void]$StopEvent.Wait(200)
            }
        }).AddArgument($helperModulePath).AddArgument($boxName).AddArgument($pidStopEvent).AddArgument($trackedProcs)
        $pidAsync = $pidPoller.BeginInvoke()
    }

    # Build launch command for Start.exe
    $ext = [System.IO.Path]::GetExtension($launchTarget).ToLowerInvariant()
    $startArgs = switch ($ext) {
        '.msi' { "/box:$boxName msiexec.exe /i `"$launchTarget`" $Arguments".Trim() }
        '.ps1' { "/box:$boxName powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$launchTarget`" $Arguments".Trim() }
        default { "/box:$boxName `"$launchTarget`" $Arguments".Trim() }
    }

    $launchProc = Start-Process -FilePath $StartExe -ArgumentList $startArgs -PassThru
    if ($launchProc) {
        $runConfig['StartLaunchPid'] = $launchProc.Id
        $runConfig | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $runDir 'run-config.json') -Encoding UTF8
    }

    Write-Host "`nInteract with the sandboxed program/installer." -ForegroundColor White
    Read-Host "Press ENTER when finished to terminate sandboxed processes and collect the report"
}
finally {
    if ($pidStopEvent) {
        $pidStopEvent.Set()
    }
    if ($pidPoller) {
        try { $pidPoller.EndInvoke($pidAsync) } catch { }
        $pidPoller.Dispose()
        $pidStopEvent.Dispose()
    }

    Write-Host "[*] Terminating remaining processes in [$boxName]..." -ForegroundColor Cyan
    & $StartExe "/box:$boxName" /terminate
    Start-Sleep -Seconds 1

    if ($trackedProcs.Count -gt 0) {
        @($trackedProcs.Keys | Sort-Object) | Set-Content -Path $sandboxPidsPath -Encoding UTF8
        Write-Host "[*] Tracked $($trackedProcs.Count) sandboxed process instance(s) during run." -ForegroundColor DarkGray
    }

    if ($tempReadPath) {
        Write-Host "[*] Removing temporary read-only share access: $tempReadPath" -ForegroundColor DarkGray
        Remove-SbieTempReadPath -BoxName $boxName -Path $tempReadPath
    }

    if ($adminRightsTemporarilyEnabled) {
        Write-Host "[*] Restoring DropAdminRights=y on [$boxName]..." -ForegroundColor DarkGray
        Set-SbieSetting -BoxName $boxName -Key 'DropAdminRights' -Value 'y'
    }

    if ($procmonStarted) {
        Write-Host "[*] Stopping Procmon64 and exporting CSV..." -ForegroundColor Cyan
        & $ProcmonExe /Terminate
        $wait = 0
        while ((Get-Process -Name 'Procmon64' -ErrorAction SilentlyContinue) -and $wait -lt 30) {
            Start-Sleep -Seconds 1
            $wait++
        }
        if (Test-Path $pmlPath) {
            if (Test-Path $pmcPath) {
                $exp = Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula /Quiet /OpenLog `"$pmlPath`" /LoadConfig `"$pmcPath`" /SaveApplyFilter /SaveAs `"$csvPath`"" -PassThru
            }
            else {
                $exp = Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula /Quiet /OpenLog `"$pmlPath`" /SaveAs `"$csvPath`"" -PassThru
            }
            $exp.WaitForExit()
        }
    }
}

# Inspect files created/modified inside the sandbox box directory
$diffPath = Join-Path $runDir 'sandboxie_file_diff.txt'

if (Test-Path $sandboxBoxDir) {
    Write-Host "[*] Scanning files created inside $sandboxBoxDir..." -ForegroundColor Cyan
    $createdFiles = @(Get-ChildItem -Path $sandboxBoxDir -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object {
            $relCheck = $_.FullName.Substring($sandboxBoxDir.Length).TrimStart('\')
            $relCheck -ine 'DONT-USE.TXT' -and
            $_.Name -notlike 'RegHive*' -and
            $_.Name -notlike '*.blf'
        } |
        ForEach-Object {
            $rel = $_.FullName.Substring($sandboxBoxDir.Length).TrimStart('\')
            "$rel`t($($_.Length) bytes)"
        })

    if ($createdFiles.Count -gt 0) {
        $createdFiles | Set-Content -Path $diffPath -Encoding UTF8
        Write-Host "[OK] Recorded $($createdFiles.Count) file(s) created/modified in sandbox." -ForegroundColor Green
    }
    else {
        Write-Host "[*] No files were created or modified inside the sandbox." -ForegroundColor DarkGray
        Set-Content -Path $diffPath -Value '(No files created or modified inside sandbox.)' -Encoding UTF8
    }
}
else {
    Write-Host "[*] Box folder $sandboxBoxDir does not exist: the program did not write any files." -ForegroundColor DarkGray
    Set-Content -Path $diffPath -Value '(No files created or modified inside sandbox.)' -Encoding UTF8
}

if ($CleanAfter) {
    Write-Host "[*] Cleaning sandbox box [$boxName] after capture..." -ForegroundColor Yellow
    & $StartExe "/box:$boxName" delete_sandbox
}
else {
    Write-Host "[*] Box [$boxName] contents kept for inspection at: $sandboxBoxDir" -ForegroundColor DarkGray
    Write-Host "    To wipe later: & '$StartExe' /box:$boxName delete_sandbox" -ForegroundColor DarkGray
}

$parserScript = Join-Path $RootDir 'Parse-SandboxLog.ps1'
if (Test-Path $parserScript) {
    $parseParams = @{
        RunDir  = $runDir
        BoxRoot = $sandboxBoxDir
    }
    if (Test-Path $sandboxPidsPath) {
        $parseParams['SandboxPidsFile'] = $sandboxPidsPath
    }
    & $parserScript @parseParams
}

# Clean up raw Procmon artifacts after summary.md & capture_sandbox.csv are written
foreach ($tmpFile in @($csvPath, $pmcPath, $sandboxPidsPath)) {
    if (Test-Path $tmpFile) {
        Remove-Item -Path $tmpFile -Force -ErrorAction SilentlyContinue
    }
}
if (-not $KeepPml -and (Test-Path $pmlPath)) {
    Remove-Item -Path $pmlPath -Force -ErrorAction SilentlyContinue
    Write-Host "[*] Removed raw capture.pml (pass -KeepPml to retain it)." -ForegroundColor DarkGray
}
