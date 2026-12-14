<#
.SYNOPSIS
    One-time prerequisite setup for the Dual-Mode Sandbox & Activity Logging Toolkit.
.DESCRIPTION
    1. Downloads Sysinternals Process Monitor (Procmon64.exe) into tools\.
    2. Enables the Windows Sandbox optional feature (Containers-DisposableClientVM) [Requires Admin + 1 reboot].
    3. Installs Sandboxie-Plus via winget [Requires Admin].
    4. Creates the AuditOffline and AuditOnline boxes from sandboxie\AuditBoxes.ini using SbieIni.exe,
       storing box files under <toolkit>\boxes\<BoxName> [Requires Admin].
.PARAMETER ToolsOnly
    Only download Procmon64.exe into tools\ (does not require Administrator elevation).
.PARAMETER SandboxieBoxesOnly
    Only (re)create the Sandboxie-Plus AuditOffline / AuditOnline boxes. Safe to re-run,
    e.g. after moving the toolkit folder or editing AuditBoxes.ini.
.PARAMETER BoxRoot
    Custom folder for Sandboxie-Plus box storage (defaults to <repo>\boxes).
    Recommended if you cloned this repository inside a OneDrive-synced folder.
.PARAMETER SkipWindowsSandbox
    Skip enabling the Windows Sandbox feature.
.PARAMETER SkipSandboxie
    Skip installing and configuring Sandboxie-Plus.
#>
[CmdletBinding()]
param(
    [switch]$ToolsOnly,
    [switch]$SandboxieBoxesOnly,
    [string]$BoxRoot = '',
    [switch]$SkipWindowsSandbox,
    [switch]$SkipSandboxie
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RootDir = Split-Path -Parent $PSScriptRoot
$ToolsDir = Join-Path $RootDir 'tools'
$BoxesDir = if ([string]::IsNullOrWhiteSpace($BoxRoot)) { Join-Path $RootDir 'boxes' } else { $BoxRoot.TrimEnd('\') }
$ProcmonExe = Join-Path $ToolsDir 'Procmon64.exe'
$AuditBoxesIni = Join-Path $RootDir 'sandboxie\AuditBoxes.ini'
$HelperModule = Join-Path $RootDir 'sandboxie\SandboxieHelpers.psm1'

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Admin {
    if (-not (Test-IsAdmin)) {
        Write-Warning "Administrator privileges are required for this step."
        Write-Host "Re-run this script in an elevated PowerShell prompt, for example:" -ForegroundColor Yellow
        $extra = if ($SandboxieBoxesOnly) { ",'-SandboxieBoxesOnly'" } else { '' }
        Write-Host "  Start-Process pwsh -Verb RunAs -ArgumentList '-NoExit','-File','`"$PSCommandPath`"'$extra" -ForegroundColor Cyan
        exit 1
    }
}

function Install-ProcmonPortable {
    if (-not (Test-Path $ToolsDir)) {
        New-Item -ItemType Directory -Path $ToolsDir -Force | Out-Null
    }

    if (Test-Path $ProcmonExe) {
        Write-Host "[OK] Procmon64.exe already present at $ProcmonExe" -ForegroundColor Green
        return
    }

    Write-Host "[*] Downloading Sysinternals Process Monitor..." -ForegroundColor Cyan
    $zipPath = Join-Path $ToolsDir 'ProcessMonitor.zip'
    $extractDir = Join-Path $ToolsDir '_procmon_tmp'

    try {
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/ProcessMonitor.zip' -OutFile $zipPath -UseBasicParsing
        if (Test-Path $extractDir) { Remove-Item $extractDir -Recurse -Force }
        Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

        $downloadedExe = Join-Path $extractDir 'Procmon64.exe'
        if (-not (Test-Path $downloadedExe)) {
            throw "Procmon64.exe was not found inside ProcessMonitor.zip"
        }

        Move-Item -Path $downloadedExe -Destination $ProcmonExe -Force

        $sig = Get-AuthenticodeSignature -FilePath $ProcmonExe
        if ($sig.Status -ne 'Valid') {
            Write-Warning "Procmon64.exe signature status: $($sig.Status)"
        }
        else {
            Write-Host "[OK] Downloaded and verified Procmon64.exe (Signed by: $($sig.SignerCertificate.Subject))" -ForegroundColor Green
        }
    }
    finally {
        if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
        if (Test-Path $extractDir) { Remove-Item $extractDir -Recurse -Force }
    }
}

function Install-AuditBoxes {
    Import-Module $HelperModule -Force

    if (-not (Get-SbieInstallDir)) {
        throw "Sandboxie-Plus is not installed, so the boxes cannot be created."
    }

    if (-not (Test-Path $BoxesDir)) {
        New-Item -ItemType Directory -Path $BoxesDir -Force | Out-Null
    }

    if ($BoxesDir -like '*\OneDrive*' -or $BoxesDir -like '*OneDrive\*') {
        Write-Warning "Box storage folder '$BoxesDir' is inside OneDrive. OneDrive may fail to sync locked Sandboxie RegHive files; consider re-running with -BoxRoot C:\SandTraceBoxes."
    }

    Write-Host "[*] Creating Sandboxie-Plus boxes from $AuditBoxesIni via SbieIni.exe..." -ForegroundColor Cyan
    $boxes = Install-SbieBoxFromTemplate -TemplatePath $AuditBoxesIni -RootDir $RootDir -BoxRoot $BoxesDir

    foreach ($b in $boxes) {
        if (-not (Test-SbieBox -BoxName $b)) {
            throw "Box [$b] was not created. Check that SbieSvc is running and that this prompt is elevated."
        }
        $root = Get-SbieBoxRoot -BoxName $b
        Write-Host "[OK] Box [$b] configured. Files stored in: $root" -ForegroundColor Green
    }
}

# --- Main Execution ---
if ($SandboxieBoxesOnly) {
    Assert-Admin
    Install-AuditBoxes
    Write-Host "`n[DONE] Sandboxie-Plus boxes are ready. Run .\Run-InSandboxie.ps1 to use them." -ForegroundColor Green
    exit 0
}

Install-ProcmonPortable

if ($ToolsOnly) {
    Write-Host "`n[DONE] ToolsOnly mode completed." -ForegroundColor Green
    exit 0
}

Assert-Admin

$rebootNeeded = $false

if (-not $SkipWindowsSandbox) {
    Write-Host "`n[*] Checking Windows Sandbox optional feature..." -ForegroundColor Cyan
    $feature = Get-WindowsOptionalFeature -Online -FeatureName 'Containers-DisposableClientVM'
    if ($feature.State -eq 'Enabled') {
        Write-Host "[OK] Windows Sandbox is already enabled." -ForegroundColor Green
    }
    else {
        Write-Host "[*] Enabling Windows Sandbox (Containers-DisposableClientVM)..." -ForegroundColor Cyan
        $result = Enable-WindowsOptionalFeature -Online -FeatureName 'Containers-DisposableClientVM' -All -NoRestart
        if ($result.RestartNeeded) {
            $rebootNeeded = $true
            Write-Host "[!] Windows Sandbox enabled. A system reboot is required before using Run-InWindowsSandbox.ps1." -ForegroundColor Yellow
        }
        else {
            Write-Host "[OK] Windows Sandbox enabled." -ForegroundColor Green
        }
    }
}

if (-not $SkipSandboxie) {
    Write-Host "`n[*] Checking Sandboxie-Plus installation..." -ForegroundColor Cyan
    Import-Module $HelperModule -Force
    if (Get-SbieInstallDir) {
        Write-Host "[OK] Sandboxie-Plus is already installed." -ForegroundColor Green
    }
    else {
        Write-Host "[*] Installing Sandboxie-Plus via winget..." -ForegroundColor Cyan
        winget install --id Sandboxie.Plus --exact --accept-package-agreements --accept-source-agreements
        if ($LASTEXITCODE -ne 0) {
            throw "winget exited with code $LASTEXITCODE. Install Sandboxie-Plus manually, then run this script with -SandboxieBoxesOnly."
        }
    }

    Install-AuditBoxes
}

Write-Host "`n=== Setup Summary ===" -ForegroundColor Cyan
Write-Host "  Procmon64 : $ProcmonExe"
Write-Host "  Boxes dir : $BoxesDir"
if ($rebootNeeded) {
    Write-Host "  Next Step : Reboot Windows once to finish activating Windows Sandbox." -ForegroundColor Yellow
}
else {
    Write-Host "  Next Step : Ready to run Run-InWindowsSandbox.ps1 and Run-InSandboxie.ps1!" -ForegroundColor Green
}
