<#
.SYNOPSIS
    Runs automatically inside Windows Sandbox via <LogonCommand>.
.DESCRIPTION
    Configures Windows Firewall (blocking outbound traffic by default while logging drops),
    enables DNS Client Operational logging, starts Sysinternals Process Monitor (Procmon64),
    launches the target program, and exports all logs to C:\SandboxLogs when the user presses ENTER.
#>
$ErrorActionPreference = 'Continue'

$LogsDir = 'C:\SandboxLogs'
$ToolsDir = 'C:\SandboxTools'
$TargetDir = 'C:\SandboxTarget'
$ConfigPath = Join-Path $LogsDir 'run-config.json'
$ProcmonExe = Join-Path $ToolsDir 'Procmon64.exe'
$PmlPath = Join-Path $LogsDir 'capture.pml'
$CsvPath = Join-Path $LogsDir 'capture.csv'
$PmcPath = Join-Path $LogsDir 'filter.pmc'
$FwLogPath = Join-Path $LogsDir 'pfirewall.log'
$DnsCsvPath = Join-Path $LogsDir 'dns_queries.csv'

$Host.UI.RawUI.WindowTitle = 'Sandbox Monitor (DO NOT CLOSE UNTIL FINISHED)'
Write-Host "=====================================================" -ForegroundColor Cyan
Write-Host "  Windows Sandbox Activity Monitor" -ForegroundColor Cyan
Write-Host "=====================================================" -ForegroundColor Cyan

if (-not (Test-Path $ConfigPath)) {
    Write-Error "Missing $ConfigPath"
    Read-Host "Press ENTER to exit"
    exit 1
}

$config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
$allowNet = [bool]$config.AllowNetwork
$targetFull = Join-Path $TargetDir $config.TargetFileName

# 1. Configure Windows Firewall + Packet Logging
Write-Host "[1/4] Configuring Windows Firewall (AllowNetwork = $allowNet)..." -ForegroundColor Yellow
try {
    if ($allowNet) {
        Set-NetFirewallProfile -Profile Domain, Public, Private `
            -Enabled True `
            -DefaultOutboundAction Allow `
            -LogAllowed True `
            -LogBlocked True `
            -LogFileName $FwLogPath `
            -LogMaxSizeKilobytes 16384
        Write-Host "      Outbound internet ALLOWED (connections logged to pfirewall.log)." -ForegroundColor Green
    }
    else {
        Set-NetFirewallProfile -Profile Domain, Public, Private `
            -Enabled True `
            -DefaultOutboundAction Block `
            -LogBlocked True `
            -LogAllowed False `
            -LogFileName $FwLogPath `
            -LogMaxSizeKilobytes 16384
        Write-Host "      Outbound internet BLOCKED (dropped attempts logged to pfirewall.log)." -ForegroundColor Green
    }
}
catch {
    Write-Warning "Failed to configure Windows Firewall: $_"
}

# 2. Enable DNS Client Operational Log (captures queried domain names even when outbound is blocked)
Write-Host "[2/4] Enabling DNS Client Operational event log..." -ForegroundColor Yellow
try {
    wevtutil sl "Microsoft-Windows-DNS-Client/Operational" /e:true 2>$null
    wevtutil cl "Microsoft-Windows-DNS-Client/Operational" 2>$null
    Write-Host "      DNS query logging enabled." -ForegroundColor Green
}
catch {
    Write-Warning "Could not enable DNS Client Operational log: $_"
}

# 3. Start Process Monitor (Procmon64)
Write-Host "[3/4] Starting Process Monitor (Procmon64)..." -ForegroundColor Yellow
if (Test-Path $ProcmonExe) {
    if (Test-Path $PmcPath) {
        Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula /Quiet /Minimized /LoadConfig `"$PmcPath`" /BackingFile `"$PmlPath`""
        Write-Host "      Procmon64 is capturing (filtered) to $PmlPath" -ForegroundColor Green
    }
    else {
        Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula /Quiet /Minimized /BackingFile `"$PmlPath`""
        Write-Host "      Procmon64 is capturing to $PmlPath" -ForegroundColor Green
    }
    Start-Sleep -Seconds 3
}
else {
    Write-Warning "Procmon64.exe not found at $ProcmonExe"
}

# 4. Launch target program
Write-Host "[4/4] Launching target: $targetFull $($config.Arguments)" -ForegroundColor Yellow
if (Test-Path $targetFull) {
    $ext = [System.IO.Path]::GetExtension($targetFull).ToLowerInvariant()
    try {
        switch ($ext) {
            '.msi' {
                $msiArgs = "/i `"$targetFull`" $($config.Arguments)".Trim()
                Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs
            }
            '.ps1' {
                $psArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$targetFull`" $($config.Arguments)".Trim()
                Start-Process -FilePath 'powershell.exe' -ArgumentList $psArgs
            }
            default {
                if ([string]::IsNullOrWhiteSpace($config.Arguments)) {
                    Start-Process -FilePath $targetFull
                }
                else {
                    Start-Process -FilePath $targetFull -ArgumentList $config.Arguments
                }
            }
        }
    }
    catch {
        Write-Warning "Failed to start target: $_"
    }
}
else {
    Write-Warning "Target file not found at $targetFull"
}

Write-Host "`n-----------------------------------------------------" -ForegroundColor Cyan
Write-Host "Interact with the program/installer inside this sandbox." -ForegroundColor White
Write-Host "When finished, return to this window and press ENTER" -ForegroundColor Yellow
Write-Host "to stop Procmon and export all logs back to the host." -ForegroundColor Yellow
Write-Host "-----------------------------------------------------`n" -ForegroundColor Cyan

Read-Host "Press ENTER when finished testing"

# Stop Procmon cleanly
Write-Host "`n[*] Stopping Process Monitor and flushing capture..." -ForegroundColor Cyan
if (Test-Path $ProcmonExe) {
    & $ProcmonExe /Terminate
    $wait = 0
    while ((Get-Process -Name 'Procmon64' -ErrorAction SilentlyContinue) -and $wait -lt 30) {
        Start-Sleep -Seconds 1
        $wait++
    }

    if (Test-Path $PmlPath) {
        Write-Host "[*] Exporting capture.pml to capture.csv (this may take a few seconds)..." -ForegroundColor Cyan
        if (Test-Path $PmcPath) {
            $exportProc = Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula /Quiet /OpenLog `"$PmlPath`" /LoadConfig `"$PmcPath`" /SaveApplyFilter /SaveAs `"$CsvPath`"" -PassThru
        }
        else {
            $exportProc = Start-Process -FilePath $ProcmonExe -ArgumentList "/AcceptEula /Quiet /OpenLog `"$PmlPath`" /SaveAs `"$CsvPath`"" -PassThru
        }
        $exportProc.WaitForExit()
        Write-Host "[OK] Exported $CsvPath" -ForegroundColor Green
    }
}

# Export DNS Client queries
Write-Host "[*] Exporting DNS query events..." -ForegroundColor Cyan
try {
    $dnsEvents = @(Get-WinEvent -LogName 'Microsoft-Windows-DNS-Client/Operational' -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -in @(3006, 3008, 3010) } |
        ForEach-Object {
            $xml = [xml]$_.ToXml()
            $data = @{}
            foreach ($node in $xml.Event.EventData.Data) {
                $data[$node.Name] = $node.'#text'
            }
            [PSCustomObject]@{
                TimeCreated  = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                EventId      = $_.Id
                QueryName    = $data['QueryName']
                QueryType    = $data['QueryType']
                QueryStatus  = $data['QueryStatus']
                QueryResults = $data['QueryResults']
            }
        })
    if ($dnsEvents.Count -gt 0) {
        $dnsEvents | Export-Csv -Path $DnsCsvPath -NoTypeInformation -Encoding UTF8
        Write-Host "[OK] Exported $($dnsEvents.Count) DNS events to $DnsCsvPath" -ForegroundColor Green
    }
    else {
        Write-Host "[*] No DNS query events recorded." -ForegroundColor DarkGray
    }
}
catch {
    Write-Warning "Failed to export DNS events: $_"
}

Write-Host "`n[DONE] All logs saved to C:\SandboxLogs (mirrored to your host logs\ folder)." -ForegroundColor Green
Write-Host "You may now close the Windows Sandbox window." -ForegroundColor Cyan
Read-Host "Press ENTER to close this console"
