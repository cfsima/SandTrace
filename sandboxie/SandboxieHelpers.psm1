<#
.SYNOPSIS
    Helper functions for managing Sandboxie-Plus boxes via the official SbieIni.exe / Start.exe tools.
.DESCRIPTION
    Box configuration is written through SbieIni.exe (which goes through the Sandboxie service),
    so this works no matter where Sandboxie.ini lives and does not require editing the UTF-16 file directly.
#>

Set-StrictMode -Version Latest

$script:DefaultFileRootPath = '\??\%SystemDrive%\Sandbox\%USER%\%SANDBOX%'

function Get-SbieInstallDir {
    [CmdletBinding()]
    param()

    $candidates = [System.Collections.Generic.List[string]]::new()

    # Prefer the install location registered for the Sandboxie service
    $svc = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\SbieSvc' -ErrorAction SilentlyContinue
    if ($svc -and $svc.PSObject.Properties['ImagePath'] -and $svc.ImagePath) {
        $imagePath = $svc.ImagePath.Trim().Trim('"')
        $imagePath = $imagePath -replace '^\\\?\?\\', ''
        if ($imagePath -match '^(.*?\.exe)') { $imagePath = $Matches[1].Trim('"') }
        $candidates.Add((Split-Path -Parent $imagePath))
    }
    $candidates.Add((Join-Path $env:ProgramFiles 'Sandboxie-Plus'))
    $candidates.Add((Join-Path $env:ProgramFiles 'Sandboxie'))

    foreach ($dir in $candidates) {
        if ($dir -and (Test-Path (Join-Path $dir 'Start.exe'))) {
            return $dir
        }
    }
    return $null
}

function Get-SbieTool {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Start', 'SbieIni', 'SandMan')]
        [string]$Name
    )

    $dir = Get-SbieInstallDir
    if (-not $dir) {
        throw "Sandboxie-Plus does not appear to be installed. Run setup\Install-Prerequisites.ps1 as Administrator first."
    }
    $exe = Join-Path $dir "$Name.exe"
    if (-not (Test-Path $exe)) {
        throw "$Name.exe not found in $dir"
    }
    return $exe
}

function Invoke-SbieIni {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    $sbieIni = Get-SbieTool -Name SbieIni
    $output = & $sbieIni @Arguments 2>&1
    return [PSCustomObject]@{
        ExitCode = $LASTEXITCODE
        Lines    = @($output | ForEach-Object { "$_".Trim() } | Where-Object { $_ -ne '' })
    }
}

function Get-SbieBoxNames {
    [CmdletBinding()]
    param()

    $result = Invoke-SbieIni -Arguments @('query', '*')
    return @($result.Lines | Where-Object { $_ -ne 'GlobalSettings' -and $_ -notlike 'UserSettings_*' -and $_ -notlike 'Template*' })
}

function Test-SbieBox {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$BoxName
    )

    $names = Get-SbieBoxNames
    return [bool]($names | Where-Object { $_ -ieq $BoxName })
}

function ConvertFrom-SbieTemplate {
    <#
    .SYNOPSIS
        Parses an INI-style box template into an ordered list of SbieIni set/append operations.
    .DESCRIPTION
        The first occurrence of a key within a section becomes 'set' (replaces existing values,
        making re-runs idempotent); later occurrences of the same key become 'append'.
        The {ROOT} placeholder is replaced with -RootDir, and {BOX_ROOT} with -BoxRoot (default <RootDir>\boxes).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$TemplatePath,

        [Parameter(Mandatory = $true)]
        [string]$RootDir,

        [Parameter(Mandatory = $false)]
        [string]$BoxRoot = ''
    )

    if (-not (Test-Path $TemplatePath)) {
        throw "Template not found: $TemplatePath"
    }

    $rootClean = $RootDir.TrimEnd('\')
    $boxRootClean = if ([string]::IsNullOrWhiteSpace($BoxRoot)) { Join-Path $rootClean 'boxes' } else { $BoxRoot.TrimEnd('\') }
    $ops = [System.Collections.Generic.List[object]]::new()
    $section = $null
    $seenKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $lineNo = 0

    foreach ($rawLine in (Get-Content -Path $TemplatePath)) {
        $lineNo++
        $line = $rawLine.Trim()
        if ($line -eq '' -or $line.StartsWith('#') -or $line.StartsWith(';')) { continue }

        if ($line -match '^\[(.+)\]$') {
            $section = $Matches[1].Trim()
            if ($section -notmatch '^[A-Za-z0-9_]{1,32}$') {
                throw "Invalid box name [$section] at line $lineNo (use letters, digits, underscore; max 32 chars)."
            }
            $seenKeys.Clear()
            continue
        }

        if (-not $section) {
            throw "Setting outside of a [Box] section at line ${lineNo}: $line"
        }

        $eq = $line.IndexOf('=')
        if ($eq -lt 1) {
            throw "Invalid setting at line ${lineNo}: $line"
        }

        $key = $line.Substring(0, $eq).Trim()
        $value = $line.Substring($eq + 1).Trim().Replace('{BOX_ROOT}', $boxRootClean).Replace('{ROOT}', $rootClean)
        $op = if ($seenKeys.Add($key)) { 'set' } else { 'append' }

        $ops.Add([PSCustomObject]@{
            Box   = $section
            Op    = $op
            Key   = $key
            Value = $value
        })
    }

    return $ops.ToArray()
}

function Install-SbieBoxFromTemplate {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$TemplatePath,

        [Parameter(Mandatory = $true)]
        [string]$RootDir,

        [Parameter(Mandatory = $false)]
        [string]$BoxRoot = ''
    )

    $ops = ConvertFrom-SbieTemplate -TemplatePath $TemplatePath -RootDir $RootDir -BoxRoot $BoxRoot
    $boxes = @($ops | Select-Object -ExpandProperty Box -Unique | Where-Object { $_ -ne 'GlobalSettings' })

    foreach ($o in $ops) {
        $display = "SbieIni.exe $($o.Op) $($o.Box) $($o.Key) $($o.Value)"
        if ($PSCmdlet.ShouldProcess($o.Box, $display)) {
            $result = Invoke-SbieIni -Arguments @($o.Op, $o.Box, $o.Key, $o.Value)
            if ($result.ExitCode -ne 0) {
                throw "SbieIni failed (exit code $($result.ExitCode)) running: $display`n$($result.Lines -join "`n")"
            }
        }
    }

    if (-not $WhatIfPreference) {
        $startExe = Get-SbieTool -Name Start
        & $startExe /reload 2>$null | Out-Null
    }

    return $boxes
}

function Expand-SbiePath {
    <#
    .SYNOPSIS
        Expands a Sandboxie path (FileRootPath style) into a normal Windows path.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$BoxName,

        [string]$UserName = $env:USERNAME
    )

    $p = $Path.Trim() -replace '^\\\?\?\\', ''
    $p = $p -ireplace '%SANDBOX%', $BoxName
    $p = $p -ireplace '%USER%', $UserName
    $p = [Environment]::ExpandEnvironmentVariables($p)
    return $p.TrimEnd('\')
}

function Get-SbieBoxRoot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$BoxName
    )

    $raw = $null
    foreach ($section in @($BoxName, 'GlobalSettings')) {
        $result = Invoke-SbieIni -Arguments @('query', $section, 'FileRootPath')
        if ($result.Lines.Count -gt 0) {
            $raw = $result.Lines[0]
            break
        }
    }
    if (-not $raw) {
        $raw = $script:DefaultFileRootPath
    }
    return Expand-SbiePath -Path $raw -BoxName $BoxName
}

function Add-SbieTempReadPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$BoxName,

        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $result = Invoke-SbieIni -Arguments @('append', $BoxName, 'ReadFilePath', $Path)
    if ($result.ExitCode -ne 0) {
        throw "Failed to add temporary ReadFilePath '$Path' to [$BoxName] (exit $($result.ExitCode)): $($result.Lines -join ' ')"
    }
    $startExe = Get-SbieTool -Name Start
    & $startExe /reload 2>$null | Out-Null
}

function Remove-SbieTempReadPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$BoxName,

        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    [void](Invoke-SbieIni -Arguments @('delete', $BoxName, 'ReadFilePath', $Path))
    $startExe = Get-SbieTool -Name Start
    & $startExe /reload 2>$null | Out-Null
}

function Set-SbieSetting {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$BoxName,

        [Parameter(Mandatory = $true)]
        [string]$Key,

        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    $result = Invoke-SbieIni -Arguments @('set', $BoxName, $Key, $Value)
    if ($result.ExitCode -ne 0) {
        throw "Failed to set $Key=$Value on [$BoxName] (exit $($result.ExitCode)): $($result.Lines -join ' ')"
    }
    $startExe = Get-SbieTool -Name Start
    & $startExe /reload 2>$null | Out-Null
}

function Initialize-SbieNativeApi {
    if (-not ('SbieNativeApi' -as [type])) {
        $dir = Get-SbieInstallDir
        $dllPath = if ($dir) { Join-Path $dir 'SbieDll.dll' } else { $null }
        if ($dllPath -and (Test-Path $dllPath)) {
            $escaped = $dllPath.Replace('"', '""')
            Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class SbieNativeApi {
    [DllImport(@"$escaped", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.StdCall)]
    public static extern int SbieApi_EnumProcessEx(
        string box_name,
        [MarshalAs(UnmanagedType.Bool)] bool all_sessions,
        uint which_session,
        [Out] uint[] boxed_pids,
        ref uint boxed_count);
}
"@
        }
    }
}

function Get-SbieBoxPids {
    <#
    .SYNOPSIS
        Enumerates active PIDs running inside a Sandboxie box in-process via SbieDll.dll (no Start.exe spawn).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$BoxName
    )

    Initialize-SbieNativeApi
    if ('SbieNativeApi' -as [type]) {
        $buf = New-Object uint[] 512
        [uint]$cnt = 512
        $rc = [SbieNativeApi]::SbieApi_EnumProcessEx($BoxName, $true, [uint32]::MaxValue, $buf, [ref]$cnt)
        if ($rc -eq 0 -and $cnt -gt 0) {
            $limit = [Math]::Min([int]$cnt, $buf.Length)
            $out = [System.Collections.Generic.List[int]]::new($limit)
            for ($i = 0; $i -lt $limit; $i++) {
                if ($buf[$i] -gt 4) { $out.Add([int]$buf[$i]) }
            }
            return $out.ToArray()
        }
        return @()
    }

    # Fallback if SbieDll.dll is unavailable
    $startExe = Get-SbieTool -Name Start
    $lines = @(& $startExe "/box:$BoxName" /listpids 2>$null | ForEach-Object { "$_".Trim() } | Where-Object { $_ -ne '' })
    $out = [System.Collections.Generic.List[int]]::new()
    for ($i = 1; $i -lt $lines.Count; $i++) {
        [int]$p = 0
        if ([int]::TryParse($lines[$i], [ref]$p) -and $p -gt 4) { $out.Add($p) }
    }
    return $out.ToArray()
}

Export-ModuleMember -Function Get-SbieInstallDir, Get-SbieTool, Invoke-SbieIni, Get-SbieBoxNames, Test-SbieBox, `
    ConvertFrom-SbieTemplate, Install-SbieBoxFromTemplate, Expand-SbiePath, Get-SbieBoxRoot, `
    Add-SbieTempReadPath, Remove-SbieTempReadPath, Set-SbieSetting, Initialize-SbieNativeApi, Get-SbieBoxPids
