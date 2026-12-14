<#
.SYNOPSIS
    Parses captured sandbox logs (Procmon CSV, Windows Firewall log, DNS queries, Sandboxie file diff) into summary.md.
.DESCRIPTION
    Streams capture.csv (or capture_sandbox.csv on re-runs) using .NET TextFieldParser to keep memory usage low.
    In Sandboxie-Plus mode, builds lifetime-aware process instances (PID + ProcessName + [StartRow..ExitRow])
    so Windows PID reuse cannot pull host processes (like msedge.exe, agy.exe, chatterino.exe) into
    summary.md or capture_sandbox.csv.
.PARAMETER RunDir
    Path to a timestamped run directory under logs\.
.PARAMETER SandboxPidsFile
    Optional path to sandbox_pids.txt recorded during a Sandboxie-Plus run (format: "PID,ProcessName").
.PARAMETER BoxRoot
    Optional Sandboxie box root folder.
.PARAMETER IncludeSystemNoise
    Include background OS / Sandboxie infrastructure processes in summary.md.
.PARAMETER MaxItemsPerSection
    Maximum rows to display per section in summary.md (default: 150).
.EXAMPLE
    .\Parse-SandboxLog.ps1 -RunDir ".\logs\2026-12-14_20-36-54_setup.exe_sbie"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateScript({ Test-Path $_ -PathType Container })]
    [string]$RunDir,

    [Parameter(Mandatory = $false)]
    [string]$SandboxPidsFile = '',

    [Parameter(Mandatory = $false)]
    [string]$BoxRoot = '',

    [switch]$IncludeSystemNoise,

    [int]$MaxItemsPerSection = 150
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$resolvedRunDir = (Resolve-Path $RunDir).Path
$configPath = Join-Path $resolvedRunDir 'run-config.json'
$rawCsvPath = Join-Path $resolvedRunDir 'capture.csv'
$sandboxCsvPath = Join-Path $resolvedRunDir 'capture_sandbox.csv'
$fwLogPath = Join-Path $resolvedRunDir 'pfirewall.log'
$dnsCsvPath = Join-Path $resolvedRunDir 'dns_queries.csv'
$sbieDiffPath = Join-Path $resolvedRunDir 'sandboxie_file_diff.txt'
$summaryPath = Join-Path $resolvedRunDir 'summary.md'

$sourceCsvPath = if (Test-Path $rawCsvPath) { $rawCsvPath } elseif (Test-Path $sandboxCsvPath) { $sandboxCsvPath } else { $null }

$noiseProcesses = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($p in @(
    'Procmon64.exe', 'Procmon.exe', 'System', 'Idle', 'Registry', 'svchost.exe',
    'MsMpEng.exe', 'NisSrv.exe', 'MpDefenderCoreService.exe', 'SearchIndexer.exe',
    'SearchProtocolHost.exe', 'SearchFilterHost.exe', 'WmiPrvSE.exe', 'csrss.exe',
    'lsass.exe', 'services.exe', 'smss.exe', 'wininit.exe', 'winlogon.exe', 'dwm.exe',
    'fontdrvhost.exe', 'sihost.exe', 'RuntimeBroker.exe', 'Taskhostw.exe', 'ctfmon.exe',
    'conhost.exe', 'TiWorker.exe', 'TrustedInstaller.exe', 'audiodg.exe', 'spoolsv.exe'
)) {
    [void]$noiseProcesses.Add($p)
}

$sbieInfrastructureProcs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($p in @(
    'SbieSvc.exe', 'SbieCtrl.exe', 'SandMan.exe', 'Start.exe', 'SbieIni.exe',
    'SandboxieRpcSs.exe', 'SandboxieDcomLaunch.exe', 'Procmon64.exe', 'Procmon.exe'
)) {
    [void]$sbieInfrastructureProcs.Add($p)
}

function ConvertTo-CsvLine([string[]]$Fields) {
    $escaped = foreach ($f in $Fields) {
        $val = if ($null -eq $f) { '' } else { $f }
        '"' + $val.Replace('"', '""') + '"'
    }
    return ($escaped -join ',')
}

# Data collectors
$processesSeen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$processCreates = [System.Collections.Generic.List[string]]::new()
$fileWrites = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$fileDeletes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$fileReads = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$regWrites = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$regQueries = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$procmonNet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$fwEvents = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$dnsQueries = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$totalCsvRows = 0
$keptCsvRows = 0

# 1. Load metadata
$meta = $null
if (Test-Path $configPath) {
    $meta = Get-Content -Path $configPath -Raw | ConvertFrom-Json
}

$isSbieMode = ($meta -and $meta.PSObject.Properties['Mode'] -and $meta.Mode -eq 'Sandboxie-Plus')
$usePidFilter = $false
$polledSeeds = [System.Collections.Generic.List[object]]::new()

if ($SandboxPidsFile -and (Test-Path $SandboxPidsFile)) {
    $usePidFilter = $true
    foreach ($line in (Get-Content -Path $SandboxPidsFile)) {
        $t = $line.Trim()
        if ($t -match '^(\d+)(?:,(.*))?$') {
            $polledSeeds.Add([PSCustomObject]@{
                Pid         = $Matches[1]
                ProcessName = $Matches[2].Trim()
            })
        }
    }
}
elseif ($isSbieMode) {
    # Also isolate Sandboxie runs cleanly when re-parsing an existing capture_sandbox.csv
    $usePidFilter = $true
}

$keptIntervalsByPid = @{}  # pid -> List[instance]
$isolatedInstanceCount = 0

if ($sourceCsvPath) {
    Add-Type -AssemblyName Microsoft.VisualBasic

    # Pass 1 (Sandboxie mode): track process-instance lifetimes (PID + ProcessName + [StartRow..EndRow])
    # to eliminate Windows PID-reuse false positives and host watcher leaks.
    if ($usePidFilter) {
        $instances = [System.Collections.Generic.List[object]]::new()
        $activeByPid = @{}         # pid -> current open instance
        $instancesByPid = @{}      # pid -> List[instance]
        $pendingCreates = [System.Collections.Generic.List[object]]::new()

        $startLaunchPid = if ($meta -and $meta.PSObject.Properties['StartLaunchPid'] -and $meta.StartLaunchPid) { [string]$meta.StartLaunchPid } else { '' }
        $targetLeaf = if ($meta -and $meta.PSObject.Properties['TargetFileName']) { [string]$meta.TargetFileName } else { '' }
        $hostTargetPath = if ($meta -and $meta.PSObject.Properties['HostTargetPath']) { [string]$meta.HostTargetPath } else { '' }
        $boxNameMeta = if ($meta -and $meta.PSObject.Properties['BoxName']) { [string]$meta.BoxName } else { '' }

        $p1 = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new($sourceCsvPath)
        $p1.TextFieldType = [Microsoft.VisualBasic.FileIO.FieldType]::Delimited
        $p1.SetDelimiters(',')
        $p1.HasFieldsEnclosedInQuotes = $true
        try {
            if (-not $p1.EndOfData) {
                $h1 = $p1.ReadFields()
                $c1 = @{}
                for ($i = 0; $i -lt $h1.Length; $i++) { $c1[$h1[$i].Trim()] = $i }

                $iProc = if ($c1.ContainsKey('Process Name')) { $c1['Process Name'] } else { -1 }
                $iPid = if ($c1.ContainsKey('PID')) { $c1['PID'] } else { -1 }
                $iParentPid = if ($c1.ContainsKey('Parent PID')) { $c1['Parent PID'] } else { -1 }
                $iOp = if ($c1.ContainsKey('Operation')) { $c1['Operation'] } else { -1 }
                $iPath = if ($c1.ContainsKey('Path')) { $c1['Path'] } else { -1 }
                $iDetail = if ($c1.ContainsKey('Detail')) { $c1['Detail'] } else { -1 }

                $rowIdx = 0
                while (-not $p1.EndOfData) {
                    try { $f = $p1.ReadFields() } catch { continue }
                    $rowIdx++
                    if ($iOp -lt 0 -or $iPid -lt 0 -or $f.Length -le [Math]::Max($iOp, $iPid)) { continue }

                    $pidVal = $f[$iPid].Trim()
                    if ($pidVal -notmatch '^\d+$') { continue }
                    $procVal = if ($iProc -ge 0 -and $f.Length -gt $iProc) { $f[$iProc].Trim() } else { '' }
                    $opVal = $f[$iOp]
                    $pathVal = if ($iPath -ge 0 -and $f.Length -gt $iPath) { $f[$iPath] } else { '' }
                    $parentVal = if ($iParentPid -ge 0 -and $f.Length -gt $iParentPid) { $f[$iParentPid].Trim() } else { '' }
                    $detailVal = if ($iDetail -ge 0 -and $f.Length -gt $iDetail) { $f[$iDetail] } else { '' }

                    $curInst = if ($activeByPid.ContainsKey($pidVal)) { $activeByPid[$pidVal] } else { $null }
                    $needNew = (-not $curInst) -or ($opVal -eq 'Process Start') -or ($curInst.ProcessName -ine $procVal)

                    if ($needNew) {
                        if ($curInst) {
                            $curInst.EndRow = $rowIdx - 1
                        }
                        $parentInstId = -1
                        if ($parentVal -match '^\d+$' -and $activeByPid.ContainsKey($parentVal)) {
                            $parentInstId = $activeByPid[$parentVal].Id
                        }
                        $newInst = [PSCustomObject]@{
                            Id           = $instances.Count
                            Pid          = $pidVal
                            ProcessName  = $procVal
                            ParentPid    = $parentVal
                            ParentInstId = $parentInstId
                            StartRow     = $rowIdx
                            EndRow       = [int]::MaxValue
                            IsRootSeed   = $false
                        }
                        $instances.Add($newInst)
                        $activeByPid[$pidVal] = $newInst
                        if (-not $instancesByPid.ContainsKey($pidVal)) {
                            $instancesByPid[$pidVal] = [System.Collections.Generic.List[object]]::new()
                        }
                        $instancesByPid[$pidVal].Add($newInst)
                        $curInst = $newInst
                    }

                    if ($opVal -eq 'Process Create' -and $detailVal -match 'PID:\s*(\d+)') {
                        $childPid = $Matches[1]
                        $pendingCreates.Add([PSCustomObject]@{
                            ParentInstId = $curInst.Id
                            ParentProc   = $procVal
                            ParentPid    = $pidVal
                            ChildPid     = $childPid
                            CreateRow    = $rowIdx
                            Path         = $pathVal
                            Detail       = $detailVal
                        })
                    }

                    if ($opVal -eq 'Process Exit') {
                        $curInst.EndRow = $rowIdx
                        [void]$activeByPid.Remove($pidVal)
                    }
                }
            }
        }
        finally {
            $p1.Close()
            $p1.Dispose()
        }

        # Link Process Create edges to the exact matching child instance (first instance starting at/after CreateRow)
        $childEdgesByInst = @{}  # parentInstId -> List[childInstId]
        foreach ($pc in $pendingCreates) {
            if (-not $instancesByPid.ContainsKey($pc.ChildPid)) { continue }
            $targetChild = $null
            foreach ($cand in $instancesByPid[$pc.ChildPid]) {
                if ($cand.StartRow -ge $pc.CreateRow) {
                    $targetChild = $cand
                    break
                }
            }
            if (-not $targetChild) {
                # If the child's first logged event was slightly before Process Create timestamp ordering
                foreach ($cand in $instancesByPid[$pc.ChildPid]) {
                    if ($cand.EndRow -ge $pc.CreateRow -and $cand.ParentPid -eq $pc.ParentPid) {
                        $targetChild = $cand
                        break
                    }
                }
            }
            if ($targetChild -and -not $sbieInfrastructureProcs.Contains($pc.ParentProc)) {
                if (-not $childEdgesByInst.ContainsKey($pc.ParentInstId)) {
                    $childEdgesByInst[$pc.ParentInstId] = [System.Collections.Generic.List[int]]::new()
                }
                $childEdgesByInst[$pc.ParentInstId].Add($targetChild.Id)
            }
        }

        # Also link ParentInstId -> ChildId (for Process Start events where ParentInstId was active)
        foreach ($inst in $instances) {
            if ($inst.ParentInstId -ge 0) {
                $parentObj = $instances[$inst.ParentInstId]
                if (-not $sbieInfrastructureProcs.Contains($parentObj.ProcessName)) {
                    if (-not $childEdgesByInst.ContainsKey($parentObj.Id)) {
                        $childEdgesByInst[$parentObj.Id] = [System.Collections.Generic.List[int]]::new()
                    }
                    if (-not $childEdgesByInst[$parentObj.Id].Contains($inst.Id)) {
                        $childEdgesByInst[$parentObj.Id].Add($inst.Id)
                    }
                }
            }
        }

        # Seed root sandbox instances strictly
        $keptIds = [System.Collections.Generic.HashSet[int]]::new()
        $queue = [System.Collections.Generic.Queue[int]]::new()

        $seedInstance = {
            param([object]$InstObj)
            if ($InstObj -and -not $sbieInfrastructureProcs.Contains($InstObj.ProcessName)) {
                if ($keptIds.Add($InstObj.Id)) {
                    $InstObj.IsRootSeed = $true
                    $queue.Enqueue($InstObj.Id)
                }
            }
        }

        # Seed 1: Exact Start.exe -> target Process Create event
        foreach ($pc in $pendingCreates) {
            if ($pc.ParentProc -ieq 'Start.exe') {
                $matchesLaunch = $false
                if ($startLaunchPid -and $pc.ParentPid -eq $startLaunchPid) {
                    $matchesLaunch = $true
                }
                elseif ($targetLeaf -and ($pc.Path -like "*$targetLeaf" -or $pc.Detail -like "*$targetLeaf*")) {
                    $matchesLaunch = $true
                }
                elseif ($hostTargetPath -and $pc.Detail -like "*$hostTargetPath*") {
                    $matchesLaunch = $true
                }

                if ($matchesLaunch -and $instancesByPid.ContainsKey($pc.ChildPid)) {
                    foreach ($cand in $instancesByPid[$pc.ChildPid]) {
                        if ($cand.StartRow -ge $pc.CreateRow) {
                            & $seedInstance $cand
                            break
                        }
                    }
                }
            }
        }

        # Seed 2: Polled (PID, ProcessName) pairs from SbieDll.dll /listpids
        foreach ($seed in $polledSeeds) {
            if (-not $instancesByPid.ContainsKey($seed.Pid)) { continue }
            foreach ($cand in $instancesByPid[$seed.Pid]) {
                if ([string]::IsNullOrWhiteSpace($seed.ProcessName) -or $cand.ProcessName -ieq $seed.ProcessName) {
                    & $seedInstance $cand
                }
            }
        }

        # Seed 3 (last-resort fallback if no Start.exe Process Create or polled seed matched)
        if ($keptIds.Count -eq 0 -and $targetLeaf) {
            foreach ($inst in $instances) {
                if ($inst.ProcessName -ieq $targetLeaf) {
                    & $seedInstance $inst
                }
            }
        }

        # Expand strictly downward along sandboxed parent->child process instances
        while ($queue.Count -gt 0) {
            $curId = $queue.Dequeue()
            if ($childEdgesByInst.ContainsKey($curId)) {
                foreach ($childId in $childEdgesByInst[$curId]) {
                    $childObj = $instances[$childId]
                    if (-not $sbieInfrastructureProcs.Contains($childObj.ProcessName)) {
                        if ($keptIds.Add($childId)) {
                            $queue.Enqueue($childId)
                        }
                    }
                }
            }
        }

        $isolatedInstanceCount = $keptIds.Count
        foreach ($id in $keptIds) {
            $inst = $instances[$id]
            if (-not $keptIntervalsByPid.ContainsKey($inst.Pid)) {
                $keptIntervalsByPid[$inst.Pid] = [System.Collections.Generic.List[object]]::new()
            }
            $keptIntervalsByPid[$inst.Pid].Add($inst)
        }
    }

    # Pass 2: Stream-parse CSV & write clean capture_sandbox.csv
    $writeSandboxCsv = ($sourceCsvPath -eq $rawCsvPath)
    $tempCleanCsvPath = "$sandboxCsvPath.tmp"
    $csvWriter = $null
    $parser = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new($sourceCsvPath)
    $parser.TextFieldType = [Microsoft.VisualBasic.FileIO.FieldType]::Delimited
    $parser.SetDelimiters(',')
    $parser.HasFieldsEnclosedInQuotes = $true

    try {
        if (-not $parser.EndOfData) {
            $headers = $parser.ReadFields()
            $colIdx = @{}
            for ($i = 0; $i -lt $headers.Length; $i++) {
                $colIdx[$headers[$i].Trim()] = $i
            }

            if ($writeSandboxCsv) {
                $csvWriter = [System.IO.StreamWriter]::new($tempCleanCsvPath, $false, [System.Text.Encoding]::UTF8)
                $csvWriter.WriteLine((ConvertTo-CsvLine $headers))
            }

            $idxProc = if ($colIdx.ContainsKey('Process Name')) { $colIdx['Process Name'] } else { -1 }
            $idxPid = if ($colIdx.ContainsKey('PID')) { $colIdx['PID'] } else { -1 }
            $idxOp = if ($colIdx.ContainsKey('Operation')) { $colIdx['Operation'] } else { -1 }
            $idxPath = if ($colIdx.ContainsKey('Path')) { $colIdx['Path'] } else { -1 }
            $idxRes = if ($colIdx.ContainsKey('Result')) { $colIdx['Result'] } else { -1 }
            $idxDetail = if ($colIdx.ContainsKey('Detail')) { $colIdx['Detail'] } else { -1 }

            $rowIdx = 0
            while (-not $parser.EndOfData) {
                try {
                    $fields = $parser.ReadFields()
                }
                catch {
                    continue
                }
                $rowIdx++
                $totalCsvRows++

                if ($idxProc -lt 0 -or $idxOp -lt 0 -or $idxPath -lt 0 -or $fields.Length -le [Math]::Max($idxPath, $idxOp)) {
                    continue
                }

                $procName = $fields[$idxProc]
                $pidStr = if ($idxPid -ge 0 -and $fields.Length -gt $idxPid) { $fields[$idxPid].Trim() } else { '' }

                if ($usePidFilter) {
                    if (-not $keptIntervalsByPid.ContainsKey($pidStr)) {
                        continue
                    }
                    $matched = $false
                    foreach ($iv in $keptIntervalsByPid[$pidStr]) {
                        if ($rowIdx -ge $iv.StartRow -and $rowIdx -le $iv.EndRow -and $iv.ProcessName -ieq $procName) {
                            $matched = $true
                            break
                        }
                    }
                    if (-not $matched) {
                        continue
                    }
                }
                elseif (-not $IncludeSystemNoise -and $noiseProcesses.Contains($procName)) {
                    continue
                }

                $op = $fields[$idxOp]
                $path = $fields[$idxPath]
                $detail = if ($idxDetail -ge 0 -and $fields.Length -gt $idxDetail) { $fields[$idxDetail] } else { '' }
                $res = if ($idxRes -ge 0 -and $fields.Length -gt $idxRes) { $fields[$idxRes] } else { '' }

                # Ignore sandbox log folder writes from bootstrap
                if ($path -like 'C:\SandboxLogs\*') { continue }

                $keptCsvRows++
                if ($csvWriter) {
                    $csvWriter.WriteLine((ConvertTo-CsvLine $fields))
                }

                [void]$processesSeen.Add($procName)

                switch -Wildcard ($op) {
                    'Process Create' {
                        $processCreates.Add("$procName -> $path ($detail)")
                    }
                    'WriteFile' {
                        [void]$fileWrites.Add("$procName | $path")
                    }
                    'CreateFile' {
                        if ($detail -match 'Generic Write|Write Data|Overwrite|Create' -and $res -eq 'SUCCESS') {
                            [void]$fileWrites.Add("$procName | $path")
                        }
                    }
                    'SetDispositionInformationFile' {
                        if ($detail -match 'Delete:\s*True') {
                            [void]$fileDeletes.Add("$procName | $path")
                        }
                    }
                    'SetRenameInformationFile' {
                        [void]$fileWrites.Add("$procName | RENAME | $path")
                    }
                    'ReadFile' {
                        [void]$fileReads.Add("$procName | $path")
                    }
                    'RegSetValue' {
                        [void]$regWrites.Add("$procName | SET | $path")
                    }
                    'RegCreateKey' {
                        if ($detail -match 'Disposition:\s*REG_CREATED_NEW_KEY') {
                            [void]$regWrites.Add("$procName | CREATE | $path")
                        }
                    }
                    'RegDeleteValue' {
                        [void]$regWrites.Add("$procName | DELETE | $path")
                    }
                    'RegDeleteKey' {
                        [void]$regWrites.Add("$procName | DELETE | $path")
                    }
                    'RegQueryValue' {
                        [void]$regQueries.Add("$procName | $path")
                    }
                    'TCP *' {
                        [void]$procmonNet.Add("$procName | $op | $path | $res")
                    }
                    'UDP *' {
                        [void]$procmonNet.Add("$procName | $op | $path | $res")
                    }
                }
            }
        }
    }
    finally {
        $parser.Close()
        $parser.Dispose()
        if ($csvWriter) {
            $csvWriter.Flush()
            $csvWriter.Close()
            $csvWriter.Dispose()
            if (Test-Path $tempCleanCsvPath) {
                Move-Item -Path $tempCleanCsvPath -Destination $sandboxCsvPath -Force
            }
        }
    }
}

# 3. Parse Windows Firewall log (pfirewall.log)
if (Test-Path $fwLogPath) {
    $fwFields = @()
    $reader = [System.IO.StreamReader]::new($fwLogPath)
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            if ($line.StartsWith('#Fields:')) {
                $fwFields = ($line.Substring(8).Trim() -split '\s+')
                continue
            }
            if ($line.StartsWith('#')) { continue }

            $parts = $line.Trim() -split '\s+'
            if ($fwFields.Count -gt 0 -and $parts.Count -ge 8) {
                $idxAction = [Array]::IndexOf($fwFields, 'action')
                $idxProto = [Array]::IndexOf($fwFields, 'protocol')
                $idxDstIp = [Array]::IndexOf($fwFields, 'dst-ip')
                $idxDstPort = [Array]::IndexOf($fwFields, 'dst-port')
                $idxPathDir = [Array]::IndexOf($fwFields, 'path')

                if ($idxAction -ge 0 -and $idxDstIp -ge 0 -and $idxDstPort -ge 0) {
                    $action = $parts[$idxAction]
                    $proto = if ($idxProto -ge 0) { $parts[$idxProto] } else { '?' }
                    $dstIp = $parts[$idxDstIp]
                    $dstPort = $parts[$idxDstPort]
                    $dir = if ($idxPathDir -ge 0 -and $parts.Count -gt $idxPathDir) { $parts[$idxPathDir] } else { '' }
                    if ($dir -eq 'SEND' -or [string]::IsNullOrEmpty($dir)) {
                        [void]$fwEvents.Add("$action | $proto | ${dstIp}:${dstPort}")
                    }
                }
            }
        }
    }
    finally {
        $reader.Close()
        $reader.Dispose()
    }
}

# 4. Parse DNS Client queries (dns_queries.csv)
if (Test-Path $dnsCsvPath) {
    $dnsRows = Import-Csv -Path $dnsCsvPath
    foreach ($row in $dnsRows) {
        if (-not [string]::IsNullOrWhiteSpace($row.QueryName)) {
            $status = if ($row.QueryStatus) { $row.QueryStatus } else { 'queried' }
            [void]$dnsQueries.Add("$($row.QueryName) (Status: $status)")
        }
    }
}

# 5. Load Sandboxie file diff if present
$sbieFiles = @()
if (Test-Path $sbieDiffPath) {
    $sbieFiles = @(Get-Content -Path $sbieDiffPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

# Helper to format bounded markdown list
function Format-MdList([string[]]$Items, [int]$Limit, [string]$EmptyMessage) {
    if (-not $Items -or $Items.Count -eq 0) {
        return "_${EmptyMessage}_`r`n"
    }
    $sorted = @($Items | Sort-Object -Unique)
    $sb = [System.Text.StringBuilder]::new()
    $shown = [Math]::Min($sorted.Count, $Limit)
    for ($i = 0; $i -lt $shown; $i++) {
        [void]$sb.AppendLine("- ``$($sorted[$i])``")
    }
    if ($sorted.Count -gt $Limit) {
        [void]$sb.AppendLine("- _... and $($sorted.Count - $Limit) more (see capture_sandbox.csv in this folder)_")
    }
    return $sb.ToString()
}

# Build summary.md
$md = [System.Text.StringBuilder]::new()
[void]$md.AppendLine("# Sandbox Activity Report")
[void]$md.AppendLine("")

if ($meta) {
    $netPolicy = if ($meta.AllowNetwork) { 'Allowed (Logged)' } else { 'Blocked (Attempts Logged)' }
    [void]$md.AppendLine("| Field | Value |")
    [void]$md.AppendLine("| :--- | :--- |")
    [void]$md.AppendLine("| **Mode** | $($meta.Mode) |")
    if ($meta.PSObject.Properties['BoxName']) {
        [void]$md.AppendLine("| **Sandboxie Box** | $($meta.BoxName) |")
    }
    [void]$md.AppendLine("| **Target** | ``$($meta.HostTargetPath)`` |")
    [void]$md.AppendLine("| **Arguments** | ``$($meta.Arguments)`` |")
    [void]$md.AppendLine("| **Network Policy** | $netPolicy |")
    [void]$md.AppendLine("| **Timestamp** | $($meta.Timestamp) |")
    if ($totalCsvRows -gt 0) {
        [void]$md.AppendLine("| **Procmon Events Parsed** | $keptCsvRows kept (of $totalCsvRows raw) |")
    }
    if ($usePidFilter) {
        [void]$md.AppendLine("| **Sandboxed Processes Isolated** | $isolatedInstanceCount |")
    }
    [void]$md.AppendLine("")
}

[void]$md.AppendLine("## 1. Network Activity")
[void]$md.AppendLine("")
[void]$md.AppendLine("### DNS Queries Attempted ($($dnsQueries.Count))")
[void]$md.AppendLine((Format-MdList -Items @($dnsQueries) -Limit $MaxItemsPerSection -EmptyMessage 'No DNS queries captured.'))

[void]$md.AppendLine("### Firewall Connections (DROP / ALLOW) ($($fwEvents.Count))")
[void]$md.AppendLine((Format-MdList -Items @($fwEvents) -Limit $MaxItemsPerSection -EmptyMessage 'No firewall packet events captured.'))

[void]$md.AppendLine("### Procmon Socket Activity ($($procmonNet.Count))")
[void]$md.AppendLine((Format-MdList -Items @($procmonNet) -Limit $MaxItemsPerSection -EmptyMessage 'No Procmon TCP/UDP events captured.'))

[void]$md.AppendLine("## 2. Processes")
[void]$md.AppendLine("")
[void]$md.AppendLine("### Distinct Active Processes ($($processesSeen.Count))")
[void]$md.AppendLine((Format-MdList -Items @($processesSeen) -Limit $MaxItemsPerSection -EmptyMessage 'No Procmon process data.'))

[void]$md.AppendLine("### Process Creation Events ($($processCreates.Count))")
[void]$md.AppendLine((Format-MdList -Items @($processCreates) -Limit $MaxItemsPerSection -EmptyMessage 'No child process creations captured.'))

[void]$md.AppendLine("## 3. Filesystem Activity")
[void]$md.AppendLine("")
if ($sbieFiles.Count -gt 0) {
    [void]$md.AppendLine("### Files Created / Modified in Sandboxie Box ($($sbieFiles.Count))")
    [void]$md.AppendLine((Format-MdList -Items $sbieFiles -Limit $MaxItemsPerSection -EmptyMessage 'No files modified in Sandboxie box.'))
}
[void]$md.AppendLine("### Procmon File Writes / Creations ($($fileWrites.Count))")
[void]$md.AppendLine((Format-MdList -Items @($fileWrites) -Limit $MaxItemsPerSection -EmptyMessage 'No Procmon file writes captured.'))

[void]$md.AppendLine("### Procmon File Deletions ($($fileDeletes.Count))")
[void]$md.AppendLine((Format-MdList -Items @($fileDeletes) -Limit $MaxItemsPerSection -EmptyMessage 'No Procmon file deletions captured.'))

if ($fileReads.Count -gt 0) {
    [void]$md.AppendLine("### Procmon File Reads ($($fileReads.Count))")
    [void]$md.AppendLine((Format-MdList -Items @($fileReads) -Limit $MaxItemsPerSection -EmptyMessage 'No Procmon file reads captured.'))
}

[void]$md.AppendLine("## 4. Registry Modifications ($($regWrites.Count))")
[void]$md.AppendLine("")
[void]$md.AppendLine((Format-MdList -Items @($regWrites) -Limit $MaxItemsPerSection -EmptyMessage 'No Procmon registry modifications captured.'))

if ($regQueries.Count -gt 0) {
    [void]$md.AppendLine("")
    [void]$md.AppendLine("## 5. Registry Queries ($($regQueries.Count))")
    [void]$md.AppendLine("")
    [void]$md.AppendLine((Format-MdList -Items @($regQueries) -Limit $MaxItemsPerSection -EmptyMessage 'No Procmon registry queries captured.'))
}

Set-Content -Path $summaryPath -Value $md.ToString() -Encoding UTF8

Write-Host "`n=== Sandbox Report Generated ===" -ForegroundColor Green
Write-Host "  Summary   : $summaryPath"
if (Test-Path $sandboxCsvPath) {
    Write-Host "  Clean CSV : $sandboxCsvPath ($keptCsvRows row(s))"
}
Write-Host "  DNS       : $($dnsQueries.Count) unique domain(s)"
Write-Host "  Firewall  : $($fwEvents.Count) unique destination(s)"
Write-Host "  FileWrites: $($fileWrites.Count) Procmon / $($sbieFiles.Count) Sandboxie"
Write-Host "  RegWrites : $($regWrites.Count) unique key change(s)"
