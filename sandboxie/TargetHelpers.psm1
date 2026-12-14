<#
.SYNOPSIS
    Helpers for resolving target executable paths, including mapped network drives in elevated prompts.
#>

Set-StrictMode -Version Latest

function ConvertTo-UncPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Path
    )

    $trimmed = $Path.Trim()
    if ($trimmed -like '\\*') {
        return $trimmed
    }

    if ($trimmed -match '^([A-Za-z]):(.*)$') {
        $drive = $Matches[1].ToUpperInvariant()
        $rest = $Matches[2]

        # 1. Check persistent HKCU:\Network\<Drive> (accessible from both normal and elevated UAC sessions)
        $regKey = "HKCU:\Network\$drive"
        if (Test-Path $regKey) {
            $remote = (Get-ItemProperty -Path $regKey -Name RemotePath -ErrorAction SilentlyContinue).RemotePath
            if (-not [string]::IsNullOrWhiteSpace($remote)) {
                return ($remote.TrimEnd('\') + $rest)
            }
        }

        # 2. Fallback to current-session WMI mapping (non-persistent net use)
        $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='${drive}:'" -ErrorAction SilentlyContinue
        if ($disk -and $disk.DriveType -eq 4 -and -not [string]::IsNullOrWhiteSpace($disk.ProviderName)) {
            return ($disk.ProviderName.TrimEnd('\') + $rest)
        }
    }

    return $null
}

function Test-IsNetworkPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Path
    )

    $trimmed = $Path.Trim()
    if ($trimmed -like '\\*') {
        return $true
    }

    if ($trimmed -match '^([A-Za-z]):') {
        $drive = $Matches[1].ToUpperInvariant()
        if (Test-Path "HKCU:\Network\$drive") {
            return $true
        }
        $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='${drive}:'" -ErrorAction SilentlyContinue
        if ($disk -and $disk.DriveType -eq 4) {
            return $true
        }
    }

    return $false
}

function Resolve-TargetPath {
    <#
    .SYNOPSIS
        Resolves a target file path, automatically converting invisible mapped drive letters to UNC paths.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Path
    )

    $original = $Path.Trim()

    if (Test-Path -LiteralPath $original -PathType Leaf) {
        $resolved = (Resolve-Path -LiteralPath $original).ProviderPath
        $isNet = Test-IsNetworkPath -Path $resolved
        $unc = if ($isNet) {
            $u = ConvertTo-UncPath -Path $resolved
            if ($u) { $u } else { $resolved }
        }
        else {
            $null
        }

        return [PSCustomObject]@{
            OriginalPath  = $original
            ResolvedPath  = $resolved
            UncPath       = $unc
            IsNetworkPath = $isNet
        }
    }

    # Not directly visible — check if it's a mapped drive letter hidden from an elevated UAC session
    if ($original -match '^([A-Za-z]):') {
        $drive = $Matches[1].ToUpperInvariant()
        $unc = ConvertTo-UncPath -Path $original
        if ($unc) {
            if (Test-Path -LiteralPath $unc -PathType Leaf) {
                return [PSCustomObject]@{
                    OriginalPath  = $original
                    ResolvedPath  = $unc
                    UncPath       = $unc
                    IsNetworkPath = $true
                }
            }
            throw "Target file not found: '$original' (resolved mapped drive ${drive}: to '$unc', which was also not found or inaccessible)."
        }

        if (-not (Test-Path "${drive}:\")) {
            throw "Target file not found: '$original'. Drive ${drive}: is not visible in this session (mapped drives from a standard prompt are hidden in Administrator prompts unless persistent). Use the full UNC path (\\server\share\...) instead."
        }
    }

    throw "Target file not found: '$original'."
}

Export-ModuleMember -Function ConvertTo-UncPath, Test-IsNetworkPath, Resolve-TargetPath
