# SandTrace

A lightweight, dual-mode Windows 11 sandbox and behavior-auditing toolkit for running untrusted or semi-trusted programs and installers while logging **network activity (DNS queries, firewall drops/allows, socket calls)**, **filesystem changes**, **registry modifications**, and **spawned processes**.

---

## Two Modes

| Mode | Launcher | Isolation | Startup | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **Windows Sandbox** | `Run-InWindowsSandbox.ps1` | Disposable Hyper-V micro-VM | ~5–10 s | Unknown binaries, strict isolation, automated Procmon + Firewall + DNS logs |
| **Sandboxie-Plus** | `Run-InSandboxie.ps1` | Hardened kernel sandbox (`AuditOffline` / `AuditOnline`) | <1 s | Quick daily runs, large network-share installers (runs in-place), apps needing host runtimes |

---

## Prerequisites

- **Windows 11 Pro / Enterprise / Education** (64-bit; required for Windows Sandbox).
- **PowerShell 7+** (`pwsh`) recommended (Windows PowerShell 5.1 is also supported for setup).
- **`winget`** (built into Windows 11) to install Sandboxie-Plus.
- **Python 3** *(optional, recommended)* — enables automatic generation of capture-time Procmon `.pmc` filters (`tools\New-ProcmonFilter.py`). Without Python, Procmon falls back to unfiltered capture.

---

## One-Time Setup

Clone this repository into a local NTFS folder (preferably **outside OneDrive** so Sandboxie box hives don't trigger sync locks), then run the prerequisite installer in an **Administrator PowerShell** prompt from the repo root:

```powershell
Start-Process pwsh -Verb RunAs -ArgumentList '-NoExit','-File',"$PWD\setup\Install-Prerequisites.ps1"
```

This will:
1. Download Sysinternals `Procmon64.exe` into `tools\` (signed by Microsoft).
2. Enable **Windows Sandbox** (`Containers-DisposableClientVM`) — **requires 1 reboot**.
3. Install **Sandboxie-Plus** via `winget` and configure the privacy-hardened `AuditOffline` and `AuditOnline` boxes using `SbieIni.exe`.

### Setup Switches
- `-ToolsOnly` — only downloads `Procmon64.exe` (no Administrator elevation required).
- `-SandboxieBoxesOnly` — only creates/updates `AuditOffline` and `AuditOnline` (safe to re-run after moving the repo or editing `sandboxie\AuditBoxes.ini`).
- `-BoxRoot <path>` — stores Sandboxie box files in a custom local NTFS folder instead of `<repo>\boxes` (useful if you cloned into OneDrive).
- `-SkipWindowsSandbox` / `-SkipSandboxie` — skip either component.

---

## Everyday Usage

### Option 1: Windows Sandbox (Strict VM Isolation)

```powershell
# Default: outbound internet BLOCKED by guest firewall, DNS queries & blocked IPs logged
.\Run-InWindowsSandbox.ps1 -TargetPath "C:\Downloads\SomeInstaller.exe"

# Allow outbound internet (still logged)
.\Run-InWindowsSandbox.ps1 -TargetPath "C:\Downloads\SomeInstaller.exe" -AllowNetwork

# Portable app with sibling DLLs/assets in the same folder
.\Run-InWindowsSandbox.ps1 -TargetPath "C:\Tools\MyApp\MyApp.exe" -MapParentFolder

# Keep filtered capture.pml and include ReadFile / RegQueryValue events
.\Run-InWindowsSandbox.ps1 -TargetPath "C:\Downloads\SomeInstaller.exe" -KeepPml -IncludeReads
```

When finished interacting with the app inside the VM, press **ENTER** in the guest monitor console to flush Procmon and DNS logs, then close the Windows Sandbox window. A `summary.md` report is generated automatically under `logs\<timestamp>_<app>_wsb\`.

### Option 2: Sandboxie-Plus (Fast Daily Runs & Network Shares)

```powershell
# Default: runs in AuditOffline (WFP blocks internet, personal folders read-blocked)
.\Run-InSandboxie.ps1 -TargetPath "C:\Downloads\SomeTool.exe" -CleanBefore

# Allow internet (runs in AuditOnline)
.\Run-InSandboxie.ps1 -TargetPath "C:\Downloads\SomeTool.exe" -AllowNetwork -CleanBefore

# Also capture host-side Procmon (requires elevated PowerShell)
.\Run-InSandboxie.ps1 -TargetPath "C:\Downloads\SomeTool.exe" -CleanBefore -WithProcmon

# Run directly from a network share (no local copy; temporary read-only access removed on exit)
.\Run-InSandboxie.ps1 -TargetPath "N:\SomeApp\setup.exe" -AllowParentFolder -CleanBefore -WithProcmon

# Stubborn installer that still fails under FakeAdminRights=y (restores DropAdminRights=y on exit)
.\Run-InSandboxie.ps1 -TargetPath "N:\SomeApp\setup.exe" -AllowAdminInBox -CleanBefore -WithProcmon

# Retain filtered capture.pml and/or include ReadFile & RegQueryValue events
.\Run-InSandboxie.ps1 -TargetPath "N:\SomeApp\setup.exe" -CleanBefore -WithProcmon -KeepPml -IncludeReads
```

> **Tip:** Open **SandMan.exe** → **View → Trace Logging** during a Sandboxie run to watch live file, registry, and blocked network access attempts.

---

## How SandTrace Keeps Logs Small & Isolated

- **Capture-time `.pmc` filtering (`DestructiveFilter = 1`)**: By default, `tools\New-ProcmonFilter.py` configures Procmon to drop read/query noise and capture only process lifecycles, network sockets (`TCP *` / `UDP *`), file mutations (`CreateFile`, `WriteFile`, `SetDispositionInformationFile`, `SetRenameInformationFile`), and registry mutations (`RegCreateKey`, `RegSetValue`, `RegDeleteKey`, `RegDeleteValue`), plus excludes noisy host apps. Pass `-IncludeReads` to also log `ReadFile` and `RegQueryValue`.
- **Lifetime-aware Sandboxie PID isolation**: During Sandboxie runs, `Run-InSandboxie.ps1` enumerates sandboxed processes in-process via `SbieDll.dll` (`SbieApi_EnumProcessEx`) and `Parse-SandboxLog.ps1` tracks `(PID, ProcessName, [StartRow..EndRow])` lifetimes so Windows PID reuse and host background apps never leak into `summary.md` or `capture_sandbox.csv`.
- **No raw bloat by default**: Large raw `capture.pml` and `capture.csv` files are deleted automatically once `summary.md` and `capture_sandbox.csv` are written. Pass `-KeepPml` if you want to open `capture.pml` in the Procmon GUI.

---

## Output Artifacts (`logs\<run>\`)

- `summary.md` — Structured Markdown report of DNS queries, firewall connections, socket activity, spawned processes, filesystem changes, and registry modifications.
- `capture_sandbox.csv` — Compact CSV containing only filtered events from sandboxed processes.
- `capture.pml` — Filtered Procmon capture *(only kept when `-KeepPml` is passed)*.
- `pfirewall.log`, `dns_queries.csv` — Windows Firewall and DNS Client Operational logs *(Windows Sandbox mode)*.
- `sandboxie_file_diff.txt` — List of files created/modified inside the Sandboxie box *(Sandboxie mode)*.

To regenerate `summary.md` from an existing run folder (for example, with a higher item cap):

```powershell
.\Parse-SandboxLog.ps1 -RunDir ".\logs\<run_folder>" -MaxItemsPerSection 300
```

---

## Privacy & Security Notes

- Both `AuditOffline` and `AuditOnline` in `sandboxie\AuditBoxes.ini` enable `DropAdminRights=y` + `FakeAdminRights=y`, block network shares (`BlockNetworkFiles=y`, with temporary single-run read-only exceptions only for the launched share target), and block read access to `%Personal%`, `%Desktop%`, `.ssh`, `.aws`, `.gnupg`, Chrome/Edge/Firefox profiles, and SandTrace's `logs\` folder.
- Sandboxie-Plus shares the host Windows kernel; for truly untrusted or potentially malicious binaries, use **Windows Sandbox** (`Run-InWindowsSandbox.ps1`) or a dedicated VM.

---

## License

[MIT](LICENSE)
