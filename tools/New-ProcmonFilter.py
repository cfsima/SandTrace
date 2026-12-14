"""Generate a Sysinternals Process Monitor (.pmc) configuration file.

Uses the documented PMC binary record format (no external dependencies):
each record is [total_size, 0x10, 0x10 + len(name_utf16z), len(data), name_utf16z, data].
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

# Column IDs (from Sysinternals Process Monitor / procmon-parser consts)
COL_PROCESS_NAME = 0x9C75
COL_PID = 0x9C76
COL_OPERATION = 0x9C77
COL_RESULT = 0x9C78
COL_DETAIL = 0x9C79
COL_PATH = 0x9C87
COL_TIME_OF_DAY = 0x9C8E
COL_EVENT_CLASS = 0x9C92
COL_PARENT_PID = 0x9C97

# Relations
REL_IS = 0
REL_BEGINS_WITH = 4

# Actions
ACT_EXCLUDE = 0
ACT_INCLUDE = 1

DEFAULT_EXCLUDE_PROCESSES = (
    "Procmon.exe",
    "Procmon64.exe",
    "System",
    "Idle",
)

# Known noisy host desktop/AV/shell apps excluded in host-mode (Sandboxie).
# Customize this tuple for your own environment if needed.
HOST_NOISE_PROCESSES = (
    "MsMpEng.exe",
    "NisSrv.exe",
    "MpDefenderCoreService.exe",
    "SearchIndexer.exe",
    "SearchProtocolHost.exe",
    "SearchFilterHost.exe",
    "Everything.exe",
    "lghub_agent.exe",
    "lghub_system_tray.exe",
    "lghub_updater.exe",
    "OneDrive.exe",
    "OneDrive.Sync.Service.exe",
    "FileCoAuth.exe",
    "Spotify.exe",
    "steam.exe",
    "steamservice.exe",
    "steamwebhelper.exe",
    "chatterino.exe",
    "dopus.exe",
    "dopusrt.exe",
    "Antigravity.exe",
    "agy.exe",
    "language_server.exe",
    "NVIDIA Overlay.exe",
    "nvcontainer.exe",
    "NVDisplay.Container.exe",
)

DEFAULT_INCLUDE_OPERATIONS = (
    (REL_IS, "Process Create"),
    (REL_IS, "Process Start"),
    (REL_IS, "Process Exit"),
    (REL_IS, "CreateFile"),
    (REL_IS, "WriteFile"),
    (REL_IS, "SetDispositionInformationFile"),
    (REL_IS, "SetRenameInformationFile"),
    (REL_IS, "RegCreateKey"),
    (REL_IS, "RegSetValue"),
    (REL_IS, "RegDeleteKey"),
    (REL_IS, "RegDeleteValue"),
    (REL_BEGINS_WITH, "TCP "),
    (REL_BEGINS_WITH, "UDP "),
)

READ_OPERATIONS = (
    (REL_IS, "ReadFile"),
    (REL_IS, "RegQueryValue"),
)


def encode_pmc_record(name: str, data: bytes) -> bytes:
    name_bytes = (name + "\0").encode("utf-16-le")
    header_size = 0x10
    data_offset = header_size + len(name_bytes)
    total_size = data_offset + len(data)
    return struct.pack("<IIII", total_size, header_size, data_offset, len(data)) + name_bytes + data


def encode_filter_rules(rules: list[tuple[int, int, int, str]]) -> bytes:
    """Encode FilterRules binary payload matching HKCU\\Software\\Sysinternals\\Process Monitor."""
    parts = [struct.pack("<BI", 1, len(rules))]
    for col, rel, action, value in rules:
        val_bytes = (value + "\0").encode("utf-16-le")
        parts.append(struct.pack("<IIBI", col, rel, action, len(val_bytes)))
        parts.append(val_bytes)
        parts.append(b"\x00" * 8)
    return b"".join(parts)


def build_pmc(
    include_reads: bool = False,
    exclude_host_noise: bool = False,
) -> bytes:
    rules: list[tuple[int, int, int, str]] = []

    for proc in DEFAULT_EXCLUDE_PROCESSES:
        rules.append((COL_PROCESS_NAME, REL_IS, ACT_EXCLUDE, proc))

    if exclude_host_noise:
        for proc in HOST_NOISE_PROCESSES:
            rules.append((COL_PROCESS_NAME, REL_IS, ACT_EXCLUDE, proc))

    # Exclude Profiling events
    rules.append((COL_EVENT_CLASS, REL_IS, ACT_EXCLUDE, "Profiling"))

    ops = list(DEFAULT_INCLUDE_OPERATIONS)
    if include_reads:
        ops.extend(READ_OPERATIONS)

    for rel, op in ops:
        rules.append((COL_OPERATION, rel, ACT_INCLUDE, op))

    # Export 8 columns: Time of Day, Process Name, PID, Parent PID, Operation, Path, Result, Detail
    col_ids = [
        COL_TIME_OF_DAY,
        COL_PROCESS_NAME,
        COL_PID,
        COL_PARENT_PID,
        COL_OPERATION,
        COL_PATH,
        COL_RESULT,
        COL_DETAIL,
    ]
    col_widths = [50, 100, 40, 40, 100, 200, 100, 100]

    # Columns is 64 uint16 widths (128 bytes); ColumnMap is 64 uint32 column IDs (256 bytes)
    columns_data = struct.pack("<" + "H" * 64, *(col_widths + [0] * (64 - len(col_widths))))
    column_map_data = struct.pack("<" + "I" * 64, *(col_ids + [0] * (64 - len(col_ids))))

    records = [
        encode_pmc_record("DestructiveFilter", struct.pack("<I", 1)),
        encode_pmc_record("Profiling", struct.pack("<I", 0)),
        encode_pmc_record("ColumnCount", struct.pack("<I", len(col_ids))),
        encode_pmc_record("Columns", columns_data),
        encode_pmc_record("ColumnMap", column_map_data),
        encode_pmc_record("FilterRules", encode_filter_rules(rules)),
    ]
    return b"".join(records)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a Procmon .pmc filter configuration file.")
    parser.add_argument("--output", required=True, help="Output .pmc file path")
    parser.add_argument("--include-reads", action="store_true", help="Include ReadFile and RegQueryValue")
    parser.add_argument(
        "--exclude-host-noise",
        action="store_true",
        help="Exclude known noisy host desktop/AV processes (for host-side Sandboxie captures)",
    )
    args = parser.parse_args()

    pmc_bytes = build_pmc(
        include_reads=args.include_reads,
        exclude_host_noise=args.exclude_host_noise,
    )
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(pmc_bytes)


if __name__ == "__main__":
    main()
