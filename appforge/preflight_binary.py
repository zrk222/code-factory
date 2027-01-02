"""Offline Android artifact alignment, DEX size and Play Vitals checks."""

from __future__ import annotations

import json
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

_ELF_MAGIC = b"\x7fELF"
_ELFCLASS64 = 2
_PT_LOAD = 1
_PT_GNU_RELRO = 0x6474E552
_PAGE_16KB = 0x4000
_BINARY = ("android_binary_16kb_elf", "android_binary_dex_size")
_VITALS = ("android_play_vitals_dex", "android_play_vitals_memory")
_MAX_ARCHIVE = 512 * 1024 * 1024
_MAX_ENTRY = 64 * 1024 * 1024
_MAX_VITALS = 256 * 1024
_ARCHIVE_ERRORS = (
    OSError,
    ValueError,
    EOFError,
    struct.error,
    zipfile.BadZipFile,
    RuntimeError,
)
if zipfile.zlib is not None:
    _ARCHIVE_ERRORS += (zipfile.zlib.error,)


def _partial(missing, *lanes):
    if missing is not None:
        for lane in lanes:
            if lane not in missing:
                missing.append(lane)


def _program_headers(data):
    if len(data) < 64 or data[:4] != _ELF_MAGIC or data[4] != _ELFCLASS64:
        raise ValueError("not a valid ELF64 binary")
    if data[5] not in (1, 2):
        raise ValueError("invalid ELF64 byte order")
    endian = "<" if data[5] == 1 else ">"
    offset = struct.unpack_from(endian + "Q", data, 32)[0]
    size, count = struct.unpack_from(endian + "HH", data, 54)
    if offset < 64 or size < 56 or not 1 <= count <= 4096:
        raise ValueError("invalid ELF64 program header table")
    if offset + size * count > len(data):
        raise ValueError("truncated ELF64 program header table")
    for index in range(count):
        fields = struct.unpack_from(endian + "IIQQQQQQ", data, offset + size * index)
        kind, _, start, address, _, filesz, memsz, align = fields
        if kind not in (_PT_LOAD, _PT_GNU_RELRO):
            continue
        if filesz > memsz or start + filesz > len(data) or not memsz:
            raise ValueError("invalid ELF64 segment size")
        if address + memsz > 1 << 64:
            raise ValueError("ELF64 segment exceeds address space")
        yield index, kind, start, address, address + memsz, align


def _alignment_issues(data, required_align):
    loads, relros, issues = [], [], []
    for index, kind, offset, address, end, align in _program_headers(data):
        if kind == _PT_GNU_RELRO:
            relros.append((index, address, end))
            continue
        loads.append((address, end))
        if align < required_align or align & (align - 1):
            issues.append(f"PT_LOAD[{index}] invalid p_align=0x{align:x}")
        elif (address - offset) % align:
            issues.append(f"PT_LOAD[{index}] offset and address are incongruent")
    if not loads:
        raise ValueError("ELF64 has no PT_LOAD segment")
    for index, start, end in relros:
        containing = [last for first, last in loads if first <= start and end <= last]
        if not containing:
            raise ValueError("PT_GNU_RELRO outside PT_LOAD")
        if end % required_align and end not in containing:
            issues.append(f"PT_GNU_RELRO[{index}] end 0x{end:x} not 16 KB aligned")
    return issues


def inspect_elf64_16kb(data: bytes, required_align: int = _PAGE_16KB) -> list[str]:
    """Return alignment issues, including invalid program headers."""
    try:
        return _alignment_issues(data, required_align)
    except ValueError as exc:
        return [str(exc)]


def _zip_data_offset(raw_file: Any, info: zipfile.ZipInfo) -> int:
    raw_file.seek(info.header_offset + 26)
    fname_len, extra_len = struct.unpack("<HH", raw_file.read(4))
    return info.header_offset + 30 + fname_len + extra_len


def _finding(code, severity, name, message, remediation):
    return dict(
        rule_id=code,
        severity=severity,
        platform="android",
        file=name,
        message=message,
        remediation=remediation,
    )


def _check_so_entry(zf, raw, info, alignment, severity, apk, missing):
    try:
        issues = _alignment_issues(zf.read(info), alignment)
        if apk and info.compress_type == zipfile.ZIP_STORED:
            offset = _zip_data_offset(raw, info)
            if offset % alignment:
                issues.append(f"uncompressed ZIP offset 0x{offset:x} not 16 KB aligned")
    except _ARCHIVE_ERRORS as exc:
        _partial(missing, _BINARY[0])
        issues = [str(exc)]
    if not issues:
        return []
    return [
        _finding(
            "PLAY_16KB_ELF_MISALIGNED",
            severity,
            info.filename,
            "; ".join(issues),
            "Use 16 KB page alignment for native libraries and stored APK entries.",
        )
    ]


def _archive_entries(raw):
    size = raw.seek(0, 2)
    if size > _MAX_ARCHIVE:
        raise ValueError("archive exceeds inspection budget")
    raw.seek(max(0, size - 65557))
    tail = raw.read()
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0:
        raise ValueError("archive end record missing")
    disk, start, count, total, length, offset, comment = struct.unpack_from(
        "<HHHHIIH", tail, pos + 4
    )
    if disk or start or count != total or not 1 <= total <= 8192:
        raise ValueError("invalid or oversized archive directory")
    if length > 8 * 1024 * 1024 or pos + 22 + comment != len(tail):
        raise ValueError("invalid archive directory size")
    if offset + length != size - len(tail) + pos:
        raise ValueError("invalid archive directory offset")
    return total


def _components(zf, apk, abis):
    native, dex, maps, seen = [], [], [], set()
    for info in zf.infolist():
        name = info.filename
        parts = name.split("/")
        if name != info.orig_filename or name in seen or "\\" in name:
            raise ValueError("invalid or duplicate archive member")
        if name.startswith("/") or ".." in parts:
            raise ValueError("invalid archive member path")
        seen.add(name)
        base = parts[-1]
        if base.endswith(".so") and parts[-3:-2] == ["lib"] and parts[-2] in abis:
            native.append(info)
        elif re.fullmatch(r"classes[0-9]*\.dex", base):
            if (apk and len(parts) == 1) or parts[-2:-1] == ["dex"]:
                dex.append(info)
        elif base in {"mapping.txt", "proguard.map"} and info.file_size:
            if len(parts) == 1 or parts[:-1] == [
                "BUNDLE-METADATA",
                "com.android.tools.build.obfuscation",
            ]:
                maps.append(info)
    return native, dex, maps


def _check_limits(entries):
    if sum(info.file_size for info in entries) > _MAX_ARCHIVE:
        raise ValueError("expanded archive exceeds inspection budget")
    for info in entries:
        if info.file_size > _MAX_ENTRY or info.compress_type not in (0, 8):
            raise ValueError("unsupported archive member")


def _read_archive(raw, path, page, severity, missing):
    apk = path.suffix.lower() == ".apk"
    count = _archive_entries(raw)
    with zipfile.ZipFile(raw) as zf:
        if len(zf.infolist()) != count:
            raise ValueError("archive directory count mismatch")
        native, dex, maps = _components(zf, apk, set(page["abis"]))
        if not native and not dex:
            raise ValueError("no inspectable native libraries or DEX files")
        _check_limits(native + dex + maps)
        findings = []
        for info in native:
            findings.extend(
                _check_so_entry(
                    zf, raw, info, page["required_p_align"], severity, apk, missing
                )
            )
        return findings, _dex_summary(zf, dex, maps, missing)


def _dex_summary(zf, dex, maps, missing):
    if any(not info.file_size for info in dex):
        _partial(missing, _BINARY[1])
    mapped = False
    for info in dex + maps:
        try:
            with zf.open(info) as member:
                first = member.read(65536)
                if info in maps and first.strip():
                    mapped = True
                while member.read(65536):
                    pass
        except _ARCHIVE_ERRORS:
            _partial(missing, _BINARY[1])
    return sum(info.file_size for info in dex), mapped


def inspect_android_artifact(
    artifact_path: Path,
    rules: dict[str, Any],
    category: str,
    *,
    page_severity: str,
    dex_severity: str,
    weakened=False,
    missing=None,
) -> list[dict[str, Any]]:
    feb = rules["google_play_feb_2027"]
    try:
        result = _artifact_data(artifact_path, feb, page_severity, missing)
    except _ARCHIVE_ERRORS:
        _partial(missing, *_BINARY)
        return []
    findings, (size, mapped) = result
    limit = feb["dex_optimization"]["max_bytes_by_category"][category]
    if size > limit and (weakened or not mapped):
        findings.append(
            _dex_finding(artifact_path, category, dex_severity, size, limit, weakened)
        )
    return findings


def _artifact_data(path, feb, severity, missing):
    if path.suffix.lower() not in {".apk", ".aab"} or not path.is_file():
        raise ValueError("expected an APK or AAB file")
    with path.open("rb") as raw:
        return _read_archive(raw, path, feb["page_size_16kb"], severity, missing)


def _dex_finding(path, category, severity, size, limit, weakened):
    reason = "weakened R8 settings" if weakened else "no R8 mapping"
    return _finding(
        "PLAY_DEX_EXCEEDS_10MB_UNOPTIMIZED",
        severity,
        path.name,
        f"{category} DEX exceeds {limit} bytes ({size} bytes, {reason}).",
        "Enable release minification and shrinking and include the R8 mapping.",
    )


def _unique_fields(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate vitals fields")
    return data


def _vitals_data(path):
    if not path.is_file():
        raise ValueError("expected a vitals file")
    with path.open("rb") as stream:
        raw = stream.read(_MAX_VITALS + 1)
    if len(raw) > _MAX_VITALS:
        raise ValueError("vitals file exceeds inspection budget")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not isinstance(data, dict):
        raise ValueError("expected a vitals object")
    return data


def _metrics(data, limits, lane, missing, percent=False):
    failures = []
    for key, limit in limits.items():
        value = data.get(key)
        if type(value) not in (int, float) or not 0 <= value < float("inf"):
            _partial(missing, lane)
        elif percent and value > 100:
            _partial(missing, lane)
        elif value < limit if percent else value > limit:
            failures.append(f"{key}={value} (limit {limit})")
    return failures


def _memory_limits(config):
    bitmap = config["bitmap_p90_mb_by_state"]
    rss = config["rss_swap_8gb_mb_by_state"]
    limits = {f"bitmap_p90_{state}_mb": limit for state, limit in bitmap.items()}
    limits.update({f"rss_swap_8gb_{state}_mb": limit for state, limit in rss.items()})
    return limits


def evaluate_vitals(
    vitals_path: Path,
    rules: dict[str, Any],
    category: str,
    *,
    dex_severity: str,
    mem_severity: str,
    missing=None,
) -> list[dict[str, Any]]:
    """Evaluate all three DEX percentages and per-state memory thresholds."""
    try:
        data = _vitals_data(vitals_path)
    except (OSError, ValueError, RecursionError):
        _partial(missing, *_VITALS)
        return []
    feb = rules["google_play_feb_2027"]
    dex = feb["dex_optimization"]
    scores = dict.fromkeys(dex["vitals_score_fields"], dex["min_vitals_score"])
    failures = _metrics(data, scores, _VITALS[0], missing, percent=True)
    memory = _metrics(data, _memory_limits(feb["memory_hygiene"]), _VITALS[1], missing)
    return _vitals_findings(vitals_path, failures, memory, dex_severity, mem_severity)


def _vitals_findings(vitals_path, failures, memory, dex_severity, mem_severity):
    findings = []
    if failures:
        findings.append(
            _finding(
                "PLAY_DEX_SCORE_BELOW_25",
                dex_severity,
                vitals_path.name,
                "; ".join(failures),
                "Enable full R8 optimization and strip unused keep rules.",
            )
        )
    if memory:
        findings.append(
            _finding(
                "PLAY_MEMORY_THRESHOLD_EXCEEDED",
                mem_severity,
                vitals_path.name,
                "; ".join(memory),
                "Downsample bitmaps, bound caches and release unused memory.",
            )
        )
    return findings
