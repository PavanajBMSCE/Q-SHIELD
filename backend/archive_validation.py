"""Shared ZIP archive validation for every Q-SHIELD upload workflow.

Uploaded source archives are inspected in memory and are never extracted to disk.
The same limits and path rules are used by scanner, comparison, migration,
signature-review and end-to-end audit endpoints.
"""

from __future__ import annotations

import io
import os
import stat
import unicodedata
import zipfile
from pathlib import PurePosixPath
from typing import BinaryIO

MIB = 1024 * 1024


def _limit(name: str, default: int) -> int:
    """A positive whole number from the environment, else the default."""
    value = os.environ.get(name, "").strip()
    return int(value) if value.isdecimal() and int(value) > 0 else default


# The limits protect the web service. An operator can change them; the analysis itself has none.
MAX_ARCHIVE_BYTES = _limit("QSHIELD_MAX_ARCHIVE_MIB", 25) * MIB
MAX_ARCHIVE_ENTRIES = _limit("QSHIELD_MAX_ARCHIVE_ENTRIES", 5000)
MAX_EXPANDED_BYTES = _limit("QSHIELD_MAX_EXPANDED_MIB", 100) * MIB
MAX_MEMBER_BYTES = _limit("QSHIELD_MAX_FILE_MIB", 2) * MIB
MAX_COMPRESSION_RATIO = 100.0
_ALLOWED_COMPRESSION = {
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
    zipfile.ZIP_BZIP2,
    zipfile.ZIP_LZMA,
}


class ArchiveValidationError(ValueError):
    """Raised when an uploaded ZIP violates Q-SHIELD archive policy."""


def _canonical_member_name(info: zipfile.ZipInfo) -> tuple[str, bool]:
    # ZipInfo.filename is normalised by zipfile on Windows (backslashes become
    # forward slashes). orig_filename preserves the original central-directory
    # spelling, so use it for security validation before trusting the normalised
    # member name. This is essential for cross-platform traversal protection.
    raw_name = getattr(info, "orig_filename", info.filename)
    if not isinstance(raw_name, str) or not raw_name:
        raise ArchiveValidationError("ZIP contains an empty member path.")
    if "\x00" in raw_name:
        raise ArchiveValidationError("ZIP contains a member path with a NUL byte.")
    if "\\" in raw_name:
        raise ArchiveValidationError(
            f"Unsafe ZIP path rejected (backslash separator): {raw_name!r}."
        )
    if raw_name.startswith("/") or PurePosixPath(raw_name).is_absolute():
        raise ArchiveValidationError(f"Absolute ZIP path rejected: {raw_name!r}.")
    if ":" in raw_name:
        raise ArchiveValidationError(
            f"Unsafe ZIP path rejected (drive or alternate-stream syntax): {raw_name!r}."
        )

    is_directory = info.is_dir() or raw_name.endswith("/")
    trimmed = raw_name[:-1] if is_directory and raw_name.endswith("/") else raw_name
    segments = trimmed.split("/")
    if not trimmed or any(segment in ("", ".", "..") for segment in segments):
        raise ArchiveValidationError(f"Unsafe or ambiguous ZIP path rejected: {raw_name!r}.")

    normalized = unicodedata.normalize("NFC", PurePosixPath(trimmed).as_posix())
    return normalized.casefold(), is_directory


def _validate_member_type(info: zipfile.ZipInfo, is_directory: bool) -> None:
    if info.flag_bits & (0x1 | 0x40):
        raise ArchiveValidationError(
            f"Encrypted ZIP members are not supported: {info.filename!r}."
        )
    mode = (info.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(mode)
    allowed = (0, stat.S_IFDIR) if is_directory else (0, stat.S_IFREG)
    if file_type not in allowed:
        detail = "symbolic links" if file_type == stat.S_IFLNK else "special files"
        raise ArchiveValidationError(
            f"ZIP member type is not allowed ({detail}): {info.filename!r}."
        )
    if info.compress_type not in _ALLOWED_COMPRESSION:
        raise ArchiveValidationError(
            f"Unsupported ZIP compression method for {info.filename!r}."
        )


def validate_zip_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """Validate ZIP metadata and return its member list without extracting it."""
    members = archive.infolist()
    if len(members) > MAX_ARCHIVE_ENTRIES:
        raise ArchiveValidationError(
            f"ZIP contains too many entries (maximum {MAX_ARCHIVE_ENTRIES})."
        )

    total_uncompressed = 0
    seen: dict[str, tuple[str, bool]] = {}
    file_paths: set[str] = set()
    parents: set[str] = set()          # every directory implied by a member seen so far

    for info in members:
        key, is_directory = _canonical_member_name(info)
        _validate_member_type(info, is_directory)

        prior = seen.get(key)
        if prior is not None:
            prior_name, _ = prior
            if prior_name == info.filename:
                raise ArchiveValidationError(
                    f"Duplicate ZIP member path rejected: {info.filename!r}."
                )
            raise ArchiveValidationError(
                "Case-insensitive or Unicode-normalized ZIP path collision: "
                f"{prior_name!r} and {info.filename!r}."
            )

        parts = key.split("/")
        ancestors = ["/".join(parts[:i]) for i in range(1, len(parts))]
        if any(parent in file_paths for parent in ancestors):
            raise ArchiveValidationError(
                f"ZIP path conflicts with an existing file: {info.filename!r}."
            )
        if not is_directory and key in parents:
            raise ArchiveValidationError(
                f"ZIP file path conflicts with existing child entries: {info.filename!r}."
            )

        seen[key] = (info.filename, is_directory)
        parents.update(ancestors)
        if is_directory:
            if info.file_size or info.compress_size:
                raise ArchiveValidationError(
                    f"ZIP directory entry contains file data: {info.filename!r}."
                )
            continue

        file_paths.add(key)
        if info.file_size < 0 or info.compress_size < 0:
            raise ArchiveValidationError(
                f"Invalid ZIP size metadata: {info.filename!r}."
            )
        if info.file_size > MAX_MEMBER_BYTES:
            raise ArchiveValidationError(
                f"ZIP member exceeds the {MAX_MEMBER_BYTES // MIB} MiB per-file limit: {info.filename!r}."
            )
        total_uncompressed += info.file_size
        if total_uncompressed > MAX_EXPANDED_BYTES:
            raise ArchiveValidationError(
                f"ZIP exceeds the {MAX_EXPANDED_BYTES // MIB} MiB expanded-size limit."
            )
        if info.file_size and not info.compress_size:
            raise ArchiveValidationError(
                f"Invalid compressed size for ZIP member: {info.filename!r}."
            )
        if info.compress_size:
            ratio = info.file_size / info.compress_size
            if ratio > MAX_COMPRESSION_RATIO:
                raise ArchiveValidationError(
                    f"Suspicious ZIP compression ratio for {info.filename!r} "
                    f"({ratio:.1f}:1; maximum {MAX_COMPRESSION_RATIO:.0f}:1)."
                )

    return members


def open_validated_zip(raw: bytes | bytearray | memoryview) -> zipfile.ZipFile:
    """Open and validate one uploaded ZIP byte string using shared limits."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError("ZIP input must be bytes-like.")
    raw_bytes = bytes(raw)
    if not raw_bytes:
        raise ArchiveValidationError("Uploaded ZIP is empty.")
    if len(raw_bytes) > MAX_ARCHIVE_BYTES:
        raise ArchiveValidationError(f"ZIP exceeds the {MAX_ARCHIVE_BYTES // MIB} MiB compressed upload limit.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ArchiveValidationError("Uploaded file is not a valid ZIP archive.") from exc
    try:
        validate_zip_members(archive)
        return archive
    except Exception:
        archive.close()
        raise


def open_validated_zip_upload(upload: BinaryIO) -> zipfile.ZipFile:
    """Read an upload with a hard limit and return its validated ZIP handle."""
    try:
        raw = upload.read(MAX_ARCHIVE_BYTES + 1)
    except OSError as exc:
        raise ArchiveValidationError("Could not read uploaded ZIP archive.") from exc
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise ArchiveValidationError(f"ZIP exceeds the {MAX_ARCHIVE_BYTES // MIB} MiB compressed upload limit.")
    return open_validated_zip(raw)
