import io
import stat
import struct
import time
import zipfile

import pytest

import archive_validation as av
from comparison.engine import _safe_read_zip
from migration_policy.engine import _safe_zip_scan
from project_migration.engine import _read_archive
from signature_migration.engine import _scan_zip
from end_to_end_audit.engine import _source_contents_from_archive
from app import validate_zip_file


def make_zip(entries):
    """entries may contain (name, data) or ZipInfo objects with bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in entries:
            if isinstance(item, tuple):
                zf.writestr(item[0], item[1])
            else:
                info, data = item
                zf.writestr(info, data)
    return buf.getvalue()


def make_zip_with_raw_backslash_path(name, data):
    """Build a malicious ZIP path without ZipInfo normalising it on Windows.

    Python's ZipInfo constructor converts os.sep to '/', including when creating
    archives on Windows. Build a safe forward-slash archive first, then mutate
    the equal-length member-name bytes in both ZIP headers to a backslash.
    """
    if "\\" not in name:
        raise ValueError("name must contain a backslash")
    forward_name = name.replace("\\", "/")
    raw = make_zip([(forward_name, data)])
    old = forward_name.encode("utf-8")
    new = name.encode("utf-8")
    if len(old) != len(new):
        raise ValueError("path mutation must preserve byte length")
    if raw.count(old) < 2:
        raise AssertionError("expected local and central ZIP member names")
    return raw.replace(old, new)


def test_valid_archive_is_accepted_and_member_names_preserved():
    raw = make_zip([("src/main.py", "print('safe')\n"), ("README.md", "notes")])
    archive = av.open_validated_zip(raw)
    try:
        assert archive.namelist() == ["src/main.py", "README.md"]
    finally:
        archive.close()


def test_invalid_zip_is_rejected_with_clear_message():
    with pytest.raises(av.ArchiveValidationError, match="valid ZIP"):
        av.open_validated_zip(b"not a zip")


@pytest.mark.parametrize("name", ["../escape.py", "/rooted.py", "C:/drive.py", "folder\\escape.py", "a/./b.py", "a//b.py"])
def test_unsafe_paths_are_rejected(name):
    if "\\" in name:
        raw = make_zip_with_raw_backslash_path(name, "print('bad')")
    else:
        raw = make_zip([(name, "print('bad')")])
    with pytest.raises(av.ArchiveValidationError):
        av.open_validated_zip(raw)


def test_raw_backslash_path_uses_original_zip_member_name():
    raw = make_zip_with_raw_backslash_path("folder\\escape.py", "print('bad')")
    archive = zipfile.ZipFile(io.BytesIO(raw), "r")
    try:
        info = archive.infolist()[0]
        # Simulate Windows zipfile behaviour even when this test runs on POSIX:
        # .filename is normalised while .orig_filename retains the raw name.
        assert info.orig_filename == "folder\\escape.py"
        info.filename = info.filename.replace("\\", "/")
        with pytest.raises(av.ArchiveValidationError, match="backslash separator"):
            av._canonical_member_name(info)
    finally:
        archive.close()
    with pytest.raises(av.ArchiveValidationError, match="backslash separator"):
        av.open_validated_zip(raw)


def test_duplicate_exact_member_names_are_rejected():
    with pytest.warns(UserWarning):
        raw = make_zip([("same.py", "print(1)"), ("same.py", "print(2)")])
    with pytest.raises(av.ArchiveValidationError, match="Duplicate ZIP member"):
        av.open_validated_zip(raw)


def test_case_insensitive_collisions_are_rejected():
    raw = make_zip([("Crypto.py", "print(1)"), ("crypto.py", "print(2)")])
    with pytest.raises(av.ArchiveValidationError, match="collision"):
        av.open_validated_zip(raw)


def test_unicode_normalized_collisions_are_rejected():
    raw = make_zip([("caf\u00e9.py", "print(1)"), ("cafe\u0301.py", "print(2)")])
    with pytest.raises(av.ArchiveValidationError, match="collision"):
        av.open_validated_zip(raw)


def test_file_directory_prefix_conflict_is_rejected():
    raw = make_zip([("folder", "file"), ("folder/child.py", "print('x')")])
    with pytest.raises(av.ArchiveValidationError, match="conflicts"):
        av.open_validated_zip(raw)


def test_symbolic_link_member_is_rejected():
    info = zipfile.ZipInfo("link.py")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    raw = make_zip([(info, b"target.py")])
    with pytest.raises(av.ArchiveValidationError, match="symbolic links"):
        av.open_validated_zip(raw)


def test_special_file_member_is_rejected():
    info = zipfile.ZipInfo("device")
    info.create_system = 3
    info.external_attr = (stat.S_IFIFO | 0o600) << 16
    raw = make_zip([(info, b"")])
    with pytest.raises(av.ArchiveValidationError, match="special files"):
        av.open_validated_zip(raw)


def test_encrypted_member_flag_is_rejected():
    raw = bytearray(make_zip([("secret.py", "print('secret')")]))
    local = raw.find(b"PK\x03\x04")
    central = raw.find(b"PK\x01\x02")
    assert local >= 0 and central >= 0
    local_flags = struct.unpack_from("<H", raw, local + 6)[0]
    central_flags = struct.unpack_from("<H", raw, central + 8)[0]
    struct.pack_into("<H", raw, local + 6, local_flags | 0x1)
    struct.pack_into("<H", raw, central + 8, central_flags | 0x1)
    with pytest.raises(av.ArchiveValidationError, match="Encrypted"):
        av.open_validated_zip(raw)


def test_unsupported_compression_method_is_rejected():
    info = zipfile.ZipInfo("main.py")
    info.compress_type = 99
    with pytest.raises(av.ArchiveValidationError, match="Unsupported ZIP compression"):
        av._validate_member_type(info, False)


def test_total_expanded_size_limit_is_enforced(monkeypatch):
    monkeypatch.setattr(av, "MAX_EXPANDED_BYTES", 5)
    raw = make_zip([("a.py", "abc"), ("b.py", "def")])
    with pytest.raises(av.ArchiveValidationError, match="expanded-size limit"):
        av.open_validated_zip(raw)


def test_directory_entry_cannot_contain_file_data():
    raw = make_zip([("folder/", "unexpected data")])
    with pytest.raises(av.ArchiveValidationError, match="directory entry contains file data"):
        av.open_validated_zip(raw)


def test_oversized_member_is_rejected(monkeypatch):
    monkeypatch.setattr(av, "MAX_MEMBER_BYTES", 4)
    raw = make_zip([("large.py", "12345")])
    with pytest.raises(av.ArchiveValidationError, match="per-file limit"):
        av.open_validated_zip(raw)


def test_compression_ratio_limit_is_enforced():
    raw = make_zip([("bomb.py", "A" * 250_000)])
    with pytest.raises(av.ArchiveValidationError, match="compression ratio"):
        av.open_validated_zip(raw)


def test_entry_count_limit_is_enforced(monkeypatch):
    monkeypatch.setattr(av, "MAX_ARCHIVE_ENTRIES", 2)
    raw = make_zip([("a.py", "a"), ("b.py", "b"), ("c.py", "c")])
    with pytest.raises(av.ArchiveValidationError, match="too many entries"):
        av.open_validated_zip(raw)


def test_compressed_upload_limit_is_enforced(monkeypatch):
    monkeypatch.setattr(av, "MAX_ARCHIVE_BYTES", 10)
    raw = make_zip([("main.py", "print('hello')")])
    with pytest.raises(av.ArchiveValidationError, match="compressed upload limit"):
        av.open_validated_zip(raw)


@pytest.mark.parametrize("names", [("a/b.py", "a"), ("a", "a/b.py"), ("a/b/c.py", "a/b")])
def test_file_that_is_also_a_directory_is_rejected_in_any_order(names):
    with pytest.raises(av.ArchiveValidationError, match="conflicts with"):
        av.open_validated_zip(make_zip([(n, "x = 1\n") for n in names]))


def test_validation_time_grows_linearly_with_entries():
    raw = make_zip([(f"pkg{i % 50}/mod{i}.py", f"x = {i}\n") for i in range(4000)])
    started = time.perf_counter()
    with av.open_validated_zip(raw) as archive:
        assert len(archive.infolist()) == 4000
    assert time.perf_counter() - started < 2.0        # the former pairwise check took far longer


def test_limits_are_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("QSHIELD_MAX_ARCHIVE_ENTRIES", "7"); assert av._limit("QSHIELD_MAX_ARCHIVE_ENTRIES", 5000) == 7
    for bad in ("", "0", "-3", "many"):
        monkeypatch.setenv("QSHIELD_MAX_ARCHIVE_ENTRIES", bad); assert av._limit("QSHIELD_MAX_ARCHIVE_ENTRIES", 5000) == 5000


def test_all_upload_workflows_share_duplicate_path_rejection():
    with pytest.warns(UserWarning):
        raw = make_zip([("same.py", "print(1)"), ("same.py", "print(2)")])
    validators = [
        lambda: validate_zip_file(io.BytesIO(raw)),
        lambda: _safe_read_zip(io.BytesIO(raw)),
        lambda: _read_archive(io.BytesIO(raw)),
        lambda: _safe_zip_scan(raw),
        lambda: _scan_zip(raw),
    ]
    for validate in validators:
        with pytest.raises(av.ArchiveValidationError, match="Duplicate ZIP member"):
            validate()


def test_end_to_end_verifier_reads_exact_files_accepted_by_policy_scanner():
    raw = make_zip([
        ("src/main.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n"),
        ("src/crypto.java", "Signature.getInstance(\"RSA\")\n"),
        ("README.md", "RSA appears in documentation only"),
    ])
    accepted, _ = _safe_zip_scan(raw)
    source_map = _source_contents_from_archive(raw, accepted)
    assert set(source_map) == set(accepted)
    assert set(accepted) == {"src/main.py", "src/crypto.java"}


def test_upload_limits_are_consistent_across_modules():
    from comparison import engine as comparison_engine
    from migration_policy import engine as policy_engine
    from project_migration import engine as migration_engine
    from signature_migration import engine as signature_engine
    from end_to_end_audit import engine as audit_engine
    import app as app_module

    assert comparison_engine.MAX_ARCHIVE_BYTES == av.MAX_ARCHIVE_BYTES
    assert migration_engine.MAX_ARCHIVE_BYTES == av.MAX_ARCHIVE_BYTES
    assert policy_engine.MAX_ARCHIVE_BYTES == av.MAX_ARCHIVE_BYTES
    assert signature_engine.MAX_UPLOAD == av.MAX_ARCHIVE_BYTES
    assert audit_engine.MAX_UPLOAD == av.MAX_ARCHIVE_BYTES
    assert comparison_engine.MAX_FILES == av.MAX_ARCHIVE_ENTRIES
    assert migration_engine.MAX_FILES == av.MAX_ARCHIVE_ENTRIES
    assert policy_engine.MAX_FILES == av.MAX_ARCHIVE_ENTRIES
    assert signature_engine.MAX_FILES == av.MAX_ARCHIVE_ENTRIES
    assert app_module.MAX_FILES == av.MAX_ARCHIVE_ENTRIES
    assert app_module.MAX_ARCHIVE_SIZE == av.MAX_ARCHIVE_BYTES
    assert app_module.MAX_UNCOMPRESSED_SIZE == av.MAX_EXPANDED_BYTES
    assert app_module.MAX_SINGLE_FILE_SIZE == av.MAX_MEMBER_BYTES
    assert migration_engine.MAX_EXTRACTED_BYTES == av.MAX_EXPANDED_BYTES
    assert migration_engine.MAX_FILE_BYTES == av.MAX_MEMBER_BYTES
    assert policy_engine.MAX_UNPACKED_BYTES == av.MAX_EXPANDED_BYTES
    assert signature_engine.MAX_UNPACKED == av.MAX_EXPANDED_BYTES
