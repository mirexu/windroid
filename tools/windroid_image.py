#!/usr/bin/env python3
"""Build, verify and unpack WinDroid images (.wdimg).

A .wdimg file is a plain ZIP container with a deterministic layout:

    manifest.json
    root/Windows/System32/...

The manifest carries the format version, profile, architecture, entry point
and the exact size and SHA-256 digest of every payload file.  Images contain
only files supplied by the user (for example their own Windows installation);
the repository ships the tool, never a Windows image.

Only the Python standard library is used, so the same code runs in CI and in
local build scripts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Dict, List, Optional, Tuple

FORMAT_NAME = "windroid-image"
FORMAT_VERSION = 1
ARCHITECTURE = "arm64"
ENTRY_PATH = "Windows/System32/cmd.exe"
SYSTEM32_PATH = "Windows/System32"
MANIFEST_NAME = "manifest.json"
ROOT_PREFIX = "root/"

MAX_MANIFEST_BYTES = 256 * 1024
MAX_FILES = 4096
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_PATH_CHARS = 240
CHUNK_BYTES = 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ImageError(Exception):
    """A user-facing image build/verification error."""


@dataclass(frozen=True)
class Profile:
    name: str
    description: str
    files: Tuple[str, ...]


@dataclass(frozen=True)
class FileRecord:
    path: str
    size: int
    sha256: str


@dataclass(frozen=True)
class Manifest:
    profile: str
    architecture: str
    entry: str
    system32: str
    files: Tuple[FileRecord, ...]

    @property
    def total_bytes(self) -> int:
        return sum(item.size for item in self.files)


# The cmd-core profile is the empirically reduced closure that runs the real
# Windows 11 ARM64 (build 26300) `cmd.exe /c ver` and `/c dir C:\` probe in the
# app domain.  Paths are canonical archive paths; pack() resolves source files
# case-insensitively and writes these exact names because Android's filesystem
# is case-sensitive while Windows filenames are not.
CMD_CORE_FILES: Tuple[str, ...] = (
    "Windows/System32/apisetschema.dll",
    "Windows/System32/cmd.exe",
    "Windows/System32/en-US/cmd.exe.mui",
    "Windows/System32/kernel32.dll",
    "Windows/System32/kernelbase.dll",
    "Windows/System32/locale.nls",
    "Windows/System32/ntdll.dll",
    "Windows/System32/ucrtbase.dll",
)

PROFILES: Dict[str, Profile] = {
    "cmd-core": Profile(
        name="cmd-core",
        description=(
            "Minimal real cmd.exe execution closure: ntdll, kernelbase, "
            "kernel32, ucrtbase, apisetschema, locale.nls, cmd.exe and "
            "its en-US resource (8 files)."
        ),
        files=CMD_CORE_FILES,
    ),
}


def _source_key(path: str) -> str:
    """Case-insensitive lookup key for a source-relative POSIX path."""
    return path.casefold()


def validate_relative_path(path: object) -> str:
    """Return a safe archive-relative path or raise ImageError.

    Rejects absolute paths, drive letters, backslashes, empty/dot segments,
    control characters and duplicate-separator tricks.  The same grammar is
    implemented by the Android importer so every accepted image stays inside
    the private staging directory.
    """
    if not isinstance(path, str) or not path:
        raise ImageError("path must be a non-empty string")
    if len(path) > MAX_PATH_CHARS:
        raise ImageError(f"path too long: {path!r}")
    if path.startswith("/") or path.endswith("/"):
        raise ImageError(f"path must be relative without a trailing slash: {path!r}")
    if "\\" in path or ":" in path:
        raise ImageError(f"path contains a forbidden character: {path!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ImageError(f"path contains a control character: {path!r}")
    parts = path.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise ImageError(f"path contains an unsafe segment: {path!r}")
        if part.endswith((" ", ".")):
            raise ImageError(f"path segment ends with a dot or space: {path!r}")
    return path


def validate_profile_name(name: object) -> str:
    if not isinstance(name, str) or name not in PROFILES:
        known = ", ".join(sorted(PROFILES))
        raise ImageError(f"unknown or unsupported profile {name!r} (supported: {known})")
    return name


def _index_source_tree(source_root: Path) -> Dict[str, Path]:
    """Map case-folded relative paths to regular files in source_root."""
    if not source_root.exists():
        raise ImageError(f"source root does not exist: {source_root}")
    if not source_root.is_dir():
        raise ImageError(f"source root is not a directory: {source_root}")
    index: Dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(source_root, followlinks=False):
        directory = Path(dirpath)
        # Do not follow symlinked directories (os.walk would not descend, but
        # leaving the names in dirnames makes them look like skipped entries).
        dirnames[:] = sorted(
            name for name in dirnames if not (directory / name).is_symlink()
        )
        for name in sorted(filenames):
            full = directory / name
            if full.is_symlink():
                continue
            if not full.is_file():
                continue
            relative = full.relative_to(source_root).as_posix()
            key = _source_key(relative)
            if key in index:
                raise ImageError(
                    f"source tree has case-colliding files: "
                    f"{index[key].relative_to(source_root).as_posix()} and {relative}"
                )
            index[key] = full
    return index


def _manifest_bytes(manifest: Manifest) -> bytes:
    payload = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "profile": manifest.profile,
        "architecture": manifest.architecture,
        "entry": manifest.entry,
        "system32": manifest.system32,
        "files": [
            {"path": item.path, "size": item.size, "sha256": item.sha256}
            for item in manifest.files
        ],
    }
    return (
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def _zip_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = (0o100644 << 16)
    return info


def pack_image(source_root: Path, output: Path, profile_name: str = "cmd-core") -> dict:
    """Create a deterministic slim image from a user-supplied Windows tree."""
    source_root = Path(source_root)
    output = Path(output)
    profile_name = validate_profile_name(profile_name)
    profile = PROFILES[profile_name]
    index = _index_source_tree(source_root)

    records: List[FileRecord] = []
    payloads: List[Tuple[str, bytes]] = []
    missing: List[str] = []
    for canonical in sorted(profile.files, key=str.casefold):
        source = index.get(_source_key(canonical))
        if source is None:
            missing.append(canonical)
            continue
        try:
            data = source.read_bytes()
        except OSError as exc:
            raise ImageError(f"cannot read source file for {canonical}: {exc}") from exc
        if len(data) > MAX_FILE_BYTES:
            raise ImageError(f"source file exceeds size limit: {canonical}")
        records.append(
            FileRecord(
                path=canonical,
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
            )
        )
        payloads.append((canonical, data))
    if missing:
        raise ImageError(
            f"profile {profile_name} is incomplete; missing from {source_root}: "
            + ", ".join(missing)
        )
    if not records or len(records) > MAX_FILES:
        raise ImageError("profile produced an invalid file count")

    manifest = Manifest(
        profile=profile_name,
        architecture=ARCHITECTURE,
        entry=ENTRY_PATH,
        system32=SYSTEM32_PATH,
        files=tuple(records),
    )
    manifest_blob = _manifest_bytes(manifest)

    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=".windroid-image-", suffix=".tmp", dir=str(output.parent)
    )
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        with zipfile.ZipFile(temp_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(
                _zip_info(MANIFEST_NAME),
                manifest_blob,
                compress_type=zipfile.ZIP_DEFLATED,
                compresslevel=9,
            )
            for path, data in payloads:
                archive.writestr(
                    _zip_info(ROOT_PREFIX + path),
                    data,
                    compress_type=zipfile.ZIP_DEFLATED,
                    compresslevel=9,
                )
        os.replace(temp_path, output)
    except Exception:
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise

    summary = manifest_summary(manifest)
    summary["image"] = str(output)
    summary["archive_bytes"] = output.stat().st_size
    summary["archive_sha256"] = hashlib.sha256(output.read_bytes()).hexdigest()
    return summary


def _require_string(obj: dict, key: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value:
        raise ImageError(f"manifest field {key!r} must be a non-empty string")
    return value


def _parse_manifest(raw: bytes) -> Manifest:
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ImageError("manifest.json exceeds the size limit")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ImageError(f"manifest.json is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ImageError("manifest.json must contain a JSON object")
    if data.get("format") != FORMAT_NAME:
        raise ImageError(f"unsupported image format {data.get('format')!r}")
    version = data.get("version")
    if type(version) is not int or version != FORMAT_VERSION:
        raise ImageError(f"unsupported image version {version!r}")
    profile_name = validate_profile_name(data.get("profile"))
    architecture = _require_string(data, "architecture")
    if architecture != ARCHITECTURE:
        raise ImageError(f"unsupported architecture {architecture!r} (expected {ARCHITECTURE})")
    entry = _require_string(data, "entry")
    system32 = _require_string(data, "system32")
    if entry != ENTRY_PATH or system32 != SYSTEM32_PATH:
        raise ImageError(
            f"unsupported entry layout (entry={entry!r}, system32={system32!r})"
        )

    raw_files = data.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise ImageError("manifest files must be a non-empty array")
    if len(raw_files) > MAX_FILES:
        raise ImageError("manifest lists too many files")
    records: List[FileRecord] = []
    seen = set()
    for index, item in enumerate(raw_files):
        if not isinstance(item, dict):
            raise ImageError(f"manifest files[{index}] must be an object")
        path = validate_relative_path(item.get("path"))
        folded = path.casefold()
        if folded in seen:
            raise ImageError(f"manifest lists a duplicate path: {path}")
        seen.add(folded)
        size = item.get("size")
        if type(size) is not int or size < 0 or size > MAX_FILE_BYTES:
            raise ImageError(f"invalid size for {path}")
        digest = item.get("sha256")
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise ImageError(f"invalid sha256 for {path}")
        records.append(FileRecord(path=path, size=size, sha256=digest))

    expected = {path.casefold() for path in PROFILES[profile_name].files}
    if seen != expected:
        missing = sorted(p for p in PROFILES[profile_name].files if p.casefold() not in seen)
        extra = sorted(r.path for r in records if r.path.casefold() not in expected)
        raise ImageError(
            f"manifest profile {profile_name} file set mismatch; "
            f"missing={missing} unexpected={extra}"
        )
    if entry.casefold() not in seen:
        raise ImageError("manifest entry file is not listed")
    return Manifest(
        profile=profile_name,
        architecture=architecture,
        entry=entry,
        system32=system32,
        files=tuple(records),
    )


def _read_manifest_from_archive(archive: zipfile.ZipFile) -> Manifest:
    infos = archive.infolist()
    if not infos:
        raise ImageError("empty image archive")
    first = infos[0]
    if first.filename != MANIFEST_NAME or first.is_dir():
        raise ImageError("the first archive entry must be manifest.json")
    if first.file_size > MAX_MANIFEST_BYTES:
        raise ImageError("manifest.json exceeds the size limit")
    names = [info.filename for info in infos]
    if len(set(names)) != len(names):
        raise ImageError("archive contains duplicate entry names")
    try:
        raw = archive.read(first)
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise ImageError(f"cannot read manifest.json: {exc}") from exc
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ImageError("manifest.json exceeds the size limit")
    return _parse_manifest(raw)


def manifest_summary(manifest: Manifest) -> dict:
    return {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "profile": manifest.profile,
        "architecture": manifest.architecture,
        "entry": manifest.entry,
        "system32": manifest.system32,
        "files": len(manifest.files),
        "raw_bytes": manifest.total_bytes,
    }


def _check_payload_info(info: zipfile.ZipInfo, record: FileRecord) -> None:
    expected_name = ROOT_PREFIX + record.path
    if info.filename != expected_name:
        raise ImageError(f"unexpected archive entry {info.filename!r}")
    if info.is_dir():
        raise ImageError(f"payload entry is a directory: {info.filename!r}")
    mode = (info.external_attr >> 16) & 0xFFFF
    if stat.S_ISLNK(mode):
        raise ImageError(f"payload entry is a symbolic link: {info.filename!r}")
    if info.flag_bits & 0x1:
        raise ImageError(f"encrypted archive entries are not supported: {info.filename!r}")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ImageError(
            f"unsupported compression method for {info.filename!r}; "
            "use stored or deflate"
        )
    if info.file_size != record.size:
        raise ImageError(
            f"size mismatch for {record.path}: archive header says "
            f"{info.file_size}, manifest says {record.size}"
        )


def _hash_payload(
    stream: BinaryIO,
    record: FileRecord,
    destination: Optional[Path] = None,
) -> None:
    hasher = hashlib.sha256()
    count = 0
    sink = None
    try:
        if destination is not None:
            sink = destination.open("xb")
        while True:
            chunk = stream.read(min(CHUNK_BYTES, record.size - count + 1))
            if not chunk:
                break
            count += len(chunk)
            if count > record.size:
                raise ImageError(f"payload is larger than declared for {record.path}")
            hasher.update(chunk)
            if sink is not None:
                sink.write(chunk)
        if sink is not None:
            sink.flush()
            os.fsync(sink.fileno())
    finally:
        if sink is not None:
            sink.close()
    if count != record.size:
        raise ImageError(
            f"payload size mismatch for {record.path}: got {count}, expected {record.size}"
        )
    digest = hasher.hexdigest()
    if digest != record.sha256:
        raise ImageError(
            f"SHA-256 mismatch for {record.path}: got {digest}, expected {record.sha256}"
        )


def _open_archive(path: Path) -> zipfile.ZipFile:
    try:
        return zipfile.ZipFile(path, "r")
    except (OSError, zipfile.BadZipFile) as exc:
        raise ImageError(f"cannot open image {path}: {exc}") from exc


def verify_image(path: Path) -> dict:
    """Verify structure, file set, sizes and digests without extracting."""
    path = Path(path)
    with _open_archive(path) as archive:
        manifest = _read_manifest_from_archive(archive)
        by_name = {ROOT_PREFIX + item.path: item for item in manifest.files}
        infos = archive.infolist()[1:]
        if len(infos) != len(by_name):
            raise ImageError(
                f"archive payload count {len(infos)} does not match manifest {len(by_name)}"
            )
        seen = set()
        for info in infos:
            record = by_name.get(info.filename)
            if record is None:
                raise ImageError(f"unexpected or unsafe archive entry {info.filename!r}")
            if info.filename in seen:
                raise ImageError(f"duplicate archive entry {info.filename!r}")
            seen.add(info.filename)
            _check_payload_info(info, record)
            try:
                with archive.open(info, "r") as stream:
                    _hash_payload(stream, record)
            except (zipfile.BadZipFile, OSError, RuntimeError, EOFError) as exc:
                raise ImageError(f"cannot read {info.filename!r}: {exc}") from exc
        if seen != set(by_name):
            missing = sorted(set(by_name) - seen)
            raise ImageError(f"archive is missing payload entries: {missing}")
    summary = manifest_summary(manifest)
    summary["image"] = str(path)
    summary["archive_bytes"] = path.stat().st_size
    summary["archive_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return summary


def _remove_tree(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def extract_image(path: Path, output: Path) -> dict:
    """Verify and unpack the image's C:\\ root into output.

    output must not exist or be an empty directory.  Extraction is staged in
    a sibling temporary directory and moved into place only after every file
    passed its hash check.
    """
    path = Path(path)
    output = Path(output)
    if output.exists():
        if not output.is_dir() or any(output.iterdir()):
            raise ImageError(f"extraction target must be empty or absent: {output}")
    summary = verify_image(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=".windroid-extract-", dir=str(output.parent))
    )
    try:
        with _open_archive(path) as archive:
            manifest = _read_manifest_from_archive(archive)
            for record in manifest.files:
                info = archive.getinfo(ROOT_PREFIX + record.path)
                _check_payload_info(info, record)
                destination = staging.joinpath(*record.path.split("/"))
                # validate_relative_path already rejects traversal; this is a
                # second line of defence against surprising platform joins.
                root_resolved = staging.resolve()
                if root_resolved not in destination.resolve().parents:
                    raise ImageError(f"refusing to extract outside target: {record.path}")
                destination.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with archive.open(info, "r") as stream:
                        _hash_payload(stream, record, destination)
                except (zipfile.BadZipFile, OSError, RuntimeError, EOFError) as exc:
                    raise ImageError(f"cannot extract {record.path!r}: {exc}") from exc
        if output.exists():
            output.rmdir()  # verified empty above
        os.replace(staging, output)
    except Exception:
        _remove_tree(staging)
        raise
    summary["extracted_to"] = str(output)
    return summary


def format_summary(summary: dict) -> str:
    parts = [
        f"image={summary.get('image', '-')}",
        f"format={summary.get('format')}/{summary.get('version')}",
        f"profile={summary.get('profile')}",
        f"architecture={summary.get('architecture')}",
        f"files={summary.get('files')}",
        f"raw_bytes={summary.get('raw_bytes')}",
    ]
    if "archive_bytes" in summary:
        parts.append(f"archive_bytes={summary['archive_bytes']}")
    if "archive_sha256" in summary:
        parts.append(f"archive_sha256={summary['archive_sha256']}")
    if "extracted_to" in summary:
        parts.append(f"extracted_to={summary['extracted_to']}")
    return " ".join(parts)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="windroid_image.py",
        description=(
            "Build and verify .wdimg images from a user-supplied Windows ARM64 "
            "system tree. Microsoft binaries are never downloaded or bundled."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    pack = sub.add_parser("pack", help="pack a slim image from an extracted Windows root")
    pack.add_argument("source", type=Path, help="directory containing Windows/System32")
    pack.add_argument("-o", "--output", type=Path, required=True, help="output .wdimg path")
    pack.add_argument(
        "--profile",
        default="cmd-core",
        choices=sorted(PROFILES),
        help="slimming profile (default: cmd-core)",
    )

    verify = sub.add_parser("verify", help="verify structure, sizes and SHA-256 digests")
    verify.add_argument("image", type=Path)

    extract = sub.add_parser("extract", help="verify and unpack into an empty directory")
    extract.add_argument("image", type=Path)
    extract.add_argument("output", type=Path)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            summary = pack_image(args.source, args.output, args.profile)
        elif args.command == "verify":
            summary = verify_image(args.image)
        elif args.command == "extract":
            summary = extract_image(args.image, args.output)
        else:  # pragma: no cover - argparse enforces the choices
            parser.error(f"unknown command {args.command!r}")
        print(format_summary(summary))
        return 0
    except (ImageError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
