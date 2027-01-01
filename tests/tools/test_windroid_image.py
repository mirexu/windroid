"""Unit and round-trip tests for tools/windroid_image.py (synthetic data only)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import windroid_image as wd  # noqa: E402


def _source_file_name(path: str) -> str:
    """Mimic Windows source spelling: mixed-case KernelBase/Ntdll names."""
    return {
        "Windows/System32/kernelbase.dll": "Windows/System32/KernelBase.dll",
        "Windows/System32/ntdll.dll": "Windows/System32/Ntdll.dll",
    }.get(path, path)


class ImageFixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.source = self.tmp / "source"
        self.contents = {}
        for index, canonical in enumerate(wd.CMD_CORE_FILES):
            data = (
                f"synthetic WinDroid image test payload {index}: {canonical}\n"
            ).encode("utf-8") * (index + 1)
            self.contents[canonical] = data
            target = self.source / _source_file_name(canonical)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        # Decoy files in the source tree must never enter the slim image.
        # Keep the decoy's spelling identical to the regression below so the
        # fixture itself creates only one file on case-sensitive Linux hosts.
        (self.source / "Windows/System32/WOW64.DLL").write_bytes(b"not selected")
        (self.source / "Windows/System32/en-US/kernelbase.dll.mui").write_bytes(
            b"also not selected"
        )
        self.output = self.tmp / "out" / "test.wdimg"

    def _build(self) -> dict:
        return wd.pack_image(self.source, self.output)

    def _rewrite_archive(self, transform) -> Path:
        """Copy archive entries through transform(name, bytes) -> bytes|None."""
        target = self.tmp / "rewritten.wdimg"
        with zipfile.ZipFile(self.output, "r") as src, zipfile.ZipFile(
            target, "w", compression=zipfile.ZIP_DEFLATED
        ) as dst:
            for info in src.infolist():
                data = src.read(info)
                changed = transform(info.filename, data)
                if changed is not None:
                    dst.writestr(info.filename, changed)
        return target


class PackTests(ImageFixture):
    def test_pack_reports_profile_and_reproducible_bytes(self) -> None:
        first = self._build()
        self.assertEqual(first["profile"], "cmd-core")
        self.assertEqual(first["architecture"], "arm64")
        self.assertEqual(first["format"], "windroid-image")
        self.assertEqual(first["version"], 1)
        self.assertEqual(first["files"], 8)
        self.assertEqual(
            first["raw_bytes"], sum(len(value) for value in self.contents.values())
        )
        self.assertEqual(first["archive_bytes"], self.output.stat().st_size)
        self.assertEqual(
            first["archive_sha256"], hashlib.sha256(self.output.read_bytes()).hexdigest()
        )
        first_bytes = self.output.read_bytes()
        second_output = self.tmp / "again.wdimg"
        wd.pack_image(self.source, second_output)
        self.assertEqual(first_bytes, second_output.read_bytes())

    def test_archive_layout_is_android_stream_friendly(self) -> None:
        self._build()
        with zipfile.ZipFile(self.output, "r") as archive:
            infos = archive.infolist()
            self.assertEqual(infos[0].filename, "manifest.json")
            names = [info.filename for info in infos]
            self.assertEqual(
                names[1:],
                sorted("root/" + name for name in self.contents),
            )
            self.assertTrue(all(info.compress_type == zipfile.ZIP_DEFLATED for info in infos))
            for info in infos:
                self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
            manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
            self.assertEqual(manifest["entry"], "Windows/System32/cmd.exe")
            self.assertEqual(manifest["system32"], "Windows/System32")
            self.assertEqual(
                [item["path"] for item in manifest["files"]], sorted(self.contents)
            )
            for item in manifest["files"]:
                self.assertEqual(item["size"], len(self.contents[item["path"]]))
                self.assertEqual(
                    item["sha256"], hashlib.sha256(self.contents[item["path"]]).hexdigest()
                )
            for info in infos[1:]:
                canonical = info.filename[len("root/") :]
                self.assertEqual(archive.read(info), self.contents[canonical])
                # Payload entries are regular non-symlink files.
                self.assertEqual((info.external_attr >> 16) & 0o170000, 0o100000)

    def test_missing_profile_file_is_rejected_without_output(self) -> None:
        (self.source / "Windows/System32/apisetschema.dll").unlink()
        with self.assertRaisesRegex(wd.ImageError, "apisetschema.dll"):
            self._build()
        self.assertFalse(self.output.exists())
        leftovers = list(self.output.parent.glob(".windroid-image-*")) if self.output.parent.exists() else []
        self.assertEqual(leftovers, [])

    def test_unknown_profile_is_rejected(self) -> None:
        with self.assertRaisesRegex(wd.ImageError, "unknown or unsupported profile"):
            wd.pack_image(self.source, self.output, "everything")

    @unittest.skipIf(
        os.path.normcase("A") == os.path.normcase("a"),
        "a case-insensitive host cannot hold two case-colliding source files",
    )
    def test_source_case_collision_is_rejected(self) -> None:
        collision = self.source / "Windows/System32/CMd.exe"
        collision.write_bytes(b"collision")
        with self.assertRaisesRegex(wd.ImageError, "case-colliding"):
            self._build()

    def test_case_insensitive_decoy_is_ignored(self) -> None:
        # A decoy with a different canonical name is allowed and ignored.
        (self.source / "Windows/System32/WOW64.DLL").write_bytes(b"decoy")
        summary = self._build()
        self.assertEqual(summary["files"], 8)


class VerifyTests(ImageFixture):
    def test_verify_accepts_fresh_image(self) -> None:
        self._build()
        summary = wd.verify_image(self.output)
        self.assertEqual(summary["files"], 8)
        self.assertEqual(summary["archive_bytes"], self.output.stat().st_size)

    def test_verify_detects_modified_manifest_digest(self) -> None:
        self._build()

        def edit_manifest(name: str, data: bytes):
            if name != "manifest.json":
                return data
            manifest = json.loads(data)
            manifest["files"][0]["sha256"] = "0" * 64
            return json.dumps(manifest).encode("utf-8")

        bad = self._rewrite_archive(edit_manifest)
        with self.assertRaisesRegex(wd.ImageError, "SHA-256 mismatch"):
            wd.verify_image(bad)

    def test_verify_detects_corrupt_payload(self) -> None:
        self._build()
        target = self.tmp / "corrupt.wdimg"
        raw = bytearray(self.output.read_bytes())
        # Flip one byte near the end of the archive, inside the last deflate stream.
        raw[-20] ^= 0x5A
        target.write_bytes(bytes(raw))
        with self.assertRaises(wd.ImageError):
            wd.verify_image(target)

    def test_verify_rejects_wrong_file_set(self) -> None:
        self._build()

        # Remove one expected payload entry: count mismatch.
        target = self.tmp / "missing-entry.wdimg"
        with zipfile.ZipFile(self.output, "r") as src, zipfile.ZipFile(
            target, "w", compression=zipfile.ZIP_DEFLATED
        ) as dst:
            for info in src.infolist():
                if info.filename == "root/Windows/System32/locale.nls":
                    continue
                dst.writestr(info.filename, src.read(info))
        with self.assertRaisesRegex(wd.ImageError, "count"):
            wd.verify_image(target)

    def test_verify_rejects_unexpected_extra_entry(self) -> None:
        self._build()
        target = self.tmp / "extra.wdimg"
        with zipfile.ZipFile(self.output, "r") as src, zipfile.ZipFile(
            target, "w", compression=zipfile.ZIP_DEFLATED
        ) as dst:
            for info in src.infolist():
                dst.writestr(info.filename, src.read(info))
            dst.writestr("root/Windows/System32/wow64.dll", b"extra")
        with self.assertRaisesRegex(
            wd.ImageError, "unexpected or unsafe|does not match manifest"
        ):
            wd.verify_image(target)

    def test_verify_rejects_path_traversal_in_manifest(self) -> None:
        self._build()

        def edit_manifest(name: str, data: bytes):
            if name != "manifest.json":
                return data
            manifest = json.loads(data)
            manifest["files"][0]["path"] = "../../../outside.dll"
            return json.dumps(manifest).encode("utf-8")

        bad = self._rewrite_archive(edit_manifest)
        with self.assertRaisesRegex(wd.ImageError, "unsafe segment"):
            wd.verify_image(bad)

    def test_verify_rejects_manifest_path_tricks(self) -> None:
        self._build()

        def edit_manifest(name: str, data: bytes):
            if name != "manifest.json":
                return data
            manifest = json.loads(data)
            manifest["files"][0]["path"] = "C:/Windows/System32/evil.dll"
            return json.dumps(manifest).encode("utf-8")

        bad = self._rewrite_archive(edit_manifest)
        with self.assertRaisesRegex(wd.ImageError, "forbidden character"):
            wd.verify_image(bad)

    def test_verify_rejects_wrong_version_and_architecture(self) -> None:
        self._build()
        for field, value, message in (
            ("version", 2, "unsupported image version"),
            ("architecture", "x86_64", "unsupported architecture"),
            ("entry", "Windows/System32/other.exe", "unsupported entry layout"),
            ("profile", "everything", "unknown or unsupported profile"),
        ):
            def edit_manifest(name: str, data: bytes, field=field, value=value):
                if name != "manifest.json":
                    return data
                manifest = json.loads(data)
                manifest[field] = value
                return json.dumps(manifest).encode("utf-8")

            bad = self.tmp / f"bad-{field}.wdimg"
            with zipfile.ZipFile(self.output, "r") as src, zipfile.ZipFile(
                bad, "w", compression=zipfile.ZIP_DEFLATED
            ) as dst:
                for info in src.infolist():
                    path = info.filename
                    data = src.read(info)
                    dst.writestr(path, edit_manifest(path, data))
            with self.subTest(field=field), self.assertRaisesRegex(wd.ImageError, message):
                wd.verify_image(bad)


class ExtractTests(ImageFixture):
    def test_extract_writes_exact_bytes_and_cleans_staging(self) -> None:
        self._build()
        target = self.tmp / "extracted"
        summary = wd.extract_image(self.output, target)
        self.assertEqual(summary["extracted_to"], str(target))
        written = sorted(
            path.relative_to(target).as_posix() for path in target.rglob("*") if path.is_file()
        )
        self.assertEqual(written, sorted(self.contents))
        for canonical, data in self.contents.items():
            self.assertEqual((target / canonical).read_bytes(), data)
        self.assertEqual(list(self.tmp.glob(".windroid-extract-*")), [])

    def test_extract_refuses_non_empty_target(self) -> None:
        self._build()
        target = self.tmp / "busy"
        target.mkdir()
        (target / "keep.txt").write_text("keep", encoding="utf-8")
        with self.assertRaisesRegex(wd.ImageError, "empty or absent"):
            wd.extract_image(self.output, target)
        self.assertEqual((target / "keep.txt").read_text(encoding="utf-8"), "keep")

    def test_extract_accepts_existing_empty_directory(self) -> None:
        self._build()
        target = self.tmp / "empty-target"
        target.mkdir()
        wd.extract_image(self.output, target)
        self.assertEqual(len(list(target.rglob("*.dll"))), 5)

    def test_extract_does_not_touch_target_when_hash_fails(self) -> None:
        self._build()

        def edit_manifest(name: str, data: bytes):
            if name != "manifest.json":
                return data
            manifest = json.loads(data)
            manifest["files"][-1]["sha256"] = "f" * 64
            return json.dumps(manifest).encode("utf-8")

        bad = self._rewrite_archive(edit_manifest)
        target = self.tmp / "should-not-exist"
        with self.assertRaisesRegex(wd.ImageError, "SHA-256 mismatch"):
            wd.extract_image(bad, target)
        self.assertFalse(target.exists())
        self.assertEqual(list(self.tmp.glob(".windroid-extract-*")), [])


class HelperTests(unittest.TestCase):
    def test_reject_unsafe_relative_paths(self) -> None:
        for path in (
            "",
            "/abs",
            "root/",
            "a//b",
            "a/./b",
            "a/../b",
            "..",
            "a\\b",
            "C:/x",
            "a:b",
            "a/\x00b",
            "a/b.",
            "a/b ",
            "a/" * 200 + "b",
            123,
            None,
        ):
            with self.subTest(path=path), self.assertRaises(wd.ImageError):
                wd.validate_relative_path(path)

    def test_cli_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "src"
            for canonical in wd.CMD_CORE_FILES:
                target = source / _source_file_name(canonical)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(("cli " + canonical).encode("utf-8"))
            image = root / "cli.wdimg"
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(
                    wd.main(["pack", str(source), "-o", str(image), "--profile", "cmd-core"]),
                    0,
                )
            self.assertIn("profile=cmd-core", out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(wd.main(["verify", str(image)]), 0)
            self.assertIn("files=8", out.getvalue())
            extracted = root / "unpacked"
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(wd.main(["extract", str(image), str(extracted)]), 0)
            self.assertTrue((extracted / "Windows/System32/cmd.exe").is_file())
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(wd.main(["verify", str(root / "missing.wdimg")]), 1)
            self.assertIn("error:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
