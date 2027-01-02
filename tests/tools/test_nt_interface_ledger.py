"""Tests for tools/nt_interface_ledger.py (synthetic inventory fixtures only)."""

from __future__ import annotations

import io
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL = REPO_ROOT / "tools" / "nt_interface_ledger.py"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import nt_interface_ledger as ledger  # noqa: E402

STATUS_LABELS = {
    ledger.TESTED,
    ledger.PARTIAL,
    ledger.SYNTHETIC,
    ledger.HOST_OVERLAY,
}


def _write_inventory(path: Path, encoding: str = "utf-16") -> Path:
    """Write a small wrealinspect-shaped dump; only 3 of its 4 Nt* names are registered."""
    lines = [
        "wrealinspect ntdll stub inventory (synthetic test fixture)",
        "build=test-build",
        "named_exports=7 service_stubs=4 unique_ssn=4 ssn_range=0x0..0x55 forwarders=0 non_stubs=3",
        "stub NtClose ordinal=1 rva=0x1000 ssn=0xf aligned=1 ret=1 pad=1",
        "stub NtCreateFile ordinal=2 rva=0x1020 ssn=0x55 aligned=1 ret=1 pad=1",
        "stub NtAcceptConnectPort ordinal=3 rva=0x1040 ssn=0x2 aligned=1 ret=1 pad=1",
        "stub NtContinue ordinal=4 rva=0x1060 ssn=0x43 aligned=1 ret=1 pad=1",
    ]
    path.write_text("\r\n".join(lines) + "\r\n", encoding=encoding, newline="")
    return path


def _run_main(args: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with mock.patch.object(sys, "argv", [str(TOOL), *args]):
        with redirect_stdout(out), redirect_stderr(err):
            code = ledger.main()
    return code, out.getvalue(), err.getvalue()


def _table_names(markdown: str) -> list[str]:
    return re.findall(r"^\|\s*`(Nt\w+)`\s*\|", markdown, re.M)


class RegistrationTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.services, cls.skipped, cls.raw = ledger.scan_registrations()
        cls.by_name = {service.name: service for service in cls.services}

    def test_all_registrations_have_status_and_resolve(self) -> None:
        self.assertGreater(len(self.services), 0)
        names = [service.name for service in self.services]
        self.assertEqual(len(names), len(set(names)), "service table has duplicate names")

        # Every parsed registration must be covered by the curated status table,
        # and no curated entry may be stale.
        self.assertEqual(set(ledger.SERVICE_STATUS), set(names))
        for service in self.services:
            status, note = ledger.SERVICE_STATUS[service.name]
            with self.subTest(service=service.name):
                self.assertIn(status, STATUS_LABELS)
                self.assertTrue(note.strip())
                self.assertGreaterEqual(len(service.registrations), 1)
                for registration in service.registrations:
                    self.assertGreater(registration.line, 0)
                    self.assertIsNotNone(
                        ledger.find_definition(registration.handler, registration.file),
                        f"{service.name}: handler {registration.handler} not resolved",
                    )

    def test_parser_finds_each_registration_shape(self) -> None:
        # Core kernel registrations, per-family table registrations, a host
        # register_handler addition and host replace_handler overrides.
        for name in (
            "NtClose",
            "NtQueryVirtualMemory",
            "NtWaitForSingleObject",
            "NtCreateSection",
            "NtQueryDirectoryFileEx",
            "NtContinue",
            "NtOpenKey",
        ):
            with self.subTest(service=name):
                self.assertIn(name, self.by_name)

        close = self.by_name["NtClose"]
        self.assertTrue(close.host_overridden)
        self.assertEqual(close.family, "kernel")
        self.assertEqual(
            [(r.file, r.handler) for r in close.registrations],
            [("src/nt_kernel.cpp", "NtKernel::handle_close"),
             ("host/src/wnrealinit.cpp", "handle_close_file")],
        )
        for name in ("NtCreateFile", "NtOpenFile"):
            self.assertTrue(self.by_name[name].host_overridden)
        self.assertFalse(self.by_name["NtContinue"].host_overridden)
        self.assertEqual(self.by_name["NtContinue"].family, "host")

        # The duplicate NtClose rows in the sync and file tables are skipped
        # (not effective registrations) and reported separately.
        self.assertEqual(
            sorted(registration.handler for registration in self.skipped),
            ["SyncServices::nt_close", "trampoline_close"],
        )
        self.assertTrue(all(registration.name == "NtClose" for registration in self.skipped))
        effective_registrations = sum(len(s.registrations) for s in self.services)
        self.assertEqual(len(self.raw), effective_registrations + len(self.skipped))

    def test_render_lists_every_service_and_reports_totals(self) -> None:
        code, out, err = _run_main(["--no-inventory"])
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        rows = _table_names(out)
        self.assertEqual(sorted(rows), sorted(self.by_name))
        self.assertEqual(len(rows), len(set(rows)))
        self.assertIn(f"{len(self.services)} distinct registered service names", out)
        self.assertIn("**SSN inventory: UNKNOWN.**", out)
        self.assertIn("`SSN**` values are from", out)
        self.assertNotIn("`?`", out.replace("SSN column shows `?`", ""))


class InventoryTests(unittest.TestCase):
    def test_inventory_parser_accepts_utf16_and_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for encoding in ("utf-16", "utf-8"):
                with self.subTest(encoding=encoding):
                    path = _write_inventory(Path(tmp) / f"ntdll-{encoding}.txt", encoding)
                    inventory = ledger.load_inventory(path)
                    self.assertIsNotNone(inventory)
                    self.assertEqual(inventory["header"]["service_stubs"], "4")
                    self.assertEqual(inventory["header"]["unique_ssn"], "4")
                    self.assertEqual(inventory["nt_names"],
                                     ["NtAcceptConnectPort", "NtClose", "NtContinue", "NtCreateFile"])
                    self.assertEqual(inventory["stubs"]["NtClose"], (1, 0x1000, 0xF))
                    self.assertEqual(inventory["stubs"]["NtContinue"][2], 0x43)

    def test_compare_against_temp_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inventory_path = _write_inventory(Path(tmp) / "ntdll-list.txt")
            code, out, err = _run_main(
                ["--inventory", str(inventory_path), "--list-missing"]
            )
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertIn(
            "Registered names found in the inventory: **3/4 = 75.0%**", out
        )
        self.assertIn("1 `Nt*` stubs are not registered", out)
        service_count = len(ledger.scan_registrations()[0])
        self.assertIn(f"{service_count - 3} registered names are absent", out)
        self.assertIn("Unregistered `Nt*` stubs in the sample inventory: `NtAcceptConnectPort`", out)

        rows = {
            match.group(1): match.group(0)
            for match in re.finditer(r"^\|\s*`(Nt\w+)`\s*\|.*$", out, re.M)
        }
        self.assertIn("| 0xf |", rows["NtClose"])
        self.assertIn("| 0x43 |", rows["NtContinue"])
        self.assertIn("| 0x55 |", rows["NtCreateFile"])
        # An unregistered name never appears as a service row.
        self.assertNotIn("NtAcceptConnectPort", rows)

    def test_cli_no_inventory_reports_unknown_coverage(self) -> None:
        # End-to-end through the real entry point; --no-inventory must ignore any
        # dump on the build machine, so coverage is honestly UNKNOWN.
        result = subprocess.run(
            [sys.executable, "-X", "utf8", str(TOOL), "--no-inventory"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("**SSN inventory: UNKNOWN.**", result.stdout)
        self.assertIn("SSN column shows `?`", result.stdout)
        self.assertNotIn("Registered names found in the inventory", result.stdout)
        self.assertEqual(len(_table_names(result.stdout)),
                         len(ledger.scan_registrations()[0]))


class UpdateDocTests(unittest.TestCase):
    def test_update_doc_renders_and_is_idempotent_on_temp_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inventory_path = _write_inventory(root / "ntdll-list.txt")
            doc = root / "ledger.md"
            original = (
                "# Temporary ledger copy\n"
                "\n"
                "Prose before the generated block stays verbatim.\n"
                "\n"
                f"{ledger.DOC_BEGIN}\n"
                "stale placeholder block\n"
                f"{ledger.DOC_END}\n"
                "\n"
                "Prose after the generated block stays verbatim.\n"
            )
            doc.write_text(original, encoding="utf-8", newline="\n")
            args = ["--inventory", str(inventory_path), "--update-doc", str(doc)]

            first_code, first_out, first_err = _run_main(args)
            self.assertEqual(first_code, 0, first_err)
            self.assertIn("updated", first_out)
            after_first = doc.read_bytes()
            text = after_first.decode("utf-8")

            self.assertNotIn("stale placeholder block", text)
            self.assertTrue(text.startswith(
                "# Temporary ledger copy\n\nProse before the generated block stays verbatim.\n"
            ))
            self.assertTrue(text.endswith(
                "\nProse after the generated block stays verbatim.\n"
            ))
            self.assertEqual(text.count(ledger.DOC_BEGIN), 1)
            self.assertEqual(text.count(ledger.DOC_END), 1)
            block = text.split(ledger.DOC_BEGIN, 1)[1].split(ledger.DOC_END, 1)[0].strip("\n")

            # The embedded block is exactly what the default render prints.
            render_code, render_out, render_err = _run_main(
                ["--inventory", str(inventory_path)]
            )
            self.assertEqual(render_code, 0, render_err)
            self.assertEqual(render_out.strip("\n"), block)
            rows = _table_names(block)
            self.assertEqual(len(rows), len(ledger.scan_registrations()[0]))
            self.assertIn("**3/4 = 75.0%**", block)

            # Re-running the update on the already updated document is a no-op.
            second_code, second_out, second_err = _run_main(args)
            self.assertEqual(second_code, 0, second_err)
            self.assertIn("updated", second_out)
            self.assertEqual(doc.read_bytes(), after_first)


class FailurePathTests(unittest.TestCase):
    def test_missing_status_entry_exits_2(self) -> None:
        fake = ledger.Service(
            name="NtBrandNewService",
            family="host",
            registrations=(
                ledger.Registration(
                    name="NtBrandNewService",
                    file="host/src/wnrealinit.cpp",
                    line=2464,
                    handler="handle_brand_new",
                    kind="host-register",
                ),
            ),
            host_overridden=False,
        )
        with mock.patch.object(
            ledger, "scan_registrations", return_value=([fake], [], [fake.registrations[0]])
        ):
            code, out, err = _run_main(["--no-inventory"])

        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn(
            "error: registered services have no curated status/scope entry in "
            "SERVICE_STATUS: NtBrandNewService",
            err,
        )
        self.assertNotIn("NtBrandNewService", ledger.SERVICE_STATUS)


if __name__ == "__main__":
    unittest.main()
