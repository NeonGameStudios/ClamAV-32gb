#!/usr/bin/env python3
"""Check ZIP fixtures, including an unsupported LZMA negative control."""

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
import zipfile

from largefile_ram_zip_fixture import (MARKER, corrupt_stored_member, empty_member_fixture,
                                       generate, post_detection_crc_fixture)


class ZipMethodFixtureTests(unittest.TestCase):
    def test_empty_control_set_includes_hashed_standalone_inputs(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary) / "cases"
            script = Path(__file__).with_name("largefile_ram_empty_zip_controls.py")
            subprocess.run([sys.executable, str(script), str(root)], check=True, capture_output=True)
            manifest = json.loads((root / "fixture-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(len(manifest["cases"]), 16)
            for case in manifest["cases"]:
                expected = ("detected" if case["positive"] else "complete-clean") if case["case"] == "valid" else "non-clean-incomplete"
                self.assertEqual(case["expected"], expected)
                self.assertEqual(case["root_and_member_logical_bytes"], case["bytes"] + len(MARKER))
            for entry in manifest["standalone_controls"] + manifest["cases"] + [manifest["signature"], manifest["post_detection_crc_control"]]:
                self.assertEqual(hashlib.sha256((root / entry["file"]).read_bytes()).hexdigest(), entry["sha256"])
            self.assertEqual((root / "sibling-positive.bin").read_bytes(), MARKER)
            self.assertNotEqual((root / "sibling-clean.bin").read_bytes(), MARKER)
            second = subprocess.run([sys.executable, str(script), str(root)], capture_output=True)
            self.assertNotEqual(second.returncode, 0)

    def test_post_detection_crc_fixture_has_ordered_positive_then_corrupt_member(self):
        data = post_detection_crc_fixture()
        self.assertNotEqual(data[-len(MARKER):], MARKER)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertEqual(archive.namelist(), ["positive.bin", "corrupt.bin"])
            self.assertEqual(archive.read("positive.bin"), MARKER)
            with self.assertRaises(zipfile.BadZipFile):
                archive.read("corrupt.bin")

    def test_empty_controls_have_clean_and_member_eof_positive_variants(self):
        for positive in (False, True):
            data = empty_member_fixture("valid", positive=positive)
            self.assertNotEqual(data[-len(MARKER):], MARKER)
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                self.assertEqual(archive.read("sibling.bin").endswith(MARKER), positive)

    def test_empty_member_controls_preserve_sibling_and_mutate_both_headers(self):
        for case in ("valid", "bad-crc", "unsupported-method", "encrypted"):
          for sibling_first in (False, True):
            with self.subTest(case=case, sibling_first=sibling_first):
                data = empty_member_fixture(case, sibling_first=sibling_first)
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    empty, sibling = archive.getinfo("empty.bin"), archive.getinfo("sibling.bin")
                    self.assertEqual(empty.file_size, 0)
                    self.assertEqual(empty.compress_size, 0)
                    self.assertEqual(archive.read(sibling), MARKER)
                    self.assertEqual(empty.CRC, 1 if case == "bad-crc" else 0)
                    self.assertEqual(empty.compress_type, 99 if case == "unsupported-method" else 0)
                    self.assertEqual(empty.flag_bits & 1, 1 if case == "encrypted" else 0)
                    local, central = empty.header_offset, archive.start_dir
                    if sibling_first:
                        central += (46 + int.from_bytes(data[central + 28:central + 30], "little") +
                                    int.from_bytes(data[central + 30:central + 32], "little") +
                                    int.from_bytes(data[central + 32:central + 34], "little"))
                self.assertEqual(data[local + 14:local + 18], data[central + 16:central + 20])
                self.assertEqual(data[local + 8:local + 10], data[central + 10:central + 12])
                self.assertEqual(data[local + 6:local + 8], data[central + 8:central + 10])

    def test_generated_methods_round_trip_clean_and_late_positive(self):
        methods = {"stored": zipfile.ZIP_STORED,
                   "deflate": zipfile.ZIP_DEFLATED,
                   "bzip2": zipfile.ZIP_BZIP2,
                   "lzma": zipfile.ZIP_LZMA}
        with TemporaryDirectory() as temporary:
            for method, compression in methods.items():
                for positive in (False, True):
                    with self.subTest(method=method, positive=positive):
                        path = Path(temporary) / f"{method}-{positive}.zip"
                        metadata = generate(path, 1024 * 1024 + 7, method, positive)
                        with zipfile.ZipFile(path) as archive:
                            info = archive.infolist()[0]
                            payload = archive.read(info)
                        self.assertEqual(info.compress_type, compression)
                        self.assertEqual(len(payload), metadata["member_bytes"])
                        self.assertEqual(hashlib.sha256(payload).hexdigest(), metadata["member_sha256"])
                        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), metadata["archive_sha256"])
                        self.assertEqual(payload.endswith(MARKER), positive)
                        self.assertEqual(metadata["marker_offset"],
                                         len(payload) - len(MARKER) if positive else None)

    def test_stored_corruption_changes_one_payload_byte_but_not_declared_crc(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "stored-corrupt.zip"
            metadata = generate(path, 1024 * 1024 + 7, "stored", True)
            with zipfile.ZipFile(path) as archive:
                declared_crc = archive.infolist()[0].CRC
                original = archive.read("member.bin")
            mutation = corrupt_stored_member(path, 17)
            self.assertEqual(mutation["declared_crc32"], declared_crc)
            self.assertEqual(mutation["original_byte"], original[17])
            self.assertEqual(mutation["corrupted_byte"], original[17] ^ 1)
            self.assertNotEqual(mutation["archive_sha256"], metadata["archive_sha256"])
            self.assertNotEqual(mutation["actual_member_sha256"], metadata["member_sha256"])
            with zipfile.ZipFile(path) as archive:
                with self.assertRaises(zipfile.BadZipFile):
                    archive.read("member.bin")

    def test_corruption_control_rejects_out_of_range_or_compressed_member(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            stored = root / "stored.zip"
            deflate = root / "deflate.zip"
            generate(stored, 32, "stored", False)
            generate(deflate, 32, "deflate", False)
            with self.assertRaisesRegex(ValueError, "outside"):
                corrupt_stored_member(stored, 32)
            with self.assertRaisesRegex(ValueError, "one Stored member"):
                corrupt_stored_member(deflate, 0)

    def test_corrupt_cli_reports_actual_file_and_member_hashes(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "stored-cli-corrupt.zip"
            output = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("largefile_ram_zip_fixture.py")),
                 "--output", str(path), "--member-bytes", "128", "--method", "stored",
                 "--corrupt-stored-offset", "17"],
                check=True, capture_output=True, text=True)
            metadata = json.loads(output.stdout)
            self.assertEqual(metadata["archive_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertNotEqual(metadata["member_sha256"],
                                metadata["member_sha256_before_corruption"])
            with zipfile.ZipFile(path) as archive:
                with self.assertRaises(zipfile.BadZipFile):
                    archive.read("member.bin")


if __name__ == "__main__":
    unittest.main()
