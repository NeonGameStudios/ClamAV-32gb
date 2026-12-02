import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile

from largefile_ram_zip_structure_fixture import generate, sha


class StructureFixtureTests(unittest.TestCase):
    def test_stored_only_mode_has_stored_outer_and_inner_members(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary) / "stored-controls"
            for case in generate(root, stored_only=True):
                self.assertEqual(case["outer_method"], "stored")
                data = (root / case["fixture"]).read_bytes()
                with zipfile.ZipFile(io.BytesIO(data)) as outer:
                    self.assertTrue(all(info.compress_type == zipfile.ZIP_STORED for info in outer.infolist()))
                    if case["id"].startswith("nested"):
                        inner = outer.read("inner.zip")
                        with zipfile.ZipFile(io.BytesIO(inner)) as nested:
                            self.assertTrue(all(info.compress_type == zipfile.ZIP_STORED for info in nested.infolist()))
                        if case["expected"] != "incomplete":
                            self.assertEqual(case["logical_bytes"], len(data) + len(inner) + case["leaves"][0]["bytes"])

    def test_independent_catalogues_hashes_crc_and_boundaries(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary) / "controls"
            cases = generate(root)
            self.assertEqual(len(cases), 7)
            for case in cases:
                with self.subTest(case=case["id"]):
                    data = (root / case["fixture"]).read_bytes()
                    self.assertEqual(len(data), case["archive_bytes"])
                    self.assertEqual(sha(data), case["archive_sha256"])
                    archive = zipfile.ZipFile(io.BytesIO(data))
                    if case["id"].startswith("nested"):
                        inner = archive.read("inner.zip")
                        self.assertEqual(sha(inner), case["inner_sha256"])
                        self.assertEqual(len(inner), case["inner_bytes"])
                        archive.close()
                        archive = zipfile.ZipFile(io.BytesIO(inner))
                    with archive:
                        self.assertEqual(archive.namelist(), [item["name"] for item in case["leaves"]])
                        for item in case["leaves"]:
                            if case["expected"] == "incomplete":
                                with self.assertRaises(zipfile.BadZipFile):
                                    archive.read(item["name"])
                            else:
                                payload = archive.read(item["name"])
                                self.assertEqual(len(payload), item["bytes"])
                                self.assertEqual(sha(payload), item["sha256"])
                                self.assertEqual(sha(payload.lower()), item["lowercase_sha256"])
                    if case["id"] == "multiple-max-scan-size":
                        self.assertEqual(case["max_scan_size"], case["archive_bytes"] + case["leaves"][0]["bytes"])

    def test_generation_is_byte_identical(self):
        with TemporaryDirectory() as temporary:
            first, second = Path(temporary) / "first", Path(temporary) / "second"
            self.assertEqual(generate(first), generate(second))
            for file in first.iterdir():
                self.assertEqual(file.read_bytes(), (second / file.name).read_bytes())


if __name__ == "__main__":
    unittest.main()
