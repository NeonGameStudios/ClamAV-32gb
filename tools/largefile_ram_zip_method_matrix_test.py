"""Validate method-matrix fixture oracles with independent library readers."""

import bz2
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile
import zlib
from types import SimpleNamespace

from largefile_ram_zip_method_fixture import PASSWORD
from largefile_ram_zip_method_matrix import generate_controls, source_manifest_bytes, run_controls


class MatrixOracleTests(unittest.TestCase):
    def test_packaged_provenance_is_regenerated_before_scanning(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            (source / "tools").mkdir(parents=True)
            (source / "provenance").mkdir()
            generator = source / "tools/largefile_source_manifest.sh"
            shutil.copyfile(Path(__file__).parent / "largefile_source_manifest.sh", generator)
            payload = source / "payload.c"
            payload.write_bytes(b"frozen bytes")
            manifest = source / "provenance/source-content.sha256"
            subprocess.run(["sh", str(generator), str(source), str(manifest)], check=True)
            controls = root / "controls"
            controls.mkdir()
            (controls / "manifest.json").write_text('{"cases": []}')
            library = root / "library"
            library.write_bytes(b"library bytes")
            evidence = root / "evidence"
            evidence.mkdir()
            args = SimpleNamespace(source=source, controls=controls, evidence=evidence,
                                   library=library, library_sha256=hashlib.sha256(library.read_bytes()).hexdigest(),
                                   source_manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest(), case=None)
            with self.assertRaisesRegex(ValueError, "no matching method controls"):
                run_controls(args)
            self.assertEqual((evidence / "source-content.sha256").read_bytes(), manifest.read_bytes())
            # A changed source must fail before any scanner is launched.
            payload.write_bytes(b"changed bytes")
            args.evidence = root / "changed-evidence"
            args.evidence.mkdir()
            with self.assertRaisesRegex(ValueError, "no longer matches provenance"):
                run_controls(args)

    def test_manifest_matches_complete_filename_sort(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "a").mkdir()
            (root / "a/child").write_bytes(b"child")
            (root / "a.txt").write_bytes(b"file")
            expected = (hashlib.sha256(b"file").hexdigest() + "  ./a.txt\n" +
                        hashlib.sha256(b"child").hexdigest() + "  ./a/child\n")
            self.assertEqual(source_manifest_bytes(root), expected.encode())

    def test_valid_payloads_passwords_and_truncated_streams(self):
        with TemporaryDirectory() as temporary:
            controls = Path(temporary) / "controls"
            with redirect_stdout(StringIO()):
                generate_controls(controls, Path(__file__).resolve().parent.parent)
            cases = json.loads((controls / "manifest.json").read_text())["cases"]
            self.assertEqual(len(cases), 18)
            for database in ("db-correct", "db-wrong"):
                self.assertIn("Engine:51-255,Container:CL_TYPE_ZIP;0;",
                              (controls / database / "password.pwdb").read_text())
            for case in cases:
                with self.subTest(case=case["id"]):
                    path = controls / case["fixture"]
                    data = path.read_bytes()
                    self.assertEqual(hashlib.sha256(data).hexdigest(), case["archive_sha256"])
                    with zipfile.ZipFile(path) as reader:
                        info = reader.infolist()[0]
                        header = data[info.header_offset:info.header_offset + 30]
                        offset = info.header_offset + 30 + int.from_bytes(header[26:28], "little") + int.from_bytes(header[28:30], "little")
                        stream = data[offset:offset + info.compress_size]
                        if "max-files" in case["id"] or "max-scan-size" in case["id"]:
                            payload = reader.read(info, pwd=PASSWORD)
                        elif "wrong-password" in case["id"]:
                            with self.assertRaises(RuntimeError):
                                reader.read(info, pwd=b"incorrect-test-password")
                            payload = reader.read(info, pwd=PASSWORD)
                        elif "truncated" in case["id"]:
                            if info.compress_type in (8, 9):
                                with self.assertRaises(zlib.error):
                                    zlib.decompress(stream, wbits=-15)
                            elif info.compress_type == 12:
                                with self.assertRaises(ValueError):
                                    bz2.decompress(stream)
                            else:
                                # Literal-only Implode has exactly 9 bits per
                                # byte after its 10-byte trees: one byte is absent.
                                self.assertEqual(len(stream), 10 + (info.file_size // 8) * 9 - 1)
                            continue
                        elif info.compress_type == 9:
                            payload = zlib.decompress(stream, wbits=-15)
                        elif info.compress_type == 6:
                            self.assertEqual(len(stream), 10 + (info.file_size // 8) * 9)
                            continue
                        else:
                            payload = reader.read(info, pwd=PASSWORD)
                        self.assertEqual(len(payload), case["member_bytes"])
                        self.assertEqual(hashlib.sha256(payload).hexdigest(), case["intended_member_sha256"])


if __name__ == "__main__":
    unittest.main()
