"""Independent reader/reference checks for bounded ZIP method fixtures."""

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile
import zlib

from largefile_ram_zip_method_fixture import MARKER, PASSWORD, generate, implode_literals


class MethodFixtureTests(unittest.TestCase):
    def test_implode_literal_wire_reference(self):
        # Eight uncoded zero literals: marker bits at bit positions 0,9,...,63.
        expected = bytes.fromhex("03f5f5f5f503f5f5f5f5010204081020408000")
        self.assertEqual(implode_literals(b"\x00" * 8), expected)

    def test_deflate64_subset_with_independent_zlib_decoder(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "method9.zip"
            m = generate(path, "deflate64-stored-blocks", 131072, True)
            archive = path.read_bytes()
            stream = archive[m["data_offset"]:m["data_offset"] + m["compressed_bytes"]]
            payload = zlib.decompress(stream, wbits=-15)
            self.assertEqual(hashlib.sha256(payload).hexdigest(), m["member_sha256"])
            self.assertTrue(payload.endswith(MARKER))
            with zipfile.ZipFile(path) as reader:
                self.assertEqual(reader.infolist()[0].compress_type, 9)

    def test_zipcrypto_with_independent_zip_reader_and_wrong_password(self):
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "encrypted.zip"
            m = generate(path, "zipcrypto-stored", 131072, True)
            with zipfile.ZipFile(path) as reader:
                payload = reader.read("member.bin", pwd=PASSWORD)
                self.assertEqual(hashlib.sha256(payload).hexdigest(), m["member_sha256"])
                self.assertTrue(payload.endswith(MARKER))
                with self.assertRaises(RuntimeError):
                    reader.read("member.bin", pwd=b"incorrect-test-password")


if __name__ == "__main__":
    unittest.main()
