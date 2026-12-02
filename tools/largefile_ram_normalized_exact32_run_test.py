"""Small independent controls for the external exact-size ZIP oracle."""
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile

from largefile_ram_normalized_exact32_run import digest, oracle


class ExactMemberOracleTests(unittest.TestCase):
    def fixture(self, root):
        payload = b"A" * (131072 - 16) + b"EDGE-LATE-MARKER"
        path = root / "fixture.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("member.bin", payload)
        case = {"archive_bytes": path.stat().st_size, "archive_sha256": digest(path),
                "member_bytes": len(payload), "member_sha256": hashlib.sha256(payload).hexdigest(),
                "tail_hex": payload[-16:].hex()}
        return path, case, payload

    def test_raw_and_normalized_hashes_are_distinct_and_exact(self):
        with TemporaryDirectory() as temporary:
            path, case, payload = self.fixture(Path(temporary))
            result = oracle(path, case)
            self.assertTrue(result["passed"])
            self.assertEqual(result["ascii_lower_sha256"], hashlib.sha256(payload.lower()).hexdigest())
            self.assertNotEqual(result["member_sha256"], result["ascii_lower_sha256"])

    def test_wrong_member_hash_and_tail_reject(self):
        with TemporaryDirectory() as temporary:
            path, case, _ = self.fixture(Path(temporary))
            for field, value in (("member_sha256", "0" * 64), ("tail_hex", "00" * 16)):
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "oracle identity/hash/tail"):
                    oracle(path, {**case, field: value})

    def test_declared_boundary_and_archive_hash_reject(self):
        with TemporaryDirectory() as temporary:
            path, case, _ = self.fixture(Path(temporary))
            with self.assertRaisesRegex(ValueError, "catalogue"):
                oracle(path, {**case, "member_bytes": case["member_bytes"] + 1})
            with self.assertRaisesRegex(ValueError, "archive mismatch"):
                oracle(path, {**case, "archive_sha256": "0" * 64})


if __name__ == "__main__":
    unittest.main()
