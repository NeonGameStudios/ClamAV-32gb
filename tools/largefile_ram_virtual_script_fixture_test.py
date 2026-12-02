#!/usr/bin/env python3
"""Bounded byte-for-byte checks for the streaming UTF-16 ZIP generator."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile

from largefile_ram_virtual_script_fixture import create, create_invalid_utf16, create_streaming_utf16


class StreamingUtf16FixtureTests(unittest.TestCase):
    def check_case(self, mode: str, size: int) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            ordinary = root / "ordinary.zip"
            streaming = root / "streaming.zip"
            expected = create(ordinary, size, mode)
            actual = create_streaming_utf16(streaming, size, mode)
            actual.pop("streaming")
            self.assertEqual(actual, expected)
            self.assertEqual(streaming.read_bytes(), ordinary.read_bytes())

    def test_le_one_mebibyte(self) -> None:
        self.check_case("utf16le", 1 << 20)

    def test_be_eight_mebibytes_crosses_generator_chunks(self) -> None:
        self.check_case("utf16be", 8 << 20)

    def test_malformed_utf16_tails_are_not_decodable(self) -> None:
        for mode in ("utf16le", "utf16be"):
            for invalid_tail in ("dangling_high", "orphan_low", "odd_byte"):
                with self.subTest(mode=mode, invalid_tail=invalid_tail), TemporaryDirectory() as temporary:
                    path = Path(temporary) / "invalid.zip"
                    size = (1 << 20) + (invalid_tail == "odd_byte")
                    metadata = create_invalid_utf16(path, size, mode, invalid_tail)
                    with zipfile.ZipFile(path) as archive:
                        raw = archive.read("member.txt")
                    self.assertEqual(len(raw), size)
                    self.assertEqual(metadata["tail_offset"], size - (1 if invalid_tail == "odd_byte" else 2))
                    with self.assertRaises(UnicodeDecodeError):
                        raw.decode("utf-16")


if __name__ == "__main__":
    unittest.main()
