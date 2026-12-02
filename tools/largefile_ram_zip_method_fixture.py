#!/usr/bin/env python3
"""Bounded ZIP method controls for RAM qualification; no scanner pass implied.

The Deflate64 stored-block and Implode literal encodings follow the existing
zip_stream_* test encoders in unit_tests/check_clamav.c. They exercise method
dispatch/refills, not every match/distance form. ZipCrypto uses a public test
password and is independently readable by Python's ZIP reader.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

MARKER = b"EDGE-LATE-MARKER"
PASSWORD = b"clamav-largefile-test"
MAX_MEMBER_BYTES = 16 << 20


def pack_archive(method: int, flags: int, compressed: bytes, size: int,
                 crc: int, needed: int = 20) -> bytes:
    """Single-member ZIP32 envelope; callers own the compressed-stream oracle."""
    name = b"member.bin"
    date = ((2026 - 1980) << 9) | (1 << 5) | 1
    local = struct.pack("<4s5H3I2H", b"PK\x03\x04", needed, flags, method, 0, date,
                        crc, len(compressed), size, len(name), 0) + name
    central = struct.pack("<4s6H3I5H2I", b"PK\x01\x02", 20, needed, flags, method, 0, date,
                          crc, len(compressed), size, len(name), 0, 0, 0, 0, 0, 0) + name
    end = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, len(central),
                      len(local) + len(compressed), 0)
    return local + compressed + central + end


def implode_literals(payload: bytes) -> bytes:
    if len(payload) % 8:
        raise ValueError("Implode literal payload must end on an eight-byte boundary")
    output = bytearray(b"\x03\xf5\xf5\xf5\xf5" * 2)
    pending = bits = 0
    for byte in payload:
        pending |= ((byte << 1) | 1) << bits
        bits += 9
        while bits >= 8:
            output.append(pending & 255)
            pending >>= 8
            bits -= 8
    assert bits == 0
    return bytes(output)


def zipcrypto(payload: bytes, crc: int) -> bytes:
    keys = [0x12345678, 0x23456789, 0x34567890]

    def crc_byte(value, byte):
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0xedb88320 if value & 1 else 0)
        return value & 0xffffffff

    def update(byte):
        keys[0] = crc_byte(keys[0], byte)
        keys[1] = ((keys[1] + (keys[0] & 255)) * 134775813 + 1) & 0xffffffff
        keys[2] = crc_byte(keys[2], keys[1] >> 24)

    for byte in PASSWORD:
        update(byte)
    output = bytearray()
    header = b"\x00" * 10 + bytes(((crc >> 16) & 255, crc >> 24))
    for byte in header + payload:
        temp = (keys[2] & 0xffff) | 2
        output.append(byte ^ (((temp * (temp ^ 1)) >> 8) & 255))
        update(byte)
    return bytes(output)


def generate(path: Path, method: str, size: int, positive: bool) -> dict:
    if not len(MARKER) <= size <= MAX_MEMBER_BYTES:
        raise ValueError("bounded method controls require 16 bytes through 16 MiB")
    if method == "implode-literals" and size % 8:
        raise ValueError("Implode literal payload must end on an eight-byte boundary")
    payload = b"\x00" * (size - len(MARKER)) + (MARKER if positive else b"\x00" * len(MARKER))
    crc = zlib.crc32(payload) & 0xffffffff
    flags = 0
    if method == "deflate64-stored-blocks":
        encoder = zlib.compressobj(level=0, wbits=-15)
        compressed = encoder.compress(payload) + encoder.flush()
        number, needed = 9, 21
        coverage = "method-9 stored blocks; 64-KiB backreferences untested"
    elif method == "implode-literals":
        compressed = implode_literals(payload)
        number, needed = 6, 10
        coverage = "uncoded literals; length/distance matches untested"
    elif method == "zipcrypto-stored":
        compressed = zipcrypto(payload, crc)
        number, needed, flags = 0, 20, 1
        coverage = "Stored member with deterministic ZipCrypto test password"
    else:
        raise ValueError("unknown bounded ZIP method")
    archive = pack_archive(number, flags, compressed, size, crc, needed)
    with path.open("xb") as output:
        output.write(archive)
    return {"method": method, "method_number": number, "flags": flags,
            "codec_coverage": coverage, "archive_bytes": len(archive),
            "archive_sha256": hashlib.sha256(archive).hexdigest(),
            "member_bytes": size, "member_sha256": hashlib.sha256(payload).hexdigest(),
            "member_crc32": crc, "data_offset": 40,
            "compressed_bytes": len(compressed), "positive": positive,
            "marker_offset": size - len(MARKER) if positive else None,
            "test_password": PASSWORD.decode() if flags else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--method", choices=("deflate64-stored-blocks", "implode-literals", "zipcrypto-stored"), required=True)
    parser.add_argument("--member-bytes", type=int, default=131072)
    parser.add_argument("--positive", action="store_true")
    args = parser.parse_args()
    print(json.dumps(generate(args.output, args.method, args.member_bytes, args.positive), sort_keys=True))


if __name__ == "__main__":
    main()
