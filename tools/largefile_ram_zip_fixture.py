#!/usr/bin/env python3
"""Generate a deterministic ZIP64 member fixture without a huge Python buffer.

Fixture generation may stream to disk; qualification must separately stage and
verify the finished archive and extracted member in RAM before scanning.
LZMA is generated as an unsupported-method fail-closed control; the current
bounded ClamAV ZIP decoder supports stored, deflate, deflate64, BZIP2, and
implode, but Python's zipfile writer cannot produce deflate64 or implode.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import zipfile


MARKER = b"EDGE-LATE-MARKER"
CHUNK = 1024 * 1024


def empty_member_fixture(case: str, *, sibling_first: bool = False, positive: bool = True) -> bytes:
    """Small Stored ZIP with empty and nonempty siblings for scanner controls.

    Malformed cases alter both local and central metadata so an indexer cannot
    reject solely because the two headers disagree.
    """
    if case not in ("valid", "bad-crc", "unsupported-method", "encrypted"):
        raise ValueError("unknown empty-member case")
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        members = [("empty.bin", b""), ("sibling.bin", MARKER if positive else b"X" * len(MARKER))]
        if sibling_first:
            members.reverse()
        for name, content in members:
            archive.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), content)
    data = bytearray(output.getvalue())
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = archive.getinfo("empty.bin")
        local = info.header_offset
        central = archive.start_dir
        if sibling_first:
            central += (46 + int.from_bytes(data[central + 28:central + 30], "little") +
                        int.from_bytes(data[central + 30:central + 32], "little") +
                        int.from_bytes(data[central + 32:central + 34], "little"))
    if data[local:local + 4] != b"PK\x03\x04" or data[central:central + 4] != b"PK\x01\x02":
        raise ValueError("unexpected ZIP layout")
    if case == "bad-crc":
        data[local + 14:local + 18] = (1).to_bytes(4, "little")
        data[central + 16:central + 20] = (1).to_bytes(4, "little")
    elif case == "unsupported-method":
        data[local + 8:local + 10] = (99).to_bytes(2, "little")
        data[central + 10:central + 12] = (99).to_bytes(2, "little")
    elif case == "encrypted":
        data[local + 6:local + 8] = (1).to_bytes(2, "little")
        data[central + 8:central + 10] = (1).to_bytes(2, "little")
    return bytes(data)


def post_detection_crc_fixture() -> bytes:
    """Positive first child followed by a Stored child with corrupted data.

    The second child's local and central metadata remain identical; its data
    is changed after ZIP construction, leaving the declared CRC unchanged.
    Whether the scanner reaches the positive and retains it is a test result.
    """
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, content in (("positive.bin", MARKER), ("corrupt.bin", b"SECOND-CHILD")):
            archive.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), content)
    data = bytearray(output.getvalue())
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info = archive.getinfo("corrupt.bin")
    offset = info.header_offset
    if data[offset:offset + 4] != b"PK\x03\x04":
        raise ValueError("unexpected local header")
    payload = offset + 30 + int.from_bytes(data[offset + 26:offset + 28], "little") + \
        int.from_bytes(data[offset + 28:offset + 30], "little")
    if data[payload:payload + info.file_size] != b"SECOND-CHILD":
        raise ValueError("unexpected second member")
    data[payload] ^= 1
    return bytes(data)


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def generate(path: Path, size: int, method: str, positive: bool,
             fill_byte: int = ord("A")) -> dict:
    if size < len(MARKER):
        raise ValueError("member size is smaller than marker")
    if not 0 <= fill_byte <= 255:
        raise ValueError("fill byte must be in the range 0..255")
    compression = {"stored": zipfile.ZIP_STORED,
                   "deflate": zipfile.ZIP_DEFLATED,
                   "bzip2": zipfile.ZIP_BZIP2,
                   "lzma": zipfile.ZIP_LZMA}[method]
    digest = hashlib.sha256()
    with path.open("xb") as output:
        with zipfile.ZipFile(output, "w", allowZip64=True, compression=compression,
                             compresslevel=1 if method in ("deflate", "bzip2") else None) as archive:
            info = zipfile.ZipInfo("member.bin", (2026, 1, 1, 0, 0, 0))
            info.compress_type = compression
            with archive.open(info, "w", force_zip64=True) as member:
                remaining = size - len(MARKER)
                block = bytes((fill_byte,)) * CHUNK
                while remaining:
                    part = block[:min(CHUNK, remaining)]
                    member.write(part)
                    digest.update(part)
                    remaining -= len(part)
                tail = MARKER if positive else bytes((fill_byte,)) * len(MARKER)
                member.write(tail)
                digest.update(tail)
    return {"path": str(path), "member_bytes": size,
            "member_sha256": digest.hexdigest(), "archive_bytes": path.stat().st_size,
            "archive_sha256": hash_file(path),
            "method": method, "positive": positive, "fill_byte": fill_byte,
            "marker_offset": size - len(MARKER) if positive else None}


def corrupt_stored_member(path: Path, member_offset: int) -> dict:
    """Flip exactly one Stored payload byte without updating declared CRC."""
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if len(members) != 1 or members[0].compress_type != zipfile.ZIP_STORED:
            raise ValueError("corruption control requires one Stored member")
        info = members[0]
        if member_offset < 0 or member_offset >= info.file_size:
            raise ValueError("corruption offset is outside the Stored member")
    with path.open("r+b") as output:
        output.seek(info.header_offset)
        header = output.read(30)
        if len(header) != 30 or header[:4] != b"PK\x03\x04":
            raise ValueError("Stored local header is unavailable")
        data_offset = (info.header_offset + 30 +
                       int.from_bytes(header[26:28], "little") +
                       int.from_bytes(header[28:30], "little"))
        output.seek(data_offset + member_offset)
        original = output.read(1)
        if len(original) != 1:
            raise ValueError("Stored payload is truncated")
        output.seek(data_offset + member_offset)
        output.write(bytes((original[0] ^ 1,)))
        output.flush()
        os.fsync(output.fileno())
    member_digest = hashlib.sha256()
    with path.open("rb") as source:
        source.seek(data_offset)
        remaining = info.file_size
        while remaining:
            block = source.read(min(CHUNK, remaining))
            if not block:
                raise ValueError("Stored payload became truncated")
            member_digest.update(block)
            remaining -= len(block)
    return {"corrupt_stored_offset": member_offset,
            "original_byte": original[0], "corrupted_byte": original[0] ^ 1,
            "declared_crc32": info.CRC, "actual_member_sha256": member_digest.hexdigest(),
            "archive_sha256": hash_file(path)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--member-bytes", required=True, type=int)
    parser.add_argument("--method", choices=("stored", "deflate", "bzip2", "lzma"), required=True)
    parser.add_argument("--positive", action="store_true")
    parser.add_argument("--fill-byte", type=int, default=ord("A"),
                        help="repeated unmarked member byte (0..255; default ASCII A)")
    parser.add_argument("--corrupt-stored-offset", type=int,
                        help="flip one Stored payload byte after ZIP creation; CRC remains unchanged")
    args = parser.parse_args()
    metadata = generate(args.output, args.member_bytes, args.method,
                        args.positive, args.fill_byte)
    if args.corrupt_stored_offset is not None:
        metadata["member_sha256_before_corruption"] = metadata.pop("member_sha256")
        metadata.update(corrupt_stored_member(args.output, args.corrupt_stored_offset))
        metadata["member_sha256"] = metadata.pop("actual_member_sha256")
    print(json.dumps(metadata, sort_keys=True))


if __name__ == "__main__":
    main()
