#!/usr/bin/env python3
"""Independently verify a generated single-member ZIP with bounded memory."""

import argparse
import hashlib
import json
from pathlib import Path
import zipfile


CHUNK = 4 * 1024 * 1024


def digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--archive-bytes", type=int, required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--member-bytes", type=int, required=True)
    parser.add_argument("--member-sha256", required=True)
    parser.add_argument("--tail-hex", required=True)
    args = parser.parse_args()
    before = args.path.stat()
    if before.st_size != args.archive_bytes or digest_file(args.path) != args.archive_sha256:
        raise ValueError("archive size or SHA-256 mismatch")
    expected_tail = bytes.fromhex(args.tail_hex)
    with zipfile.ZipFile(args.path) as archive:
        members = archive.infolist()
        if len(members) != 1 or members[0].filename != "member.bin":
            raise ValueError("archive member catalogue mismatch")
        member = members[0]
        if member.file_size != args.member_bytes:
            raise ValueError("declared member size mismatch")
        digest = hashlib.sha256()
        count = 0
        tail = b""
        with archive.open(member) as source:
            for block in iter(lambda: source.read(CHUNK), b""):
                count += len(block)
                if count > args.member_bytes:
                    raise ValueError("expanded member exceeds expected size")
                digest.update(block)
                tail = (tail + block)[-len(expected_tail):]
    after = args.path.stat()
    if (count != args.member_bytes or digest.hexdigest() != args.member_sha256 or
            tail != expected_tail or
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
        raise ValueError("expanded member identity, hash, or tail mismatch")
    print(json.dumps({"passed": True, "archive_bytes": args.archive_bytes,
                      "archive_sha256": args.archive_sha256,
                      "member_bytes": count, "member_sha256": digest.hexdigest(),
                      "member_crc32": member.CRC, "compressed_bytes": member.compress_size,
                      "tail_hex": tail.hex(), "source_identity_stable": True}, sort_keys=True))


if __name__ == "__main__":
    main()
