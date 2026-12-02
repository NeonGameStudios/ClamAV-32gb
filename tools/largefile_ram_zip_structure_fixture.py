#!/usr/bin/env python3
"""Bounded, deterministic multiple-member/nested ZIP qualification controls.

Generation/oracle validation is not scanner residency evidence. Cases are
external to the frozen scanner source and must be scanned separately.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import zipfile

MARKER = b"EDGE-LATE-MARKER"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive_bytes(entries, compression=zipfile.ZIP_DEFLATED):
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w", allowZip64=True) as archive:
        for name, payload in entries:
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.compress_type = compression
            archive.writestr(info, payload)
    return result.getvalue()


def leaf(name, size, fill, positive=False):
    payload = bytes((fill,)) * (size - len(MARKER))
    payload += MARKER if positive else bytes((fill,)) * len(MARKER)
    return name, payload


def describe(name, payload):
    return {"name": name, "bytes": len(payload), "sha256": sha(payload),
            "lowercase_sha256": sha(payload.lower()),
            "marker_offset": len(payload) - len(MARKER) if payload.endswith(MARKER) else None}


def generate(root, *, stored_only=False):
    root.mkdir()
    cases = []
    outer_method = zipfile.ZIP_STORED if stored_only else zipfile.ZIP_DEFLATED

    def save(case_id, data, leaves, expected, files, logical, **extra):
        filename = case_id + ".zip"
        (root / filename).write_bytes(data)
        cases.append({"id": case_id, "fixture": filename, "archive_bytes": len(data),
                      "archive_sha256": sha(data), "leaves": [describe(*item) for item in leaves],
                      "expected": expected, "files_scanned": files,
                      "logical_bytes": logical,
                      "outer_method": "stored" if stored_only else "deflated", **extra})

    first = leaf("first.txt", 65536, ord("A"))
    for positive in (False, True):
        second = leaf("second.txt", 98304, ord("B"), positive)
        data = archive_bytes([first, second], outer_method)
        save("multiple-" + ("positive" if positive else "clean"), data, [first, second],
             "detected" if positive else "clean", 3, len(data) + len(first[1]) + len(second[1]))
        if positive:
            save("multiple-max-files", data, [first, second], "limit", 2,
                 len(data) + len(first[1]), max_files=2,
                 alert="Heuristics.Limits.Exceeded.MaxFiles")
            save("multiple-max-scan-size", data, [first, second], "limit", 2,
                 len(data) + len(first[1]), max_scan_size=len(data) + len(first[1]),
                 alert="Heuristics.Limits.Exceeded.MaxScanSize")
    for positive in (False, True):
        item = leaf("nested.txt", 131072, ord("C"), positive)
        inner = archive_bytes([item], zipfile.ZIP_STORED)
        outer = archive_bytes([("inner.zip", inner)], outer_method)
        save("nested-" + ("positive" if positive else "clean"), outer, [item],
             "detected" if positive else "clean", 3, len(outer) + len(inner) + len(item[1]),
             inner_bytes=len(inner), inner_sha256=sha(inner))
        if positive:
            broken = bytearray(inner)
            name_len, extra_len = struct.unpack_from("<HH", broken, 26)
            data_offset = 30 + name_len + extra_len
            broken[data_offset + 4096] ^= 1
            # Outer CRC is valid for the corrupted inner archive. Inner leaf
            # CRC is deliberately unchanged; it must fail before child scan.
            outer = archive_bytes([("inner.zip", bytes(broken))], outer_method)
            save("nested-bad-leaf-crc", outer, [item], "incomplete", 2,
                 len(outer) + len(broken), inner_bytes=len(broken), inner_sha256=sha(broken))
    (root / "normalized.ndb").write_text("RamStructure.NormalizedEOF:0:EOF-16:" + MARKER.lower().hex() + "\n")
    (root / "manifest.json").write_text(json.dumps({"version": 1, "cases": cases}, sort_keys=True))
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--stored-only", action="store_true",
                        help="make outer and inner ZIP members Stored for the RAM-view path")
    args = parser.parse_args()
    cases = generate(args.destination, stored_only=args.stored_only)
    print(json.dumps({"cases": len(cases), "manifest_sha256": sha((args.destination / "manifest.json").read_bytes())}))


if __name__ == "__main__":
    main()
