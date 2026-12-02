#!/usr/bin/env python3
"""Make deterministic ZIP text fixtures and an independent ASCII oracle.

The oracle models the existing C normalizer's 4-KiB input calls, 128-KiB
output-buffer flushes, and whitespace-state reset at each flush. It is for
bounded equivalence tests, not a replacement for scanner qualification.
The opt-in streaming UTF-16 generator can create an exact-size member without
holding either its raw or normalized representation in the generator's RAM.
"""

import argparse
import hashlib
import json
from pathlib import Path
import zipfile


MARKER = b"EDGE-LATE-MARKER"
PAGE = 4096
SCANBUFF = 131072
STREAM_CHUNK = 4 * 1024 * 1024
PATTERNS = {
    "whitespace": b"AbCd EfGh\tIjKl\nMnOp  QrSt\r\n",
    "ignored": b"AbCdEfGhIjKlMnOpQrStUvWxYz0123\x01\x7f\t",
    "long_whitespace": b"A",
    # 4096 % 17 == 16, so a repeated multibyte character crosses page edges.
    "utf8_split": b"AbCdEfGhIjKlMnO\xc3\xa9",
    "utf8_bom": b"AbCdEfGhIjKlMnO\xc3\xa9",
    "utf16le": b"A",
    "utf16be": b"A",
    "utf16le_surrogate": b"A",
    "utf16be_surrogate": b"A",
}
WHITESPACE = set(b"\t\n\f\v\r ")


def normalize_ascii(raw: bytes) -> tuple[bytes, int]:
    output = bytearray()
    window = bytearray()
    space_written = False
    flushes = 0
    for offset in range(0, len(raw), PAGE):
        block = raw[offset:offset + PAGE]
        if len(block) > SCANBUFF - len(window):
            if window:
                output.extend(window)
                window.clear()
                space_written = False
                flushes += 1
        for char in block:
            if char in WHITESPACE:
                if not space_written:
                    window.append(32)
                space_written = True
            elif char < 32 or char >= 128:
                continue
            else:
                window.append(char + 32 if 65 <= char <= 90 else char)
                space_written = False
    if window:
        output.extend(window)
        flushes += 1
    return bytes(output), flushes


def create(path: Path, member_bytes: int, mode: str) -> dict:
    if member_bytes < len(MARKER):
        raise ValueError("member is shorter than marker")
    fill_bytes = member_bytes - len(MARKER)
    pattern = PATTERNS[mode]
    if mode.startswith("utf16"):
        if member_bytes & 1:
            raise ValueError("UTF-16 member size must be even")
        little = mode.startswith("utf16le")
        encoding = "utf-16le" if little else "utf-16be"
        bom = b"\xff\xfe" if little else b"\xfe\xff"
        marker = MARKER.decode("ascii").encode(encoding)
        # The high surrogate is the final UTF-16 unit before 128 KiB, and
        # the low surrogate is the first unit after it. This crosses both a
        # decoder input window and a virtual source-span checkpoint.
        prefix = (bom + (b"A\x00" if little else b"\x00A") * 65534 +
                  "\U0001f600".encode(encoding)) if mode.endswith("surrogate") else bom
        units = (member_bytes - len(prefix) - len(marker)) // 2
        if units < 0:
            raise ValueError("UTF-16 member is shorter than BOM and marker")
        raw = prefix + (b"A\x00" if little else b"\x00A") * units + marker
    elif mode == "long_whitespace":
        if fill_bytes < 4096 + 262144:
            raise ValueError("long whitespace fixture needs at least 266,256 bytes")
        raw = (b"A" * 4096 + b" " * 262144 +
               b"A" * (fill_bytes - 4096 - 262144) + MARKER)
    elif mode == "ignored":
        if fill_bytes < 65536:
            raise ValueError("ignored-byte fixture needs a 64-KiB ASCII prefix")
        tail_bytes = fill_bytes - 65536
        raw = (b"A" * 65536 +
               pattern * (tail_bytes // len(pattern)) + pattern[:tail_bytes % len(pattern)] +
               MARKER)
    elif mode == "utf8_split":
        # Finish with ASCII instead of truncating a two-byte code point.
        raw = (pattern * (fill_bytes // len(pattern)) +
               b"A" * (fill_bytes % len(pattern)) + MARKER)
    elif mode == "utf8_bom":
        prefix = b"\xef\xbb\xbf"
        tail_bytes = fill_bytes - len(prefix)
        if tail_bytes < 0:
            raise ValueError("UTF-8 BOM fixture is too short")
        raw = (prefix + pattern * (tail_bytes // len(pattern)) +
               b"A" * (tail_bytes % len(pattern)) + MARKER)
    else:
        raw = (pattern * (fill_bytes // len(pattern)) + pattern[:fill_bytes % len(pattern)]) + MARKER
    oracle_input = raw.decode("utf-16").encode("utf-8") if mode.startswith("utf16") else raw
    normalized, chunks = normalize_ascii(oracle_input)
    expected_tail = MARKER.lower()
    if normalized[-len(expected_tail):] != expected_tail:
        raise AssertionError("normalized marker is not the final 16 bytes")
    with path.open("xb") as output:
        with zipfile.ZipFile(output, "w", allowZip64=True,
                             compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
            info = zipfile.ZipInfo("member.txt", (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            with archive.open(info, "w", force_zip64=True) as member:
                member.write(raw)
    return {
        "mode": mode,
        "archive_bytes": path.stat().st_size,
        "archive_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "member_bytes": len(raw),
        "member_sha256": hashlib.sha256(raw).hexdigest(),
        "normalized_bytes": len(normalized),
        "normalized_sha256": hashlib.sha256(normalized).hexdigest(),
        "normalized_marker_offset": len(normalized) - len(expected_tail),
        "normalizer_flushes": chunks,
    }


def create_streaming_utf16(path: Path, member_bytes: int, mode: str) -> dict:
    """Stream a BOM + repeated ASCII unit + marker and hash both views."""
    if mode not in ("utf16le", "utf16be"):
        raise ValueError("streaming mode supports only plain UTF-16LE/BE")
    little = mode == "utf16le"
    encoding = "utf-16le" if little else "utf-16be"
    bom = b"\xff\xfe" if little else b"\xfe\xff"
    unit = b"A\x00" if little else b"\x00A"
    marker = MARKER.decode("ascii").encode(encoding)
    if member_bytes < len(bom) + len(marker) or member_bytes & 1:
        raise ValueError("UTF-16 member must fit BOM and marker and have even size")
    fill_units = (member_bytes - len(bom) - len(marker)) // 2
    member_hash = hashlib.sha256()
    normalized_hash = hashlib.sha256()
    normalized_tail = MARKER.lower()
    block = unit * (STREAM_CHUNK // 2)
    with path.open("xb") as output:
        with zipfile.ZipFile(output, "w", allowZip64=True,
                             compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
            info = zipfile.ZipInfo("member.txt", (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            with archive.open(info, "w", force_zip64=True) as member:
                member.write(bom)
                member_hash.update(bom)
                remaining = fill_units
                while remaining:
                    units = min(remaining, STREAM_CHUNK // 2)
                    part = block[:units * 2]
                    member.write(part)
                    member_hash.update(part)
                    normalized_hash.update(b"a" * units)
                    remaining -= units
                member.write(marker)
                member_hash.update(marker)
                normalized_hash.update(normalized_tail)
    archive_hash = hashlib.sha256()
    with path.open("rb") as source:
        for part in iter(lambda: source.read(STREAM_CHUNK), b""):
            archive_hash.update(part)
    normalized_bytes = fill_units + len(normalized_tail)
    return {
        "mode": mode,
        "streaming": True,
        "archive_bytes": path.stat().st_size,
        "archive_sha256": archive_hash.hexdigest(),
        "member_bytes": member_bytes,
        "member_sha256": member_hash.hexdigest(),
        "normalized_bytes": normalized_bytes,
        "normalized_sha256": normalized_hash.hexdigest(),
        "normalized_marker_offset": normalized_bytes - len(normalized_tail),
        "normalizer_flushes": (normalized_bytes + SCANBUFF - 1) // SCANBUFF,
    }


def create_invalid_utf16(path: Path, member_bytes: int, mode: str,
                         invalid_tail: str) -> dict:
    """Create one BOM-classified UTF-16 member with a malformed final unit."""
    if mode not in ("utf16le", "utf16be"):
        raise ValueError("invalid-tail mode requires plain UTF-16LE/BE")
    little = mode == "utf16le"
    encoding = "utf-16le" if little else "utf-16be"
    bom = b"\xff\xfe" if little else b"\xfe\xff"
    tails = {
        "dangling_high": "\ud83d".encode(encoding, errors="surrogatepass"),
        "orphan_low": "\ude00".encode(encoding, errors="surrogatepass"),
        "odd_byte": b"A",
    }
    tail = tails[invalid_tail]
    fill_bytes = member_bytes - len(bom) - len(tail)
    if fill_bytes < 4096 or fill_bytes & 1:
        raise ValueError("invalid UTF-16 fixture requires an even fill and 4-KiB prefix")
    raw = bom + (b"A\x00" if little else b"\x00A") * (fill_bytes // 2) + tail
    try:
        raw.decode("utf-16")
    except UnicodeDecodeError:
        pass
    else:
        raise AssertionError("invalid fixture unexpectedly decodes")
    with path.open("xb") as output:
        with zipfile.ZipFile(output, "w", allowZip64=True,
                             compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
            info = zipfile.ZipInfo("member.txt", (2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            with archive.open(info, "w", force_zip64=True) as member:
                member.write(raw)
    return {
        "mode": mode,
        "invalid_tail": invalid_tail,
        "archive_bytes": path.stat().st_size,
        "archive_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "member_bytes": len(raw),
        "member_sha256": hashlib.sha256(raw).hexdigest(),
        "tail_offset": len(raw) - len(tail),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--member-bytes", required=True, type=int)
    parser.add_argument("--mode", choices=sorted(PATTERNS), required=True)
    parser.add_argument("--streaming", action="store_true",
                        help="stream a plain UTF-16LE/BE fixture without full-size buffers")
    parser.add_argument("--invalid-tail", choices=("dangling_high", "orphan_low", "odd_byte"),
                        help="make a bounded malformed UTF-16 member instead of a valid marker")
    args = parser.parse_args()
    if args.invalid_tail and args.streaming:
        parser.error("--invalid-tail and --streaming are mutually exclusive")
    if args.invalid_tail:
        result = create_invalid_utf16(args.output, args.member_bytes, args.mode,
                                      args.invalid_tail)
    else:
        make = create_streaming_utf16 if args.streaming else create
        result = make(args.output, args.member_bytes, args.mode)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
