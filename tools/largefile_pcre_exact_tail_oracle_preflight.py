#!/usr/bin/env python3
"""Predeclare an exact-tail PCRE oracle before launching an R13 scan.

Run this against the read-only exact-size fixture before the detection job.
Retain the MCP job ordering separately: a timestamp in a local file alone
cannot prove that preflight preceded the scanner invocation.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

import largefile_acceptance_cases as cases
import largefile_pcre_phase_evidence as pcre

ORACLE_NAME = "provenance/pcre-exact-tail-oracle.json"
PREFLIGHT_NAME = "provenance/pcre-exact-tail-preflight.json"
SOURCE_NAME = "provenance/source-manifest.txt"
CASE_ID = "matcher:pcre:exact-tail"
MARKER_RE = re.compile(r"(?:[0-9a-f]{2}){1,1048576}\Z")


def fail(message: str) -> None:
    raise ValueError(message)


def canonical_json(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def write_once(path: Path, content: bytes) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        fail(f"preflight output is not a regular file: {path}")
    if path.exists():
        if path.read_bytes() != content:
            fail(f"refusing to replace preflight evidence: {path}")
        return
    with path.open("xb") as stream:
        stream.write(content)


def file_identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_blocks,
            info.st_mtime_ns, info.st_ctime_ns)


def hash_and_check_fixture(path: Path, offset: int, marker: bytes) -> tuple[str, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size != pcre.EXACT_SIZE_BYTES:
            fail("PCRE fixture is not a regular exact-size root")
        if before.st_blocks * 512 < before.st_size:
            fail("PCRE fixture is sparse by allocated-block count")
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 1024 * 1024):
            digest.update(chunk)
        if os.pread(descriptor, len(marker), offset) != marker:
            fail("predeclared exact-tail marker is absent from the fixture")
        after = os.fstat(descriptor)
        if file_identity(before) != file_identity(after):
            fail("PCRE fixture changed during preflight hashing")
        return digest.hexdigest(), after
    finally:
        os.close(descriptor)


def validate_release_binding(root: Path, document: dict, by_role: dict,
                             oracle_path: Path, fixture_path: Path) -> None:
    """Recheck the Release declaration at both production and acceptance time.

    This binds retained bytes and current file identity. External job ordering
    must still prove that preflight occurred before the detection launch.
    """
    identity = document["identity"]
    subject = document["subject"]
    build_name = identity["build_identity"]["path"]
    build_lines = cases.safe_evidence_file(root, build_name, "PCRE build identity").read_text(
        encoding="utf-8", errors="replace").splitlines()
    if (build_lines.count("CMAKE_BUILD_TYPE:STRING=Release") != 1 or
            build_lines.count("ENABLE_LARGE_FILE_DEFAULTS:BOOL=ON") != 1):
        fail("release case lacks a retained Release CMake build identity and large-file defaults")

    receipt_path = cases.safe_evidence_file(
        root, PREFLIGHT_NAME, "PCRE exact-tail pre-scan receipt")
    declaration = cases.load_json_object(
        receipt_path.read_text(encoding="utf-8"), "PCRE exact-tail pre-scan receipt")
    fixture_info = fixture_path.stat()
    oracle_hash = cases.sha256(oracle_path)
    if (declaration.get("version") != 1 or
            declaration.get("record_type") != "clamav32gb-pcre-exact-tail-preflight" or
            declaration.get("source_manifest_sha256") != document["source_manifest_sha256"] or
            declaration.get("fixture_sha256") != by_role["fixture"]["sha256"] or
            type(declaration.get("fixture_size")) is not int or
            declaration["fixture_size"] != pcre.EXACT_SIZE_BYTES or
            type(declaration.get("fixture_allocated_bytes")) is not int or
            declaration["fixture_allocated_bytes"] < pcre.EXACT_SIZE_BYTES or
            declaration["fixture_allocated_bytes"] != fixture_info.st_blocks * 512 or
            type(declaration.get("fixture_device")) is not int or
            declaration["fixture_device"] != fixture_info.st_dev or
            type(declaration.get("fixture_inode")) is not int or
            declaration["fixture_inode"] != fixture_info.st_ino or
            type(declaration.get("fixture_mtime_ns")) is not int or
            declaration["fixture_mtime_ns"] != fixture_info.st_mtime_ns or
            declaration.get("oracle_sha256") != oracle_hash or
            declaration.get("signature") != subject["expected_signature"] or
            declaration.get("offset") != subject["expected_offset"]):
        fail("release case pre-scan receipt does not bind source, fixture and oracle")
    config_name = by_role["detection-config"]["path"]
    launch_config = cases.load_json_object(
        cases.safe_evidence_file(root, config_name, "PCRE detection launch config").read_text(
            encoding="utf-8"), "PCRE detection launch config")
    if (launch_config.get("exact_tail_oracle_sha256") != oracle_hash or
            launch_config.get("exact_tail_preflight_sha256") != cases.sha256(receipt_path)):
        fail("release case oracle/preflight is not bound into the detection launch config")


def prepare(root: Path, fixture: Path, signature: str,
            offset: int, marker_hex: str) -> tuple[Path, Path]:
    root = root.resolve()
    provenance = root / "provenance"
    if provenance.is_symlink() or not provenance.is_dir():
        fail("PCRE evidence root lacks a real provenance directory")
    source = cases.safe_evidence_file(root, SOURCE_NAME, "PCRE source manifest")
    if not signature or any(character in signature for character in "\t\r\n"):
        fail("PCRE oracle signature is missing or malformed")
    if type(offset) is not int or not isinstance(marker_hex, str) or not MARKER_RE.fullmatch(marker_hex):
        fail("PCRE oracle offset or marker is malformed")
    marker = bytes.fromhex(marker_hex)
    if (offset < 0 or offset < pcre.EXACT_SIZE_BYTES - 1024 * 1024 or
            offset + len(marker) > pcre.EXACT_SIZE_BYTES):
        fail("PCRE oracle marker is not wholly in the exact-size tail")
    fixture_hash, info = hash_and_check_fixture(fixture, offset, marker)
    oracle = {
        "version": 1, "case_id": CASE_ID,
        "fixture_sha256": fixture_hash, "signature": signature,
        "offset": offset, "marker_hex": marker_hex,
    }
    oracle_bytes = canonical_json(oracle)
    oracle_hash = hashlib.sha256(oracle_bytes).hexdigest()
    oracle_path = root / ORACLE_NAME
    write_once(oracle_path, oracle_bytes)

    preflight = {
        "version": 1, "record_type": "clamav32gb-pcre-exact-tail-preflight",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_manifest_sha256": cases.sha256(source),
        "fixture_sha256": fixture_hash,
        "fixture_size": info.st_size,
        "fixture_allocated_bytes": info.st_blocks * 512,
        "fixture_device": info.st_dev, "fixture_inode": info.st_ino,
        "fixture_mtime_ns": info.st_mtime_ns,
        "oracle_sha256": oracle_hash,
        "signature": signature, "offset": offset,
    }
    preflight_path = root / PREFLIGHT_NAME
    write_once(preflight_path, canonical_json(preflight))
    return oracle_path, preflight_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_root", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--signature", required=True)
    parser.add_argument("--offset", required=True, type=int)
    parser.add_argument("--marker-hex", required=True)
    args = parser.parse_args(argv)
    try:
        oracle, preflight = prepare(
            args.evidence_root, args.fixture, args.signature,
            args.offset, args.marker_hex)
        print(f"oracle_sha256={cases.sha256(oracle)}")
        print(f"preflight_sha256={cases.sha256(preflight)}")
        return 0
    except (OSError, ValueError, KeyError) as error:
        print(f"PCRE oracle preflight failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
