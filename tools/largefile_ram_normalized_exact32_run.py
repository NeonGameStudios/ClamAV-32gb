#!/usr/bin/env python3
"""External current-source exact-member ZIP oracle/qualification driver.

Oracle expansion is deliberately bounded and not scanner residency evidence.
Scanner runs use the strict frozen RAM runner and never scan disk-backed bytes.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 << 20), b""):
            result.update(block)
    return result.hexdigest()


def oracle(path, case):
    before = path.stat()
    if before.st_size != case["archive_bytes"] or digest(path) != case["archive_sha256"]:
        raise ValueError("fixture archive mismatch")
    raw = hashlib.sha256()
    normalized = hashlib.sha256()
    count = 0
    tail = b""
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if len(members) != 1 or members[0].filename != "member.bin" or members[0].file_size != case["member_bytes"]:
            raise ValueError("member catalogue mismatch")
        with archive.open(members[0]) as stream:
            for block in iter(lambda: stream.read(4 << 20), b""):
                count += len(block)
                if count > case["member_bytes"]:
                    raise ValueError("oracle output exceeds expected member")
                raw.update(block)
                normalized.update(block.lower())
                tail = (tail + block)[-16:]
    after = path.stat()
    if (count != case["member_bytes"] or raw.hexdigest() != case["member_sha256"] or
            tail.hex() != case["tail_hex"] or
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)):
        raise ValueError("expanded oracle identity/hash/tail mismatch")
    return {"passed": True, "member_bytes": count, "member_sha256": raw.hexdigest(),
            "ascii_lower_sha256": normalized.hexdigest(), "tail_hex": tail.hex()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("oracle", "run"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--controls", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--ram", type=Path)
    parser.add_argument("--library-sha256")
    parser.add_argument("--source-manifest-sha256", required=True)
    args = parser.parse_args()
    if list(args.evidence.iterdir()):
        raise ValueError("fresh empty evidence directory required")
    manifest = args.evidence / "source-content.sha256"
    subprocess.run(["sh", str(args.source / "tools/largefile_source_manifest.sh"),
                    str(args.source), str(manifest)], check=True)
    if (digest(manifest) != args.source_manifest_sha256 or
            manifest.read_bytes() != (args.source / "provenance/source-content.sha256").read_bytes()):
        raise ValueError("frozen source mismatch")
    cases = json.loads((args.controls / "cases.json").read_text())["cases"]
    if args.action == "run":
        if args.build is None or args.ram is None or args.library_sha256 is None:
            raise ValueError("scanner build/RAM/library identity required")
        if digest(args.build / "libclamav/libclamav.so.14.0.0") != args.library_sha256:
            raise ValueError("frozen scanner library mismatch")
        if any(item.name.startswith("clamav-ram-raw-") for item in args.ram.iterdir()):
            raise ValueError("RAM context not fresh")
        sys.path.insert(0, str(args.source / "tools"))
        from largefile_ram_residency import meminfo
        if meminfo()["MemAvailable"] < 53 * (1 << 30) or shutil.disk_usage(args.evidence).free < 68 * (1 << 30):
            raise ValueError("full-size admission needs 53-GiB RAM / 68-GiB free evidence disk")
    results = []
    for case in cases:
        path = args.controls / case["fixture"]
        if path.stat().st_size != case["archive_bytes"] or digest(path) != case["archive_sha256"]:
            raise ValueError("fixture identity changed")
        name = case["id"]
        if args.action == "oracle":
            result = {"id": name, **oracle(path, case)}
        else:
            recorded = json.loads((args.controls / "oracle.json").read_text())
            if not any(r["id"] == name and r["passed"] and r["member_sha256"] == case["member_sha256"] for r in recorded):
                raise ValueError("independent prelaunch oracle missing")
            command = [sys.executable, str(args.source / "tools/largefile_ram_raw_scan.py"),
                       "--source", str(path), "--ram-dir", str(args.ram), "--temp-dir", str(args.ram / "tmp"),
                       "--evidence", str(args.evidence / name), "--bytes", str(case["archive_bytes"]),
                       "--sha256", case["archive_sha256"], "--host-available-floor-gib", "8",
                       "--zip-members-resident", str(args.build / "clamscan/clamscan"),
                       "--cvdcertsdir=" + str(args.source / "certs"), "--database=" + str(args.controls / "normalized.ndb"),
                       "--max-filesize=32G", "--max-scansize=64G", "--max-temporary-size=36G",
                       "--max-scantime=1800000", "--report-json=" + str(args.evidence / (name + "-report.json")),
                       "--log-hash", "--hash-alg=sha2-256", "--debug"]
            rc = subprocess.run(command).returncode
            report = json.loads((args.evidence / (name + "-report.json")).read_text())
            runner = json.loads((args.evidence / name / "ram-raw-scan.json").read_text())
            log = (args.evidence / name / "scanner.stderr").read_text()
            if not runner["staged_cleaned"] or any(x in log for x in ("ERROR: AddressSanitizer", "runtime error:", "LeakSanitizer")):
                raise ValueError("cleanup/sanitizer failure")
            if case["expected"] == "limit":
                assert rc == 2 and report["files_scanned"] == 1 and report["skipped_operations"] > 0, report
                assert report.get("last_alert") == "Heuristics.Limits.Exceeded.MaxFileSize", report
                assert report["temporary_bytes"] == 0 and "RAM_MEMBER_EVENT event=created" not in log, report
            else:
                expected = 0 if case["expected"] == "clean" else 1
                assert rc == expected and report["files_scanned"] == 2 and report["skipped_operations"] == 0, report
                assert report["logical_bytes"] == case["archive_bytes"] + case["member_bytes"], report
                assert report["temporary_bytes"] == case["member_bytes"], report
                assert runner["residency_before_scan"]["passed"] and runner["residency_after_scan"]["passed"]
                assert case["member_sha256"] in log and "RAM-resident member verified bytes=34359738368 pages=8388608" in log
                assert "virtual normalized" in log, "virtual normalization not exercised"
                if expected:
                    assert report.get("last_alert") == "RamVirtual.CurrentEOF.UNOFFICIAL", report
            result = {"id": name, "runner_exit": rc, "report": report}
        results.append(result)
        (args.evidence / "summary.json").write_text(json.dumps(results, sort_keys=True))
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
