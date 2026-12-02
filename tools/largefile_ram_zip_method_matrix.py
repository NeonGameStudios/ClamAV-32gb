#!/usr/bin/env python3
"""Generate bounded ZIP controls, then qualify them against a frozen scanner.

Generate and run in separate containers so run-time control mounts are read-only.
The method-9/Implode fixtures cover stored blocks/literals only; they do not
certify the extended backreference forms or full-size cases for those methods.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import zipfile

from largefile_ram_zip_method_fixture import MARKER, PASSWORD, generate, pack_archive


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            result.update(block)
    return result.hexdigest()


def generate_controls(root, source):
    sys.path.insert(0, str(source / "tools"))
    from largefile_ram_zip_fixture import generate as standard
    root.mkdir()
    cases = []

    def record(name, path, metadata, expected, database="db-correct"):
        cases.append({"id": name, "fixture": path.name, "archive_bytes": path.stat().st_size,
                      "archive_sha256": digest(path), "intended_member_sha256": metadata["member_sha256"],
                      "member_bytes": metadata["member_bytes"], "expected": expected,
                      "database": database, "codec_coverage": metadata.get("codec_coverage", name)})

    for method in ("deflate64-stored-blocks", "implode-literals", "zipcrypto-stored", "deflate", "bzip2"):
        positive_path = metadata = None
        for positive in (False, True):
            name = method + ("-positive" if positive else "-clean")
            path = root / (name + ".zip")
            if method in ("deflate", "bzip2"):
                metadata = standard(path, 131072, method, positive, 0)
            else:
                metadata = generate(path, method, 131072, positive)
            record(name, path, metadata, "detected" if positive else "clean")
            if positive:
                positive_path = path
        if method == "zipcrypto-stored":
            record(method + "-wrong-password", positive_path, metadata, "incomplete", "db-wrong")
            for suffix, limits in (("max-files", {"max_files": 1}),
                                   ("max-scan-size", {"max_scan_size": positive_path.stat().st_size})):
                record(method + "-" + suffix, positive_path, metadata, "incomplete")
                cases[-1].update(limits)
        else:
            data = positive_path.read_bytes()
            with zipfile.ZipFile(io.BytesIO(data)) as reader:
                info = reader.infolist()[0]
            header = data[info.header_offset:info.header_offset + 30]
            offset = info.header_offset + 30 + int.from_bytes(header[26:28], "little") + int.from_bytes(header[28:30], "little")
            compressed = data[offset:offset + info.compress_size]
            name = method + "-truncated"
            path = root / (name + ".zip")
            # Preserve a valid ZIP envelope, declared plaintext length and CRC;
            # only the compressed stream is cut short by one byte.
            with path.open("xb") as stream:
                stream.write(pack_archive(info.compress_type, info.flag_bits, compressed[:-1],
                                          info.file_size, info.CRC, info.extract_version))
            record(name, path, metadata, "incomplete")
    path = root / "lzma-unsupported.zip"
    metadata = standard(path, 131072, "lzma", False, 0)
    record("lzma-unsupported", path, metadata, "incomplete")
    for directory, password in (("db-correct", PASSWORD.decode()), ("db-wrong", "incorrect-test-password")):
        db = root / directory
        db.mkdir()
        (db / "marker.ndb").write_text("RamResident.Matrix:0:EOF-16:" + MARKER.hex() + "\n")
        (db / "password.pwdb").write_text("RamResident.MatrixPassword;Engine:51-255,Container:CL_TYPE_ZIP;0;" + password + "\n")
    (root / "manifest.json").write_text(json.dumps({"version": 1, "cases": cases}, sort_keys=True))
    print(json.dumps({"fixtures": len(cases), "manifest_sha256": digest(root / "manifest.json")}))


def source_manifest_bytes(source):
    lines = []
    # Match LC_ALL=C sort of complete relative filenames, not pathlib's
    # component-wise ordering (which orders a/child before a.txt).
    for path in sorted(source.rglob("*"), key=lambda item: item.relative_to(source).as_posix()):
        if path.is_file() and not path.is_symlink():
            lines.append(digest(path) + "  ./" + path.relative_to(source).as_posix() + "\n")
    return "".join(lines).encode()


def run_controls(args):
    if any(args.evidence.iterdir()):
        raise ValueError("fresh empty evidence directory required")
    if (args.source / "provenance/source-content.sha256").is_file():
        # Deterministic packages carry the repository's canonical manifest,
        # which excludes generated provenance and uses hash-sorted rows.
        manifest_path = args.evidence / "source-content.sha256"
        subprocess.run(["sh", str(args.source / "tools/largefile_source_manifest.sh"),
                        str(args.source), str(manifest_path)], check=True)
        source_manifest = manifest_path.read_bytes()
        if source_manifest != (args.source / "provenance/source-content.sha256").read_bytes():
            raise ValueError("packaged source content no longer matches provenance")
    else:
        source_manifest = source_manifest_bytes(args.source)
    if hashlib.sha256(source_manifest).hexdigest() != args.source_manifest_sha256:
        raise ValueError("frozen source manifest mismatch")
    if digest(args.library) != args.library_sha256:
        raise ValueError("frozen library identity mismatch")
    (args.evidence / "source-content.sha256").write_bytes(source_manifest)
    (args.evidence / "build-identity.json").write_text(json.dumps({"library": str(args.library),
        "library_sha256": args.library_sha256, "manifest_sha256": args.source_manifest_sha256}, sort_keys=True))
    manifest = json.loads((args.controls / "manifest.json").read_text())
    results = []
    for case in manifest["cases"]:
        if args.case and case["id"] not in args.case:
            continue
        path = args.controls / case["fixture"]
        if path.stat().st_size != case["archive_bytes"] or digest(path) != case["archive_sha256"]:
            raise ValueError("control fixture identity mismatch: " + case["id"])
        name = case["id"]
        command = [sys.executable, str(args.source / "tools/largefile_ram_raw_scan.py"),
                   "--source", str(path), "--ram-dir", str(args.ram), "--temp-dir", str(args.ram / "tmp"),
                   "--evidence", str(args.evidence / name), "--bytes", str(case["archive_bytes"]),
                   "--sha256", case["archive_sha256"], "--host-available-floor-gib", "8",
                   "--zip-members-resident", str(args.scanner), "--cvdcertsdir=" + str(args.source / "certs"),
                   "--database=" + str(args.controls / case["database"]), "--max-filesize=32G",
                   "--max-scansize=" + str(case.get("max_scan_size", "64G")),
                   "--max-files=" + str(case.get("max_files", 10000)),
                   "--max-temporary-size=36G", "--max-scantime=1800000",
                   "--report-json=" + str(args.evidence / (name + "-report.json")),
                   "--log-hash", "--hash-alg=sha2-256", "--debug"]
        rc = subprocess.run(command).returncode
        runner = json.loads((args.evidence / name / "ram-raw-scan.json").read_text())
        report = json.loads((args.evidence / (name + "-report.json")).read_text())
        log = (args.evidence / name / "scanner.stderr").read_text()
        assert runner["staged_cleaned"], (name, runner)
        assert not any(text in log for text in ("ERROR: AddressSanitizer", "runtime error:", "LeakSanitizer")), name
        if case["expected"] == "incomplete":
            assert rc == 2 and report["completion"] != "COMPLETE", (name, rc, report)
            assert report["files_scanned"] == 1 and report["skipped_operations"] > 0, (name, report)
            assert runner.get("scanner_exit_code", -1) >= 0, (name, runner)
        else:
            expected_rc = 1 if case["expected"] == "detected" else 0
            assert rc == expected_rc and report["files_scanned"] == 2 and report["skipped_operations"] == 0, (name, rc, runner, report)
            assert runner["residency_before_scan"]["passed"] and runner["residency_after_scan"]["passed"], name
            assert case["intended_member_sha256"] in log, (name, "missing decoded-member hash")
            assert "RAM-resident member verified bytes=" + str(case["member_bytes"]) in log, name
            if expected_rc:
                assert report["last_alert"] == "RamResident.Matrix.UNOFFICIAL", (name, report)
        results.append({"id": name, "runner_exit": rc, "completion": report["completion"],
                        "files_scanned": report["files_scanned"], "skipped_operations": report["skipped_operations"],
                        "temporary_bytes": report["temporary_bytes"], "expected": case["expected"]})
        (args.evidence / "summary.json").write_text(json.dumps(results, sort_keys=True))
        print(json.dumps(results[-1]), flush=True)
    if not results:
        raise ValueError("no matching method controls selected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("generate", "run"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--controls", type=Path, required=True)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--ram", type=Path)
    parser.add_argument("--scanner", type=Path)
    parser.add_argument("--library", type=Path)
    parser.add_argument("--library-sha256")
    parser.add_argument("--source-manifest-sha256")
    parser.add_argument("--case", action="append")
    args = parser.parse_args()
    if args.action == "generate":
        generate_controls(args.controls, args.source)
    else:
        if any(getattr(args, key) is None for key in ("evidence", "ram", "scanner", "library", "library_sha256", "source_manifest_sha256")):
            parser.error("run requires evidence, RAM, scanner and frozen source/library identities")
        run_controls(args)


if __name__ == "__main__":
    main()
