#!/usr/bin/env python3
"""Create small ZIP inputs for later Sonic1 consumed-view scanner controls.

Creates a new directory and never overwrites files. Producing these fixtures is
not a scanner test or evidence of a verdict or a memory limit.
"""
import argparse
import hashlib
import json
from pathlib import Path

from largefile_ram_zip_fixture import MARKER, empty_member_fixture, post_detection_crc_fixture


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output_dir", type=Path)
    args = parser.parse_args()
    args.output_dir.mkdir(mode=0o700)
    records = []
    if len(MARKER) != 16:
        raise RuntimeError("the EOF-relative control assumes a 16-byte marker")
    signature = ("RamEmpty.ChildEOF:0:EOF-16:" + MARKER.hex() + "\n").encode("ascii")
    with (args.output_dir / "child-eof.ndb").open("xb") as file:
        file.write(signature)
    standalone = []
    for name, payload in (("sibling-positive.bin", MARKER),
                          ("sibling-clean.bin", b"X" * len(MARKER))):
        with (args.output_dir / name).open("xb") as file:
            file.write(payload)
        standalone.append({"file": name, "bytes": len(payload),
                           "sha256": hashlib.sha256(payload).hexdigest()})
    for case in ("valid", "bad-crc", "unsupported-method", "encrypted"):
        for sibling_first in (False, True):
            for positive in (False, True):
                data = empty_member_fixture(case, sibling_first=sibling_first, positive=positive)
                if data[-len(MARKER):] == MARKER:
                    raise RuntimeError("marker occurs at archive EOF; child control is ambiguous")
                name = (f"{case}-{'sibling-first' if sibling_first else 'empty-first'}-"
                        f"{'positive' if positive else 'clean'}.zip")
                with (args.output_dir / name).open("xb") as file:
                    file.write(data)
                records.append({"file": name, "bytes": len(data),
                                "sha256": hashlib.sha256(data).hexdigest(),
                                "case": case, "sibling_first": sibling_first, "positive": positive,
                                "root_and_member_logical_bytes": len(data) + len(MARKER),
                                "logical_scope": "root plus one nonempty and one empty child; excludes any other work",
                                "expected": ("detected" if positive else "complete-clean")
                                            if case == "valid" else "non-clean-incomplete",
                                "expected_scope": "expectation only; scanner outcome not observed"})
    failure_data = post_detection_crc_fixture()
    if failure_data[-len(MARKER):] == MARKER:
        raise RuntimeError("marker occurs at archive EOF; child control is ambiguous")
    with (args.output_dir / "positive-then-bad-crc.zip").open("xb") as file:
        file.write(failure_data)
    with (args.output_dir / "fixture-manifest.json").open("x", encoding="utf-8") as file:
        json.dump({"scope": "fixtures only; scanner verdict and child-only behavior not established",
                   "signature": {"file": "child-eof.ndb", "sha256": hashlib.sha256(signature).hexdigest()},
                   "standalone_controls": standalone,
                   "post_detection_crc_control": {"file": "positive-then-bad-crc.zip",
                                                   "bytes": len(failure_data),
                                                   "sha256": hashlib.sha256(failure_data).hexdigest(),
                                                   "required_mode": "all-match; verify that the second child was actually reached",
                                                   "expected": "finding retained and scan marked incomplete after second-child CRC failure; public verdict may remain detected",
                                                   "qualification": "expectation only; requires exact-source scanner verification"},
                   "limit_controls": {"scope": "valid clean archive with one empty and one nonempty member",
                                      "max_files_2": "expect non-clean limit refusal",
                                      "max_files_3": "expect complete clean if all other controls pass",
                                      "qualification": "expected behavior requires scanner verification"},
                   "cases": records}, file, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()
