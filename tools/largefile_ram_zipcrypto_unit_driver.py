#!/usr/bin/env python3
"""Compile/run one frozen C regression with its original build flags/link set.

This is an external driver, not a scanner-source change. It requires the
read-only frozen source/build, a fresh writable evidence directory and RAM
temporary directory; use only inside a capped offline qualification container.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(1 << 20), b""):
            result.update(part)
    return result.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--source-manifest-sha256", required=True)
    parser.add_argument("--static-library-sha256", required=True)
    args = parser.parse_args()
    if list(args.evidence.iterdir()):
        raise ValueError("fresh evidence directory required")
    manifest = args.evidence / "source-content.sha256"
    subprocess.run(["sh", str(args.source / "tools/largefile_source_manifest.sh"),
                    str(args.source), str(manifest)], check=True)
    if (digest(manifest) != args.source_manifest_sha256 or
            manifest.read_bytes() != (args.source / "provenance/source-content.sha256").read_bytes()):
        raise ValueError("frozen source/provenance mismatch")
    static_library = args.build / "libclamav/libclamav_static.a"
    if digest(static_library) != args.static_library_sha256:
        raise ValueError("frozen static library identity mismatch")
    unit = args.build / "unit_tests"
    flags = {}
    for line in (unit / "CMakeFiles/check_clamav.dir/flags.make").read_text().splitlines():
        for key in ("C_DEFINES", "C_INCLUDES", "C_FLAGS"):
            if line.startswith(key + " = "):
                flags[key] = shlex.split(line.split(" = ", 1)[1])
    if set(flags) != {"C_DEFINES", "C_INCLUDES", "C_FLAGS"}:
        raise ValueError("missing frozen compiler flags")
    compiler = None
    for line in (args.build / "CMakeCache.txt").read_text().splitlines():
        if line.startswith("CMAKE_C_COMPILER:FILEPATH="):
            compiler = line.split("=", 1)[1]
    if not compiler:
        raise ValueError("missing frozen compiler path")
    obj = args.evidence / "focused-driver.o"
    binary = args.evidence / "focused-driver"
    driver = Path(__file__).with_suffix(".c")
    compile_command = [compiler, *flags["C_DEFINES"], *flags["C_INCLUDES"], *flags["C_FLAGS"],
                       '-DCLAMAV_FROZEN_CHECK_CLAMAV_SOURCE="' + str(args.source / "unit_tests/check_clamav.c") + '"',
                       "-c", str(driver), "-o", str(obj)]
    link_command = shlex.split((unit / "CMakeFiles/check_clamav.dir/link.txt").read_text())
    old_object = "CMakeFiles/check_clamav.dir/check_clamav.c.o"
    if link_command.count(old_object) != 1 or link_command.count("-o") != 1:
        raise ValueError("unexpected frozen linker structure")
    link_command[link_command.index(old_object)] = str(obj)
    link_command[link_command.index("-o") + 1] = str(binary)
    (args.evidence / "commands.json").write_text(json.dumps({"compile": compile_command,
        "link": link_command, "cwd": str(unit), "driver_sha256": digest(driver)}, sort_keys=True))
    for name, command in (("compile", compile_command), ("link", link_command)):
        with (args.evidence / (name + ".log")).open("xb") as output:
            subprocess.run(command, cwd=unit, stdout=output, stderr=subprocess.STDOUT, check=True)
    with (args.evidence / "test.stdout").open("xb") as stdout, (args.evidence / "test.stderr").open("xb") as stderr:
        result = subprocess.run([str(binary)], cwd=unit, stdout=stdout, stderr=stderr)
    output = (args.evidence / "test.stdout").read_text()
    errors = (args.evidence / "test.stderr").read_text()
    if result.returncode != 0 or "RAM_ZIPCRYPTO_FOCUSED executed=1 failed=0" not in output:
        raise RuntimeError("focused C regression did not pass exactly one test")
    if any(token in errors for token in ("ERROR: AddressSanitizer", "runtime error:", "LeakSanitizer")):
        raise RuntimeError("sanitizer diagnostic in focused regression")
    (args.evidence / "summary.json").write_text(json.dumps({"executed": 1, "failed": 0,
        "exit": result.returncode, "binary_sha256": digest(binary),
        "static_library_sha256": args.static_library_sha256,
        "source_manifest_sha256": args.source_manifest_sha256}, sort_keys=True))
    print(output, end="", flush=True)


if __name__ == "__main__":
    main()
