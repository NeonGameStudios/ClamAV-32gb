#!/usr/bin/env python3
"""Sonic1 control for native consumed-size validation; no large input is staged.

Run against the exact candidate binary under a fresh approved preflight. This
checks parsing and refusal only; it does not qualify residency or scanning.
"""
import fcntl
import json
import os
import subprocess
import sys
import tempfile


def main():
    if len(sys.argv) != 2 or not os.path.isabs(sys.argv[1]):
        raise SystemExit("usage: largefile_ram_native_size_control.py /absolute/path/to/clamscan")
    data_fd = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
    read_fd, write_fd = os.pipe()
    try:
        with tempfile.TemporaryDirectory(prefix="clamav-native-size-control-") as temp:
            for number, (size, ack_fd, extra, reason) in enumerate((
                ("34359738368", read_fd, [], "consumed RAM input fd must be O_RDWR"),
                ("34359738369", read_fd, [], "consumed RAM requires 1 through 34359738368 decimal bytes"),
                ("0", read_fd, [], "consumed RAM requires 1 through 34359738368 decimal bytes"),
                ("1", data_fd, [], "four unique consumed-RAM options and distinct inherited fds"),
                ("1", read_fd, ["--scan-archive=no"], "consumed RAM requires archive scanning enabled"),
                ("1", read_fd, ["--scan-archive=false"], "consumed RAM requires archive scanning enabled"),
                ("1", read_fd, ["--scan-archive=0"], "consumed RAM requires archive scanning enabled"),
            )):
                report_path = os.path.join(temp, f"report-{number}.json")
                result = subprocess.run(
                    [sys.argv[1], f"--ram-consumed-fd={data_fd}",
                     f"--ram-consumed-ack-fd={ack_fd}", f"--ram-consumed-bytes={size}",
                     "--ram-consumed-sha256=" + "a" * 64,
                     f"--report-json={report_path}", *extra, "size-control"],
                    pass_fds=tuple({data_fd, ack_fd}), capture_output=True, text=True,
                    timeout=15, check=False)
                if result.returncode != 2 or reason not in result.stdout + result.stderr:
                    raise RuntimeError(f"case {number}: rc={result.returncode}; "
                                       f"stdout={result.stdout!r}; stderr={result.stderr!r}")
                with open(report_path, encoding="utf-8") as report_file:
                    report = json.load(report_file)
                if report.get("completion") in (None, "COMPLETE"):
                    raise RuntimeError(f"case {number} lacks an incomplete result: {report!r}")
                print(f"case {number}, size {size}: expected refusal and incomplete report")
            # A single dash is rejected by the CLI parser before consumed-RAM
            # processing; it cannot establish a structured incomplete report.
            parser_report = os.path.join(temp, "single-dash-report.json")
            result = subprocess.run(
                [sys.argv[1], f"--ram-consumed-fd={data_fd}",
                 f"--ram-consumed-ack-fd={read_fd}", "--ram-consumed-bytes=1",
                 "--ram-consumed-sha256=" + "a" * 64,
                 f"--report-json={parser_report}", "-scan-archive=0", "size-control"],
                pass_fds=(data_fd, read_fd), capture_output=True, text=True,
                timeout=15, check=False)
            if (result.returncode != 2 or "Unknown option passed" not in result.stdout + result.stderr
                    or os.path.lexists(parser_report)):
                raise RuntimeError(f"single-dash parser refusal differed: {result!r}")
            print("single-dash option: rejected by parser before structured report")
            sealed_fd = os.memfd_create("clamav-size-control", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            namespace_fd = os.open("/proc/self/ns/user", os.O_RDONLY | os.O_CLOEXEC)
            try:
                if os.write(sealed_fd, b"x") != 1:
                    raise RuntimeError("short control backing write")
                fcntl.fcntl(sealed_fd, fcntl.F_ADD_SEALS, 15)
                ns = os.fstat(namespace_fd)
                report_path = os.path.join(temp, "sealed-wrong-size.json")
                result = subprocess.run(
                    [sys.argv[1], f"--ram-consumed-fd={sealed_fd}",
                     f"--ram-consumed-ack-fd={read_fd}", "--ram-consumed-bytes=2",
                     "--ram-consumed-sha256=" + "a" * 64,
                     "--ram-residency=owned-mincore-v1", f"--ram-initial-userns-fd={namespace_fd}",
                     f"--ram-initial-userns-dev={ns.st_dev}", f"--ram-initial-userns-ino={ns.st_ino}",
                     "--ram-terminal-residency=required", "--ram-sealed-input=required",
                     f"--report-json={report_path}", "size-control"],
                    pass_fds=(sealed_fd, read_fd, namespace_fd), capture_output=True, text=True,
                    timeout=15, check=False)
                if (result.returncode != 2 or "sealed input identity or declared size refused before ACK"
                        not in result.stdout + result.stderr):
                    raise RuntimeError(f"sealed size mismatch not refused: {result!r}")
                with open(report_path, encoding="utf-8") as report_file:
                    report = json.load(report_file)
                if report.get("completion") in (None, "COMPLETE"):
                    raise RuntimeError("sealed size mismatch did not produce incomplete result")
                print("sealed one-byte backing declared as two bytes: refused before ACK")
            finally:
                os.close(namespace_fd)
                os.close(sealed_fd)
            victim = os.path.join(temp, "existing-report.json")
            alias = os.path.join(temp, "report-link.json")
            with open(victim, "wb") as file:
                file.write(b"prior evidence\n")
            os.symlink(victim, alias)
            for existing_path in (victim, alias):
                result = subprocess.run(
                    [sys.argv[1], f"--ram-consumed-fd={data_fd}",
                     f"--ram-consumed-ack-fd={read_fd}", "--ram-consumed-bytes=0",
                     "--ram-consumed-sha256=" + "a" * 64,
                     f"--report-json={existing_path}", "size-control"],
                    pass_fds=(data_fd, read_fd), capture_output=True, text=True,
                    timeout=15, check=False)
                with open(victim, "rb") as file:
                    contents = file.read()
                if (result.returncode != 2 or contents != b"prior evidence\n" or
                        "Can't open structured scan report" not in result.stdout + result.stderr):
                    raise RuntimeError("existing report was changed or failure was not reported")
            print("existing report file and symlink: refused without changing evidence")
    finally:
        os.close(data_fd)
        os.close(read_fd)
        os.close(write_fd)


if __name__ == "__main__":
    main()
