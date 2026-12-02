"""Read-only proof contract for the single R09 whole-image detection case.

This checks retained capture evidence. It never runs a scanner or manufactures
an oracle, command, offset, or qualification result.
"""

from pathlib import Path
import re


CASE = ("matcher", "fuzzy-image", "matcher:fuzzy-image:required-behavior")
SIGNATURE = "logo.png.good"
ALERTS = {SIGNATURE, SIGNATURE + ".UNOFFICIAL"}
LOGO_SIZE = 25476
LOGO_SHA256 = "f083e9c704165003f8c065964e4ccb47da48bbad8a80521d571cbf0f1d4762c6"
LDB_RULE = "logo.png.good;Engine:150-255,Target:0;0;fuzzy_img#af2ad01ed42993c7#0"
# Explicit, unchanged qualification settings are needed while release
# defaults stay OFF. Other tuning or parser/matcher switches are not allowed.
QUALIFICATION_ARGUMENTS = {
    "--max-filesize=32G": ("max_file_size", 32 * 1024**3),
    "--max-scansize=64G": ("max_scan_size", 64 * 1024**3),
    "--max-temporary-size=64G": ("max_temporary_size", 64 * 1024**3),
    "--max-contiguous-size=32G": ("max_contiguous_size", 32 * 1024**3),
    "--pcre-max-filesize=32G": ("max_pcre_file_size", 32 * 1024**3),
    "--max-matcher-work=256G": ("max_matcher_work", 256 * 1024**3),
    "--max-scantime=14400000": ("max_scan_time", 14400000),
}
COMMAND_PATH = "provenance/r09-fuzzy-command.json"
CAPTURE_HEADER = [
    "kind", "id", "case_id", "fixture_role", "fixture", "fixture_sha256",
    "database", "database_sha256", "report", "log", "expected_root_size",
    "expected_file_type", "expected_completion", "expected_exit",
    "expected_signature", "expected_offset",
]
RUN_HEADER = [
    "kind", "id", "case_id", "container_id", "image_id",
    "source_manifest_sha256", "build_identity_sha256", "config_sha256",
    "fixture_sha256", "database_sha256", "report_sha256", "log_sha256", "exit_code",
]
COMMAND_RUN_HEADER = RUN_HEADER + ["command_sha256"]
INPUT_HEADER = ["kind", "id", "case_id", "fixture_sha256", "fixture_size", "database_sha256"]
LIFECYCLE_HEADER = [
    "kind", "id", "case_id", "started_unix_ns", "finished_unix_ns",
    "oracle_sha256_at_start", "oracle_sha256_at_end", "exit_code",
    "process_tree_empty", "temp_clean",
]
NUMERIC_FIELDS = (
    "logical_bytes", "matcher_bytes", "contiguous_bytes", "temporary_bytes",
    "files_scanned", "max_recursion_depth", "elapsed_ms", "parser_operations",
    "detector_operations", "skipped_operations",
)


def key(row):
    return row["kind"], row["id"], row["case_id"]


def validate_binding(row):
    if key(row) != CASE or row["completion"] != "DETECTION_TERMINATED" or \
            row["alert_signature"] not in ALERTS or \
            (row["alert_offset"], row["alert_offset_scope"], row["alert_offset_source"]) != \
            ("-", "whole-object", "fuzzy-image-hash"):
        raise ValueError("detection case lacks the exact whole-object fuzzy-image binding")


def read_run_rows(path, cases):
    # Existing positional captures keep their original header. Whole-object
    # captures must use the extended header and retain the hashed command.
    with path.open(encoding="utf-8") as stream:
        header = stream.readline().rstrip("\r\n").split("\t")
    if header not in (RUN_HEADER, COMMAND_RUN_HEADER):
        raise ValueError("R09 case-to-container binding has an invalid header")
    return cases.read_tsv(path, header)


def verify_capture(row, root, cases):
    """Recheck the complete fuzzy proof, including independently authored TSVs."""
    validate_binding(row)
    artifacts = set(row["artifacts"].split(","))

    def retained(name):
        if name not in artifacts:
            raise ValueError(f"whole-object fuzzy proof does not retain {name}")
        return cases.safe_evidence_file(root, name, "whole-object fuzzy proof")

    def matching(rows, label):
        selected = [item for item in rows if key(item) == CASE]
        if len(selected) != 1:
            raise ValueError(f"whole-object fuzzy proof requires exactly one {label} row")
        return selected[0]

    oracle_path = retained("provenance/r09-oracle.tsv")
    oracle_hash = cases.sha256(oracle_path)
    if oracle_hash != row["oracle_sha256"]:
        raise ValueError("whole-object fuzzy oracle hash differs from the case")
    for phase in ("before", "after"):
        if retained(f"provenance/r09-oracle-{phase}.tsv").read_bytes() != oracle_path.read_bytes():
            raise ValueError("whole-object fuzzy oracle changed during capture")
    capture = matching(cases.read_tsv(oracle_path, CAPTURE_HEADER), "oracle")
    expected = {
        "fixture_role": "matching-image", "fixture_sha256": LOGO_SHA256,
        "expected_root_size": str(LOGO_SIZE), "expected_file_type": "CL_TYPE_PNG",
        "expected_completion": "DETECTION_TERMINATED", "expected_exit": "1",
        "expected_signature": SIGNATURE, "expected_offset": "-",
    }
    if any(capture[field] != value for field, value in expected.items()) or \
            row["fixture_role"] != "matching-image" or row["fixture_sha256"] != LOGO_SHA256 or \
            row["exit_code"] != "1" or row["verdict"] not in {"DETECTED", "MALWARE"}:
        raise ValueError("whole-object fuzzy oracle does not bind the reviewed logo contract")
    fixture = retained(capture["fixture"])
    database = retained(capture["database"])
    report_path = retained(capture["report"])
    log_path = retained(capture["log"])
    if fixture.stat().st_size != LOGO_SIZE or cases.sha256(fixture) != LOGO_SHA256:
        raise ValueError("whole-object fuzzy fixture is not the exact logo")
    if database.suffix.lower() != ".ldb" or database.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("whole-object fuzzy database requires a bounded LDB")
    rules = [line.strip() for line in database.read_text(encoding="utf-8").splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if rules != [LDB_RULE]:
        raise ValueError("whole-object fuzzy LDB is not the exact single image-hash rule")
    database_hash = cases.sha256(database)
    if database_hash != capture["database_sha256"] or database_hash != row["database_sha256"]:
        raise ValueError("whole-object fuzzy database hash differs from the oracle/case")

    inputs = retained("provenance/r09-inputs-before.tsv")
    if retained("provenance/r09-inputs-after.tsv").read_bytes() != inputs.read_bytes():
        raise ValueError("whole-object fuzzy input identities changed during capture")
    identity = matching(cases.read_tsv(inputs, INPUT_HEADER), "input identity")
    if identity["fixture_sha256"] != LOGO_SHA256 or identity["fixture_size"] != str(LOGO_SIZE) or \
            identity["database_sha256"] != database_hash:
        raise ValueError("whole-object fuzzy input identity differs from captured bytes")

    run = matching(read_run_rows(retained("provenance/r09-case-runs.tsv"), cases), "run")
    command_path = retained(COMMAND_PATH)
    expected_run = {
        "fixture_sha256": LOGO_SHA256, "database_sha256": database_hash,
        "report_sha256": cases.sha256(report_path), "log_sha256": cases.sha256(log_path),
        "command_sha256": cases.sha256(command_path), "exit_code": "1",
    }
    for field, name in (
        ("source_manifest_sha256", "provenance/source-manifest.txt"),
        ("build_identity_sha256", "provenance/build-identity.txt"),
        ("config_sha256", "provenance/CMakeCache.txt"),
    ):
        expected_run[field] = cases.sha256(retained(name))
        if expected_run[field] != row[field]:
            raise ValueError(f"whole-object fuzzy case has a mismatched {field}")
    if any(run.get(field) != value for field, value in expected_run.items()):
        raise ValueError("whole-object fuzzy run does not bind its artifacts/command")
    platform = retained("provenance/execution-platform.txt").read_text().strip()
    if platform != "Linux-x86_64" or row["platform"] != platform:
        raise ValueError("whole-object fuzzy platform does not match its case")
    provenance = cases.load_json_object(retained("provenance/container-provenance.json").read_text(),
                                        "whole-object fuzzy container provenance")
    runs = provenance.get("runs")
    containers = [item for item in runs.values() if isinstance(item, dict)
                  and item.get("container_id") == run["container_id"]] if isinstance(runs, dict) else []
    if not re.fullmatch(r"[0-9a-f]{64}", run["container_id"]) or \
            not re.fullmatch(r"sha256:[0-9a-f]{64}", run["image_id"]) or len(containers) != 1 or \
            containers[0].get("image_id") != run["image_id"] or containers[0].get("running") is not False:
        raise ValueError("whole-object fuzzy run lacks terminal container/image proof")
    mounts = containers[0].get("mounts")
    if not isinstance(mounts, list) or not any(
        isinstance(mount, dict) and isinstance(mount.get("destination"), str)
        and mount["destination"].rstrip("/").endswith("/source") and mount.get("read_only") is True
        for mount in mounts
    ):
        raise ValueError("whole-object fuzzy run lacks a read-only source mount")

    command = cases.load_json_object(command_path.read_text(), "whole-object fuzzy command")
    argv = command.get("argv")
    cwd = command.get("cwd")
    if type(command.get("version")) is not int or command["version"] != 1 or \
            command.get("case_id") != CASE[2] or not isinstance(cwd, str) or \
            not Path(cwd).is_absolute() or ".." in Path(cwd).parts or \
            not isinstance(argv, list) or not argv or any(not isinstance(arg, str) or not arg for arg in argv):
        raise ValueError("whole-object fuzzy command is malformed")
    expected_argv = [argv[0], "-d", capture["database"],
                     "--report-json=" + capture["report"], capture["fixture"]]
    scan_argv = [argv[0]]
    qualification_fields = {}
    selected_options = set()
    for arg in argv[1:]:
        if arg in {"--debug", "--allmatch"}:
            continue
        if arg in QUALIFICATION_ARGUMENTS:
            option = arg.split("=", 1)[0]
            if option in selected_options:
                raise ValueError("whole-object fuzzy command has duplicated qualification options")
            selected_options.add(option)
            field, value = QUALIFICATION_ARGUMENTS[arg]
            qualification_fields[field] = value
            continue
        if arg == "--tempdir=tmp":
            if "--tempdir" in selected_options:
                raise ValueError("whole-object fuzzy command has duplicated qualification options")
            selected_options.add("--tempdir")
            temporary = root / "tmp"
            if not temporary.is_dir() or temporary.is_symlink() or any(temporary.iterdir()):
                raise ValueError("whole-object fuzzy qualification temporary directory is not clean")
            continue
        if arg.startswith("--cvdcertsdir="):
            certificate_directory = arg.split("=", 1)[1]
            source_certificates = {
                mount["destination"].rstrip("/") + "/unit_tests/input/signing/verify"
                for mount in mounts if isinstance(mount, dict)
                and isinstance(mount.get("destination"), str)
                and mount["destination"].rstrip("/").endswith("/source")
                and mount.get("read_only") is True
            }
            if certificate_directory not in source_certificates:
                raise ValueError("whole-object fuzzy certificate directory is not in the read-only source")
            if "--cvdcertsdir" in selected_options:
                raise ValueError("whole-object fuzzy command has duplicated qualification options")
            selected_options.add("--cvdcertsdir")
            continue
        scan_argv.append(arg)
    if not Path(argv[0]).is_absolute() or Path(argv[0]).name != "clamscan" or \
            any(capture[field].startswith("-") for field in ("fixture", "database", "report")) or \
            scan_argv != expected_argv:
        raise ValueError("whole-object fuzzy command does not scan exactly the oracle input/database/report")

    # The normal service oracle tuple's second field is a digest, never a
    # target. Only the retained command/oracle mapping establishes this target.
    import largefile_service_workload_check as workload
    try:
        report = workload.load_report(report_path, CASE[2])
        workload.validate_report(report, CASE[2],
                                 (LOGO_SIZE, LOGO_SHA256, 1, "DETECTION_TERMINATED", SIGNATURE, "-", "CL_TYPE_PNG"))
        workload.validate_report_log(log_path, CASE[2], report)
    except RuntimeError as error:
        raise ValueError(f"whole-object fuzzy report/log is invalid: {error}") from error
    if report.get("target") != scan_argv[-1] or report.get("last_alert") != row["alert_signature"] or \
            row["alert_offset_evidence"] != capture["report"]:
        raise ValueError("whole-object fuzzy report target/alert differs from its command/case")
    for field, value in qualification_fields.items():
        if type(report.get(field)) is not int or report[field] != value:
            raise ValueError(f"whole-object fuzzy report {field} differs from its qualification command")
    for field in NUMERIC_FIELDS:
        if type(report.get(field)) is not int or report[field] != int(row[field]):
            raise ValueError(f"whole-object fuzzy report {field} differs from its case")
    if report["files_scanned"] < 1 or report["parser_operations"] < 1 or report["detector_operations"] < 1:
        raise ValueError("whole-object fuzzy report lacks parser/detector execution")
    detection_line = f"{report['target']}: {report['last_alert']} FOUND"
    if detection_line not in log_path.read_text(encoding="utf-8").splitlines():
        raise ValueError("whole-object fuzzy log lacks the exact input/alert outcome")

    life = matching(cases.read_tsv(retained("provenance/r09-process-lifecycle.tsv"), LIFECYCLE_HEADER), "lifecycle")
    if any(life[field] != value for field, value in {
        "oracle_sha256_at_start": oracle_hash, "oracle_sha256_at_end": oracle_hash,
        "exit_code": "1", "process_tree_empty": "yes", "temp_clean": "yes",
    }.items()) or not re.fullmatch(r"[0-9]+", life["started_unix_ns"]) or \
            not re.fullmatch(r"[0-9]+", life["finished_unix_ns"]) or \
            int(life["started_unix_ns"]) >= int(life["finished_unix_ns"]):
        raise ValueError("whole-object fuzzy lifecycle does not bind the unchanged oracle/run")
    import largefile_acceptance_resources as resources
    resource_path = retained(resources.RESOURCE_PATH)
    resource_rows = [item for item in resources.read_resources(resource_path) if key(item) == CASE]
    resources.validate_resource_rows(resource_rows, {CASE: row}, required_capabilities=(CASE[:2],))
    marker = resources.resource_marker(row["resource_phase"])
    if marker is not None and marker != cases.sha256(resource_path):
        raise ValueError("whole-object fuzzy resource marker differs from its sidecar")
