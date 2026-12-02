#!/usr/bin/env python3
"""Regression tests for the fail-closed, two-run PCRE phase proof."""

from __future__ import annotations

import csv
import itertools
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
import largefile_pcre_phase_evidence as checker
import largefile_acceptance_cases as cases
import largefile_acceptance_resources as resources

REAL_SIZE = checker.EXACT_SIZE_BYTES
SIZE = 128
PREFIX = (
    f"largefile_pcre_phase: phase=before-pcre object_id=7 recursion_level=0 subject_bytes={SIZE} subject_released=0\n"
    f"largefile_pcre_phase: phase=pcre object_id=7 recursion_level=0 subject_bytes={SIZE} subject_released=0\n"
    f"largefile_pcre_phase: phase=post-pcre-before-deep-parse object_id=7 recursion_level=0 subject_bytes={SIZE} subject_released=1\n"
)
DEEP = "largefile_pcre_phase: phase=deep-parse object_id=7 recursion_level=0 subject_released=1\n"
MATCH = f"LibClamAV debug: cli_pcre_scanbuf: located regex match @ {SIZE - 64}\n"


class PcrePhaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        size_patch = mock.patch.object(checker, "EXACT_SIZE_BYTES", SIZE)
        size_patch.start()
        self.addCleanup(size_patch.stop)
        self.work = tempfile.TemporaryDirectory(prefix="clamav-pcre-phase-")
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        (self.root / "provenance").mkdir()
        (self.root / "artifacts").mkdir()
        (self.root / "provenance/source-manifest.txt").write_text("source\n", encoding="utf-8")
        source_hash = checker.digest(self.root / "provenance/source-manifest.txt")
        (self.root / "provenance/build-identity.txt").write_text(
            f"CLAMAV_SOURCE_COMMIT:INTERNAL={source_hash}\n"
            f"CLAMAV_SOURCE_MANIFEST_SHA256:INTERNAL={source_hash}\n",
            encoding="utf-8")
        (self.root / "artifacts/fixture.bin").write_bytes(b"fixture\n" * 16)
        (self.root / "artifacts/scanner.bin").write_bytes(b"scanner\n")
        self.samples = {}
        for run in ("detection", "continuation"):
            phases = (("workload",) + checker.DETECTION_PHASES
                      if run == "detection" else
                      ("workload",) + checker.CONTINUATION_PHASES)
            pid = 101 if run == "detection" else 201
            time_base = 0 if run == "detection" else 1000
            self.samples[run] = [
                {"sequence": index, "timestamp_ns": index * 100, "phase": phase,
                 "rss_kb": rss, "tree_rss_kb": tree, "process_count": 2,
                 "root_pid": pid, "sampled_pids": f"{pid},{pid + 1}",
                 "phase_object_id": 7 if phase != "complete" else "-",
                 "phase_recursion_level": 0 if phase != "complete" else "-",
                 "phase_subject_bytes": SIZE if phase != "complete" else "-"}
                for index, (phase, rss, tree) in enumerate(zip(
                    phases, (1024, 1024, 20000000, 8000000, 7000000),
                    (2048, 2048, 30000000, 11999999, 11000000)), 1)
            ]
            for sample in self.samples[run]:
                sample["timestamp_ns"] += time_base
            self.artifact(run, "database").write_text(f"database-{run}\n", encoding="utf-8")
            self.write_samples(run)
            self.artifact(run, "process-log").write_text(
                PREFIX + (DEEP if run == "continuation" else MATCH), encoding="utf-8")
            self.artifact(run, "phase-events").write_text(
                f"scan-start\t7\t0\t{SIZE}\n"
                f"subject-map-start\t7\t0\t{SIZE}\n"
                f"pcre-start\t7\t0\t{SIZE}\npost-pcre\t7\t0\t{SIZE}\n" +
                (f"deep-parse\t7\t0\t0\n" if run == "continuation" else "") +
                "complete\n", encoding="utf-8")
            config = {
                "case_id": "matcher:pcre:full-subject-" +
                           ("tail" if run == "detection" else "release"),
                "source_manifest_sha256": checker.digest(
                    self.root / "provenance/source-manifest.txt"),
                "build_identity_sha256": checker.digest(
                    self.root / "provenance/build-identity.txt"),
                "scanner": str(self.root / "artifacts/scanner.bin"),
                "scanner_sha256": checker.digest(self.root / "artifacts/scanner.bin"),
                "database": str(self.artifact(run, "database")),
                "database_sha256": checker.digest(self.artifact(run, "database")),
                "fixture": str(self.root / "artifacts/fixture.bin"),
                "fixture_sha256": checker.digest(self.root / "artifacts/fixture.bin"),
            }
            config["args"] = [f"--database={config['database']}", "--debug", "--allmatch",
                              "--max-filesize=32G", "--max-contiguous-size=32G",
                              "--pcre-max-filesize=32G", config["fixture"]]
            self.artifact(run, "config").write_text(json.dumps(config), encoding="utf-8")
            sample_peaks = self.sample_peaks(run)
            row = {field: "0" for field in resources.RESOURCE_HEADER}
            row.update({
                "kind": "matcher", "id": "pcre",
                "case_id": "matcher:pcre:full-subject-" +
                           ("tail" if run == "detection" else "release"),
                "source_manifest_sha256": config["source_manifest_sha256"],
                "build_identity_sha256": config["build_identity_sha256"],
                "config_sha256": checker.digest(self.artifact(run, "config")),
                "platform": "Linux-x86_64", "sample_source": "procfs-process-tree",
                "sample_count": str(len(self.samples[run])),
                "rss_peak_kb": str(sample_peaks["rss_peak_kb"]),
                "pss_peak_kb": "1000", "vas_peak_kb": "50000000",
                "oom_cgroup_count": "1", "oom_cgroup_digest": "0" * 64,
                "pcre_rss_peak_kb": str(sample_peaks["pcre_rss_peak_kb"]),
                "post_pcre_rss_peak_kb": str(sample_peaks["post_pcre_rss_peak_kb"]),
            })
            self.artifact(run, "resource-row").write_text(
                "\t".join(resources.RESOURCE_HEADER) + "\n" +
                "\t".join(row[field] for field in resources.RESOURCE_HEADER) + "\n",
                encoding="utf-8")
        self.artifact("detection", "scan-report").write_text(json.dumps({
            "version": 1, "completion": "DETECTION_TERMINATED", "root_size": SIZE,
            "contiguous_bytes": SIZE, "last_alert": "LargeFile.PCRE.Tail.UNOFFICIAL",
            "last_alert_offset": SIZE - 64,
            "target": str(self.root / "artifacts/fixture.bin"),
            "status": 0, "verdict": 2, "skipped_operations": 0,
            "logical_bytes": SIZE, "matcher_bytes": SIZE, "temporary_bytes": 0,
            "files_scanned": 1, "max_recursion_depth": 0, "elapsed_ms": 1,
            "parser_operations": 0, "detector_operations": 1,
        }) + "\n", encoding="utf-8")
        self.artifact("continuation", "scan-report").write_text(json.dumps({
            "completion": "COMPLETE", "root_size": SIZE, "contiguous_bytes": SIZE,
            "status": 0, "verdict": 0, "skipped_operations": 0,
            "target": str(self.root / "artifacts/fixture.bin")}) + "\n", encoding="utf-8")

    def write_samples(self, run):
        self.artifact(run, "rss-samples").write_text(
            "\t".join(checker.SAMPLE_HEADER) + "\n" +
            "".join("\t".join(str(sample[field]) for field in checker.SAMPLE_HEADER) + "\n"
                    for sample in self.samples[run]), encoding="utf-8")

    def sample_peaks(self, run):
        samples = self.samples[run]
        return {
            "rss_peak_kb": max(sample["tree_rss_kb"] for sample in samples),
            "pcre_rss_peak_kb": max(sample["tree_rss_kb"] for sample in samples
                                    if sample["phase"] == "pcre"),
            "post_pcre_rss_peak_kb": max(sample["tree_rss_kb"] for sample in samples
                                         if sample["phase"] == "post-pcre-before-deep-parse"),
        }

    def artifact(self, run, role):
        return self.root / "artifacts" / f"{run}-{role}.txt"

    def document(self):
        identity = {
            field: {"path": f"provenance/{filename}",
                    "sha256": checker.digest(self.root / "provenance" / filename)}
            for field, filename in (
                ("source_manifest", "source-manifest.txt"),
                ("build_identity", "build-identity.txt"))
        }
        artifacts = [{"role": role, "path": f"artifacts/{name}",
                      "sha256": checker.digest(self.root / "artifacts" / name)}
                     for role, name in (("fixture", "fixture.bin"),
                                        ("scanner-binary", "scanner.bin"))]
        for run in ("detection", "continuation"):
            for role in ("config", "database", "rss-samples", "scan-report",
                         "process-log", "resource-row", "phase-events"):
                path = self.artifact(run, role)
                artifacts.append({"role": f"{run}-{role}", "path": f"artifacts/{path.name}",
                                  "sha256": checker.digest(path)})
        execution_runs = {}
        for index, run in enumerate(("detection", "continuation"), 1):
            container_id = ("a" if run == "detection" else "b") * 64
            execution_runs[run] = {
                "mcp_ssh_job_id": f"job_{index:032x}",
                "container_id": container_id,
                "pid_namespace_mode": "private",
                "pid_namespace_identity": f"private-container:{container_id}",
                "root_pid": self.samples[run][0]["root_pid"],
            }
        original_context = {"record_type": "clamav32gb-pcre-execution-context",
                            "runs": execution_runs}
        original_path = self.root / "artifacts/execution-context-original.json"
        original_path.write_text(json.dumps(original_context), encoding="utf-8")
        artifacts.append({"role": "execution-context-original",
                          "path": "artifacts/execution-context-original.json",
                          "sha256": checker.digest(original_path)})
        for run in ("detection", "continuation"):
            sidecar_path = self.root / f"artifacts/{run}-container.id"
            sidecar_path.write_text(execution_runs[run]["container_id"],
                                    encoding="utf-8")
            artifacts.append({"role": f"{run}-container-id",
                              "path": f"artifacts/{run}-container.id",
                              "sha256": checker.digest(sidecar_path)})
        execution_context = {
            "record_type": "clamav32gb-pcre-execution-context-reconciliation",
            "source_execution_context_sha256": checker.digest(original_path),
            "runs": execution_runs,
        }
        execution_path = self.root / "artifacts/execution-context-reconciled.json"
        execution_path.write_text(json.dumps(execution_context), encoding="utf-8")
        artifacts.append({"role": "execution-context",
                          "path": "artifacts/execution-context-reconciled.json",
                          "sha256": checker.digest(execution_path)})
        return {
            "proof_format_version": 5, "evidence_type": "pcre-rss-phases",
            "qualification_result": "pass", "capability_kind": "matcher",
            "capability_id": "pcre", "source_manifest_sha256": identity["source_manifest"]["sha256"],
            "platform": "Linux-x86_64",
            "budgets": {"rss_budget_kb": checker.WHOLE_WORKLOAD_RSS_BUDGET_KB,
                        "pcre_rss_budget_kb": checker.PCRE_RSS_BUDGET_KB,
                        "post_pcre_rss_budget_kb": checker.POST_PCRE_RSS_BUDGET_KB},
            "identity": identity,
            "subject": {"case_id": "matcher:pcre:full-subject-tail",
                        "fixture_sha256": artifacts[0]["sha256"],
                        "expected_signature": "LargeFile.PCRE.Tail.UNOFFICIAL",
                        "detected_signature": "LargeFile.PCRE.Tail.UNOFFICIAL",
                        "expected_offset": SIZE - 64, "detected_offset": SIZE - 64,
                        "completion": "DETECTION_TERMINATED", "exit_code": 1},
            "continuation": {"case_id": "matcher:pcre:full-subject-release",
                             "fixture_sha256": artifacts[0]["sha256"],
                             "completion": "COMPLETE", "exit_code": 0},
            "transition": {"subject_released": True,
                           "deep_parse_started_after_release": True,
                           "phase_markers_are_runtime_events": True},
            "artifacts": artifacts,
        }

    def write(self, document=None):
        path = self.root / "provenance/pcre-rss-phase-evidence.json"
        path.write_text(json.dumps(self.document() if document is None else document),
                        encoding="utf-8")
        return path

    def bind_artifact(self, document, run, role):
        target = f"{run}-{role}"
        next(item for item in document["artifacts"] if item["role"] == target)["sha256"] = (
            checker.digest(self.artifact(run, role)))

    def bind_execution_context(self, document):
        original_path = self.root / "artifacts/execution-context-original.json"
        original_hash = checker.digest(original_path)
        original_item = next(item for item in document["artifacts"]
                             if item["role"] == "execution-context-original")
        original_item["sha256"] = original_hash
        path = self.root / "artifacts/execution-context-reconciled.json"
        context = json.loads(path.read_text(encoding="utf-8"))
        context["source_execution_context_sha256"] = original_hash
        path.write_text(json.dumps(context), encoding="utf-8")
        next(item for item in document["artifacts"]
             if item["role"] == "execution-context")["sha256"] = checker.digest(path)

    def exact_tail_case(self):
        """Build an R04 derivation without changing the R13 full-subject row."""
        proof = self.write()
        document = cases.load_json_object(proof.read_text(), "test PCRE proof")
        oracle_path = self.root / "provenance/pcre-exact-tail-oracle.json"
        oracle_path.write_text(json.dumps({
            "version": 1, "case_id": "matcher:pcre:exact-tail",
            "fixture_sha256": checker.digest(self.root / "artifacts/fixture.bin"),
            "signature": "LargeFile.PCRE.Tail.UNOFFICIAL",
            "offset": SIZE - 64,
            "marker_hex": (b"fixture\n").hex(),
        }) + "\n", encoding="utf-8")
        original = resources.read_resources(self.artifact("detection", "resource-row"))[0]
        derived = dict(original, case_id="matcher:pcre:exact-tail")
        resource_path = self.root / resources.RESOURCE_PATH
        with resource_path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=resources.RESOURCE_HEADER,
                                    delimiter="\t", lineterminator="\n")
            writer.writeheader()
            writer.writerow(derived)
        roles = {item["role"]: item for item in document["artifacts"]}
        report = cases.load_json_object(
            self.artifact("detection", "scan-report").read_text(), "test report")
        artifacts = [
            "provenance/pcre-rss-phase-evidence.json",
            "provenance/pcre-exact-tail-oracle.json",
            resources.RESOURCE_PATH,
            roles["detection-scan-report"]["path"],
            "provenance/source-manifest.txt",
            "provenance/build-identity.txt",
            roles["detection-config"]["path"],
            roles["detection-database"]["path"],
        ]
        row = {field: "0" for field in cases.RECORD_HEADER}
        row.update({
            "kind": "matcher", "id": "pcre", "case_id": "matcher:pcre:exact-tail",
            "source_manifest_sha256": document["source_manifest_sha256"],
            "build_identity_sha256": document["identity"]["build_identity"]["sha256"],
            "config_sha256": roles["detection-config"]["sha256"],
            "platform": document["platform"], "fixture_role": "pcre-exact-root",
            "fixture_sha256": roles["fixture"]["sha256"],
            "oracle_sha256": checker.digest(oracle_path),
            "database_sha256": roles["detection-database"]["sha256"],
            "exit_code": "1", "verdict": "DETECTED",
            "completion": "DETECTION_TERMINATED", "reason": "exact-tail PCRE alert",
            "alert_signature": document["subject"]["expected_signature"],
            "alert_offset": str(document["subject"]["expected_offset"]),
            "alert_offset_scope": "root-input",
            "alert_offset_source": "structured-report",
            "alert_offset_evidence": roles["detection-scan-report"]["path"],
            "sanitizer": "development", "health": "pass", "cleanup": "pass",
            "resource_phase": (
                "rss<=33554432;pcre<=41943040;post-pcre<12582912;"
                "temporary<=68719476736;resource-records=" + checker.digest(resource_path)),
            "artifacts": ",".join(artifacts),
        })
        for field in ("logical_bytes", "matcher_bytes", "contiguous_bytes",
                      "temporary_bytes", "files_scanned", "max_recursion_depth",
                      "elapsed_ms", "parser_operations", "detector_operations",
                      "skipped_operations"):
            row[field] = str(report[field])
        return row, set(artifacts)

    def test_r04_exact_tail_derivation_binds_original_phase_proof_and_native_offset(self):
        row, artifacts = self.exact_tail_case()
        cases.verify_pcre_exact_tail_derivation(row, self.root, artifacts, 2)
        records = self.root / "provenance/acceptance-cases.tsv"
        with records.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=cases.RECORD_HEADER,
                                    delimiter="\t", lineterminator="\n")
            writer.writeheader()
            writer.writerow(row)
        mapping = [{"kind": "matcher", "id": "pcre",
                    "required_case_ids": "matcher:pcre:exact-tail"}]
        self.assertEqual(cases.validate_records(records, mapping, evidence_root=self.root), 1)
        self.assertEqual(resources.validate(records, self.root), 1)

    def test_r04_derivation_rejects_missing_native_offset(self):
        row, artifacts = self.exact_tail_case()
        report_path = self.artifact("detection", "scan-report")
        report = cases.load_json_object(report_path.read_text(), "test report")
        report.pop("last_alert_offset")
        report_path.write_text(json.dumps(report) + "\n", encoding="utf-8")
        document = self.document()
        self.bind_artifact(document, "detection", "scan-report")
        self.write(document)
        with self.assertRaisesRegex(ValueError, "native report"):
            cases.verify_pcre_exact_tail_derivation(row, self.root, artifacts, 2)

    def test_r04_derivation_rejects_resource_relabel_without_same_measurements(self):
        row, artifacts = self.exact_tail_case()
        path = self.root / resources.RESOURCE_PATH
        rows = resources.read_resources(path)
        rows[0]["rss_peak_kb"] = str(int(rows[0]["rss_peak_kb"]) - 1)
        with path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=resources.RESOURCE_HEADER,
                                    delimiter="\t", lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
        row["resource_phase"] = row["resource_phase"].split("resource-records=")[0] + \
            "resource-records=" + checker.digest(path)
        with self.assertRaisesRegex(ValueError, "faithful derivation"):
            cases.verify_pcre_exact_tail_derivation(row, self.root, artifacts, 2)

    def test_r04_derivation_rejects_oracle_marker_absent_from_root(self):
        row, artifacts = self.exact_tail_case()
        path = self.root / "provenance/pcre-exact-tail-oracle.json"
        oracle = cases.load_json_object(path.read_text(), "test oracle")
        oracle["marker_hex"] = b"missing!".hex()
        path.write_text(json.dumps(oracle) + "\n", encoding="utf-8")
        row["oracle_sha256"] = checker.digest(path)
        with self.assertRaisesRegex(ValueError, "marker is absent"):
            cases.verify_pcre_exact_tail_derivation(row, self.root, artifacts, 2)

    def test_valid_complete_contract(self):
        self.assertEqual(REAL_SIZE, 32 * 1024**3)
        checker.validate(self.write(), self.root)

    def test_equal_root_pid_is_valid_in_distinct_private_namespaces(self):
        for sample in self.samples["continuation"]:
            sample["root_pid"] = self.samples["detection"][0]["root_pid"]
            sample["sampled_pids"] = "101,102"
        self.write_samples("continuation")
        checker.validate(self.write(), self.root)

    def test_equal_root_pid_in_same_namespace_is_rejected(self):
        for sample in self.samples["continuation"]:
            sample["root_pid"] = self.samples["detection"][0]["root_pid"]
            sample["sampled_pids"] = "101,102"
        self.write_samples("continuation")
        doc = self.document()
        context_path = self.root / "artifacts/execution-context-reconciled.json"
        context = json.loads(context_path.read_text(encoding="utf-8"))
        shared = {"pid_namespace_mode": "shared",
                  "pid_namespace_identity": "shared:pidns-42"}
        context["runs"]["detection"].update(shared)
        context["runs"]["continuation"].update(shared)
        context_path.write_text(json.dumps(context), encoding="utf-8")
        original_path = self.root / "artifacts/execution-context-original.json"
        original = json.loads(original_path.read_text(encoding="utf-8"))
        original["runs"]["detection"].update(shared)
        original["runs"]["continuation"].update(shared)
        original_path.write_text(json.dumps(original), encoding="utf-8")
        self.bind_execution_context(doc)
        with self.assertRaisesRegex(ValueError, "same PID namespace and root PID"):
            checker.validate(self.write(doc), self.root)

    def test_execution_context_root_pid_must_match_raw_samples(self):
        doc = self.document()
        context_path = self.root / "artifacts/execution-context-reconciled.json"
        context = json.loads(context_path.read_text(encoding="utf-8"))
        context["runs"]["detection"]["root_pid"] = 999
        context_path.write_text(json.dumps(context), encoding="utf-8")
        original_path = self.root / "artifacts/execution-context-original.json"
        original = json.loads(original_path.read_text(encoding="utf-8"))
        original["runs"]["detection"]["root_pid"] = 999
        original_path.write_text(json.dumps(original), encoding="utf-8")
        self.bind_execution_context(doc)
        with self.assertRaisesRegex(ValueError, "execution context root PID differs"):
            checker.validate(self.write(doc), self.root)

    def test_execution_job_ids_must_be_distinct(self):
        doc = self.document()
        context_path = self.root / "artifacts/execution-context-reconciled.json"
        context = json.loads(context_path.read_text(encoding="utf-8"))
        context["runs"]["continuation"]["mcp_ssh_job_id"] = (
            context["runs"]["detection"]["mcp_ssh_job_id"])
        context_path.write_text(json.dumps(context), encoding="utf-8")
        original_path = self.root / "artifacts/execution-context-original.json"
        original = json.loads(original_path.read_text(encoding="utf-8"))
        original["runs"]["continuation"]["mcp_ssh_job_id"] = (
            original["runs"]["detection"]["mcp_ssh_job_id"])
        original_path.write_text(json.dumps(original), encoding="utf-8")
        self.bind_execution_context(doc)
        with self.assertRaisesRegex(ValueError, "execution job IDs must be distinct"):
            checker.validate(self.write(doc), self.root)

    def test_execution_context_artifact_is_required(self):
        doc = self.document()
        doc["artifacts"] = [item for item in doc["artifacts"]
                            if item["role"] != "execution-context"]
        with self.assertRaisesRegex(ValueError, "lacks required retained artifacts"):
            checker.validate(self.write(doc), self.root)

    def test_execution_context_record_type_is_required(self):
        doc = self.document()
        context_path = self.root / "artifacts/execution-context-reconciled.json"
        context = json.loads(context_path.read_text(encoding="utf-8"))
        context["record_type"] = "unknown-context"
        context_path.write_text(json.dumps(context), encoding="utf-8")
        self.bind_execution_context(doc)
        with self.assertRaisesRegex(ValueError, "unsupported record type"):
            checker.validate(self.write(doc), self.root)

    def test_execution_context_container_id_must_match_sidecar(self):
        doc = self.document()
        context_path = self.root / "artifacts/execution-context-reconciled.json"
        context = json.loads(context_path.read_text(encoding="utf-8"))
        context["runs"]["continuation"]["container_id"] = "c" * 64
        context["runs"]["continuation"]["pid_namespace_identity"] = (
            "private-container:" + "c" * 64)
        context_path.write_text(json.dumps(context), encoding="utf-8")
        original_path = self.root / "artifacts/execution-context-original.json"
        original = json.loads(original_path.read_text(encoding="utf-8"))
        original["runs"]["continuation"]["container_id"] = "c" * 64
        original["runs"]["continuation"]["pid_namespace_identity"] = (
            "private-container:" + "c" * 64)
        original_path.write_text(json.dumps(original), encoding="utf-8")
        self.bind_execution_context(doc)
        with self.assertRaisesRegex(ValueError, "differs from its preserved ID sidecar"):
            checker.validate(self.write(doc), self.root)

    def test_reconciled_id_can_correct_malformed_source_id_via_sidecar(self):
        doc = self.document()
        original_path = self.root / "artifacts/execution-context-original.json"
        original = json.loads(original_path.read_text(encoding="utf-8"))
        canonical_id = original["runs"]["continuation"]["container_id"]
        malformed_id = canonical_id[:45] + canonical_id[-3:]
        original["runs"]["continuation"]["container_id"] = malformed_id
        original["runs"]["continuation"]["pid_namespace_identity"] = (
            "private-container:" + malformed_id)
        original_path.write_text(json.dumps(original), encoding="utf-8")
        self.bind_execution_context(doc)
        checker.validate(self.write(doc), self.root)

    def test_zero_is_a_valid_root_object_id(self):
        for run in ("detection", "continuation"):
            process_log = self.artifact(run, "process-log")
            process_log.write_text(
                process_log.read_text(encoding="utf-8").replace(
                    "object_id=7 ", "object_id=0 "),
                encoding="utf-8")
            phase_events = self.artifact(run, "phase-events")
            phase_events.write_text(
                phase_events.read_text(encoding="utf-8").replace(
                    "\t7\t0\t", "\t0\t0\t"),
                encoding="utf-8")
            for sample in self.samples[run]:
                if sample["phase"] != "complete":
                    sample["phase_object_id"] = 0
            self.write_samples(run)

        checker.validate(self.write(), self.root)

    def test_raw_debug_prefix_is_accepted(self):
        doc = self.document()
        self.artifact("detection", "process-log").write_text(
            "".join("LibClamAV debug: " + line + "\n" for line in PREFIX.splitlines()) + MATCH,
            encoding="utf-8")
        self.bind_artifact(doc, "detection", "process-log")
        checker.validate(self.write(doc), self.root)

    def test_sparse_fixture_is_rejected(self):
        fixture = self.root / "artifacts/fixture.bin"
        with fixture.open("wb") as stream:
            stream.truncate(SIZE)
        doc = self.document()
        doc["subject"]["fixture_sha256"] = doc["artifacts"][0]["sha256"]
        doc["continuation"]["fixture_sha256"] = doc["artifacts"][0]["sha256"]
        with self.assertRaisesRegex(ValueError, "not fully allocated"):
            checker.validate(self.write(doc), self.root)

    def test_missing_phase_is_rejected(self):
        doc = self.document()
        self.samples["continuation"].pop(3)
        self.samples["continuation"][3]["sequence"] = 4
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(ValueError, "do not cover"):
            checker.validate(self.write(doc), self.root)

    def test_pcre_ceiling_is_enforced(self):
        doc = self.document()
        self.samples["detection"][2]["tree_rss_kb"] = checker.PCRE_RSS_BUDGET_KB + 1
        self.write_samples("detection")
        self.bind_artifact(doc, "detection", "rss-samples")
        with self.assertRaisesRegex(ValueError, "40 GiB budget"):
            checker.validate(self.write(doc), self.root)

    def test_strict_whole_workload_ceiling_is_enforced_in_every_phase(self):
        doc = self.document()
        self.samples["continuation"][4]["tree_rss_kb"] = (
            checker.WHOLE_WORKLOAD_RSS_BUDGET_KB + 1
        )
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(ValueError, "strict 32 GiB budget.*object_id=7"):
            checker.validate(self.write(doc), self.root)

    def test_equal_whole_workload_ceiling_is_rejected(self):
        doc = self.document()
        self.samples["continuation"][4]["tree_rss_kb"] = (
            checker.WHOLE_WORKLOAD_RSS_BUDGET_KB
        )
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(ValueError, "strict 32 GiB budget"):
            checker.validate(self.write(doc), self.root)

    def test_nested_object_whole_workload_peak_is_attributed(self):
        doc = self.document()
        nested = dict(self.samples["continuation"][0])
        nested.update({"phase": "workload", "tree_rss_kb":
                       checker.WHOLE_WORKLOAD_RSS_BUDGET_KB + 1,
                       "rss_kb": checker.WHOLE_WORKLOAD_RSS_BUDGET_KB + 1,
                       "phase_object_id": 8, "phase_recursion_level": 1,
                       "phase_subject_bytes": 64})
        self.samples["continuation"].insert(1, nested)
        for index, sample in enumerate(self.samples["continuation"], 1):
            sample["sequence"] = index
            sample["timestamp_ns"] = 1000 + index * 100
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(
                ValueError,
                "strict 32 GiB budget.*sequence=2 phase=workload "
                "object_id=8 recursion_level=1 subject_bytes=64"):
            checker.validate(self.write(doc), self.root)

    def test_nested_object_samples_interleave_with_exact_root(self):
        by_phase = {sample["phase"]: sample
                    for sample in self.samples["continuation"]}
        interleaved = []
        for phase in ("workload", "before-pcre", "pcre",
                      "post-pcre-before-deep-parse", "deep-parse"):
            root_sample = dict(by_phase[phase])
            child_sample = dict(root_sample)
            child_sample.update({
                "phase_object_id": 8, "phase_recursion_level": 1,
                "phase_subject_bytes": 64,
                "tree_rss_kb": 31000000 if phase == "pcre" else 1000000,
                "rss_kb": 31000000 if phase == "pcre" else 1000000,
            })
            interleaved.extend((root_sample, child_sample))
        for index, sample in enumerate(interleaved, 1):
            sample["sequence"] = index
            sample["timestamp_ns"] = 1000 + index * 100
        self.samples["continuation"] = interleaved
        path = self.artifact("continuation", "rss-samples")
        self.write_samples("continuation")
        result = checker.validate_one_samples(
            path, checker.CONTINUATION_SAMPLE_PHASES,
            "continuation", (7, 0, SIZE))
        self.assertEqual(result["rss_peak_kb"], 31000000)
        self.assertEqual(result["pcre_rss_peak_kb"], 31000000)
        self.assertEqual(result["exact_root_pcre_tree_rss_peak_kb"], 30000000)
        self.assertEqual(result["exact_root_post_pcre_tree_rss_peak_kb"], 11999999)
        self.assertEqual(result["whole_workload_peak_identity"], (8, 1, 64))
        self.assertEqual(result["whole_workload_peak_phase"], "pcre")

    def test_validation_summary_reports_root_phase_peaks_and_workload_peak_identity(self):
        _, identities, samples = checker.validate_with_summary(
            self.write(), self.root)
        self.assertEqual(identities["detection"], (7, 0, SIZE))
        self.assertEqual(samples["detection"]["whole_workload_peak_identity"],
                         (7, 0, SIZE))
        self.assertEqual(samples["detection"]["whole_workload_peak_phase"], "pcre")
        self.assertEqual(samples["detection"]["exact_root_pcre_tree_rss_peak_kb"],
                         30000000)
        self.assertEqual(
            samples["continuation"]["exact_root_post_pcre_tree_rss_peak_kb"],
            11999999)

    def test_nested_phase_events_interleave_with_exact_root(self):
        path = self.artifact("continuation", "phase-events")
        path.write_text(
            f"scan-start\t7\t0\t{SIZE}\n"
            f"scan-start\t8\t1\t64\n"
            f"subject-map-start\t7\t0\t{SIZE}\n"
            f"subject-map-start\t8\t1\t64\n"
            f"pcre-start\t7\t0\t{SIZE}\n"
            f"pcre-start\t8\t1\t64\n"
            f"post-pcre\t8\t1\t64\n"
            f"deep-parse\t8\t1\t0\n"
            f"post-pcre\t7\t0\t{SIZE}\n"
            f"deep-parse\t7\t0\t0\ncomplete\n", encoding="utf-8")
        checker.validate_phase_events({
            "detection-phase-events": (self.artifact("detection", "phase-events"), ""),
            "continuation-phase-events": (path, ""),
        }, {"detection": (7, 0, SIZE), "continuation": (7, 0, SIZE)})

    def test_post_pcre_headroom_is_enforced(self):
        doc = self.document()
        self.samples["continuation"][3]["tree_rss_kb"] = checker.POST_PCRE_RSS_BUDGET_KB
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(ValueError, "12 GiB budget"):
            checker.validate(self.write(doc), self.root)

    def test_out_of_order_samples_are_rejected(self):
        doc = self.document()
        self.samples["continuation"][1]["timestamp_ns"] = 99
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(ValueError, "timestamps"):
            checker.validate(self.write(doc), self.root)

    def test_sample_phase_regression_is_rejected(self):
        doc = self.document()
        self.samples["continuation"][3]["phase"] = "before-pcre"
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(ValueError, "phase regressed"):
            checker.validate(self.write(doc), self.root)

    def test_exact_tail_proof_is_required(self):
        doc = self.document()
        doc["subject"]["detected_offset"] += 1
        with self.assertRaisesRegex(ValueError, "exact expected offset"):
            checker.validate(self.write(doc), self.root)

    def test_subject_release_transition_is_required(self):
        doc = self.document()
        doc["transition"]["subject_released"] = False
        with self.assertRaisesRegex(ValueError, "full-subject release"):
            checker.validate(self.write(doc), self.root)

    def test_missing_continuation_is_rejected(self):
        doc = self.document()
        del doc["continuation"]
        with self.assertRaisesRegex(ValueError, "continuation proof"):
            checker.validate(self.write(doc), self.root)

    def test_same_database_is_rejected(self):
        doc = self.document()
        self.artifact("continuation", "database").write_bytes(
            self.artifact("detection", "database").read_bytes())
        self.bind_artifact(doc, "continuation", "database")
        with self.assertRaisesRegex(ValueError, "databases must be distinct"):
            checker.validate(self.write(doc), self.root)

    def test_runtime_marker_is_required(self):
        doc = self.document()
        self.artifact("continuation", "process-log").write_text(
            PREFIX[:PREFIX.index("phase=pcre")], encoding="utf-8")
        self.bind_artifact(doc, "continuation", "process-log")
        with self.assertRaisesRegex(ValueError, "runtime marker"):
            checker.validate(self.write(doc), self.root)

    def test_runtime_marker_order_is_required(self):
        doc = self.document()
        self.artifact("continuation", "process-log").write_text(DEEP + PREFIX, encoding="utf-8")
        self.bind_artifact(doc, "continuation", "process-log")
        with self.assertRaisesRegex(ValueError, "out of order"):
            checker.validate(self.write(doc), self.root)

    def test_unrelated_object_cannot_supply_deep_parse(self):
        doc = self.document()
        self.artifact("continuation", "process-log").write_text(
            PREFIX + DEEP.replace("object_id=7", "object_id=3"), encoding="utf-8")
        self.bind_artifact(doc, "continuation", "process-log")
        with self.assertRaisesRegex(ValueError, "runtime marker"):
            checker.validate(self.write(doc), self.root)

    def test_exact_size_child_cannot_replace_missing_root_pcre_marker(self):
        doc = self.document()
        root = "".join(line + "\n" for line in (PREFIX + DEEP).splitlines()
                       if "phase=pcre " not in line)
        child = (PREFIX + DEEP).replace(
            "object_id=7 recursion_level=0", "object_id=8 recursion_level=1")
        # A final root marker must not lend its identity to the child's phases.
        last_root = (
            f"largefile_pcre_phase: phase=scan-start object_id=7 "
            f"recursion_level=0 subject_bytes={SIZE} subject_released=0\n")
        self.artifact("continuation", "process-log").write_text(
            root + child + last_root, encoding="utf-8")
        self.bind_artifact(doc, "continuation", "process-log")
        with self.assertRaisesRegex(ValueError, "runtime marker"):
            checker.validate(self.write(doc), self.root)

    def test_detection_deep_marker_cannot_replace_continuation(self):
        doc = self.document()
        self.artifact("detection", "process-log").write_text(PREFIX + MATCH + DEEP, encoding="utf-8")
        self.bind_artifact(doc, "detection", "process-log")
        self.artifact("continuation", "process-log").write_text(PREFIX, encoding="utf-8")
        self.bind_artifact(doc, "continuation", "process-log")
        with self.assertRaisesRegex(ValueError, "runtime marker"):
            checker.validate(self.write(doc), self.root)

    def test_detection_may_emit_deep_marker_after_allmatch(self):
        doc = self.document()
        self.artifact("detection", "process-log").write_text(PREFIX + MATCH + DEEP, encoding="utf-8")
        self.bind_artifact(doc, "detection", "process-log")
        checker.validate(self.write(doc), self.root)

    def test_missing_object_identity_is_rejected(self):
        doc = self.document()
        self.artifact("continuation", "process-log").write_text(
            (PREFIX + DEEP).replace("object_id=7 ", ""), encoding="utf-8")
        self.bind_artifact(doc, "continuation", "process-log")
        with self.assertRaisesRegex(ValueError, "object-bound"):
            checker.validate(self.write(doc), self.root)

    def test_fixture_hash_mismatch_is_rejected(self):
        doc = self.document()
        doc["subject"]["fixture_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "retained fixture"):
            checker.validate(self.write(doc), self.root)

    def test_scan_report_mismatch_is_rejected(self):
        doc = self.document()
        self.artifact("detection", "scan-report").write_text(json.dumps({
            "completion": "DETECTION_TERMINATED", "root_size": SIZE,
            "contiguous_bytes": SIZE, "last_alert": "Wrong.UNOFFICIAL",
            "target": str(self.root / "artifacts/fixture.bin"),
            "status": 0, "verdict": 2, "skipped_operations": 0}) + "\n", encoding="utf-8")
        self.bind_artifact(doc, "detection", "scan-report")
        with self.assertRaisesRegex(ValueError, "exact expected alert"):
            checker.validate(self.write(doc), self.root)

    def test_match_offset_mismatch_is_rejected(self):
        doc = self.document()
        self.artifact("detection", "process-log").write_text(
            PREFIX + MATCH.replace(str(SIZE - 64), str(SIZE - 65)), encoding="utf-8")
        self.bind_artifact(doc, "detection", "process-log")
        with self.assertRaisesRegex(ValueError, "exact-tail regex match offset"):
            checker.validate(self.write(doc), self.root)

    def test_retained_samples_mismatch_is_rejected(self):
        doc = self.document()
        self.samples["continuation"][2]["tree_rss_kb"] -= 1
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(ValueError, "differs from raw RSS trace"):
            checker.validate(self.write(doc), self.root)

    def test_pcre_rss_sample_must_match_exact_root_identity(self):
        doc = self.document()
        self.samples["detection"][2]["phase_object_id"] = 8
        self.write_samples("detection")
        self.bind_artifact(doc, "detection", "rss-samples")
        with self.assertRaisesRegex(ValueError, "exact-size root RSS samples"):
            checker.validate(self.write(doc), self.root)

    def test_sample_pid_set_must_include_root(self):
        doc = self.document()
        self.samples["continuation"][2]["sampled_pids"] = "202,203"
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(ValueError, "PID trace is inconsistent"):
            checker.validate(self.write(doc), self.root)

    def test_sample_root_must_be_stable(self):
        doc = self.document()
        self.samples["continuation"][2]["root_pid"] = 202
        self.write_samples("continuation")
        self.bind_artifact(doc, "continuation", "rss-samples")
        with self.assertRaisesRegex(ValueError, "root PID changes"):
            checker.validate(self.write(doc), self.root)

    def test_resource_sample_count_must_match_raw_trace(self):
        doc = self.document()
        sidecar = self.artifact("continuation", "resource-row")
        sidecar.write_text(sidecar.read_text(encoding="utf-8").replace(
            "\t5\t", "\t6\t", 1), encoding="utf-8")
        self.bind_artifact(doc, "continuation", "resource-row")
        with self.assertRaisesRegex(ValueError, "sample_count differs"):
            checker.validate(self.write(doc), self.root)

    def test_resource_case_id_must_be_fully_qualified(self):
        doc = self.document()
        path = self.artifact("detection", "resource-row")
        content = path.read_text(encoding="utf-8")
        path.write_text(content.replace("matcher:pcre:full-subject-tail",
                                        "full-subject-tail"), encoding="utf-8")
        self.bind_artifact(doc, "detection", "resource-row")
        with self.assertRaisesRegex(ValueError, "resource sidecar has the wrong case"):
            checker.validate(self.write(doc), self.root)

    def test_phase_rendezvous_must_order_deep_parse(self):
        doc = self.document()
        self.artifact("continuation", "phase-events").write_text(
            f"scan-start\t7\t0\t{SIZE}\n"
            f"subject-map-start\t7\t0\t{SIZE}\n"
            f"pcre-start\t7\t0\t{SIZE}\n"
            f"deep-parse\t7\t0\t0\n"
            f"post-pcre\t7\t0\t{SIZE}\ncomplete\n", encoding="utf-8")
        self.bind_artifact(doc, "continuation", "phase-events")
        with self.assertRaisesRegex(ValueError, "deep parsing begins before PCRE subject release"):
            checker.validate(self.write(doc), self.root)

    def test_phase_rendezvous_must_bind_exact_root_identity(self):
        doc = self.document()
        self.artifact("continuation", "phase-events").write_text(
            f"scan-start\t9\t0\t{SIZE}\n"
            f"subject-map-start\t9\t0\t{SIZE}\n"
            f"pcre-start\t9\t0\t{SIZE}\n"
            f"post-pcre\t9\t0\t{SIZE}\n"
            f"deep-parse\t9\t0\t0\ncomplete\n", encoding="utf-8")
        self.bind_artifact(doc, "continuation", "phase-events")
        with self.assertRaisesRegex(ValueError, "exact-size root phase rendezvous"):
            checker.validate(self.write(doc), self.root)

    def test_scanner_binary_must_match_config(self):
        doc = self.document()
        (self.root / "artifacts/scanner.bin").write_bytes(b"different-scanner\n")
        doc["artifacts"][1]["sha256"] = checker.digest(self.root / "artifacts/scanner.bin")
        with self.assertRaisesRegex(ValueError, "does not bind scanner"):
            checker.validate(self.write(doc), self.root)

    def test_build_cache_must_bind_manifest_identity(self):
        doc = self.document()
        build = self.root / "provenance/build-identity.txt"
        build.write_text(build.read_text(encoding="utf-8").replace(
            doc["source_manifest_sha256"], "0" * 64, 1), encoding="utf-8")
        doc["identity"]["build_identity"]["sha256"] = checker.digest(build)
        with self.assertRaisesRegex(ValueError, "does not bind CLAMAV_SOURCE_COMMIT"):
            checker.validate(self.write(doc), self.root)

    def test_external_absolute_fixture_is_accepted(self):
        doc = self.document()
        doc["artifacts"][0]["path"] = str(self.root / "artifacts/fixture.bin")
        checker.validate(self.write(doc), self.root)

    def test_artifact_tampering_is_rejected(self):
        doc = self.document()
        doc["artifacts"][1]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "artifact hash"):
            checker.validate(self.write(doc), self.root)

    def test_old_format_is_rejected(self):
        doc = self.document()
        doc["proof_format_version"] = 1
        with self.assertRaisesRegex(ValueError, "proof format"):
            checker.validate(self.write(doc), self.root)

    def test_v4_proof_without_namespace_bound_process_identity_is_rejected(self):
        doc = self.document()
        doc["proof_format_version"] = 4
        with self.assertRaisesRegex(ValueError, "v5 required"):
            checker.validate(self.write(doc), self.root)

    def test_duplicate_json_keys_are_rejected(self):
        path = self.root / "provenance/pcre-rss-phase-evidence.json"
        path.write_text('{"proof_format_version":2,"proof_format_version":2}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate JSON key: proof_format_version"):
            checker.validate(path, self.root)


class RuntimeMarkerGroupingTests(unittest.TestCase):
    """Object grouping controls, not native chronology or RSS qualification."""

    def setUp(self):
        size_patch = mock.patch.object(checker, "EXACT_SIZE_BYTES", SIZE)
        size_patch.start()
        self.addCleanup(size_patch.stop)
        work = tempfile.TemporaryDirectory(prefix="clamav-pcre-marker-groups-")
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "process.log"

    @staticmethod
    def group(object_id, depth, size=SIZE):
        return [
            f"largefile_pcre_phase: phase={phase} object_id={object_id} "
            f"recursion_level={depth} subject_bytes={subject_bytes} "
            f"subject_released={released}\n"
            for phase, subject_bytes, released in (
                ("before-pcre", size, 0), ("pcre", size, 0),
                ("post-pcre-before-deep-parse", size, 1), ("deep-parse", 0, 1))
        ]

    def validate_markers(self, text, run):
        self.path.write_text(text, encoding="utf-8")
        phases = (checker.DETECTION_PHASES if run == "detection" else
                  checker.CONTINUATION_PHASES)
        return checker.validate_runtime_markers(self.path, phases, run)

    def test_group_permutations_keep_root_identity(self):
        groups = [self.group(7, 0), self.group(8, 1, SIZE - 17),
                  self.group(9, 2, SIZE - 17), self.group(10, 1, 17),
                  self.group(11, 2, 17)]
        for run in ("detection", "continuation"):
            for order in itertools.permutations(range(len(groups))):
                with self.subTest(run=run, order=order):
                    text = "unrelated debug output\n".join(
                        "".join(groups[index]) for index in order)
                    self.assertEqual(self.validate_markers(text, run), (7, 0, SIZE))

    def test_returned_identity_belongs_to_selected_sequence(self):
        for run in ("detection", "continuation"):
            with self.subTest(run=run):
                text = "".join(self.group(7, 0) + self.group(12, 0))
                self.assertEqual(self.validate_markers(text, run), (7, 0, SIZE))

    def test_interleaved_child_markers_do_not_change_root_identity(self):
        root, child = self.group(7, 0), self.group(8, 1)
        text = "".join(line for pair in zip(root, child) for line in pair)
        for run in ("detection", "continuation"):
            with self.subTest(run=run):
                self.assertEqual(self.validate_markers(text, run), (7, 0, SIZE))

    def test_duplicate_required_runtime_phases_are_rejected(self):
        for run, count in (("detection", 3), ("continuation", 4)):
            for index in range(count):
                with self.subTest(run=run, phase_index=index):
                    lines = self.group(7, 0)
                    lines.insert(index, lines[index])
                    with self.assertRaisesRegex(ValueError, "runtime marker"):
                        self.validate_markers("".join(lines), run)

    def test_repeated_runtime_cycles_are_rejected(self):
        text = "".join(self.group(7, 0) * 2)
        for run in ("detection", "continuation"):
            with self.subTest(run=run):
                with self.assertRaisesRegex(ValueError, "runtime marker"):
                    self.validate_markers(text, run)

    def test_stray_out_of_order_phase_before_valid_cycle_is_rejected(self):
        lines = self.group(7, 0)
        text = "".join([lines[1]] + lines)
        for run in ("detection", "continuation"):
            with self.subTest(run=run):
                with self.assertRaisesRegex(ValueError, "runtime marker"):
                    self.validate_markers(text, run)


if __name__ == "__main__":
    unittest.main(verbosity=2)
