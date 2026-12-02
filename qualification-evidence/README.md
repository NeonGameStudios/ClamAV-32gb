# Frozen-candidate PCRE evidence, Sonic1 r2

This folder preserves the raw evidence for the two completed 2026-10-07
PCRE runs under the exact frozen candidate. It includes source/build identity,
configs, synthetic databases, raw process-tree RSS samples, reports, logs,
phase events, and the exact Moby/custom seccomp JSON.
The exact frozen-candidate PCRE verifier source is also copied under
provenance/largefile_pcre_phase_evidence.py for review. The additive v5
namespace-aware verifier fix and the proof document prepared for validation
are preserved as provenance/largefile_pcre_phase_evidence_v5.py and
provenance/pcre-rss-phase-evidence-v5.json.

The 32-GiB fixture and scanner executable are not duplicated here. Their
previously recorded hashes and remote paths are in execution-context.json.
The first v5 proof pass performed a read-only full SHA-256 pass over the
32-GiB fixture and matched its source-bound expected hash, then stopped because
the context uses a typed record rather than a schema_version field. The v5.1
pass accepted that schema but found the continuation container ID in the
original context was a malformed 48-character value with an omitted middle
segment, not a valid prefix. Read-only SFTP sidecars and MCP-SSH Docker
inspection both confirmed the full ID and that both containers are stopped.
The original context remains unchanged; an additive reconciled context binds
the original hash and both ID sidecars. The v5.2 full pass showed the old
value was not a prefix; the reconciled full ID now must match the sidecar. The
v5.3 full pass reached the resource rows and exposed a mismatch between the
fully-qualified case ID and the test's unqualified suffix. The v5.4 proof pass
is pending; a non-fixture preflight runs first, followed by a complete
read-only artifact hash. The remote
original evidence remains on Sonic1 at:

/qualification/clamav-current-c9268d0b-20261006/seccomp-userfaultfd-v010-20261007-r2/

The reconciled context binds each root PID to its private PID namespace and
full container ID. The verifier checks the original-record hash, original
job/PID/mode, and full IDs against the preserved SFTP sidecars. Its focused
suite passes 49 tests and requires fully qualified matcher case IDs. The
corrected verifier is preserved remotely as
largefile_pcre_phase_evidence_v5_4.py; earlier verifier drafts and failed
attempts remain preserved under their own names. Local copied evidence is
checksummed in SHA256SUMS.txt. No raw measurements or traces were altered; the
corrected full proof pass is pending.
