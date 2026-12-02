# Production CVD acquisition attempt R2 — 2026-10-12 UTC

## Outcome

**Failed / incomplete.** FreshClam reached the official CDN over verified
TLS, but `database.clamav.net` returned HTTP 403 for `daily.cvd`. FreshClam
exited 17. No CVD was obtained, and no private canary was run.

## Candidate and execution provenance

- Candidate source manifest SHA-256:
  `1571f31712e173ecff87719516360f87e88264ee3ee91e3b9b678d8898f5734a`
  (1,914 entries).
- Deterministic candidate package SHA-256:
  `82958b492e4bc35ce8d52a645f259cd8e5b26a4949da897d5bef055ec7ce66ea`
  (20,284,332 bytes).
- FreshClam binary: `/workspace/builds/candidate-pdf-context-1571f317/release-r2/freshclam`,
  version `1.5.3-largefile-devel`.
- Host/profile: `sonic1` / `sonic1-camera-key`.
- Isolated container name:
  `clamav32gb-prod-cvd-e9bc433-r1-20261012`.
- Container ID:
  `c39422328353affd52bdc3e6c660f34f6a9978c9035f36e6a8f60a70f999d849`.
- Image digest:
  `sha256:c0c10e2d6e6675c201dc657276543462de64896e53ae44cb9ba725a3a12d86df`.
- MCP-SSH job ID: `job_52b963b1026f41f68b38d118072c780f` (exit 17).

## Isolation and inputs

The one-shot container had bridge networking only for the official updater,
read-only root filesystem, read-only candidate source/build/certificate
mounts, dropped capabilities, `no-new-privileges`, UID:GID 1000 (`clamdev`),
4-GiB memory cap with no swap, 2 CPUs, and a 128-process limit. Only a new,
dedicated database directory was writable. The scratch filesystem had
94,986,399,744 bytes available before the run. No existing database, source,
build, container, or service was changed. The new container is stopped and
was not removed.

FreshClam used a dedicated configuration with `DatabaseDirectory /db`,
`DatabaseMirror database.clamav.net`, `DatabaseOwner clamdev`,
`CVDCertsDirectory /certs`, `ScriptedUpdates yes`, `MaxAttempts 1`,
`ConnectTimeout 30`, and `ReceiveTimeout 300`.

## Network result and retry correction

The attempt began at `2026-10-12 02:12:31 UTC`. DNS returned daily database
version 28150 and software version 1.4.6. TLS hostname and certificate
verification succeeded. The CDN then returned HTTP 403 for `daily.cvd`,
Cloudflare ray `a492948a28bab88d-MIA`. FreshClam reported cooldown through
`2026-10-13 02:12:33 UTC`.

This retry was premature. The preceding 2026-10-11 attempt had already
reported cooldown through `2026-10-12 13:37:24 UTC`, which was still active
when this request began. The earlier cooldown was not checked before the
request; this was an operational error. The new cooldown is recorded above.
Do not retry before `2026-10-13 02:12:33 UTC`, and do not use another host,
mirror, downloader, or network route to bypass the CDN response. Ask the
network/CDN administrator to review access, or obtain an authorized production
CVD through an approved channel.

## Preserved evidence

Exact artifacts were downloaded from Sonic1 into the local MCP-SSH audit
transfer archive and size/hash-verified:

- Raw FreshClam stdout: 3,927 bytes, SHA-256
  `5ea361c231bb9a7a56df5aecf1a488baf1e476187058a0bc565e02997a53d64b` at
  `/Volumes/512gbNVME/github-external/MCP-SSH/audit/transfers/clamav32gb-prod-cvd-e9bc433-r1-20261012-freshclam-stdout.txt`.
- FreshClam config: 175 bytes, SHA-256
  `e00ea54b969ea7f34918927565bdc2602eaad6e4d9a881c220fdbddb7d892113` at
  `/Volumes/512gbNVME/github-external/MCP-SSH/audit/transfers/clamav32gb-prod-cvd-e9bc433-r1-20261012-freshclam.conf`.
- `freshclam.dat`: 90 bytes, SHA-256
  `bc1d84fdfd06f21af275e512639accc49e0a10b114c5c3452775ec086e6bb825` at
  `/Volumes/512gbNVME/github-external/MCP-SSH/audit/transfers/clamav32gb-prod-cvd-e9bc433-r1-20261012-freshclam.dat`.

The isolated database directory contains only `freshclam.dat`; there is no
`daily.cvd`, `main.cvd`, or other production database. No canary result is
claimed. The raw log remains in the local audit archive rather than this
repository; the hashes above bind this receipt to those preserved bytes.
