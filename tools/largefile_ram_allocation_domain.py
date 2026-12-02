"""Protected producer allocation admission; native continuity binding remains separate.

The host supervisor is trusted to preserve the attested kernel/runtime controls.
This gate does not attest to a hostile host administrator or qualify residency.
"""
import hashlib
import json
import os
import secrets
from pathlib import Path
import stat
import struct
import uuid
import time

CGROUP = Path("/sys/fs/cgroup")
SCHEMA = "clamav-ram-allocation-domain-v1"
MAX_RECORD = 16384

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RuntimeError("duplicate allocation admission field")
        result[key] = value
    return result

def read_bounded(path, maximum=MAX_RECORD):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        data = bytearray()
        while len(data) <= maximum:
            part = os.read(fd, maximum + 1 - len(data))
            if not part:
                break
            data.extend(part)
        if len(data) > maximum:
            raise RuntimeError("allocation control exceeds bounded read")
        return bytes(data), os.fstat(fd)
    finally:
        os.close(fd)


class ExperimentalHeartbeatHistory:
    """Bounded host-only diagnostic publication history, not a liveness proof."""
    def __init__(self, path, *, max_records=12000):
        if type(max_records) is not int or not 1 <= max_records <= 12000:
            raise RuntimeError('invalid heartbeat history bound')
        self.fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:os.fchmod(self.fd,0o600)
        except BaseException:
            os.close(self.fd);self.fd=-1;raise
        self.max_records=max_records;self.sequence=0

    def record(self, sequence, stamp_ns, start_ns, end_ns):
        if (self.fd<0 or any(type(v) is not int for v in (sequence,stamp_ns,start_ns,end_ns)) or
                sequence!=self.sequence+1 or sequence>self.max_records or
                not 0<start_ns<=stamp_ns<=end_ns):
            raise RuntimeError('invalid or excessive heartbeat history record')
        raw=(json.dumps({'sequence':sequence,'stamp_ns':stamp_ns,'start_ns':start_ns,'end_ns':end_ns},sort_keys=True)+'\n').encode()
        if len(raw)>512 or os.write(self.fd,raw)!=len(raw):
            raise RuntimeError('heartbeat history write failed')
        self.sequence=sequence

    def close(self):
        if self.fd>=0:
            os.close(self.fd);self.fd=-1


class ExperimentalBrokerHeartbeat:
    """Refuse stale broker observations; this is not proof of a held lease.

    The protected allocation-control mount and its trusted host writer are
    prerequisites. CLOCK_MONOTONIC is shared by Linux containers on the
    same kernel. A heartbeat is advisory liveness evidence and cannot stop a
    blocked syscall or replace the independent host watchdog and dirty marker.
    """
    MAX_AGE_NS = 2_000_000_000

    def __init__(self, control, nonce):
        self.path = Path(control) / "broker-heartbeat.json"
        self.nonce = nonce
        self.last_sequence = None
        self.last_timestamp = None
        self.generation = None

    def check(self):
        # An atomic replacement can unlink the old inode after open but before
        # fstat. Never accept that inode: reopen the protected current path,
        # with a strict bound and all checks repeated on the accepted record.
        for attempt in range(3):
            raw, info = read_bounded(self.path, 1024)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                    stat.S_IMODE(info.st_mode) != 0o444):
                raise RuntimeError(f"broker heartbeat is not a protected regular file: uid={info.st_uid} mode={stat.S_IMODE(info.st_mode):o} links={info.st_nlink}")
            if info.st_nlink == 1:
                break
            if info.st_nlink != 0 or attempt == 2:
                raise RuntimeError(f"broker heartbeat is not a protected regular file: invalid link count {info.st_nlink}")
        try:
            value = json.loads(raw, object_pairs_hook=unique_object)
        except (ValueError, UnicodeError) as error:
            raise RuntimeError("invalid broker heartbeat") from error
        if (not isinstance(value, dict) or set(value) !=
                {"schema", "nonce", "pid", "start_ticks", "sequence", "monotonic_ns"} or
                value["schema"] != "clamav-ram-broker-heartbeat-v1" or
                value["nonce"] != self.nonce or
                any(type(value[k]) is not int or value[k] <= 0 for k in
                    ("pid", "start_ticks", "sequence", "monotonic_ns"))):
            raise RuntimeError("broker heartbeat fields invalid")
        now = time.monotonic_ns()
        stamp = value["monotonic_ns"]
        if stamp > now or now - stamp > self.MAX_AGE_NS:
            raise RuntimeError(f"broker heartbeat stale or from the future: now_ns={now} stamp_ns={stamp} age_ns={now-stamp} sequence={value['sequence']} max_age_ns={self.MAX_AGE_NS}")
        generation = (value["pid"], value["start_ticks"])
        sequence = value["sequence"]
        if self.generation is not None and (generation != self.generation or
                sequence < self.last_sequence or stamp < self.last_timestamp or
                (sequence == self.last_sequence and stamp != self.last_timestamp) or
                (sequence > self.last_sequence and stamp <= self.last_timestamp)):
            raise RuntimeError("broker heartbeat generation or sequence changed")
        self.generation, self.last_sequence, self.last_timestamp = generation, sequence, stamp

def identity(path):
    value = os.stat(path)
    return [value.st_dev, value.st_ino]

def readonly_mount(path, filesystem=None):
    rows = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        if fields[4] == str(path):
            split = fields.index("-")
            rows.append((fields, split))
    if len(rows) != 1:
        raise RuntimeError("allocation control must have one exact mount")
    fields, split = rows[0]
    if "ro" not in fields[5].split(",") or (filesystem and fields[split + 1] != filesystem):
        raise RuntimeError("allocation control mount is not protected")
    if not os.statvfs(path).f_flag & os.ST_RDONLY:
        raise RuntimeError("allocation control filesystem is writable")
    value = os.lstat(path)
    if not stat.S_ISDIR(value.st_mode) or value.st_uid != 0 or value.st_mode & 0o022:
        raise RuntimeError("allocation control directory ownership is not protected")
    return {"identity": [value.st_dev, value.st_ino], "mount_id": fields[0],
            "root": fields[3], "type": fields[split + 1]}

def validate_producer_security(pid, uid, euid, status):
    if pid != 1 or uid != euid:
        raise RuntimeError("allocation producer must be the container init with matching real/effective uid")
    if any(int(status[k].strip(), 16) != 0 for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")):
        raise RuntimeError("allocation producer has capabilities")
    if status["NoNewPrivs"].strip() != "1":
        raise RuntimeError("allocation producer can gain privileges")

def domain_snapshot(memory_cap, initial_userns):
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    validate_producer_security(os.getpid(), os.getuid(), os.geteuid(), status)
    if Path("/proc/self/cgroup").read_text() != "0::/\n":
        raise RuntimeError("allocation producer is outside the private cgroup root")
    mounted = readonly_mount(CGROUP, "cgroup2")
    if identity("/proc/self/ns/user") != list(initial_userns):
        raise RuntimeError("allocation producer is outside the trusted initial user namespace")
    controls = {}
    for name in ("cgroup.type", "memory.max", "memory.swap.max", "memory.swap.current"):
        data, info = read_bounded(CGROUP / name, 128)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("allocation cgroup control is delegated")
        controls[name] = data.decode("ascii").strip()
    if controls != {"cgroup.type": "domain", "memory.max": str(memory_cap),
                    "memory.swap.max": "0", "memory.swap.current": "0"}:
        raise RuntimeError("allocation domain memory/swap policy mismatch")
    if not 0 < memory_cap <= 55 * 1024**3:
        raise RuntimeError("allocation domain cap outside contract")
    swap = {k: v.strip() for k, v in (line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())}
    if swap["SwapTotal"] != "0 kB":
        raise RuntimeError("host swap is enabled")
    return {"pid": os.getpid(), "start_ticks": int(Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]),
            "uid": os.getuid(), "gid": os.getgid(), "groups": os.getgroups(),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "cgroup": mounted, "cgroup_namespace": identity("/proc/self/ns/cgroup"),
            "pid_namespace": identity("/proc/self/ns/pid"), "user_namespace": list(initial_userns),
            "controls": controls, "no_new_privs": True, "capabilities": 0}

def validate_ack(ack, request):
    if not isinstance(ack, dict) or set(ack) != {"schema", "request", "host"} or ack["schema"] != SCHEMA:
        raise RuntimeError("allocation admission schema mismatch")
    if canonical(ack["request"]) != canonical(request):
        raise RuntimeError("allocation admission request/generation/nonce mismatch")
    host = ack["host"]
    if not isinstance(host, dict) or set(host) != {"container_id", "init_host_pid", "input_shmem_bytes", "controls_protected", "trust_scope"}:
        raise RuntimeError("allocation host attestation schema mismatch")
    cid = host["container_id"]
    if not isinstance(cid, str) or len(cid) != 64 or any(c not in "0123456789abcdef" for c in cid):
        raise RuntimeError("allocation container identity malformed")
    if type(host["init_host_pid"]) is not int or host["init_host_pid"] <= 0:
        raise RuntimeError("allocation host generation missing")
    if type(host["input_shmem_bytes"]) is not int or host["input_shmem_bytes"] != 0 or host["controls_protected"] is not True:
        raise RuntimeError("allocation started before host admission or controls unprotected")
    if host["trust_scope"] != "trusted host kernel/runtime preserves controls":
        raise RuntimeError("allocation trust scope mismatch")

class AllocationDomain:
    def __init__(self, control, nonce, evidence, source, memory_cap, initial_userns, check,
                 experimental_broker_heartbeat=False):
        self.control = Path(control)
        self.memory_cap = memory_cap
        self.initial_userns = tuple(initial_userns)
        self.native_fd = None
        self.ack_identity = None
        self.ack_sha256 = None
        self.broker_heartbeat = (ExperimentalBrokerHeartbeat(control, nonce)
                                 if experimental_broker_heartbeat else None)
        self.receipt = {"schema": SCHEMA, "admitted": False, "continuous_residency_proven": False,
                        "native_domain_binding": False}
        if (not self.control.is_absolute() or self.control.resolve() != self.control or
                not isinstance(nonce, str) or len(nonce) != 64 or any(c not in "0123456789abcdef" for c in nonce)):
            raise RuntimeError("invalid allocation control path or nonce")
        self.control_mount = readonly_mount(self.control)
        self.before = domain_snapshot(memory_cap, initial_userns)
        self.request = {"schema": SCHEMA, "nonce": nonce, "source": source,
                        "producer": self.before, "input_created": False}
        destination = Path(evidence) / "allocation-domain-ready.json"
        with destination.open("x") as out:
            out.write(canonical(self.request) + "\n")
            out.flush()
            os.fsync(out.fileno())
        deadline = time.monotonic() + 20
        while True:
            check()
            if time.monotonic() >= deadline:
                raise RuntimeError("allocation host admission deadline expired before staging")
            try:
                ack, raw, info = self.read_ack()
                break
            except FileNotFoundError:
                time.sleep(.02)
        validate_ack(ack, self.request)
        self.ack_identity = self.stat_identity(info)
        self.ack_sha256 = hashlib.sha256(raw).hexdigest()
        self.check()
        self.receipt.update(admitted=True, admission_time_ns=time.time_ns(),
                            request=self.request, host=ack["host"], ack_sha256=self.ack_sha256,
                            ack_identity=self.ack_identity)
    @staticmethod
    def stat_identity(info):
        return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    def read_ack(self):
        if readonly_mount(self.control) != self.control_mount:
            raise RuntimeError("allocation control mount identity changed")
        data, info = read_bounded(self.control / "admit.json")
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1):
            raise RuntimeError("allocation admission is not an immutable host-owned record")
        return json.loads(data, object_pairs_hook=unique_object), data, info
    def check(self):
        if domain_snapshot(self.memory_cap, self.initial_userns) != self.before:
            raise RuntimeError("allocation domain identity or policy changed")
        if self.broker_heartbeat is not None:
            self.broker_heartbeat.check()
        ack, raw, info = self.read_ack()
        validate_ack(ack, self.request)
        if self.stat_identity(info) != self.ack_identity or hashlib.sha256(raw).hexdigest() != self.ack_sha256:
            raise RuntimeError("allocation admission record changed")

    def experimental_memory_charge(self):
        """Sample kernel charges for this pinned domain, not whole-host use.

        Shared pages charged outside this domain and platform costs require a
        separate host baseline and reserve. This is not RSS or a guaranteed
        continuous peak, and does not establish an installed-memory tier.
        """
        self.check()
        raw, info = read_bounded(CGROUP / 'memory.current', 128)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('cgroup memory.current is delegated')
        text = raw.decode('ascii').strip()
        if not text.isdecimal():
            raise RuntimeError('invalid cgroup memory.current')
        current = int(text)
        events_raw, events_info = read_bounded(CGROUP / 'memory.events', 4096)
        if events_info.st_uid != 0 or events_info.st_mode & 0o022:
            raise RuntimeError('cgroup memory.events is delegated')
        try:
            pairs = [line.split() for line in events_raw.decode('ascii').splitlines()]
            if any(len(pair) != 2 or not pair[1].isdecimal() for pair in pairs):
                raise ValueError('invalid event row')
            events = {key:int(value) for key,value in pairs}
            if len(events) != len(pairs) or any(k not in events for k in ('max','oom','oom_kill')):
                raise ValueError('missing or duplicate event')
        except (UnicodeError, ValueError) as error:
            raise RuntimeError('invalid cgroup memory.events') from error
        self.check()
        if current <= 0 or current > self.memory_cap or any(events[k] for k in ('max','oom','oom_kill')):
            raise RuntimeError('cgroup charge or memory events refused')
        return {'current_bytes':current, 'memory_max_bytes':self.memory_cap,
                'events':{key:events[key] for key in ('max','oom','oom_kill')},
                'observed_time_ns':time.time_ns(),
                'scope':'sampled domain charges; excludes host baseline and external shared charges'}

    def experimental_memory_breakdown(self):
        """Sample overlapping cgroup counters; this is not page attribution."""
        self.check()
        raw, info = read_bounded(CGROUP / 'memory.stat', 16384)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('cgroup memory.stat is delegated')
        try:
            pairs = [line.split() for line in raw.decode('ascii').splitlines()]
            if any(len(pair) != 2 or not pair[1].isdecimal() for pair in pairs):
                raise ValueError('invalid statistic row')
            values = {key: int(value) for key, value in pairs}
            if len(values) != len(pairs) or any(key not in values for key in ('anon', 'file', 'shmem')):
                raise ValueError('missing or duplicate statistic')
        except (UnicodeError, ValueError) as error:
            raise RuntimeError('invalid cgroup memory.stat') from error
        self.check()
        return {'anon_bytes':values['anon'], 'file_bytes':values['file'],
                'shmem_bytes':values['shmem'], 'observed_time_ns':time.time_ns(),
                'scope':'sampled overlapping cgroup counters; file includes shmem, not physical attribution'}

    def experimental_terminal_challenge(self, evidence, check, *, timeout=5.0):
        """Request a fresh host reply; the result is still provisional.

        The host must retain its lease and publish a separately verified final
        result after worker teardown. This exchange does not prove lock
        ownership or prevent broker death immediately after the response.
        """
        if self.broker_heartbeat is None or not 0 < timeout <= 5.0:
            raise RuntimeError("terminal challenge requires diagnostic heartbeat and bounded timeout")
        self.check()
        generation = self.broker_heartbeat.generation
        challenge = secrets.token_hex(32)
        request = {"schema": "clamav-ram-terminal-challenge-v1",
                   "nonce": self.request["nonce"], "challenge": challenge,
                   "broker_pid": generation[0], "broker_start_ticks": generation[1]}
        directory = Path(evidence)
        path = directory / "broker-terminal-challenge.json"
        pending = directory / "broker-terminal-challenge.pending"
        if os.path.lexists(path):
            raise RuntimeError("broker terminal challenge already exists")
        with pending.open("x") as out:
            out.write(canonical(request) + "\n")
            out.flush()
            os.fsync(out.fileno())
        os.rename(pending, path)
        deadline = time.monotonic() + timeout
        while True:
            check()
            self.check()
            if time.monotonic() >= deadline:
                raise RuntimeError("broker terminal challenge deadline expired")
            try:
                raw, info = read_bounded(self.control / "broker-terminal-response.json", 1024)
            except FileNotFoundError:
                time.sleep(.02)
                continue
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                    stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1):
                raise RuntimeError("broker terminal response is not protected")
            try:
                response = json.loads(raw, object_pairs_hook=unique_object)
            except (ValueError, UnicodeError) as error:
                raise RuntimeError("invalid broker terminal response") from error
            if response != {**request, "response": "broker-observed"}:
                raise RuntimeError("broker terminal response does not match challenge")
            self.check()
            return {"challenge": challenge, "broker_pid": generation[0],
                    "broker_start_ticks": generation[1],
                    "response_sha256": hashlib.sha256(raw).hexdigest(),
                    "scope": "provisional broker response; not lock or post-exit cleanup proof"}

    def check_member(self, pid, start_ticks):
        self.check()
        root = Path("/proc") / str(pid)
        before = root.joinpath("stat").read_text()
        observed_ticks = int(before.rsplit(")", 1)[1].split()[19])
        if observed_ticks != start_ticks or root.joinpath("cgroup").read_text() != "0::/\n":
            raise RuntimeError("scanner generation or allocation domain mismatch")
        for key, name in (("cgroup_namespace", "cgroup"), ("pid_namespace", "pid"), ("user_namespace", "user")):
            if identity(root / "ns" / name) != self.before[key]:
                raise RuntimeError("scanner allocation namespace mismatch")
        after = root.joinpath("stat").read_text()
        if int(after.rsplit(")", 1)[1].split()[19]) != start_ticks:
            raise RuntimeError("scanner generation changed during domain observation")
        return {"pid": pid, "start_ticks": start_ticks,
                "cgroup_identity": self.before["cgroup"]["identity"],
                "observed_time_ns": time.time_ns()}

    def open_native(self):
        # Caller defers asynchronous producer cancellation until this slot is published.
        if self.native_fd is not None:
            raise RuntimeError("allocation native descriptor already open")
        self.check()
        self.native_fd = os.open(self.control / "native.bin", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        data = os.pread(self.native_fd, 321, 0)
        info = os.fstat(self.native_fd)
        if (len(data) != 320 or info.st_size != 320 or info.st_uid != 0 or
                not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1):
            raise RuntimeError("invalid native allocation metadata")
        stamp = struct.unpack_from("<Q", data, 8 + 17 * 8)[0]
        if not 0 < stamp <= self.receipt["admission_time_ns"]:
            raise RuntimeError("native allocation metadata postdates producer admission")
        ack, raw, _ = self.read_ack()
        expected = make_native_record(ack, stamp, hashlib.sha256(raw).hexdigest())
        if data != expected:
            raise RuntimeError("native allocation record differs from approved host request")
        self.receipt["native_domain_required"] = True
        self.receipt["native_record"] = {
            "domain_required": 1, "domain_checked": 1,
            "domain_record_device": info.st_dev, "domain_record_inode": info.st_ino,
            "domain_record_sha256": hashlib.sha256(data).hexdigest(),
            "domain_nonce": self.request["nonce"], "domain_ack_sha256": self.ack_sha256,
            "domain_container_id": ack["host"]["container_id"],
            "domain_cgroup_device": self.before["cgroup"]["identity"][0],
            "domain_cgroup_inode": self.before["cgroup"]["identity"][1],
            "domain_memory_cap": self.memory_cap,
            "domain_producer_start_ticks": self.before["start_ticks"],
            "domain_admission_time_ns": stamp,
        }
        self.check()
        return self.native_fd

    def native_options(self):
        if self.native_fd is None or "native_record" not in self.receipt:
            raise RuntimeError("native allocation record not prepared")
        return [f"--ram-allocation-domain-fd={self.native_fd}",
                "--ram-allocation-domain-sha256=" + self.receipt["native_record"]["domain_record_sha256"],
                "--ram-allocation-domain-nonce=" + self.request["nonce"]]

    def close_native(self):
        fd, self.native_fd = self.native_fd, None
        if fd is not None:
            os.close(fd)

def make_native_record(ack, stamp, ack_sha256):
    """Versioned 320-byte LE record: header, 18 u64, four digests, boot UUID, zero padding."""
    validate_ack(ack, ack["request"])
    request, host = ack["request"], ack["host"]
    p = request["producer"]
    values = [p["pid"], p["start_ticks"], p["uid"], p["gid"],
              *p["cgroup"]["identity"], *p["user_namespace"], *p["cgroup_namespace"], *p["pid_namespace"],
              int(p["controls"]["memory.max"]), int(p["controls"]["memory.swap.max"]),
              host["input_shmem_bytes"], request["source"]["bytes"], host["init_host_pid"], stamp]
    if len(values) != 18 or any(type(v) is not int or not 0 <= v < 1 << 64 for v in values):
        raise RuntimeError("native allocation scalar encoding refused")
    fields = [request["nonce"], request["source"]["sha256"], ack_sha256, host["container_id"]]
    if any(not isinstance(v, str) or len(v) != 64 or any(c not in "0123456789abcdef" for c in v) for v in fields):
        raise RuntimeError("native allocation digest encoding refused")
    data = (b"CLARMD01" + struct.pack("<18Q", *values) + b"".join(bytes.fromhex(v) for v in fields) +
            uuid.UUID(p["boot_id"]).bytes + bytes(24))
    if len(data) != 320:
        raise RuntimeError("native allocation record length mismatch")
    return data
