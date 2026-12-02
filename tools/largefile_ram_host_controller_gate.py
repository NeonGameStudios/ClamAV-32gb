"""One-shot, fail-closed host-controller permit before R38 payload staging.

The inherited SOCK_SEQPACKET capability is owned by the coordinator and is
closed before staging. The external host controller must independently inspect
the live run and reply to the request digest. This protocol does not replace
the controller's continuous watchdog or make its observations continuous.
"""

import hashlib
import json
import os
import re
import select
import socket
import stat
import time


READY_SCHEMA = "clamav-ram-host-gate-ready-v1"
CONTINUE_SCHEMA = "clamav-ram-host-gate-continue-v1"
STAGE_BOUNDARY = "after-engine-ready-and-budget-admitted-before-payload-stage"
MAX_PACKET_BYTES = 8192
DEFAULT_TIMEOUT_SECONDS = 5
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RuntimeError("duplicate host-controller gate field")
        result[key] = value
    return result


class HostControllerGate:
    """Consume one inherited controller socket and require one exact permit."""

    def __init__(self, fd, nonce, run_id, timeout_seconds=DEFAULT_TIMEOUT_SECONDS):
        if (type(fd) is not int or fd <= 2 or not isinstance(nonce, str) or
                _HEX64.fullmatch(nonce) is None or not isinstance(run_id, str) or
                _RUN_ID.fullmatch(run_id) is None or type(timeout_seconds) is not int or
                not 1 <= timeout_seconds <= 10):
            raise RuntimeError("invalid host-controller gate capability or identity")
        try:
            info = os.fstat(fd)
            if not stat.S_ISSOCK(info.st_mode):
                raise RuntimeError("host-controller gate descriptor is not a socket")
            self.sock = socket.socket(fileno=fd)
            if (self.sock.family != socket.AF_UNIX or
                    self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET):
                raise RuntimeError("host-controller gate must be an AF_UNIX SOCK_SEQPACKET socket")
            self.sock.getpeername()
            os.set_inheritable(fd, False)
            self.sock.setblocking(False)
        except BaseException:
            # A socket object takes ownership of fd. If setup failed after
            # wrapping, close that exact capability and never retry its number.
            sock = getattr(self, "sock", None)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            raise
        self.nonce = nonce
        self.run_id = run_id
        self.timeout_seconds = timeout_seconds
        self.used = False

    def _check_live(self, check, process, capture):
        check()
        if process.poll() is not None:
            raise RuntimeError("scanner exited while awaiting host-controller permit")
        capture.pump(0.05)

    def _receive(self, deadline, check, process, capture):
        while True:
            self._check_live(check, process, capture)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("host-controller permit deadline expired")
            readable, _, _ = select.select([self.sock], [], [], min(0.05, remaining))
            if not readable:
                continue
            packet, ancillary, flags, _ = self.sock.recvmsg(MAX_PACKET_BYTES + 1)
            if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise RuntimeError("host-controller gate packet refused: ancillary data or truncation")
            return packet

    def wait_for_permit(self, payload, *, check, process, capture):
        if self.used:
            raise RuntimeError("host-controller gate is one-shot")
        self.used = True
        if not isinstance(payload, dict):
            raise RuntimeError("host-controller gate payload must be an object")
        request = {"schema": READY_SCHEMA, "run_id": self.run_id,
                   "nonce": self.nonce, "stage_boundary": STAGE_BOUNDARY,
                   "payload": payload}
        raw = canonical_bytes(request)
        if len(raw) > MAX_PACKET_BYTES:
            raise RuntimeError("host-controller gate request exceeds packet bound")
        digest = hashlib.sha256(raw).hexdigest()
        deadline = time.monotonic() + self.timeout_seconds
        self._check_live(check, process, capture)
        try:
            sent = self.sock.send(raw)
        except BlockingIOError as error:
            raise RuntimeError("host-controller gate request could not be sent atomically") from error
        if sent != len(raw):
            raise RuntimeError("short host-controller gate request")
        self.sock.shutdown(socket.SHUT_WR)

        packet = self._receive(deadline, check, process, capture)
        if not packet or len(packet) > MAX_PACKET_BYTES:
            raise RuntimeError("host-controller gate response is empty or oversized")
        try:
            response = json.loads(packet.decode("ascii"), object_pairs_hook=unique_object,
                                  parse_constant=lambda _: (_ for _ in ()).throw(
                                      RuntimeError("non-finite host-controller value")))
        except (UnicodeError, ValueError, json.JSONDecodeError) as error:
            raise RuntimeError("invalid host-controller gate response") from error
        expected_fields = {"schema", "run_id", "nonce", "request_sha256", "decision"}
        if (not isinstance(response, dict) or set(response) != expected_fields or
                response["schema"] != CONTINUE_SCHEMA or response["run_id"] != self.run_id or
                response["nonce"] != self.nonce or response["request_sha256"] != digest or
                response["decision"] != "continue"):
            raise RuntimeError("host-controller permit identity or decision refused")

        # The controller must send exactly one record and close its write side.
        # Requiring EOF rejects queued duplicate/ambiguous decisions before the
        # caller performs its final local recheck and enters staging.
        while True:
            trailer = self._receive(deadline, check, process, capture)
            if trailer == b"":
                break
            raise RuntimeError("host-controller sent more than one gate response")
        return {"status": "permitted", "schema": response["schema"],
                "run_id": self.run_id, "request_sha256": digest,
                "request_bytes": len(raw), "response_bytes": len(packet),
                "stage_boundary": STAGE_BOUNDARY,
                "accepted_monotonic_ns": time.monotonic_ns(),
                "controller_closed_after_single_response": True}

    def close(self):
        sock, self.sock = self.sock, None
        if sock is not None:
            sock.close()
