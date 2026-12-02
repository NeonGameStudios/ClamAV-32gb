#!/usr/bin/env python3
"""Focused protocol tests for the R38 host-controller pre-stage gate."""

import hashlib
import json
import socket
import sys
import threading
import time
import unittest
from types import SimpleNamespace

from largefile_ram_host_controller_gate import (CONTINUE_SCHEMA, MAX_PACKET_BYTES,
    READY_SCHEMA, STAGE_BOUNDARY, HostControllerGate)


@unittest.skipUnless(sys.platform == "linux" and hasattr(socket, "SOCK_SEQPACKET"),
                     "R38 host-controller gate requires Linux SOCK_SEQPACKET")
class HostControllerGateTests(unittest.TestCase):
    nonce = "a" * 64
    run_id = "b" * 32

    def exchange(self, mutate=None, *, extra=False, malformed=None, timeout=2):
        coordinator, controller = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        gate = HostControllerGate(coordinator.detach(), self.nonce, self.run_id, timeout)
        worker = SimpleNamespace(poll=lambda: None)
        capture = SimpleNamespace(pump=lambda delay: None)
        failures = []

        def serve():
            try:
                request = controller.recv(MAX_PACKET_BYTES + 1)
                decoded = json.loads(request)
                self.assertEqual(decoded["schema"], READY_SCHEMA)
                self.assertEqual(decoded["stage_boundary"], STAGE_BOUNDARY)
                response = {"schema": CONTINUE_SCHEMA, "run_id": self.run_id,
                            "nonce": self.nonce,
                            "request_sha256": hashlib.sha256(request).hexdigest(),
                            "decision": "continue"}
                if mutate is not None:
                    mutate(response)
                raw = (malformed if malformed is not None else
                       json.dumps(response, sort_keys=True, separators=(",", ":")).encode())
                controller.send(raw)
                if extra:
                    controller.send(raw)
                controller.shutdown(socket.SHUT_WR)
            except BaseException as error:
                failures.append(error)

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            return gate.wait_for_permit({"scanner_pid": 123, "bytes": 9},
                check=lambda: None, process=worker, capture=capture)
        finally:
            gate.close()
            controller.close()
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            if failures:
                raise failures[0]

    def test_exact_single_permit_bound_to_request_is_accepted(self):
        receipt = self.exchange()
        self.assertEqual(receipt["status"], "permitted")
        self.assertEqual(receipt["run_id"], self.run_id)
        self.assertTrue(receipt["controller_closed_after_single_response"])

    def test_wrong_permit_identity_or_decision_is_refused(self):
        mutations = (
            lambda value: value.update(nonce="c" * 64),
            lambda value: value.update(run_id="d" * 32),
            lambda value: value.update(request_sha256="e" * 64),
            lambda value: value.update(decision="deny"),
            lambda value: value.update(schema="unknown"),
            lambda value: value.update(unexpected=True),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate), self.assertRaises(RuntimeError):
                self.exchange(mutate)

    def test_duplicate_or_extra_response_is_refused(self):
        duplicate_key = (b'{"schema":"clamav-ram-host-gate-continue-v1",'
                         b'"schema":"clamav-ram-host-gate-continue-v1"}')
        with self.assertRaisesRegex(RuntimeError, "duplicate host-controller"):
            self.exchange(malformed=duplicate_key)
        with self.assertRaisesRegex(RuntimeError, "more than one"):
            self.exchange(extra=True)

    def test_oversized_and_closed_controller_responses_fail_closed(self):
        with self.assertRaisesRegex(RuntimeError, "oversized"):
            self.exchange(malformed=b"x" * (MAX_PACKET_BYTES + 1))

        coordinator, controller = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        gate = HostControllerGate(coordinator.detach(), self.nonce, self.run_id, 1)
        thread = threading.Thread(target=lambda: (controller.recv(MAX_PACKET_BYTES + 1),
                                                   controller.shutdown(socket.SHUT_WR)))
        thread.start()
        try:
            with self.assertRaisesRegex(RuntimeError, "empty"):
                gate.wait_for_permit({}, check=lambda: None,
                    process=SimpleNamespace(poll=lambda: None),
                    capture=SimpleNamespace(pump=lambda delay: None))
        finally:
            gate.close()
            controller.close()
            thread.join(timeout=2)

    def test_timeout_and_failed_check_prevent_permit(self):
        coordinator, controller = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        gate = HostControllerGate(coordinator.detach(), self.nonce, self.run_id, 1)
        try:
            with self.assertRaisesRegex(RuntimeError, "deadline"):
                gate.wait_for_permit({}, check=lambda: None,
                    process=SimpleNamespace(poll=lambda: None),
                    capture=SimpleNamespace(pump=lambda delay: None))
        finally:
            gate.close()
            controller.close()

        coordinator, controller = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        gate = HostControllerGate(coordinator.detach(), self.nonce, self.run_id, 1)
        try:
            with self.assertRaisesRegex(RuntimeError, "resource boundary"):
                gate.wait_for_permit({}, check=lambda: (_ for _ in ()).throw(
                    RuntimeError("resource boundary")),
                    process=SimpleNamespace(poll=lambda: None),
                    capture=SimpleNamespace(pump=lambda delay: None))
        finally:
            gate.close()
            controller.close()


if __name__ == "__main__":
    unittest.main()
