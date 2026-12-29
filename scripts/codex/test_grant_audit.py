import json
import unittest
from unittest.mock import patch
import subprocess

from grant_audit import collect, summarize, ssh_node


class GrantAuditTest(unittest.TestCase):
    def test_compares_only_challenge_proofs_and_never_returns_them(self):
        token = "a" * 64
        observations = [
            {"node": "a", "alias": "desktop", "scope": "desktop", "proof": token, "reason": None},
            {"node": "b", "alias": "slot", "scope": "headless", "proof": token, "reason": None},
            {"node": "b", "alias": "other", "scope": "headless", "proof": "b" * 64, "reason": None},
            {"node": "c", "alias": "unknown", "scope": "headless", "proof": None, "reason": "changed_during_audit"},
        ]
        result = summarize(observations, [])
        self.assertEqual(result["sampled_grants"], 3)
        self.assertEqual(len(result["overlaps"]), 1)
        self.assertFalse(result["complete_for_observed_slots"])
        self.assertNotIn(token, json.dumps(result))

    def test_invalid_response_is_not_treated_as_unique_and_no_raw_error(self):
        with patch("grant_audit.subprocess.run", return_value=subprocess.CompletedProcess(
            ["fixture"], 1, b"fake-secret-failure", b"fake-secret-error"
        )):
            rows, error = collect("a", ["fixture"], b"synthetic")
        self.assertEqual(rows, [])
        self.assertNotIn("fake-secret", error)
        with patch("grant_audit.subprocess.run", return_value=subprocess.CompletedProcess(
            ["fixture"], 0, json.dumps({"ok": True, "command": "accounts", "data": {"slots": [
                {"alias": "one", "scope": "headless", "proof": "invalid"}
            ]}}).encode(), b""
        )):
            rows, error = collect("a", ["fixture"], b"synthetic")
        self.assertEqual(rows, [])
        self.assertIsNotNone(error)

    def test_malformed_reason_does_not_abort_other_nodes(self):
        envelope = {"ok": True, "command": "accounts", "data": {"slots": [{
            "alias": "one", "scope": "headless", "reason": {"unexpected": "shape"}
        }]}}
        with patch("grant_audit.subprocess.run", return_value=subprocess.CompletedProcess(
            ["fixture"], 0, json.dumps(envelope).encode(), b""
        )):
            rows, error = collect("bad", ["fixture"], b"synthetic")
        self.assertEqual(rows, [])
        self.assertIsNotNone(error)
        result = summarize([{"node": "good", "alias": "slot", "scope": "headless", "proof": "a" * 64, "reason": None}], [{"node": "bad", "reason": error}])
        self.assertEqual(result["sampled_grants"], 1)
        self.assertFalse(result["complete_for_observed_slots"])

    def test_accepts_private_pipe_response_and_rejects_ssh_option_injection(self):
        envelope = {"ok": True, "command": "accounts", "data": {"slots": [{
            "alias": "one", "scope": "headless", "proof": "a" * 64
        }]}}
        with patch("grant_audit.subprocess.run", return_value=subprocess.CompletedProcess(
            ["fixture"], 0, json.dumps(envelope).encode(), b""
        )) as run:
            rows, error = collect("a", ["fixture"], b"synthetic")
            self.assertEqual(run.call_args.kwargs["input"], b"synthetic")
        self.assertIsNone(error)
        self.assertEqual(rows[0]["alias"], "one")
        self.assertEqual(ssh_node("office=trusted-office"), ("office", "trusted-office"))
        with self.assertRaises(Exception):
            ssh_node("node=-oProxyCommand")


if __name__ == "__main__":
    unittest.main()
