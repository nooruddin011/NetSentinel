import importlib.util
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path


AGENT_PATH = Path(__file__).resolve().parents[2] / "lab" / "mitigation_agent.py"
SPEC = importlib.util.spec_from_file_location("lab_mitigation_agent", AGENT_PATH)
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


class LabMitigationPolicyTests(unittest.TestCase):
    def test_only_the_explicit_test_container_is_eligible(self):
        self.assertEqual(agent.eligible_ip("172.18.254.10"), "172.18.254.10")
        for ip in ("172.18.0.1", "172.18.0.2", "172.18.254.1", "172.18.254.11", "100.64.0.1", "127.0.0.1"):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                agent.eligible_ip(ip)

    def test_noncanonical_and_non_ipv4_values_are_rejected(self):
        for ip in ("172.018.254.10", " 172.18.254.10", "172.18.254.10 ", "::ffff:172.18.254.10", "example.test"):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                agent.canonical_ipv4(ip)

    def test_expired_and_unapproved_persisted_addresses_are_dropped(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "blocks.json"
            path.write_text('{"172.18.254.10": 1, "172.18.0.1": 9999999999}', encoding="utf-8")
            old = agent.STATE
            try:
                agent.STATE = path
                self.assertEqual(agent._read(), {})
            finally:
                agent.STATE = old

    def test_rule_rendering_contains_only_validated_deny_directives(self):
        self.assertEqual(agent._render({"172.18.254.10": time.time() + 60}), "deny 172.18.254.10;\n")
        with self.assertRaises(ValueError):
            agent._render({"172.18.0.1": time.time() + 60})

    def test_apply_validates_nginx_then_reloads_only_target_process(self):
        with tempfile.TemporaryDirectory() as temp:
            old_state, old_rules = agent.STATE, agent.RULES
            agent.STATE = Path(temp) / "blocks.json"
            agent.RULES = Path(temp) / "blocks.conf"
            try:
                with patch.object(agent.subprocess, "run") as run, patch.object(agent.os, "kill") as kill:
                    agent._apply({"172.18.254.10": time.time() + 60})
                run.assert_called_once()
                self.assertEqual(run.call_args.args[0], ["nginx", "-t"])
                kill.assert_called_once_with(1, agent.NGINX_RELOAD_SIGNAL)
                self.assertEqual(agent.RULES.read_text(encoding="utf-8"), "deny 172.18.254.10;\n")
            finally:
                agent.STATE, agent.RULES = old_state, old_rules

    def test_failed_nginx_validation_restores_previous_files(self):
        with tempfile.TemporaryDirectory() as temp:
            old_state, old_rules = agent.STATE, agent.RULES
            agent.STATE = Path(temp) / "blocks.json"
            agent.RULES = Path(temp) / "blocks.conf"
            agent.STATE.write_text("{}", encoding="utf-8")
            agent.RULES.write_text("# original\n", encoding="utf-8")
            try:
                with patch.object(agent.subprocess, "run", side_effect=RuntimeError("nginx test failed")), patch.object(agent.os, "kill") as kill:
                    with self.assertRaises(RuntimeError):
                        agent._apply({"172.18.254.10": time.time() + 60})
                kill.assert_not_called()
                self.assertEqual(agent.STATE.read_text(encoding="utf-8"), "{}")
                self.assertEqual(agent.RULES.read_text(encoding="utf-8"), "# original\n")
            finally:
                agent.STATE, agent.RULES = old_state, old_rules


if __name__ == "__main__":
    unittest.main()
