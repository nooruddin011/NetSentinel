import unittest
from types import SimpleNamespace

from app.services.lab_mitigation import enforcement_readiness


def settings(**overrides):
    values = dict(mitigation_mode="lab", mitigation_duration_seconds=300,
                  bootstrap_source_name="Lab web server (DVWA)",
                  mitigation_allowed_test_ips=["172.18.254.10"],
                  mitigation_protected_ips=["172.18.0.1", "172.18.254.1"])
    values.update(overrides)
    return SimpleNamespace(**values)


def alert(ip="172.18.254.10", **overrides):
    values = dict(origin="connector", source_kind="web_access_log", source_name="Lab web server (DVWA)",
                  source_id=7, src_ip=ip,
                  event=dict(origin="connector", source_id=7, src_ip=ip))
    values.update(overrides)
    return values


class LabEnforcementReadinessTests(unittest.TestCase):
    def test_allows_only_same_ip_from_verified_live_lab_source(self):
        result = enforcement_readiness(alert(), settings())
        self.assertTrue(result["eligible"])
        self.assertEqual(result["target"], "Docker lab Nginx (DVWA)")

    def test_simulation_mode_explains_enforcement_is_disabled(self):
        result = enforcement_readiness(alert(), settings(mitigation_mode="simulation"))
        self.assertFalse(result["eligible"])
        self.assertIn("disabled", result["reason"])

    def test_rejects_demo_upload_wrong_source_and_mismatched_observation(self):
        for value in (
            alert(origin="stream"),
            alert(source_kind="flow"),
            alert(source_name="Other source"),
            alert(event=dict(origin="connector", source_id=8, src_ip="172.18.254.10")),
            alert(event=dict(origin="connector", source_id=7, src_ip="172.18.254.11")),
        ):
            with self.subTest(value=value):
                self.assertFalse(enforcement_readiness(value, settings())["eligible"])

    def test_protects_gateway_and_rejects_pseudonymized_or_unapproved_ip(self):
        for ip, reason in (
            ("172.18.0.1", "protected"),
            ("100.64.0.20", "pseudonymized"),
            ("172.18.0.2", "test-container"),
            ("2001:db8::1", "IPv4"),
        ):
            with self.subTest(ip=ip):
                result = enforcement_readiness(alert(ip), settings())
                self.assertFalse(result["eligible"])
                self.assertIn(reason, result["reason"])


if __name__ == "__main__":
    unittest.main()
