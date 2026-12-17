import re
import unittest
from typing import Any

from helpers import EXAMPLES, base_model

from threatsketch.engine import analyse, check_rule
from threatsketch.model import load_model, model_from_dict
from threatsketch.rules import RULES, RULES_BY_ID, SEVERITIES, STRIDE, escalate


def rule_ids(raw: Any) -> list[str]:
    return sorted({t.rule.id for t in analyse(model_from_dict(raw)).threats})


class RuleSetTests(unittest.TestCase):
    def test_rules_are_well_formed(self) -> None:
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertEqual(check_rule(rule), [])
                self.assertRegex(rule.id, r"^TS-[STRIDE]-\d{3}$")
                self.assertEqual(rule.id[3], rule.category[0])
                self.assertTrue(rule.mitigations)
                for technique in rule.attack:
                    self.assertRegex(technique, r"^T\d{4}(\.\d{3})?$")

    def test_rule_ids_unique_and_every_category_covered(self) -> None:
        self.assertEqual(len(RULES), len(RULES_BY_ID))
        self.assertGreaterEqual(len(RULES), 20)
        self.assertEqual({r.category for r in RULES}, set(STRIDE))

    def test_escalate_caps_at_critical(self) -> None:
        self.assertEqual(escalate("low"), "medium")
        self.assertEqual(escalate("critical"), "critical")


class EngineTests(unittest.TestCase):
    def test_well_controlled_model_is_clean(self) -> None:
        self.assertEqual(rule_ids(base_model()), [])

    def test_unencrypted_boundary_crossing(self) -> None:
        raw = base_model()
        raw["flows"][0]["encrypted"] = False
        self.assertEqual(rule_ids(raw), ["TS-I-001"])

    def test_unencrypted_sensitive_flow_inside_boundary(self) -> None:
        raw = base_model()
        raw["flows"][1]["encrypted"] = False
        self.assertEqual(rule_ids(raw), ["TS-T-001"])

    def test_restricted_data_escalates_severity(self) -> None:
        raw = base_model()
        raw["flows"][0].update(encrypted=False, data="restricted")
        severities = {t.rule.id: t.severity for t in analyse(model_from_dict(raw)).threats}
        self.assertEqual(severities["TS-I-001"], "critical")
        self.assertEqual(severities["TS-T-001"], "high")

    def test_unauthenticated_database_access(self) -> None:
        raw = base_model()
        raw["flows"][1]["authenticated"] = False
        self.assertEqual(rule_ids(raw), ["TS-S-002"])

    def test_missing_controls_on_public_web_app(self) -> None:
        raw = base_model()
        raw["components"][1]["controls"] = []
        self.assertEqual(
            rule_ids(raw),
            ["TS-D-001", "TS-E-003", "TS-I-004", "TS-R-002", "TS-S-003", "TS-T-002", "TS-T-003"],
        )

    def test_missing_controls_on_database(self) -> None:
        raw = base_model()
        raw["components"][2]["controls"] = []
        self.assertEqual(rule_ids(raw), ["TS-D-002", "TS-I-002", "TS-R-001"])

    def test_direct_data_store_access_from_untrusted_zone(self) -> None:
        raw = base_model()
        raw["flows"].append(
            {"from": "user", "to": "db", "protocol": "TLS", "authenticated": True, "encrypted": True}
        )
        self.assertEqual(rule_ids(raw), ["TS-E-001"])

    def test_admin_protocol_across_boundary_is_case_insensitive(self) -> None:
        raw = base_model()
        raw["flows"].append(
            {"from": "user", "to": "web", "protocol": "SSH", "authenticated": True, "encrypted": True}
        )
        self.assertEqual(rule_ids(raw), ["TS-E-002"])

    def test_device_and_external_service_rules(self) -> None:
        raw = base_model()
        raw["components"] += [{"id": "car", "type": "device"}, {"id": "partner", "type": "external_service"}]
        raw["flows"].append(
            {
                "from": "web",
                "to": "partner",
                "protocol": "HTTPS",
                "data": "confidential",
                "authenticated": True,
                "encrypted": True,
            }
        )
        self.assertEqual(rule_ids(raw), ["TS-D-004", "TS-I-003", "TS-S-004", "TS-T-005"])

    def test_queue_rules(self) -> None:
        raw = base_model()
        raw["components"].append({"id": "q", "type": "queue"})
        raw["flows"].append({"from": "web", "to": "q", "protocol": "AMQP", "encrypted": True})
        self.assertEqual(rule_ids(raw), ["TS-D-003", "TS-T-004"])

    def test_admin_protocol_matches_protocol_words(self) -> None:
        raw = base_model()
        raw["flows"].append(
            {
                "from": "user",
                "to": "web",
                "protocol": "RDP over VPN",
                "authenticated": True,
                "encrypted": True,
            }
        )
        raw["flows"].append(
            {"from": "user", "to": "web", "protocol": "SSH/22", "authenticated": True, "encrypted": True}
        )
        threats = analyse(model_from_dict(raw)).threats
        self.assertEqual([t.rule.id for t in threats], ["TS-E-002", "TS-E-002"])

    def test_protocol_substrings_do_not_match(self) -> None:
        raw = base_model()
        raw["flows"].append(
            {"from": "user", "to": "web", "protocol": "SSHFS-like", "authenticated": True, "encrypted": True}
        )
        self.assertEqual(rule_ids(raw), [])

    def test_stale_accepted_risks(self) -> None:
        raw = base_model()
        raw["accepted_risks"] = [{"rule": "TS-D-001", "target": "web", "reason": "CDN rate limits"}]
        analysis = analyse(model_from_dict(raw))  # web already has rate_limiting
        self.assertEqual([(a.rule, a.target) for a in analysis.stale_accepted_risks], [("TS-D-001", "web")])
        shop = analyse(load_model(EXAMPLES / "ecommerce-aws.yaml"))
        self.assertEqual(shop.stale_accepted_risks, [])

    def test_ncsc_categories_use_published_wording(self) -> None:
        published = {
            "Establish the context",
            "Making compromise difficult",
            "Making disruption difficult",
            "Making compromise detection easier",
            "Reducing the impact of compromise",
        }
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertIn(rule.ncsc, published)

    def test_threats_sorted_and_numbered(self) -> None:
        analysis = analyse(load_model(EXAMPLES / "ecommerce-aws.yaml"))
        ids = [t.id for t in analysis.threats]
        self.assertEqual(ids, [f"T-{i:03d}" for i in range(1, len(ids) + 1)])
        ranks = [SEVERITIES.index(t.severity) for t in analysis.open_threats]
        self.assertEqual(ranks, sorted(ranks, reverse=True))
        # Accepted risks are listed after all open threats.
        flags = [t.accepted for t in analysis.threats]
        self.assertEqual(flags, sorted(flags))

    def test_accepted_risks_are_separated(self) -> None:
        analysis = analyse(load_model(EXAMPLES / "ecommerce-aws.yaml"))
        accepted = {(t.rule.id, t.target) for t in analysis.accepted_threats}
        self.assertEqual(accepted, {("TS-D-004", "email"), ("TS-S-002", "shopper->product_images")})
        self.assertNotIn(("TS-D-004", "email"), {(t.rule.id, t.target) for t in analysis.open_threats})

    def test_counts_and_threshold(self) -> None:
        raw = base_model()
        raw["flows"][0]["encrypted"] = False
        analysis = analyse(model_from_dict(raw))
        self.assertEqual(analysis.counts()["Information Disclosure"]["high"], 1)
        self.assertEqual(len(analysis.at_or_above("high")), 1)
        self.assertEqual(analysis.at_or_above("critical"), [])

    def test_descriptions_are_fully_rendered(self) -> None:
        for path in EXAMPLES.glob("*.yaml"):
            for threat in analyse(load_model(path)).threats:
                self.assertIsNone(re.search(r"\{\w+\}", threat.description), threat.description)


if __name__ == "__main__":
    unittest.main()
