import json
import unittest
from pathlib import Path
from audit import assess_inventory

class AuditTests(unittest.TestCase):
    def test_sample(self):
        sample = json.loads(Path(__file__).with_name("sample_hosts.json").read_text())
        r = assess_inventory(sample)
        self.assertEqual(r["hosts"], 3)
        self.assertEqual(r["checks"], 21)
        self.assertEqual(r["counts"], {"PASS": 12, "FAIL": 6, "UNKNOWN": 3})
        self.assertEqual(r["pass_rate_known_pct"], 66.7)
    def test_missing_evidence(self):
        r = assess_inventory({"hosts":[{"host_id":"unknown"}]})
        self.assertEqual(r["counts"]["UNKNOWN"],7)
        self.assertIsNone(r["pass_rate_known_pct"])
    def test_invalid_type_and_duplicate(self):
        for invalid in ({"hosts":[{"host_id":"x","firewall_enabled":"yes"}]},
                        {"hosts":[{"host_id":"x"},{"host_id":"x"}]},
                        {"hosts":[{"host_id":"x","patch_age_days":-1}]}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                assess_inventory(invalid)
    def test_boundary(self):
        r=assess_inventory({"hosts":[{"host_id":"x","patch_age_days":30,"backup_age_days":7}]})
        self.assertEqual(r["counts"]["PASS"],2)

if __name__ == "__main__":
    unittest.main()
