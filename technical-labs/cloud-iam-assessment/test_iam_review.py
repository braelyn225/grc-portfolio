import json
import unittest
from pathlib import Path
from iam_review import review

def sample():
    return json.loads(Path(__file__).with_name("sample_iam.json").read_text())

class IAMReviewTests(unittest.TestCase):
    def test_sample(self):
        r = review(sample())
        self.assertEqual(r["users"],3)
        self.assertEqual(r["counts"],{"PASS":3,"FINDING":2,"REVIEW":1,"UNKNOWN":0,"NOT_APPLICABLE":2,"NO_PATTERN":2})
    def test_missing_mfa_is_unknown(self):
        d = sample(); d["root"]["mfa_enabled"] = None
        self.assertEqual(review(d)["results"][0]["status"], "UNKNOWN")
    def test_future_key_and_duplicate(self):
        d=sample(); d["users"][1]["keys"][0]["created"]="2027-01-01"
        with self.assertRaisesRegex(ValueError,"after assessment"):
            review(d)
        d=sample(); d["users"].append(d["users"][0])
        with self.assertRaisesRegex(ValueError,"Duplicate"):
            review(d)
    def test_wildcard_review_with_conditions_not_definitive(self):
        d=sample()
        d["users"][1]["policies"][0]["Statement"][0]["Condition"]={"Bool":{"aws:MultiFactorAuthPresent":"true"}}
        rows=review(d)["results"]
        row=next(x for x in rows if x["check"]=="Policy: BroadAdminExample")
        self.assertEqual(row["status"],"REVIEW")
        self.assertIn("effective permissions",row["detail"])

if __name__=="__main__":
    unittest.main()
