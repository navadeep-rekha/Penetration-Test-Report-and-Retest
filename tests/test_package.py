import json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import review,import_findings
# Synthetic QA fixtures, not findings or evidence from the student's lab.
def fixtures(root):
    e=root/"evidence";e.mkdir()
    for n in ("finding","before","after","smoke"): (e/(n+".txt")).write_text("QA fixture only")
    f=dict(id="F-1",title="QA fixture",card="HDR-1",owasp="A05",route="fixture",likelihood=2,likelihood_reason="fixture",impact=3,impact_reason="fixture",business_impact="fixture",root_cause="fixture",remediation="fixture",evidence="evidence/finding.txt",proof_test="fixture")
    r=dict(id="F-1",status="Fixed",change="fixture",commit="abcdef123",before_version="fixture-a",after_version="fixture-b",proof_test="fixture",before_result="Fail",after_result="Pass",before_evidence="evidence/before.txt",after_evidence="evidence/after.txt",smoke_result="Pass",smoke_evidence="evidence/smoke.txt",siblings="Checked",residual_risk="fixture",next_action="fixture",owner="fixture",time="fixture")
    return f,r
def write(root,f,r):
    (root/"evidence/findings.json").write_text(json.dumps([f]));(root/"evidence/retests.json").write_text(json.dumps([r]))
class QA(unittest.TestCase):
    def test_risk_boundaries(self):
        for l,i,w in [(5,5,"Critical"),(3,4,"High"),(2,3,"Medium"),(1,5,"Low")]: self.assertEqual(review.severity(l,i)[1],w)
    def test_invalid_rating(self):
        for v in (0,6,True,"2"):
            with self.assertRaises(ValueError): review.severity(v,2)
    def test_missing_files(self):
        with tempfile.TemporaryDirectory() as d: self.assertTrue(review.review(Path(d))[0])
    def test_valid_fixture_generates(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);f,r=fixtures(root);write(root,f,r);issues,fs,rs=review.review(root,False);self.assertEqual(issues,[]);review.generate(root,fs,rs);self.assertIn("Medium (6)",(root/"remediation-retest-appendix.md").read_text())
    def test_false_fixed_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);f,r=fixtures(root);r["after_result"]="Fail";write(root,f,r);self.assertTrue(any("Cannot mark Fixed" in x for x in review.review(root,False)[0]))
    def test_smoke_failure(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);f,r=fixtures(root);r["smoke_result"]="Fail";write(root,f,r);self.assertTrue(any("smoke" in x for x in review.review(root,False)[0]))
    def test_mismatched_proof(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);f,r=fixtures(root);r["proof_test"]="other";write(root,f,r);self.assertTrue(any("Different proof" in x for x in review.review(root,False)[0]))
    def test_duplicate_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);f,r=fixtures(root);r["after_evidence"]=r["before_evidence"];write(root,f,r);self.assertTrue(any("Separate" in x for x in review.review(root,False)[0]))
    def test_unresolved_honest(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);f,r=fixtures(root);r.update(status="Unresolved",commit="",after_version="",after_result="Not run",smoke_result="Not run",after_evidence="",smoke_evidence="");write(root,f,r);self.assertEqual(review.review(root,False)[0],[])
    def test_import_blank_refused(self):
        with self.assertRaises(ValueError): import_findings.convert([{"id":""}])
    def test_import_resets_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            f,r=fixtures(Path(d));self.assertEqual(import_findings.convert([f])[0]["evidence"],"")
    def test_external_evidence_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);f,r=fixtures(root);(root/"outside.txt").write_text("fixture");self.assertFalse(review.evidence("outside.txt",root))
if __name__=="__main__": unittest.main()
