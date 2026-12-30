# Execution guide
## 1. Establish the baseline
Finish Task 04 first. Use the real finding IDs, evidence, source version and proof tests. Copy sanitized Task 04 evidence into this project's evidence/before/ folder; keep raw data and full scope privately. Verify Task 02 isolation again, sign SCOPE.md, and obtain current authorization. Capture the baseline image ID/source commit and tool versions. Take a disposable snapshot; do not edit the only copy. Stop the original target before switching to the remediated copy.

For Juice Shop, use the existing managed local lab and the version-matched source. If modifying its code, build the revised image locally in the dedicated offline VM with pre-staged dependencies. Do not overwrite the stock image or reuse its ID. For the stock baseline only, after signing and recording the actual Image ID (sha256 followed by 64 hex digits) in .private/scope.md, run the provided collector as a normal user after sudo -v: `python3 scripts/collect_headers.py --authorized --scope-file .private/scope.md`. The included lab.sh verifies the existing managed stock container; do not bypass its identity checks or assume the stock start command selects a patched image. A remediated build needs separately documented loopback-only launch, isolation, identity and smoke-test verification. Check your signed scope and isolation before each stage. The header collector is for the existing managed container only; for a patched build use separately reviewed fixed local collection and record the actual version and isolation. If you cannot safely build or modify Juice Shop, record fixes as proposed/Unresolved and ask the reviewer whether that satisfies the minimum.

For the EdVyro target, continue the original local notice-board source and proof tests from Task 04. The official pack's native workflow is included in official/REMEDIATION-AND-RETEST.md. Install prerequisites only while the target is stopped and before disconnecting networking. Use local Node test runner with isolated in-memory fictional seed; no public listener. Follow the 10 original smoke tests, not QA fixtures. Do not switch targets silently; if needed reauthorize and repeat Task 03/04 for that target.

## 2. Import actual findings
Create evidence/findings.json from the blank template or:
```bash
python3 scripts/import_findings.py --source /path/to/task04/evidence/findings.json
```
It copies confirmed finding fields as a draft; it never imports proof files or automatically labels any issue fixed. Copy each real sanitized evidence file and proof result into this project; update paths and confirm risk ratings. Complete the remediation plan in the official workbook.

## 3. Fix highest risks
For each confirmed finding: run the same proof test on the baseline, save its meaningful failure; fix root cause in a disposable copy; check siblings; rerun proof and all functional smoke tests. Record the actual baseline and patched versions, actual code commit and test identity. Commit one finding at a time in the authorized source repo (e.g. a message beginning F-01: followed by description). Do not claim commits that do not exist. Store sanitized patch/diff summaries or link view-only source commits with reviewer approval.
If a smoke test fails, correct the regression and rerun the full suite. A timeout, wrong target, or missing dependency is not a vulnerability proof.

## 4. Record retest
Copy evidence/retests-template.json to evidence/retests.json and add a row for every imported finding. Fixed requires actual failing proof before, passing identical test after, green smoke suite and checked siblings. Reduced requires evidence of improvement and remaining risk; Unresolved requires reason, residual risk and next action. Provide actual time/version and paths. Never rate unresolved as zero by default.

## 5. Generate appendix and final report
```bash
python3 scripts/review.py --draft
python3 scripts/review.py --generate
```
Only when the records pass structural checks does the script generate remediation-retest-appendix.md. It does not certify truth. Fill the official workbook and DOCX with actual details, using REPORT-DRAFT.md as the writing guide. Write executive summary last, export pentest-report.pdf. Ensure the appendix and report align with the workbook.

## 6. Final check and upload
Stop the lab, verify listeners are gone, and only then restore VM connectivity. Run python3 scripts/review.py (without --draft). Review PDF, redact secrets and check view-only links. Follow SUBMIT.md.
