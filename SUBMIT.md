# Submission
- [ ] Real Task 04 findings imported, evidence and scope linked.
- [ ] Executive summary and technical methodology with actual dates.
- [ ] Risk ratings with reasons and verified business impact/cause.
- [ ] Highest risks prioritized and applied/proposed remediation documented.
- [ ] Each finding has honest Fixed/Reduced/Unresolved status.
- [ ] For applied fixes: actual commit, same proof before/after, passed smoke tests, siblings reviewed.
- [ ] Residual risk and next action.
- [ ] Official report-workbook.xlsx filled: Findings register, Remediation plan, Retest log; remove starter examples, preserve formulas.
- [ ] Official DOCX filled and exported as pentest-report.pdf; appendix and evidence consistent.
- [ ] Readiness checker passed; human reviewer checked redaction and proof link access.
- [ ] Target stopped before reconnecting; no secrets/raw captures/vulnerable public deployment.

Create new public (or reviewer-approved view-only) GitHub repo: https://github.com/new
Name: penetration-test-report-and-retest. Do not initialize with README.
Extract ZIP; open CMD in folder containing README.md.
```cmd
git init
git add .
git status
git commit -m "Document penetration test report and retest"
git branch -M main
git remote add origin https://github.com/navadeep-rekha/penetration-test-report-and-retest.git
git push -u origin main
```
Inspect staged files before commit. Upload the completed report and safe evidence; do not publish secrets or raw source containing sensitive data. If source commits required, provide reviewer-approved access to sanitized actual commits. Submit https://github.com/navadeep-rekha/penetration-test-report-and-retest only after repo exists and opens for reviewer.
