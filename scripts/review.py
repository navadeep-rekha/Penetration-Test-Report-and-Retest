#!/usr/bin/env python3
"""Offline report consistency checker and appendix generator."""
import argparse, collections, json, re, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def severity(l,i):
    if type(l) is not int or type(i) is not int or l not in range(1,6) or i not in range(1,6): raise ValueError("Risk factors must be integers 1–5")
    score=l*i
    return score, "Critical" if score>=20 else "High" if score>=12 else "Medium" if score>=6 else "Low"
def nonempty(row,keys):
    return all(isinstance(row.get(k),str) and row[k].strip() and row[k].strip().lower() not in ("[fill]","tbd","placeholder") for k in keys)
def evidence(path,root):
    if not isinstance(path,str) or not path.strip(): return False
    p=(root/path).resolve(); base=(root/"evidence").resolve()
    return p.is_relative_to(base) and p.is_file() and p.stat().st_size>0 and "-template." not in p.name and p.name not in ("README.md","findings.json","retests.json")
def load(root,name,issues):
    try:
        a=json.loads((root/"evidence"/name).read_text())
        if not isinstance(a,list) or not a or not all(isinstance(r,dict) for r in a): raise ValueError()
        return a
    except (OSError,ValueError): issues.append("Missing or invalid "+name); return []
def valid_id(row):
    value=row.get("id")
    return isinstance(value,str) and re.fullmatch(r"F-\d+",value) is not None
def review(root=ROOT,final=True):
    issues=[]
    findings=load(root,"findings.json",issues)
    retests=load(root,"retests.json",issues)
    fidx={}; ridx={}
    for f in findings:
        if not valid_id(f): issues.append("Invalid finding ID"); continue
        fid=f["id"]
        if fid in fidx: issues.append("Duplicate finding "+fid)
        fidx[fid]=f
        if not nonempty(f,("title","card","owasp","route","likelihood_reason","impact_reason","business_impact","root_cause","remediation","proof_test")): issues.append("Missing finding details "+fid)
        try: severity(f.get("likelihood"),f.get("impact"))
        except ValueError: issues.append("Invalid severity "+fid)
        if not evidence(f.get("evidence"),root): issues.append("Missing genuine finding evidence "+fid)
    for r in retests:
        if not valid_id(r): issues.append("Invalid retest ID"); continue
        fid=r["id"]
        if fid in ridx: issues.append("Duplicate retest "+fid)
        ridx[fid]=r
        if fid not in fidx: issues.append("Retest without finding "+fid); continue
        if not nonempty(r,("residual_risk","next_action","owner","time","change","proof_test","before_version")): issues.append("Missing retest explanation "+fid)
        if r.get("proof_test")!=fidx[fid].get("proof_test"): issues.append("Different proof test "+fid)
        status=r.get("status")
        if status not in ("Fixed","Reduced","Unresolved"): issues.append("Invalid status "+fid);continue
        if r.get("before_result") not in ("Fail","Not run") or r.get("after_result") not in ("Pass","Fail","Not run") or r.get("smoke_result") not in ("Pass","Fail","Not run"): issues.append("Invalid outcome "+fid)
        for result,key in (("before_result","before_evidence"),("after_result","after_evidence"),("smoke_result","smoke_evidence")):
            if r.get(result) in ("Pass","Fail") and not evidence(r.get(key),root): issues.append(f"Missing {key} {fid}")
        if status in ("Fixed","Reduced"):
            if not nonempty(r,("commit","after_version")) or not re.fullmatch(r"[0-9a-fA-F]{7,64}",str(r.get("commit",""))): issues.append("Missing actual commit/version "+fid)
            if r.get("before_version")==r.get("after_version"): issues.append("Unchanged baseline/patched version "+fid)
            if r.get("before_result")!="Fail" or r.get("after_result") not in ("Pass","Fail") or r.get("smoke_result")!="Pass": issues.append("Invalid before/after/smoke outcomes "+fid)
            refs=[r.get(k) for k in ("before_evidence","after_evidence","smoke_evidence")]
            if not all(isinstance(x,str) for x in refs) or len(set(refs))!=3: issues.append("Separate before/after/smoke evidence required "+fid)
        if status=="Fixed" and (r.get("after_result")!="Pass" or r.get("siblings")!="Checked"): issues.append("Cannot mark Fixed without passing proof and sibling check "+fid)
    for fid in sorted(fidx.keys()-ridx.keys()): issues.append("Missing retest "+fid)
    if not fidx: issues.append("No confirmed findings imported; if none were genuinely found, agree report approach with reviewer")
    if final:
        pdf=root/"pentest-report.pdf"
        if not pdf.is_file() or not pdf.read_bytes().startswith(b"%PDF-"): issues.append("Missing final report PDF")
        if not (root/"remediation-retest-appendix.md").is_file(): issues.append("Missing generated appendix; use --generate")
    return issues,findings,retests
def safe(v): return str(v).replace("|","\\|").replace("\r"," ").replace("\n"," ")
def generate(root,findings,retests):
    records={r["id"]:r for r in retests}
    lines=["# Remediation and retest appendix","", "Generated from student-provided records; structural validation only, not independent verification.",""]
    counts=collections.Counter(r["status"] for r in retests)
    levels=collections.Counter(severity(f["likelihood"],f["impact"])[1] for f in findings)
    lines+=["## Summary",f"Confirmed findings: {len(findings)}; "+", ".join(f"{k}: {levels[k]}" for k in ("Critical","High","Medium","Low")),"; ".join(f"{k}: {counts[k]}" for k in ("Fixed","Reduced","Unresolved")),"","| ID | Original severity | Status | Commit | Before | After | Smoke |","|---|---|---|---|---|---|---|"]
    for f in sorted(findings,key=lambda f:(-severity(f["likelihood"],f["impact"])[0],f["id"])):
        r=records[f["id"]];score,label=severity(f["likelihood"],f["impact"])
        lines.append("| "+" | ".join(map(safe,[f["id"],f"{label} ({score})",r["status"],r.get("commit") or "Not applied",r["before_result"],r["after_result"],r["smoke_result"]]))+" |")
    for f in findings:
        r=records[f["id"]];lines+=["",f"## {safe(f['id'])}: {safe(f['title'])}"]
        for k in ("owasp","route","likelihood_reason","impact_reason","business_impact","root_cause","remediation","evidence"): lines.append(f"- {k.replace('_',' ').capitalize()}: {safe(f[k])}")
        for k in ("change","commit","before_version","after_version","proof_test","before_evidence","after_evidence","smoke_evidence","siblings","residual_risk","next_action","owner","time"): lines.append(f"- {k.replace('_',' ').capitalize()}: {safe(r.get(k) or 'Not recorded')}")
    (root/"remediation-retest-appendix.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
def main():
    ap=argparse.ArgumentParser();g=ap.add_mutually_exclusive_group();g.add_argument("--draft",action="store_true");g.add_argument("--generate",action="store_true");a=ap.parse_args()
    issues,findings,retests=review(final=not(a.draft or a.generate))
    if issues:
        print("NOT READY — structural issues:");print("\n".join("- "+i for i in issues));return 1
    if a.generate: generate(ROOT,findings,retests); print("Appendix generated from supplied records.")
    print("Structural checks passed; manually verify scope, identities, commits, genuine proof, smoke tests, workbook/PDF and privacy.");return 0
if __name__=="__main__": sys.exit(main())
