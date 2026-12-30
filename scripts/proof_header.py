#!/usr/bin/env python3
"""Offline secure expectation for an actual completed header observation."""
import argparse, hashlib, json, sys
from pathlib import Path
from collect_headers import ROOT, URL, NAMES
def load(run):
    s=json.loads((run/"run-status.json").read_text())
    if s.get("state")!="COMPLETE_HEADER_SUBSET" or s.get("target")!=URL: raise ValueError("Incomplete or wrong-target evidence")
    hashes=s["files_sha256"]
    for name in ("header-observations.json","isolation-before.txt","isolation-after.txt"):
        p=run/name
        if p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest()!=hashes.get(name): raise ValueError("Evidence integrity mismatch")
    a=json.loads((run/"header-observations.json").read_text())
    if a["target"]!=URL or a["status"]!=200: raise ValueError("Unexpected observation")
    return a
def expectation(obs,name,value):
    actual=obs["headers"].get(name)
    return actual is not None and actual.strip().lower()==value.strip().lower()
def main():
    p=argparse.ArgumentParser();p.add_argument("--run",required=True);p.add_argument("--header",choices=NAMES,required=True);p.add_argument("--expected",required=True);a=p.parse_args()
    try:
        run=(ROOT/a.run).resolve()
        if run.parent!=(ROOT/"evidence").resolve() or not run.name.startswith("run-"): raise ValueError("Select actual evidence/run-... directory")
        obs=load(run)
        if expectation(obs,a.header,a.expected): print("PASS: secure expectation matched");return 0
        print("FAIL: secure expectation not matched; assess context before confirming finding");return 1
    except (OSError,ValueError,KeyError,TypeError): print("ERROR: invalid or missing evidence; not a finding");return 2
if __name__=="__main__": sys.exit(main())
