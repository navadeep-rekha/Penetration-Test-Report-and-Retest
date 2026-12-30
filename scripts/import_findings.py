#!/usr/bin/env python3
"""Copy real Task 04 register into a draft; no inferred findings or proof."""
import argparse,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
FIELDS=("id","title","card","owasp","route","likelihood","likelihood_reason","impact","impact_reason","business_impact","root_cause","remediation","evidence","proof_test")
def convert(rows):
    if not isinstance(rows,list) or not rows: raise ValueError("Expected nonempty Task 04 confirmed finding array")
    out=[]; seen=set()
    for row in rows:
        if not isinstance(row,dict): raise ValueError("Invalid row")
        fid=row.get("id")
        if not isinstance(fid,str) or not re.fullmatch(r"F-\d+",fid) or fid in seen: raise ValueError("Invalid or duplicate finding ID; do not import blank template")
        seen.add(fid)
        for k in ("likelihood","impact"):
            if type(row.get(k)) is not int or row[k] not in range(1,6): raise ValueError("Invalid risk factor")
        out.append({k:row.get(k,"") for k in FIELDS})
        out[-1]["evidence"]="" # force an actual sanitized local copy and path
    return out
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--source",type=Path,required=True);a=ap.parse_args()
    try:
        records=convert(json.loads(a.source.read_text()))
        dest=ROOT/"evidence"/"findings.json"
        with dest.open("x") as f: json.dump(records,f,indent=2);f.write("\n")
        print(f"Imported {len(records)} draft rows. Fill missing titles and local evidence paths; verify actual findings manually.")
        return 0
    except (OSError,ValueError,TypeError) as e: print("Import stopped:",type(e).__name__,file=sys.stderr); return 1
if __name__=="__main__": sys.exit(main())
