#!/usr/bin/env python3
"""Local-only collection of selected headers, not exploitation."""
import argparse, datetime, hashlib, http.client, json, os, re, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
TARGET="127.0.0.1"
PORT=3000
URL=f"http://{TARGET}:{PORT}"
NAMES=("Content-Security-Policy","X-Content-Type-Options","X-Frame-Options","Referrer-Policy","Permissions-Policy","Strict-Transport-Security","Cache-Control","Access-Control-Allow-Origin","Access-Control-Allow-Credentials","Server","X-Powered-By","Content-Type")
def utc(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def scope(path):
    raw=path.read_bytes()
    if len(raw)>32768: raise ValueError("Scope size unexpected")
    s=raw.decode()
    if "UNSIGNED" in s or "[fill]" in s or URL not in s: raise ValueError("Complete and sign scope privately")
    if not re.search(r"(?m)^- Signature: [^\s_].+",s): raise ValueError("Signature missing")
    m=re.search(r"sha256:[0-9a-f]{64}",s)
    if not m: raise ValueError("Actual image ID missing")
    return m.group(0),hashlib.sha256(raw).hexdigest()
def verify(image):
    cmd=([] if os.geteuid()==0 else ["sudo","-n"])+["bash",str(ROOT/"scripts/lab.sh"),"verify"]
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=45)
    if p.returncode or f"Image ID: {image};" not in p.stdout or "PASS: selected automated guest/container/homepage checks" not in p.stdout: raise RuntimeError("Isolation or image verification failed")
    return p.stdout
def sanitize(value):
    if value is None: return None
    value=re.sub(r"[\x00-\x1f\x7f]"," ",value)
    value=re.sub(r"(?i)nonce-[^\s;'\"]+","nonce-[REDACTED]",value)
    value=re.sub(r"(?i)(https?://[^\s?]+)\?[^\s]+",r"\1?[REDACTED]",value)
    return re.sub(r"[A-Za-z0-9_-]{40,}","[REDACTED]",value)[:500]
def observe(port=PORT):
    # Alternate port only used by explicit test fixture; CLI never exposes host/port customization.
    c=http.client.HTTPConnection(TARGET,port,timeout=8)
    try:
        c.request("GET","/",headers={"User-Agent":"EdVyro-Local-Header-Review/1"})
        r=c.getresponse()
        if r.status!=200: raise RuntimeError("Expected local home HTTP 200; no redirects followed")
        values={name:sanitize(r.getheader(name)) for name in NAMES}
        # No cookie values or response bodies are retained.
        cookies=[]
        for h,v in r.getheaders():
            if h.lower()!="set-cookie": continue
            parts=v.split(";");attrs={x.strip().partition("=")[0].lower() for x in parts[1:]}
            cookies.append({"http_only":"httponly" in attrs,"secure":"secure" in attrs,"same_site_attribute":"samesite" in attrs,"expiry_attribute":bool(attrs & {"expires","max-age"})})
        return {"time_utc":utc(),"target":URL,"method":"GET","path":"/","status":r.status,"headers":values,"cookie_flags_only":cookies}
    finally: c.close()
def save(path,obj): path.write_text(json.dumps(obj,indent=2)+"\n")
def collect(out,image,scope_hash):
    out.mkdir(parents=True,exist_ok=False)
    status={"state":"RUNNING","target":URL,"image_id":image,"scope_sha256":scope_hash}
    save(out/"run-status.json",status)
    try:
        (out/"isolation-before.txt").write_text(verify(image))
        save(out/"header-observations.json",observe())
        (out/"isolation-after.txt").write_text(verify(image))
        status["state"]="COMPLETE_HEADER_SUBSET"
        status["files_sha256"]={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.name!="run-status.json"}
        save(out/"run-status.json",status)
        return 0
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired,http.client.HTTPException,KeyboardInterrupt) as e:
        status.update(state="FAILED",reason=type(e).__name__)
        save(out/"run-status.json",status)
        return 1
def main():
    p=argparse.ArgumentParser();p.add_argument("--authorized",action="store_true");p.add_argument("--scope-file",type=Path);a=p.parse_args()
    if not a.authorized or not a.scope_file: p.error("Signed private scope and manual isolation/expiry confirmation required")
    try: image,digest=scope(a.scope_file)
    except (OSError,ValueError) as e: p.error(str(e))
    out=ROOT/"evidence"/("run-"+datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    code=collect(out,image,digest)
    print(("STOP: incomplete" if code else "Header subset complete (not full task)")+": "+str(out.relative_to(ROOT)))
    return code
if __name__=="__main__": sys.exit(main())
