"""Read-only GitHub evidence collector for AE046; run ONLY from trusted base checkout.

Uses the already authenticated GitHub CLI; makes no mutations. Rejects API errors,
truncated trees, too many pages and stale heads. Does not read, run or trust PR code.
"""
import argparse
import hashlib
import json
import os
import subprocess
from urllib.parse import quote
from pathlib import Path
from risk_gate import classify, REPO, BASE


def api(path):
    endpoint = f"repos/{REPO}" + (f"/{path}" if path else "")
    result = subprocess.run(["gh", "api", endpoint], capture_output=True, text=True)
    if result.returncode:
        raise ValueError(f"GitHub API unavailable: {path.split('?')[0]} (HTTP/auth/permission error)")
    try:
        return json.loads(result.stdout)
    except ValueError as e:
        raise ValueError("GitHub returned non-JSON evidence") from e


def collect(pr_number, expected_head, expected_base):
    if type(pr_number) is not int or pr_number < 1:
        raise ValueError("invalid PR number")
    repo=api("")
    p=api(f"pulls/{pr_number}")
    base=api(f"branches/{BASE}")
    merge=api(f"git/ref/pull/{pr_number}/merge")
    files=[]
    for page in range(1,3):
        xs=api(f"pulls/{pr_number}/files?per_page=100&page={page}")
        if not isinstance(xs,list):
            raise ValueError("GitHub PR files API mismatch")
        files += xs
        if len(xs)<100:
            break
    else:
        raise ValueError("PR file inventory too large")
    if len(files)>5:  # Classification still receives enough complete evidence when <6.
        raise ValueError("PR exceeds R1 file inventory; no auto-merge")
    head_sha=p.get("head",{}).get("sha")
    tree=api(f"git/trees/{head_sha}?recursive=1")
    if tree.get("truncated") or not isinstance(tree.get("tree"),list):
        raise ValueError("incomplete Git tree")
    modes={item.get("path"):item for item in tree["tree"]}
    blobs={}
    for f in files:
        path=f.get("filename")
        if not isinstance(path,str):
            raise ValueError("invalid changed filename")
        # Do not download untrusted non-allowlisted or sensitive files merely to classify them.
        if not path.startswith("synthetic/fixtures/") or not path.endswith(".json"):
            continue
        body=api(f"contents/{quote(path,safe='/')}?ref={head_sha}")
        entry=modes.get(path,{})
        if isinstance(body,dict):
            blobs[path]={"type":body.get("type"),"size":body.get("size"),"encoding":body.get("encoding"),
                "content":body.get("content", "").replace("\n", "") if isinstance(body.get("content"),str) else None,
                "sha":body.get("sha"),"mode":entry.get("mode")}
    receipt={
        "repo":{"full_name":repo.get("full_name"),"private":repo.get("private"),"default_branch":repo.get("default_branch")},
        "pr":{"number":p.get("number"),"state":p.get("state"),"draft":p.get("draft"),
              "head_sha":head_sha,"base_sha":p.get("base",{}).get("sha"),
              "base_ref":p.get("base",{}).get("ref"),"head_repo":(p.get("head",{}).get("repo") or {}).get("full_name"),
              "base_repo":(p.get("base",{}).get("repo") or {}).get("full_name"),
              "changed_files":p.get("changed_files"),"additions":p.get("additions"),"deletions":p.get("deletions")},
        "current_head_sha":head_sha,"current_base_sha":base.get("commit",{}).get("sha"),
        "test_merge_sha":merge.get("object",{}).get("sha"),
        "files":[{k:f.get(k) for k in ("filename","previous_filename","status","additions","deletions","changes")} for f in files],
        "blobs":blobs,
    }
    # Fail closed if PR or base changed during collection. A later merge would still
    # need its own just-in-time revalidation; no automatic merge is performed here.
    p_again=api(f"pulls/{pr_number}")
    b_again=api(f"branches/{BASE}")
    if (p_again.get("head",{}).get("sha")!=head_sha or
        p_again.get("base",{}).get("sha")!=p.get("base",{}).get("sha") or
        b_again.get("commit",{}).get("sha")!=base.get("commit",{}).get("sha")):
        raise ValueError("HEAD or BASE changed during evidence collection")
    return receipt


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--pr", type=int, required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--trusted-base", required=True)
    ap.add_argument("--policy-sha256", required=True)
    args=ap.parse_args()
    # Independently pin the executable to the already-approved source hash; this
    # protects the Desktop evaluation from accidentally using PR-supplied code.
    policy=Path(__file__).with_name("risk_gate.py")
    if hashlib.sha256(policy.read_bytes()).hexdigest()!=args.policy_sha256:
        raise SystemExit("RX: trusted policy source SHA-256 mismatch")
    current=subprocess.run(["git","rev-parse","HEAD"],text=True,capture_output=True)
    dirty=subprocess.run(["git","status","--porcelain"],text=True,capture_output=True)
    if current.returncode or dirty.returncode or current.stdout.strip()!=args.trusted_base or dirty.stdout.strip():
        raise SystemExit("RX: expected clean pinned trusted BASE checkout")
    try:
        receipt=collect(args.pr,args.head,args.base)
        result=classify(receipt,expected_head=args.head,expected_base_sha=args.base)
        # No claimed CI result is an authorisation. Save a redacted evidence digest:
        output={"objective":"AE-OBJ-046","repo":REPO,"pr":args.pr,"expected_head":args.head,
                "expected_base":args.base,"trusted_base_checkout":args.trusted_base,
                "trusted_policy_sha256":args.policy_sha256,"decision":result.to_dict(),
                "live_github_receipt_sha256":hashlib.sha256(json.dumps(receipt,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
                "auto_merge_enabled":False,"source":"authenticated GitHub API, read-only"}
        print(json.dumps(output,sort_keys=True))
        raise SystemExit(0 if result.tier=="R1" else 2)
    except ValueError as e:
        print(json.dumps({"objective":"AE-OBJ-046","tier":"RX","auto_merge":False,"reason":str(e)},sort_keys=True))
        raise SystemExit(3)

if __name__=="__main__":
    main()
