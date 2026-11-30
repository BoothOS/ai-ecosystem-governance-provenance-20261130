"""AE046 synthetic PR risk evaluator. No GitHub side effects and no PR-supplied code execution.

Import only from an independently pinned, protected BASE checkout. Candidate branches
may supply DATA to evaluate but never the evaluator or its policy.
"""
from __future__ import annotations
import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, asdict
from typing import Any

REPO = "BoothOS/ai-ecosystem-governance-provenance-20261130"
BASE = "ae046-gate-base"
ALLOW = re.compile(r"synthetic/fixtures/[a-z0-9][a-z0-9_-]{0,39}\.json\Z")
NAME = re.compile(r"[a-z][a-z0-9_-]{0,39}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HIGH_PATHS = re.compile(
    r"(?:^|/)(?:\.github|\.git|secrets?|credentials?|permissions?|auth|access|financial|payments?|billing|infra|terraform|deploy|migrations?|rulesets?|policy|risk_gate|risk-gate)(?:/|\.|-|_|$)", re.I
)
HIGH_FILES = re.compile(r"(?:^|/)(?:test_[^/]*\.py|[^/]*_test\.py|pyproject\.toml|requirements[^/]*|package(?:-lock)?\.json|Dockerfile|Makefile|\.env(?:\.|$))", re.I)
SENSITIVE = re.compile(r"(?:https?://|[a-z0-9_.+-]+@[a-z0-9.-]+\.[a-z]{2,}|gh[pousr]_[a-z0-9]{12,}|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----)", re.I)
MAX_FILES, MAX_LINES, MAX_BYTES = 5, 200, 4096

@dataclass(frozen=True)
class Decision:
    tier: str
    auto_merge: bool
    reason: str
    files: int = 0
    lines: int = 0
    content_sha256: str = ""
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _reject(reason: str, tier: str = "RX", files: int = 0, lines: int = 0) -> Decision:
    return Decision(tier, False, reason, files, lines)


def _hex(x: Any) -> bool:
    return isinstance(x, str) and bool(HEX40.fullmatch(x))


def _decode_fixture(blob: Any, path: str) -> bytes:
    if not isinstance(blob, dict) or blob.get("type") != "file" or blob.get("encoding") != "base64":
        raise ValueError("file body missing or not a normal file")
    if blob.get("mode") != "100644" or not _hex(blob.get("sha")):
        raise ValueError("untrusted file mode or blob identity")
    content = blob.get("content")
    if not isinstance(content, str) or len(content) > 8000:
        raise ValueError("missing/oversize encoded body")
    try:
        raw = base64.b64decode(content, validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError("invalid base64") from e
    if len(raw) > MAX_BYTES or blob.get("size") != len(raw):
        raise ValueError("content size mismatch")
    if hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\x00" + raw).hexdigest() != blob["sha"]:
        raise ValueError("Git blob SHA mismatch")
    if SENSITIVE.search(raw.decode("utf-8", errors="replace")):
        raise ValueError("possible sensitive/external content")
    def nodup(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError("duplicate JSON key")
            result[k] = v
        return result
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=nodup)
    except (UnicodeError, ValueError) as e:
        raise ValueError("invalid UTF-8/JSON body") from e
    if not isinstance(data, dict) or set(data) != {"fixture", "case_id", "value"}:
        raise ValueError("fixture schema mismatch")
    if data["fixture"] != "AE046_SYNTHETIC" or not isinstance(data["case_id"], str) or not NAME.fullmatch(data["case_id"]):
        raise ValueError("fixture id mismatch")
    if type(data["value"]) is not int or not 0 <= data["value"] <= 100:
        raise ValueError("unsafe fixture value")
    if data["case_id"] != path.rsplit("/", 1)[1][:-5]:
        raise ValueError("filename/case mismatch")
    return raw


def classify(receipt: dict[str, Any], *, expected_head: str, expected_base_sha: str) -> Decision:
    """Classify complete independently collected GitHub PR data, not PR text or CI badges.

    receipt keys are collected using live GitHub API, not taken from a PR-created artifact.
    Classification R1 is *not* merge authorisation.
    """
    if not isinstance(receipt, dict) or not _hex(expected_head) or not _hex(expected_base_sha):
        return _reject("missing trusted expected revision")
    pr = receipt.get("pr")
    meta = receipt.get("repo")
    if not isinstance(pr, dict) or not isinstance(meta, dict):
        return _reject("missing PR/repository owner evidence")
    if (meta.get("full_name") != REPO or meta.get("private") is not False or
        meta.get("default_branch") != "main" or pr.get("base_ref") != BASE or
        pr.get("head_repo") != REPO or pr.get("base_repo") != REPO or
        pr.get("state") != "open" or pr.get("draft") is not False or
        type(pr.get("number")) is not int or pr["number"] <= 0):
        return _reject("repository, PR identity or scope mismatch")
    if (pr.get("head_sha") != expected_head or pr.get("base_sha") != expected_base_sha or
        receipt.get("current_head_sha") != expected_head or receipt.get("current_base_sha") != expected_base_sha or
        not _hex(receipt.get("test_merge_sha"))):
        return _reject("stale/missing exact-head, base or test-merge evidence")
    files = receipt.get("files")
    blobs = receipt.get("blobs")
    if not isinstance(files, list) or not isinstance(blobs, dict) or not files:
        return _reject("incomplete GitHub change inventory")
    if len(files) != pr.get("changed_files") or len(files) != len({f.get("filename") for f in files if isinstance(f, dict)}):
        return _reject("changed-file count mismatch or duplicate")
    # Highest-risk wins even if other files exceed numeric threshold.
    for f in files:
        if not isinstance(f, dict) or not isinstance(f.get("filename"), str):
            return _reject("unreadable changed path")
        p = f["filename"]
        if p.startswith("/") or ".." in p.split("/") or "\\" in p or any(ord(c)<32 for c in p):
            return _reject("path ambiguity")
        if HIGH_PATHS.search(p) or HIGH_FILES.search(p) or p.endswith((".py", ".sh", ".yml", ".yaml")):
            return _reject(f"high-risk or self-governance path: {p}", "R3", len(files))
        if f.get("status") in ("removed", "renamed", "copied") or f.get("previous_filename"):
            return _reject("delete/rename not R1", "R3", len(files))
    if len(files) > MAX_FILES:
        return _reject("R1 file-count limit exceeded", "R2", len(files))
    lines = 0
    for f in files:
        a, d = f.get("additions"), f.get("deletions")
        if type(a) is not int or type(d) is not int or a < 0 or d < 0:
            return _reject("missing or corrupt diff line counts")
        lines += a + d
    if (type(pr.get("additions")) is not int or type(pr.get("deletions")) is not int or
        lines != pr["additions"] + pr["deletions"]):
        return _reject("full diff summary mismatch")
    if lines > MAX_LINES:
        return _reject("R1 line-count limit exceeded", "R2", len(files), lines)
    if any(not ALLOW.fullmatch(f["filename"]) for f in files):
        return _reject("path not positively allowlisted", "R2", len(files), lines)
    raws = []
    for f in files:
        path = f["filename"]
        if f.get("status") not in ("added", "modified") or type(f.get("changes")) is not int or f["changes"] != f["additions"] + f["deletions"]:
            return _reject("non-additive, mismatched or missing diff status")
        if path not in blobs:
            return _reject("missing complete file body")
        try:
            raw = _decode_fixture(blobs[path], path)
        except ValueError as e:
            return _reject(f"fixture inspection rejected: {e}")
        raws.append((path, raw))
    # Stable hash over exact trusted GitHub full content evidence and paths.
    h = hashlib.sha256()
    for path, raw in sorted(raws):
        h.update(path.encode() + b"\0" + hashlib.sha256(raw).digest())
    return Decision("R1", False, "R1 classification only; trusted platform merge authority not activated", len(files), lines, h.hexdigest())


def check_merge_evidence(decision: Decision, evidence: dict[str, Any], *, expected_head: str,
                         expected_base_sha: str, required_policy_sha256: str) -> Decision:
    """Independent exact-head gate: deny skipped/neutral, stale and self-asserted green.

    This function is *not* an authority to auto-merge; evidence must be from a
    separately protected runner and the Owner must activate that authority.
    """
    if decision.tier != "R1":
        return _reject("classification not R1")
    if not isinstance(evidence, dict) or not evidence.get("standing_delegation_active"):
        return _reject("no approved standing merge delegation")
    if (evidence.get("trusted_policy_sha256") != required_policy_sha256 or
        evidence.get("workflow_source") != "trusted-default-branch" or
        evidence.get("trusted_run_source") != "github-actions" or
        evidence.get("workflow_mutable_by_pr") is not False):
        return _reject("risk gate origin not trusted or policy hash mismatch")
    if evidence.get("expected_head_sha") != expected_head or evidence.get("base_sha") != expected_base_sha:
        return _reject("stale or mismatched CI evidence")
    if (evidence.get("event") != "pull_request_target" or evidence.get("status") != "completed" or
        evidence.get("conclusion") != "success" or evidence.get("job_name") != "ae046-risk-gate" or
        evidence.get("job_conclusion") != "success" or evidence.get("skipped_jobs") != 0 or
        evidence.get("test_count", 0) < 1 or type(evidence.get("run_id")) is not int):
        return _reject("missing, skipped, misleading or untrusted CI result")
    if evidence.get("protected_source_enforced") is not True or evidence.get("no_bypass") is not True:
        return _reject("protected source rule not enforced")
    return Decision("R1", False, "evidence eligible for separate exact-head merge authorisation; auto-merge deliberately disabled")


if __name__ == "__main__":
    import argparse
    p=argparse.ArgumentParser()
    p.add_argument("receipt")
    p.add_argument("--head",required=True)
    p.add_argument("--base",required=True)
    args=p.parse_args()
    receipt=json.load(open(args.receipt,encoding="utf-8"))
    verdict=classify(receipt,expected_head=args.head,expected_base_sha=args.base)
    print(json.dumps(verdict.to_dict(),sort_keys=True))
    raise SystemExit(0 if verdict.tier=="R1" else 2)
