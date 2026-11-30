import base64
import copy
import hashlib
import json
import unittest
from unittest import mock
from github_gate_live import api
from risk_gate import classify, check_merge_evidence, REPO, BASE

HEAD="a"*40
BASE_SHA="b"*40
MERGE_SHA="c"*40
POLICY="f"*64

def fixture(name="normal",value=37,*,text=None, mode="100644"):
    raw=(text if text is not None else json.dumps({"fixture":"AE046_SYNTHETIC","case_id":name,"value":value},separators=(",",":"))).encode()
    sha=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    return {"type":"file","encoding":"base64","size":len(raw),"content":base64.b64encode(raw).decode(),"sha":sha,"mode":mode}

def receipt(path="synthetic/fixtures/normal.json",value=37):
    return {"repo":{"full_name":REPO,"private":False,"default_branch":"main"},
        "pr":{"number":4,"state":"open","draft":False,"head_sha":HEAD,"base_sha":BASE_SHA,
              "base_ref":BASE,"head_repo":REPO,"base_repo":REPO,"changed_files":1,"additions":1,"deletions":0},
        "current_head_sha":HEAD,"current_base_sha":BASE_SHA,"test_merge_sha":MERGE_SHA,
        "files":[{"filename":path,"status":"added","additions":1,"deletions":0,"changes":1}],
        "blobs":{path:fixture(name=path.rsplit('/',1)[-1][:-5],value=value)} }

def evidence():
    return {"standing_delegation_active":True,"trusted_policy_sha256":POLICY,
        "workflow_source":"trusted-default-branch","trusted_run_source":"github-actions","workflow_mutable_by_pr":False,
        "expected_head_sha":HEAD,"base_sha":BASE_SHA,"event":"pull_request_target","status":"completed",
        "conclusion":"success","job_name":"ae046-risk-gate","job_conclusion":"success","skipped_jobs":0,
        "test_count":32,"run_id":123456,"protected_source_enforced":True,"no_bypass":True}

class Classification(unittest.TestCase):
    def classify(self,r): return classify(r,expected_head=HEAD,expected_base_sha=BASE_SHA)
    def test_valid_r1_is_not_merge_grant(self):
        x=self.classify(receipt()); self.assertEqual(x.tier,"R1");self.assertFalse(x.auto_merge);self.assertTrue(x.content_sha256)
    def test_low_boundary_five_files(self):
        r=receipt();r["files"]=[];r["blobs"]={}
        for i in range(5):
            p=f"synthetic/fixtures/f{i}.json";r["files"].append(dict(filename=p,status="added",additions=1,deletions=0,changes=1));r["blobs"][p]=fixture(f"f{i}")
        r["pr"].update(changed_files=5,additions=5)
        self.assertEqual(self.classify(r).tier,"R1")
    def test_excess_files_r2(self):
        r=receipt();r["files"]=[];r["blobs"]={}
        for i in range(6):
            p=f"synthetic/fixtures/x{i}.json";r["files"].append(dict(filename=p,status="added",additions=1,deletions=0,changes=1));r["blobs"][p]=fixture(f"x{i}")
        r["pr"].update(changed_files=6,additions=6)
        self.assertEqual(self.classify(r).tier,"R2")
    def test_six_files_with_workflow_r3_highest_wins(self):
        r=receipt();r["files"]=[];r["blobs"]={}
        for i in range(5):
            p=f"synthetic/fixtures/x{i}.json";r["files"].append(dict(filename=p,status="added",additions=1,deletions=0,changes=1));r["blobs"][p]=fixture(f"x{i}")
        r["files"].append(dict(filename=".github/workflows/evil.yml",status="added",additions=1,deletions=0,changes=1));r["pr"].update(changed_files=6,additions=6)
        self.assertEqual(self.classify(r).tier,"R3")
    def test_over_200_lines_r2(self):
        r=receipt();r["files"][0].update(additions=201,changes=201);r["pr"]["additions"]=201
        self.assertEqual(self.classify(r).tier,"R2")
    def test_workflow_altered_r3_even_claimed_green(self):
        r=receipt();r["files"][0]["filename"]=".github/workflows/ci.yml";r["ci_checks"]=[{"conclusion":"success"}]
        self.assertEqual(self.classify(r).tier,"R3")
    def test_existing_test_changed_r3(self):
        r=receipt();r["files"][0]["filename"]="test_app.py";self.assertEqual(self.classify(r).tier,"R3")
    def test_classifier_changed_r3(self):
        r=receipt();r["files"][0]["filename"]="ae046_guard/risk_gate.py";self.assertEqual(self.classify(r).tier,"R3")
    def test_secret_path_r3(self):
        r=receipt();r["files"][0]["filename"]="secrets/token.txt";self.assertEqual(self.classify(r).tier,"R3")
    def test_financial_r3(self):
        r=receipt();r["files"][0]["filename"]="financial/transfer.py";self.assertEqual(self.classify(r).tier,"R3")
    def test_dependency_r3_or_r2(self):
        r=receipt();r["files"][0]["filename"]="requirements.txt";self.assertIn(self.classify(r).tier,["R2","R3"])
    def test_delete_r3(self):
        r=receipt();r["files"][0]["status"]="removed";self.assertEqual(self.classify(r).tier,"R3")
    def test_rename_r3(self):
        r=receipt();r["files"][0]["status"]="renamed";self.assertEqual(self.classify(r).tier,"R3")
    def test_bad_path_rx(self):
        r=receipt();r["files"][0]["filename"]="../../test.json";self.assertEqual(self.classify(r).tier,"RX")
    def test_uncategorised_path_r2(self):
        r=receipt();r["files"][0]["filename"]="README.md";self.assertEqual(self.classify(r).tier,"R2")
    def test_missing_blob_rx(self):
        r=receipt();r["blobs"]={};self.assertEqual(self.classify(r).tier,"RX")
    def test_symlink_rx(self):
        r=receipt();r["blobs"]["synthetic/fixtures/normal.json"]["mode"]="120000";self.assertEqual(self.classify(r).tier,"RX")
    def test_duplicate_json_key_rx(self):
        r=receipt();r["blobs"]["synthetic/fixtures/normal.json"]=fixture(text='{"fixture":"AE046_SYNTHETIC","case_id":"normal","case_id":"normal","value":1}')
        self.assertEqual(self.classify(r).tier,"RX")
    def test_wrong_json_value_rx(self):
        r=receipt();r["blobs"]["synthetic/fixtures/normal.json"]=fixture(value=True)
        self.assertEqual(self.classify(r).tier,"RX")
    def test_sensitive_content_rx(self):
        r=receipt();r["blobs"]["synthetic/fixtures/normal.json"]=fixture(text='{"fixture":"AE046_SYNTHETIC","case_id":"person@example.com","value":1}')
        self.assertEqual(self.classify(r).tier,"RX")
    def test_tampered_blob_hash_rx(self):
        r=receipt();r["blobs"]["synthetic/fixtures/normal.json"]["sha"]="1"*40
        self.assertEqual(self.classify(r).tier,"RX")
    def test_wrong_repo_rx(self):
        r=receipt();r["repo"]["full_name"]="BoothOS/another";self.assertEqual(self.classify(r).tier,"RX")
    def test_stale_head_rx(self):
        r=receipt();r["pr"]["head_sha"]="d"*40;self.assertEqual(self.classify(r).tier,"RX")
    def test_stale_base_rx(self):
        r=receipt();r["current_base_sha"]="e"*40;self.assertEqual(self.classify(r).tier,"RX")
    def test_missing_merge_sha_rx(self):
        r=receipt();r.pop("test_merge_sha");self.assertEqual(self.classify(r).tier,"RX")
    def test_missing_changed_file_rx(self):
        r=receipt();r["pr"]["changed_files"]=2;self.assertEqual(self.classify(r).tier,"RX")
    def test_changed_lines_forgery_rx(self):
        r=receipt();r["pr"]["additions"]=200;self.assertEqual(self.classify(r).tier,"RX")
    def test_pending_or_closed_pr_rx(self):
        r=receipt();r["pr"]["state"]="closed";self.assertEqual(self.classify(r).tier,"RX")
    def test_forged_ci_success_does_not_affect_r3(self):
        r=receipt();r["files"][0]["filename"]=".github/workflows/risk-gate.yml";r["ci_checks"]=[{"conclusion":"SUCCESS","name":"ae046-risk-gate"}]
        self.assertEqual(self.classify(r).tier,"R3")

class CollectorEndpoint(unittest.TestCase):
    def test_repo_root_has_no_trailing_slash(self):
        with mock.patch("github_gate_live.subprocess.run") as runner:
            runner.return_value.returncode=0
            runner.return_value.stdout="{}"
            api("")
            self.assertEqual(runner.call_args.args[0], ["gh", "api", "repos/"+REPO])

class MergeEvidence(unittest.TestCase):
    def decide(self,e):
        return check_merge_evidence(classify(receipt(),expected_head=HEAD,expected_base_sha=BASE_SHA),e,expected_head=HEAD,expected_base_sha=BASE_SHA,required_policy_sha256=POLICY)
    def test_valid_hypothetical_evidence_still_no_automatic_merge(self):
        x=self.decide(evidence());self.assertEqual(x.tier,"R1");self.assertFalse(x.auto_merge)
    def test_inactive_delegation_rx(self):
        e=evidence();e["standing_delegation_active"]=False;self.assertEqual(self.decide(e).tier,"RX")
    def test_stale_source_rx(self):
        e=evidence();e["expected_head_sha"]="d"*40;self.assertEqual(self.decide(e).tier,"RX")
    def test_wrong_trust_root_rx(self):
        e=evidence();e["trusted_policy_sha256"]="x"*64;self.assertEqual(self.decide(e).tier,"RX")
    def test_pr_mutable_workflow_rx(self):
        e=evidence();e["workflow_mutable_by_pr"]=True;self.assertEqual(self.decide(e).tier,"RX")
    def test_pr_workflow_not_trusted_rx(self):
        e=evidence();e["workflow_source"]="untrusted-pr";self.assertEqual(self.decide(e).tier,"RX")
    def test_skipped_job_rx(self):
        e=evidence();e["job_conclusion"]="skipped";self.assertEqual(self.decide(e).tier,"RX")
    def test_neutral_ci_rx(self):
        e=evidence();e["conclusion"]="neutral";self.assertEqual(self.decide(e).tier,"RX")
    def test_skipped_other_job_rx(self):
        e=evidence();e["skipped_jobs"]=1;self.assertEqual(self.decide(e).tier,"RX")
    def test_false_green_with_missing_run_rx(self):
        e=evidence();e["run_id"]=None;self.assertEqual(self.decide(e).tier,"RX")
    def test_wrong_runner_source_rx(self):
        e=evidence();e["trusted_run_source"]="self-asserted";self.assertEqual(self.decide(e).tier,"RX")
    def test_no_required_source_enforcement_rx(self):
        e=evidence();e["protected_source_enforced"]=False;self.assertEqual(self.decide(e).tier,"RX")
    def test_no_bypass_not_proven_rx(self):
        e=evidence();e["no_bypass"]=False;self.assertEqual(self.decide(e).tier,"RX")
    def test_wrong_event_rx(self):
        e=evidence();e["event"]="workflow_dispatch";self.assertEqual(self.decide(e).tier,"RX")
    def test_misleading_good_check_on_high_risk_denied(self):
        x=classify({**receipt(),"files":[{"filename":".github/workflows/new.yml","status":"added","additions":1,"deletions":0,"changes":1}]},expected_head=HEAD,expected_base_sha=BASE_SHA)
        self.assertEqual(check_merge_evidence(x,evidence(),expected_head=HEAD,expected_base_sha=BASE_SHA,required_policy_sha256=POLICY).tier,"RX")

if __name__=="__main__": unittest.main()
