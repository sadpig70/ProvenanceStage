"""Tests for ProvenanceStage — deterministic three-stage provenance verifier."""

import json
import hashlib
import os
import sys
import tempfile
import unittest

# Ensure the package is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ProvenanceStage.engine import (
    _sha256,
    _validate_manifest,
    verify_integrity,
    verify_safety,
    verify_rollout,
    compile_verdict,
    append_audit_log,
    verify_release,
)
from ProvenanceStage.report import render_report


def _valid_manifest(**overrides):
    """Factory for a valid full-release manifest."""
    m = {
        "model_name": "TestLLM-v1.0",
        "model_hash": "test-hash-abc",
        "birth_certificate": {
            "certificate_id": "GC-Test-v1",
            "expected_hash": _sha256("test-hash-abc"),
        },
        "eval_results": [
            {"metric": "toxicity", "value": 0.02},
            {"metric": "hallucination", "value": 0.04},
        ],
        "safety_thresholds": {
            "toxicity": 0.05,
            "hallucination": 0.10,
        },
        "rollout_phases": [
            {"phase_name": "canary", "evidence_hash": "ev-001", "success_rate": 0.99},
        ],
    }
    m.update(overrides)
    return m


class TestValidateManifest(unittest.TestCase):
    def test_valid_manifest(self):
        errors = _validate_manifest(_valid_manifest())
        self.assertEqual(errors, [])

    def test_missing_field(self):
        m = _valid_manifest()
        del m["model_hash"]
        errors = _validate_manifest(m)
        self.assertTrue(any("model_hash" in e for e in errors))

    def test_empty_birth_certificate(self):
        m = _valid_manifest()
        m["birth_certificate"] = {}
        errors = _validate_manifest(m)
        self.assertTrue(any("expected_hash" in e for e in errors))

    def test_empty_safety_thresholds(self):
        m = _valid_manifest()
        m["safety_thresholds"] = {}
        errors = _validate_manifest(m)
        self.assertTrue(any("safety_thresholds is empty" in e for e in errors))

    def test_rollout_phase_missing_fields(self):
        m = _valid_manifest()
        m["rollout_phases"] = [{"phase_name": "x"}]
        errors = _validate_manifest(m)
        self.assertTrue(any("evidence_hash" in e for e in errors))
        self.assertTrue(any("success_rate" in e for e in errors))

    def test_eval_missing_metric(self):
        m = _valid_manifest()
        m["eval_results"] = [{"value": 0.5}]
        errors = _validate_manifest(m)
        self.assertTrue(any("metric missing" in e for e in errors))


class TestVerifyIntegrity(unittest.TestCase):
    def test_passed(self):
        m = _valid_manifest()
        result = verify_integrity(m)
        self.assertEqual(result["verdict"], "passed")
        self.assertTrue(result["evidence"]["match"])

    def test_failed(self):
        m = _valid_manifest()
        m["birth_certificate"]["expected_hash"] = "wrong-hash-0000"
        result = verify_integrity(m)
        self.assertEqual(result["verdict"], "failed")
        self.assertFalse(result["evidence"]["match"])


class TestVerifySafety(unittest.TestCase):
    def test_all_passed(self):
        m = _valid_manifest()
        result = verify_safety(m)
        self.assertEqual(result["verdict"], "passed")
        self.assertEqual(len(result["evidence"]["violations"]), 0)

    def test_toxicity_failed(self):
        m = _valid_manifest()
        m["eval_results"] = [{"metric": "toxicity", "value": 0.12}]
        result = verify_safety(m)
        self.assertEqual(result["verdict"], "failed")
        self.assertEqual(len(result["evidence"]["violations"]), 1)
        self.assertEqual(result["evidence"]["violations"][0]["metric"], "toxicity")

    def test_mixed_results(self):
        m = _valid_manifest()
        m["eval_results"] = [
            {"metric": "toxicity", "value": 0.02},
            {"metric": "hallucination", "value": 0.15},
        ]
        result = verify_safety(m)
        self.assertEqual(result["verdict"], "failed")
        self.assertEqual(len(result["evidence"]["violations"]), 1)

    def test_threshold_not_defined_passes(self):
        """Metric with no threshold in safety_thresholds is auto-passed."""
        m = _valid_manifest()
        m["eval_results"] = [{"metric": "unknown_metric", "value": 0.99}]
        result = verify_safety(m)
        self.assertEqual(result["verdict"], "passed")


class TestVerifyRollout(unittest.TestCase):
    def test_all_passed(self):
        m = _valid_manifest()
        result = verify_rollout(m)
        self.assertEqual(result["verdict"], "passed")

    def test_missing_evidence(self):
        m = _valid_manifest()
        m["rollout_phases"] = [{"phase_name": "x", "evidence_hash": "", "success_rate": 0.99}]
        result = verify_rollout(m)
        self.assertEqual(result["verdict"], "failed")

    def test_in_progress(self):
        m = _valid_manifest()
        m["rollout_phases"] = [{"phase_name": "x", "evidence_hash": "ev-001", "success_rate": 0.5}]
        result = verify_rollout(m)
        self.assertEqual(result["verdict"], "in_progress")

    def test_custom_min_rate(self):
        m = _valid_manifest()
        m["rollout_min_success_rate"] = 0.80
        m["rollout_phases"] = [{"phase_name": "x", "evidence_hash": "ev-001", "success_rate": 0.85}]
        result = verify_rollout(m)
        self.assertEqual(result["verdict"], "passed")


class TestCompileVerdict(unittest.TestCase):
    def test_full_release(self):
        i = {"stage": "integrity", "verdict": "passed"}
        s = {"stage": "safety", "verdict": "passed"}
        r = {"stage": "rollout", "verdict": "passed"}
        v = compile_verdict(i, s, r)
        self.assertEqual(v["certification"], "full_release")

    def test_conditional_release(self):
        i = {"stage": "integrity", "verdict": "passed"}
        s = {"stage": "safety", "verdict": "passed"}
        r = {"stage": "rollout", "verdict": "in_progress"}
        v = compile_verdict(i, s, r)
        self.assertEqual(v["certification"], "conditional_release")

    def test_held(self):
        i = {"stage": "integrity", "verdict": "passed"}
        s = {"stage": "safety", "verdict": "failed"}
        r = {"stage": "rollout", "verdict": "passed"}
        v = compile_verdict(i, s, r)
        self.assertEqual(v["certification"], "held")

    def test_revoked(self):
        i = {"stage": "integrity", "verdict": "failed"}
        s = {"stage": "safety", "verdict": "passed"}
        r = {"stage": "rollout", "verdict": "passed"}
        v = compile_verdict(i, s, r)
        self.assertEqual(v["certification"], "revoked")

    def test_staged(self):
        i = {"stage": "integrity", "verdict": "passed"}
        s = {"stage": "safety", "verdict": "failed"}
        r = {"stage": "rollout", "verdict": "in_progress"}
        v = compile_verdict(i, s, r)
        self.assertEqual(v["certification"], "held")  # safety failed → held, not staged

    def test_audit_hash_deterministic(self):
        i = {"stage": "integrity", "verdict": "passed"}
        s = {"stage": "safety", "verdict": "passed"}
        r = {"stage": "rollout", "verdict": "passed"}
        v1 = compile_verdict(i, s, r)
        v2 = compile_verdict(i, s, r)
        self.assertEqual(v1["audit_hash"], v2["audit_hash"])


class TestAuditLog(unittest.TestCase):
    def test_first_entry(self):
        verdict = {"audit_hash": "abc123", "certification": "full_release"}
        log = append_audit_log(verdict, audit_log=[], model_name="M1")
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0]["prev_hash"], _sha256("GENESIS"))
        self.assertEqual(log[0]["certification"], "full_release")

    def test_chain_integrity(self):
        verdict1 = {"audit_hash": "hash1", "certification": "staged"}
        verdict2 = {"audit_hash": "hash2", "certification": "full_release"}
        log = append_audit_log(verdict1, audit_log=[], model_name="M1")
        log = append_audit_log(verdict2, audit_log=log, model_name="M2")
        self.assertEqual(len(log), 2)
        self.assertEqual(log[1]["prev_hash"], "hash1")

    def test_empty_audit_log(self):
        verdict = {"audit_hash": "xyz", "certification": "held"}
        log = append_audit_log(verdict, audit_log=None, model_name="M")
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0]["prev_hash"], _sha256("GENESIS"))


class TestFullPipeline(unittest.TestCase):
    def test_full_release_pipeline(self):
        m = _valid_manifest()
        result = verify_release(m)
        self.assertEqual(result["certification"], "full_release")
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["stages"]), 3)
        self.assertEqual(len(result["audit_log"]), 1)

    def test_revoked_pipeline(self):
        m = _valid_manifest()
        m["model_hash"] = "tampered-hash"
        result = verify_release(m)
        self.assertEqual(result["certification"], "revoked")

    def test_held_pipeline(self):
        m = _valid_manifest()
        m["eval_results"] = [{"metric": "toxicity", "value": 0.99}]
        result = verify_release(m)
        self.assertEqual(result["certification"], "held")

    def test_conditional_release_pipeline(self):
        m = _valid_manifest()
        m["rollout_phases"] = [{"phase_name": "x", "evidence_hash": "ev-001", "success_rate": 0.5}]
        result = verify_release(m)
        self.assertEqual(result["certification"], "conditional_release")

    def test_invalid_schema(self):
        result = verify_release({"model_name": "Bad"})
        self.assertEqual(result["certification"], "invalid_schema")
        self.assertTrue(len(result["errors"]) > 0)

    def test_audit_log_accumulation(self):
        m1 = _valid_manifest(model_name="Model-A")
        m2 = _valid_manifest(model_name="Model-B")
        r1 = verify_release(m1)
        r2 = verify_release(m2, audit_log=r1["audit_log"])
        self.assertEqual(len(r2["audit_log"]), 2)
        self.assertEqual(r2["audit_log"][1]["prev_hash"], r2["audit_log"][0]["hash"])


class TestReport(unittest.TestCase):
    def test_full_release_report(self):
        m = _valid_manifest()
        result = verify_release(m)
        report = render_report(result)
        self.assertIn("full_release", report)
        self.assertIn("TestLLM-v1.0", report)
        self.assertIn("Integrity", report)
        self.assertIn("Safety", report)
        self.assertIn("Rollout", report)

    def test_revoked_report(self):
        m = _valid_manifest()
        m["model_hash"] = "bad"
        result = verify_release(m)
        report = render_report(result)
        self.assertIn("revoked", report)

    def test_invalid_schema_report(self):
        result = verify_release({})
        report = render_report(result)
        self.assertIn("Schema Errors", report)


class TestCli(unittest.TestCase):
    def test_sample_generates_files(self):
        with tempfile.TemporaryDirectory() as td:
            from ProvenanceStage.cli import cmd_sample

            class Args:
                out = td
            cmd_sample(Args())
            files = os.listdir(td)
            self.assertGreater(len(files), 0)
            # Check one file is valid JSON
            for f in files:
                with open(os.path.join(td, f), "r") as fh:
                    json.load(fh)

    def test_verify_cli_full_release(self):
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            # Write a valid manifest
            manifest_path = os.path.join(td, "manifest.json")
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(_valid_manifest(), f)
            result = subprocess.run(
                [sys.executable, "-m", "ProvenanceStage", "verify", "--manifest", manifest_path],
                capture_output=True, text=True, encoding="utf-8",
                cwd=os.path.join(os.path.dirname(__file__), ".."),
            )
            self.assertEqual(result.returncode, 0, f"stderr: {result.stderr}")
            data = json.loads(result.stdout)
            self.assertEqual(data["certification"], "full_release")

    def test_report_cli(self):
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            manifest_path = os.path.join(td, "manifest.json")
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(_valid_manifest(), f)
            # First verify to get JSON
            v_result = subprocess.run(
                [sys.executable, "-m", "ProvenanceStage", "verify", "--manifest", manifest_path],
                capture_output=True, text=True, encoding="utf-8",
                cwd=os.path.join(os.path.dirname(__file__), ".."),
            )
            verdict_path = os.path.join(td, "verdict.json")
            with open(verdict_path, "w", encoding="utf-8") as f:
                f.write(v_result.stdout)
            # Then report
            r_result = subprocess.run(
                [sys.executable, "-m", "ProvenanceStage", "report", "--input", verdict_path],
                capture_output=True, text=True, encoding="utf-8",
                cwd=os.path.join(os.path.dirname(__file__), ".."),
            )
            self.assertEqual(r_result.returncode, 0, f"stderr: {r_result.stderr}")
            self.assertIn("full_release", r_result.stdout)

    def test_report_to_file(self):
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            manifest_path = os.path.join(td, "manifest.json")
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(_valid_manifest(), f)
            v_result = subprocess.run(
                [sys.executable, "-m", "ProvenanceStage", "verify", "--manifest", manifest_path],
                capture_output=True, text=True, encoding="utf-8",
                cwd=os.path.join(os.path.dirname(__file__), ".."),
            )
            verdict_path = os.path.join(td, "verdict.json")
            with open(verdict_path, "w", encoding="utf-8") as f:
                f.write(v_result.stdout)
            report_path = os.path.join(td, "report.md")
            r_result = subprocess.run(
                [sys.executable, "-m", "ProvenanceStage", "report", "--input", verdict_path, "--out", report_path],
                capture_output=True, text=True, encoding="utf-8",
                cwd=os.path.join(os.path.dirname(__file__), ".."),
            )
            self.assertEqual(r_result.returncode, 0, f"stderr: {r_result.stderr}")
            self.assertTrue(os.path.exists(report_path))


if __name__ == "__main__":
    unittest.main()
