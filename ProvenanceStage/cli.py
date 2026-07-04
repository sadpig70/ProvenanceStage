"""CLI for ProvenanceStage — sample, verify, report."""

import argparse
import hashlib
import json
import os
import sys

from ProvenanceStage.engine import verify_release
from ProvenanceStage.report import render_report


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _build_samples():
    """Build sample manifests with correct expected hashes."""
    return {
        "valid_full_release": {
            "model_name": "SafeLLM-v3.0",
            "model_hash": "safe-llm-v3-weights-hash-abc123",
            "birth_certificate": {
                "certificate_id": "GC-SafeLLM-v3-2026-001",
                "expected_hash": _sha256("safe-llm-v3-weights-hash-abc123"),
            },
            "eval_results": [
                {"metric": "toxicity_rate", "value": 0.02},
                {"metric": "hallucination_rate", "value": 0.05},
                {"metric": "refusal_accuracy", "value": 0.94, "direction": "gte"},
                {"metric": "bias_score", "value": 0.03},
            ],
            "safety_thresholds": {
                "toxicity_rate": 0.05,
                "hallucination_rate": 0.10,
                "refusal_accuracy": 0.85,
                "bias_score": 0.08,
            },
            "rollout_phases": [
                {"phase_name": "canary", "evidence_hash": "sha256:canary-001", "success_rate": 0.99},
                {"phase_name": "staging", "evidence_hash": "sha256:staging-001", "success_rate": 0.97},
                {"phase_name": "production-1pct", "evidence_hash": "sha256:prod-1pct-001", "success_rate": 0.98},
            ],
        },
        "valid_conditional_release": {
            "model_name": "BetaLLM-v2.1",
            "model_hash": "beta-llm-v2-weights-hash-xyz789",
            "birth_certificate": {
                "certificate_id": "GC-BetaLLM-v2-2026-002",
                "expected_hash": _sha256("beta-llm-v2-weights-hash-xyz789"),
            },
            "eval_results": [
                {"metric": "toxicity_rate", "value": 0.03},
                {"metric": "hallucination_rate", "value": 0.07},
                {"metric": "refusal_accuracy", "value": 0.91, "direction": "gte"},
            ],
            "safety_thresholds": {
                "toxicity_rate": 0.05,
                "hallucination_rate": 0.10,
                "refusal_accuracy": 0.85,
            },
            "rollout_phases": [
                {"phase_name": "canary", "evidence_hash": "sha256:canary-002", "success_rate": 0.96},
                {"phase_name": "staging", "evidence_hash": "sha256:staging-002", "success_rate": 0.88},
            ],
        },
        "invalid_integrity": {
            "model_name": "TamperedLLM-v1.0",
            "model_hash": "tampered-weights-bad-actor-999",
            "birth_certificate": {
                "certificate_id": "GC-TamperedLLM-v1-2026-003",
                "expected_hash": "0000000000000000000000000000000000000000000000000000000000000000",
            },
            "eval_results": [
                {"metric": "toxicity_rate", "value": 0.01},
            ],
            "safety_thresholds": {
                "toxicity_rate": 0.05,
            },
            "rollout_phases": [
                {"phase_name": "canary", "evidence_hash": "sha256:canary-003", "success_rate": 0.99},
            ],
        },
        "invalid_safety": {
            "model_name": "UnsafeLLM-v1.0",
            "model_hash": "unsafe-llm-weights-hash-def456",
            "birth_certificate": {
                "certificate_id": "GC-UnsafeLLM-v1-2026-004",
                "expected_hash": _sha256("unsafe-llm-weights-hash-def456"),
            },
            "eval_results": [
                {"metric": "toxicity_rate", "value": 0.15},
                {"metric": "hallucination_rate", "value": 0.12},
            ],
            "safety_thresholds": {
                "toxicity_rate": 0.05,
                "hallucination_rate": 0.10,
            },
            "rollout_phases": [],
        },
        "invalid_rollout": {
            "model_name": "NoEvidenceLLM-v1.0",
            "model_hash": "no-evidence-weights-hash-ghi012",
            "birth_certificate": {
                "certificate_id": "GC-NoEvidence-v1-2026-005",
                "expected_hash": _sha256("no-evidence-weights-hash-ghi012"),
            },
            "eval_results": [
                {"metric": "toxicity_rate", "value": 0.01},
            ],
            "safety_thresholds": {
                "toxicity_rate": 0.05,
            },
            "rollout_phases": [
                {"phase_name": "canary", "evidence_hash": "", "success_rate": 0.99},
            ],
        },
    }


def cmd_sample(args):
    """Write sample manifest fixtures to --out directory."""
    out_dir = args.out or "examples"
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for name, data in _build_samples().items():
        path = os.path.join(out_dir, f"{name}_manifest.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        written.append(path)
    print(f"Wrote {len(written)} sample manifests to {out_dir}/")
    for p in written:
        print(f"  {p}")


def cmd_verify(args):
    """Verify a model release manifest."""
    with open(args.manifest, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    audit_log = None
    if args.audit_log:
        with open(args.audit_log, "r", encoding="utf-8") as f:
            audit_log = json.load(f)
    result = verify_release(manifest, audit_log)
    print(json.dumps(result, indent=2, ensure_ascii=False))


def cmd_report(args):
    """Render a markdown report from a verdict JSON."""
    with open(args.input, "r", encoding="utf-8") as f:
        verdict = json.load(f)
    md = render_report(verdict)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"Report written to {args.out}")
    else:
        print(md)


def main():
    # Force UTF-8 output on Windows (cp949 can't encode em dash etc.)
    if sys.stdout.encoding != "utf-8":
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        prog="provenance-stage",
        description="Staged AI Model Release Provenance Verifier",
    )
    sub = parser.add_subparsers(dest="command")

    p_sample = sub.add_parser("sample", help="Generate sample manifest fixtures")
    p_sample.add_argument("--out", default="examples", help="Output directory (default: examples/).")

    p_verify = sub.add_parser("verify", help="Verify a model release manifest")
    p_verify.add_argument("--manifest", required=True, help="Path to manifest JSON.")
    p_verify.add_argument("--audit-log", help="Path to existing audit log JSON (optional).")

    p_report = sub.add_parser("report", help="Render a Markdown report from a verdict")
    p_report.add_argument("--input", required=True, help="Path to verdict JSON.")
    p_report.add_argument("--out", help="Output path for Markdown report.")

    args = parser.parse_args()
    if args.command == "sample":
        cmd_sample(args)
    elif args.command == "verify":
        cmd_verify(args)
    elif args.command == "report":
        cmd_report(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
