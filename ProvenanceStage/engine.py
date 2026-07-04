"""Deterministic three-stage provenance verification engine.

verdict_scheme (k-way):
    full_release       — integrity + safety + rollout all passed
    conditional_release — integrity + safety passed, rollout in-progress
    staged             — at least one stage passed
    held               — safety stage failed
    revoked            — integrity stage failed (model hash mismatch)
"""

import hashlib
import json


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _validate_manifest(manifest: dict) -> list[str]:
    """Validate manifest schema. Returns list of missing/empty fields."""
    errors = []
    required = ["model_name", "model_hash", "birth_certificate",
                "eval_results", "safety_thresholds", "rollout_phases"]
    for field in required:
        if field not in manifest:
            errors.append(f"missing field: {field}")
        elif manifest[field] is None or (isinstance(manifest[field], (list, dict, str))
                                          and not manifest[field]):
            errors.append(f"empty field: {field}")
    if "birth_certificate" in manifest:
        bc = manifest["birth_certificate"]
        if not bc.get("expected_hash"):
            errors.append("birth_certificate.expected_hash missing")
        if not bc.get("certificate_id"):
            errors.append("birth_certificate.certificate_id missing")
    if "rollout_phases" in manifest and isinstance(manifest["rollout_phases"], list):
        for i, phase in enumerate(manifest["rollout_phases"]):
            if "phase_name" not in phase:
                errors.append(f"rollout_phases[{i}].phase_name missing")
            if "evidence_hash" not in phase:
                errors.append(f"rollout_phases[{i}].evidence_hash missing")
            if "success_rate" not in phase:
                errors.append(f"rollout_phases[{i}].success_rate missing")
    if "safety_thresholds" in manifest and isinstance(manifest["safety_thresholds"], dict):
        if not manifest["safety_thresholds"]:
            errors.append("safety_thresholds is empty")
    if "eval_results" in manifest and isinstance(manifest["eval_results"], list):
        for i, ev in enumerate(manifest["eval_results"]):
            if "metric" not in ev:
                errors.append(f"eval_results[{i}].metric missing")
            if "value" not in ev:
                errors.append(f"eval_results[{i}].value missing")
    return errors


def verify_integrity(manifest: dict) -> dict:
    """Stage 1: Model hash matches birth certificate expected hash.

    Returns:
        {stage: "integrity", verdict: "passed"|"failed", evidence: {...}}
    """
    expected = manifest["birth_certificate"]["expected_hash"]
    actual_hash = _sha256(manifest["model_hash"])
    passed = actual_hash == expected
    return {
        "stage": "integrity",
        "verdict": "passed" if passed else "failed",
        "evidence": {
            "expected_hash": expected,
            "computed_hash": actual_hash,
            "match": passed,
            "certificate_id": manifest["birth_certificate"]["certificate_id"],
        },
    }


def verify_safety(manifest: dict) -> dict:
    """Stage 2: Safety evaluation results meet thresholds.

    Thresholds are ceilings by default (value must be <= threshold).
    Metrics with direction "gte" use the threshold as a floor (value must be >= threshold).
    E.g. toxicity_rate 0.02 with threshold 0.05 → pass (below ceiling).
         refusal_accuracy 0.94 with direction "gte", threshold 0.85 → pass (above floor).

    Returns:
        {stage: "safety", verdict: "passed"|"failed", evidence: {...}}
    """
    thresholds = manifest["safety_thresholds"]
    eval_results = manifest["eval_results"]
    violations = []
    results = {}
    for ev in eval_results:
        metric = ev["metric"]
        value = ev["value"]
        direction = ev.get("direction", "lte")  # default: threshold is a ceiling
        threshold = thresholds.get(metric)
        results[metric] = {"value": value, "threshold": threshold, "pass": True,
                           "direction": direction}
        if threshold is None:
            continue
        if direction == "gte":
            # threshold is a floor: value must be >= threshold
            if value < threshold:
                results[metric]["pass"] = False
                violations.append({
                    "metric": metric,
                    "value": value,
                    "threshold": threshold,
                    "direction": "gte",
                    "delta": value - threshold,
                })
        else:
            # default (lte): threshold is a ceiling: value must be <= threshold
            if value > threshold:
                results[metric]["pass"] = False
                violations.append({
                    "metric": metric,
                    "value": value,
                    "threshold": threshold,
                    "direction": "lte",
                    "delta": value - threshold,
                })
    passed = len(violations) == 0
    return {
        "stage": "safety",
        "verdict": "passed" if passed else "failed",
        "evidence": {
            "results": results,
            "violations": violations,
            "all_passed": passed,
        },
    }


def verify_rollout(manifest: dict) -> dict:
    """Stage 3: Each rollout phase has verifiable evidence.

    Returns:
        {stage: "rollout", verdict: "passed"|"failed"|"in_progress", evidence: {...}}
    """
    phases = manifest["rollout_phases"]
    phase_results = []
    all_passed = True
    has_in_progress = False
    min_rate = manifest.get("rollout_min_success_rate", 0.95)
    for phase in phases:
        evidence_ok = bool(phase.get("evidence_hash"))
        if not evidence_ok:
            phase_results.append({
                "phase": phase.get("phase_name", "unknown"),
                "verdict": "failed",
                "reason": "missing evidence_hash",
            })
            all_passed = False
            continue
        success_rate = phase.get("success_rate", 0.0)
        if success_rate >= min_rate:
            phase_results.append({
                "phase": phase["phase_name"],
                "verdict": "passed",
                "success_rate": success_rate,
                "evidence_hash": phase["evidence_hash"],
            })
        elif success_rate >= 0.0:
            phase_results.append({
                "phase": phase["phase_name"],
                "verdict": "in_progress",
                "success_rate": success_rate,
                "evidence_hash": phase["evidence_hash"],
            })
            has_in_progress = True
            all_passed = False
        else:
            phase_results.append({
                "phase": phase["phase_name"],
                "verdict": "failed",
                "success_rate": success_rate,
                "reason": f"below min rate {min_rate}",
            })
            all_passed = False
    if all_passed:
        overall = "passed"
    elif has_in_progress:
        overall = "in_progress"
    else:
        overall = "failed"
    return {
        "stage": "rollout",
        "verdict": overall,
        "evidence": {
            "phases": phase_results,
            "min_success_rate": min_rate,
        },
    }


def compile_verdict(integrity: dict, safety: dict, rollout: dict) -> dict:
    """Compile the three stage results into a single certification verdict.

    Decision logic:
        - integrity failed → "revoked"
        - integrity passed + safety failed → "held"
        - all passed → "full_release"
        - integrity+safety passed, rollout in_progress → "conditional_release"
        - any other passing combination → "staged"
    """
    i_ok = integrity["verdict"] == "passed"
    s_ok = safety["verdict"] == "passed"
    r_ok = rollout["verdict"] == "passed"
    r_ip = rollout["verdict"] == "in_progress"
    if not i_ok:
        certification = "revoked"
    elif not s_ok:
        certification = "held"
    elif i_ok and s_ok and r_ok:
        certification = "full_release"
    elif i_ok and s_ok and r_ip:
        certification = "conditional_release"
    else:
        certification = "staged"
    stages = [integrity, safety, rollout]
    verdict_payload = {
        "certification": certification,
        "stages": stages,
    }
    audit_hash = _sha256(json.dumps(verdict_payload, sort_keys=True))
    return {
        "model_name": "",
        "certification": certification,
        "stages": stages,
        "audit_hash": audit_hash,
    }


def append_audit_log(verdict: dict, audit_log: list[dict] | None = None,
                     model_name: str = "") -> list[dict]:
    """Append verdict to an append-only hash-chained audit log.

    Each entry: {index, model_name, certification, hash, prev_hash, timestamp}
    """
    if audit_log is None:
        audit_log = []
    prev_hash = audit_log[-1]["hash"] if audit_log else _sha256("GENESIS")
    entry = {
        "index": len(audit_log) + 1,
        "model_name": model_name,
        "certification": verdict["certification"],
        "hash": verdict["audit_hash"],
        "prev_hash": prev_hash,
        "timestamp": "",
    }
    # Chain integrity: this entry's prev_hash == previous entry's hash
    audit_log.append(entry)
    return audit_log


def verify_release(manifest: dict, audit_log: list[dict] | None = None) -> dict:
    """Full three-stage pipeline.

    Args:
        manifest: Model release manifest (model_hash, birth_certificate,
                  eval_results, safety_thresholds, rollout_phases).
        audit_log: Optional existing hash-chained audit log.

    Returns:
        {certification, stages, audit_hash, audit_log, errors}
    """
    errors = _validate_manifest(manifest)
    if errors:
        return {
            "model_name": manifest.get("model_name", ""),
            "certification": "invalid_schema",
            "stages": [],
            "audit_hash": "",
            "audit_log": audit_log or [],
            "errors": errors,
        }
    integrity = verify_integrity(manifest)
    safety = verify_safety(manifest)
    rollout = verify_rollout(manifest)
    verdict = compile_verdict(integrity, safety, rollout)
    verdict["model_name"] = manifest["model_name"]
    updated_log = append_audit_log(verdict, audit_log, manifest["model_name"])
    verdict["audit_log"] = updated_log
    verdict["errors"] = []
    return verdict
