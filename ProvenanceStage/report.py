"""Markdown report renderer for ProvenanceStage verdicts."""


def render_report(verdict: dict) -> str:
    """Render a human-readable Markdown report from a verdict dict.

    Args:
        verdict: Output of verify_release().

    Returns:
        Markdown-formatted report string.
    """
    model = verdict.get("model_name", "Unknown Model")
    cert = verdict["certification"]
    stages = verdict.get("stages", [])
    audit_hash = verdict.get("audit_hash", "")
    errors = verdict.get("errors", [])

    lines = [
        f"# ProvenanceStage -- Release Certification Report",
        "",
        f"**Model**: `{model}`",
        f"**Certification**: `{cert}`",
        f"**Audit Hash**: `{audit_hash}`",
        "",
    ]

    if errors:
        lines.append("## Schema Errors")
        lines.append("")
        for err in errors:
            lines.append(f"- `{err}`")
        lines.append("")
        return "\n".join(lines)

    lines.append("## Stage Results")
    lines.append("")
    stage_names = {
        "integrity": "1. Integrity (Birth Certificate)",
        "safety": "2. Safety (Evaluation Thresholds)",
        "rollout": "3. Rollout (Phased Evidence)",
    }
    for stage in stages:
        name = stage_names.get(stage["stage"], stage["stage"])
        verdict_status = stage["verdict"].upper()
        lines.append(f"### {name} — `{verdict_status}`")
        lines.append("")
        evidence = stage.get("evidence", {})
        if stage["stage"] == "integrity":
            lines.append(f"- Expected hash: `{evidence.get('expected_hash', '')}`")
            lines.append(f"- Computed hash: `{evidence.get('computed_hash', '')}`")
            lines.append(f"- Match: **{evidence.get('match', False)}**")
            lines.append(f"- Certificate ID: `{evidence.get('certificate_id', '')}`")
        elif stage["stage"] == "safety":
            results = evidence.get("results", {})
            for metric, info in results.items():
                status = "PASS" if info["pass"] else "FAIL"
                lines.append(f"- `{metric}`: {info['value']} (threshold {info['threshold']}) — **{status}**")
            viols = evidence.get("violations", [])
            if viols:
                lines.append("")
                lines.append("**Violations:**")
                for v in viols:
                    lines.append(f"- `{v['metric']}`: {v['value']} < {v['threshold']} (delta: {v['delta']})")
        elif stage["stage"] == "rollout":
            phases = evidence.get("phases", [])
            for ph in phases:
                sr = ph.get("success_rate", "N/A")
                eh = ph.get("evidence_hash", "")
                v = ph.get("verdict", "unknown").upper()
                lines.append(f"- `{ph['phase']}`: success_rate={sr}, evidence=`{eh[:12]}...` — **{v}**")
            min_rate = evidence.get("min_success_rate", 0.95)
            lines.append(f"- Min success rate: {min_rate}")
        lines.append("")

    lines.append("## Certification Decision")
    lines.append("")
    cert_descriptions = {
        "full_release": "All three stages passed. Model is certified for full release.",
        "conditional_release": "Integrity and safety passed. Rollout is in progress. Conditional release authorized.",
        "staged": "At least one stage passed. Release is in progress. Remaining stages must be completed.",
        "held": "Safety stage failed. Release is paused until safety thresholds are met.",
        "revoked": "Integrity stage failed — model hash does not match birth certificate. Release is revoked.",
        "invalid_schema": "Manifest validation failed. See schema errors above.",
    }
    desc = cert_descriptions.get(cert, "Unknown certification.")
    lines.append(desc)
    lines.append("")

    return "\n".join(lines)
