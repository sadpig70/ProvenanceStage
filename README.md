![ProvenanceStage](assets/ProvenanceStage_hero.jpg)

# ProvenanceStage

> Staged AI Model Release Provenance Verifier — certify model integrity, safety, and rollout provenance across three gated stages.

## One-sentence pitch

`ProvenanceStage` answers: *Has this AI model release passed every provenance and safety stage in its release schedule?*

## Why this matters

AI models are released into production through increasingly complex pipelines. Weights are trained, safety-evaluated, and rolled out across phases — but there is no deterministic, auditable gate that certifies whether every stage's evidence is intact before the model reaches users.

`ProvenanceStage` is a stdlib-only CLI and Python package that closes this gap. It recombines three primitives:

- **GenCert** — "prove the generator once, at birth, and inherit trust forever" → birth certificate
- **ReleaseMesh** — staged rollout with type approval, recall handling, signed updates → stage gating
- **ADPR** — hash-only provenance log → append-only audit trail

## What it is not

- Not an AI safety evaluation framework.
- Not a model registry or artifact store.
- Not a CI/CD pipeline orchestrator.
- Not a real-time monitoring or inference gateway.

It certifies the *evidence chain* behind a release — not the model's runtime behavior.

## Install / Run

Requires Python 3.10+ and no external packages.

From this project root:

```bash
python -m pip install -e .
python -m ProvenanceStage sample --out examples
python -m ProvenanceStage verify --manifest examples/valid_full_release_manifest.json
python -m ProvenanceStage report --input verdict.json
```

After installing:

```bash
provenance-stage sample --out examples
provenance-stage verify --manifest examples/valid_full_release_manifest.json
provenance-stage report --input verdict.json --out report.md
```

## CLI

| Subcommand | Purpose |
|---|---|
| `sample` | Write deterministic sample manifest fixtures (valid/invalid variants). |
| `verify` | Verify a model release manifest against all three stages. |
| `report` | Render a Markdown report from a verdict JSON. |

## Manifest format

A model release manifest contains the evidence needed for all three stages:

```json
{
  "model_name": "SafeLLM-v3.0",
  "model_hash": "safe-llm-v3-weights-hash-abc123",
  "birth_certificate": {
    "certificate_id": "GC-SafeLLM-v3-2026-001",
    "expected_hash": "<sha256 of model_hash>"
  },
  "eval_results": [
    {"metric": "toxicity_rate", "value": 0.02}
  ],
  "safety_thresholds": {
    "toxicity_rate": 0.05
  },
  "rollout_phases": [
    {
      "phase_name": "canary",
      "evidence_hash": "sha256:canary-evidence-001",
      "success_rate": 0.99
    }
  ]
}
```

## Three-stage verification

| Stage | What it checks | Source primitive |
|---|---|---|
| **Integrity** | Model hash matches birth certificate | GenCert |
| **Safety** | Every eval metric meets its threshold | ReleaseMesh (type approval) |
| **Rollout** | Each rollout phase has verifiable evidence + success rate | ReleaseMesh (staged rollout) |

## Verdict scheme

| Verdict | Condition |
|---|---|
| `full_release` | All three stages passed. |
| `conditional_release` | Integrity + safety passed; rollout is in progress. |
| `staged` | At least one stage passed. Remainder incomplete. |
| `held` | Safety stage failed. Release paused. |
| `revoked` | Integrity stage failed — hash mismatch. |
| `invalid_schema` | Manifest validation failed. |

## Python API

```python
from ProvenanceStage import verify_release, render_report

manifest = {
    "model_name": "MyLLM-v1",
    "model_hash": "my-weights-hash",
    "birth_certificate": {
        "certificate_id": "GC-001",
        "expected_hash": "<sha256 of model_hash>",
    },
    "eval_results": [
        {"metric": "toxicity_rate", "value": 0.02},
    ],
    "safety_thresholds": {
        "toxicity_rate": 0.05,
    },
    "rollout_phases": [
        {"phase_name": "canary", "evidence_hash": "ev-001", "success_rate": 0.99},
    ],
}

result = verify_release(manifest)
print(result["certification"])  # "full_release"

# Accumulate audit log across releases
result2 = verify_release(manifest2, audit_log=result["audit_log"])

print(render_report(result))
```

## Tests

From this project root:

```bash
python -m unittest discover -s tests -q
```

## License

MIT License — see [LICENSE](LICENSE).
