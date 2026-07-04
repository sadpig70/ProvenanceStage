"""ProvenanceStage — Staged AI Model Release Provenance Verifier.

Certifies whether an AI model release has passed all three provenance stages:
    1. Integrity  — model hash matches birth certificate
    2. Safety     — safety evaluation results exceed thresholds
    3. Rollout    — each rollout phase carries verifiable evidence

Recombination: GenCert (prove once, inherit forever) + ReleaseMesh (staged rollout)
               + ADPR (hash-only provenance log).
"""

from ProvenanceStage.engine import verify_release
from ProvenanceStage.report import render_report

__all__ = ["verify_release", "render_report"]
__version__ = "1.0.0"
