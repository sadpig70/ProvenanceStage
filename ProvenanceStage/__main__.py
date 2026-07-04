"""ProvenanceStage — Staged AI Model Release Provenance Verifier.

Usage:
    python -m ProvenanceStage sample [--out examples/]
    python -m ProvenanceStage verify --manifest examples/valid_full_release_manifest.json
    python -m ProvenanceStage report --input verdict.json [--out report.md]
"""

from ProvenanceStage.cli import main

if __name__ == "__main__":
    main()
