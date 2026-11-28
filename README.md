
# AI-Infra-Security-Auditor (v3.0)

A deterministic SAST, Cross-File Call Graph Tracer, and Mathematical Risk Scoring engine designed to audit AI/ML frameworks and RAG pipelines.

## Key Features & Architecture
- **Cross-File Call Graph Taint Tracer:** Links untrusted parameters across modules to dangerous sinks (`CWE-502`, `CWE-94`, `CWE-78`, `CWE-918`).
- **Sanitizer-Aware Tracking:** Suppresses false positives via validation guards and hardcoded constants.
- **Mathematical Risk Scoring:** Utilizes 4D unit hypersphere mapping, Pythagoras, Cauchy–Schwarz, AM–GM bounds, and Jensen–Shannon entropy.
- **Safe Config Rollback:** Automatically backs up and restores `config.json` via `config.backup.json` and `config.default.json`.

## Quick Start
```bash
python run_audit.py --target ./path_to_ai_repo > audit_report.md
python run_audit.py --target ./path_to_ai_repo --include-tests
python run_audit.py --target . --rollback-config
```

git add .
git commit -m "Update README for v3.0 Cross-File Call Graph and Safe Config Rollback"
git push
