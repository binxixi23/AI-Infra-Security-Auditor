powershell -command "@'
# AI-Infra-Security-Auditor

A deterministic Static Application Security Testing (SAST) & Mathematical Risk Scoring engine engineered to audit open-source AI/ML frameworks, multi-agent orchestrators, and RAG pipelines.

## Core Architecture & Mathematical Foundations

Unlike traditional regex scanners, this engine combines **AST Boundary Taint Tracking** with **Geometric & Information-Theoretic Invariants**:

1. **Boundary Source-to-Sink Taint Tracking (Meet-in-the-Middle):** Traces untrusted entry points (function parameters & `self.*` attributes) flowing into critical execution sinks (`CWE-502`, `CWE-94`, `CWE-78`, `CWE-918`) while eliminating hardcoded constant false positives.
2. **Unit Circle Vector Alignment (Pythagoras + Cauchy–Schwarz + Triangle Inequality):** Maps each source file onto a 4D unit hypersphere to measure total risk magnitude ($\|\vec{v}\|$) and cosine directional alignment ($\cos\theta$) against known CVE structural templates.
3. **AM–GM Defense Balance Ratio:** Computes the Geometric-to-Arithmetic Mean ratio ($\sqrt{ab} / \frac{a+b}{2}$) between external input surfaces and validation sanitizers to detect unguarded attack surfaces.
4. **Black-Box Partitioning & Jensen Shannon Entropy:** Audits embedded opaque strings and encoded payloads via logarithmic convexity bounds to flag covert data injection or hardcoded secrets.
5. **Constant-Memory Streaming Execution:** Processes large codebases in bounded chunks to prevent memory exhaustion on multi-thousand-file repositories.

## Quick Start

```bash
# Audit any AI/ML repository and generate a Markdown report
python run_audit.py --target ./path_to_ai_repo > audit_report.md

# Include unit/integration test suites in the scan
python run_audit.py --target ./path_to_ai_repo --include-tests
```
'@ | Out-File -FilePath README.md -Encoding utf8"
