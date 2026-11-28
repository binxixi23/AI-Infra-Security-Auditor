
import argparse
import os
import re
from auditor.ast_sink_scanner import scan_python_file
from auditor.call_graph_tracer import CrossFileCallGraph
from auditor.config_manager import SafeConfigManager
from auditor.mathematical_risk_engine import MathematicalRiskEngine

def count_sanitizers_and_inputs(source_code):
    inputs = len(re.findall(r"\bdef\s+\w+\s*\([^)]+\)", source_code))
    sanitizers = len(re.findall(r"\b(validate|sanitize|escape|safe_load|weights_only|allowlist|ip_address|parse_url)\b", source_code))
    return inputs, sanitizers

def audit_directory_streaming(target_dir, include_tests=False, rollback=False):
    cfg_mgr = SafeConfigManager()
    if rollback:
        cfg_mgr.rollback_to_default()
        print("[CONFIG] Restored config.json to default baseline (config.default.json).")

    active_cfg = cfg_mgr.load_active_config()
    chunk_size = active_cfg.get("streaming_chunk_size", 200)
    math_engine = MathematicalRiskEngine(weights_dict=active_cfg.get("cve_reference_weights"))
    call_graph = CrossFileCallGraph()

    all_findings = []
    file_risk_profiles = []
    files_scanned = 0

    skip_dirs = {".git", "__pycache__", "venv", ".venv", "node_modules"}
    if not include_tests:
        skip_dirs.update({"tests", "test", "testing", "examples", "docs"})

    def file_stream():
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d.lower() not in skip_dirs]
            for file in files:
                if not include_tests and (file.startswith("test_") or file.endswith("_test.py")):
                    continue
                if file.endswith(".py"):
                    yield os.path.join(root, file)

    batch = []
    for filepath in file_stream():
        call_graph.index_file(filepath)
        batch.append(filepath)
        if len(batch) >= chunk_size:
            files_scanned += _process_chunk(batch, math_engine, all_findings, file_risk_profiles)
            batch.clear()

    if batch:
        files_scanned += _process_chunk(batch, math_engine, all_findings, file_risk_profiles)
        batch.clear()

    cross_chains = call_graph.find_cross_function_chains()
    file_risk_profiles.sort(key=lambda x: x["metrics"]["risk_score"], reverse=True)
    return files_scanned, all_findings, file_risk_profiles[:10], cross_chains

def _process_chunk(batch, math_engine, all_findings, file_risk_profiles):
    count = 0
    for filepath in batch:
        count += 1
        findings = scan_python_file(filepath)
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                code = f.read()
        except Exception:
            continue

        tainted_count = sum(1 for item in findings if "TAINTED" in item["severity"])
        inputs, sanitizers = count_sanitizers_and_inputs(code)
        max_indent = max((len(line) - len(line.lstrip()) for line in code.splitlines() if line.strip()), default=0) // 4

        if findings or tainted_count > 0:
            all_findings.extend(findings)
            metrics = math_engine.evaluate_geometric_risk_vector(
                tainted_sinks=tainted_count,
                total_inputs=inputs,
                sanitizers=sanitizers,
                max_depth=max_indent,
                code_text=code
            )
            file_risk_profiles.append({"file": filepath, "metrics": metrics})
    return count

def print_markdown_report(target_dir, files_scanned, findings, top_risk_files, cross_chains):
    print(f"# Mathematical & Cross-File AST Security Audit Report: `{target_dir}`")
    print(f"- **Production Files Scanned (Streaming Chunks):** {files_scanned}")
    print(f"- **Intra-Function Sinks Flagged:** {len(findings)}")
    print(f"- **Cross-Function Taint Chains (`Hàm A -> Hàm B -> Sink`):** {len(cross_chains)}\n")

    if cross_chains:
        print("## 1. Cross-Function & Cross-File Call Graph Taint Chains")
        print("| Caller (Hàm A) | Callee (Hàm B) | Sink Target | Taint Flow Path |")
        print("| :--- | :--- | :--- | :--- |")
        for ch in cross_chains:
            print(f"| `{ch['caller']}` (`{ch['caller_loc']}`) | `{ch['callee']}` | `{ch['sink']}` (`{ch['sink_loc']}`) | `{ch['flow']}` |")
        print()

    if top_risk_files:
        print("## 2. Geometric Risk Ranking (Configurable Vector Weights)")
        print("| File | Risk Score | Pythagoras Norm | Cosine Alignment | AM-GM Balance | Blackbox Entropy |")
        print("| :--- | :---: | :---: | :---: | :---: | :---: |")
        for entry in top_risk_files:
            m = entry["metrics"]
            print(f"| `{entry['file']}` | **{m['risk_score']}** | {m['pythagoras_norm']} | {m['cosine_alignment']} | {m['am_gm_balance']} | {m['blackbox_entropy']} |")
        print()

    if not findings:
        print("No high-risk static sinks detected in production code.")
        return

    print("## 3. Intra-Function Boundary Source-to-Sink Detections")
    print("| Severity | CWE ID | File & Line | Vulnerability Pattern | Recommended Remediation |")
    print("| :---: | :---: | :--- | :--- | :--- |")
    for item in findings:
        loc = f"`{item['file']}:{item['line']}`"
        print(f"| **{item['severity']}** | {item['cwe']} | {loc} | {item['title']} | {item['remediation']} |")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AI Infrastructure Mathematical & Cross-File AST Security Auditor")
    parser.add_argument("--target", type=str, default=".", help="Target source directory")
    parser.add_argument("--include-tests", action="store_true", help="Include test directories")
    parser.add_argument("--rollback-config", action="store_true", help="Restore config.json to default baseline")
    args = parser.parse_args()

    scanned, results, top_files, chains = audit_directory_streaming(
        args.target, include_tests=args.include_tests, rollback=args.rollback_config
    )
    print_markdown_report(args.target, scanned, results, top_files, chains)

