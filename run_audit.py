import argparse
import os
import re
from auditor.ast_sink_scanner import scan_python_file
from auditor.mathematical_risk_engine import MathematicalRiskEngine

def count_sanitizers_and_inputs(source_code):
    """Đếm số điểm nhận dữ liệu đầu vào (Source) và số hàm kiểm tra/lọc (Sanitizer)"""
    inputs = len(re.findall(r"\bdef\s+\w+\s*\([^)]+\)", source_code))
    sanitizers = len(re.findall(r"\b(validate|sanitize|escape|safe_load|weights_only|allowlist|ip_address|parse_url)\b", source_code))
    return inputs, sanitizers

def audit_directory_streaming(target_dir, chunk_size=200, include_tests=False):
    """
    Phân vùng không gian mã nguồn theo luồng (Streaming Partitioning)
    để quét hàng nghìn file mà không bao giờ tràn bộ nhớ RAM.
    """
    math_engine = MathematicalRiskEngine()
    all_findings = []
    file_risk_profiles = []
    files_scanned = 0

    skip_dirs = {".git", "__pycache__", "venv", ".venv", "node_modules"}
    if not include_tests:
        skip_dirs.update({"tests", "test", "testing", "examples", "docs"})

    # Tạo luồng duyệt file (Generator) thay vì nạp toàn bộ vào RAM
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
        batch.append(filepath)
        if len(batch) >= chunk_size:
            files_scanned += _process_chunk(batch, math_engine, all_findings, file_risk_profiles)
            batch.clear()  # Giải phóng RAM sau mỗi phân vùng

    if batch:
        files_scanned += _process_chunk(batch, math_engine, all_findings, file_risk_profiles)
        batch.clear()

    # Sắp xếp các file có điểm hội tụ hình học cao nhất lên đầu
    file_risk_profiles.sort(key=lambda x: x["metrics"]["risk_score"], reverse=True)
    return files_scanned, all_findings, file_risk_profiles[:10]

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

def print_markdown_report(target_dir, files_scanned, findings, top_risk_files):
    print(f"# Mathematical & AST Security Audit Report: `{target_dir}`")
    print(f"- **Production Files Scanned (Streaming Chunks):** {files_scanned}")
    print(f"- **Actionable Security Sinks Flagged:** {len(findings)}\n")

    if top_risk_files:
        print("## 1. Geometric Risk Ranking (Pythagoras + Cauchy-Schwarz + AM-GM + Jensen)")
        print("| File | Risk Score | Pythagoras Norm | Cosine Alignment | AM-GM Balance | Blackbox Entropy |")
        print("| :--- | :---: | :---: | :---: | :---: | :---: |")
        for entry in top_risk_files:
            m = entry["metrics"]
            print(f"| `{entry['file']}` | **{m['risk_score']}** | {m['pythagoras_norm']} | {m['cosine_alignment']} | {m['am_gm_balance']} | {m['blackbox_entropy']} |")
        print()

    if not findings:
        print("No high-risk static sinks detected in production code.")
        return

    print("## 2. Boundary Source-to-Sink Taint Detections")
    print("| Severity | CWE ID | File & Line | Vulnerability Pattern | Recommended Remediation |")
    print("| :---: | :---: | :--- | :--- | :--- |")
    for item in findings:
        loc = f"`{item['file']}:{item['line']}`"
        print(f"| **{item['severity']}** | {item['cwe']} | {loc} | {item['title']} | {item['remediation']} |")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AI Infrastructure Mathematical & AST Security Auditor")
    parser.add_argument("--target", type=str, default=".", help="Target source directory")
    parser.add_argument("--include-tests", action="store_true", help="Include test directories")
    args = parser.parse_args()

    scanned, results, top_files = audit_directory_streaming(args.target, include_tests=args.include_tests)
    print_markdown_report(args.target, scanned, results, top_files)
