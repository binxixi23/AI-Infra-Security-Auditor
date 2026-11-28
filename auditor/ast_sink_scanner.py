import ast

class AISecurityASTVisitor(ast.NodeVisitor):
    """
    Bộ phân tích tĩnh AST tích hợp:
    1. Constant Propagation: Bỏ qua các biến được gán chuỗi hằng cố định.
    2. Parameter & Attribute Taint Tracking: Đánh dấu mức độ ưu tiên cao khi
       dữ liệu nguy hiểm đi trực tiếp từ tham số hàm hoặc thuộc tính `self.*`.
    """
    def __init__(self, filename, source_lines):
        self.filename = filename
        self.source_lines = source_lines
        self.findings = []
        self.local_constants = {}
        self.current_func_params = set()

    def visit_FunctionDef(self, node):
        # Lưu lại danh sách các tham số đầu vào của hàm hiện tại (Source)
        prev_params = self.current_func_params
        prev_consts = self.local_constants.copy()

        self.current_func_params = {
            arg.arg for arg in node.args.args if arg.arg not in {"self", "cls"}
        }
        self.generic_visit(node)

        # Khôi phục ngữ cảnh sau khi duyệt xong hàm
        self.current_func_params = prev_params
        self.local_constants = prev_consts

    def visit_Assign(self, node):
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.local_constants[target.id] = node.value.value
        self.generic_visit(node)

    def _is_tainted_from_input(self, ast_node):
        """Kiểm tra xem biểu thức truyền vào Sink có chứa tham số hàm hoặc thuộc tính self.* không"""
        for subnode in ast.walk(ast_node):
            if isinstance(subnode, ast.Name) and subnode.id in self.current_func_params:
                return True, f"parameter `{subnode.id}`"
            if isinstance(subnode, ast.Attribute) and isinstance(subnode.value, ast.Name) and subnode.value.id == "self":
                return True, f"attribute `self.{subnode.attr}`"
        return False, None

    def _add_finding(self, node, cwe_id, base_severity, title, remediation, arg_nodes=None):
        lineno = getattr(node, "lineno", 0)
        context_start = max(0, lineno - 15)
        context_block = "\n".join(self.source_lines[context_start:lineno]).lower()
        if "do not open security advisories" in context_block or "nosec" in context_block:
            return

        taint_source = None
        if arg_nodes:
            for arg in arg_nodes:
                is_tainted, src_name = self._is_tainted_from_input(arg)
                if is_tainted:
                    taint_source = src_name
                    break

        severity = f"{base_severity} (TAINTED)" if taint_source else base_severity
        detail_title = f"{title} [Flow from {taint_source}]" if taint_source else title

        self.findings.append({
            "file": self.filename,
            "line": lineno,
            "cwe": cwe_id,
            "severity": severity,
            "title": detail_title,
            "remediation": remediation
        })

    def visit_Call(self, node):
        func_name = self._get_full_func_name(node.func)

        # 1. CWE-502: Unsafe Deserialization
        if func_name in {"pickle.loads", "pickle.load", "dill.loads", "dill.load", "joblib.load"}:
            self._add_finding(
                node, "CWE-502", "CRITICAL",
                f"Unsafe deserialization via `{func_name}()`",
                "Replace with `safetensors` or strict JSON schema parsing.",
                arg_nodes=node.args
            )

        if func_name == "torch.load":
            has_weights_only = any(
                kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if not has_weights_only:
                self._add_finding(
                    node, "CWE-502", "HIGH",
                    "`torch.load()` invoked without `weights_only=True`",
                    "Enforce `weights_only=True` or migrate weights to `safetensors`.",
                    arg_nodes=node.args
                )

        if func_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "SafeLoader" in self._get_full_func_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                self._add_finding(
                    node, "CWE-502", "HIGH",
                    "`yaml.load()` invoked without `SafeLoader`",
                    "Use `yaml.safe_load()` instead of `yaml.load()`.",
                    arg_nodes=node.args
                )

        # 2. CWE-94 / CWE-78: Dynamic Code / Command Execution
        if func_name in {"eval", "exec"}:
            self._add_finding(
                node, "CWE-94", "CRITICAL",
                f"Dynamic code execution via `{func_name}()`",
                "Remove `eval/exec` or isolate inside an ephemeral, network-disabled sandbox.",
                arg_nodes=node.args
            )

        if func_name in {"os.system", "subprocess.Popen", "subprocess.call", "subprocess.run"}:
            has_shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if has_shell_true or func_name == "os.system":
                self._add_finding(
                    node, "CWE-78", "HIGH",
                    f"Command injection risk with shell enabled in `{func_name}()`",
                    "Use `subprocess.run([...], shell=False)` with validated argument lists.",
                    arg_nodes=node.args
                )

        # 3. CWE-918: SSRF with Dynamic URL
        if func_name in {"requests.get", "requests.post", "urllib.request.urlopen", "httpx.get", "httpx.post"}:
            if node.args:
                first_arg = node.args[0]
                is_hardcoded = isinstance(first_arg, ast.Constant)
                is_known_const_var = isinstance(first_arg, ast.Name) and (first_arg.id in self.local_constants)
                if not is_hardcoded and not is_known_const_var:
                    self._add_finding(
                        node, "CWE-918", "MEDIUM",
                        f"Potential SSRF in `{func_name}()` with dynamic URL input",
                        "Validate domain allowlist and block private/link-local IP ranges before requesting.",
                        arg_nodes=[first_arg]
                    )

        self.generic_visit(node)

    def _get_full_func_name(self, node):
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            parent = self._get_full_func_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

def scan_python_file(filepath):
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            source = f.read()
        source_lines = source.splitlines()
        tree = ast.parse(source, filename=filepath)
        visitor = AISecurityASTVisitor(filepath, source_lines)
        visitor.visit(tree)
        return visitor.findings
    except (SyntaxError, UnicodeDecodeError):
        return []
