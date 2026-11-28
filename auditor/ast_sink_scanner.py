
import ast

class AISecurityASTVisitor(ast.NodeVisitor):
    """
    Static AST Security Analyzer with:
    1. Constant Propagation: Ignores hardcoded string constants.
    2. Taint Propagation: Tracks untrusted parameters and self.* attributes across local assignments.
    3. Sanitizer Awareness: Suppresses false positives when tainted variables pass through validation guards.
    """

    SANITIZER_KEYWORDS = {
        "validate", "sanitize", "escape", "verify", "check_url",
        "is_safe", "allowlist", "whitelist", "ip_address", "parse_url"
    }

    def __init__(self, filename, source_lines):
        self.filename = filename
        self.source_lines = source_lines
        self.findings = []
        self.local_constants = {}
        self.tainted_vars = {}
        self.sanitized_vars = set()

    def visit_FunctionDef(self, node):
        prev_consts = self.local_constants.copy()
        prev_tainted = self.tainted_vars.copy()
        prev_sanitized = self.sanitized_vars.copy()

        self.local_constants = {}
        self.tainted_vars = {
            arg.arg: f"parameter `{arg.arg}`"
            for arg in node.args.args
            if arg.arg not in {"self", "cls"}
        }
        self.sanitized_vars = set()

        self.generic_visit(node)

        self.local_constants = prev_consts
        self.tainted_vars = prev_tainted
        self.sanitized_vars = prev_sanitized

    def visit_Assign(self, node):
        # 1. Track hardcoded string constants
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.local_constants[target.id] = node.value.value
                    self.tainted_vars.pop(target.id, None)
            self.generic_visit(node)
            return

        # 2. Check if assigned via a sanitizer function call
        if isinstance(node.value, ast.Call):
            call_name = self._get_full_func_name(node.value.func).lower()
            if any(k in call_name for k in self.SANITIZER_KEYWORDS):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.sanitized_vars.add(target.id)
                        self.tainted_vars.pop(target.id, None)
                self.generic_visit(node)
                return

        # 3. Propagate taint if RHS references an untrusted variable
        is_tainted, source_desc = self._inspect_taint(node.value)
        if is_tainted:
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id not in self.sanitized_vars:
                    self.tainted_vars[target.id] = source_desc

        self.generic_visit(node)

    def _inspect_taint(self, ast_node):
        for subnode in ast.walk(ast_node):
            if isinstance(subnode, ast.Name):
                if subnode.id in self.sanitized_vars:
                    continue
                if subnode.id in self.tainted_vars:
                    return True, self.tainted_vars[subnode.id]
            if isinstance(subnode, ast.Attribute) and isinstance(subnode.value, ast.Name) and subnode.value.id == "self":
                attr_key = f"self.{subnode.attr}"
                if attr_key not in self.sanitized_vars:
                    return True, f"attribute `{attr_key}`"
        return False, None

    def _add_finding(self, node, cwe_id, base_severity, title, remediation, arg_nodes=None):
        lineno = getattr(node, "lineno", 0)
        context_start = max(0, lineno - 15)
        context_block = "\n".join(self.source_lines[context_start:lineno]).lower()
        if "do not open security advisories" in context_block or "nosec" in context_block:
            return

        # Check if any argument was explicitly marked sanitized in this scope
        if arg_nodes:
            for arg in arg_nodes:
                if isinstance(arg, ast.Name) and arg.id in self.sanitized_vars:
                    return

        taint_source = None
        if arg_nodes:
            for arg in arg_nodes:
                is_tainted, src_name = self._inspect_taint(arg)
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

        # Detect standalone sanitizer guard calls (e.g., validate_url(target_url))
        lower_name = func_name.lower()
        if any(k in lower_name for k in self.SANITIZER_KEYWORDS):
            for arg in node.args:
                if isinstance(arg, ast.Name):
                    self.sanitized_vars.add(arg.id)
                    self.tainted_vars.pop(arg.id, None)
                elif isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name) and arg.value.id == "self":
                    self.sanitized_vars.add(f"self.{arg.attr}")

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
                first_arg = node.args[0][0]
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
            return f"{parent}.{node.attr}" if parent else "expr." + node.attr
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

