
import ast

DANGEROUS_SINKS = {
    "pickle.loads", "pickle.load", "dill.loads", "dill.load", "joblib.load",
    "torch.load", "yaml.load", "eval", "exec", "os.system",
    "subprocess.Popen", "subprocess.call", "subprocess.run",
    "requests.get", "requests.post", "urllib.request.urlopen", "httpx.get", "httpx.post"
}

class FunctionSummaryVisitor(ast.NodeVisitor):
    """Pass 1: Extracts parameter-to-sink and parameter-to-callee mappings per function."""

    def __init__(self, filepath):
        self.filepath = filepath
        self.summaries = {}

    def _get_func_name(self, node):
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = self._get_func_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    def visit_FunctionDef(self, node):
        params = [arg.arg for arg in node.args.args if arg.arg not in {"self", "cls"}]
        param_set = set(params)
        direct_sinks = []
        forwarded_calls = []

        for subnode in ast.walk(node):
            if isinstance(subnode, ast.Call):
                callee_full = self._get_func_name(subnode.func)
                callee_short = callee_full.split(".")[-1] if callee_full else ""

                for idx, arg in enumerate(subnode.args):
                    used_params = [
                        n.id for n in ast.walk(arg)
                        if isinstance(n, ast.Name) and n.id in param_set
                    ]
                    if used_params:
                        if callee_full in DANGEROUS_SINKS:
                            direct_sinks.append({
                                "sink": callee_full,
                                "line": getattr(subnode, "lineno", 0),
                                "params": used_params
                            })
                        elif callee_short:
                            forwarded_calls.append({
                                "callee": callee_short,
                                "arg_index": idx,
                                "line": getattr(subnode, "lineno", 0),
                                "caller_params": used_params
                            })

        self.summaries[node.name] = {
            "file": self.filepath,
            "line": node.lineno,
            "params": params,
            "direct_sinks": direct_sinks,
            "forwarded_calls": forwarded_calls
        }
        self.generic_visit(node)

class CrossFileCallGraph:
    """Pass 2: Links caller functions across files to downstream sink functions (Hàm A -> Hàm B -> Sink)."""

    def __init__(self):
        self.func_index = {}

    def index_file(self, filepath):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                tree = ast.parse(f.read(), filename=filepath)
            visitor = FunctionSummaryVisitor(filepath)
            visitor.visit(tree)
            for func_name, summary in visitor.summaries.items():
                self.func_index.setdefault(func_name, []).append(summary)
        except (SyntaxError, UnicodeDecodeError):
            pass

    def find_cross_function_chains(self):
        chains = []
        for caller_name, caller_defs in self.func_index.items():
            for caller in caller_defs:
                for edge in caller["forwarded_calls"]:
                    callee_name = edge["callee"]
                    if callee_name in self.func_index:
                        for callee in self.func_index[callee_name]:
                            if edge["arg_index"] < len(callee["params"]):
                                target_param = callee["params"][edge["arg_index"]]
                                for sink_hit in callee["direct_sinks"]:
                                    if target_param in sink_hit["params"]:
                                        chains.append({
                                            "caller": f"{caller_name}()",
                                            "caller_loc": f"{caller['file']}:{edge['line']}",
                                            "callee": f"{callee_name}()",
                                            "sink": sink_hit["sink"],
                                            "sink_loc": f"{callee['file']}:{sink_hit['line']}",
                                            "flow": f"{edge['caller_params']} -> {target_param} -> {sink_hit['sink']}"
                                        })
        return chains
