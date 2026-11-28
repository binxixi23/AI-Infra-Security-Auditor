
import math
import re
from collections import Counter

class MathematicalRiskEngine:
    """
    Geometric & Information-Theoretic Risk Scoring Engine with configurable weights:
    1. Black-Box Partitioning & Jensen Shannon Entropy.
    2. Unit Circle Vector Alignment (Pythagoras + Cauchy-Schwarz + Triangle Inequality).
    3. AM-GM Defense Balance Ratio.
    """

    def __init__(self, weights_dict=None):
        w = weights_dict or {
            "tainted_sinks": 0.90,
            "unsanitized_inputs": 0.85,
            "nesting_depth": 0.60,
            "blackbox_entropy": 0.75
        }
        raw_cve_template = [
            float(w["tainted_sinks"]),
            float(w["unsanitized_inputs"]),
            float(w["nesting_depth"]),
            float(w["blackbox_entropy"])
        ]
        norm = math.sqrt(sum(x * x for x in raw_cve_template)) or 1.0
        self.cve_reference_unit_vec = [x / norm for x in raw_cve_template]

    def inspect_blackbox_entropy_jensen(self, code_text):
        long_strings = re.findall(r'["\']([A-Za-z0-9+/=_-]{32,})["\']', code_text)
        if not long_strings:
            return 0.0
        max_entropy = 0.0
        for s in long_strings:
            counts = Counter(s)
            n = len(s)
            entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())
            if entropy > max_entropy:
                max_entropy = entropy
        return round(max_entropy, 4)

    def compute_am_gm_defense_balance(self, input_sources_count, sanitizer_guards_count):
        a = max(float(input_sources_count), 1.0)
        b = max(float(sanitizer_guards_count), 0.1)
        am = (a + b) / 2.0
        gm = math.sqrt(a * b)
        return round(gm / am, 4)

    def evaluate_geometric_risk_vector(self, tainted_sinks, total_inputs, sanitizers, max_depth, code_text):
        entropy_val = self.inspect_blackbox_entropy_jensen(code_text)
        balance_ratio = self.compute_am_gm_defense_balance(total_inputs, sanitizers)

        raw_vec = [
            min(tainted_sinks * 0.5, 1.0),
            1.0 - balance_ratio,
            min(max_depth / 10.0, 1.0),
            min(entropy_val / 6.0, 1.0)
        ]

        pythagoras_magnitude = math.sqrt(sum(x * x for x in raw_vec))
        if pythagoras_magnitude < 1e-9:
            return {"risk_score": 0.0, "pythagoras_norm": 0.0, "cosine_alignment": 0.0, "am_gm_balance": balance_ratio, "blackbox_entropy": entropy_val}

        unit_vec = [x / pythagoras_magnitude for x in raw_vec]
        dot_product = sum(u * v for u, v in zip(unit_vec, self.cve_reference_unit_vec))
        cosine_sim = max(min(dot_product, 1.0), -1.0)
        chord_distance = math.sqrt(sum((u - v) ** 2 for u, v in zip(unit_vec, self.cve_reference_unit_vec)))
        final_score = round((pythagoras_magnitude / 2.0) * max(cosine_sim, 0.0) * 100, 2)

        return {
            "risk_score": final_score,
            "pythagoras_norm": round(pythagoras_magnitude, 4),
            "cosine_alignment": round(cosine_sim, 4),
            "triangle_chord_dist": round(chord_distance, 4),
            "am_gm_balance": balance_ratio,
            "blackbox_entropy": entropy_val
        }

