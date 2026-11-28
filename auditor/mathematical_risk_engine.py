import math
import re
from collections import Counter

class MathematicalRiskEngine:
    """
    Hiện thực hóa bộ công cụ Toán học & Vật lý của Cuong Dang vào kiểm toán bảo mật:
    1. Phân vùng Hố đen (Black-Box Partitioning) & Bất đẳng thức Jensen (Đo Entropy/Độ lồi).
    2. Vector hóa trên Vòng tròn đơn vị (Pythagoras + Cauchy-Schwarz + Bất đẳng thức Tam giác).
    3. Bất đẳng thức AM-GM đo độ mất cân bằng giữa Đầu vào (Sources) và Hàm kiểm tra (Sanitizers).
    """
    def __init__(self):
        # Vector chuẩn đại diện cho một lỗ hổng CVE điển hình trên vòng tròn đơn vị (4 chiều):
        # [Tainted_Sinks, Unsanitized_Inputs, Nesting_Depth, Blackbox_Entropy]
        raw_cve_template = [0.90, 0.85, 0.60, 0.75]
        norm = math.sqrt(sum(x * x for x in raw_cve_template))
        self.cve_reference_unit_vec = [x / norm for x in raw_cve_template]

    def inspect_blackbox_entropy_jensen(self, code_text):
        """
        Coi các chuỗi dài trong code là 'Hố đen dữ liệu'.
        Dùng hàm Logarit & Bất đẳng thức Jensen để phát hiện chuỗi giấu tin/mã hóa độc hại.
        """
        long_strings = re.findall(r'["\']([A-Za-z0-9+/=_-]{32,})["\']', code_text)
        if not long_strings:
            return 0.0

        max_entropy = 0.0
        for s in long_strings:
            counts = Counter(s)
            n = len(s)
            # Shannon Entropy: -sum(p_i * log2(p_i)) <= log2(k) theo Bất đẳng thức Jensen
            entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())
            if entropy > max_entropy:
                max_entropy = entropy
        return round(max_entropy, 4)

    def compute_am_gm_defense_balance(self, input_sources_count, sanitizer_guards_count):
        """
        Dùng Bất đẳng thức AM-GM đánh giá sự cân bằng giữa số đầu vào (Sources)
        và số lớp bảo vệ (Sanitizers). Tỷ lệ GM/AM = 1.0 là cân bằng hoàn hảo.
        """
        a = max(float(input_sources_count), 1.0)
        b = max(float(sanitizer_guards_count), 0.1)
        am = (a + b) / 2.0
        gm = math.sqrt(a * b)
        return round(gm / am, 4)

    def evaluate_geometric_risk_vector(self, tainted_sinks, total_inputs, sanitizers, max_depth, code_text):
        """
        Đưa file mã nguồn lên Vòng tròn đơn vị (Pythagoras) và dùng Cauchy-Schwarz +
        Bất đẳng thức Tam giác để tính điểm hội tụ lỗ hổng.
        """
        entropy_val = self.inspect_blackbox_entropy_jensen(code_text)
        balance_ratio = self.compute_am_gm_defense_balance(total_inputs, sanitizers)

        # Dựng vector đặc trưng 4 chiều
        raw_vec = [
            min(tainted_sinks * 0.5, 1.0),
            1.0 - balance_ratio,          # Độ mất cân bằng phòng thủ (từ AM-GM)
            min(max_depth / 10.0, 1.0),   # Độ sâu rẽ nhánh
            min(entropy_val / 6.0, 1.0)   # Mức độ hỗn loạn Hố đen (từ Jensen)
        ]

        # 1. Định lý Pythagoras: Tính biên độ rủi ro tổng hợp ||v||
        pythagoras_magnitude = math.sqrt(sum(x * x for x in raw_vec))
        if pythagoras_magnitude < 1e-9:
            return {"risk_score": 0.0, "cosine_alignment": 0.0, "am_gm_balance": balance_ratio, "blackbox_entropy": entropy_val}

        # Chuẩn hóa lên Vòng tròn đơn vị bán kính R = 1
        unit_vec = [x / pythagoras_magnitude for x in raw_vec]

        # 2. Bất đẳng thức Cauchy-Schwarz: Đo góc định hướng Cosine tới mẫu CVE chuẩn
        dot_product = sum(u * v for u, v in zip(unit_vec, self.cve_reference_unit_vec))
        cosine_sim = max(min(dot_product, 1.0), -1.0)

        # 3. Bất đẳng thức Tam giác: Đo khoảng cách dây cung ||u - v|| tới tâm điểm lỗ hổng
        chord_distance = math.sqrt(sum((u - v) ** 2 for u, v in zip(unit_vec, self.cve_reference_unit_vec)))

        # Tổng hợp điểm rủi ro định hướng (0 -> 100)
        final_score = round((pythagoras_magnitude / 2.0) * max(cosine_sim, 0.0) * 100, 2)

        return {
            "risk_score": final_score,
            "pythagoras_norm": round(pythagoras_magnitude, 4),
            "cosine_alignment": round(cosine_sim, 4),
            "triangle_chord_dist": round(chord_distance, 4),
            "am_gm_balance": balance_ratio,
            "blackbox_entropy": entropy_val
        }
