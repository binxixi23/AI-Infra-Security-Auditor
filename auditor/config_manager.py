
import json
import os
import shutil

DEFAULT_CONFIG = {
    "description": "Default calibrated CVE reference weights for 4D Unit Hypersphere alignment",
    "cve_reference_weights": {
        "tainted_sinks": 0.90,
        "unsanitized_inputs": 0.85,
        "nesting_depth": 0.60,
        "blackbox_entropy": 0.75
    },
    "streaming_chunk_size": 200
}

class SafeConfigManager:
    """
    Manages user-customizable risk vector weights via config.json.
    Maintains an immutable config.default.json baseline and creates
    config.backup.json snapshots with automatic rollback on invalid inputs.
    """

    def __init__(self, config_path="config.json", default_path="config.default.json", backup_path="config.backup.json"):
        self.config_path = config_path
        self.default_path = default_path
        self.backup_path = backup_path
        self._ensure_baseline_files()

    def _ensure_baseline_files(self):
        if not os.path.exists(self.default_path):
            with open(self.default_path, "w", encoding="utf-8") as f:
                json.dump(DEFAULT_CONFIG, f, indent=4)
        if not os.path.exists(self.config_path):
            shutil.copyfile(self.default_path, self.config_path)

    def _validate_weights(self, data):
        if not isinstance(data, dict) or "cve_reference_weights" not in data:
            return False
        w = data["cve_reference_weights"]
        required_keys = {"tainted_sinks", "unsanitized_inputs", "nesting_depth", "blackbox_entropy"}
        if not isinstance(w, dict) or not required_keys.issubset(w.keys()):
            return False
        values = []
        for k in required_keys:
            val = w[k]
            if not isinstance(val, (int, float)) or isinstance(val, bool) or val < 0 or val > 10.0:
                return False
            values.append(val)
        return sum(values) > 0

    def load_active_config(self):
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                user_cfg = json.load(f)
            if self._validate_weights(user_cfg):
                shutil.copyfile(self.config_path, self.backup_path)
                return user_cfg
            raise ValueError("Invalid weight values in config.json")
        except Exception as e:
            print(f"[CONFIG WARNING] {e}. Rolling back to baseline ({self.default_path})...")
            self.rollback_to_default()
            with open(self.default_path, "r", encoding="utf-8") as f:
                return json.load(f)

    def rollback_to_default(self):
        shutil.copyfile(self.default_path, self.config_path)

