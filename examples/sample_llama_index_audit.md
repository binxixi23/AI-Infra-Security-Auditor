(
echo # Sample Security Audit Output: LlamaIndex Ecosystem
echo - **Production Python Files Scanned:** 2,135
echo - **Confirmed Tainted Flows Flagged:** 24
echo.
echo ^| Severity ^| CWE ID ^| File ^& Line ^| Vulnerability Pattern ^| Recommended Remediation ^|
echo ^| :---: ^| :---: ^| :--- ^| :--- ^| :--- ^|
echo ^| **CRITICAL ^(TAINTED^)** ^| CWE-502 ^| `llama_index/indices/managed/bge_m3/base.py:157` ^| Unsafe deserialization via `pickle.load^(^)` [Flow from parameter `persist_dir`] ^| Replace with `safetensors` or strict JSON schema parsing. ^|
echo ^| **HIGH ^(TAINTED^)** ^| CWE-502 ^| `llama_index/embeddings/adapter/utils.py:52` ^| `torch.load^(^)` invoked without `weights_only=True` [Flow from parameter `input_path`] ^| Enforce `weights_only=True` or migrate weights to `safetensors`. ^|
echo ^| **MEDIUM ^(TAINTED^)** ^| CWE-918 ^| `llama_index/core/schema.py:908` ^| Potential SSRF in `requests.get^(^)` [Flow from attribute `self.image_url`] ^| Validate domain allowlist and block private/link-local IP ranges. ^|
echo ^| **MEDIUM ^(TAINTED^)** ^| CWE-918 ^| `llama_index/indices/managed/lancedb/utils.py:288` ^| Potential SSRF in `httpx.get^(^)` [Flow from parameter `query`] ^| Validate domain allowlist and block private/link-local IP ranges. ^|
) > examples\sample_llama_index_audit.md
