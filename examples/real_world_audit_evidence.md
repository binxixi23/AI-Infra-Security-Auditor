
# Real-World Security Audit Case Studies

This document records verified security weaknesses discovered in popular open-source AI infrastructure repositories using **AI-Infra-Security-Auditor** (AST Boundary Taint Tracking + Mathematical Risk Scoring).

---

## Case Study 1: LlamaIndex Ecosystem (`run-llama/llama_index`)
* **Scope:** 2,135 production Python files scanned
* **Confirmed Tainted Sinks:** 24 actionable source-to-sink paths identified

| Severity | CWE ID | Location | Vulnerability Mechanism | Remediation |
| :---: | :---: | :--- | :--- | :--- |
| **CRITICAL (TAINTED)** | CWE-502 | `llama_index/indices/managed/bge_m3/base.py:157` | `pickle.load()` directly deserializes `multi_embed_store.pkl` from user-supplied `persist_dir`, enabling Remote Code Execution (RCE) on untrusted indices. | Migrate index storage to `safetensors` or strict JSON schema serialization. |
| **HIGH (TAINTED)** | CWE-502 | `llama_index/embeddings/adapter/utils.py:52` | `torch.load()` loads `pytorch_model.bin` from `input_path` without `weights_only=True`, exposing users to malicious model checkpoints. | Enforce `weights_only=True` in `torch.load()` calls. |
| **MEDIUM (TAINTED)** | CWE-918 | `llama_index/core/schema.py:908` | `ImageNode.resolve_image()` passes unvalidated `self.image_url` directly into `requests.get()`, allowing Server-Side Request Forgery (SSRF). | Validate URL domain allowlists and block private/link-local IP ranges (`127.0.0.1`, `169.254.169.254`). |
| **MEDIUM (TAINTED)** | CWE-918 | `llama_index/indices/managed/lancedb/utils.py:288` | External `query` parameter flows into `httpx.get()` URL construction without strict sanitization. | Enforce URL encoding and strict endpoint validation. |

---

## Case Study 2: Open WebUI Backend (`open-webui/open-webui`)
* **Scope:** Core backend retrieval and plugin orchestration modules
* **Key Findings & Access Control Triage:**

| Severity | CWE ID | Location | Vulnerability Mechanism | Triage & Remediation |
| :---: | :---: | :--- | :--- | :--- |
| **MEDIUM (TAINTED)** | CWE-918 | `open_webui/retrieval/loaders/mineru.py:693` | `requests.get(zip_url)` fetches external archive URLs returned by third-party OCR APIs without blocking internal/loopback IP ranges (SSRF). | Resolve target hostname and reject private/loopback IP addresses before initiating HTTP requests. |
| **MEDIUM** | CWE-400 | `open_webui/retrieval/loaders/mineru.py:711` | `tmp_zip.write(response.content)` buffers the entire remote response into disk/memory before checking archive size limits, risking disk exhaustion (DoS). | Stream download chunks (`stream=True`) and enforce a hard byte ceiling prior to disk write. |
| **MEDIUM (TAINTED)** | CWE-918 | `open_webui/retrieval/loaders/main.py:290, 298` | Unsanitized `task_id` from external JSON response is interpolated directly into polling URLs alongside `X-Api-Key` headers (URL Path Injection). | Validate `task_id` against strict UUID/alphanumeric regex patterns prior to URL interpolation. |
| **INFO (VERIFIED SAFE)** | CWE-94 | `open_webui/utils/plugin.py:241, 289` | Dynamic `exec()` execution in tool/function loaders was audited across `routers/tools.py` (`lines 554, 1170`) and confirmed gated behind explicit `admin` / `workspace.tools` RBAC checks. | Intended administrative functionality; maintain strict RBAC isolation. |

