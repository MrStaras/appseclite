# AppSec-Lite

**AppSec-Lite** is a lightweight, two-stage contextual Machine Learning Web Application Firewall (WAF) reverse proxy written in Python, inspired by the core detection architecture of [open-appsec](https://www.openappsec.io/).

Unlike traditional signature-based WAFs that rely on static regular expressions (`regex`), AppSec-Lite combines global supervised attack-indicator scoring with per-endpoint behavioral profiling to detect obfuscated SQL Injection (SQLi) and Cross-Site Scripting (XSS) payloads while minimizing false positives on legitimate traffic.

---

## How It Works

1. **Deep Payload Normalizer (`src/normalizer.py`):** Recursively decodes URL-encoding, HTML entities, Base64 tokens, and nested JSON/query parameters before inspection.
2. **Stage 1 — Supervised Indicator Model (`src/stage1_supervised.py`):** Extracts character-level 3–5 n-grams (`TF-IDF`) and scores incoming inputs with a trained supervised ML classifier (`0.0` to `1.0` attack probability).
   - Clear benign traffic (`< low_threshold`) is allowed immediately.
   - High-confidence attacks (`>= high_threshold`) are blocked immediately (`HTTP 403`).
3. **Stage 2 — Contextual Endpoint Profiler (`src/stage2_profiler.py`):** Requests falling in the ambiguous middle range are checked against an unsupervised behavioral profile learned for that specific `URL + parameter` (length, Shannon entropy, and syntax/operator character ratios) to suppress false positives or confirm anomalies.
4. **Reverse Proxy (`src/proxy_server.py`):** Sits inline in front of an upstream web application (such as DVWA) to inspect `GET` and `POST` requests in real time.

---

## Project Structure

```text
AppSec-Lite/
├── data/                   # Training & benchmark CSV datasets
├── models/                 # Saved trained Stage-1 & Stage-2 model artifacts
├── src/
│   ├── normalizer.py       # Recursive URL, HTML, Base64 & JSON payload decoder
│   ├── stage1_supervised.py# Character n-gram TF-IDF + supervised ML classifier
│   ├── stage2_profiler.py  # Unsupervised per-endpoint anomaly profiler
│   ├── waf_engines.py      # Regex baseline, Stage-1-only, & 2-stage engines
│   └── proxy_server.py     # Live HTTP reverse proxy server
└── README.md
```

---

## Usage

*(Commands will be enabled step-by-step as each module in `src/` is implemented.)*

### Test Payload Normalization (Step 1)
```bash
python src/normalizer.py
```

### Train Models & Run Benchmark Suite
```bash
python train_and_evaluate.py
```

### Start Live Reverse Proxy (e.g., in front of DVWA)
```bash
python -m src.proxy_server --target http://127.0.0.1:80 --port 8088
```
