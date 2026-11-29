# AppSec Lite

AppSec-Lite is a Python HTTP reverse proxy firewall modeled on the core security design of [open-appsec](https://www.openappsec.io/). It combines request rate limiting, scanner filtering, payload decoding, a GPU-trained Hugging Face classifier, and a per-URL anomaly model to block OWASP Top 10 web attacks while keeping false alarms low.

## Four-layer inspection pipeline

1. `src/gatekeeper.py` enforces per-IP rate limits (stopping brute-force floods under OWASP A07) and blocks known scanner headers such as `sqlmap`, `nikto`, and `dirbuster`.
2. `src/normalizer.py` unwraps URL encoding, HTML entities, Base64 tokens, and JSON fields into plain text.
3. `src/stage1_gpu.py` fine-tunes a compact Hugging Face transformer (`MiniLM` in PyTorch CUDA) on a multi-attack OWASP dataset (SQLi, XSS, command injection, path traversal, SSRF, XXE, and Log4Shell) to output an attack score from `0.0` to `1.0`.
4. `src/stage2_context.py` uses `IsolationForest` (`scikit-learn`) to learn normal input length and symbol behavior per URL, checking borderline scores so normal user comments and searches are not blocked.

Allowed `GET` and `POST` requests are forwarded to the target web application (such as DVWA) through `src/proxy_server.py`.

## Folder layout

```text
AppSec-Lite/
├── data/                   # Compact OWASP payload and URL baseline CSVs
├── models/                 # Saved Stage 1 (MiniLM) and Stage 2 (IsolationForest) models
├── src/
│   ├── gatekeeper.py       # IP rate limiting and scanner header filter
│   ├── normalizer.py       # URL, HTML, Base64, and JSON decoding
│   ├── stage1_gpu.py       # Hugging Face GPU payload classifier
│   ├── stage2_context.py   # Per-URL IsolationForest profiler
│   └── proxy_server.py     # Local HTTP reverse proxy
└── README.md
```

## Running the project

Test the payload decoder:

```bash
python src/normalizer.py
```

Train the models and run the evaluation against the static regex baseline:

```bash
python train_and_evaluate.py
```

Start the live reverse proxy in front of DVWA:

```bash
python -m src.proxy_server --target http://127.0.0.1:80 --port 8088
```
