# AppSec Lite

AppSec Lite is a Python HTTP reverse proxy firewall modeled on the core security design of [open-appsec](https://www.openappsec.io/). It combines request rate limiting, scanner filtering, payload decoding, a GPU-trained Hugging Face (`PyTorch`) classifier, and a `scikit-learn` (`IsolationForest`) per-URL anomaly model to block OWASP Top 10 web attacks while keeping false alarms low.

## Four-layer inspection pipeline

1. `src/gatekeeper.py` enforces per-IP sliding-window rate limits (OWASP A07) and matches HTTP `User-Agent` headers against 82 compiled regex patterns from OWASP Core Rule Set v4.31.0 (`rules/913100.ra`).
2. `src/normalizer.py` unwraps multi-round URL encoding, HTML entities, Base64 tokens, and JSON fields into plain text.
3. `src/stage1_gpu.py` fine-tunes a compact Hugging Face transformer (`microsoft/MiniLM-L12-H384-uncased` in PyTorch CUDA) on a balanced multi-attack OWASP dataset (SQLi, XSS, command injection, path traversal, XXE, Shellshock, and Log4Shell) to output an attack probability from `0.0` to `1.0`.
4. `src/stage2_context.py` uses `IsolationForest` (`scikit-learn`) to learn normal input length, entropy, and character ratios per `(endpoint, parameter)` pair, checking borderline scores (`0.28` to `0.86`) so normal user comments and searches are not blocked.

Allowed `GET` and `POST` requests are forwarded to the target web application through `src/proxy_server.py`, and security events are logged without raw user payloads or raw IP addresses (SHA-256 hashed IP) to `logs/audit.jsonl`.

## Folder layout

```text
AppSec-Lite/
├── data/                   # Local training/test CSVs (gitignored)
├── logs/                   # Sanitized JSONL audit logs (gitignored)
├── models/                 # Saved Stage 1 (MiniLM) and Stage 2 (IsolationForest) models (gitignored)
├── rules/
│   └── 913100.ra           # OWASP CRS v4.31.0 scanner User-Agent regex patterns
├── src/
│   ├── gatekeeper.py       # IP rate limiting and OWASP CRS scanner filter
│   ├── normalizer.py       # URL, HTML, Base64, and JSON decoding
│   ├── stage1_gpu.py       # Hugging Face GPU payload classifier
│   ├── stage2_context.py   # Per-URL IsolationForest profiler
│   ├── proxy_server.py     # Local HTTP reverse proxy
│   └── benchmark.py        # Benchmark comparing OWASP CRS PL1, Stage 1, and full AppSec Lite
└── README.md
```

## Setup

Create a virtual environment in the project root and install the dependencies (`PyTorch` with CUDA, `transformers`, `scikit-learn`, `FastAPI`, `uvicorn`, and `httpx`):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install torch --index-url https://download.pytorch.org/whl/cu128
pip install transformers scikit-learn fastapi uvicorn httpx
```

Stage 1 training data is built locally in `data/training_data.csv` from [mgm-sp/WAF-Payload-Collection](https://github.com/mgm-sp/WAF-Payload-Collection) combined with benign HTTP parameter samples (excluded from Git via `.gitignore`).

## Running the project

Fine-tune the Stage 1 GPU model once (saves weights to `models/stage1_minilm`):

```powershell
python -m src.stage1_gpu
```

Run the benchmark evaluation on unseen `data/test_data.csv` and contextual endpoints:

```powershell
python -m src.benchmark
```

Run the reverse proxy in `learn` mode first to build per-URL Stage 2 profiles (`models/stage2_context.joblib`), then switch to `prevent` mode to block detected attacks with `HTTP 403` / `429`:

```powershell
python -m src.proxy_server -m learn -p 8080 -t http://127.0.0.1:5000
python -m src.proxy_server -m prevent -p 8080 -t http://127.0.0.1:5000
```

You can also run directly from `src/` (`python proxy_server.py -h`). Available flags:

| Short | Long | Default | Description |
| --- | --- | --- | --- |
| `-h` | `--help` | | Show help message |
| `-H` | `--host` | `127.0.0.1` | Host address to bind |
| `-p` | `--port` | `8080` | Port to listen on |
| `-t` | `--target` | `http://127.0.0.1:5000` | Backend web app base URL |
| `-m` | `--mode` | `prevent` | `learn` (log + train Stage 2) or `prevent` (block attacks) |
