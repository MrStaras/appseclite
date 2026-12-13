<div align="center">
<h1>AppSec Lite</h1>
<p>Python HTTP reverse proxy Web Application Firewall adapted from <a href="https://www.openappsec.io">openappsec</a></p>
</div>

# About

AppSec Lite is a Python HTTP reverse proxy Web Application Firewall (WAF) adapted from the contextual machine learning design of [openappsec](https://www.openappsec.io). It runs on consumer hardware such as a 4 GB laptop GPU. The proxy covers four [OWASP Top 10:2025](https://top10.owasp.org/2025/) risks: `A01:2025` (Broken Access Control), `A05:2025` (Injection), `A07:2025` (Authentication Failures), and `A09:2025` (Security Logging and Alerting Failures).

Every incoming `GET` or `POST` request goes through CPU filtering and decoding before machine learning runs. Layer 1 (`src/gatekeeper.py`) enforces IP rate limits (`OWASP A07:2025`) and checks `User-Agent` headers against 82 scanner patterns from OWASP Core Rule Set v4.31.0 (`rules/913100.ra`). Layer 2 (`src/normalizer.py`) extracts query parameters, form fields, JSON pairs, and raw bodies. It then runs up to three rounds of URL decoding, HTML entity unescaping, and validated Base64 decoding.

Decoded parameters then pass through two machine learning stages:

1. Stage 1 (`src/stage1_gpu.py`) runs an offline supervised model (`microsoft/MiniLM-L12-H384-uncased`) fine tuned in PyTorch CUDA. It scores each input from `0.0` (benign) to `1.0` (malicious) across seven attack types: SQLi, XSS, path traversal, command injection, Log4Shell, XXE, and Shellshock. Scores below `0.28` pass at once, and scores of `0.86` or higher block at once.
2. Stage 2 (`src/stage2_context.py`) runs a local unsupervised `IsolationForest` (`scikit-learn`) model for each `(endpoint, parameter)` pair. It checks borderline scores (`0.28` to `0.86`) using input length, Shannon entropy, syntax symbol share, digit share, and uppercase share. Normal inputs (`+1` inliers) pass, while unusual or unprofiled inputs (`-1` outliers) block.

Stage 1 weights are saved to `models/stage1_minilm`. Stage 2 profiles are built passively during `learn` mode from clean traffic and saved to `models/stage2_context.joblib`.

# Installation

## Prerequisites

- Python 3.10 or newer (tested on Python 3.14)
- NVIDIA CUDA GPU recommended for Stage 1 training and fast inference (fits in 4 GB VRAM)

## Clone and install dependencies

```powershell
git clone https://github.com/MrStaras/appseclite.git
cd appseclite
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install torch --index-url https://download.pytorch.org/whl/cu128
pip install -r requirements.txt
```

## Training and test data

Build local balanced CSV files at `data/training_data.csv` and `data/test_data.csv`. Combine attack payloads and false positive strings from [mgm-sp/WAF-Payload-Collection](https://github.com/mgm-sp/WAF-Payload-Collection) with normal HTTP parameter values. The `data/`, `models/`, and `logs/` folders stay out of Git via `.gitignore`.

# Usage

## Train Stage 1

Fine tune `microsoft/MiniLM-L12-H384-uncased` once on `data/training_data.csv`. This saves the model weights to `models/stage1_minilm`:

```powershell
python -m src.stage1_gpu
```

## Run the reverse proxy

Start the proxy in front of any HTTP backend with your host, port, and target URL:

```powershell
python -m src.proxy_server -m <learn|prevent> -H <bind_host> -p <listen_port> -t <backend_url>
```

Run `learn` mode first to build URL profiles in `models/stage2_context.joblib` without blocking traffic. Then restart in `prevent` mode to block detected attacks with `HTTP 403` or `429`.

Example for a local backend on port `5000`:

```powershell
# Passive learning mode (logs alerts and trains Stage 2)
python -m src.proxy_server -m learn -p 8080 -t http://127.0.0.1:5000

# Active blocking mode
python -m src.proxy_server -m prevent -p 8080 -t http://127.0.0.1:5000
```

You can also run the proxy from inside `src/` (`python proxy_server.py -h`).

### CLI options

| Short | Long | Default | Description |
| --- | --- | --- | --- |
| `-H` | `--host` | `127.0.0.1` | Host address to bind the proxy |
| `-p` | `--port` | `8080` | Port the proxy listens on |
| `-t` | `--target` | `http://127.0.0.1:5000` | Base URL of the protected backend app |
| `-m` | `--mode` | `prevent` | `learn` (passive profiling) or `prevent` (active blocking) |
| `-h` | `--help` | | Show help message |

## Run the benchmark

Compare OWASP CRS v4.31.0 Paranoia Level 1 (`@rx` rules), Stage 1 Only, and Full AppSec Lite (Stage 1 plus Stage 2) on `data/test_data.csv`:

```powershell
python -m src.benchmark
```

# Security and privacy

Audit logs in `logs/audit.jsonl` record the UTC timestamp, mode, 12 character SHA-256 client IP hash (`client_ip_hash`), HTTP method, endpoint, parameter name, Stage 1 score, action, and reason. Raw user payloads and plain IP addresses are never saved to disk.

Blocked requests return generic `HTTP 403` (Forbidden) or `HTTP 429` (Too Many Requests) replies so internal rules and scores stay hidden. In production, bind the protected backend to loopback or a private network behind a host firewall so clients cannot bypass the proxy.

# Third party credits and licenses

- OWASP Core Rule Set (CRS) v4.31.0: `rules/913100.ra` comes from [coreruleset/coreruleset](https://github.com/coreruleset/coreruleset/tree/v4.31.0) under the [Apache License 2.0](https://github.com/coreruleset/coreruleset/blob/v4.31.0/LICENSE).
- WAF-Payload-Collection: Payloads from [mgm-sp/WAF-Payload-Collection](https://github.com/mgm-sp/WAF-Payload-Collection) are used locally for training and testing and are not included in this repository (`data/` is gitignored). Its maintainers note that the collection comes from several sources (mostly MIT licensed), and users must follow those underlying licenses.
- MiniLM: Stage 1 fine tunes [`microsoft/MiniLM-L12-H384-uncased`](https://huggingface.co/microsoft/MiniLM-L12-H384-uncased) (MIT License), and model weights stay out of Git.
- openappsec: The contextual machine learning architecture adapts concepts from [openappsec/openappsec](https://github.com/openappsec/openappsec) (Apache License 2.0).
