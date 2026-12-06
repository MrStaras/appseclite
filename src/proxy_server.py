import argparse
import hashlib
import json
import sys
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import PlainTextResponse

# Anchor project root so running directly from src/ finds imports and models/rules/logs.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.gatekeeper import find_matched_scanner, is_rate_limited
from src.normalizer import extract_json_fields, extract_query_params, normalize_value
from src.stage1_gpu import load_trained_model, predict_attack_score
from src.stage2_context import (
    LOW_RISK_THRESHOLD,
    decide_final_action,
    fit_url_profiles,
    load_url_profiles,
    save_url_profiles,
)

AUDIT_LOG_PATH = str(PROJECT_ROOT / "logs" / "audit.jsonl")
HOP_BY_HOP_HEADERS = {
    "host",
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "connection",
}


def write_audit_log(
    mode: str,
    client_ip: str,
    method: str,
    endpoint: str,
    action: str,
    reason: str,
    param_name: str = "",
    stage1_score: float | None = None,
    log_path: str = AUDIT_LOG_PATH,
) -> None:
    """
    Appends one sanitized GDPR-compliant event as JSONL (hashed IP, no raw payloads).
    """
    Path(log_path).parent.mkdir(parents=True, exist_ok=True)
    ip_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()[:12]
    log_entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "client_ip_hash": ip_hash,
        "method": method,
        "endpoint": endpoint,
        "param_name": param_name,
        "stage1_score": round(stage1_score, 4) if stage1_score is not None else None,
        "action": action,
        "reason": reason,
    }
    with open(log_path, "a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(log_entry) + "\n")


def collect_request_inputs(
    raw_path: str, body_text: str = "", content_type: str = ""
) -> tuple[str, list[tuple[str, str]]]:
    """
    Extracts the clean endpoint path and normalized (param_name, clean_value) pairs
    from URL query parameters and JSON, form-encoded, or raw request bodies.
    """
    split_url = urllib.parse.urlsplit(raw_path)
    endpoint = split_url.path or "/"
    normalized_inputs = []

    for param_name, values_list in urllib.parse.parse_qs(
        split_url.query, keep_blank_values=True
    ).items():
        for raw_value in values_list:
            normalized_inputs.extend(extract_query_params({param_name: raw_value}))

    if not body_text:
        return endpoint, normalized_inputs

    lowercase_type = content_type.lower()
    if "application/json" in lowercase_type:
        try:
            normalized_inputs.extend(extract_json_fields(body_text))
        except (json.JSONDecodeError, AttributeError):
            normalized_inputs.append(("raw_body", normalize_value(body_text)))
    elif "application/x-www-form-urlencoded" in lowercase_type:
        for field_name, values_list in urllib.parse.parse_qs(
            body_text, keep_blank_values=True
        ).items():
            for raw_value in values_list:
                normalized_inputs.extend(extract_query_params({field_name: raw_value}))
    else:
        normalized_inputs.append(("raw_body", normalize_value(body_text)))

    return endpoint, normalized_inputs


def inspect_request(
    client_ip: str,
    user_agent: str,
    method: str,
    raw_path: str,
    body_text: str,
    content_type: str,
    mode: str,
    tokenizer,
    model,
    compute_device,
    url_profiles: dict,
    learned_samples: dict[tuple[str, str], list[str]],
) -> tuple[bool, int, str]:
    """
    Runs all 4 AppSec Lite layers in order on one HTTP request.
    Returns (should_block, http_status_code, client_message).
    """
    endpoint, normalized_inputs = collect_request_inputs(
        raw_path, body_text, content_type
    )

    # Layer 1a: OWASP CRS scanner User-Agent filter.
    matched_scanner = find_matched_scanner(user_agent)
    if matched_scanner is not None:
        reason_tag = f"scanner_bot:{matched_scanner}"
        write_audit_log(mode, client_ip, method, endpoint, "BLOCK", reason_tag)
        if mode == "prevent":
            return True, 403, "Blocked: request denied"
        return False, 200, f"LEARN_LOGGED: {reason_tag}"

    # Layer 1b: per-IP sliding-window rate limiter.
    if is_rate_limited(client_ip):
        write_audit_log(mode, client_ip, method, endpoint, "BLOCK", "rate_limited")
        if mode == "prevent":
            return True, 429, "Blocked: rate limit exceeded"
        return False, 200, "LEARN_LOGGED: rate_limited"

    # Layers 2, 3, and 4: score each decoded parameter and apply Stage 2 context.
    for param_name, clean_value in normalized_inputs:
        if not clean_value:
            continue

        stage1_score = predict_attack_score(
            clean_value, tokenizer, model, compute_device
        )

        if mode == "learn":
            if stage1_score < LOW_RISK_THRESHOLD:
                target_key = (endpoint, param_name)
                learned_samples.setdefault(target_key, []).append(clean_value)
                updated = fit_url_profiles({target_key: learned_samples[target_key]})
                if target_key in updated:
                    url_profiles[target_key] = updated[target_key]
                    save_url_profiles(url_profiles)
            else:
                write_audit_log(
                    mode, client_ip, method, endpoint, "DETECT", "suspicious_input",
                    param_name=param_name, stage1_score=stage1_score,
                )
            continue

        final_action = decide_final_action(
            stage1_score, endpoint, param_name, clean_value, url_profiles
        )
        if final_action == "BLOCK":
            write_audit_log(
                mode, client_ip, method, endpoint, "BLOCK", "ml_attack_detected",
                param_name=param_name, stage1_score=stage1_score,
            )
            return True, 403, "Blocked: request denied"

    return False, 200, "ALLOWED"


def create_proxy_app(target_base_url: str, mode: str) -> FastAPI:
    """
    Loads Stage 1 GPU weights and Stage 2 profiles, then creates the FastAPI reverse proxy.
    """
    print("Loading Stage 1 GPU model and Stage 2 URL profiles...")
    tokenizer, stage1_model, compute_device = load_trained_model()
    url_profiles = load_url_profiles()
    learned_samples: dict[tuple[str, str], list[str]] = {}
    # Disable FastAPI's built-in /docs and /openapi.json so every URL passes through the proxy.
    app = FastAPI(title="AppSec Lite", docs_url=None, redoc_url=None, openapi_url=None)

    print(f"Loaded Stage 2 profiles: {len(url_profiles)} endpoints | Mode: '{mode}'")

    @app.api_route("/{full_path:path}", methods=["GET", "POST"])
    async def proxy_request(full_path: str, request: Request) -> Response:
        body_bytes = await request.body()
        body_text = body_bytes.decode("utf-8", errors="replace")
        raw_path = f"/{full_path}" + (
            f"?{request.url.query}" if request.url.query else ""
        )
        client_ip = request.client.host if request.client else "unknown"

        should_block, status_code, reason = inspect_request(
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent", ""),
            method=request.method,
            raw_path=raw_path,
            body_text=body_text,
            content_type=request.headers.get("content-type", ""),
            mode=mode,
            tokenizer=tokenizer,
            model=stage1_model,
            compute_device=compute_device,
            url_profiles=url_profiles,
            learned_samples=learned_samples,
        )
        if should_block:
            return PlainTextResponse(reason, status_code=status_code)

        # Forward allowed requests to the protected backend using httpx.
        forward_headers = {
            name: value
            for name, value in request.headers.items()
            if name.lower() not in HOP_BY_HOP_HEADERS
        }
        target_url = target_base_url.rstrip("/") + raw_path
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                backend_reply = await client.request(
                    method=request.method,
                    url=target_url,
                    headers=forward_headers,
                    content=body_bytes,
                )
        except httpx.RequestError:
            return PlainTextResponse("Bad Gateway: backend unreachable", status_code=502)

        safe_reply_headers = {
            name: value
            for name, value in backend_reply.headers.items()
            if name.lower() not in HOP_BY_HOP_HEADERS
        }
        return Response(
            content=backend_reply.content,
            status_code=backend_reply.status_code,
            headers=safe_reply_headers,
        )

    return app


if __name__ == "__main__":
    # ArgumentParser enables -h and --help automatically by default.
    parser = argparse.ArgumentParser(description="Run the AppSec Lite reverse proxy WAF.")
    parser.add_argument("-H", "--host", default="127.0.0.1", help="Host address to bind.")
    parser.add_argument("-p", "--port", type=int, default=8080, help="Port to listen on.")
    parser.add_argument("-t", "--target", default="http://127.0.0.1:5000", help="Backend app URL.")
    parser.add_argument("-m", "--mode", choices=["learn", "prevent"], default="prevent", help="learn or prevent.")
    cli_args = parser.parse_args()

    proxy_app = create_proxy_app(target_base_url=cli_args.target, mode=cli_args.mode)
    uvicorn.run(proxy_app, host=cli_args.host, port=cli_args.port)
