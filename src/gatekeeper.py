import re
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCANNERS_FILE_PATH = str(PROJECT_ROOT / "rules" / "913100.ra")
REQUEST_HISTORY = {}


def load_scanner_patterns(file_path: str = SCANNERS_FILE_PATH) -> list[re.Pattern]:
    """
    Loads case-insensitive scanner User-Agent regex patterns from OWASP CRS 913100.ra.
    Skips blank lines and '##' regex-assembly directives/comments.
    """
    scanners_path = Path(file_path)
    patterns = []
    with open(scanners_path, encoding="utf-8") as rules_file:
        for raw_line in rules_file:
            cleaned_line = raw_line.strip()
            # Skip empty lines and OWASP regex-assembly comments/directives ('##').
            if not cleaned_line or cleaned_line.startswith("##"):
                continue
            try:
                patterns.append(re.compile(cleaned_line, re.IGNORECASE))
            except re.error:
                continue

    return patterns


# Compile the scanner patterns once on import so per-request checks stay fast.
BLOCKED_SCANNERS = load_scanner_patterns()


def find_matched_scanner(user_agent: str) -> str | None:
    """
    Returns the matching OWASP CRS scanner pattern string if User-Agent matches,
    or None if no scanner pattern matched.
    """
    for scanner_pattern in BLOCKED_SCANNERS:
        if scanner_pattern.search(user_agent):
            return scanner_pattern.pattern
    return None


def is_scanner_bot(user_agent: str) -> bool:
    """
    Returns True if the HTTP User-Agent header matches any known scanner pattern.
    """
    return find_matched_scanner(user_agent) is not None


def is_rate_limited(
    client_ip: str, max_requests: int = 20, window_seconds: int = 10
) -> bool:
    """
    Tracks recent request timestamps per client IP using a sliding time window.
    Returns True if the IP sent more than max_requests within window_seconds.
    """
    current_time = time.time()
    past_times = REQUEST_HISTORY.get(client_ip, [])

    # Keep only timestamps still inside the recent sliding window.
    recent_times = []
    for saved_time in past_times:
        if current_time - saved_time < window_seconds:
            recent_times.append(saved_time)

    recent_times.append(current_time)
    REQUEST_HISTORY[client_ip] = recent_times

    if len(recent_times) > max_requests:
        return True
    return False

