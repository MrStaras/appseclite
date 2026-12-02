import time

BLOCKED_SCANNERS = ["sqlmap", "nikto", "dirbuster", "gobuster", "nmap"]
REQUEST_HISTORY = {}


def is_scanner_bot(user_agent: str) -> bool:
    lowercase_agent = user_agent.lower()
    for scanner_name in BLOCKED_SCANNERS:
        if scanner_name in lowercase_agent:
            return True
    return False


def is_rate_limited(
    client_ip: str, max_requests: int = 20, window_seconds: int = 10
) -> bool:
    current_time = time.time()
    past_times = REQUEST_HISTORY.get(client_ip, [])

    recent_times = []
    for saved_time in past_times:
        if current_time - saved_time < window_seconds:
            recent_times.append(saved_time)

    recent_times.append(current_time)
    REQUEST_HISTORY[client_ip] = recent_times

    if len(recent_times) > max_requests:
        return True
    return False
