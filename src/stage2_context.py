import math
from collections import Counter
from pathlib import Path

import joblib
from sklearn.ensemble import IsolationForest

# Symbols often used in SQL, HTML, or shell attacks (hyphens excluded for normal dates/words).
PROJECT_ROOT = Path(__file__).resolve().parent.parent
SYNTAX_SYMBOLS = set("'\"<>()={}[]$;|&/\\")
SAVED_PROFILE_PATH = str(PROJECT_ROOT / "models" / "stage2_context.joblib")
LOW_RISK_THRESHOLD = 0.28
HIGH_RISK_THRESHOLD = 0.86


def calculate_shannon_entropy(text: str) -> float:
    """
    Measures how random or varied the characters in a text string are (in bits).
    Low values mean repeated or simple characters (e.g. "aaaa" = 0.0).
    High values mean many different characters (e.g. obfuscated payloads or tokens).
    """
    # Avoid dividing by zero when an input field is empty.
    if not text:
        return 0.0

    # Count how many times each character appears (e.g. "aabb" -> {'a': 2, 'b': 2}).
    character_counts = Counter(text)
    text_length = len(text)
    entropy = 0.0

    for count in character_counts.values():
        # Share of the text made up by this character (a number between 0.0 and 1.0).
        probability = count / text_length
        # math.log2 of a fraction (< 1) is negative, so -= turns the total positive.
        entropy -= probability * math.log2(probability)

    return entropy


def extract_text_features(text: str) -> list[float]:
    """
    Converts a raw text string into 5 numbers that IsolationForest can understand:
    [text_length, shannon_entropy, symbol_ratio, digit_ratio, uppercase_ratio].
    """
    text_length = len(text)
    # Return five zeros for empty text so we never divide by zero below.
    if text_length == 0:
        return [0.0, 0.0, 0.0, 0.0, 0.0]

    symbol_count = 0
    digit_count = 0
    uppercase_count = 0

    # Check every character once and count symbols, digits (0-9), and capital letters (A-Z).
    for character in text:
        if character in SYNTAX_SYMBOLS:
            symbol_count += 1
        if character.isdigit():
            digit_count += 1
        if character.isupper():
            uppercase_count += 1

    # Divide counts by text_length to get a 0.0 to 1.0 share (percentage) regardless of length.
    return [
        float(text_length),
        calculate_shannon_entropy(text),
        symbol_count / text_length,
        digit_count / text_length,
        uppercase_count / text_length,
    ]


def fit_url_profiles(
    samples_by_target: dict[tuple[str, str], list[str]],
    min_samples: int = 10,
) -> dict[tuple[str, str], IsolationForest]:
    """
    Trains one IsolationForest model per (endpoint, parameter) pair using
    normal observed inputs. Skips pairs with fewer than min_samples examples
    so a profile is not trained on too little data.
    """
    url_profiles = {}

    for target_key, sample_values in samples_by_target.items():
        # Wait until enough normal examples exist before training a model for this field.
        if len(sample_values) < min_samples:
            continue

        # Turn every normal text string into its 5-number feature row.
        feature_rows = [extract_text_features(value) for value in sample_values]

        # contamination=0.05 allows up to 5% unusual noise inside the normal traffic.
        # random_state=42 fixes randomness so the model builds the same trees each run.
        model = IsolationForest(contamination=0.05, random_state=42)
        model.fit(feature_rows)
        url_profiles[target_key] = model

    return url_profiles


def is_anomalous_for_url(
    endpoint: str,
    param_name: str,
    value: str,
    url_profiles: dict[tuple[str, str], IsolationForest],
) -> bool:
    """
    Checks whether an incoming value looks abnormal for a specific (endpoint, param_name).
    Returns True if the value is an anomaly (or if no profile exists yet for that field).
    Returns False if the value matches normal traffic learned for that field.
    """
    target_key = (endpoint, param_name)
    model = url_profiles.get(target_key)

    # Fail-safe: if this field has no trained profile yet, treat the input as suspicious.
    if model is None:
        return True

    # predict() expects a list of rows (a 2D table) and returns -1 (anomaly) or 1 (normal).
    feature_row = extract_text_features(value)
    prediction = model.predict([feature_row])[0]
    return bool(prediction == -1)


def decide_final_action(
    stage1_score: float,
    endpoint: str,
    param_name: str,
    value: str,
    url_profiles: dict[tuple[str, str], IsolationForest],
) -> str:
    """
    Combines Stage 1 (MiniLM attack probability) and Stage 2 (per-URL IsolationForest):
    - Score >= HIGH_RISK_THRESHOLD (0.86): clear attack -> return "BLOCK".
    - Score < LOW_RISK_THRESHOLD (0.28): clear benign input -> return "ALLOW".
    - Borderline score (0.28 to 0.86): ask Stage 2 if the value looks normal for this URL.
    """
    # High-confidence attack from Stage 1: block immediately without consulting Stage 2.
    if stage1_score >= HIGH_RISK_THRESHOLD:
        return "BLOCK"

    # Low-risk benign input from Stage 1: allow immediately without extra Stage 2 work.
    if stage1_score < LOW_RISK_THRESHOLD:
        return "ALLOW"

    # Borderline zone: block only if the value also looks abnormal for this specific URL field.
    if is_anomalous_for_url(endpoint, param_name, value, url_profiles):
        return "BLOCK"
    return "ALLOW"


def save_url_profiles(
    url_profiles: dict[tuple[str, str], IsolationForest],
    file_path: str = SAVED_PROFILE_PATH,
) -> None:
    """
    Saves the trained per-URL IsolationForest models to disk so the proxy can reload them.
    """
    # Create the parent folder (models/) automatically if it does not exist yet.
    Path(file_path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(url_profiles, file_path)


def load_url_profiles(
    file_path: str = SAVED_PROFILE_PATH,
) -> dict[tuple[str, str], IsolationForest]:
    """
    Loads saved per-URL IsolationForest models from disk.
    Returns an empty dictionary if no profile file exists yet.
    """
    if not Path(file_path).exists():
        return {}
    return joblib.load(file_path)

