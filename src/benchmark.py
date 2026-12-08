import csv
import sys
import time
import urllib.parse
from pathlib import Path

import regex
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

# Anchor project root so running directly from src/ finds imports and data/.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.normalizer import normalize_value
from src.stage1_gpu import load_trained_model, predict_attack_score
from src.stage2_context import decide_final_action, fit_url_profiles

TRAIN_CSV_PATH = PROJECT_ROOT / "data" / "training_data.csv"
TEST_CSV_PATH = PROJECT_ROOT / "data" / "test_data.csv"
CRS_RULES_DIR = PROJECT_ROOT / "data" / "crs_rules"

# Extracts the ModSecurity "@rx <pattern>" value from OWASP CRS .conf lines.
RX_LINE_PATTERN = regex.compile(r'"@rx\s+((?:[^"\\]|\\.)+)"')


def load_rows(csv_path: Path) -> list[tuple[str, int]]:
    """Reads (text, integer label) pairs from a dataset CSV file."""
    with open(csv_path, encoding="utf-8") as csv_file:
        return [(row["text"], int(row["label"])) for row in csv.DictReader(csv_file)]


def load_crs_pl1_patterns(rules_dir: Path = CRS_RULES_DIR) -> list[regex.Pattern]:
    """
    Loads Paranoia Level 1 (default production) @rx patterns from official
    OWASP CRS v4.31.0 .conf files placed inside data/crs_rules/.
    """
    conf_files = sorted(rules_dir.glob("REQUEST-*.conf"))
    if not conf_files:
        raise FileNotFoundError(
            f"No OWASP CRS .conf files found in {rules_dir}. Download them first."
        )

    compiled_patterns = []
    for conf_path in conf_files:
        with open(conf_path, encoding="utf-8") as rule_file:
            for raw_line in rule_file:
                # Stop at the PL2 gate so only default Paranoia Level 1 rules load.
                if '"@lt 2"' in raw_line:
                    break
                match = RX_LINE_PATTERN.search(raw_line)
                if not match:
                    continue
                pattern_text = match.group(1).replace('\\"', '"')
                try:
                    compiled_patterns.append(regex.compile(pattern_text))
                except regex.error:
                    continue

    return compiled_patterns


def predict_owasp_crs(text: str, crs_patterns: list[regex.Pattern]) -> int:
    """
    Returns 1 if any OWASP CRS PL1 regex matches URL-decoded text, else 0.
    Uses a 50 ms per-regex timeout to prevent catastrophic backtracking (ReDoS).
    """
    decoded_text = urllib.parse.unquote_plus(text)
    for pattern in crs_patterns:
        try:
            if pattern.search(decoded_text, timeout=0.05):
                return 1
        except TimeoutError:
            continue
    return 0


def print_metrics(
    name: str, true_labels: list[int], predictions: list[int], elapsed: float
) -> None:
    """Prints accuracy, precision, recall, F1, FPR, latency, and TP/TN/FP/FN."""
    tn, fp, fn, tp = confusion_matrix(true_labels, predictions, labels=[0, 1]).ravel()
    acc = accuracy_score(true_labels, predictions) * 100
    prec = precision_score(true_labels, predictions, zero_division=0) * 100
    rec = recall_score(true_labels, predictions, zero_division=0) * 100
    f1 = f1_score(true_labels, predictions, zero_division=0) * 100
    fpr = (fp / (fp + tn)) * 100 if (fp + tn) else 0.0
    avg_ms = (elapsed / len(true_labels)) * 1000
    print(
        f"{name:<18} | Acc: {acc:5.2f}% | Prec: {prec:5.2f}% | Rec: {rec:5.2f}% "
        f"| F1: {f1:5.2f}% | FPR: {fpr:5.2f}% | {avg_ms:5.2f} ms/req "
        f"| TP:{tp} TN:{tn} FP:{fp} FN:{fn}"
    )


def run_benchmark() -> None:
    """Compares OWASP CRS PL1, Stage 1 Only, and Full AppSec Lite on test_data.csv."""
    crs_patterns = load_crs_pl1_patterns()
    tokenizer, model, compute_device = load_trained_model()
    train_rows = load_rows(TRAIN_CSV_PATH)
    test_rows = load_rows(TEST_CSV_PATH)

    # Fit Stage 2 on real benign rows from training_data.csv (zero test leakage).
    benign_train = [normalize_value(text) for text, label in train_rows if label == 0]
    url_profiles = fit_url_profiles({("/api", "input"): benign_train})
    true_labels = [label for text, label in test_rows]

    print(
        f"\n=== Unseen OWASP Test Split ({len(test_rows)} rows | "
        f"{len(crs_patterns)} OWASP CRS v4.31.0 PL1 @rx rules) ==="
    )

    start = time.perf_counter()
    crs_preds = [predict_owasp_crs(text, crs_patterns) for text, label in test_rows]
    print_metrics("OWASP CRS PL1", true_labels, crs_preds, time.perf_counter() - start)

    start = time.perf_counter()
    clean_texts = [normalize_value(text) for text, label in test_rows]
    scores = [
        predict_attack_score(clean_text, tokenizer, model, compute_device)
        for clean_text in clean_texts
    ]
    stage1_time = time.perf_counter() - start
    stage1_preds = [1 if score >= 0.50 else 0 for score in scores]
    print_metrics("Stage 1 Only", true_labels, stage1_preds, stage1_time)

    start = time.perf_counter()
    full_preds = [
        1
        if decide_final_action(score, "/api", "input", clean_text, url_profiles)
        == "BLOCK"
        else 0
        for clean_text, score in zip(clean_texts, scores)
    ]
    full_time = stage1_time + (time.perf_counter() - start)
    print_metrics("Full AppSec Lite", true_labels, full_preds, full_time)


if __name__ == "__main__":
    run_benchmark()
