"""
Dataset-based Integration and Benchmark Tests using CSIC 2010 Web Application Attacks.

Tests PatternMatcher against real HTTP traffic from csic_database.csv:
- Reads records from module4_ids/csic_database.csv.
- Normalizes each CSV row into a normalized_event dictionary with raw_request_path,
  decoded_request_path, query_string, query_params, user_agent, and body.
- Verifies:
  1. Zero False Positives on Normal traffic.
  2. Detection coverage across SQL_INJECTION, XSS, and PATH_TRAVERSAL.
  3. High precision on flagged requests.
  4. Throughput performance >= 500 req/s without crashes on real-world data.

Quick unit test run on a representative sample:
    python -m unittest module4_ids/tests/test_csic_dataset.py

Full dataset benchmark across all 61,065 rows:
    python module4_ids/tests/test_csic_dataset.py --full
"""

import csv
import os
import sys
import time
import unittest
import urllib.parse
from collections import Counter
from typing import Dict, Any, Optional, Tuple

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from m4_ids.m4_ids_engine.detection_engine.rules.regex_engine import PatternMatcher
CSIC_CSV_PATH = os.path.join(ROOT_DIR, "module4_ids", "csic_database.csv")


def row_to_event(row: Dict[str, str]) -> Tuple[Dict[str, Any], bool]:
    """
    Convert a CSIC 2010 CSV row into a normalized_event for PatternMatcher.
    Returns a tuple of event dict and is_anomalous boolean.
    """
    label = (row.get("classification") or "").strip()
    is_anomalous = label == "1"

    raw_url = (row.get("URL") or "").strip()
    if " HTTP/" in raw_url:
        raw_url = raw_url.split(" HTTP/", 1)[0]

    parsed = urllib.parse.urlsplit(raw_url)
    path_only = parsed.path or "/"
    query_string = parsed.query or ""
    query_params = urllib.parse.parse_qs(query_string, keep_blank_values=True)

    event = {
        "raw_request_path": raw_url,
        "decoded_request_path": urllib.parse.unquote(path_only),
        "query_string": query_string,
        "query_params": query_params,
        "user_agent": row.get("User-Agent") or "",
        "body": row.get("content") or "",
    }
    return event, is_anomalous


def run_csic_benchmark(
    csv_path: str = CSIC_CSV_PATH,
    max_normal: Optional[int] = None,
    max_anomalous: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Scan the CSIC 2010 CSV dataset through PatternMatcher and compute metrics.
    """
    matcher = PatternMatcher()
    counts = Counter()
    attack_types = Counter()
    rules_hit = Counter()
    target_fields = Counter()
    fp_samples = []

    normal_seen = 0
    anomalous_seen = 0
    t_start = time.perf_counter()

    with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            event, is_anomalous = row_to_event(row)

            if is_anomalous:
                if max_anomalous is not None and anomalous_seen >= max_anomalous:
                    if max_normal is not None and normal_seen >= max_normal:
                        break
                    continue
                anomalous_seen += 1
            else:
                if max_normal is not None and normal_seen >= max_normal:
                    if max_anomalous is not None and anomalous_seen >= max_anomalous:
                        break
                    continue
                normal_seen += 1

            res = matcher.scan_request(event)
            detected = res is not None

            if is_anomalous and detected:
                counts["TP"] += 1
                attack_types[res.attack_type] += 1
                rules_hit[res.rule_id] += 1
                target_fields[res.target_field] += 1
            elif not is_anomalous and not detected:
                counts["TN"] += 1
            elif not is_anomalous and detected:
                counts["FP"] += 1
                if len(fp_samples) < 10:
                    fp_samples.append({
                        "rule_id": res.rule_id,
                        "target_field": res.target_field,
                        "matched_value": res.matched_value,
                        "url": event["raw_request_path"],
                        "body": event["body"],
                    })
            else:
                counts["FN"] += 1

    elapsed = time.perf_counter() - t_start
    total = counts["TP"] + counts["TN"] + counts["FP"] + counts["FN"]
    tp, fp = counts["TP"], counts["FP"]
    tn = counts["TN"]

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    throughput = total / elapsed if elapsed > 0 else 0.0

    return {
        "total": total,
        "normal_total": normal_seen,
        "anomalous_total": anomalous_seen,
        "elapsed_seconds": elapsed,
        "throughput_req_per_sec": throughput,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": counts["FN"],
        "precision": precision,
        "fpr": fpr,
        "attack_types": dict(attack_types),
        "rules_hit": dict(rules_hit),
        "target_fields": dict(target_fields),
        "fp_samples": fp_samples,
    }


@unittest.skipUnless(
    os.path.exists(CSIC_CSV_PATH),
    f"CSIC 2010 dataset not found at {CSIC_CSV_PATH}",
)
class TestCSIC2010Dataset(unittest.TestCase):
    """Test Detection Engine on a representative sample of CSIC 2010."""

    @classmethod
    def setUpClass(cls):
        # Sample 2,000 Normal + 2,000 Anomalous rows for fast unit test execution
        cls.report = run_csic_benchmark(
            CSIC_CSV_PATH,
            max_normal=2000,
            max_anomalous=2000,
        )

    def test_dataset_loaded_completely(self):
        self.assertEqual(self.report["normal_total"], 2000)
        self.assertEqual(self.report["anomalous_total"], 2000)
        self.assertEqual(self.report["total"], 4000)

    def test_zero_false_positives_on_normal_traffic(self):
        self.assertEqual(
            self.report["FP"],
            0,
            f"Detected {self.report['FP']} false positives on Normal traffic: {self.report['fp_samples']}",
        )

    def test_high_precision_on_flagged_attacks(self):
        self.assertGreater(self.report["TP"], 0, "Expected attacks to be detected in Anomalous traffic")
        self.assertGreaterEqual(
            self.report["precision"],
            0.99,
            f"Precision too low: {self.report['precision']:.4f}",
        )

    def test_detects_all_three_attack_categories(self):
        detected_types = set(self.report["attack_types"].keys())
        for expected_type in ("SQL_INJECTION", "XSS", "PATH_TRAVERSAL"):
            self.assertIn(
                expected_type,
                detected_types,
                f"Failed to detect {expected_type} in CSIC 2010 sample",
            )

    def test_throughput_performance(self):
        self.assertGreaterEqual(
            self.report["throughput_req_per_sec"],
            500.0,
            f"Scan throughput too slow: {self.report['throughput_req_per_sec']:.1f} req/s",
        )


def _print_report(report: Dict[str, Any]) -> None:
    print("\n" + "=" * 72)
    print("  DETECTION ENGINE BENCHMARK ON CSIC 2010 - csic_database.csv")
    print("=" * 72)
    print(f"  Total Requests  : {report['total']:,} | Normal: {report['normal_total']:,} | Anomalous: {report['anomalous_total']:,}")
    print(f"  Scan Duration   : {report['elapsed_seconds']:.2f}s | Throughput: {report['throughput_req_per_sec']:,.0f} req/s")
    print(f"  True Positives  : {report['TP']:,}")
    print(f"  True Negatives  : {report['TN']:,}")
    print(f"  False Positives : {report['FP']:,} | FPR: {report['fpr'] * 100:.3f}%")
    print(f"  False Negatives : {report['FN']:,} | Note: includes non-CRS attacks such as Buffer Overflow, CRLF, Param Tampering")
    print(f"  Precision       : {report['precision'] * 100:.2f}%")
    print(f"  Attack Types    : {report['attack_types']}")
    print(f"  Rule IDs Hit    : {report['rules_hit']}")
    print("=" * 72)


if __name__ == "__main__":
    if "--full" in sys.argv:
        if not os.path.exists(CSIC_CSV_PATH):
            print(f"[ERROR] File not found: {CSIC_CSV_PATH}")
            sys.exit(1)
        full_report = run_csic_benchmark(CSIC_CSV_PATH)
        _print_report(full_report)
    else:
        unittest.main(verbosity=2)
