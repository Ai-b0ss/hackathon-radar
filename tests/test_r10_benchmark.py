"""Deterministic offline regression test for the R10 Ground-Truth Benchmark (N=50, 13 QA gates)."""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

import radar

ROOT = Path(__file__).resolve().parent.parent
R10_DIR = ROOT / "benchmarks" / "r10"


def _load_evaluator():
    spec = importlib.util.spec_from_file_location("r10_evaluate_benchmark", R10_DIR / "evaluate_benchmark.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class R10GroundTruthBenchmarkTest(unittest.TestCase):
    def test_r10_all_13_qa_gates_pass_on_frozen_baseline_history(self):
        gt_path = R10_DIR / "ground_truth.json"
        before_path = R10_DIR / "baseline_catalog.json"
        hist_path = R10_DIR / "baseline_history.json"
        self.assertTrue(gt_path.is_file(), f"Missing {gt_path}")
        self.assertTrue(before_path.is_file(), f"Missing {before_path}")
        self.assertTrue(hist_path.is_file(), f"Missing {hist_path}")

        ev = _load_evaluator()
        gt_data = json.loads(gt_path.read_text(encoding="utf-8"))
        before_cat = json.loads(before_path.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            radar.replay_history(
                hist_path,
                out_dir,
                dt.date(2026, 12, 8),
            )
            after_cat = json.loads((out_dir / "catalog.json").read_text(encoding="utf-8"))

        before_res = ev.evaluate_catalog(gt_data, before_cat)
        after_res = ev.evaluate_catalog(gt_data, after_cat)

        c = after_res["classification"]
        d = after_res["deduplication"]
        dl = after_res["deadline"]
        pr = after_res["prize"]
        rk = after_res["ranking"]

        self.assertGreaterEqual(c["precision"], 0.70)
        self.assertGreaterEqual(c["recall"], 0.75)
        self.assertGreaterEqual(c["f1"], 0.72)
        self.assertLessEqual(c["false_positive_rate_classifier"], 0.15)
        self.assertLessEqual(c["noise_rate_in_review"], 0.30)
        self.assertLessEqual(d["duplicate_rate_total_detected"], 0.02)
        self.assertGreaterEqual(dl["deadline_precision_exact"], 0.75)
        self.assertGreaterEqual(dl["deadline_precision_near_2d"], 0.85)
        self.assertGreaterEqual(dl["deadline_f1_near_2d"], 0.75)
        self.assertEqual(dl["phantom_future_year_count"], 0)
        self.assertGreaterEqual(pr["prize_recall"], 0.70)
        self.assertGreaterEqual(rk["precision_at_5"], 0.60)
        self.assertGreaterEqual(rk["ndcg_at_10_graded"], 0.80)
        self.assertGreater(c["precision"], before_res["classification"]["precision"])


if __name__ == "__main__":
    unittest.main()
