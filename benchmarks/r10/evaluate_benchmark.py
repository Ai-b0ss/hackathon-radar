#!/usr/bin/env python3
"""Ground-Truth Benchmark Evaluator for Hackathon Radar (R10 -> I02 / Q01 QA).

Usage:
  # Evaluate single catalog (e.g., baseline or post-change):
  python evaluate_benchmark.py --gt ../ground_truth.json --catalog docs/catalog.json

  # Evaluate with history.json for confusion matrix across filtered-out states:
  python evaluate_benchmark.py --gt ../ground_truth.json --catalog docs/catalog.json --history docs/history.json

  # Compare BEFORE vs AFTER catalogs (Wave 4 QA regression & improvement proof):
  python evaluate_benchmark.py --gt ../ground_truth.json --before before_catalog.json --after docs/catalog.json --gate
"""
import argparse
import datetime as dt
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit


def norm_url(url: str) -> str:
    """Loose URL canonicalization used only as fallback when exact URL is absent."""
    if not url:
        return ""
    p = urlsplit(url.strip())
    host = (p.netloc or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = (p.path or "/").rstrip("/") or "/"
    if host == "t.me" and path.startswith("/s/"):
        path = path[2:]
    return urlunsplit(("https", host, path, p.query, ""))


def parse_iso_date(s):
    if not s or not isinstance(s, str):
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def extract_review_items(catalog_obj: dict) -> list:
    """Support both v1 (`review`) and potential v2 (`items` / `events`) schemas."""
    if isinstance(catalog_obj, list):
        return catalog_obj
    for key in ("review", "items", "events", "active"):
        val = catalog_obj.get(key)
        if isinstance(val, list):
            return val
    raise ValueError(f"Cannot locate review/items list in catalog keys: {list(catalog_obj.keys())}")


def get_score(item: dict) -> float:
    for key in ("rank_score", "final_score", "score", "roi_score", "ev_score", "topsis_score"):
        if item.get(key) is not None:
            try:
                return float(item[key])
            except (TypeError, ValueError):
                pass
    return 0.0


def dcg(rels: list, k: int) -> float:
    total = 0.0
    for i, r in enumerate(rels[:k], start=1):
        if r > 0:
            total += (2**r - 1) / math.log2(i + 1)
    return total


def ndcg_at_k(rels: list, ideal_rels: list, k: int) -> float:
    idcg = dcg(sorted(ideal_rels, reverse=True), k)
    if idcg <= 0:
        return 0.0
    return dcg(rels, k) / idcg


def evaluate_catalog(gt_data: dict, catalog_obj: dict, history_obj: dict = None) -> dict:
    records = gt_data["records"]
    ref_date = parse_iso_date(gt_data.get("reference_date", "2026-12-08"))
    review = extract_review_items(catalog_obj)

    # Index catalog review items by exact URL and normalized URL
    exact_map = {}
    norm_map = defaultdict(list)
    for rank_idx, item in enumerate(review, start=1):
        u = item.get("url", "")
        if u and u not in exact_map:
            exact_map[u] = (rank_idx, item)
        nu = norm_url(u)
        if nu:
            norm_map[nu].append((rank_idx, item))

    # Map history (optional)
    hist_exact = {}
    hist_norm = {}
    if isinstance(history_obj, dict):
        for u, item in history_obj.items():
            hist_exact[u] = item
            hist_norm[norm_url(u)] = item

    # Determine which GT records are retained in `review`
    # Important: avoid false-matching a duplicate GT record onto its canonical partner via norm_url!
    gt_exact_urls = {r["url"] for r in records}
    matched_rows = []
    seen_catalog_urls = set()

    # Pass 1: exact URL matches
    exact_matches = {}
    for r in records:
        u = r["url"]
        if u in exact_map:
            exact_matches[r["id"]] = exact_map[u]
            seen_catalog_urls.add(u)

    # Pass 2: normalized URL fallback ONLY if not already matched by another GT record
    for r in records:
        rid = r["id"]
        match = exact_matches.get(rid)
        match_mode = "exact" if match else None
        if match is None:
            nu = norm_url(r["url"])
            for cand_rank, cand_item in norm_map.get(nu, []):
                cu = cand_item.get("url", "")
                if cu not in seen_catalog_urls and cu not in gt_exact_urls:
                    match = (cand_rank, cand_item)
                    seen_catalog_urls.add(cu)
                    match_mode = "normalized"
                    break
        retained = match is not None
        cat_rank = match[0] if retained else None
        cat_item = match[1] if retained else None
        hist_item = hist_exact.get(r["url"]) or hist_norm.get(norm_url(r["url"]))
        pred_state = (
            cat_item.get("state", "review")
            if retained
            else (hist_item.get("state", "filtered_out") if hist_item else "filtered_out")
        )
        matched_rows.append({
            "gt": r,
            "retained": retained,
            "match_mode": match_mode,
            "catalog_rank": cat_rank,
            "item": cat_item,
            "pred_state": pred_state,
        })

    # Cluster-level active-event credit:
    # If an active_hackathon cluster (e.g. avito-ml-cup-2026) had its duplicate GT-02 retained
    # while GT-01 was collapsed into GT-02, count the first surviving entry as TP and extras as duplicates.
    retained_rows = [m for m in matched_rows if m["retained"]]
    retained_rows.sort(key=lambda m: (m["catalog_rank"] or 10**9))

    seen_active_clusters = set()
    seen_any_clusters = set()
    tp_cluster = 0
    fp_cluster = 0
    in_sample_extra_dups = 0
    cross_catalog_dups_retained = 0

    for m in retained_rows:
        gt = m["gt"]
        cid = gt.get("canonical_event_id")
        is_underlying_active = gt.get("underlying_status") == "active_hackathon"
        is_dup_of_outside = bool(
            gt.get("duplicate_of_url")
            and (
                gt["duplicate_of_url"] in exact_map
                or norm_url(gt["duplicate_of_url"]) in norm_map
            )
            and cid not in seen_any_clusters
        )
        if cid and cid in seen_any_clusters:
            in_sample_extra_dups += 1
            m["eval_outcome"] = "FP_duplicate"
            fp_cluster += 1
        elif is_dup_of_outside:
            cross_catalog_dups_retained += 1
            m["eval_outcome"] = "FP_cross_catalog_duplicate"
            fp_cluster += 1
            if cid:
                seen_any_clusters.add(cid)
        elif is_underlying_active:
            if cid and cid not in seen_active_clusters:
                seen_active_clusters.add(cid)
                seen_any_clusters.add(cid)
                tp_cluster += 1
                m["eval_outcome"] = "TP"
            elif not cid:
                tp_cluster += 1
                m["eval_outcome"] = "TP"
            else:
                in_sample_extra_dups += 1
                m["eval_outcome"] = "FP_duplicate"
                fp_cluster += 1
        else:
            if cid:
                seen_any_clusters.add(cid)
            fp_cluster += 1
            m["eval_outcome"] = f"FP_{gt['true_label']}"

    n_total = len(records)
    n_retained = len(retained_rows)
    n_true_active = sum(1 for r in records if r["true_label"] == "active_hackathon")
    n_true_negative = n_total - n_true_active

    # Strict record-level TP/FP (matches true_label == "active_hackathon")
    tp_strict = sum(1 for m in retained_rows if m["gt"]["true_label"] == "active_hackathon")
    fp_strict = n_retained - tp_strict
    tn_strict = sum(1 for m in matched_rows if not m["retained"] and m["gt"]["true_label"] != "active_hackathon")
    fn_strict = sum(1 for m in matched_rows if not m["retained"] and m["gt"]["true_label"] == "active_hackathon")

    # Use cluster-aware TP/FP as primary (identical to strict on baseline, fair if dedup keeps canonical partner)
    tp = tp_cluster
    fp = fp_cluster
    fn = n_true_active - tp
    tn = n_true_negative - fp

    precision = (tp / n_retained) if n_retained > 0 else 0.0
    recall = (tp / n_true_active) if n_true_active > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    # Two FPR definitions (both reported explicitly):
    # 1) Noise Rate (1 - Precision) = FP / N_retained
    # 2) Classifier FPR = FP / (FP + TN) = FP / N_true_negative
    noise_rate = (fp / n_retained) if n_retained > 0 else 0.0
    classifier_fpr = (fp / n_true_negative) if n_true_negative > 0 else 0.0

    # Duplicate metrics
    labeled_dups_retained = sum(1 for m in retained_rows if m["gt"]["true_label"] == "duplicate")
    dup_rate_labeled = (labeled_dups_retained / n_retained) if n_retained > 0 else 0.0
    dup_rate_in_sample = (in_sample_extra_dups / n_retained) if n_retained > 0 else 0.0
    dup_rate_total_detected = ((in_sample_extra_dups + cross_catalog_dups_retained) / n_retained) if n_retained > 0 else 0.0

    # Deadline accuracy metrics (evaluated on retained records, and also on all matched w/ history if desired)
    dl_pred_nonnull = 0
    dl_exact_on_pred = 0
    dl_source_exact_on_pred = 0
    dl_near_2d_on_pred = 0
    dl_phantom_next_year = 0
    dl_abs_errors_days = []

    dl_true_nonnull_retained = 0
    dl_exact_on_true_nonnull = 0
    dl_full_exact_incl_null = 0

    for m in retained_rows:
        gt = m["gt"]
        item = m["item"]
        pred_dl = item.get("deadline")
        true_dl = gt.get("true_deadline")
        src_dl = gt.get("source_stated_deadline") or true_dl

        if pred_dl == true_dl:
            dl_full_exact_incl_null += 1
        if true_dl is not None:
            dl_true_nonnull_retained += 1
            if pred_dl == true_dl:
                dl_exact_on_true_nonnull += 1
        if pred_dl is not None:
            dl_pred_nonnull += 1
            pd = parse_iso_date(pred_dl)
            td = parse_iso_date(true_dl)
            if pd and ref_date and pd.year > ref_date.year and (td is None or td.year <= ref_date.year):
                dl_phantom_next_year += 1
            if pred_dl == true_dl:
                dl_exact_on_pred += 1
            if pred_dl == src_dl:
                dl_source_exact_on_pred += 1
            if pd and td:
                err = abs((pd - td).days)
                dl_abs_errors_days.append(err)
                if err <= 2:
                    dl_near_2d_on_pred += 1

    dl_precision_exact = (
        (dl_exact_on_pred / dl_pred_nonnull)
        if dl_pred_nonnull > 0
        else (1.0 if dl_true_nonnull_retained == 0 else 0.0)
    )
    dl_precision_source = (
        (dl_source_exact_on_pred / dl_pred_nonnull)
        if dl_pred_nonnull > 0
        else (1.0 if dl_true_nonnull_retained == 0 else 0.0)
    )
    dl_precision_near_2d = (
        (dl_near_2d_on_pred / dl_pred_nonnull)
        if dl_pred_nonnull > 0
        else (1.0 if dl_true_nonnull_retained == 0 else 0.0)
    )
    dl_recall_exact = (dl_exact_on_true_nonnull / dl_true_nonnull_retained) if dl_true_nonnull_retained > 0 else 1.0
    dl_recall_near_2d = (dl_near_2d_on_pred / dl_true_nonnull_retained) if dl_true_nonnull_retained > 0 else 1.0
    dl_f1_exact = (
        2 * dl_precision_exact * dl_recall_exact / (dl_precision_exact + dl_recall_exact)
        if (dl_precision_exact + dl_recall_exact) > 0
        else 0.0
    )
    dl_f1_near_2d = (
        2 * dl_precision_near_2d * dl_recall_near_2d / (dl_precision_near_2d + dl_recall_near_2d)
        if (dl_precision_near_2d + dl_recall_near_2d) > 0
        else 0.0
    )
    dl_full_accuracy = (dl_full_exact_incl_null / n_retained) if n_retained > 0 else 0.0
    dl_mae_days = (sum(dl_abs_errors_days) / len(dl_abs_errors_days)) if dl_abs_errors_days else 0.0
    dl_median_err_days = (
        sorted(dl_abs_errors_days)[len(dl_abs_errors_days) // 2] if dl_abs_errors_days else 0.0
    )

    # Prize extraction accuracy (on retained records)
    prize_tp = prize_fp = prize_fn = prize_tn = 0
    for m in retained_rows:
        gt_p = bool(m["gt"]["true_has_prize"])
        item = m["item"]
        pred_p = bool(item.get("prize_rub") or item.get("has_prize"))
        if pred_p and gt_p:
            prize_tp += 1
        elif pred_p and not gt_p:
            prize_fp += 1
        elif not pred_p and gt_p:
            prize_fn += 1
        else:
            prize_tn += 1
    prize_precision = (
        (prize_tp / (prize_tp + prize_fp))
        if (prize_tp + prize_fp) > 0
        else (1.0 if prize_fn == 0 else 0.0)
    )
    prize_recall = (prize_tp / (prize_tp + prize_fn)) if (prize_tp + prize_fn) > 0 else 1.0
    prize_f1 = (
        2 * prize_precision * prize_recall / (prize_precision + prize_recall)
        if (prize_precision + prize_recall) > 0
        else 0.0
    )

    # Ranking metrics over retained GT records ordered by catalog rank
    # Note: for Top-K precision on catalog positions <= K among our benchmark:
    # Since ALL Top-20 baseline items are in GT, P@5/P@10/P@20 are exact on baseline!
    # On any modified catalog, we rank retained GT items by their new catalog_rank.
    rels_binary = [1 if m.get("eval_outcome") == "TP" else 0 for m in retained_rows]
    rels_graded = [
        (3 if m["gt"]["true_has_prize"] else 2) if m.get("eval_outcome") == "TP" else 0
        for m in retained_rows
    ]
    ideal_binary = [1] * n_true_active
    ideal_graded = sorted(
        [(3 if r["true_has_prize"] else 2) for r in records if r["true_label"] == "active_hackathon"],
        reverse=True,
    )

    def prec_at(k):
        if not retained_rows:
            return 0.0
        denom = min(k, len(retained_rows))
        return sum(rels_binary[:denom]) / denom

    first_tp_pos = next((i + 1 for i, rel in enumerate(rels_binary) if rel == 1), None)
    mrr = (1.0 / first_tp_pos) if first_tp_pos else 0.0
    # Mean Reciprocal Rank across ALL true active hackathons (average 1/rank, 0 if dropped)
    active_rrs = []
    for pos, m in enumerate(retained_rows, start=1):
        if m.get("eval_outcome") == "TP":
            active_rrs.append(1.0 / pos)
    while len(active_rrs) < n_true_active:
        active_rrs.append(0.0)
    mean_active_rr = sum(active_rrs) / n_true_active if n_true_active else 0.0

    # Breakdown by true_label and by stratum
    by_label = {}
    for lbl in ("active_hackathon", "closed_or_past", "duplicate", "not_competition", "restricted_school"):
        sub = [m for m in matched_rows if m["gt"]["true_label"] == lbl]
        ret = sum(1 for m in sub if m["retained"])
        by_label[lbl] = {
            "total": len(sub),
            "retained_in_review": ret,
            "filtered_out": len(sub) - ret,
            "retention_rate": (ret / len(sub)) if sub else 0.0,
        }

    by_stratum = {}
    for st in ("top20", "deadline", "random_mid", "random_tail"):
        sub = [m for m in matched_rows if st in m["gt"]["strata"]]
        ret_sub = [m for m in sub if m["retained"]]
        tp_sub = sum(1 for m in ret_sub if m.get("eval_outcome") == "TP")
        by_stratum[st] = {
            "total": len(sub),
            "retained": len(ret_sub),
            "tp": tp_sub,
            "precision_retained": (tp_sub / len(ret_sub)) if ret_sub else 0.0,
        }

    # Confusion matrix: true_label -> Counter(pred_state)
    confusion = {}
    for m in matched_rows:
        tl = m["gt"]["true_label"]
        ps = m["pred_state"]
        confusion.setdefault(tl, Counter())[ps] += 1
    confusion = {k: dict(v) for k, v in confusion.items()}

    return {
        "catalog_date": catalog_obj.get("date") if isinstance(catalog_obj, dict) else None,
        "catalog_review_total": len(review),
        "benchmark_total": n_total,
        "benchmark_retained": n_retained,
        "benchmark_filtered_out": n_total - n_retained,
        "counts": {
            "TP": tp,
            "FP": fp,
            "TN": tn,
            "FN": fn,
            "TP_strict": tp_strict,
            "FP_strict": fp_strict,
            "true_active": n_true_active,
            "true_negative": n_true_negative,
        },
        "classification": {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "false_positive_rate_classifier": round(classifier_fpr, 4),
            "noise_rate_in_review": round(noise_rate, 4),
        },
        "deduplication": {
            "labeled_duplicates_retained": labeled_dups_retained,
            "duplicate_rate_labeled": round(dup_rate_labeled, 4),
            "in_sample_cluster_dups_retained": in_sample_extra_dups,
            "cross_catalog_dups_retained": cross_catalog_dups_retained,
            "duplicate_rate_in_sample": round(dup_rate_in_sample, 4),
            "duplicate_rate_total_detected": round(dup_rate_total_detected, 4),
        },
        "deadline": {
            "predicted_nonnull_count": dl_pred_nonnull,
            "true_nonnull_retained_count": dl_true_nonnull_retained,
            "exact_matches_on_predicted": dl_exact_on_pred,
            "source_text_exact_matches_on_predicted": dl_source_exact_on_pred,
            "near_2d_matches_on_predicted": dl_near_2d_on_pred,
            "phantom_future_year_count": dl_phantom_next_year,
            "deadline_precision_exact": round(dl_precision_exact, 4),
            "deadline_precision_source_text": round(dl_precision_source, 4),
            "deadline_precision_near_2d": round(dl_precision_near_2d, 4),
            "deadline_recall_exact": round(dl_recall_exact, 4),
            "deadline_recall_near_2d": round(dl_recall_near_2d, 4),
            "deadline_f1_exact": round(dl_f1_exact, 4),
            "deadline_f1_near_2d": round(dl_f1_near_2d, 4),
            "deadline_full_accuracy_incl_null": round(dl_full_accuracy, 4),
            "deadline_mae_days": round(dl_mae_days, 1),
            "deadline_median_error_days": round(dl_median_err_days, 1),
        },
        "prize": {
            "TP": prize_tp,
            "FP": prize_fp,
            "FN": prize_fn,
            "TN": prize_tn,
            "prize_precision": round(prize_precision, 4),
            "prize_recall": round(prize_recall, 4),
            "prize_f1": round(prize_f1, 4),
        },
        "ranking": {
            "precision_at_5": round(prec_at(5), 4),
            "precision_at_10": round(prec_at(10), 4),
            "precision_at_20": round(prec_at(20), 4),
            "mrr_first_active": round(mrr, 4),
            "mean_active_rr": round(mean_active_rr, 4),
            "ndcg_at_10_binary": round(ndcg_at_k(rels_binary, ideal_binary, 10), 4),
            "ndcg_at_20_binary": round(ndcg_at_k(rels_binary, ideal_binary, 20), 4),
            "ndcg_at_10_graded": round(ndcg_at_k(rels_graded, ideal_graded, 10), 4),
            "ndcg_at_20_graded": round(ndcg_at_k(rels_graded, ideal_graded, 20), 4),
        },
        "by_true_label": by_label,
        "by_stratum": by_stratum,
        "confusion_matrix": confusion,
    }


def pct(v: float) -> str:
    return f"{v * 100:.1f}%"


def print_single_report(m: dict, title: str = "Benchmark Evaluation"):
    c = m["classification"]
    d = m["deduplication"]
    dl = m["deadline"]
    pr = m["prize"]
    rk = m["ranking"]
    cnt = m["counts"]
    print(f"=== {title} ===")
    print(f"Catalog date: {m['catalog_date']} | Total review items: {m['catalog_review_total']}")
    print(f"Benchmark retained in review: {m['benchmark_retained']}/{m['benchmark_total']} "
          f"(TP={cnt['TP']}, FP={cnt['FP']}, TN={cnt['TN']}, FN={cnt['FN']})")
    print(f"  Precision (Active / Retained):      {pct(c['precision'])} ({cnt['TP']}/{m['benchmark_retained']})")
    print(f"  Recall (Active Retained / True):    {pct(c['recall'])} ({cnt['TP']}/{cnt['true_active']})")
    print(f"  F1 Score:                           {pct(c['f1'])}")
    print(f"  Noise Rate (1 - Precision):         {pct(c['noise_rate_in_review'])} ({cnt['FP']}/{m['benchmark_retained']})")
    print(f"  Classifier FPR (FP / Negatives):    {pct(c['false_positive_rate_classifier'])} ({cnt['FP']}/{cnt['true_negative']})")
    print(f"  Duplicate Rate (labeled):           {pct(d['duplicate_rate_labeled'])} ({d['labeled_duplicates_retained']}/{m['benchmark_retained']})")
    print(f"  Duplicate Rate (in-sample cluster): {pct(d['duplicate_rate_in_sample'])} ({d['in_sample_cluster_dups_retained']}/{m['benchmark_retained']})")
    print(f"  Deadline Precision (exact ±0d):     {pct(dl['deadline_precision_exact'])} ({dl['exact_matches_on_predicted']}/{dl['predicted_nonnull_count']})")
    print(f"  Deadline Precision (source text):   {pct(dl['deadline_precision_source_text'])} ({dl['source_text_exact_matches_on_predicted']}/{dl['predicted_nonnull_count']})")
    print(f"  Deadline Precision (near ±2d):      {pct(dl['deadline_precision_near_2d'])} ({dl['near_2d_matches_on_predicted']}/{dl['predicted_nonnull_count']})")
    print(f"  Deadline Recall (exact on nonnull): {pct(dl['deadline_recall_exact'])} ({dl['exact_matches_on_predicted']}/{dl['true_nonnull_retained_count']})")
    print(f"  Deadline Full Accuracy (incl null): {pct(dl['deadline_full_accuracy_incl_null'])}")
    print(f"  Phantom Future-Year (2027+) Count:  {dl['phantom_future_year_count']} | MAE={dl['deadline_mae_days']}d | MedianErr={dl['deadline_median_error_days']}d")
    print(f"  Prize Precision / Recall / F1:      {pct(pr['prize_precision'])} / {pct(pr['prize_recall'])} / {pct(pr['prize_f1'])} (TP={pr['TP']} FP={pr['FP']} FN={pr['FN']})")
    print(f"  Ranking P@5 / P@10 / P@20:          {pct(rk['precision_at_5'])} / {pct(rk['precision_at_10'])} / {pct(rk['precision_at_20'])}")
    print(f"  NDCG@10 (bin/grad) / NDCG@20:       {rk['ndcg_at_10_binary']:.4f} / {rk['ndcg_at_10_graded']:.4f} | {rk['ndcg_at_20_binary']:.4f} / {rk['ndcg_at_20_graded']:.4f}")
    print("\nBreakdown by true_label:")
    for lbl, info in m["by_true_label"].items():
        print(f"  {lbl:20s}: retained={info['retained_in_review']:2d}/{info['total']:2d} ({pct(info['retention_rate'])})")
    print("\nBreakdown by stratum:")
    for st, info in m["by_stratum"].items():
        print(f"  {st:12s}: retained={info['retained']:2d}/{info['total']:2d}, TP={info['tp']:2d}, Prec={pct(info['precision_retained'])}")


def print_diff_markdown(before: dict, after: dict) -> bool:
    """Print before-vs-after Markdown table and return True iff QA gates pass."""
    rows = [
        ("Precision (Active / Retained)", before["classification"]["precision"], after["classification"]["precision"], True, 0.70),
        ("Recall (Active Hackathons)", before["classification"]["recall"], after["classification"]["recall"], True, 0.75),
        ("F1 Score", before["classification"]["f1"], after["classification"]["f1"], True, 0.72),
        ("Classifier FPR (FP / 46 negs)", before["classification"]["false_positive_rate_classifier"], after["classification"]["false_positive_rate_classifier"], False, 0.15),
        ("Noise Rate in Review (1-Prec)", before["classification"]["noise_rate_in_review"], after["classification"]["noise_rate_in_review"], False, 0.30),
        ("Duplicate Rate (total detected)", before["deduplication"]["duplicate_rate_total_detected"], after["deduplication"]["duplicate_rate_total_detected"], False, 0.02),
        ("Deadline Precision (exact ±0d)", before["deadline"]["deadline_precision_exact"], after["deadline"]["deadline_precision_exact"], True, 0.75),
        ("Deadline Precision (near ±2d)", before["deadline"]["deadline_precision_near_2d"], after["deadline"]["deadline_precision_near_2d"], True, 0.85),
        ("Deadline F1 (near ±2d)", before["deadline"]["deadline_f1_near_2d"], after["deadline"]["deadline_f1_near_2d"], True, 0.75),
        ("Prize Recall", before["prize"]["prize_recall"], after["prize"]["prize_recall"], True, 0.70),
        ("Precision@5", before["ranking"]["precision_at_5"], after["ranking"]["precision_at_5"], True, 0.60),
        ("NDCG@10 (graded)", before["ranking"]["ndcg_at_10_graded"], after["ranking"]["ndcg_at_10_graded"], True, 0.80),
    ]
    print("| Metric | Before (Baseline) | After (v2) | Delta | Target | Gate |")
    print("|---|---:|---:|---:|---:|:---:|")
    all_pass = True
    for name, bv, av, higher_better, target in rows:
        delta = av - bv
        sign = "+" if delta >= 0 else ""
        passed = (av >= target) if higher_better else (av <= target)
        if not passed:
            all_pass = False
        tgt_s = f">= {pct(target)}" if higher_better else f"<= {pct(target)}"
        gate = "PASS" if passed else "FAIL"
        print(f"| {name} | {pct(bv)} | {pct(av)} | {sign}{delta*100:.1f} pp | {tgt_s} | {gate} |")

    pb = before["deadline"]["phantom_future_year_count"]
    pa = after["deadline"]["phantom_future_year_count"]
    p_pass = pa == 0
    if not p_pass:
        all_pass = False
    print(f"| Phantom Future-Year Deadlines (2027+) | {pb} | {pa} | {pa - pb:+d} | == 0 | {'PASS' if p_pass else 'FAIL'} |")
    return all_pass


def main():
    ap = argparse.ArgumentParser(description="Hackathon Radar R10 Ground-Truth Evaluator")
    ap.add_argument("--gt", type=Path, required=True, help="Path to ground_truth.json")
    ap.add_argument("--catalog", type=Path, help="Single catalog.json to evaluate")
    ap.add_argument("--history", type=Path, help="Optional history.json for confusion matrix")
    ap.add_argument("--before", type=Path, help="Baseline catalog.json (diff mode)")
    ap.add_argument("--after", type=Path, help="Candidate catalog.json (diff mode)")
    ap.add_argument("--json-out", type=Path, help="Optional JSON output path")
    ap.add_argument("--gate", action="store_true", help="Exit code 2 if QA target gates fail in diff mode")
    args = ap.parse_args()

    gt_data = json.loads(args.gt.read_text(encoding="utf-8"))

    if args.before and args.after:
        b_res = evaluate_catalog(gt_data, json.loads(args.before.read_text(encoding="utf-8")))
        a_res = evaluate_catalog(gt_data, json.loads(args.after.read_text(encoding="utf-8")))
        passed = print_diff_markdown(b_res, a_res)
        if args.json_out:
            args.json_out.write_text(
                json.dumps({"before": b_res, "after": a_res, "qa_gates_passed": passed}, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        if args.gate and not passed:
            sys.exit(2)
    elif args.catalog:
        hist = json.loads(args.history.read_text(encoding="utf-8")) if args.history else None
        res = evaluate_catalog(gt_data, json.loads(args.catalog.read_text(encoding="utf-8")), hist)
        print_single_report(res)
        if args.json_out:
            args.json_out.write_text(json.dumps(res, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    else:
        ap.error("Provide either --catalog or both --before and --after")


if __name__ == "__main__":
    main()
