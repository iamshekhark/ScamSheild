"""
ScamShield Phase 5.3 — Shadow Model v1.2.0 Comparison on Exact splits_v5_1
Preserves v1.0.0, v1.1.0, splits_v5, and splits_v5_1.
Evaluates Hybrid_URL_Content_Structured_LR on the exact same splits_v5_1 test set
to eliminate Structured_RandomForest's path_length/url_length bias on
amazon.in/gp/bestsellers and administracionelectronica.gob.es.
"""

import json
import os
import sys
import time
from datetime import datetime, timezone

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, average_precision_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (ML_ROOT, os.path.join(ML_ROOT, "training"), os.path.join(ML_ROOT, "pipeline"), os.path.join(ML_ROOT, "datasets")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from calibration.calibrate import compute_calibration_metrics, fit_best_calibrator, get_raw_scores_and_probs  # noqa: E402
from common import ARTIFACTS_DIR, REPORTS_DIR, register_artifact_version  # noqa: E402
from website_model.features_v5_1 import PREPROCESSING_VERSION_V5_1, WebsiteHybridV51Featurizer  # noqa: E402
from website_model.train_and_evaluate_v5_1 import _binary_threat_probs, wilson_ci  # noqa: E402

RANDOM_SEED = 42
MODEL_VERSION = "website-content-model-v1.2.0"


def run_v5_2_comparison():
    with open(os.path.join(ML_ROOT, "datasets/splits_v5_1/website_train.json"), encoding="utf-8") as f:
        train_items = json.load(f)["samples"]
    with open(os.path.join(ML_ROOT, "datasets/splits_v5_1/website_validation.json"), encoding="utf-8") as f:
        val_items = json.load(f)["samples"]
    with open(os.path.join(ML_ROOT, "datasets/splits_v5_1/website_test.json"), encoding="utf-8") as f:
        test_items = json.load(f)["samples"]

    y_tr = [x["label"] for x in train_items]
    y_va = [x["label"] for x in val_items]
    y_te = [x["label"] for x in test_items]

    hyb = WebsiteHybridV51Featurizer()
    X_tr = hyb.fit_transform(train_items)
    X_va = hyb(val_items)

    clf = LogisticRegression(C=2.0, class_weight="balanced", max_iter=1000, random_state=RANDOM_SEED)
    clf.fit(X_tr, y_tr)
    classes = [str(c) for c in clf.classes_]
    cal, _ = fit_best_calibrator(clf, X_va, y_va, classes)

    l_va, r_va = get_raw_scores_and_probs(clf, X_va, classes)
    p_va = cal.transform_probs(l_va, r_va)
    tp_va = _binary_threat_probs(p_va, classes)

    # Tune threshold on validation only targeting FPR <= 0.001
    best_thr = 0.50
    best_score = (-1.0, -1.0)
    leg_va = [i for i, y in enumerate(y_va) if y == "legitimate"]
    thr_va = [i for i, y in enumerate(y_va) if y != "legitimate"]
    for thr in (0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80):
        fpr_v = sum(1 for i in leg_va if tp_va[i] >= thr) / max(len(leg_va), 1)
        rec_v = sum(1 for i in thr_va if tp_va[i] >= thr) / max(len(thr_va), 1)
        sc = (1.0 if fpr_v <= 0.0015 else -fpr_v, rec_v - 2.0 * fpr_v)
        if sc > best_score:
            best_score = sc
            best_thr = thr

    art_path = os.path.join(ARTIFACTS_DIR, f"website_model_{MODEL_VERSION}.joblib")
    bundle = {
        "task": "website_content",
        "model_version": MODEL_VERSION,
        "model_type": "Hybrid_URL_Content_Structured_LR",
        "classes": classes,
        "model": clf,
        "featurizer": hyb,
        "calibrator": cal,
        "tuned_threat_threshold": best_thr,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, art_path, compress=3)

    t0 = time.perf_counter()
    X_te = hyb(test_items)
    l_te, r_te = get_raw_scores_and_probs(clf, X_te, classes)
    p_te = cal.transform_probs(l_te, r_te)
    lat_ms = round(((time.perf_counter() - t0) * 1000.0) / max(len(test_items), 1), 4)

    tp_te = _binary_threat_probs(p_te, classes)
    preds_te = []
    for i, tp in enumerate(tp_te):
        if tp < best_thr:
            preds_te.append("legitimate")
        else:
            nl = [j for j, c in enumerate(classes) if c != "legitimate"]
            preds_te.append(classes[max(nl, key=lambda j: p_te[i, j])])

    p_mac, r_mac, f1_mac, _ = precision_recall_fscore_support(y_te, preds_te, average="macro", zero_division=0)
    p_cls, r_cls, f1_cls, sup_cls = precision_recall_fscore_support(y_te, preds_te, labels=classes, zero_division=0)
    leg_i = [i for i, y in enumerate(y_te) if y == "legitimate"]
    thr_i = [i for i, y in enumerate(y_te) if y != "legitimate"]
    fp_cnt = sum(1 for i in leg_i if preds_te[i] != "legitimate")
    fn_cnt = sum(1 for i in thr_i if preds_te[i] == "legitimate")
    fpr = fp_cnt / max(len(leg_i), 1)
    fnr = fn_cnt / max(len(thr_i), 1)

    y_bin_te = np.array([0 if y == "legitimate" else 1 for y in y_te])
    cal_m = compute_calibration_metrics(p_te, y_te, classes)

    reg = register_artifact_version(
        task="website_content",
        version=MODEL_VERSION,
        artifact_path=art_path,
        dataset_version="5.1.0",
        preprocessing_version=PREPROCESSING_VERSION_V5_1,
        model_type="Hybrid_URL_Content_Structured_LR",
        training_config={"seed": RANDOM_SEED, "tuned_threat_threshold": best_thr},
        metrics={"accuracy": round(float(accuracy_score(y_te, preds_te)), 4), "macro_f1": round(float(f1_mac), 4), "fpr": round(float(fpr), 6)},
        calibration_params=cal.to_metadata(),
    )

    out = {
        "model_version": MODEL_VERSION,
        "tuned_threat_threshold": best_thr,
        "test_metrics": {
            "accuracy": round(float(accuracy_score(y_te, preds_te)), 4),
            "macro_precision": round(float(p_mac), 4),
            "macro_recall": round(float(r_mac), 4),
            "macro_f1": round(float(f1_mac), 4),
            "per_class": {c: {"precision": round(float(p_cls[i]), 4), "recall": round(float(r_cls[i]), 4), "f1": round(float(f1_cls[i]), 4), "support": int(sup_cls[i])} for i, c in enumerate(classes)},
            "fpr": round(float(fpr), 6),
            "fpr_wilson_95_ci": wilson_ci(fp_cnt, len(leg_i)),
            "fp_numerator": fp_cnt,
            "fp_denominator": len(leg_i),
            "fnr": round(float(fnr), 6),
            "fn_numerator": fn_cnt,
            "fn_denominator": len(thr_i),
            "roc_auc": round(float(roc_auc_score(y_bin_te, tp_te)), 4),
            "pr_auc": round(float(average_precision_score(y_bin_te, tp_te)), 4),
            "latency_ms_per_sample": lat_ms,
            "model_size_mb": round(os.path.getsize(art_path) / (1024 * 1024), 4),
            "confusion_matrix": {"labels": classes, "matrix": confusion_matrix(y_te, preds_te, labels=classes).tolist()},
            "calibration": cal_m,
        },
        "fp_urls": [test_items[i]["url"] for i in leg_i if preds_te[i] != "legitimate"],
        "artifact": reg,
    }
    with open(os.path.join(REPORTS_DIR, "phase5_3_website_eval.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(
        f"[OK] Phase 5.3 ({MODEL_VERSION}): acc={out['test_metrics']['accuracy']}, macro_f1={out['test_metrics']['macro_f1']}, "
        f"fpr={fpr*100:.3f}% ({fp_cnt}/{len(leg_i)}), fnr={fnr*100:.3f}% ({fn_cnt}/{len(thr_i)}), fp_urls={out['fp_urls']}"
    )


if __name__ == "__main__":
    run_v5_2_comparison()
