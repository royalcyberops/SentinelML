"""Evaluate source-window detection on independent synthetic realizations."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pandas as pd
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from sentinelml.detection.ml import Baseline
from sentinelml.detection.rules import findings, settings
from sentinelml.features.windows import groups, profiles
from sentinelml.ingest.files import read_logs
from sentinelml.synthetic import generate


def split(
    directory: Path, seed: int, attacks: bool
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series]:
    """Generate a split and join labels by UTC window and source address."""
    generate(directory, seed, attacks)
    events = read_logs(sorted(directory.glob("*.log")))
    rows = profiles(events)
    truth = (
        pd.read_csv(directory / "labels.csv", parse_dates=["window"])
        .set_index(["window", "src_ip"])
        .label.reindex(rows.index)
    )
    if truth.isna().any() or len(rows) != 192:
        raise ValueError("Incomplete synthetic label alignment")
    return events, rows, truth.ne("benign")


def evaluate(destination: Path) -> dict:
    """Choose contamination by validation F1, then score one untouched test split."""
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        _, train, _ = split(root / "train", 12, False)
        _, validation, vlabels = split(root / "validation", 13, True)
        events, test, labels = split(root / "test", 14, True)
    candidates = {}
    for c in [0.01, 0.02, 0.05]:
        flags = Baseline(train, c).flags(validation)
        candidates[c] = float(
            precision_recall_fscore_support(
                vlabels, flags, average="binary", zero_division=0
            )[2]
        )
    best = max(candidates, key=candidates.get)
    ml = Baseline(train, best).flags(test)
    config = settings()
    rules = pd.Series(
        [bool(findings(g, config)) for _, g in groups(events)], index=test.index
    )
    result = {
        "seeds": [12, 13, 14],
        "contamination": best,
        "validation_f1": candidates,
        "test_windows": len(labels),
        "positive_windows": int(labels.sum()),
        "modes": {},
    }
    for mode, flags in {"rules": rules, "ml": ml, "combined": ml | rules}.items():
        p, r, f, _ = precision_recall_fscore_support(
            labels, flags, average="binary", zero_division=0
        )
        result["modes"][mode] = {
            "precision": p,
            "recall": r,
            "f1": f,
            "confusion": confusion_matrix(labels, flags, labels=[False, True]).tolist(),
        }
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "metrics.json").write_text(json.dumps(result, indent=2) + "\n")
    pd.DataFrame(
        {
            k: [*v["confusion"][0], *v["confusion"][1]]
            for k, v in result["modes"].items()
        },
        index=["TN", "FP", "FN", "TP"],
    ).to_csv(destination / "confusion.csv")
    return result
