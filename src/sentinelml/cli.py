"""Command-line investigation workflow."""

import argparse
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

import pandas as pd

from sentinelml.detection.ml import Baseline
from sentinelml.detection.rules import settings
from sentinelml.evaluation import evaluate
from sentinelml.features.windows import profiles
from sentinelml.ingest.files import read_logs
from sentinelml.pipeline import detect
from sentinelml.storage.sqlite import load, save
from sentinelml.synthetic import generate


def _write(frame: pd.DataFrame, path: Path) -> None:
    with NamedTemporaryFile(dir=path.parent, delete=False, mode="w") as tmp:
        frame.to_csv(tmp, index=False)
    Path(tmp.name).replace(path)


def train(paths: list[Path], root: Path, config: dict, year: int = 2025) -> None:
    """Store benign feature observations for deterministic refitting."""
    rows = profiles(read_logs(paths, year), config["window_minutes"])
    if len(rows) < 2:
        raise ValueError("Training requires at least two benign source windows")
    _write(rows, root / "baseline.csv")


def analyze(
    paths: list[Path], root: Path, config: dict, year: int = 2025
) -> list[dict]:
    """Run combined detection when a benign baseline exists."""
    batch = read_logs(paths, year)
    print(f"Parsed {len(batch)} events; skipped {batch.attrs['skipped']} lines.")
    model = root / "baseline.csv"
    baseline = (
        Baseline(pd.read_csv(model), config["contamination"])
        if model.exists()
        else None
    )
    alerts = detect(batch, config, baseline)
    save(root / "alerts.sqlite", alerts)
    return alerts


def demo(root: Path, config: dict) -> list[dict]:
    """Create synthetic training and investigation data under the state directory."""
    generate(root / "benign", 12, False)
    generate(root / "demo", 42)
    train(sorted((root / "benign").glob("*.log")), root, config)
    return analyze(sorted((root / "demo").glob("*.log")), root, config)


def main(argv: list[str] | None = None) -> None:
    """Dispatch SentinelML commands and print analyst-readable results."""
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--state", type=Path, default=Path(os.getenv("SENTINELML_STATE", ".sentinelml"))
    )
    p.add_argument("--config", type=Path)
    p.add_argument(
        "--year", type=int, default=2025, help="year for legacy SSH timestamps"
    )
    subs = p.add_subparsers(dest="command", required=True)
    for name in ["ingest", "train", "detect", "demo", "report", "evaluate"]:
        sub = subs.add_parser(name)
        if name in {"ingest", "train"}:
            sub.add_argument("logs", type=Path, nargs="+")
        if name == "detect":
            sub.add_argument("logs", type=Path, nargs="*")
        if name == "evaluate":
            sub.add_argument("--output", type=Path, default=Path("docs"))
    args = p.parse_args(argv)
    config = settings(args.config)
    root = args.state
    root.mkdir(parents=True, exist_ok=True)
    if args.command == "evaluate":
        print(evaluate(args.output))
    elif args.command == "train":
        train(args.logs, root, config, args.year)
    elif args.command == "ingest":
        rows = read_logs(args.logs, args.year)
        source = root / "ingested.log"
        with NamedTemporaryFile(dir=root, mode="w", delete=False) as tmp:
            tmp.writelines(raw + "\n" for raw in rows.raw)
        Path(tmp.name).replace(source)
        print(f"Parsed {len(rows)} events; skipped {rows.attrs['skipped']} lines.")
    else:
        if args.command == "detect":
            alerts = analyze(
                args.logs or [root / "ingested.log"], root, config, args.year
            )
        elif args.command == "demo":
            alerts = demo(root, config)
        else:
            alerts = load(root / "alerts.sqlite")
        print(f"{len(alerts)} alerts")
        for item in alerts:
            print(
                item["window"],
                item["severity"],
                item["kind"],
                item["technique"],
                item["reason"],
            )
