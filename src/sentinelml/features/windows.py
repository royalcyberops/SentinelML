"""Windowed behavioral profiles for sources and accounts."""

from collections.abc import Iterator

import numpy as np
import pandas as pd

FEATURES = [
    "events",
    "failure_ratio",
    "unique_users",
    "unique_paths",
    "gap_mean",
    "gap_std",
    "hour_sin",
    "hour_cos",
]


def groups(events: pd.DataFrame, minutes: int = 5, entity: str = "src_ip") -> Iterator:
    """Yield observed entity windows in UTC order, with stable evidence ordering."""
    valid = events.loc[events[entity] != ""].sort_values("timestamp", kind="stable")
    yield from valid.groupby(
        [valid.timestamp.dt.floor(f"{minutes}min"), entity], sort=True
    )


def profile(group: pd.DataFrame) -> dict[str, float]:
    """Summarize one sorted group, using zero gap statistics for singletons."""
    gaps = group.timestamp.diff().dt.total_seconds().dropna()
    hour = group.timestamp.iloc[0].hour * np.pi / 12
    return dict(
        zip(
            FEATURES,
            [
                len(group),
                group.status.isin(["Failed"])
                .add(group.status.str.match(r"^[45]\d\d$"))
                .mean(),
                group.user.replace("", None).nunique(),
                group.path.replace("", None).nunique(),
                gaps.mean() if len(gaps) else 0,
                gaps.std(ddof=0) if len(gaps) else 0,
                np.sin(hour),
                np.cos(hour),
            ],
            strict=True,
        )
    )


def profiles(
    events: pd.DataFrame, minutes: int = 5, entity: str = "src_ip"
) -> pd.DataFrame:
    """Build a feature table indexed by window and IP or username."""
    keys, rows = [], []
    for key, group in groups(events, minutes, entity):
        keys.append(key)
        rows.append(profile(group))
    index = pd.MultiIndex.from_tuples(keys, names=["window", entity])
    return pd.DataFrame(rows, index=index, columns=FEATURES)
