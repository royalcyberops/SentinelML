"""Benign-only Isolation Forest and empirical feature deviations."""

import pandas as pd
from sklearn.ensemble import IsolationForest

from sentinelml.features.windows import FEATURES


class Baseline:
    """Fit a repeatable forest and keep descriptive benign statistics."""

    def __init__(self, training: pd.DataFrame, contamination: float = 0.02) -> None:
        self.model = IsolationForest(
            n_estimators=120, contamination=contamination, random_state=42, n_jobs=1
        ).fit(training[FEATURES])
        self.center = training[FEATURES].median()
        self.scale = training[FEATURES].std(ddof=0).clip(lower=0.01)

    def flags(self, rows: pd.DataFrame) -> pd.Series:
        """Flag observations outside the fitted decision boundary."""
        if rows.empty:
            return pd.Series(False, index=rows.index)
        return pd.Series(self.model.predict(rows[FEATURES]) == -1, index=rows.index)

    def deviations(self, row: pd.Series) -> dict[str, float]:
        """Rank observed features by absolute standardized distance from median."""
        ranked = ((row[FEATURES] - self.center) / self.scale).abs().nlargest(3)
        return {name: round(float(row[name]), 3) for name in ranked.index}
