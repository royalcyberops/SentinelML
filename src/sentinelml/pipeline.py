"""Shared detection path for CLI and dashboard."""

import pandas as pd

from sentinelml.detection.ml import Baseline
from sentinelml.detection.rules import findings
from sentinelml.explain.alerts import alert
from sentinelml.features.windows import groups, profiles


def detect(
    events: pd.DataFrame, config: dict, baseline: Baseline | None = None
) -> list[dict]:
    """Produce evidence-linked rule and optional anomaly alerts."""
    minutes = config["window_minutes"]
    rows = profiles(events, minutes)
    flags = baseline.flags(rows) if baseline else None
    alerts = []
    for key, group in groups(events, minutes):
        hits = findings(group, config)
        if baseline and flags.at[key]:
            kind = "ml_http"
            if (group.event_type == "ssh").sum() > len(group) / 2:
                kind = (
                    "ml_auth_failure"
                    if (group.status == "Failed").any()
                    else "ml_auth_success"
                )
            hits[kind] = baseline.deviations(rows.loc[key])
        for kind, evidence in hits.items():
            alerts.append(alert(kind, evidence, *key, minutes, group.raw.tolist()))
    return alerts
