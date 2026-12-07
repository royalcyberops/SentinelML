"""Deterministic findings over a fixed UTC source window."""

from importlib.resources import files
from pathlib import Path
from urllib.parse import unquote

import pandas as pd
import yaml


def settings(path: Path | None = None) -> dict:
    """Load packaged defaults with optional YAML overrides."""
    defaults = yaml.safe_load(files("sentinelml").joinpath("defaults.yaml").read_text())
    if path:
        defaults.update(yaml.safe_load(path.read_text()) or {})
    return defaults


def findings(group: pd.DataFrame, config: dict) -> dict[str, dict]:
    """Return matching signals and their measured evidence."""
    hits = {}
    failed = group[group.status == "Failed"]
    users = failed.user.nunique()
    if len(failed) >= config["failures"]:
        kind = "brute_force"
        if users >= config["users"]:
            kind = (
                "credential_stuffing"
                if (group.status == "Accepted").any()
                else "password_spray"
            )
        hits[kind] = {"failed logins": len(failed), "distinct failed usernames": users}
    web = group[group.event_type == "http"]
    if len(web):
        span = max(1, (web.timestamp.max() - web.timestamp.min()).total_seconds())
        if len(web) / span >= config["requests_per_second"]:
            hits["request_burst"] = {"requests": len(web), "elapsed seconds": span}
        missing = web.loc[web.status == "404", "path"].nunique()
        if missing >= config["missing_paths"]:
            hits["directory_enum"] = {"distinct missing paths": missing}
        paths = web.path.map(lambda path: unquote(path).lower())
        for kind, mask in [
            ("sqli_probe", paths.str.contains(r"union\s+select", regex=True)),
            ("xss_probe", paths.str.contains("<script", regex=False)),
            ("sensitive_path", paths.isin(config["sensitive_paths"])),
        ]:
            if mask.any():
                hits[kind] = {"matching requests": int(mask.sum())}
    hour = group.timestamp.dt.hour
    outside = (hour < config["business_start"]) | (hour >= config["business_end"])
    count = int(((group.status == "Accepted") & outside).sum())
    if count:
        hits["off_hours"] = {"off-hours successful logins": count}
    return hits
