"""Convert measured signals into analyst-facing evidence."""

import pandas as pd

from sentinelml.detection.mitre import technique

HIGH = {"brute_force", "password_spray", "sqli_probe", "xss_probe"}


def alert(
    kind: str,
    evidence: dict,
    window: pd.Timestamp,
    ip: str,
    minutes: int,
    raw: list[str],
) -> dict:
    """Explain a rule predicate or the largest baseline feature deviations."""
    measured = ", ".join(f"{value} {name}" for name, value in evidence.items())
    reason = f"{measured} from {ip} in a {minutes}-minute window."
    if kind.startswith("ml_"):
        reason = (
            f"Isolation Forest flagged this {minutes}-minute window for {ip}. Largest baseline deviations: "
            + ", ".join(f"{name} = {value}" for name, value in evidence.items())
            + "."
        )
    severity = "high" if kind in HIGH else "med"
    if kind == "credential_stuffing":
        severity = "critical"
    elif kind.startswith("ml_"):
        severity = "low"
    return {
        "window": window.isoformat(),
        "src_ip": ip,
        "kind": kind,
        "severity": severity,
        "reason": reason,
        "features": evidence,
        "raw": raw,
        **technique(kind),
    }
