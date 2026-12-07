"""Deterministic local fixtures. No network operations."""

import csv
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

CASES = (
    "brute_force",
    "password_spray",
    "credential_stuffing",
    "request_burst",
    "directory_enum",
    "sqli_probe",
    "xss_probe",
    "off_hours",
)


def generate(
    directory: Path, seed: int = 42, attacks: bool = True, windows: int = 192
) -> None:
    """Write paired UTC logs and source-window ground truth for one split."""
    directory.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    start = datetime(2025, 1, 1, tzinfo=UTC)
    with (
        (directory / "auth.log").open("w") as auth,
        (directory / "access.log").open("w") as web,
        (directory / "labels.csv").open("w", newline="") as truth,
    ):
        writer = csv.writer(truth)
        writer.writerow(["window", "src_ip", "label"])
        for i in range(windows):
            case = CASES[(i // 4) % len(CASES)] if attacks and i % 4 == 0 else "benign"
            hour = rng.randint(8, 20) if case != "off_hours" else 2
            base = start + timedelta(days=i // 12, hours=hour, minutes=(i % 12) * 5)
            ip = f"192.0.2.{rng.randint(1, 240)}"
            writer.writerow([base.isoformat(), ip, case])
            ssh = case in (*CASES[:3], "off_hours") or (
                case == "benign" and rng.random() < 0.4
            )
            n = rng.randint(2, 10)
            if case in CASES[:5]:
                n = rng.randint(20, 45)
            seconds = sorted(rng.sample(range(290), n))
            if case == "request_burst":
                seconds = [k // 4 for k in range(n)]
            account = rng.randrange(16)
            for k, offset in enumerate(seconds):
                stamp = base + timedelta(seconds=offset)
                if ssh:
                    user = k if case in CASES[1:3] else account
                    failed = (
                        case in CASES[:2]
                        or (case == CASES[2] and k % 6 != 0)
                        or (case == "benign" and rng.random() < 0.12)
                    )
                    result = "Failed" if failed else "Accepted"
                    auth.write(
                        f"{stamp.isoformat()} lab sshd[101]: {result} password for "
                        f"actor{user:02d} from {ip} port 50200 ssh2\n"
                    )
                else:
                    path = rng.choice(["/", "/assets/main.css", "/docs", "/news"])
                    if case == "directory_enum":
                        path = f"/archive/section-{k}"
                    elif case == "sqli_probe":
                        path = "/search?q=UNION%20SELECT"
                    elif case == "xss_probe":
                        path = "/search?q=%3Cscript%3E"
                    status = (
                        404 if case == "directory_enum" or rng.random() < 0.04 else 200
                    )
                    date = stamp.strftime("%d/%b/%Y:%H:%M:%S %z")
                    web.write(
                        f'{ip} - - [{date}] "GET {path} HTTP/1.1" '
                        f'{status} 512 "-" "LabBrowser/1.0"\n'
                    )
