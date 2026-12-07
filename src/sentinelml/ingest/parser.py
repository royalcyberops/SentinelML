"""Normalize OpenSSH password records and HTTP common/combined access logs."""

import re
from collections.abc import Iterable
from datetime import datetime
from ipaddress import ip_address

import pandas as pd

SSH = re.compile(
    r"(?P<ts>.+?) \S+ sshd(?:\[\d+\])?: (?P<status>Failed|Accepted) (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
WEB = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^]]+)\] "(?P<method>\S+) (?P<path>\S+) HTTP/[\d.]+" (?P<status>\d{3}) (?:\d+|-)(?: "[^"]*" "(?P<agent>[^"]*)")?'
)
COLUMNS = [
    "timestamp",
    "src_ip",
    "user",
    "event_type",
    "status",
    "path",
    "user_agent",
    "method",
    "raw",
]


def parse(lines: Iterable[str], year: int = 2025) -> pd.DataFrame:
    """Parse supported lines, counting skipped records in attrs['skipped']."""
    rows = []
    skipped = 0
    for line in lines:
        raw = line.rstrip("\r\n")
        try:
            if match := WEB.fullmatch(raw):
                g = match.groupdict()
                stamp = datetime.strptime(g["ts"], "%d/%b/%Y:%H:%M:%S %z")
                fields = [
                    "",
                    "http",
                    g["status"],
                    g["path"],
                    g["agent"] or "",
                    g["method"],
                ]
            elif match := SSH.match(raw):
                g = match.groupdict()
                try:
                    stamp = datetime.fromisoformat(g["ts"])
                except ValueError:
                    stamp = datetime.strptime(f"{year} {g['ts']}", "%Y %b %d %H:%M:%S")
                fields = [g["user"], "ssh", g["status"], "", "", ""]
            else:
                raise ValueError
            rows.append(
                [
                    pd.to_datetime(stamp, utc=True),
                    str(ip_address(g["ip"])),
                    *fields,
                    raw,
                ]
            )
        except (ValueError, OverflowError):
            skipped += 1
    frame = pd.DataFrame(rows, columns=COLUMNS)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
    frame.attrs["skipped"] = skipped
    return frame
