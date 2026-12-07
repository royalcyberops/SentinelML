from pathlib import Path

import pytest

from sentinelml.detection.mitre import TECHNIQUES, technique
from sentinelml.detection.rules import settings
from sentinelml.features.windows import profiles
from sentinelml.ingest.parser import parse
from sentinelml.pipeline import detect
from sentinelml.storage.sqlite import load, save

AUTH = "Jan  2 03:04:05 lab sshd[7]: Failed password for invalid user actor from 2001:db8::1 port 44"


def test_normalization_and_malformed() -> None:
    """Retain valid evidence alongside invalid addresses, dates and blank lines."""
    web = '192.0.2.1 - - [02/Jan/2025:05:04:05 +0200] "GET / HTTP/1.1" 404 -'
    events = parse(
        [AUTH, web, "", AUTH.replace("2001:db8::1", "bad"), AUTH.replace("Jan", "Abc")]
    )
    assert events.attrs["skipped"] == 3
    assert events.timestamp.nunique() == 1
    assert events.user.tolist() == ["actor", ""]
    assert events.raw.tolist() == [AUTH, web]
    assert profiles(events, entity="user").iloc[0].gap_std == 0
    assert profiles(events).failure_ratio.tolist() == [1, 1]


def test_windows_and_features() -> None:
    """Check half-open UTC windows, distinct users and mean inter-arrival."""
    events = parse(
        [
            AUTH,
            AUTH.replace("03:04:05", "03:04:15").replace("actor", "other"),
            AUTH.replace("03:04:05", "03:05:00"),
        ]
    )
    first, second = profiles(events).itertuples()
    assert (first.events, first.unique_users, first.gap_mean, second.events) == (
        2,
        2,
        10,
        1,
    )
    assert len(profiles(events, entity="user")) == 3


@pytest.mark.parametrize("kind", TECHNIQUES)
def test_mapping(kind: str) -> None:
    """Require a valid ATT&CK URL, tactic and technique name for every signal."""
    mapped = technique(kind)
    assert mapped["link"].endswith(mapped["technique"].replace(".", "/") + "/")
    assert mapped["technique_name"] and mapped["tactic"]


def test_empty_snapshot(tmp_path: Path) -> None:
    """A clean run clears old findings and repeat reads are stable."""
    db = tmp_path / "db"
    assert load(db) == []
    cfg = tmp_path / "config.yaml"
    cfg.write_text("failures: 1")
    result = detect(parse([AUTH]), settings(cfg))
    save(db, result)
    assert load(db) == result
    save(db, detect(parse([]), settings()))
    assert load(db) == []
