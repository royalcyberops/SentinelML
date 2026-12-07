from sentinelml.detection.rules import findings, settings
from sentinelml.ingest.parser import parse


def test_failed_threshold() -> None:
    """The inclusive limit applies to a source window."""
    event = (
        "Jan  1 09:00:00 lab sshd[1]: Failed password for actor from 192.0.2.4 port 44"
    )
    assert "brute_force" in findings(parse([event] * 12), settings())
    assert not findings(parse([event] * 11), settings())
