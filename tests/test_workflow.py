import json
from pathlib import Path

import pytest

from sentinelml.cli import main, train
from sentinelml.detection.rules import settings
from sentinelml.storage.sqlite import load
from sentinelml.synthetic import CASES


def test_cli_pipeline(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    """Exercise each CLI command through synthetic evidence and persistent state."""
    prefix = ["--state", str(tmp_path)]
    main([*prefix, "demo"])
    alerts = load(tmp_path / "alerts.sqlite")
    assert set(CASES) <= {a["kind"] for a in alerts}
    assert all(a["raw"] and a["reason"] and a["features"] for a in alerts)
    assert any(a["kind"].startswith("ml_") for a in alerts)
    auth = str(tmp_path / "demo/auth.log")
    main([*prefix, "train", str(tmp_path / "benign/auth.log")])
    main([*prefix, "ingest", auth])
    main([*prefix, "detect"])
    main([*prefix, "report"])
    assert "skipped 0 lines" in capsys.readouterr().out
    assert all("sshd" in a["raw"][0] for a in load(tmp_path / "alerts.sqlite"))
    bad = tmp_path / "empty"
    bad.touch()
    with pytest.raises(ValueError):
        train([bad], tmp_path, settings())


def test_evaluation(tmp_path: Path) -> None:
    """Verify that every confusion matrix accounts for the held-out labels."""
    main(["--state", str(tmp_path), "evaluate", "--output", str(tmp_path)])
    result = json.loads((tmp_path / "metrics.json").read_text())
    for mode in result["modes"].values():
        (tn, fp), (fn, tp) = mode["confusion"]
        assert fn + tp == result["positive_windows"]
        assert tn + fp + fn + tp == result["test_windows"]


def test_dashboard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise dashboard startup, selection, filtering and demo replay."""
    from importlib.resources import files

    from streamlit.testing.v1 import AppTest

    monkeypatch.setenv("SENTINELML_STATE", str(tmp_path))
    app = AppTest.from_file(
        str(files("sentinelml.app").joinpath("dashboard.py")), default_timeout=45
    ).run()
    assert not app.exception
    app.button[0].click().run()
    assert not app.exception
    app.multiselect[0].select("high").run()
    assert not app.exception
    app.button[1].click().run()
    assert not app.exception
