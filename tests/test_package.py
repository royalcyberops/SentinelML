from importlib.metadata import version


def test_package_installed() -> None:
    """Verify that the editable distribution is discoverable."""
    assert version("sentinelml") == "0.1.0"
