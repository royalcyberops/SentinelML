"""File-based ingestion for local evidence."""

from collections.abc import Iterable
from contextlib import ExitStack
from itertools import chain
from pathlib import Path

import pandas as pd

from .parser import parse


def read_logs(paths: Iterable[Path], year: int = 2025) -> pd.DataFrame:
    """Stream input lines through the normalizer and preserve raw event text."""
    with ExitStack() as stack:
        streams = [stack.enter_context(p.open(errors="replace")) for p in paths]
        return parse(chain.from_iterable(streams), year)
