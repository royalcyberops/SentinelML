"""Generate local synthetic logs for a demo or benign training split."""

import argparse
from pathlib import Path

from sentinelml.synthetic import generate

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--benign", action="store_true")
    args = parser.parse_args()
    generate(args.directory, args.seed, not args.benign)
