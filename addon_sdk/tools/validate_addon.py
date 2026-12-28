"""Validate source or a ZIP without importing the add-on."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sdk.package import validate


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        print("Validated", validate(args.path))
    except Exception as error:
        parser.exit(1, f"Validation failed: {error}\n")
