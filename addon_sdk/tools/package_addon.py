"""Create a validated AeroFoil add-on ZIP from a source directory."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sdk.package import package


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("-o", "--output", type=Path, help="Defaults to dist/<id>.zip")
    parser.add_argument("--force", action="store_true", help="Replace an existing output ZIP")
    args = parser.parse_args()
    try:
        print("Packaged", package(args.folder, args.output, force=args.force))
    except Exception as error:
        parser.exit(1, f"Packaging failed: {error}\n")
