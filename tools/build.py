"""Build an offline executable containing only the application package."""

import argparse
import shutil
import tempfile
import zipapp
from pathlib import Path


def build(output: Path) -> Path:
    root = Path(__file__).resolve().parent.parent
    destination = Path(output).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="signaltrail-build-") as temporary:
        staging = Path(temporary)
        shutil.copytree(
            root / "signaltrail",
            staging / "signaltrail",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        (staging / "__main__.py").write_text(
            "from signaltrail.cli import entrypoint\nraise SystemExit(entrypoint())\n",
            encoding="utf-8",
        )
        zipapp.create_archive(
            staging, target=destination, interpreter="/usr/bin/env python3"
        )
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "dist" / "signaltrail.pyz",
    )
    args = parser.parse_args()
    print(build(args.output))


if __name__ == "__main__":
    main()
