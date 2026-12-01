"""Allow running via `python -m straycat`."""

from straycat.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
