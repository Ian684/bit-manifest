"""Allow running as `python -m bit_manifest`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
