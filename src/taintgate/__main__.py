"""Entry point for `python -m taintgate`."""

import sys

from taintgate.cli import main

if __name__ == "__main__":
    sys.exit(main())
