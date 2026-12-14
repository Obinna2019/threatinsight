"""Allow ``python -m port_scanner``."""

import sys

from port_scanner.cli import main

sys.exit(main())
