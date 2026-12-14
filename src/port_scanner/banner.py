"""The ThreatInsight startup banner.

ASCII only, so it renders on every console including the Windows cp1252 code
page (the original box-drawing banner crashed there). Printed to stderr so that
stdout stays clean for piped or redirected scan results.
"""

from __future__ import annotations

import sys
from typing import TextIO

APP_NAME = "ThreatInsight"
TAGLINE = "Network vulnerability & exposure scanner"

_ART = r"""
        .-~~~-.         _____ _                    _   ___           _       _     _
      .'( )( ).'       |_   _| |__  _ __ ___  __ _| |_|_ _|_ __  ___(_) __ _| |__ | |_
     /.'( ).'(.\        | | | '_ \| '__/ _ \/ _` | __|| || '_ \/ __| |/ _` | '_ \| __|
     | ( )( )( ) |       | | | | | | | |  __/ (_| | |_ | || | | \__ \ | (_| | | | | |_
     \'.( ).( ).'/       |_| |_| |_|_|  \___|\__,_|\__|___|_| |_|___/_|\__, |_| |_|\__|
      '.'( )( ).'                                                     |___/
        '-~~~-'"""


def render_banner(version: str) -> str:
    line = f"  {APP_NAME} v{version} - {TAGLINE}"
    return f"{_ART.rstrip()}\n{line}\n  {'-' * (len(line) - 2)}\n"


def print_banner(version: str, stream: TextIO | None = None, *, force: bool = False) -> None:
    """Print the banner to ``stream`` (default stderr).

    Skipped when the stream is not a terminal, unless ``force`` is set, so it
    never pollutes piped output.
    """
    out = stream or sys.stderr
    if force or out.isatty():
        out.write(render_banner(version))
