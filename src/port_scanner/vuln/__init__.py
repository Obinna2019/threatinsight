"""Vulnerability assessment for open ports.

After the port scan, :class:`VulnScanner` connects to each open port, works out
which product and version is running (``fingerprint``), runs safe, read-only
checks for common misconfigurations (``checks``), and matches the version
against a built-in list of well-known vulnerabilities (``rules``). It can also
ask the NVD for more CVEs (``nvd``).
"""

from port_scanner.vuln.engine import VulnOptions, VulnScanner
from port_scanner.vuln.fingerprint import ServiceInfo

__all__ = ["ServiceInfo", "VulnOptions", "VulnScanner"]
