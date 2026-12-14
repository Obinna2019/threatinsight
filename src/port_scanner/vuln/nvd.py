"""Optional CVE lookup against the NIST National Vulnerability Database (NVD).

Uses the public CVE API 2.0 with ``virtualMatchString`` set to the detected
product's CPE. Without an API key the NVD allows about 5 requests per 30
seconds, so lookups are throttled and cached on disk. Set ``NVD_API_KEY`` to
go faster (https://nvd.nist.gov/developers/request-an-api-key).
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from port_scanner.models import Finding, Severity

logger = logging.getLogger(__name__)

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"
CACHE_TTL = 24 * 3600


def default_cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(Path.home(), ".cache")
    return Path(base) / "port_scanner" / "nvd"


class NvdClient:
    """Look up CVEs for a CPE name, with throttling and a 24-hour disk cache."""

    def __init__(self, api_key: str | None = None, cache_dir: Path | None = None,
                 timeout: float = 20.0, max_results: int = 10) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self.cache_dir = cache_dir or default_cache_dir()
        self.timeout = timeout
        self.max_results = max_results
        self.interval = 0.7 if self.api_key else 6.5
        self._lock = threading.Lock()
        self._last_request = 0.0
        self.failed = False

    def lookup(self, cpe: str) -> list[Finding]:
        data = self._cached(cpe)
        if data is None:
            data = self._fetch(cpe)
            if data is None:
                return []
            self._store(cpe, data)
        return parse_response(data, self.max_results)

    def _cache_path(self, cpe: str) -> Path:
        return self.cache_dir / (urllib.parse.quote(cpe, safe="") + ".json")

    def _cached(self, cpe: str) -> dict[str, Any] | None:
        path = self._cache_path(cpe)
        try:
            if time.time() - path.stat().st_mtime > CACHE_TTL:
                return None
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return loaded if isinstance(loaded, dict) else None

    def _store(self, cpe: str, data: dict[str, Any]) -> None:
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            self._cache_path(cpe).write_text(json.dumps(data), encoding="utf-8")
        except OSError as exc:
            logger.debug("Could not cache NVD result: %s", exc)

    def _fetch(self, cpe: str) -> dict[str, Any] | None:
        query = urllib.parse.urlencode({"virtualMatchString": cpe, "noRejected": ""})
        url = f"{API_URL}?{query}"
        # Defence in depth: API_URL is a hardcoded https constant, but verify the scheme
        # before opening so a future change can never turn this into a file:// or other read.
        if urllib.parse.urlparse(url).scheme != "https":
            logger.error("Refusing non-HTTPS NVD URL")
            return None
        request = urllib.request.Request(  # noqa: S310 - scheme verified https above
            url, headers={"User-Agent": "port-scanner-vuln/2.1"})
        if self.api_key:
            request.add_header("apiKey", self.api_key)
        with self._lock:  # one request at a time, spaced to respect the rate limit
            wait = self._last_request + self.interval - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            try:
                with urllib.request.urlopen(  # noqa: S310  # nosec B310 - scheme verified https above
                        request, timeout=self.timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
            except (urllib.error.URLError, OSError, ValueError) as exc:
                if not self.failed:
                    logger.warning("NVD lookup failed (%s); continuing with built-in rules", exc)
                self.failed = True
                return None
            finally:
                self._last_request = time.monotonic()
        return payload if isinstance(payload, dict) else None


def _score(metrics: dict[str, Any]) -> float | None:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        for entry in entries:
            score = entry.get("cvssData", {}).get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def parse_response(data: dict[str, Any], max_results: int = 10) -> list[Finding]:
    """Turn an NVD CVE API 2.0 response into findings, highest CVSS first."""
    findings: list[Finding] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue
        description = next((d.get("value", "") for d in cve.get("descriptions", [])
                            if d.get("lang") == "en"), "")
        score = _score(cve.get("metrics", {}))
        title = description.split(". ")[0][:150] if description else cve_id
        findings.append(Finding(
            id=cve_id, title=title,
            severity=Severity.from_cvss(score) if score is not None else Severity.MEDIUM,
            description=description, cvss=score,
            remediation="Upgrade to a release where this CVE is fixed (see the NVD entry).",
            references=[DETAIL_URL + cve_id], source="nvd", confirmed=False))
    findings.sort(key=lambda f: (-(f.cvss or 0.0), f.id))
    return findings[:max_results]
