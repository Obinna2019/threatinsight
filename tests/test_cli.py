import csv
import json
import sys
from pathlib import Path

import pytest

from port_scanner.cli import main


def test_help_exits_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "--target" in capsys.readouterr().out


def test_requires_a_target() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["-p", "80"])
    assert exc.value.code == 2


def test_bad_ports_return_usage_error() -> None:
    assert main(["-t", "127.0.0.1", "-p", "99999"]) == 2


def test_scan_prints_open_port(open_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["-t", "127.0.0.1", "-p", str(open_port), "--security-scan"]) == 0
    out = capsys.readouterr().out
    assert f"{open_port}" in out and "1 open" in out


@pytest.mark.parametrize("fmt", ["json", "csv", "txt"])
def test_output_file(fmt: str, open_port: int, closed_port: int, tmp_path: Path) -> None:
    path = tmp_path / f"out.{fmt}"
    log = tmp_path / "logs" / "scan.log"
    code = main(["-t", "127.0.0.1", "-p", f"{open_port},{closed_port}", "--show-all",
                 "-o", str(path), "--output-format", fmt, "--log-file", str(log)])
    assert code == 0
    text = path.read_text(encoding="utf-8")
    if fmt == "json":
        ports = {r["port"]: r["state"] for r in json.loads(text)["targets"][0]["results"]}
        assert ports[open_port] == "open"
        closed_ok = {"closed", "filtered"} if sys.platform == "win32" else {"closed"}
        assert ports[closed_port] in closed_ok
    elif fmt == "csv":
        rows = list(csv.DictReader(text.splitlines()))
        states = {r["state"] for r in rows}
        assert "open" in states
        assert states <= {"open", "closed", "filtered"}
    else:
        assert "Port Scan Results" in text
    assert "Scanning 2 ports" in log.read_text(encoding="utf-8")
