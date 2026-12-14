import sys

from port_scanner import PortScanner, PortState, ScanConfig
from port_scanner.models import PortResult, ResultFilter, TargetResult
from port_scanner.scanner import scan_port


def test_scan_port_open_with_banner(open_port: int) -> None:
    result = scan_port("127.0.0.1", open_port, timeout=1.0, service_detection=True)
    assert result.state is PortState.OPEN
    assert result.response_time is not None
    assert result.banner == "TEST-SERVICE 1.0"


def test_scan_port_closed(closed_port: int) -> None:
    state = scan_port("127.0.0.1", closed_port, timeout=1.0).state
    # Windows often reports an unused port as filtered (timeout) rather than refused.
    expected = {PortState.CLOSED}
    if sys.platform == "win32":
        expected.add(PortState.FILTERED)
    assert state in expected


def test_scanner_scans_all_ports(open_port: int, closed_port: int) -> None:
    config = ScanConfig(ports=(open_port, closed_port), timeout=1.0, threads=4)
    [target] = PortScanner(config).scan(["127.0.0.1"])
    assert [r.port for r in target.open_ports] == [open_port]
    assert len(target.results) == 2


def test_unresolvable_target_is_reported() -> None:
    config = ScanConfig(ports=(80,), timeout=0.5)
    [target] = PortScanner(config).scan(["host.invalid"])
    assert target.address is None and target.results == []


def test_filter() -> None:
    t = TargetResult("h", "h", [PortResult(22, PortState.OPEN, "SSH"),
                                PortResult(80, PortState.CLOSED, "HTTP")])
    assert [r.port for r in ResultFilter(show_open=True).apply([t])[0].results] == [22]
    assert [r.port for r in ResultFilter(service="http").apply([t])[0].results] == [80]
    assert len(ResultFilter().apply([t])[0].results) == 2
