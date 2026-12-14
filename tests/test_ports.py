import pytest

from port_scanner.ports import PortSpecError, parse_port_spec, port_range


def test_parse_singles_and_ranges() -> None:
    assert parse_port_spec("443, 22,80-82,22") == (22, 80, 81, 82, 443)


@pytest.mark.parametrize("spec", ["abc", "70000", "90-80", "1-2-3", "", " , "])
def test_parse_rejects_bad_input(spec: str) -> None:
    with pytest.raises(PortSpecError):
        parse_port_spec(spec)


def test_port_range_bounds() -> None:
    assert port_range(1, 3) == [1, 2, 3]
    with pytest.raises(PortSpecError):
        port_range(0, 65536)
