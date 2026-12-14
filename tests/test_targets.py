from pathlib import Path

import pytest

from port_scanner.targets import TargetError, dedupe, expand_ip_range, read_target_file


def test_read_target_file_skips_comments(tmp_path: Path) -> None:
    f = tmp_path / "t.txt"
    f.write_text("# header\nexample.com\n\n127.0.0.1  # local\n")
    assert read_target_file(f) == ["example.com", "127.0.0.1"]


def test_read_missing_file(tmp_path: Path) -> None:
    with pytest.raises(TargetError):
        read_target_file(tmp_path / "nope.txt")


def test_expand_ip_range() -> None:
    assert expand_ip_range("10.0.0.0/30") == ["10.0.0.1", "10.0.0.2"]
    assert expand_ip_range("10.0.0.5/32") == ["10.0.0.5"]
    with pytest.raises(TargetError):
        expand_ip_range("not-a-range")
    with pytest.raises(TargetError):
        expand_ip_range("10.0.0.0/8")


def test_dedupe_keeps_order() -> None:
    assert dedupe(["b", "a", "b"]) == ["b", "a"]
