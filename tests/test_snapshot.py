"""Unit tests for snapshot folder validation (no Batfish needed)."""

from pathlib import Path

import pytest

from netposture.snapshot import SnapshotError, validate_snapshot_dir

FIXTURE = Path(__file__).parent / "fixtures" / "mini_snapshot"


def test_valid_snapshot_returns_config_files() -> None:
    files = validate_snapshot_dir(FIXTURE)
    assert [f.name for f in files] == ["R1.cfg"]


def test_missing_configs_folder_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(SnapshotError, match="no 'configs' folder"):
        validate_snapshot_dir(tmp_path)


def test_empty_configs_folder_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "configs").mkdir()
    (tmp_path / "configs" / ".gitkeep").touch()  # hidden files don't count as configs
    with pytest.raises(SnapshotError, match="contains no config files"):
        validate_snapshot_dir(tmp_path)
