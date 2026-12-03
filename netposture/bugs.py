"""Seeded-bug helpers: turn lab/bugs/<id>/ into a complete snapshot.

A bug folder holds only the config files it changes plus expected.yaml. To scan it we
copy the whole baseline and overwrite the changed files.
"""

import shutil
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class BugSpec:
    bug_id: str
    title: str
    expected_checks: list[str]
    story: str
    folder: Path


def is_bug_folder(path: Path) -> bool:
    return (path / "expected.yaml").is_file() and (path / "configs").is_dir()


def load_bug(folder: Path) -> BugSpec:
    data = yaml.safe_load((folder / "expected.yaml").read_text(encoding="utf-8"))
    return BugSpec(data["id"], data["title"], list(data["expected_checks"]), data.get("story", ""), folder)


def build_bug_snapshot(bug_folder: Path, baseline_dir: Path, out_dir: Path) -> Path:
    """Write baseline + the bug's changed files into out_dir/configs and return out_dir."""
    configs = out_dir / "configs"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    shutil.copytree(baseline_dir / "configs", configs)
    for changed in (bug_folder / "configs").iterdir():
        shutil.copy(changed, configs / changed.name)
    return out_dir
