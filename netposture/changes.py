"""Build a "proposed" network from a few changed config files.

A single router config can't be checked on its own: what it does depends on its
neighbours. So we copy the whole baseline network and swap in the changed files.
A changed file replaces the baseline file with the same `hostname`, so the uploaded
file's name doesn't matter. A file with a new hostname is added as a new device.
"""

import difflib
import re
import shutil
from pathlib import Path

HOSTNAME_RE = re.compile(r"^hostname (\S+)", re.MULTILINE)


def hostname_of(text: str) -> str | None:
    """The device name from a config's `hostname` line, in lower case (like Batfish)."""
    match = HOSTNAME_RE.search(text)
    return match.group(1).lower() if match else None


def baseline_files_by_host(baseline_dir: Path) -> dict[str, Path]:
    """Map each baseline device's hostname to its config file."""
    files = {}
    for path in sorted((baseline_dir / "configs").iterdir()):
        if path.is_file() and not path.name.startswith("."):
            host = hostname_of(path.read_text(encoding="utf-8", errors="replace")) or path.stem.lower()
            files[host] = path
    return files


def build_proposed_snapshot(baseline_dir: Path, changed: dict[str, str], out_dir: Path) -> dict[str, str]:
    """Write baseline + changed files into out_dir/configs.

    `changed` maps an uploaded file name to its text. Returns a map of
    hostname -> file name used in the snapshot, for the devices that changed.
    """
    configs = out_dir / "configs"
    if out_dir.exists():
        shutil.rmtree(out_dir)
    shutil.copytree(baseline_dir / "configs", configs)
    by_host = baseline_files_by_host(baseline_dir)
    changed_hosts = {}
    for upload_name, text in changed.items():
        host = hostname_of(text) or Path(upload_name).stem.lower()
        target = by_host[host].name if host in by_host else Path(upload_name).name
        (configs / target).write_text(text.replace("\r\n", "\n"), encoding="utf-8")
        changed_hosts[host] = target
    return changed_hosts


def config_diff(before: str, after: str, name: str) -> str:
    """Unified diff of two config texts ('-' removed lines, '+' added lines)."""
    lines = difflib.unified_diff(
        before.splitlines(), after.splitlines(),
        fromfile=f"{name} (running today)", tofile=f"{name} (proposed)", lineterm="",
    )
    return "\n".join(lines)


def problem_lines(config_text: str, evidence_texts: list[str]) -> set[int]:
    """Line numbers (1-based) of config lines that a finding's evidence quotes.

    Used to paint the guilty lines red in the config viewer. A config line must equal
    a whole evidence line (so "ip nat inside" doesn't match "ip nat inside source ...").
    Evidence with a hidden secret ("enable password <hidden>") matches on the part
    before "<hidden>". Very short lines like "!" are ignored.
    """
    exact, prefixes = set(), set()
    for text in evidence_texts:
        for line in text.splitlines():
            line = line.strip()
            if "<hidden>" in line:
                prefixes.add(line.split("<hidden>")[0])
            elif len(line) > 3:
                exact.add(line)
    hits = set()
    for number, line in enumerate(config_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped in exact or any(p and stripped.startswith(p) for p in prefixes):
            hits.add(number)
    return hits


def added_lines(before: str, after: str) -> set[int]:
    """Line numbers (1-based) in `after` that are new or changed compared with `before`."""
    matcher = difflib.SequenceMatcher(a=before.splitlines(), b=after.splitlines(), autojunk=False)
    added = set()
    for tag, _, _, start, end in matcher.get_opcodes():
        if tag in ("replace", "insert"):
            added.update(range(start + 1, end + 1))
    return added


def read_configs(snapshot_dir: Path) -> dict[str, str]:
    """Every device's config text in a snapshot, keyed by lower-case hostname."""
    return {
        host: path.read_text(encoding="utf-8", errors="replace")
        for host, path in baseline_files_by_host(snapshot_dir).items()
    }
