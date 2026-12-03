"""Load a folder of device configs into Batfish and report what it could not parse.

A Batfish *snapshot* is a folder with a ``configs/`` sub-folder holding one file per
device. Batfish parses every file, builds a vendor-independent model of each device,
and later uses that model to compute routes and answer reachability questions.

If Batfish cannot understand a config line, every later answer is computed without it,
so parse problems are the first thing we report (check HLT-01).
"""

from dataclasses import dataclass
from pathlib import Path

from pybatfish.client.session import Session

NETWORK_NAME = "netposture"

# Values of the "Status" column in Batfish's fileParseStatus answer.
STATUS_OK = "PASSED"


@dataclass
class FileParseStatus:
    """How well Batfish parsed one config file."""

    file: str
    status: str        # PASSED, PARTIALLY_UNRECOGNIZED, FAILED, ...
    devices: list[str]  # hostnames Batfish found in the file

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK


@dataclass
class InitIssue:
    """One problem Batfish hit while parsing or converting a config."""

    issue_type: str    # e.g. "Parse warning", "Convert warning (redflag)"
    details: str       # Batfish's explanation
    file: str | None   # config file the issue came from, if known
    line: str | None   # line number(s), if known
    text: str | None   # the config text Batfish complained about, if known


class SnapshotError(Exception):
    """Raised when a snapshot folder is invalid or Batfish cannot be reached."""


def connect(host: str = "localhost") -> Session:
    """Open a session to the Batfish service and select the NetPosture network."""
    try:
        bf = Session(host=host)
        bf.set_network(NETWORK_NAME)
    except Exception as exc:  # pybatfish raises several different error types here
        raise SnapshotError(
            f"Could not connect to Batfish at {host}. "
            "Is it running? Start it with: docker compose up -d"
        ) from exc
    return bf


def validate_snapshot_dir(path: Path) -> list[Path]:
    """Check that ``path`` looks like a Batfish snapshot and return its config files."""
    configs_dir = path / "configs"
    if not configs_dir.is_dir():
        raise SnapshotError(f"{path} has no 'configs' folder. Expected {configs_dir}")
    # Skip hidden files such as .gitkeep, which only exists so git keeps the empty folder.
    files = sorted(p for p in configs_dir.iterdir() if p.is_file() and not p.name.startswith("."))
    if not files:
        raise SnapshotError(f"{configs_dir} contains no config files")
    return files


def load_snapshot(bf: Session, path: Path, name: str | None = None) -> str:
    """Upload the snapshot folder to Batfish and make it the active snapshot.

    Returns the snapshot name. Re-running with the same name replaces the old copy.
    """
    validate_snapshot_dir(path)
    snapshot_name = name or path.resolve().name
    return bf.init_snapshot(str(path), name=snapshot_name, overwrite=True)


def get_parse_status(bf: Session) -> list[FileParseStatus]:
    """Ask Batfish how completely it parsed each file (question: fileParseStatus)."""
    frame = bf.q.fileParseStatus().answer().frame()
    return [
        FileParseStatus(
            file=row["File_Name"],
            status=row["Status"],
            devices=list(row["Nodes"] or []),
        )
        for _, row in frame.iterrows()
    ]


def get_init_issues(bf: Session) -> list[InitIssue]:
    """Ask Batfish for every parse/conversion problem it hit (question: initIssues)."""
    frame = bf.q.initIssues().answer().frame()
    issues: list[InitIssue] = []
    for _, row in frame.iterrows():
        issues.extend(_row_to_issues(row))
    return issues


def _row_to_issues(row) -> list[InitIssue]:
    """Turn one row of the initIssues table into one InitIssue per affected file.

    Batfish groups an identical issue found in several files into a single row whose
    Source_Lines cell lists every file. Each entry is a pybatfish ``FileLines`` object
    with ``filename`` and ``lines``. We split them so every file gets its own row.
    """
    source_lines = row["Source_Lines"] or []
    locations = [
        (fl.filename, ", ".join(str(n) for n in fl.lines) if fl.lines else None)
        for fl in source_lines
    ] or [(None, None)]  # some issues are not tied to a file
    return [
        InitIssue(
            issue_type=row["Type"],
            details=row["Details"],
            file=file,
            line=line,
            text=row["Line_Text"] or None,
        )
        for file, line in locations
    ]
