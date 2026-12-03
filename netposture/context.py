"""Everything a check needs, bundled into one object."""

from dataclasses import dataclass
from pathlib import Path

from pybatfish.client.session import Session

from netposture.configs import DeviceConfig
from netposture.facts import NetworkFacts
from netposture.policy import Policy


@dataclass
class CheckContext:
    bf: Session                         # Batfish session with the snapshot already loaded
    snapshot_dir: Path
    snapshot_name: str
    configs: dict[str, DeviceConfig]    # raw configs parsed with ciscoconfparse2
    facts: NetworkFacts                 # shared Batfish facts
    policy: Policy | None               # security intent; checks that need it skip when None
