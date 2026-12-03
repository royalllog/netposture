# NetPosture

**Pre-deployment verification of firewall policy, segmentation and device hardening for Cisco networks.**

Many outages and breaches come from configuration mistakes rather than sophisticated attacks: a firewall
rule that's too open, a guest network that can reach finance, Telnet left on. NetPosture checks a
set of Cisco configs **before they are deployed**. It uses [Batfish](https://www.batfish.org/) to
model how the network will actually forward traffic.

> Status: **Week 1 of 5.** Batfish setup, snapshot loading and parse-status reporting (HLT-01).
> See [PLAN.md](PLAN.md) for the full roadmap.

## Quick start (Windows / PowerShell)

Prerequisites: Python 3.11+, Docker Desktop, Git.

Start Batfish (first run downloads an image of over 1 GB):

```powershell
docker compose up -d
```

Create a virtual environment and install NetPosture:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

Scan a snapshot (a folder with a `configs/` sub-folder of device configs):

```powershell
netposture scan tests/fixtures/mini_snapshot
```

Run the unit tests:

```powershell
pytest
```

## What works so far

| Check | What it reports | Batfish question |
|---|---|---|
| HLT-01 | Config files Batfish could not fully parse, and every unrecognised line | `fileParseStatus`, `initIssues` |

## Lab network

The test network is described in [lab/topology.md](lab/topology.md): 5 routers, 1 layer-3 switch and
3 access switches, with HQ, two branches, a DMZ, OSPF areas 0 and 1, and NAT to an ISP.
Its 9 device configs are in `lab/baseline/configs/` and can be pasted into Cisco Packet Tracer 9.0.

Baseline scan result: all 9 files load. Batfish skips 5 lines, and none of them affects forwarding:
`ip default-gateway` on the 3 access switches (Batfish doesn't model a layer-2 switch's own
management gateway) and `encapsulation dot1Q 999 native` on the 2 branch routers (an unused,
address-less native-VLAN sub-interface).

## Project layout

```
netposture/        Python package
  cli.py           `netposture` command (Typer)
  snapshot.py      load configs into Batfish, report parse problems
lab/               lab network design and configs
tests/             pytest tests and small fixture configs
docker-compose.yml runs Batfish locally on port 9996
```

## Known limitations

- Batfish models forwarding behaviour from configs. It doesn't run real traffic, and it doesn't support
  every IOS feature, especially Packet Tracer quirks. That's why parse problems are reported first.
- This is preventive posture checking, not live attack detection.
