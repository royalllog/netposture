# NetPosture

**Pre-deployment verification of firewall policy, segmentation and device hardening for Cisco networks.**

Many outages and breaches come from configuration mistakes, not sophisticated attacks: a firewall
rule that's too open, an ACL line that never matches, a guest network that can reach finance, Telnet
left on, SNMP `public`. Big companies check config changes before deployment; small organisations,
colleges and small ISPs usually can't.

NetPosture takes a folder of Cisco IOS configs and, **before they are deployed**:

1. models how the network will actually forward traffic, using [Batfish](https://www.batfish.org/);
2. verifies **security intent** from a YAML policy (who must and must not reach what);
3. audits **firewall/ACL rules** for shadowed, overly broad or misapplied lines;
4. audits **device hardening** against CIS Cisco IOS Benchmark-style rules;
5. finds **internet and guest exposure**;
6. compares a **current vs proposed** config and reports what the change would break or open;
7. writes a severity-scored report (console, JSON, HTML, Markdown) with plain-English explanations and fixes;
8. runs in **GitHub Actions** on every config change and blocks risky pull requests;
9. has a **web interface**: upload a changed config and see on a network map which device breaks and
   which traffic path opens.

## Results

Measured with [`evaluation/run_benchmark.py`](evaluation/run_benchmark.py) on the lab network
(full table in [evaluation/results.md](evaluation/results.md)):

| Metric | Result |
|---|---|
| Seeded misconfigurations detected | **15 / 15** |
| HIGH/CRITICAL false positives on the clean baseline | **0** |
| Checks | 32 (4 health, 4 routing, 4 ACL, 2 segmentation, 3 exposure, 15 hardening) |
| Lab | 9 devices: 5 routers, 1 layer-3 switch, 3 access switches; OSPF areas 0/1, NAT, DMZ |
| Scan time | ~11 s per snapshot (laptop, Batfish in Docker) |

## How it works

```mermaid
flowchart LR
    CFG["Cisco configs<br/>lab/baseline/configs/*.cfg"] --> BF["Batfish<br/>(Docker)"]
    CFG --> CCP["ciscoconfparse2<br/>(config text)"]
    POL["policy.yaml<br/>(security intent)"] --> CHK
    BF -->|"routes, ACLs, OSPF,<br/>reachability searches"| CHK["32 checks<br/>netposture/checks/"]
    CCP -->|"hardening, ACL text,<br/>VTY, SNMP, NAT"| CHK
    CHK --> F["Findings<br/>severity + evidence + fix"]
    F --> OUT["Console · JSON · HTML · Markdown<br/>risk score 0-100 · exit code"]
    OUT --> CI["GitHub Actions<br/>blocks the PR on HIGH/CRITICAL"]
    F --> UI["Web interface (Streamlit)<br/>network map · highlighted configs"]
```

Batfish parses the configs into a vendor-neutral model, simulates the routing protocols to build each
device's routing table (control plane → RIB → FIB), and then answers questions about the resulting
data plane. Its `reachability` question searches **every possible packet** symbolically, so "no
result" means no packet at all gets through, which is a much stronger guarantee than pinging a few hosts.

## Checks

| Group | IDs | What it finds | How |
|---|---|---|---|
| Health | HLT-01..04 | unparsed lines, undefined ACL references, duplicate IPs, unused ACLs | Batfish `fileParseStatus`, `initIssues`, `undefinedReferences`, `ipOwners`, `unusedStructures` |
| Routing | RTE-01..04 | OSPF sessions that won't form, passive transit links, loops, blackholed LANs | `ospfSessionCompatibility`, `layer3Edges` + `ospfInterfaceConfiguration`, `detectLoops`, `reachability` |
| ACL | ACL-01..04 | shadowed lines, `permit ip any any`, ACL applied in the wrong direction, unlogged edge denies | `filterLineReachability`, ACL text parsing, `interfaceProperties` |
| Segmentation | SEG-01..02 | `must_not_reach` violated, `must_reach` broken | `reachability` per zone gateway |
| Exposure | EXP-01..03 | internal zone reachable from the internet, management service reachable from guest/internet, static NAT of non-DMZ hosts | `reachability` + VTY access-class/SNMP ACL + NAT config |
| Hardening | HRD-01..15 | Telnet, `enable password`, type 7, SNMP `public`, no VTY ACL, SSHv1, no timeouts, HTTP server, no syslog/NTP/banner, CDP on edge, open unused ports, native VLAN 1/DTP, no AAA | ciscoconfparse2 (no Batfish needed) |

## Quick start (Windows / PowerShell)

Prerequisites: Python 3.11+, Docker Desktop, Git.

```powershell
git clone https://github.com/royalllog/netposture.git
```
```powershell
cd netposture
```
```powershell
docker compose up -d
```
```powershell
py -m venv .venv
```
```powershell
.\.venv\Scripts\Activate.ps1
```
```powershell
pip install -e ".[dev]"
```

(On macOS/Linux: `python3 -m venv .venv && source .venv/bin/activate`.) The first `docker compose up`
downloads the Batfish image (over 1 GB) and Batfish needs ~30 s to start.

### Scan the clean lab (risk score 0)

```powershell
netposture scan lab/baseline
```

### Scan a seeded bug

```powershell
netposture scan lab/bugs/B09 --html reports/B09.html
```

### The demo: stop a risky change before it goes live

`lab/proposed` is the lab plus one "harmless" change: a vendor asked for remote access to the finance database.

```powershell
netposture diff --current lab/baseline --proposed lab/proposed --html reports/diff.html
```

Output: risk score **0 → 60**, two CRITICAL findings (internet can reach the servers zone), the static
NAT that caused it, and the exact new flow Batfish found (`internet → 203.0.113.6:1433`: DENIED → DELIVERED).
Exit code 1.

### The web interface

```powershell
pip install -e ".[ui]"
```
```powershell
netposture ui
```

This opens http://localhost:8501. Pick a seeded bug, or upload a changed config file. Each uploaded
file replaces the lab device with the same `hostname`. Then press **Check this change**. The page shows:

- **progress**: each step of the analysis as it runs;
- **verdict and risk score**: safe to deploy or not, and before → after;
- **network map**: drawn automatically from Batfish's `layer3Edges`. Each device is coloured by its
  worst new problem, zones hang off their gateways, and dashed arrows show traffic the change
  **opens** (red) or **breaks** (orange);
- **problems with fixes**: why each one matters, the proof, and what to change;
- **inside a device**: the config with problem lines in red and your changed lines in green, plus a diff;
- **traffic that changed**: example packets whose fate changed, with the full Batfish path.

It runs the same diff as `netposture diff`, so the CLI, CI and the web page always agree.
Code: [netposture/app.py](netposture/app.py) (Streamlit), [netposture/topology.py](netposture/topology.py)
(map), [netposture/changes.py](netposture/changes.py) (uploads and line highlighting).

### Options

| Option | Meaning |
|---|---|
| `--policy PATH` | security intent file (default: `policy.yaml` next to or above the snapshot) |
| `--fail-on high` | exit 1 if any finding is at/above `critical`/`high`/`medium`/`low` (`none` = never) |
| `--json/--html/--markdown PATH` | write reports |
| `--details` | print why/evidence/fix for every finding, not just HIGH+ |
| `--explain` | add LLM explanations to HIGH+ findings (see below) |

Exit codes: `0` OK, `1` findings at/above `--fail-on`, `2` error (Batfish down, bad policy...).

### Risk score

`min(100, 25 × CRITICAL + 10 × HIGH + 4 × MEDIUM + 1 × LOW)`. INFO findings score 0.

### Optional LLM explanations

Off by default; everything works without it. Copy `.env.example` to `.env`, set
`NETPOSTURE_LLM_PROVIDER` (`gemini` or `groq`) and `NETPOSTURE_LLM_API_KEY`, then add `--explain`.
Only the finding and its evidence are sent, after **redaction** of passwords, secrets, keys, SNMP
communities and public IP addresses ([netposture/explain.py](netposture/explain.py), tested in
[tests/test_redaction.py](tests/test_redaction.py)).

## Security intent: `policy.yaml`

```yaml
zones:
  guest:    ["10.10.40.0/24", "10.20.40.0/24", "10.30.40.0/24"]
  finance:  ["10.10.20.0/24"]
  internet: { subnets: ["198.51.100.0/24"], external: true, start_location: "isp" }
public_zones: [dmz]
must_not_reach:
  - { from: guest, to: [admin, finance, servers, staff] }
must_reach:
  - { from: finance, to: servers, ports: [443, 1433] }
  - { from: admin, to: all_devices, ports: [22] }
management: { allowed_from: admin, untrusted: [internet, guest] }
```

Full file: [lab/policy.yaml](lab/policy.yaml). It is validated with pydantic, so a typo in a zone
name is an error instead of a silently skipped check.

## CI: network as code

[.github/workflows/netposture.yml](.github/workflows/netposture.yml) runs on every pull request that
touches `lab/**`. It starts Batfish as a service container, runs the tests, diffs the PR's configs
against the target branch, scans them, writes the Markdown report to the job summary, uploads the
HTML/JSON reports as an artifact, and **fails the check on any HIGH/CRITICAL finding**.

## Lab network

[lab/topology.md](lab/topology.md) has the diagram, IP plan, OSPF design, ACLs, NAT and hardening
template: HQ (5 VLANs on a layer-3 switch), two branches over serial WAN links, a DMZ web server,
an edge router with NAT/PAT, and an ISP router standing in for the internet. The 15 seeded bugs live
in [lab/bugs/](lab/bugs/), each with the changed config and an `expected.yaml` explaining the story.

## Project layout

```
netposture/
  cli.py            `netposture scan` / `diff` / `ui`
  app.py            web interface (Streamlit); topology.py: network map; changes.py: uploads
  scanner.py        load snapshot -> gather facts -> run checks -> sorted findings
  snapshot.py       Batfish connection, snapshot upload, parse status
  facts.py          shared Batfish facts (interfaces, gateways, routing devices, NAT)
  configs.py        config text via ciscoconfparse2; acl_parse.py: ACL line parser
  policy.py         policy.yaml models (pydantic)
  checks/           health, routing, acl, segmentation, exposure, hardening, diff
  scoring.py        risk score, fail threshold
  explain.py        optional LLM explanations + redaction
  report/           console (rich), JSON, Markdown, HTML (Jinja2 template)
lab/                topology, baseline configs, policy, proposed change, 15 seeded bugs
evaluation/         benchmark script and measured results
tests/              unit tests (no Batfish) + integration tests (skip if Batfish is down)
```

Run the tests: `pytest` (71 tests; the integration ones need `docker compose up -d`).

## Known limitations

- Batfish models forwarding from the configs. It doesn't run real traffic and doesn't support every
  IOS feature. Lines it can't parse are reported (HLT-01) rather than hidden. In this lab Batfish
  ignores `ip default-gateway` on layer-2 switches and `encapsulation dot1Q 999 native`.
- Batfish doesn't model a router answering ARP for its own static-NAT addresses, so the ISP has an
  explicit route for the public NAT range (documented in `topology.md`).
- Segmentation checks look at **new connections** (TCP SYN). Return traffic allowed by
  `established` lines is deliberately not counted as exposure.
- EXP-02 combines the network path with VTY `access-class` and SNMP ACLs. It doesn't model every
  management plane protection (e.g. control-plane policing).
- The hardening rules are inspired by the CIS Cisco IOS Benchmark. They are not a full or certified
  implementation. HRD-13 treats a switch port without a description as unused.
- The baseline configs were written from the design in `topology.md` and validated with Batfish. They
  are meant to be pasted into Cisco Packet Tracer 9.0 (see section 7 of `topology.md`).
- This is preventive posture checking, not live attack detection.
