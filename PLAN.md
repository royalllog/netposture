# NetPosture — Network Security Posture Analyzer

**Pre-deployment verification of firewall policy, segmentation and device hardening for Cisco networks.**

---

## 0. Instructions for the AI coding assistant (read first)

- I am a 2nd-year B.Tech CSE student. This is a **resume project**, and I will be asked about it in interviews. **I must understand every part of it.**
- Work **one milestone at a time** (Section 9). Do not jump ahead or build everything in one go.
- Before writing a module, explain in 3–5 lines **what it does and why**. After writing it, tell me how to run and test it.
- Keep the code **simple and readable**: small functions, type hints, docstrings, no clever tricks.
- When you use a Batfish question, explain what it computes in plain English.
- **Check the current pybatfish docs** for exact question names and parameters. The names in this plan are a guide, and APIs change.
- Never commit secrets or API keys. Use a `.env` file, listed in `.gitignore`.
- After each milestone, update `README.md` and make a git commit with a clear message.

---

## 1. Problem statement

Many network outages and breaches come from **configuration mistakes**, not sophisticated attacks: a firewall rule that's too open, an ACL that never matches, a guest network that can reach finance servers, Telnet left on, a default SNMP community. Large companies have dedicated teams and expensive tools to check config changes before deployment. **Small organisations, colleges and small ISPs usually don't.**

**NetPosture** takes a set of Cisco router/switch configs and, **before they are deployed**:
1. Models how the network will actually forward traffic (using Batfish).
2. Verifies **security intent**: who must and must not reach what.
3. Audits **firewall/ACL rules** for shadowed, overly permissive or broken rules.
4. Audits **device hardening** against CIS Cisco IOS Benchmark-style checks.
5. Finds **internet exposure**: what an outside attacker could reach.
6. Compares a **current vs proposed** config (pre-change validation).
7. Produces a severity-scored report with **plain-English explanations and fixes**.
8. Runs automatically in **GitHub Actions** on every config change ("network as code").

---

## 2. Tech stack

| Purpose | Tool |
|---|---|
| Language | Python 3.11+ |
| Network modelling engine | Batfish (Docker image `batfish/allinone`) + `pybatfish` |
| Config parsing for hardening checks | `ciscoconfparse2` |
| Intent / policy file | YAML, validated with `pydantic` |
| CLI | `typer` + `rich` (coloured tables) |
| HTML report | `jinja2` |
| Tests | `pytest` |
| Optional LLM explanations | Pluggable provider (Gemini or Groq), **off by default** |
| CI | GitHub Actions with a Batfish service container |
| Lab | Cisco Packet Tracer (configs exported with `show running-config`) |

---

## 3. Repository structure

```
netposture/
├── PLAN.md
├── README.md
├── pyproject.toml
├── .gitignore
├── .env.example
├── docker-compose.yml          # runs Batfish locally
├── netposture/
│   ├── __init__.py
│   ├── cli.py                  # typer entry point: `netposture scan`, `netposture diff`
│   ├── snapshot.py             # load configs into Batfish, report parse problems
│   ├── policy.py               # load + validate policy.yaml (pydantic models)
│   ├── models.py               # Finding dataclass, Severity enum
│   ├── checks/
│   │   ├── __init__.py         # registry of all checks
│   │   ├── health.py           # parse errors, undefined refs, duplicate IPs
│   │   ├── routing.py          # OSPF/BGP session problems
│   │   ├── acl.py              # shadowed/unreachable lines, permit-any rules
│   │   ├── segmentation.py     # must-reach / must-not-reach from policy.yaml
│   │   ├── exposure.py         # what is reachable from the internet
│   │   ├── hardening.py        # CIS-style device hardening rules
│   │   └── diff.py             # current vs proposed snapshot comparison
│   ├── scoring.py              # severity → risk score (0–100)
│   ├── explain.py              # optional LLM explanations (with redaction)
│   └── report/
│       ├── console.py          # rich table output
│       ├── json_report.py
│       ├── html_report.py
│       └── templates/report.html.j2
├── lab/
│   ├── topology.md             # diagram + IP plan of the lab network
│   ├── baseline/configs/       # clean, correct configs (*.cfg)
│   ├── policy.yaml             # security intent for the lab
│   └── bugs/                   # one folder per seeded misconfiguration (see Section 8)
├── evaluation/
│   ├── run_benchmark.py        # applies each bug, runs scan, records detection
│   └── results.md
├── tests/
│   ├── test_policy.py
│   ├── test_hardening.py       # unit tests on small config snippets (no Batfish needed)
│   └── test_checks_integration.py
└── .github/workflows/netposture.yml
```

---

## 4. Lab network (built by me in Packet Tracer)

A small realistic enterprise, about **8 routers** plus switches:

- **HQ**: core router, distribution layer-3 switch with SVIs for these VLANs:
  - VLAN 10 Admin/Management
  - VLAN 20 Finance
  - VLAN 30 Staff
  - VLAN 40 Guest Wi-Fi
  - VLAN 50 Servers (file server, finance DB)
- **DMZ**: public web server behind the edge router.
- **Edge router**: NAT/PAT to the ISP, inbound ACL from the internet.
- **ISP router**: stands in for "the internet".
- **Branch 1 and Branch 2**: routers with Staff + Guest VLANs, connected to HQ via WAN links.
- **Routing**: OSPF (area 0 backbone at HQ, area 1 for branches), a default route to the ISP.
- **ACLs**: Guest isolated from internal, only Admin can SSH to devices, only HTTP/HTTPS inbound to the DMZ.

Deliverable: `lab/topology.md` with a diagram (Mermaid or an image), an IP addressing table and an explanation of the intended security policy.

**Packet Tracer caveat:** PT's IOS is a subset of real IOS, and Batfish may not parse every PT line. Milestone 1 must check Batfish's parse status and list any unsupported lines. Batfish mainly models layer-3 forwarding, so put security boundaries on routers/SVIs/ACLs, not only on layer-2 VLAN separation.

---

## 5. Security intent file (`policy.yaml`)

```yaml
zones:
  admin:    ["10.10.10.0/24"]
  finance:  ["10.10.20.0/24"]
  staff:    ["10.10.30.0/24", "10.20.30.0/24", "10.30.30.0/24"]
  guest:    ["10.10.40.0/24", "10.20.40.0/24", "10.30.40.0/24"]
  servers:  ["10.10.50.0/24"]
  dmz:      ["172.16.1.0/24"]
  internet: ["0.0.0.0/0"]

must_not_reach:
  - { from: guest,    to: [admin, finance, servers, staff] }
  - { from: staff,    to: [finance], except_ports: [] }
  - { from: internet, to: [admin, finance, staff, servers, guest] }

must_reach:
  - { from: finance,  to: servers,  ports: [443, 1433] }
  - { from: staff,    to: servers,  ports: [445] }
  - { from: internet, to: dmz,      ports: [80, 443] }
  - { from: admin,    to: all_devices, ports: [22] }

management:
  allowed_from: admin
  protocols: [ssh]
```

(Adjust the subnets to match the real lab.)

---

## 6. Checks

Every check returns a list of `Finding` objects:

```python
@dataclass
class Finding:
    check_id: str        # e.g. "ACL-01"
    title: str
    severity: Severity   # CRITICAL / HIGH / MEDIUM / LOW / INFO
    device: str | None
    location: str | None # interface, ACL name + line, etc.
    evidence: str        # config lines or a Batfish trace
    explanation: str     # why it matters (template text)
    fix: str             # suggested remediation
```

### 6.1 Snapshot health (`health.py`)
| ID | Check | Source (verify in docs) |
|---|---|---|
| HLT-01 | Config files / lines Batfish could not parse | `fileParseStatus`, `parseWarning`, `initIssues` |
| HLT-02 | References to undefined ACLs, route-maps etc. | `undefinedReferences` |
| HLT-03 | Duplicate IP addresses | `ipOwners(duplicatesOnly=True)` |
| HLT-04 | Defined but unused ACLs/structures (LOW) | `unusedStructures` |

### 6.2 Routing (`routing.py`)
| ID | Check | Source |
|---|---|---|
| RTE-01 | OSPF sessions that won't come up (area/timer/passive mismatch) | `ospfSessionCompatibility`, `ospfEdges` |
| RTE-02 | Interfaces expected to run OSPF but don't | `ospfInterfaceConfiguration` |
| RTE-03 | Forwarding loops | `detectLoops` |
| RTE-04 | Traffic blackholed (no route) between zones that `must_reach` | `reachability` / `traceroute` |

### 6.3 Firewall / ACL audit (`acl.py`)
| ID | Check | Source |
|---|---|---|
| ACL-01 | Shadowed or unreachable ACL lines | `filterLineReachability` |
| ACL-02 | Overly permissive lines (`permit ip any any`, `permit ip any <internal>`) | own logic on `namedStructures` / parsed ACLs |
| ACL-03 | ACL applied in the wrong direction / to the wrong interface (detected via policy violations + interface bindings) | `interfaceProperties` + segmentation results |
| ACL-04 | ACLs without explicit logging on deny for edge interfaces (LOW) | ciscoconfparse2 |

### 6.4 Segmentation (`segmentation.py`)
| ID | Check | Source |
|---|---|---|
| SEG-01 | `must_not_reach` violated: show one example flow + full trace | `reachability` with header constraints per zone pair |
| SEG-02 | `must_reach` broken: show where traffic is dropped | `reachability` / `traceroute` |

### 6.5 Internet exposure (`exposure.py`)
| ID | Check | Source |
|---|---|---|
| EXP-01 | Internal hosts/subnets reachable from internet | `reachability` from the ISP-facing interface |
| EXP-02 | Device management (SSH/Telnet/SNMP/HTTP) reachable from internet or guest | `reachability` to device IPs on ports 22/23/161/80/443 |
| EXP-03 | Static NAT exposing non-DMZ hosts | NAT config + reachability |

### 6.6 Device hardening (`hardening.py`, ciscoconfparse2, **no Batfish needed**)
| ID | Check | Severity |
|---|---|---|
| HRD-01 | Telnet allowed on VTY lines (`transport input telnet` / `all`) | HIGH |
| HRD-02 | `enable password` used instead of `enable secret` | HIGH |
| HRD-03 | Type 7 passwords / `service password-encryption` missing | MEDIUM |
| HRD-04 | SNMP community `public` / `private` or SNMP RW | CRITICAL |
| HRD-05 | No access-class on VTY lines | HIGH |
| HRD-06 | SSH version 1 allowed / no `ip ssh version 2` | MEDIUM |
| HRD-07 | `exec-timeout 0 0` or missing on console/VTY | LOW |
| HRD-08 | `ip http server` enabled | MEDIUM |
| HRD-09 | No remote logging (`logging host`) | MEDIUM |
| HRD-10 | No NTP configured | LOW |
| HRD-11 | No login banner | LOW |
| HRD-12 | CDP enabled on internet-facing interface | MEDIUM |
| HRD-13 | Unused switch ports not shut down | LOW |
| HRD-14 | Trunk native VLAN 1 / DTP auto | MEDIUM |
| HRD-15 | No `aaa new-model` / local login only | LOW |

Each hardening rule must be a small, independently unit-tested function.

### 6.7 Pre-change diff (`diff.py`)
- `netposture diff --current lab/baseline --proposed lab/proposed`
- Loads two Batfish snapshots and reports:
  - **new** findings introduced by the change,
  - **resolved** findings,
  - flows whose reachability changed (`differentialReachability`).
- This is the "stop the mistake before it goes live" feature, so make it central in the demo.

---

## 7. Output, scoring and explanations

- **Console**: rich table grouped by severity, with a summary line ("2 CRITICAL, 4 HIGH, …").
- **JSON**: machine-readable, used by CI and the benchmark.
- **HTML**: a single self-contained report with a summary, risk score, findings, evidence and fixes.
- **Risk score**: 0–100 from severity weights (e.g. CRITICAL 25, HIGH 10, MEDIUM 4, LOW 1, capped at 100). Document the formula in the README.
- **Exit code**: non-zero if any CRITICAL/HIGH finding, so CI fails the pull request.
- **LLM explanations (optional, `--explain`)**:
  - Sends only the finding and the relevant config snippet.
  - **Must redact** passwords, secrets, SNMP communities, keys and public IPs before sending. Unit-test the redaction.
  - Output: a 2–3 sentence plain-English explanation plus the exact fix commands.
  - The tool must work fully without an LLM.

---

## 8. Evaluation: seeded misconfiguration benchmark

Each bug lives in `lab/bugs/<id>/` as a modified copy of the affected config(s) plus `expected.yaml` (which check ID should fire).

| # | Seeded bug | Expected check |
|---|---|---|
| B01 | ACL line shadowed by an earlier broader line on the edge | ACL-01 |
| B02 | `permit ip any any` added to the Guest ACL | ACL-02 / SEG-01 |
| B03 | OSPF area mismatch on the Branch 1 WAN link | RTE-01 |
| B04 | OSPF hello/dead timer mismatch | RTE-01 |
| B05 | `passive-interface` on a transit link | RTE-01 / RTE-02 |
| B06 | Wrong static route → finance traffic blackholed | RTE-04 / SEG-02 |
| B07 | Duplicate IP on two interfaces | HLT-03 |
| B08 | Interface references an ACL that doesn't exist | HLT-02 |
| B09 | Static NAT exposing the finance server to the internet | EXP-03 / EXP-01 |
| B10 | Guest ACL applied in the wrong direction | ACL-03 / SEG-01 |
| B11 | Guest can reach the management subnet | SEG-01 / EXP-02 |
| B12 | Telnet enabled on VTY | HRD-01 |
| B13 | Type 7 / `enable password` | HRD-02 / HRD-03 |
| B14 | SNMP community `public` | HRD-04 |
| B15 | `ip http server` + no logging host | HRD-08 / HRD-09 |

`evaluation/run_benchmark.py`:
1. Scan the clean baseline → record any findings as **false positives** (target: 0 CRITICAL/HIGH).
2. For each bug: scan → did the expected check fire? Record detected / missed, plus scan time.
3. Write `evaluation/results.md` with a results table and detection rate.

**Only real measured numbers go on the resume.**

---

## 9. Milestones (about 10 hrs/week)

### Week 1: Setup and lab
- [ ] Repo, `pyproject.toml`, `.gitignore`, `docker-compose.yml` for Batfish
- [ ] Build the lab in Packet Tracer, export configs into `lab/baseline/configs/`
- [ ] `snapshot.py`: load the snapshot, print parse status (HLT-01)
- [ ] `lab/topology.md` written
- **Done when:** `netposture scan lab/baseline` loads the snapshot and lists any parse problems.

### Week 2: Core checks
- [ ] `models.py`, check registry, console report
- [ ] health.py (HLT-02..04), routing.py (RTE-01..04), acl.py (ACL-01, ACL-02)
- [ ] Bugs B01–B08 created and detected
- **Done when:** the clean baseline has no HIGH/CRITICAL findings and B01–B08 are detected.

### Week 3: Security
- [ ] `policy.py` + `policy.yaml`
- [ ] segmentation.py, exposure.py, hardening.py (all HRD rules, with unit tests)
- [ ] Bugs B09–B15 created and detected
- **Done when:** all 15 bugs are detected or the misses are documented with reasons.

### Week 4: Reports, diff, CI, explanations
- [ ] JSON + HTML report, risk score, exit codes
- [ ] `diff` command (current vs proposed)
- [ ] GitHub Actions workflow: on a pull request touching `lab/**/configs`, run a scan and fail on HIGH/CRITICAL
- [ ] Optional `--explain` with redaction + tests
- **Done when:** a demo pull request that introduces B09 gets blocked by CI with a clear report.

### Week 5: Evaluation and polish
- [ ] `run_benchmark.py` + `results.md`
- [ ] README: problem, architecture diagram, quick start, screenshots, results, limitations
- [ ] 2–3 minute demo video
- **Done when:** a stranger can clone the repo and run the demo in under 10 minutes.

### Stretch (after Week 5)
- MCP server exposing `scan` / `diff` / `explain_finding` as tools, with a human approval step (links to my Omniscient hackathon project)
- Juniper or Arista config support
- Simple web UI to upload configs

---

## 10. Known limitations (state honestly in the README)

- Batfish models forwarding behaviour and supported config features. It does not run real traffic and doesn't support every vendor feature (especially Packet Tracer quirks).
- This is preventive security posture checking, not live attack detection.
- The hardening rules are inspired by the CIS Cisco IOS Benchmark and are not a full or certified implementation.

---

## 11. Resume bullets (fill in real numbers after Week 5)

**NetPosture: Network Security Posture Analyzer** | Python, Batfish, Cisco IOS, GitHub Actions
- Built a pre-deployment verification tool that models Cisco network forwarding with Batfish to validate segmentation intent, audit firewall/ACL rules and detect internet exposure before changes go live.
- Implemented __ CIS-inspired device hardening checks and a current-vs-proposed diff that reports newly introduced security risks.
- Detected __ of 15 seeded misconfigurations across a __-router enterprise topology with __ false positives; integrated into GitHub Actions to block risky config changes in pull requests.

---

## 12. Topics I must be able to explain in interviews

- How Batfish builds a data-plane model from configs (control plane → RIBs → FIBs) and answers reachability questions
- ACL processing order, implicit deny, inbound vs outbound, why lines get shadowed
- OSPF adjacency requirements (area, timers, subnet, authentication, MTU, passive interfaces)
- NAT/PAT and how static NAT creates exposure
- Network segmentation, zero trust, least privilege
- Why Telnet, type 7 passwords and SNMP `public` are dangerous
- Network as code / CI for configs, and why pre-change validation reduces outages
- Real examples: the 2021 Facebook outage and the 2022 Rogers outage (both caused by configuration changes)
