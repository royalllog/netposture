# NetPosture study guide

The whole project was built in one go so you can study it afterwards. Work through this file
top to bottom. Run each command as you go, and open the files it points to. By the end you should be
able to explain every module, every check and every design decision without notes.

---

## 1. The 30-second pitch

> "NetPosture is a pre-deployment checker for Cisco network configs. It loads the configs into
> Batfish, which builds a model of how the network will actually forward traffic, and then checks
> that model against a security policy written in YAML: guest can't reach finance, only admins can
> SSH to devices, only the web server is reachable from the internet. It also audits ACLs and
> CIS-style device hardening. It runs in GitHub Actions, so a pull request that would expose the
> finance database is blocked before it is deployed. On a 9-device lab it caught 15 out of 15
> seeded misconfigurations with zero false positives."

---

## 2. Reading order

| # | File | What to understand |
|---|---|---|
| 1 | `lab/topology.md` | The network: zones, IP plan, OSPF areas, ACLs, NAT. Everything else checks this design. |
| 2 | `lab/baseline/configs/EDGE.cfg`, `HQ-DSW.cfg`, `BR1.cfg` | Read the real configs. Find each ACL from topology.md. |
| 3 | `lab/policy.yaml` | The security intent: zones, must / must-not reach, management. |
| 4 | `lab/bugs/B01..B15/expected.yaml` | Each bug's story, and which check should catch it. |
| 5 | `netposture/models.py` | `Finding` and `Severity`: the one data type every check returns. |
| 6 | `netposture/snapshot.py` | Connecting to Batfish, uploading a snapshot, parse status. |
| 7 | `netposture/configs.py`, `acl_parse.py` | Reading config text without Batfish. |
| 8 | `netposture/policy.py` | pydantic validation of policy.yaml. |
| 9 | `netposture/facts.py`, `batfish_util.py` | Shared facts and the `search_flows` helper (the heart of reachability). |
| 10 | `netposture/checks/*.py` | Every check. Read the docstrings first. |
| 11 | `netposture/scanner.py`, `scoring.py` | How a scan runs end to end; the risk score. |
| 12 | `netposture/checks/diff.py` | Current vs proposed. |
| 13 | `netposture/report/*`, `cli.py` | Output formats and the command line. |
| 14 | `netposture/explain.py` | Optional LLM + redaction. |
| 15 | `netposture/changes.py`, `topology.py`, `app.py` | The web interface: upload a change, see it on a map (section 3.1). |
| 16 | `.github/workflows/netposture.yml` | CI. |
| 17 | `evaluation/run_benchmark.py`, `results.md` | How the numbers were measured. |
| 18 | `tests/` | What is tested and how. |

---

## 3. Run it while you read

```powershell
docker compose up -d
```
```powershell
.\.venv\Scripts\Activate.ps1
```
```powershell
netposture scan lab/baseline
```
```powershell
netposture scan lab/bugs/B02 --details
```
```powershell
netposture diff --current lab/baseline --proposed lab/proposed --html reports/diff.html
```
```powershell
pytest
```
```powershell
python evaluation/run_benchmark.py
```

Try breaking things yourself. Edit a copy of a config, scan it, and predict the finding *before*
you look. If your prediction is wrong, find out why. That's the fastest way to learn it.

### 3.1 The web interface (easiest way to see what's happening)

```powershell
pip install -e ".[ui]"
```
```powershell
netposture ui
```

Open http://localhost:8501. On the left, pick a seeded bug or upload a changed config file (copy one
from `lab/baseline/configs`, edit it, upload it). Press **Check this change**.

What each part of the page is, and where it comes from:

| On the page | Where it comes from |
|---|---|
| Steps 1/10 ... 10/10 | `scan_snapshot(on_step=...)`: the scanner reports each stage as it starts |
| Verdict and risk score | the normal `diff`: `should_fail(diff.new)` and `risk_score()` |
| Network map | `topology.py`: Batfish `layer3Edges` gives the cables; zones hang off their gateway (`zone_sites`) |
| Device colours | worst *new* finding per device (`device_severity`) |
| Red / orange arrows | `differentialReachability` flows, grouped by where they start and end (`flow_arrows`) |
| Problems with fixes | each new `Finding`: explanation, evidence, fix |
| Red / green config lines | `problem_lines` (lines quoted in evidence) and `added_lines` (lines you changed) |

How an upload works (`changes.py`): one router config can't be checked alone, because what it does
depends on its neighbours. So the app copies the whole healthy lab, swaps in your file (matched by its
`hostname` line, not its file name), and runs the same diff as `netposture diff`. The web page is only
a new face; the checks are exactly the ones the CLI and CI use.

Streamlit re-runs the whole `app.py` script after every click. So the slow analysis result is kept in
`st.session_state` and only recomputed when you press the button.

---

## 4. Concepts you must be able to explain

### 4.1 How Batfish works
1. **Parse.** Each vendor config becomes a vendor-independent model (interfaces, ACLs, routing processes).
   Lines it doesn't understand are reported: that's our HLT-01.
2. **Control plane simulation.** Batfish runs OSPF/BGP/static routing *in software* until it
   converges. The result is each device's **RIB** (all routes learned).
3. **Data plane.** From the RIBs it builds each device's **FIB** (the route actually used for forwarding),
   plus ACLs and NAT on each interface.
4. **Questions.** You ask questions about that model. `traceroute` follows one packet.
   `reachability` searches **all packets at once** using symbolic analysis (BDDs). So an empty
   answer means *no packet exists* that does X, not just "the ones we tried didn't".
   That's the key difference from testing with ping.

### 4.2 ACLs
- Read **top to bottom, first match wins**, with an **implicit deny** at the end.
- **Shadowing:** a line can never match if an earlier, broader line already matches everything it
  would match (B01, B02). A shadowed *deny* below a *permit* is dangerous: the block does nothing.
- **Inbound vs outbound:** `in` filters packets entering the interface (from the LAN), `out` filters
  packets leaving it (towards the LAN). Filter close to the source, inbound on the user's gateway (B10).
- **Standard vs extended:** standard ACLs match only the source (used for VTY `access-class`, NAT);
  extended ACLs match protocol, source, destination and ports.
- **Wildcard masks:** `0.0.0.255` = "the last octet can be anything" (the inverse of a netmask).
- **Undefined ACL:** `ip access-group TYPO in` on IOS filters **nothing** (B08).
- **`established`:** matches TCP packets with ACK or RST set, meaning replies. It's a cheap stateless way to
  allow return traffic for connections started from inside.

### 4.3 OSPF adjacency requirements
Neighbours must agree on **area**, **hello and dead timers**, **subnet/mask**, **authentication**,
**MTU** (for DBD exchange), **network type**, and **stub flags**. A **passive** interface sends no hellos,
so it never forms a neighbour (correct for LANs, wrong for router-to-router links). B03, B04 and B05
break three of these. An ABR (CORE here) has interfaces in area 0 and another area.

### 4.4 NAT
- **PAT (overload):** many inside hosts share one public IP, distinguished by port. Inbound
  connections can't be started, because there's no mapping until an inside host starts one.
- **Static NAT:** a permanent 1-to-1 mapping. The inside host is **directly addressable from the
  internet**, and only the edge ACL protects it. That's why B09 is CRITICAL.
- On IOS an **inbound ACL on the outside interface sees the public (pre-NAT) address**. That's why
  OUTSIDE-IN matches 203.0.113.5 and not 172.16.1.10.

### 4.5 Segmentation, zero trust, least privilege
Split the network into zones and allow only the flows a job needs (least privilege). Zero trust:
being "inside" grants nothing by itself. NetPosture turns that intent into `policy.yaml` and verifies
it against the model, so the policy is executable instead of a document nobody checks.

### 4.6 Hardening
- **Telnet:** clear text. Anyone on the path reads the password.
- **Type 7:** not encryption, just reversible obfuscation. Decoders are online.
  `enable secret` and `username ... secret` are one-way hashes.
- **SNMP `public`:** the default community string. Every scanner tries it, and it reveals interfaces,
  routes and neighbours. With RW it can change the config.
- **VTY access-class:** restricts which source IPs may even attempt a login.
- **CDP on the internet edge:** tells strangers your model and IOS version.

### 4.7 Network as code and pre-change validation
Configs live in git. Every change is a pull request, CI tests it, and a human reviews it. Real outages
caused by configuration changes:
- **Facebook, 4 Oct 2021.** A command issued during routine maintenance took down the backbone. Facebook's DNS servers
  then withdrew their BGP announcements, and Facebook, Instagram and WhatsApp were unreachable for
  about 6 hours. An audit tool meant to stop bad commands had a bug.
- **Rogers (Canada), 8 Jul 2022.** A maintenance update removed a routing filter. Routers were
  flooded with routes and failed, and a nationwide outage lasted about a day (mobile, internet, even 911 access).

Both were *changes*. Pre-change validation (diff + reachability checks) targets exactly this class of failure.

---

## 5. Every check in one line

| ID | What | How | Why that severity |
|---|---|---|---|
| HLT-01 | Unparsed files/lines | `fileParseStatus`, `initIssues` | INFO per line (blind spot); HIGH if a whole file fails |
| HLT-02 | Undefined reference | `undefinedReferences` | HIGH: an undefined ACL on IOS = no filter |
| HLT-03 | Duplicate IP | `ipOwners(duplicatesOnly=True)` | HIGH: traffic misdelivered, protocols break |
| HLT-04 | Unused ACL etc. | `unusedStructures` | LOW: dead config, maybe a filter never applied |
| RTE-01 | OSPF session won't form | `ospfSessionCompatibility` | HIGH: everything behind the link loses routes |
| RTE-02 | Transit link passive / not in OSPF | `layer3Edges` + `ospfInterfaceConfiguration` | HIGH |
| RTE-03 | Forwarding loop | `detectLoops` | HIGH |
| RTE-04 | LAN-to-LAN traffic blackholed | `reachability` with NO_ROUTE/NULL_ROUTED from every gateway | HIGH |
| ACL-01 | Shadowed line | `filterLineReachability` | HIGH if it's a deny below a permit, else MEDIUM |
| ACL-02 | `permit ip any any` etc. | own parser (`acl_parse.py`) | HIGH for any/any/ip, MEDIUM for broad |
| ACL-03 | ACL applied in the wrong direction | outbound ACL whose permits match the LAN's own source subnet | HIGH |
| ACL-04 | Unlogged deny on the internet edge | ACL text on `ip nat outside` interfaces | LOW |
| SEG-01 | must_not_reach violated | `reachability` SUCCESS per gateway | HIGH; CRITICAL from the internet |
| SEG-02 | must_reach broken | `reachability` FAILURE (TCP SYN) | HIGH: a service breaks |
| EXP-01 | Internal zone reachable from the internet | `reachability` to subnets + NAT public IPs | CRITICAL |
| EXP-02 | Management service reachable from guest/internet | service config + access-class + `reachability` | HIGH |
| EXP-03 | Static NAT of a non-DMZ host | NAT lines vs `public_zones` | HIGH |
| HRD-01..15 | Device hardening | ciscoconfparse2 | per CIS-style impact (SNMP public = CRITICAL) |

---

## 6. Design decisions and bugs found while building (good interview stories)

Interviewers love "what went wrong and how did you find it". These all really happened:

1. **The false pass (ISP route).** The first baseline test said "internet → web server: delivered",
   but the trace ended *on the ISP router*. The public address was inside the ISP-EDGE /29, so the
   ISP thought it was a directly connected host. A real router answers ARP for its NAT addresses,
   but Batfish doesn't model that. Fix: route the public NAT range to EDGE, like a real ISP does.
   *Lesson: always read the trace, not just the verdict.*
2. **SYN-ACK "exposure".** Batfish found the internet reaching EDGE's SSH port with a SYN-ACK packet:
   the `permit tcp ... established` line lets it through. That's a reply, not a new connection. Fix:
   every reachability search is restricted to new connections (SYN set, ACK clear) in `batfish_util.py`.
3. **The anti-spoofing false positive.** SEG-02 said "staff can't reach servers" on the clean
   baseline. I had combined *all* staff subnets with *all* staff gateways, so Batfish tested an HQ address
   entering the BR1 gateway, which BR1's ACL correctly drops as spoofed. Fix: pair each gateway with
   its own subnet (`facts.zone_sources`).
4. **Blackhole noise.** A broad NO_ROUTE search hit unused addresses (10.10.0.0) and layer-2 switches
   (Batfish ignores `ip default-gateway`). Fix: start only at routed LAN gateways and only target real LANs.
5. **Batfish groups identical issues.** The same unparsed line in BR1 and BR2 came back as one row,
   and BR2 vanished from the report. Fix: one row per file.
6. **rich ate the evidence.** Traces contain `[brackets]`, which rich treats as colour markup and deletes.
   Fix: `rich.markup.escape`.
7. **Redaction bug caught by a test.** In `message-digest-key 1 md5 SECRET`, the generic "key" rule
   redacted the word `md5` and left the real key. The unit test failed, so I added a specific rule.
   *This is why redaction has tests.*
8. **Tests vs configs.** Tests use a frozen copy of the lab (`tests/fixtures/lab_baseline`). Otherwise the
   demo PR, which deliberately breaks `lab/baseline`, would fail the *tool's* tests instead of the *scan*.
9. **Honest benchmark.** A bug only counts as detected if an expected check produces a finding that is
   **new vs the baseline**, so an always-firing check can't inflate the score.
10. **Two layers for management exposure (B11).** Guests can reach the admin subnet at the network level,
    but the VTY access-class still blocks SSH. EXP-02 checks both layers, so it correctly stays quiet,
    and SEG-01 still catches the policy violation.

---

## 7. Likely interview questions

**Why Batfish instead of just parsing configs?** Parsing tells you what's *written*. Batfish tells you
what *happens*: which route wins, whether OSPF converges, and what NAT does to a packet. The ACL-01 shadow
check, OSPF compatibility and all reachability checks need a model, not text.

**Why also use ciscoconfparse2?** Hardening rules are about text (is `transport input telnet`
there?) and don't need a network model. They run in milliseconds and are trivially unit-testable.

**How is this different from ping/traceroute testing?** Ping tests one packet that you choose. Batfish
searches all packets symbolically, and it works before deployment, on a laptop.

**What are false positives/negatives here?** FP: 0 HIGH/CRITICAL on the clean baseline. FN: anything
Batfish can't model (unparsed lines, features like CoPP) or the policy doesn't describe. That's why
parse problems are reported first and SEG-00 flags zones with no gateway.

**How does the risk score work?** CRITICAL 25, HIGH 10, MEDIUM 4, LOW 1, capped at 100. It's simple
and explainable; the exit code (fail on HIGH+) is what CI actually uses.

**Why a web interface if there's already a CLI and CI?** Different users. CI blocks bad changes
automatically; the CLI is for engineers; the web page lets someone *see* the effect of a change (which
device, which path opened) without reading traces. It reuses the same diff, so there's one source of truth.

**How is the map drawn?** Nothing is hand-drawn. Batfish's `layer3Edges` lists which interfaces share a
subnet, so the cables come from the configs. A breadth-first search from the ISP puts the internet on
the left. Graphviz does the layout.

**What would you add next?** BGP checks, Juniper/Arista configs (Batfish supports them), an MCP
server exposing `scan`/`diff` as tools, and suppressions for accepted risks.

**Is it safe to send configs to an LLM?** Only the finding and its evidence are sent, after
redaction of secrets, SNMP communities and public IPs. It's off by default, and it's tested.

---

## 8. What's left for you to do

- [ ] **Build the lab in Packet Tracer** from `lab/baseline/configs` (section 7 of topology.md).
      Run the three PC tests. Then you can honestly say the configs work on (simulated) devices.
- [ ] **Open the demo pull request.** The branch `demo/b09-expose-finance-db` is pushed. Open a PR from it
      on GitHub and watch the NetPosture check fail with the report in the job summary. Screenshot it.
- [ ] **Screenshots for the README:** console scan, HTML report, the failed PR check.
- [ ] **A 2–3 minute demo video:** show the web interface (pick B09: the map turns red and an arrow
      goes from the internet to the servers), then the CLI diff (0 → 60), then the blocked PR.
- [ ] **Screenshot of the web interface** for the README.
- [ ] **Optional:** get a free Gemini or Groq key and try `--explain`.

## 9. Resume bullets (real measured numbers)

**NetPosture: Network Security Posture Analyzer** | Python, Batfish, Cisco IOS, GitHub Actions
- Built a pre-deployment verification tool that models Cisco network forwarding with Batfish to validate
  segmentation intent, audit firewall/ACL rules and detect internet exposure before changes go live.
- Implemented 32 checks, including 15 CIS-inspired device hardening rules and a current-vs-proposed diff
  that reports newly introduced risks and changed traffic flows, with a Streamlit web interface that maps
  each change onto an auto-generated network topology.
- Detected 15 of 15 seeded misconfigurations across a 9-device (5-router) enterprise topology with 0
  high-severity false positives; integrated into GitHub Actions to block risky config changes in pull requests.

Be ready to say honestly: the lab configs were written from the design and validated with Batfish,
then built in Packet Tracer (once you've done it).
