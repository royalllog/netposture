# Benchmark results

Measured on 2026-12-03 with NetPosture 0.1.0, pybatfish 2026.09.17.3748, Python 3.13.2, Batfish `batfish/allinone` in Docker. Re-run: `python evaluation/run_benchmark.py`.

## Summary

| Metric | Result |
|---|---|
| Seeded misconfigurations detected | **15 / 15** (100%) |
| Bugs where *every* expected check fired | 14 / 15 |
| HIGH/CRITICAL false positives on the clean baseline | **0** |
| Baseline findings | 0 CRITICAL, 0 HIGH, 0 MEDIUM, 0 LOW, 5 INFO |
| Lab size | 9 devices (5 routers, 1 L3 switch, 3 access switches) |
| Hardening rules | 15 |
| Scan time (baseline / average per bug) | 11.5s / 11.3s |

A bug counts as **detected** when at least one of its expected checks produces a finding that is *new* compared with the clean baseline (so a check that always fires cannot inflate the score).

## Per bug

| Bug | Seeded misconfiguration | Expected | New findings (check IDs) | Result | Top severity | Time |
|---|---|---|---|---|---|---|
| B01 | Edge ACL line shadowed by an earlier broader permit | ACL-01 | ACL-01, ACL-04 | ✅ detected | HIGH | 11.8s |
| B02 | 'permit ip any any' added to the guest ACL | ACL-02, SEG-01 | ACL-01, ACL-02, SEG-01 | ✅ detected | HIGH | 11.3s |
| B03 | OSPF area mismatch on the BR1 WAN link | RTE-01 | RTE-01, SEG-02 | ✅ detected | HIGH | 10.3s |
| B04 | OSPF hello/dead timer mismatch on the BR2 WAN link | RTE-01 | RTE-01, SEG-02 | ✅ detected | HIGH | 10.2s |
| B05 | passive-interface on a transit link | RTE-01, RTE-02 | RTE-01, RTE-02, SEG-02 | ✅ detected | HIGH | 10.4s |
| B06 | Wrong static route blackholes the servers subnet | RTE-04, SEG-02 | RTE-04, SEG-02 | ✅ detected | HIGH | 11.8s |
| B07 | Duplicate IP address (copy-paste of BR1's loopback) | HLT-03 | HLT-03 | ✅ detected | HIGH | 11.4s |
| B08 | Interface references an ACL that does not exist | HLT-02 | HLT-02, HLT-04 | ✅ detected | HIGH | 11.2s |
| B09 | Static NAT exposes the finance DB to the internet | EXP-03, EXP-01, SEG-01 | EXP-01, EXP-03, SEG-01 | ✅ detected | CRITICAL | 11.3s |
| B10 | Guest ACL applied in the wrong direction | ACL-03, SEG-01 | ACL-03, SEG-01 | ✅ detected | HIGH | 11.2s |
| B11 | Guest can reach the management subnet | SEG-01, EXP-02 | SEG-01 | ✅ detected | HIGH | 11.5s |
| B12 | Telnet enabled on VTY lines | HRD-01 | HRD-01 | ✅ detected | HIGH | 11.6s |
| B13 | enable password instead of enable secret, no password encryption | HRD-02, HRD-03 | HRD-02, HRD-03 | ✅ detected | HIGH | 11.3s |
| B14 | SNMP community 'public' | HRD-04 | HRD-04 | ✅ detected | CRITICAL | 12.6s |
| B15 | HTTP server enabled and no remote logging | HRD-08, HRD-09 | EXP-02, HRD-08, HRD-09 | ✅ detected | HIGH | 11.9s |

## Notes on partial matches

- **B11**: detected via SEG-01; EXP-02 did not fire. By design: the guest ACL now lets guests reach the admin subnet (SEG-01 fires), but every device's VTY `access-class MGMT-ONLY` still rejects non-admin sources, so SSH is not actually exposed. EXP-02 checks both layers and correctly stays quiet.
