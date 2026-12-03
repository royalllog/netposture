"""Snapshot health checks: can we trust the model Batfish built? (HLT-01..04)"""

from netposture.context import CheckContext
from netposture.models import Finding, Severity
from netposture.snapshot import get_init_issues, get_parse_status


def check_parse_status(ctx: CheckContext) -> list[Finding]:
    """HLT-01: files or lines Batfish could not parse.

    Batfish questions: fileParseStatus (did each file parse fully?) and initIssues
    (every line it ignored). An ignored line is a blind spot: if it was a security
    line, every later answer is computed without it.
    """
    findings = []
    for status in get_parse_status(ctx.bf):
        if status.status not in ("PASSED", "PARTIALLY_UNRECOGNIZED"):
            findings.append(Finding(
                "HLT-01", f"Config file could not be parsed ({status.status})", Severity.HIGH,
                ", ".join(status.devices) or None, status.file, f"Status: {status.status}",
                "Batfish could not build this device, so it is missing from every other check.",
                "Check the file is a complete `show running-config` from a supported Cisco IOS device.",
            ))
    for issue in get_init_issues(ctx.bf):
        file_name = (issue.file or "").split("/")[-1]
        findings.append(Finding(
            "HLT-01", "Config line not understood by Batfish", Severity.INFO,
            ctx.facts.file_nodes.get(file_name), f"{issue.file}:{issue.line}",
            f"{issue.text}\n({issue.issue_type}: {issue.details})",
            "This line is ignored by the model. Usually harmless (e.g. Packet Tracer "
            "quirks), but check it is not a security control.",
            "Review the line; if it matters for forwarding or filtering, rewrite it in supported syntax.",
        ))
    return findings


def check_undefined_references(ctx: CheckContext) -> list[Finding]:
    """HLT-02: references to ACLs, route-maps etc. that are not defined.

    Batfish question: undefinedReferences. On Cisco IOS an interface `ip access-group`
    that names a missing ACL filters nothing at all, so a typo silently removes a firewall.
    """
    frame = ctx.bf.q.undefinedReferences().answer().frame()
    findings = []
    for _, row in frame.iterrows():
        file_name = row["File_Name"].split("/")[-1]
        findings.append(Finding(
            "HLT-02", f"Reference to undefined {row['Struct_Type']} '{row['Ref_Name']}'",
            Severity.HIGH, ctx.facts.file_nodes.get(file_name), str(row["Lines"]),
            f"Context: {row['Context']}\nMissing name: {row['Ref_Name']}",
            "The config uses a name that is never defined. If it is an ACL on an interface, "
            "IOS treats it as 'permit everything', so the filter you think is there is not.",
            f"Fix the name (typo?) or define '{row['Ref_Name']}'.",
        ))
    return findings


def check_duplicate_ips(ctx: CheckContext) -> list[Finding]:
    """HLT-03: the same IP address configured on more than one interface.

    Batfish question: ipOwners(duplicatesOnly=True). Duplicate addresses make traffic
    go to the wrong device and break routing protocols in confusing ways.
    """
    frame = ctx.bf.q.ipOwners(duplicatesOnly=True).answer().frame()
    findings = []
    for ip, group in frame.groupby("IP"):
        owners = [f"{r['Node']}[{r['Interface']}]" for _, r in group.iterrows()]
        findings.append(Finding(
            "HLT-03", f"Duplicate IP address {ip}", Severity.HIGH,
            ", ".join(sorted(set(group["Node"]))), ", ".join(owners),
            f"{ip} is configured on: {', '.join(owners)}",
            "Two interfaces claim the same address, so some traffic for it goes to the wrong "
            "device. Often a copy-paste mistake when cloning configs.",
            "Give each interface a unique address from the IP plan.",
        ))
    return findings


def check_unused_structures(ctx: CheckContext) -> list[Finding]:
    """HLT-04: ACLs, route-maps etc. defined but never used.

    Batfish question: unusedStructures. Harmless on their own, but often a sign that
    a filter was written and never applied (or applied under a different name).
    """
    frame = ctx.bf.q.unusedStructures().answer().frame()
    findings = []
    for _, row in frame.iterrows():
        source = row["Source_Lines"]
        file_name = source.filename.split("/")[-1] if source else ""
        findings.append(Finding(
            "HLT-04", f"Unused {row['Structure_Type']} '{row['Structure_Name']}'", Severity.LOW,
            ctx.facts.file_nodes.get(file_name), str(source),
            f"'{row['Structure_Name']}' is defined but nothing references it.",
            "Dead config is confusing, and an unused ACL may mean a filter was never applied.",
            "Apply it where it was meant to be used, or delete it.",
        ))
    return findings
