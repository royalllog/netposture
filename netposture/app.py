"""NetPosture web interface: check a config change and *see* what it does.

Start it with `netposture ui` (or `streamlit run netposture/app.py`), then open the
address it prints, normally http://localhost:8501.

How it works:
  1. You upload one or more changed config files (or pick a seeded bug).
  2. They replace the matching devices in the healthy lab network (lab/baseline).
  3. The normal `diff` runs: both networks are scanned and compared in Batfish.
  4. The page shows the result as a network map, a list of problems with fixes,
     each device's config with the guilty lines highlighted, and the traffic
     that changed.

Streamlit re-runs this whole script after every click, so the slow analysis result
is kept in st.session_state and only recomputed when you press the button.
"""

import html
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

import streamlit as st

from netposture.bugs import load_bug
from netposture.changes import added_lines, build_proposed_snapshot, config_diff, problem_lines, read_configs
from netposture.checks.diff import PROPOSED, DiffResult, diff_snapshots
from netposture.models import Finding, Severity
from netposture.policy import Policy, load_policy
from netposture.scoring import risk_score, should_fail
from netposture.snapshot import SnapshotError, connect
from netposture.topology import (
    MAX_ARROWS, Link, build_dot, device_severity, flow_arrows, get_links, zone_sites,
)

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "lab" / "baseline"
POLICY = ROOT / "lab" / "policy.yaml"
BUGS = ROOT / "lab" / "bugs"
BATFISH_HOST = os.environ.get("BATFISH_HOST", "localhost")

# Streamlit colour names for each severity (used in :red[text] markdown).
SEVERITY_COLOUR = {
    Severity.CRITICAL: "red", Severity.HIGH: "orange", Severity.MEDIUM: "yellow",
    Severity.LOW: "blue", Severity.INFO: "gray",
}
TOTAL_STEPS = 10   # 4 stages per scan x 2 scans + compare + map


@dataclass
class Analysis:
    """Everything the page needs after one run (kept in st.session_state)."""

    label: str                    # e.g. "B09: Static NAT exposes the finance DB"
    story: str
    diff: DiffResult
    links: list[Link]
    changed_hosts: dict[str, str]   # hostname -> config file name
    before: dict[str, str]          # hostname -> config text today
    after: dict[str, str]           # hostname -> config text after the change
    policy: Policy


# ---- running the analysis ---------------------------------------------------------

def run_analysis(changed: dict[str, str], label: str, story: str) -> Analysis | None:
    """Build the proposed network, diff it against the baseline, and show progress."""
    policy = load_policy(POLICY)
    with st.status("Checking the change...", expanded=True) as status:
        bar = st.progress(0.0)
        done = [0]

        def on_step(message: str) -> None:
            done[0] += 1
            bar.progress(min(done[0] / TOTAL_STEPS, 1.0))
            st.write(f"Step {done[0]}/{TOTAL_STEPS}: {message}")

        try:
            bf = connect(BATFISH_HOST)
            with tempfile.TemporaryDirectory() as tmp:
                proposed_dir = Path(tmp) / "proposed"
                changed_hosts = build_proposed_snapshot(BASELINE, changed, proposed_dir)
                diff = diff_snapshots(bf, BASELINE, proposed_dir, policy, POLICY, on_step=on_step)
                on_step("drawing the network map")
                links = get_links(bf, PROPOSED)
                after = read_configs(proposed_dir)
        except SnapshotError as exc:
            status.update(label="Couldn't reach Batfish", state="error")
            st.error(f"{exc}\n\nStart it with `docker compose up -d`, wait 30 seconds, and try again.")
            return None
        bar.progress(1.0)
        status.update(label=f"Done: checked {len(diff.proposed.devices)} devices", state="complete", expanded=False)
    return Analysis(label, story, diff, links, changed_hosts, read_configs(BASELINE), after, policy)


# ---- sidebar: choose what to check ------------------------------------------------------

def sidebar() -> None:
    st.sidebar.header("1. Choose a change")
    source = st.sidebar.radio("What do you want to check?", ["Upload my own config", "Try a seeded bug"])
    changed: dict[str, str] = {}
    label, story = "", ""
    if source == "Upload my own config":
        files = st.sidebar.file_uploader(
            "Router or switch config files", accept_multiple_files=True,
            help="Each file replaces the lab device with the same `hostname`. "
                 "Tip: copy a file from lab/baseline/configs, change it, and upload it.",
        )
        changed = {f.name: f.getvalue().decode("utf-8", errors="replace") for f in files or []}
        label = "Your change: " + ", ".join(changed) if changed else ""
    else:
        bugs = {b.bug_id: b for b in (load_bug(p) for p in sorted(BUGS.iterdir()) if p.is_dir())}
        bug_id = st.sidebar.selectbox("Seeded bug", list(bugs), format_func=lambda i: f"{i}: {bugs[i].title}")
        bug = bugs[bug_id]
        changed = {p.name: p.read_text(encoding="utf-8") for p in (bug.folder / "configs").iterdir()}
        label, story = f"{bug.bug_id}: {bug.title}", bug.story
        st.sidebar.caption(bug.story)

    st.sidebar.header("2. Run it")
    if st.sidebar.button("Check this change", type="primary", disabled=not changed, width="stretch"):
        st.session_state["analysis"] = run_analysis(changed, label, story)
    st.sidebar.caption(f"Compared against the healthy lab in `lab/baseline`, "
                       f"using the rules in `lab/policy.yaml`. Batfish: {BATFISH_HOST}:9996")


# ---- page sections ------------------------------------------------------------------

def show_intro() -> None:
    st.markdown(
        "Pick a change on the left and press **Check this change**. NetPosture will:\n\n"
        "1. put your changed config into the healthy lab network,\n"
        "2. build a virtual copy of both networks in Batfish (today vs after your change),\n"
        "3. run all 32 checks on both and compare them,\n"
        "4. show you what broke or opened up: on a map, as a list of problems with fixes, "
        "and inside each device's config."
    )
    st.info("No Batfish running? Start it with `docker compose up -d` and wait about 30 seconds.")


def show_verdict(a: Analysis) -> None:
    diff = a.diff
    before, after = risk_score(diff.current.findings), risk_score(diff.proposed.findings)
    st.subheader(a.label or "Your change")
    if should_fail(diff.new, Severity.HIGH):
        st.error("**Don't deploy this.** It adds HIGH or CRITICAL problems. The details are below.")
    elif diff.new:
        st.warning("Deployable, but it adds minor problems worth fixing.")
    else:
        st.success("**Safe to deploy.** No new problems were found.")
    cols = st.columns(4)
    cols[0].metric("Risk score (0 = safe)", after, delta=after - before, delta_color="inverse")
    cols[1].metric("New problems", len(diff.new))
    cols[2].metric("Problems fixed", len(diff.resolved))
    cols[3].metric("Traffic paths changed", len(diff.flow_changes))


def show_map(a: Analysis) -> None:
    st.header("Network map")
    # Zones come from today's network, so a router that breaks doesn't lose its LANs.
    sites = zone_sites(a.policy, a.diff.current.facts)
    arrows = flow_arrows(a.diff.flow_changes, sites, a.diff.proposed.facts)
    dot = build_dot(a.diff.proposed.devices, a.links, sites, device_severity(a.diff.new),
                    arrows, set(a.changed_hosts))
    st.graphviz_chart(dot, width="stretch")
    st.caption(
        "Boxes are devices, ovals are zones (groups of computers). Green = no new problem; "
        "red/orange/yellow = worst new problem on that device; a thick border = the device you changed. "
        "Dashed red arrow = traffic that is **newly allowed**; dashed orange = traffic that **stopped working** "
        f"(up to {MAX_ARROWS} arrows; every example is in the table at the bottom)."
    )


def show_problems(a: Analysis) -> None:
    st.header("What's wrong and how to fix it")
    if not a.diff.new:
        st.write("The change adds no new problems.")
    for finding in a.diff.new:
        colour = SEVERITY_COLOUR[finding.severity]
        title = f":{colour}[**{finding.severity.name}**] {finding.check_id} · {finding.device or 'network'} · {finding.title}"
        with st.expander(title, expanded=finding.severity >= Severity.HIGH):
            st.markdown(f"**Why it matters:** {finding.explanation}")
            if finding.location:
                st.markdown(f"**Where:** `{finding.location}`")
            st.markdown("**Proof** (config lines or the path Batfish found):")
            st.code(finding.evidence, language="text", wrap_lines=True)
            st.markdown("**How to fix it:**")
            st.code(finding.fix, language="text", wrap_lines=True)
    if a.diff.resolved:
        st.markdown("**Fixed by this change:** " + "; ".join(
            f"{f.check_id} on {f.device or 'network'} ({f.title})" for f in a.diff.resolved))


def show_device(a: Analysis) -> None:
    st.header("Look inside a device")
    devices = sorted(a.after)
    flagged = list(a.changed_hosts) + sorted(device_severity(a.diff.new), key=str)
    default = devices.index(flagged[0]) if flagged and flagged[0] in devices else 0
    device = st.selectbox("Device", devices, index=default, format_func=str.upper)
    before, after = a.before.get(device, ""), a.after[device]
    findings = [f for f in a.diff.proposed.findings if f.device == device and f.severity > Severity.INFO]
    bad = problem_lines(after, [f.evidence for f in findings] + [f.location or "" for f in findings])
    changed = added_lines(before, after) if device in a.changed_hosts else set()

    left, right = st.columns(2)
    with left:
        st.markdown("**Config after the change**  \n"
                    ":red-background[red] = line a problem points at · :green-background[green] = line you changed")
        st.caption(f"Problem lines: {_numbers(bad)} · Changed lines: {_numbers(changed)}")
        st.html(config_html(after, bad, changed))
    with right:
        if device in a.changed_hosts:
            st.markdown("**What you changed** (`-` removed, `+` added)")
            st.code(config_diff(before, after, device.upper()) or "No difference from today.", language="diff")
        else:
            st.markdown("**What you changed**")
            st.write("This device's config wasn't changed.")
        st.markdown(f"**Problems on this device after the change:** {len(findings)}")
        for f in findings:
            st.markdown(f"- :{SEVERITY_COLOUR[f.severity]}[{f.severity.name}] {f.check_id}: {f.title}")


def _numbers(lines: set[int]) -> str:
    return ", ".join(str(n) for n in sorted(lines)) or "none"


def config_html(text: str, bad: set[int], changed: set[int]) -> str:
    """The config as numbered lines, with problem lines red and changed lines green."""
    rows = []
    for number, line in enumerate(text.splitlines(), start=1):
        if number in bad:
            style = "background:#F7C1C1;color:#501313;"
        elif number in changed:
            style = "background:#C0DD97;color:#173404;"
        else:
            style = ""
        rows.append(f'<div style="{style}white-space:pre"><span style="opacity:.45">{number:>3}</span>  '
                    f"{html.escape(line)}</div>")
    return ('<div style="font-family:monospace;font-size:12px;line-height:1.5;max-height:520px;'
            'overflow:auto;padding:8px;border:1px solid rgba(128,128,128,.35);border-radius:6px">'
            + "".join(rows) + "</div>")


def show_traffic(a: Analysis) -> None:
    st.header("Traffic that changed")
    if not a.diff.flow_changes:
        st.write("Batfish found no packet that is treated differently after the change.")
        return
    st.caption("Batfish compared every possible packet in both networks. "
               "These are examples of packets whose fate changed.")
    rows = [
        {"Enters at": c.src_node, "From": c.src_ip, "To": c.dst_ip,
         "Port": f"{c.protocol}/{c.dst_port}" if c.dst_port else c.protocol,
         "Today": c.before, "After the change": c.after}
        for c in a.diff.flow_changes
    ]
    st.dataframe(rows, hide_index=True)
    with st.expander("Step-by-step path of the first changed packet"):
        st.code(a.diff.flow_changes[0].trace, language="text")


# ---- page --------------------------------------------------------------------

def main() -> None:
    st.set_page_config(page_title="NetPosture", layout="wide")
    st.title("NetPosture")
    st.caption("Check a router or switch config change before it goes live, and see what it would break.")
    sidebar()
    analysis: Analysis | None = st.session_state.get("analysis")
    if not analysis:
        show_intro()
        return
    show_verdict(analysis)
    show_map(analysis)
    show_problems(analysis)
    show_device(analysis)
    show_traffic(analysis)


main()
