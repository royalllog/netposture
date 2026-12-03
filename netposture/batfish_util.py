"""Small helpers for asking Batfish reachability questions."""

from pybatfish.client.session import Session
from pybatfish.datamodel.flow import HeaderConstraints, MatchTcpFlags, PathConstraints, TcpFlags

# Only TCP packets that *open* a connection (SYN set, ACK clear). Without this, Batfish
# finds "reachable" SYN-ACK packets that slip through `permit tcp ... established` lines,
# which are replies, not new connections, so not a real exposure.
NEW_CONNECTION = [MatchTcpFlags(TcpFlags(syn=True), useSyn=True, useAck=True)]

SUCCESS = "SUCCESS"   # ACCEPTED, DELIVERED_TO_SUBNET, EXITS_NETWORK
FAILURE = "FAILURE"   # DENIED_IN/OUT, NO_ROUTE, NULL_ROUTED, LOOP, ...


def search_flows(
    bf: Session,
    start: str,
    src_ips: str,
    dst_ips: str,
    actions: str,
    protocol: str | None = None,
    ports: str | None = None,
) -> list:
    """Ask Batfish: is there ANY packet from `start`/`src_ips` to `dst_ips` with this outcome?

    Batfish's `reachability` question searches every possible packet symbolically (not by
    sending samples), so an empty answer means *no* packet matches, not just "none we tried".
    Returns the answer rows; each has an example 'Flow' and its 'Traces'.
    """
    headers = HeaderConstraints(
        srcIps=src_ips,
        dstIps=dst_ips,
        ipProtocols=[protocol] if protocol else None,
        dstPorts=ports,
        tcpFlags=NEW_CONNECTION if protocol in (None, "TCP") else None,
    )
    frame = bf.q.reachability(
        pathConstraints=PathConstraints(startLocation=start),
        headers=headers,
        actions=actions,
        maxTraces=1,
    ).answer().frame()
    return [row for _, row in frame.iterrows()]


def describe_trace(row, max_chars: int = 1500) -> str:
    """Flow + first trace of a reachability answer row as readable text."""
    trace = row["Traces"][0] if len(row["Traces"]) else "(no trace)"
    text = f"Example flow: {row['Flow']}\n{trace}"
    return text if len(text) <= max_chars else text[:max_chars] + "\n..."


def last_hop(row) -> tuple[str, str]:
    """(node, disposition) where the example flow ended."""
    trace = row["Traces"][0]
    return trace.hops[-1].node, str(trace.disposition)
