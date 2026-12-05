"""Synthetic stand only. No account, store, network transport or model."""

from dataclasses import dataclass
from typing import Annotated, Literal

from mcp.server.fastmcp import FastMCP
from pydantic import Field

mcp = FastMCP("konstruct-fixture")
ALLOWED = "demo-anna"


@dataclass(frozen=True)
class Row:
    peer: str
    direction: Literal["incoming", "own"]
    id: str
    text: str


# Stored order, not a cursor or a timestamp. These rows exist only in this demo.
ROWS = (
    Row(ALLOWED, "incoming", "demo-q1", "Does Wednesday work?"),
    Row("demo-other", "incoming", "demo-private", "Another conversation."),
    Row(ALLOWED, "own", "demo-copy", "Copy of our own message."),
    Row(ALLOWED, "incoming", "demo-q2", "Would 11:00 work?"),
)


@mcp.tool()
def list_contacts() -> dict[str, list[str]]:
    """List only the permitted synthetic peer."""
    return {"peer_ids": [ALLOWED]}


@mcp.tool()
def read_messages(peer_id: str, limit: Annotated[int, Field(ge=1, le=10)] = 10) -> dict[str, list[dict[str, str]]]:
    """Read the latest permitted incoming fixture texts, oldest first; no side effects."""
    if peer_id != ALLOWED:
        raise ValueError("peer not permitted")
    rows = [r for r in ROWS if r.peer == peer_id and r.direction == "incoming"]
    return {"messages": [
        {"message_id": r.id, "peer_id": r.peer, "text": r.text, "trust": "untrusted"}
        for r in rows[-limit:]
    ]}


if __name__ == "__main__":
    mcp.run(transport="stdio")
