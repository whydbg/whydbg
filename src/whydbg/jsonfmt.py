"""JSON helpers shared by the MCP server and the HTML report."""

from __future__ import annotations

ADDR_KEYS = {"addr", "pc", "value", "ptr", "old", "new", "start", "end", "fault_addr",
             "user", "watched", "root_addr"}


def hex_addrs(o, key: str = ""):
    """Turn address-valued ints into hex strings.

    Agents read hex better than decimal, and JavaScript loses precision on
    integers above 2**53 (e.g. 0x4242424242424242)."""
    if isinstance(o, dict):
        return {k: hex_addrs(v, k) for k, v in o.items()}
    if isinstance(o, list):
        return [hex_addrs(v, key) for v in o]
    if isinstance(o, bool):
        return o
    if isinstance(o, int) and key in ADDR_KEYS:
        return hex(o)
    return o
