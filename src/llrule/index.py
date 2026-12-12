"""Path table over admitted rules.

A question starts at one layer, so the table keeps that layer's paths and, under
each path, the rule ids in arrival order.  The packed form keeps one flat list
per rule: id, layer slot, path, mask and stamp; the right count is the length of
the mask.  Layer names and path lists are rebuilt from that list, so nothing is
written twice.
"""

from __future__ import annotations

import json

from . import Tally

_MAGIC = "LL1"


def _assemble(records):
    groups = {}
    for record in records:
        groups.setdefault(record["layer"], {}).setdefault(record["path"], []).append(
            record["id"]
        )
    return groups


def build(records, tally=None):
    """Group admitted rules by layer, then by path."""
    tally = Tally() if tally is None else tally
    records = list(records)
    for _record in records:
        tally.charge(1)
    groups = _assemble(records)
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index, tally=None):
    """Write the table out as bytes."""
    tally = Tally() if tally is None else tally
    names = index["keys"]
    place = {name: position for position, name in enumerate(names)}
    packed = []
    for record in index["records"]:
        tally.charge(1)
        packed.append(
            [
                record["id"],
                place[record["layer"]],
                record["path"],
                record["access"],
                record["seq"],
            ]
        )
    payload = [_MAGIC, names, packed]
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if not isinstance(payload, list) or len(payload) != 3 or payload[0] != _MAGIC:
        raise ValueError("unknown table payload")
    names = list(payload[1])
    records = []
    for rid, layer_slot, path, access, stamp in payload[2]:
        layer = names[int(layer_slot)]
        records.append(
            {
                "id": int(rid),
                "layer": str(layer),
                "path": str(path),
                "access": str(access),
                "seq": int(stamp),
                "rights": len(access),
            }
        )
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": _assemble(records),
        "keys": sorted(names),
    }
