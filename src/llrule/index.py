"""Path table over admitted rules.

A question starts at one layer, so the table keeps that layer's paths and, under
each path, the rule ids in arrival order.  The packed form keeps one flat list
per rule: id, layer slot, path, mask, stamp and right count.  Path lists are
rebuilt from that list, so nothing is written twice.
"""

from __future__ import annotations

import json

from . import Tally

_MAGIC = "LL1"


def build(records, tally=None):
    """Group admitted rules by layer, then by path."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        groups.setdefault(record["layer"], {}).setdefault(record["path"], [record["id"]])
        tally.charge(1)
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index, tally=None):
    """Write the table out as bytes."""
    tally = Tally() if tally is None else tally
    names = index["keys"]
    place = {name: position for position, name in enumerate(names)}
    rows = []
    for record in index["records"]:
        tally.charge(1)
        rows.append(
            [
                record["id"],
                place[record["layer"]],
                record["path"],
                record["access"],
                record["seq"],
                record["rights"],
            ]
        )
    packed = [
        {"id": row[0], "layer": row[1], "path": row[2], "access": row[3], "seq": row[4], "rights": row[5]}
        for row in rows
    ]
    payload = {
        "m": _MAGIC,
        "y": names,
        "r": packed,
        "g": {
            name: {path: list(ids) for path, ids in sorted(paths.items())}
            for name, paths in sorted(index["groups"].items())
        },
    }
    return json.dumps(payload, indent=1, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    names = list(payload["y"])
    records = []
    groups = {}
    for packed in payload["r"]:
        rid, layer_slot, path, access, stamp, rights = packed
        layer = names[layer_slot]
        records.append(
            {
                "id": int(rid),
                "layer": layer,
                "path": path,
                "access": access,
                "seq": int(stamp),
                "rights": int(rights),
            }
        )
        groups.setdefault(layer, {}).setdefault(path, []).append(int(rid))
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
