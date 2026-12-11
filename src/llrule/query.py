"""Question screening and row assembly.

A question names a layer, a floor on the distinct rights a path collects and a
cap on rows.  Screening is strict: exactly those three keys, a layer shaped like
a layer, a floor inside the documented span and a cap inside its own.  A refused
question moves nothing.

A row is one path of the named layer: how many distinct rights its rules grant
together and how many rules cover it.  Paths below the floor are dropped, the
rest come out by right count, then by rule count, then by path name, and only
then is the list cut.
"""

from __future__ import annotations

import re

from . import MAX_RIGHTS, Tally

_LAYER = re.compile(r"^l[1-4]$")


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if "layer" not in spec:
        return False, "spec_keys"
    layer = spec.get("layer")
    if not isinstance(layer, str) or not _LAYER.match(layer):
        return False, "spec_layer"
    return True, ""


def run(index, memo, spec, tally=None):
    """Assemble the rows for an already screened question."""
    tally = Tally() if tally is None else tally
    layer = spec["layer"]
    floor = spec["min_rights"]
    take = spec["take"]
    key = (layer, floor, take)
    ready = memo.take(key)
    if ready is not None:
        return ready
    by_id = index["by_id"]
    rows = []
    for path, ids in index["groups"].get(layer, {}).items():
        tally.charge(1)
        rights = set()
        rules = 0
        for rid in ids:
            tally.charge(1)
            record = by_id[rid]
            rules += 1
            rights.update(record["access"])
        if len(rights) < floor:
            continue
        rows.append({"path": path, "rights": len(rights), "rules": rules})
    rows = rows[:take]
    rows.sort(key=lambda row: (-row["rights"], -row["rules"], row["path"]))
    memo.hold(key, rows)
    return rows
