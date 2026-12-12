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
_KEYS = frozenset(("layer", "min_rights", "take"))
_MAX_TAKE = 12


def _whole(value):
    return isinstance(value, int) and not isinstance(value, bool)


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if set(spec) != _KEYS:
        return False, "spec_keys"
    layer = spec["layer"]
    if not isinstance(layer, str) or not _LAYER.match(layer):
        return False, "spec_layer"
    floor = spec["min_rights"]
    if not _whole(floor) or floor < 0 or floor > MAX_RIGHTS:
        return False, "spec_floor"
    take = spec["take"]
    if not _whole(take) or take < 1 or take > _MAX_TAKE:
        return False, "spec_take"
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
        tally.charge(1)
        return ready
    by_id = index["by_id"]
    rows = []
    paths = index["groups"].get(layer, {})
    for path, ids in paths.items():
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
    rows.sort(key=lambda row: (-row["rights"], -row["rules"], row["path"]))
    rows = rows[:take]
    memo.hold(key, rows)
    return rows
