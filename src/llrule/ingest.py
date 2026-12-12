"""Intake for a Landlock ruleset ledger.

Four pipe separated fields per line: layer, path, access mask and sequence
stamp.  A layer is ``l`` and one digit from one to four, a path is an absolute
path of one to four lower case segments, an access mask is one to five distinct
letters from ``cdrwx`` in sorted order, and the stamp is a decimal from one to
nine thousand nine hundred and ninety nine.

A line is taken whole or refused under the first rule it broke; a refused line
never reaches the table.  Each line costs one unit, each admitted rule two more.
"""

from __future__ import annotations

import re

from . import Tally

_LAYER = re.compile(r"^l[1-4]$")
_PATH = re.compile(r"^/([a-z]+)(/[a-z]+){0,3}$")
_ACCESS = re.compile(r"^[cdrwx]{1,5}$")
_STAMP = re.compile(r"^[0-9]{1,4}$")


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    tally = Tally() if tally is None else tally
    pending = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        parts = line.strip().split("|")
        if len(parts) != 4:
            refuse("bad_fields")
            continue
        layer, path, access, stamp_text = parts
        if not _LAYER.match(layer):
            refuse("bad_layer")
            continue
        if not _PATH.match(path):
            refuse("bad_path")
            continue
        if not _ACCESS.match(access):
            refuse("bad_access")
            continue
        if list(access) != sorted(set(access)):
            refuse("bad_access")
            continue
        if not _STAMP.match(stamp_text):
            refuse("bad_stamp")
            continue
        stamp = int(stamp_text)
        if stamp < 1 or stamp > 9999:
            refuse("bad_stamp")
            continue
        tally.charge(2)
        pending.append(
            {
                "id": len(pending),
                "layer": layer,
                "path": path,
                "access": access,
                "seq": stamp,
                "rights": len(access),
            }
        )
    return pending, refused
