"""Ruleset ledger from a Landlock stack.

Stages exchange plain dicts; these shapes are the frozen contract:

    Record = {"id": int, "layer": str, "path": str, "access": str,
              "seq": int, "rights": int}
    Row    = {"path": str, "rights": int, "rules": int}
    Spec   = {"layer": str, "min_rights": int, "take": int}

One line is one rule: the layer it was loaded in, the path it covers, the access
mask and the sequence stamp the loader put on it.  A mask is a non-empty subset
of ``c`` (create), ``d`` (delete), ``r`` (read), ``w`` (write) and ``x``
(execute), written as the sorted letters with no repeats.

A row is one path of one layer: how many distinct rights its rules grant
together and how many rules cover it.  Distinct means the union of the masks,
not their sum: two rules granting ``rw`` do not make a fourth right.

Every stage charges abstract work units for what it touches; a caller may hand
in a :class:`Tally`, otherwise the stage keeps a throw-away counter.
"""

from __future__ import annotations

__all__ = ["Tally", "RIGHTS", "MAX_RIGHTS", "__version__"]

__version__ = "1"

RIGHTS = ("c", "d", "r", "w", "x")
MAX_RIGHTS = 5


class Tally:
    """Counts abstract work units charged by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def charge(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
