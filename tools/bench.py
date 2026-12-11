"""Print every counted target beside its limit for this repository.

Usage, from the repository root::

    python tools/bench.py

The material is generated here, so a reading moves only when the implementation
moves.  One line per target: value, comparison, limit, verdict.  The last line
repeats the readings as JSON.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from llrule import Tally, cache, index, pipeline, query  # noqa: E402
from llrule import RIGHTS, MAX_RIGHTS  # noqa: E402

import re

CORPUS = 260
BAD = 13
QUERIES = 32
CAPACITY = 8

LARGE_CORPUS = 2600
LARGE_BAD = 130
LARGE_QUERIES = 320

ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

SUBJECTS = ("l1", "l2", "l3", "l4")
PATHS = (
    "/srv/data",
    "/var/log",
    "/etc/conf",
    "/home/user",
    "/tmp/work",
    "/opt/app",
    "/usr/lib",
    "/proc/one",
    "/dev/shm",
    "/run/lock",
)
FLOORS = (0, 2, 3, 4)
TAKES = (1, 2, 3, 5)
CAPACITIES = (0, 1, 2, 8)

CODES = ("bad_fields", "bad_layer", "bad_path", "bad_access", "bad_stamp")
SCOPE = "paths"
TOPS = "top_layers"
ROW_FIELDS = ("path", "rights", "rules")
FLOOR_FIELD = "rights"

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "paths",
    "requests",
    "served",
    "memo_hits",
    "memo_misses",
    "top_layers",
    "version",
}

LAYER_RE = re.compile(r"^l[1-4]$")
PATH_RE = re.compile(r"^/([a-z]+)(/[a-z]+){0,3}$")
ACCESS_RE = re.compile(r"^[cdrwx]{1,5}$")
STAMP_RE = re.compile(r"^[0-9]{1,4}$")

LIMITS = {"units": 2242, "take1": 1506, "intake": 1311, "bytes": 8062, "large": 185062, "peak": 1385218}

def f1(got, want):
    """Overlap of two row lists on the documented row fields."""
    got_items = {tuple(row[field] for field in ROW_FIELDS) for row in got}
    want_items = {tuple(row[field] for field in ROW_FIELDS) for row in want}
    if not want_items:
        return 1.0 if not got_items else 0.0
    if not got_items:
        return 0.0
    common = len(got_items & want_items)
    if not common:
        return 0.0
    precision = common / len(got_items)
    recall = common / len(want_items)
    return 2 * precision * recall / (precision + recall)


def floor_ok(rows, floor):
    """Every returned row must respect the floor it was asked under."""
    return all(row[FLOOR_FIELD] >= floor for row in rows)


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` lines with ``bad`` broken lines mixed in."""
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = (bad_lines() * (bad // len(bad_lines()) + 1))[:bad]
    return good[:half] + noisy + good[half:]


def parse_reference(lines):
    """Independent reading: admit a rule only when its access mask is a set."""
    pending = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 4:
            continue
        layer, path, access, stamp_text = parts
        if not LAYER_RE.match(layer):
            continue
        if not PATH_RE.match(path):
            continue
        if not ACCESS_RE.match(access):
            continue
        if list(access) != sorted(set(access)):
            continue
        if not STAMP_RE.match(stamp_text):
            continue
        stamp = int(stamp_text)
        if not 1 <= stamp <= 9999:
            continue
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
    return pending


def rank(row):
    return (-row["rights"], -row["rules"], row["path"])


def reference_rows(records, spec):
    """Independent answer: union the masks one layer grants per path."""
    slots = {}
    for record in records:
        if record["layer"] != spec["layer"]:
            continue
        slot = slots.setdefault(record["path"], {"rights": set(), "rules": 0})
        slot["rights"].update(record["access"])
        slot["rules"] += 1
    rows = [
        {"path": path, "rights": len(slot["rights"]), "rules": slot["rules"]}
        for path, slot in slots.items()
        if len(slot["rights"]) >= spec["min_rights"]
    ]
    rows.sort(key=rank)
    return rows[: spec["take"]]


def top_of(records):
    counts = {}
    for record in records:
        if record["rights"] < 3:
            continue
        counts[record["layer"]] = counts.get(record["layer"], 0) + 1
    return sorted(counts, key=lambda name: (-counts[name], name))[:3]


def scope_of(records):
    return len({(record["layer"], record["path"]) for record in records})


def spec_at(layer, floor, take):
    return {"layer": layer, "min_rights": floor, "take": take}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        out.append(
            spec_at(
                rng.choice(SUBJECTS),
                rng.choice(FLOORS),
                take if take is not None else rng.choice(TAKES),
            )
        )
    return out

def _mask(rng):
    """A random non-empty, sorted, duplicate free access mask."""
    size = rng.randint(1, 5)
    return "".join(sorted(rng.sample(list(RIGHTS), size)))


def make_lines(seed, n):
    """Deterministic ruleset: rules spread over four layers and ten paths."""
    rng = random.Random(seed)
    out = []
    for seat in range(n):
        layer = SUBJECTS[seat] if seat < len(SUBJECTS) else rng.choice(SUBJECTS)
        path = PATHS[rng.randrange(len(PATHS))]
        out.append("%s|%s|%s|%d" % (layer, path, _mask(rng), seat + 1))
    return out


def bad_lines():
    """Thirteen broken rules spread over the five refusal codes."""
    return [
        "l1|/srv/data|rw",
        "",
        "l1|/srv/data|rw|1|x",
        "L1|/srv/data|rw|1",
        "l9|/srv/data|rw|1",
        "l1|/Srv/Data|rw|1",
        "l1|srv/data|rw|1",
        "l1|/srv/data|rr|1",
        "l1|/srv/data|xr|1",
        "l1|/srv/data|rwq|1",
        "l1|/srv/data|rw|0",
        "l1|/srv/data|rw|10000",
        "l1|/srv/data|rw|1.0",
    ]


def malformed():
    """Twenty four broken rules spread over the same five codes."""
    return [
        "a|b|c",
        "",
        "   ",
        "l1|/srv/data|rw",
        "l1|/srv/data|rw|1|x",
        "L1|/srv/data|rw|1",
        "l0|/srv/data|rw|1",
        "l5|/srv/data|rw|1",
        "l1|/Srv/Data|rw|1",
        "l1|srv/data|rw|1",
        "l1|/srv//data|rw|1",
        "l1|/srv/data/one/two/three|rw|1",
        "l1|/srv/data|rr|1",
        "l1|/srv/data|xr|1",
        "l1|/srv/data|rwq|1",
        "l1|/srv/data|rw|0",
        "l1|/srv/data|rw|99999",
        "l1|/srv/data|rw|-1",
        "l1|/srv/data|rw| 1",
        "l1|/srv/data|rw|1.0",
        "l1|/srv/data|rw|+1",
        "l1|/srv/data|rw|0x1",
        "l1|/srv/data|r w|1",
        "l1|/srv/data|rw|00001",
    ]


BAD_SPECS = [
    "not a question",
    None,
    7,
    {},
    {"layer": SUBJECTS[0], "min_rights": 1},
    {"layer": SUBJECTS[0], "min_rights": 1, "take": 3, "path": "/srv/data"},
    {"layer": "", "min_rights": 1, "take": 3},
    {"stack": SUBJECTS[0], "min_rights": 1, "take": 3},
    {"layer": SUBJECTS[0].upper(), "min_rights": 1, "take": 3},
    {"layer": SUBJECTS[0], "min_rights": -1, "take": 3},
    {"layer": SUBJECTS[0], "min_rights": 6, "take": 3},
    {"layer": SUBJECTS[0], "min_rights": 1, "take": 0},
    {"layer": SUBJECTS[0], "min_rights": 1, "take": 13},
    {"layer": SUBJECTS[0], "min_rights": True, "take": 3},
]

def readings():
    """Every counted reading this repository is judged on, in one pass."""
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    tally = Tally()
    state = pipeline.open_batch(lines, capacity=CAPACITY, tally=tally)
    out.append(("intake units", tally.units, "<=", LIMITS["intake"]))
    report = pipeline.summary(state)
    out.append(("accepted lines", report["accepted"], "==", ACCEPTED))
    out.append(("rejected lines", report["rejected"], "==", BAD))
    out.append(("summary keys", len(report), "==", len(EXPECTED_FIELDS)))
    try:
        data = index.serialize(state["index"])
        again = index.serialize(state["index"])
        stable = 1 if data == again else 0
    except Exception:
        data = b""
        stable = 0
    out.append(("payload bytes", len(data), "<=", LIMITS["bytes"]))
    out.append(("stable payload", stable, "==", 1))

    asked = pipeline.open_batch(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.ask(asked, spec)["rows"], reference_rows(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", 0.95))
    out.append(("question units", asked["tally"].units, "<=", LIMITS["units"]))

    tight = pipeline.open_batch(lines, capacity=CAPACITY)
    tight_scores = []
    for spec in make_specs(32, QUERIES, take=1):
        tight_scores.append(f1(pipeline.ask(tight, spec)["rows"], reference_rows(reference, spec)))
    out.append(("cap-one units", tight["tally"].units, "<=", LIMITS["take1"]))
    out.append(("cap-one overlap", round(sum(tight_scores) / len(tight_scores), 4), ">=", 0.95))

    warm = pipeline.open_batch(lines, capacity=CAPACITY)
    warm_specs = [
        spec_at(SUBJECTS[position % 3], FLOORS[position % len(FLOORS)], 5)
        for position in range(max(1, CAPACITY - 1))
    ]
    before = warm["tally"].units
    first = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(("warm cost ratio", round(0.0 if not first_cost else second_cost / first_cost, 3), "<=", 0.05))
    wrong = sum(1 for spec, rows in zip(warm_specs, second) if rows != reference_rows(reference, spec))
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=CAPACITY)
    large_scores = [
        f1(pipeline.ask(large, spec)["rows"], reference_rows(large_reference, spec))
        for spec in make_specs(201, LARGE_QUERIES)
    ]
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4), ">=", 0.95))
    out.append(("tenfold units", large["tally"].units, "<=", LIMITS["large"]))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.open_batch(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.ask(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", LIMITS["peak"]))

    faulty = pipeline.open_batch(bad_lines())
    out.append(("broken batch refused", pipeline.summary(faulty)["rejected"], "==", BAD))

    probe = pipeline.open_batch(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.ask(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("malformed questions taken", leaked, "==", 0))

    one = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same summary text", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))

    try:
        restored = index.deserialize(data)
    except Exception:
        restored = None
    mismatch = 0
    for spec in make_specs(33, 6):
        try:
            if restored is None:
                mismatch += 1
            elif query.run(restored, cache.Memo(4), spec) != reference_rows(reference, spec):
                mismatch += 1
        except Exception:
            mismatch += 1
    out.append(("rebuild mismatch", mismatch, "==", 0))
    return out


def main():
    print("%-24s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = readings()
    except Exception as exc:  # pragma: no cover - a shipped build may raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-24s %14s   %-12s %s" % (name, value, op + " " + str(limit), "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())

