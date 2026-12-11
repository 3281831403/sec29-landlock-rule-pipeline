"""Public checks for the ruleset report.

The ruleset is generated deterministically, so a failure is reproducible.  These
checks pin what a batch says about itself, what a row looks like, how the floor
trims a row list, and that a broken line never reaches the table.
"""

from __future__ import annotations

import json
import random
import re

from llrule import RIGHTS, pipeline

CORPUS = 260
BAD = 13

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

ROW_FIELDS = ("path", "rights", "rules")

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


def _mask(rng):
    return "".join(sorted(rng.sample(list(RIGHTS), rng.randint(1, 5))))


def make_lines(seed, n):
    rng = random.Random(seed)
    out = []
    for seat in range(n):
        layer = SUBJECTS[seat] if seat < len(SUBJECTS) else rng.choice(SUBJECTS)
        out.append(
            "%s|%s|%s|%d"
            % (layer, PATHS[rng.randrange(len(PATHS))], _mask(rng), seat + 1)
        )
    return out


def bad_lines():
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


def parse_reference(lines):
    pending = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 4:
            continue
        layer, path, access, stamp_text = parts
        if not LAYER_RE.match(layer) or not PATH_RE.match(path):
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


def spec_at(layer, floor, take):
    return {"layer": layer, "min_rights": floor, "take": take}


def test_batch_counts_taken_and_refused_lines():
    lines = make_lines(11, 48) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 48
    assert report["rejected"] == BAD
    assert report["records"] == 48
    assert sum(report["reject_reasons"].values()) == BAD


def test_row_shape_and_ranking():
    lines = make_lines(12, CORPUS)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(SUBJECTS[0], 2, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    rows = answer["rows"]
    assert isinstance(rows, list)
    assert rows
    assert len(rows) <= 5
    for row in rows:
        assert set(row) == set(ROW_FIELDS)
        assert isinstance(row["rights"], int) and not isinstance(row["rights"], bool)
        assert isinstance(row["rules"], int)
        assert row["rights"] >= 2
        assert row["rules"] >= 1
    assert [tuple(row[k] for k in ROW_FIELDS) for row in rows] == [
        tuple(row[k] for k in ROW_FIELDS) for row in reference_rows(reference, spec)
    ]
    order = [rank(row) for row in rows]
    assert order == sorted(order)


def test_floor_narrows_the_row_list():
    lines = make_lines(13, 220)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    for floor in FLOORS:
        spec = spec_at(SUBJECTS[1], floor, 3)
        got = pipeline.ask(state, spec)["rows"]
        assert got == reference_rows(reference, spec), floor
        assert all(row["rights"] >= floor for row in got), floor


def test_refused_lines_stay_out_of_the_table():
    good = make_lines(14, 32)
    lines = good[:16] + bad_lines() + good[16:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 32
    assert report["rejected"] == BAD
    assert report["records"] == 32
    assert len(state["index"]["records"]) == 32


def test_summary_columns():
    lines = make_lines(15, 64)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 64
    assert isinstance(report["top_layers"], list)
    assert len(report["top_layers"]) <= 3
    assert json.loads(pipeline.text(state)) == report
