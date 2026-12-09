#!/usr/bin/env -S uv run --no-project --script
# /// script
# requires-python = "==3.14.*"
# dependencies = []
# ///
# Summarizes a `mem-ledger` JSON Lines file: the last snapshot of every map, with regions
# that share a path across maps (e.g. one per shard) summed, sorted by idle bytes.
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from _lib import ScriptError

# Pools whose peak stayed under this share of capacity are reported as oversized.
OVERSIZED_PCT = 50


@dataclass(slots=True)
class Row:
    path: str
    kind: str
    maps: int = 0
    len_bytes: int = 0
    used_bytes: int = 0
    peak_bytes: int = 0
    unused_bytes: int = 0
    alloc_bytes: int = 0
    pad_bytes: int = 0
    overhead_bytes: int = 0
    slot_bytes: int = 0
    capacity: int = 0
    peak_in_use: int = 0
    max_in_use_seen: int = 0
    in_use: int = 0
    acquires: int = 0
    failed_acquires: int = 0
    type_name: str = ""


@dataclass(slots=True)
class Ledger:
    final: dict[str, list[dict[str, object]]] = field(default_factory=dict)
    in_use_max: dict[tuple[str, str], int] = field(default_factory=dict)
    process: list[dict[str, object]] = field(default_factory=list)
    snapshots: int = 0


def _int(rec: dict[str, object], key: str) -> int:
    val = rec.get(key, 0)
    return val if isinstance(val, int) else 0


def _str(rec: dict[str, object], key: str) -> str:
    val = rec.get(key, "")
    return val if isinstance(val, str) else ""


def _load(path: Path) -> Ledger:
    ledger = Ledger()
    last_seq: dict[str, int] = {}
    seqs: set[tuple[str, int]] = set()
    for num, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as err:
            raise ScriptError(f"{path}:{num}: not JSON: {err}") from err

        if not isinstance(rec, dict):
            raise ScriptError(f"{path}:{num}: expected a JSON object")

        if rec.get("rec") == "process":
            ledger.process.append(rec)
            continue

        name = _str(rec, "map")
        seq = _int(rec, "seq")
        seqs.add((name, seq))
        key = (name, _str(rec, "path"))
        ledger.in_use_max[key] = max(ledger.in_use_max.get(key, 0), _int(rec, "in_use"))
        if seq > last_seq.get(name, -1):
            last_seq[name] = seq
            ledger.final[name] = []

        if seq == last_seq[name]:
            ledger.final[name].append(rec)

    ledger.snapshots = len(seqs)
    return ledger


def _aggregate(ledger: Ledger) -> list[Row]:
    rows: dict[tuple[str, str], Row] = {}
    for name, recs in ledger.final.items():
        for rec in recs:
            path = _str(rec, "path")
            kind = _str(rec, "kind")
            row = rows.setdefault((path, kind), Row(path=path, kind=kind))
            row.maps += 1
            row.len_bytes += _int(rec, "len_bytes")
            row.used_bytes += _int(rec, "used_bytes")
            row.peak_bytes += _int(rec, "peak_bytes")
            row.unused_bytes += _int(rec, "unused_bytes")
            row.alloc_bytes += _int(rec, "alloc_bytes")
            row.pad_bytes += _int(rec, "pad_bytes")
            row.overhead_bytes += _int(rec, "overhead_bytes")
            row.slot_bytes = _int(rec, "slot_bytes")
            row.capacity += _int(rec, "capacity")
            row.peak_in_use += _int(rec, "peak_in_use")
            row.max_in_use_seen += ledger.in_use_max.get((name, path), 0)
            row.in_use += _int(rec, "in_use")
            row.acquires += _int(rec, "acquires")
            row.failed_acquires += _int(rec, "failed_acquires")
            row.type_name = _str(rec, "type")

    return sorted(rows.values(), key=lambda r: (-r.unused_bytes, r.path))


def _kib(num: int) -> str:
    return f"{num / 1024:.1f}"


def _pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.0f}%" if whole else "-"


def _print_maps(ledger: Ledger) -> None:
    print("== maps (last snapshot; KiB) ==")
    print(f"{'map':<10}{'capacity':>11}{'committed':>11}{'peak':>11}{'untouched':>11}{'util':>6}")
    total = [0, 0, 0, 0]
    for name in sorted(ledger.final):
        root = next((r for r in ledger.final[name] if _int(r, "id") == 0), None)
        if root is None:
            continue

        vals = [_int(root, k) for k in ("len_bytes", "used_bytes", "peak_bytes", "unused_bytes")]
        total = [a + b for a, b in zip(total, vals, strict=True)]
        cells = "".join(f"{_kib(v):>11}" for v in vals)
        print(f"{name:<10}{cells}{_pct(vals[2], vals[0]):>6}")
        if _int(root, "dropped_regions"):
            print(f"  WARNING: {_int(root, 'dropped_regions')} regions dropped (table full)")

    cells = "".join(f"{_kib(v):>11}" for v in total)
    print(f"{'TOTAL':<10}{cells}{_pct(total[2], total[0]):>6}")


def _print_regions(rows: list[Row]) -> None:
    print("\n== regions summed by path, most idle first (KiB) ==")
    print(f"{'kind':<8}{'maps':>5}{'size':>10}{'peak':>10}{'idle':>10}{'util':>6}  path")
    for row in rows:
        if row.kind == "map":
            continue

        size = row.capacity * row.slot_bytes if row.kind in {"pool", "gauge"} else row.len_bytes
        print(
            f"{row.kind:<8}{row.maps:>5}{_kib(size):>10}{_kib(row.peak_bytes):>10}"
            f"{_kib(row.unused_bytes):>10}{_pct(row.peak_bytes, size):>6}  {row.path}"
        )


def _print_pools(rows: list[Row]) -> None:
    print("\n== pools and gauges (slots summed across maps; gauges report peak and failed only) ==")
    print(
        f"{'slot_B':>8}{'cap':>7}{'peak':>7}{'seen':>7}{'live':>6}{'acquires':>11}"
        f"{'failed':>8}{'ovh_KiB':>9}  path [type]"
    )
    for row in sorted((r for r in rows if r.kind in {"pool", "gauge"}), key=lambda r: r.path):
        print(
            f"{row.slot_bytes:>8}{row.capacity:>7}{row.peak_in_use:>7}{row.max_in_use_seen:>7}"
            f"{row.in_use:>6}{row.acquires:>11}{row.failed_acquires:>8}"
            f"{_kib(row.overhead_bytes):>9}  {row.path} [{row.type_name}]"
        )


def _print_flags(rows: list[Row]) -> None:
    print("\n== flags ==")
    flagged = False
    for row in rows:
        notes: list[str] = []
        if row.kind in {"pool", "gauge"}:
            if row.failed_acquires:
                notes.append(f"{row.failed_acquires} failed acquires (pool exhausted)")

            if row.capacity and row.peak_in_use * 100 < row.capacity * OVERSIZED_PCT:
                notes.append(
                    f"peak {row.peak_in_use}/{row.capacity} slots, "
                    f"{_kib(row.unused_bytes)} KiB never used"
                )

            if row.in_use:
                notes.append(f"{row.in_use} leases still held at the last snapshot")

        elif (
            row.kind in {"arena", "scratch"}
            and row.len_bytes
            and row.peak_bytes * 100 < row.len_bytes * OVERSIZED_PCT
        ):
            notes.append(f"peak {_pct(row.peak_bytes, row.len_bytes)} of {row.kind}")

        for note in notes:
            flagged = True
            print(f"  {row.path}: {note}")

    if not flagged:
        print("  none")


def main() -> int:
    if len(sys.argv) != 2:  # noqa: PLR2004
        raise ScriptError("usage: mem_ledger_report.py LEDGER.jsonl")

    ledger = _load(Path(sys.argv[1]))
    if not ledger.final:
        raise ScriptError("no region records found (was the binary built with mem-ledger?)")

    rows = _aggregate(ledger)
    print(f"snapshots: {ledger.snapshots} across {len(ledger.final)} maps")
    if ledger.process:
        first, last = ledger.process[0], ledger.process[-1]
        print(
            f"process: requests={_int(last, 'requests')} "
            f"minor_faults={_int(last, 'minor_faults')} "
            f"(+{_int(last, 'minor_faults') - _int(first, 'minor_faults')} after first snapshot) "
            f"major_faults={_int(last, 'major_faults')}"
        )

    pad = sum(r.pad_bytes for r in rows)
    overhead = sum(r.overhead_bytes for r in rows)
    print(f"alignment padding: {_kib(pad)} KiB, pool free-stack overhead: {_kib(overhead)} KiB")

    _print_maps(ledger)
    _print_regions(rows)
    _print_pools(rows)
    _print_flags(rows)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ScriptError as err:
        print(f"error: {err}", file=sys.stderr)
        sys.exit(1)
