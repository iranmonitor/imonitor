#!/usr/bin/env python3
"""Compare the two check_snapshots_between SQL templates with disposable RAM databases."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import platform
import re
import sqlite3
from statistics import median
import subprocess
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
START = 1_700_000_000
ROWS = 1000
REPEATS = 7


def extract(source):
    """Use only the actual snapshots schema, time index and history statement."""
    table = re.search(r"CREATE TABLE IF NOT EXISTS snapshots \([^;]+;", source).group()
    index = re.search(r"CREATE INDEX IF NOT EXISTS idx_snapshots_created_at\s+[^;]+;", source).group()
    method = source.split("pub fn check_snapshots_between(", 1)[1]
    query = re.search(r'let sql = format!\(\s*"([^"]+;)"', method).group(1)
    if not query.startswith("WITH selected AS") or "sql_quote(check_id)" not in method:
        raise ValueError("Review the changed history query before benchmarking")
    return table + "\n" + index, query


def compact(data):
    return json.dumps(data, separators=(",", ":"))


def benchmark(schema, template, count, case):
    ids = [f"tunnel-{i}" for i in range(count)]
    slots = compact(ids) if case in ("slots", "metrics") else None
    details = {"rx_bytes": 123456, "tx_bytes": 654321} if case == "metrics" else {}
    results = [dict(id=name, kind="tunnel", status="up", message="Probe replied",
                    observed_at_unix=START, duration_ms=10, latency_ms=8,
                    ip_version="ipv4", endpoint="192.0.2.1:2400", details=details)
               for name in ids]
    payload = compact(results)
    # Tied timestamps exercise the ID tie-breaker. Use a different observation
    # time for each pair so SQLite cannot reuse a single parsed JSON value.
    def samples():
        for i in range(ROWS):
            stamp = START + i // 2
            values = (stamp, payload.replace(str(START), str(stamp)))
            yield values if case == "v2.1.0" else (*values, slots)

    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("PRAGMA temp_store=MEMORY;\n" + schema)
        extra = case != "v2.1.0"
        db.executemany("INSERT INTO snapshots(created_at_unix,overall_status,system_json,"
                       "results_json,summary_json" + (",result_slots" if extra else "") +
                       ") VALUES (?,'up','{}',?,'{}'" + (",?" if extra else "") + ")", samples())
        db.commit()
        db.execute("PRAGMA query_only=ON")
        params = {"check_id": ids[-1]}
        sql = template.format(":check_id", row_limit=ROWS, where_clause="")
        # Verify all seven returned columns before timing. The metrics case
        # should preserve its two counters, while legacy rows omit details.
        expected = [(i + 1, START + i // 2, "unrestricted", "up", "{}",
                     compact([dict(results[-1], observed_at_unix=START + i // 2)]), "{}")
                    for i in range(ROWS)]
        if db.execute(sql, params).fetchall() != expected:
            raise ValueError(f"{case}: full history or ordering mismatch")
        window = f"WHERE created_at_unix >= {START + 3} AND created_at_unix <= {START + 5}"
        bounded = template.format(":check_id", where_clause=window, row_limit=3)
        if db.execute(bounded, params).fetchall() != expected[9:12]:
            raise ValueError(f"{case}: time range or limit mismatch")
        if db.execute(bounded, {"check_id": "missing"}).fetchall():
            raise ValueError(f"{case}: unrelated rows leaked into history")
        times = []
        for _ in range(REPEATS):
            start = perf_counter_ns()
            rows = db.execute(sql, params).fetchall()
            times.append((perf_counter_ns() - start) / 1e6)
            if rows != expected:
                raise ValueError(f"{case}: inconsistent repeated lookup")
    return median(times), len(payload) + len(slots or "")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="Trusted v2.1.0 src/db.rs file, otherwise use Git tag")
    args = parser.parse_args()
    old = (args.baseline.read_text(encoding="utf-8") if args.baseline else
           subprocess.check_output(["git", "show", "v2.1.0:src/db.rs"], cwd=ROOT, text=True, encoding="utf-8"))
    baseline = extract(old)
    current = extract((ROOT / "src/db.rs").read_text(encoding="utf-8"))
    print(platform.system(), platform.machine(), "Python", platform.python_version(),
          "SQLite", sqlite3.sqlite_version)
    for name, (_, sql) in (("v2.1.0", baseline), ("current", current)):
        print(name, "query SHA-256", hashlib.sha256(sql.encode()).hexdigest())
    print("checks,case,median_ms,change_percent,results_plus_slots_bytes_per_snapshot")
    for count in (2, 50, 200):
        for case in ("v2.1.0", "legacy", "slots", "metrics"):
            source = baseline if case == "v2.1.0" else current
            ms, size = benchmark(*source, count, case)
            if case == "v2.1.0":
                reference = ms
            print(f"{count},{case},{ms:.3f},{100*(ms/reference - 1):+.1f},{size}", flush=True)


if __name__ == "__main__":
    main()
