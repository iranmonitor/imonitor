# Single-monitor history benchmark

In two local runs, the current query reduced median read time for 1,000
snapshots with 200 checks from **131.6–149.8 ms to 31.6–32.2 ms** when
new rows contained the ordered list of check IDs. Older rows without that
list took 131.5–137.1 ms. Expect most of the benefit as new samples accumulate.

## Reproduction

From a checkout with the `v2.1.0` tag, run the following command using
Python 3 with SQLite JSON functions.

```sh
python3 tests/history-benchmark.py
```

For a source archive, supply the previous release's trusted database source.

```sh
python3 tests/history-benchmark.py --baseline ../baseline/src/db.rs
```

The script extracts the snapshots table, timestamp index and
`check_snapshots_between` SQL from each revision's `src/db.rs`. It substitutes
the range and limit and binds the monitor ID as a SQLite parameter. Each case
uses a fresh in-memory database and memory-only temporary storage. The script
never opens an application database.

Each of 1,000 snapshots contains 2, 50 or 200 synthetic tunnel results.
The queried monitor is last in every array. Timestamps repeat in pairs to
exercise ordering by ID. Before timing, the script checks all returned columns,
an inclusive time window with a three-row limit and a missing monitor ID. It
then records the median of seven warm reads including Python row fetching,
checking each result after the timer stops.

## Measurements

Windows AMD64, Python 3.12.14, SQLite 3.53.1. Each cell gives the median
milliseconds from the source-file run followed by the Git-tag run. Both
baseline sources matched Git blob `8c66819fb519d9649d5928ee838b3d2520075540`.
The candidate query template SHA-256 was
`8e96d09d9fb4e270d3534ab04e7cbb97c5e0ee26de2e3d5abfb67b158f4126a5`.

| Checks | v2.1.0 | Current, legacy rows | Current, ID list | Current, ID list and byte counters |
| ---: | ---: | ---: | ---: | ---: |
| 2 | 5.591 / 5.488 | 2.904 / 3.817 | 2.008 / 2.291 | 2.148 / 2.300 |
| 50 | 38.037 / 37.587 | 34.106 / 32.248 | 9.078 / 8.981 | 9.598 / 9.834 |
| 200 | 149.762 / 131.554 | 137.082 / 131.527 | 32.201 / 31.616 | 47.517 / 36.792 |

For the first three cases, the results contain empty diagnostic details. The
legacy case sets `result_slots` to NULL, as on an upgraded row. The ID list
adds 5.8–6.3% to the serialized result payload. Keeping both `rx_bytes` and
`tx_bytes` for every check alongside the list increased that overhead to
23.5–23.9% in this fixture. With 200 checks, those three payload sizes were
39,691, 42,182 and 49,182 bytes per snapshot. Actual SQLite file size also
depends on page layout, indexes and the other snapshot fields.

These measurements isolate the SQL read path. They exclude disk latency,
SQLite CLI startup, database writes, Rust decoding, HTTP and chart rendering.
The synthetic rows use short IDs and constant message lengths. The fixed
case order and normal Windows background activity can affect timing. An
end-to-end dashboard latency improvement requires separate measurement.
