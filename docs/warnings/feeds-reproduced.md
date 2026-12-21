# feeds-reproduced

**The scan took the feeds an earlier report names, and fetched none.** ·
Category: the scan · Kind: [information](README.md#four-kinds) -- said as a
note, never acknowledged: it says what the scan did, and warns of nothing.

## What it says

`atomos scan --feeds <report>` took exactly the feeds the report names, by
their digests, from the cache, and asked no publisher anything. It names the
report and when its feeds were fetched:

```text
note[feeds-reproduced]: the feeds of gw.scan.json, fetched 2026-12-13T21:00:00Z to 2026-12-13T21:00:48Z: the same bills make the same report
```

## Why it is said

The report is a reproduction: the same bills and the same feeds make the same
report, finding for finding, which is what an audit of an earlier answer
asks. It is no assessment of today, and says so where it is read -- in the
JSON's `warnings` as well as on the terminal -- so that nobody takes it for
one. Feeds older than a day raise
[`feeds-out-of-date`](feeds-out-of-date.md) beside it
([decision 0075](../decisions/0075-the-vulnerability-scan.md)).

## What to do

Nothing, where a reproduction was meant. For an assessment of today, scan
without `--feeds`.
