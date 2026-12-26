# metrics-series-limit-raised

**A workload may keep more series than the standard.** · Category:
reliability · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A workload writes `metrics.series_limit` above the standard 20,000 series
a scrape keeps
([decision 0278](../decisions/0278-every-workload-observed-by-declaration.md),
section 5). It is raised at `metrics.series_limit`, once per workload,
about the workload, which the acknowledgement names as its `subject`.

## Why it is held

Every series takes room in the plane's stores, its memory and its disks,
for as long as the stores keep it; the room is the plane's, shared by
every workload. A limit keeps one workload's labels -- an identifier per
request, a timestamp in a name -- from filling what all the others need.
A higher limit is a choice about that room, said where it is made.

## What to do

Find what serves so many series -- a label with a value per request or
per user is almost always the cause -- and take it out of the
application's metrics; or acknowledge the limit with why the workload
needs it:

```yaml
acknowledge:
  - warning: metrics-series-limit-raised
    subject: home
    digest: <the digest its refusal says>
    because: a household of 900 sensors, each a series of three families
```
