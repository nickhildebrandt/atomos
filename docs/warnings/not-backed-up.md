# not-backed-up

**An entry that keeps data is written out of the backup.** · Category:
reliability · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A key-value store that does not evict, a bucket or a volume writes
`backed_up: false`. What keeps data is backed up as the standard, and
`backed_up: true` is never written (rules.md, D6); `false` departs from it.
It is raised at that line, about the entry, which the acknowledgement names
as its `subject`. A store that evicts keeps nothing, is never backed up, and
raises nothing.

## Why it is held

What the entry holds is gone with its disks: a lost pool, a mistake, a
restore of its workload brings it back empty. That is right only for content
its workload fetches or rebuilds -- a cache on disk, an index, a mirror -- and
the reason says so.

## What to do

Take `backed_up: false` out, or acknowledge it in the project's file with
the reason:

```yaml
acknowledge:
  - warning: not-backed-up
    subject: search-index
    digest: <the digest its refusal says>
    because: the index is rebuilt from the shop's database whenever it is missing
```
