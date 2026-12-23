# local-state

**A workload keeps its state on a local volume and runs once.** · Category:
reliability · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A workload of the project mounts a volume (`workloads.mounts`), and runs
once: a volume is held on one machine's pool, so the workload runs on that
machine and nowhere else, and its copies are one -- a consequence, never
written ([the workloads](../schema/README.md#a-workload-keeps-its-data-in-entries-of-their-own)).
It is raised at the
mount's line, once per workload, about the workload, which the
acknowledgement names as its `subject`.

It is raised only where it is provable (the owner, 2026-12-20, F2): a
single copy with a local volume is down while its machine is, whoever
declares the workload -- the project or a module of atomos. It is raised for
every workload that mounts a volume, as every such workload runs once.
Copies each with a volume of their own, which F2 raises nothing for, cannot
be written yet: a volume with more than one machine waits for replconfig
(roadmap M5.116), and a reviewed module's self-replicating application with
a volume per replica for the runtime-data rule (M5.117); the finding's
cases for them come with them.

## Why it is held

While its machine is down -- maintained, updated, broken -- the workload is
down, and nothing takes its place: there is no second copy, and its data is
on that machine's disks alone. What it holds is as safe as that pool and the
backup; a restore brings it back to the last backup, not to the moment the
machine went.

## What to do

Keep the state in an entry that survives a machine -- a database cluster on
two machines, a bucket -- and give the workload copies; or acknowledge it in
the project's file with the reason:

```yaml
acknowledge:
  - warning: local-state
    subject: search
    digest: <the digest its refusal says>
    because: the search index is rebuilt from the shop's database in minutes; an hour's outage of search is tolerable
```
