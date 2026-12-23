# unbuilt-workloads

**The project's workloads and their entries are not run yet.** · Category:
not built yet · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

The project writes `workloads`, `database_clusters`, `key_value_stores`,
`buckets` or `volumes`, and nothing runs them yet. `atomos validate` reads
them, holds them to the rules -- their names, their references, where their
data lives, every choice where it applies -- and prints what follows from
them with the line it follows from
([the workloads](../schema/README.md#a-workload-keeps-its-data-in-entries-of-their-own)),
but no image lays the cluster that runs them. It is raised once, at the
project file's first line of them.

## Why it is held

A line accepted and not acted on is a decision made silently: the project
would say it runs a shop with its database, and nothing would. The cluster
that runs the workloads, the objects it is given and the plane's own state
are roadmap M5.87's second part (workloadcore), with the ingress, the login,
the mail and the objectives in the rows after it.

## What to do

Acknowledge it in the project's file, once: the lines are checked now, and
run from the release that builds the cluster.

```yaml
# atomos.project.yaml
acknowledge:
  - warning: unbuilt-workloads
    digest: <the digest its refusal says>
    because: the wiki's lines are checked now and run once the cluster is built (M5.87)
```
