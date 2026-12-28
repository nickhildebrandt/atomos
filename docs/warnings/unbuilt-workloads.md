# unbuilt-workloads

**What runs the project's workloads and their entries is not all there yet.** · Category:
not built yet · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

The project writes `workloads`, `database_clusters`, `key_value_stores`,
`buckets` or `volumes`. `atomos validate` reads them, holds them to the
rules -- their names, their references, where their data lives, every
choice where it applies -- and prints what follows from them with the line
it follows from
([the workloads](../schema/README.md#a-workload-keeps-its-data-in-entries-of-their-own));
the build derives each workload's objects and lays them in the site's
cluster ([workloads](../../manual/src/concepts/workloads.md)). What runs
them is not all built yet, and the finding names each part that is not,
for this project:

- **a cluster**, where no site writes one (`sites.cluster`, decision 0148);
- **the images** on the cluster's machines: nothing is pulled from a
  registry (decision 0148), and the delivery of a workload's image by its
  digest is roadmap M5.35;
- **each workload of a local image** (`local_image`), by its name and
  its image: every build takes the image and keeps it by its digest, and
  nothing deploys it until the lock list pins that digest (Q-709, roadmap
  M5.35);
- **each kind of entry's provider**: a database cluster's is CloudNativePG
  (M5.9), a key-value store's Valkey (M5.101), a bucket's atomos's own
  object storage (M23), a volume's a claim on the storage class decision
  0127 names, from atomos's CSI driver (M19.29). Until then no object of
  an entry is derived, and none is given another way.

It is raised once, at the project file's first line of them; its facts are
the parts it names, so that each part built changes them and asks for the
acknowledgement again.

## Why it is held

A line accepted and not acted on is a decision made silently: the project
would say it runs a shop with its database, and nothing would. The parts
are rows of the roadmap, each said where it is built.

## What to do

Acknowledge it in the project's file: the lines are checked now, and run
from the release that builds what the finding names.

```yaml
# atomos.project.yaml
acknowledge:
  - warning: unbuilt-workloads
    digest: <the digest its refusal says>
    because: the wiki's lines are checked now and run once its images and database are (M5.35, M5.9)
```
