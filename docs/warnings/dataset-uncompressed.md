# dataset-uncompressed

**A dataset is written uncompressed.** · Category: configuration sense ·
Kind: [held until acknowledged](README.md#four-kinds) -- [acknowledged in
the configuration](README.md#acknowledging-a-finding), naming the dataset
as ZFS does, `<pool>/<dataset>`, as its subject.

## What it says

A dataset's `zfs` block writes `compression: off`
([the allow-list](../schema/README.md#storage-says-how-many-disks-never-which)).

## Why it is held

It weighs nothing for the machine's safety, and is said all the same
(zfs-tuning §10.3): LZ4, which every pool's root has, gives up early on
data that does not compress, so writing a dataset uncompressed saves no
time on such data and costs room on every block that would have
compressed. A line that costs room and buys nothing is likelier a mistake
than a decision.

## What to do

Take the line out, or write `zstd-` and a level where the data is cold and
the disk the bottleneck. Where nothing is to be compressed -- a benchmark
that measures the disks themselves -- acknowledge it with that reason:

```yaml
acknowledge:
  - warning: dataset-uncompressed
    subject: data/bench
    because: the disk benchmark measures raw throughput
```
