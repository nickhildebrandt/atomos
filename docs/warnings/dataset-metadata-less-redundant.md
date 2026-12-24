# dataset-metadata-less-redundant

**A dataset keeps only some of its metadata twice.** · Category:
reliability · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the dataset as ZFS does, `<pool>/<dataset>`, as its subject.

## What it says

A dataset's `zfs` block writes `redundant_metadata: most` or `some`
([the allow-list](../schema/README.md#storage-says-how-many-disks-never-which)): ZFS keeps an extra copy of
part of its metadata, not of all of it, beyond what the pool's own
redundancy keeps.

## Why it is held

A block of metadata kept once and found bad loses every block of data it
describes: with `most`, the indirect blocks of a file lose that part of the
file. OpenZFS gains a few per cent of write operations by it (zfs-tuning
§5.1), which atomos does not take on a machine nobody watches;
`redundant_metadata: none` is refused outright.

## What to do

Take the line out, for ZFS's `all`. Where the writes it saves matter more
than the data under one bad block -- a scratch dataset that holds nothing
kept -- acknowledge it with that reason:

```yaml
acknowledge:
  - warning: dataset-metadata-less-redundant
    subject: data/scratch
    because: build output, made again from the sources at any time
```
