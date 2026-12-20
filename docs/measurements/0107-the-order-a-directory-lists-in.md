# 0107 — The order a directory lists in

**Date:** 2026-12-20
**Question:** QA's release lane on atomos-build4 found
`publish::store`'s prune test failing with its temporary directory on XFS
and passing on tmpfs (M0.62). Does the order in which `readdir(3)` lists a
directory's entries -- which POSIX leaves unspecified -- differ between the
file systems atomos's build machines and tests run on, so that anything
decided from a listing, or left by a removal that stops part of the way,
differs with it?
**Answer:** **Yes.** Of four file systems on Linux 6.12, two list a fresh
directory's entries in the order they were made, one in the reverse of it,
and one in neither: ext4 with `dir_index` in the order of its hash. A
decision taken from a listing in the order it comes, or a removal in that
order that stops part of the way, is therefore another on each -- which is
what failed: on XFS the prune removed the version's `record.json` before it
stopped, on tmpfs it stopped before reaching it. This is why rule 41
(CONTRIBUTING.md §5d) makes every decision from a listing a function of the
entries in every order, and takes a directory away whole.

---

## Input and hardware

- This host: Linux 6.12.121+deb13-amd64, `/tmp` a tmpfs (31 GiB), `/home`
  Btrfs.
- The Azure build VM `atomos-build` (Standard D64alds v7, 64 vCPUs, Debian
  13, Linux 6.12.122+deb13-cloud-amd64), `/srv/work` XFS on local NVMe; an
  ext4 file system made for the measurement by Debian's `mkfs.ext4` with
  its defaults (features `has_journal ext_attr resize_inode dir_index
  orphan_file filetype extent 64bit flex_bg metadata_csum_seed sparse_super
  large_file huge_file dir_nlink extra_isize metadata_csum`), on a 256 MiB
  file mounted by a loop device.

## Method

A new directory on each file system, `n` empty files made in it one after
the other -- `e0000`, `e0001`, ... -- and listed back by Python's
`os.listdir`, which returns getdents(2)'s order unchanged; the listing
compared with the order made, for `n` = 8 and 1000. The script, run with
the directories as its arguments (`python3 -I order.py <dir>...`):

```python
import os, sys, tempfile, platform
def order(base, count):
    d = tempfile.mkdtemp(dir=base)
    made = [f"e{i:04d}" for i in range(count)]
    for name in made:
        open(os.path.join(d, name), "w").close()
    listed = [n for n in os.listdir(d)]
    for name in made:
        os.unlink(os.path.join(d, name))
    os.rmdir(d)
    if listed == made: return "made order"
    if listed == made[::-1]: return "reverse of made order"
    return "neither (first five listed: %s)" % ",".join(listed[:5])
for base in sys.argv[1:]:
    fs = os.popen(f"stat -f -c %T {base}").read().strip()
    print(f"{platform.release()} {base} ({fs}):",
          "; ".join(f"{c} entries: {order(base, c)}" for c in (8, 1000)))
```

## Results

| File system | Where | 8 entries | 1000 entries |
|---|---|---|---|
| tmpfs | this host, `/tmp` | reverse of made order | reverse of made order |
| Btrfs | this host, `/home` | made order | made order |
| XFS | atomos-build, `/srv/work` | made order | made order |
| ext4 (`dir_index`) | atomos-build, loop | neither: `e0001,e0006,e0004,e0000,e0003,...` | neither: `e0923,e0926,e0061,e0519,e0522,...` |

The raw lines:

```
6.12.121+deb13-amd64 /tmp (tmpfs): 8 entries: reverse of made order; 1000 entries: reverse of made order
6.12.121+deb13-amd64 <worktree>/target (btrfs): 8 entries: made order; 1000 entries: made order
6.12.122+deb13-cloud-amd64 /srv/work (xfs): 8 entries: made order; 1000 entries: made order
6.12.122+deb13-cloud-amd64 /srv/work/prune-measure.WuN3/m (ext2/ext3): 8 entries: neither (first five listed: e0001,e0006,e0004,e0000,e0003); 1000 entries: neither (first five listed: e0923,e0926,e0061,e0519,e0522)
```

(`stat -f` names ext4 `ext2/ext3`: the three share a magic number.)

## Conclusion

- The order is the file system's, and differs: a test that passes on one
  can fail on another, and a test that makes its files in a chosen order
  proves nothing on a file system that lists by hash. What is decided from
  a listing is therefore held by property tests that hand the decision its
  entries in every order, never by the order a file system happens to give
  (rule 41).
- These are fresh directories, made and listed once. Entries removed and
  made again, a directory grown into another on-disk form, or another
  kernel may list otherwise again; nothing here is a promise of any file
  system's, and atomos relies on none.
- `remove_dir_all` removes in this order and stops at the first entry it
  cannot remove; which entries it removed first is the file system's. A
  directory known by a file in it is therefore taken away whole
  (`atomos_removal::taken_away`).
