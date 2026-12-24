# 0334 -- XFS counts a file's blocks twice while it allocates them

**Date:** 2026-12-24
**Question:** atomos-cache's property
`a_collection_keeps_what_is_reached_and_under_a_cap_the_most_lately_used`
failed once in claimtyped's stage 2 of 2026-12-23: the collection said it
freed 49,152 bytes where the test had weighed the same entries at 45,056,
one block of 4,096 apart. Its seed passed 30 runs of 30. Does the number of
blocks a file system reports for a file (`st_blocks`) change between two
readings of a file nobody writes, and by how much?
**Answer:** **Yes, on XFS, for an instant.** While XFS turns a fresh file's
delayed allocation into blocks -- at an `fsync(2)`, or whenever writeback
reaches the file -- a `stat(2)` can read the file at its delayed blocks and
its allocated ones together: a file of one 4 KiB block read as two. Of
20,000 files of 1 to 2,000 bytes, each synced while four processes read it,
807 to 1,560 were read at 16 blocks of 512 bytes, 982 to 1,874 times in
all, in three runs; never before the sync nor after it, and never on tmpfs.
`xfs_vn_getattr` reports `i_nblocks + i_delayed_blks` without the inode's
lock, and the allocation adds to the one before it takes from the other.
That is the red's block: a collection that read an entry's blocks twice --
when it listed the cache and again when it took the entry -- could judge a
cap by one reading and say it freed the other. Since roadmap M15.113 a
collection reads each file's blocks once and carries the reading, and the
tests weigh a laid file once it is synced.

---

## Input and hardware

- The Azure build VM atomos-build8 (64 vCPUs, Debian 13, Linux
  6.12.122+deb13-cloud-amd64), `/srv/work` XFS on four local NVMe disks in
  RAID 0, at a load of 40 to 55 from other lanes' gates; `/tmp` a tmpfs for
  comparison.

## Method

A new directory on the file system; 20,000 files written one after the
other, each of `1 + (i * 7919) % 2000` bytes, so of one 4 KiB block. The
writer reads each file's `st_blocks` once it is written, makes it the file
the readers look at, syncs it, and reads it again. Four processes read the
current file's `st_blocks` in a loop and count every reading other than 8
(512-byte units: one block). Run with the directory, the number of files
and of readers (`python3 -I blocks.py <directory> 20000 4`):

```python
import multiprocessing as mp, os, platform, sys, tempfile

def reader(directory, current, stop, seen):
    reads = 0
    while not stop.value:
        index = current.value
        if index < 0:
            continue
        try:
            blocks = os.stat(os.path.join(directory, f"{index:06d}")).st_blocks
        except FileNotFoundError:
            continue
        reads += 1
        if blocks != 8:
            seen.put((index, blocks))
    seen.put(("reads", reads))

def main(base, count, readers):
    directory = tempfile.mkdtemp(dir=base)
    current, stop = mp.Value("q", -1), mp.Value("b", 0)
    seen = mp.Queue()
    workers = [mp.Process(target=reader, args=(directory, current, stop, seen)) for _ in range(readers)]
    for worker in workers:
        worker.start()
    writer_odd = 0
    for index in range(count):
        path = os.path.join(directory, f"{index:06d}")
        with open(path, "wb") as file:
            file.write(b"\x07" * (1 + (index * 7919) % 2000))
        writer_odd += os.stat(path).st_blocks != 8
        current.value = index
        fd = os.open(path, os.O_RDONLY)
        os.fsync(fd)
        os.close(fd)
        writer_odd += os.stat(path).st_blocks != 8
    stop.value = 1
    files, values, readings, reads, ended = set(), {}, 0, 0, 0
    while ended < readers:
        item = seen.get()
        if item[0] == "reads":
            reads += item[1]
            ended += 1
            continue
        files.add(item[0])
        values[item[1]] = values.get(item[1], 0) + 1
        readings += 1
    for worker in workers:
        worker.join()
    for index in range(count):
        os.unlink(os.path.join(directory, f"{index:06d}"))
    os.rmdir(directory)
    fs = os.popen(f"stat -f -c %T {base}").read().strip()
    print(f"{platform.release()} {base} ({fs}): {count} files of 1 to 2000 bytes, {readers} readers, {reads} reads;"
          f" readings other than 8 blocks: {readings} of {len(files)} files, by value {dict(sorted(values.items()))};"
          f" the writer's own readings before and after fsync other than 8: {writer_odd}")

if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]))
```

## Results

| Run | File system | Reads | Readings other than 8 blocks | Files read so | Values | The writer's readings other than 8 |
|---|---|---|---|---|---|---|
| 1 | XFS | 7,835,428 | 1,225 | 997 | 16 | 0 |
| 2 | XFS | 5,990,291 | 982 | 807 | 16 | 0 |
| 3 | XFS | 5,823,942 | 1,874 | 1,560 | 16 | 0 |
| 4 | tmpfs | 553,949 | 0 | 0 | -- | 0 |

An earlier probe of the same design, written in Rust with four threads,
read 2,080 of 20,000 files at 16 blocks on the same VM (2026-12-24, 00:40);
a quiet probe that read 3,000 such files 6,514 times over 40 s, through
their writeback, without a sync of its own, saw none.

The property itself, on atomos-build8, 1,000 runs at a time with a second
process syncing each case's files as they appeared: the property as it was
on `d338ac3132` failed 3 of 1,000, each a block freed more than weighed at
`tests/properties.rs:206`, as in the red. The results of the changed tree
are in roadmap M15.113.

## What it means

- A size read from `st_blocks` is a moment's reading on XFS, never a
  property of a file that two readings agree on. Code that compares or adds
  up sizes reads each file once and carries the reading.
- A test that weighs a file to compare with what the code under test weighs
  syncs the file first: after the sync XFS has no delayed blocks left for
  it, and every reading agrees.
