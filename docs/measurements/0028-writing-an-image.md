# 0028 — Writing an image: against `dd`, into a file and onto a disk

**Date:** 2026-10-10 · **Question:** Q-111's condition — `atomos write-image`
at least as fast as `dd`, and as fast as it can be made.

*(2026-12-20: `atomos write-image` is removed; `atomos installer write`
writes a device the same way, past the page cache and its holes zeroed by
the device, and writes a medium into a file by laying it out there rather
than copying an image --
[decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md).
The measurement stands as taken.)*

## What is written

A `raw` image is mostly holes: the runner example's is 6.1 GiB of which 210 MiB
hold anything (its pool's partition is laid out and empty). So the question
splits in two: how fast the data reaches its destination, and what happens to
the holes.

- **Into a file**, the holes stay holes. The data runs are copied by the kernel
  (`copy_file_range`), which on a filesystem that shares extents copies nothing
  at all; the file is then cut to the image's size.
- **Onto a device**, which holds whatever was on it before, every hole has to
  become zeroes. The device is told to zero each range itself
  (`FALLOC_FL_ZERO_RANGE`, the kernel's `BLKZEROOUT`): a disk that knows the
  command does it without the zeroes crossing the bus, and for one that does
  not the kernel writes them, still without this program's buffer. The data
  goes **past the page cache** (`O_DIRECT`, from a buffer aligned as the kernel
  says for the device -- `statx`'s `STATX_DIOALIGN`; to 4 KiB when this was
  measured),
  so that the progress shown is what reached the device and the flush at the
  end is not a long silence; a tail that is no multiple of the device's block
  goes through the cache, and the flush covers it.

`dd` has no way to say "zero this range": `conv=sparse` skips writing zeroes,
which on a device leaves the old contents where the image has holes, and
without it every zero is read from the image and written.

## Into a file

Release build, the runner's raw image (6.1 GiB apparent, 210 MiB data), three
runs each, the destination removed in between, every copy compared equal to
the image afterwards:

| Command | btrfs on NVMe | tmpfs |
| --- | --- | --- |
| `atomos write-image --yes runner.img copy.img` | 9–10 ms | 86–94 ms |
| `dd if=runner.img of=copy.img bs=4M conv=sparse,fsync` | 792–866 ms | 382–386 ms |
| `cp --sparse=always runner.img copy.img && sync copy.img` | 9 ms | 90–110 ms |

`dd` reads 6.1 GiB of zeroes to find the holes; `atomos` asks the file where
its data is, and hands the data runs to the kernel. On btrfs the kernel shares
the extents instead of copying them, so `atomos` and `cp` both finish in the
time it takes to say so; on tmpfs, where 210 MiB are really copied, they are
as fast as each other too. `atomos` flushes the copy before it says it is
done, as `cp` followed by `sync` does.

The summary leaves the rate out for a file: the image's size over that time is
a speed nothing moved at. Onto a device, where every byte goes out, it is
said, over a write of a second or more.

## Onto a disk

**Not measured here: writing to a block device needs root, and the machine
this was built on gives this session none.** The command to compare, on a stick
or on a loop device over a file on the same disk:

```sh
# a loop device over a file, so that nothing real is overwritten
truncate -s 8G /var/tmp/disk.img
dev=$(sudo losetup --find --show /var/tmp/disk.img)
time sudo dd if=runner.img of=$dev bs=4M oflag=direct conv=fsync status=none
time sudo atomos write-image --yes runner.img $dev
sudo losetup -d $dev
```

The QEMU test
`atomos_write_image_puts_every_byte_onto_a_device_holes_as_zeroes_and_nothing_past_it`,
in `crates/atomos-testkit/tests/qemu.rs`, proves every byte lands, holes as
zeroes, and nothing past the image is touched: the shipped `atomos` writes onto
a virtio disk of a guest that is root, and the `effect` stage runs it -- no
`sudo` anywhere.
