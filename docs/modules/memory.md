# memory

## Summary

What an image does with its memory, on every image: half of it is swap to
compressed memory, zRAM with zstd (round 14, the system's defaults).

Everything an image writes without a pool lands in memory: `atomos-init` lays
a RAM overlay over the read-only root ([atomos-init](../boot/atomos-init.md)),
and the journal, the runtime vault and every service's state without a pool
are there too. Those are pages zRAM compresses well — configuration, logs,
text — so half the memory is a compressed swap device the kernel moves what is
not used to, and a machine runs on with more written than it has memory for.

systemd's own generator, Debian's `systemd-zram-generator`, makes the device
at every boot from one file, `/etc/systemd/zram-generator.conf`: half the
memory, zstd, and preferred to any other swap. zstd because it compresses text
best of what the kernel offers, at a speed nothing on these machines notices.

## Parameters

None ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a machine whose memory fills with what it wrote and stops is not one this
project builds.

## Prerequisites

[`system-file`](system-file.md) for the generator's file, [`apt`](apt.md) for
its package.

## Declared ports

None.

## Hardening

Nothing runs but the generator at boot and the kernel's own device.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `memory:zram/swap` | L3 | `swapon --show` lists `/dev/zram0`, whole | The kernel swaps to the compressed device. Broken by stopping systemd's own unit for it, `dev-zram0.swap`, and mended by starting it |
| `memory:zram/zstd` | L3 | `/sys/block/zram0/comp_algorithm` brackets `zstd` | The device was made with zstd, as the kernel says — not as the file asks. Not broken: only making the device again changes it, which neither the generator's service nor the kernel's reset did on a running machine, and all that was swapped to it would have to come back first |
| `memory:zram/half` | L3 | `/sys/block/zram0/disksize` is half of `MemTotal`, within a percent either way | The device is half the memory the kernel says the machine has. Not broken, for the same reason |

All three are made about every image, from no field ("from memory (default)").

## Pitfalls

**There is no block to turn it off or size it**, and writing one is an
unknown field:

```yaml refused syntax
name: gw
memory:
  zram: false
```

## Example

Every image, including the smallest:

```yaml
name: gw
```

## See also

- [journal](journal.md) — kept in memory without a pool
- [what every image has](../build/what-every-image-has.md)
