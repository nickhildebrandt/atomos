# memory

## Summary

What an image does with its memory, on every image: half of it is swap to
compressed memory, zRAM with zstd (round 14, the system's defaults), and what
a login may hold is bounded (Q-229).

Everything an image writes without a pool lands in memory: `atomos-init` lays
a RAM overlay over the read-only root ([atomos-init](../boot/atomos-init.md)),
and the journal, the runtime vault, `/tmp` and every login's files are there
too. Those are pages zRAM compresses well — configuration, logs, text — so
half the memory is a compressed swap device the kernel moves what is not used
to, and a machine runs on with more written than it has memory for.

systemd's own generator, Debian's `systemd-zram-generator`, makes the device
at every boot from one file, `/etc/systemd/zram-generator.conf`: half the
memory, zstd, and preferred to any other swap. zstd because it compresses text
best of what the kernel offers, at a speed nothing on these machines notices.

**A login holds a fifth of the memory at most, and all of them a quarter**
([measurement 0052](../measurements/0052-what-a-login-can-take.md)). Before
this, an account without a single right took a machine of 1 GiB down by
writing what does not compress to `/tmp` and `/dev/shm` — each within the half
of the memory Debian bounds it to — and the kernel, out of memory, killed
NetworkManager, the clock and the console, while the files that caused it
stayed. Now:

| What | How | Bound |
| --- | --- | --- |
| Each login is a session logind knows, in a cgroup of its own under `user.slice` | Debian's `libpam-systemd` | — |
| Each login | A drop-in, `session-.scope.d/20-atomos-login.conf`, over the scope logind makes each session | A fifth of the memory, `MemoryMax=20%`; none of it in swap |
| Every login together | A drop-in, `user.slice.d/20-atomos-logins.conf` | A quarter of the memory, `MemoryMax=25%`; none of it in swap, `MemorySwapMax=0` |
| Each login's `/tmp`, `/var/tmp` and `/dev/shm` | `pam_namespace`: a tmpfs of its own on each, in the login's own namespace, gone with it | A tenth of the memory each; nothing run from it |

What fills one of its directories is told the disk is full, and nobody else
is. What fills all three meets its fifth, and the kernel kills that login's
processes — the ones in its own scope, not even its account's user manager;
its directories go with its namespace, so the next login has them empty. A
login's bound is less than all of theirs together because the kernel picks
what to kill among the processes under the bound that was met, by their size:
a file in memory is no process's, and under a bound the logins shared, the
biggest might be another login's. **The writable layer holds half of the memory**, which `atomos-init` lays
under the root with the size the kernel's command line gives it
(`atomos.upper_size=50%`): filled by root with what does not compress, it left
a machine of 1 GiB a hundred megabytes and every service running, where the
80 % it was before left none, and the kernel killed NetworkManager and the
clock. **zRAM is no way round it**: a
page swapped there is memory too — no smaller when it does not compress — and
the kernel counts none of it as the slice's, so a login has none. **Root is
not bounded by its directories**: the one account that cleans up after the
rest sees the machine's own.

The profile that puts `pam_namespace` into every login's session,
`/usr/share/pam-configs/atomos-logins`, is read by `pam-auth-update`, which
`libpam-systemd`'s own script runs as the package is installed — so the
module writes it first, and the [kiosk](kiosk.md), whose session needs the
same package, runs after this module. Writing Debian's
`/etc/pam.d/common-session` itself would be a second writer of a file
`pam-auth-update` owns.

## Parameters

None ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a machine whose memory fills with what it wrote and stops is not one this
project builds, and one a login can take down is not either.

## Prerequisites

[`system-file`](system-file.md) for the generator's file, the profile and
`pam_namespace`'s file; [`systemd-unit`](systemd-unit.md) for the slice's
bounds; [`apt`](apt.md) for the two packages.

## Declared ports

None.

## Hardening

Nothing runs but the generator at boot and the kernel's own device. The
logins' bounds are hardening in themselves: a login is the one thing on these
machines that runs what somebody types.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `memory:zram/swap` | L3 | `swapon --show` lists `/dev/zram0`, whole | The kernel swaps to the compressed device. Broken by stopping systemd's own unit for it, `dev-zram0.swap`, and mended by starting it on a device made new: stopping the unit resets the device except where something still has it open, and the generator does not make again a device that is made -- a start right after a stop failed 39 times in 50. The mend resets it until it is, waits for udev and starts the unit, the start limit forgotten as `atomos-testd` forgets it before every mend: 0 in 50 |
| `memory:zram/zstd` | L3 | `/sys/block/zram0/comp_algorithm` brackets `zstd` | The device was made with zstd, as the kernel says — not as the file asks. Not broken: only making the device again changes it, which neither the generator's service nor the kernel's reset did on a running machine, and all that was swapped to it would have to come back first |
| `memory:zram/half` | L3 | `/sys/block/zram0/disksize` is half of `MemTotal`, within a percent either way | The device is half the memory the kernel says the machine has. Not broken, for the same reason |
| `memory:upper` | L3 | The root is an overlay whose size, as the kernel answers for it, is 49 or 50 percent of `MemTotal` | The writable layer is bounded at half the memory, below what the machine needs to run. Not broken: `atomos-init` mounted its file system before the root it lies under, and no path on the running machine reaches it |
| `memory:logins/session` | L3 | Inside a login `su` opens for `nobody`, through Debian's own session: `/proc/self/cgroup` is a session's scope under `user.slice` | Each login is a cgroup of its own, which the kernel counts it in. Broken by moving `pam_systemd.so` aside — PAM's `optional` goes on without it — and mended by moving it back |
| `memory:logins/tmp`, `…/var_tmp`, `…/dev_shm` | L3 | Inside such a login: the directory is a tmpfs of nine or ten percent of `MemTotal` — the machine's own `/tmp` and `/dev/shm` are tmpfs too, of half of it | Each login has its own, bounded. Broken by taking the directory's line out of `/etc/security/namespace.conf`, mended by putting it back |
| `memory:logins/each` | L3 | Inside such a login: its own scope's `memory.max` is 19 or 20 percent of `MemTotal`, and its `memory.swap.max` is `0` | Each login holds a fifth. Broken by taking the scope's drop-in away and reloading systemd — the next login's scope is made without it — and mended by putting it back |
| `memory:logins/bounded` | L3 | Inside such a login: `user.slice`'s `memory.max` is 24 or 25 percent of `MemTotal` | Every login together holds a quarter of the memory. Broken by `systemctl set-property --runtime user.slice MemoryMax=infinity`, mended with `25%` |
| `memory:logins/no_swap` | L3 | Inside such a login: `user.slice`'s `memory.swap.max` is `0` | None of it in swap. Broken and mended the same way, with `MemorySwapMax` |

All of them are made about every image, from no field ("from memory (default)").

`a_login_that_fills_memory_takes_itself_down_and_nothing_else` drives a login
past every bound on a machine of 1 GiB, over SSH: fifty megabytes in `/tmp`
are kept; two hundred are refused at a tenth, `No space left on device`; all
three directories filled together are killed at a fifth, and every kill the
kernel reports is inside a login's own scope; the next login finds its three
directories empty, and every claim of the machine holds again.
`systemd_reads_a_slice_s_bounds_as_a_share_of_this_machine_s_memory` is the
oracle for the slice's drop-in: systemd, in test mode, reads it as a quarter of
the memory of the machine it runs on and no swap.

## Pitfalls

- **A login's home is not one of its directories.** It is on the overlay,
  counted against its login while it is there and against `user.slice` after,
  and kept until the next boot: a login that fills its home holds the other
  logins to what is left of the quarter. The services are untouched.
- **A login's `/tmp` is its own**, so two logins of the same account do not
  see each other's, and what a login left there is gone when it ends.

**There is no block to turn it off or size it**, and writing one is an
unknown field:

```yaml refused syntax
# gw01.atomos.yaml
memory:
  zram: false
```

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [journal](journal.md) — kept in memory without a pool
- [measurement 0052](../measurements/0052-what-a-login-can-take.md) — a login
  that took a machine down, and the bounds that hold it
- [what every image has](../build/what-every-image-has.md)
