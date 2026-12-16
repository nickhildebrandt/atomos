# 0055 — What PostgreSQL costs a machine, and what its memory buys

**Date:** 2026-10-21
**Question:** A `postgres` block puts Debian's PostgreSQL on the machine
(Q-141, Q-257). What does that cost in the image, at boot and in memory --
and does giving the server more memory for its buffers than PostgreSQL's
default of 128 MB buy enough to make it atomos's?
**Answer:** **Ninety-three megabytes of image, a tenth of a second of boot,
and 112 MB of memory at rest; four times the buffers buy a tenth more
writes and a fifth more reads, for 245 MB.** The image grew by 93.0 MiB, most
of it what the server never runs: LLVM and Z3 for compiling queries, which
`jit = off` never loads, and Perl for Debian's wrapper scripts, which atomos's
unit does not use. The first boot made the data area and started the server
in 0.6 s. With `shared_buffers` at 512 MB instead of 128 MB, on a data set of
300 MB, `pgbench`'s read-and-write load ran 3,816 and 4,114 transactions a
second instead of 3,493 to 3,643, and its read-only load 75,077 and 75,175
instead of 57,555 to 66,280, with 245 MB less memory left. **The default
stays**: a machine that runs apps beside the database is better served by the
memory than by a fifth more of a load it seldom carries.
**Superseded 2026-12-16** (owner, voice): the native PostgreSQL module this
measured is removed; PostgreSQL runs only through CloudNativePG in k3s
([Q-362](../QUESTIONS.md), roadmap M5.9). The numbers stay as what Debian's
PostgreSQL cost a machine.

---

## Input

Two images of one configuration, `bench` and `bare`: a virtual machine with
one network, `lan`, joined by DHCP; SSH on it for root, with the key the
build made it (`keys: generate`, `root-over-ssh` acknowledged); a vault opened
from the hypervisor's credential, which keeps the SSH host key; and a pool,
`data`, of one 8 GiB disk with a subvolume at `/srv`. `bench` adds

```yaml
postgres:
  databases:
    - name: bench
```

and `bare` does not. Built by `atomos build` from the tree of `d7e54fd`;
Debian 13's `postgresql-17` `17.11-0+deb13u1`, `postgresql-common` 278.

## Hardware

QEMU 10 with KVM, one virtual machine of 2 GiB and two processors at a time,
on an AMD Ryzen 7 PRO 8700G with 60 GiB, Linux 6.12.107+deb13-amd64 on the
host. The machine's disk a snapshot (`snapshot=on`), its card on QEMU's user
network, restricted, with SSH forwarded from the host's loopback.

## Method

Each image booted once. On `bench`, once SSH answered: `systemd-analyze`,
`systemd-analyze blame` for the server's unit and the databases' unit,
`MemAvailable` and `Shmem` from `/proc/meminfo`, and the proportional set
size of every process of `postgres` summed from `smaps_rollup`. Then, as the
account `postgres`:

```sh
pgbench -q -i -s 20 bench
pgbench -c 4 -j 2 -T 30 bench        # TPC-B (sort of): reads and writes
pgbench -c 4 -j 2 -T 30 -S bench     # select only
```

once at the default `shared_buffers`; twice more after
`ALTER SYSTEM SET shared_buffers = '512MB'` and a restart of the unit; and
twice more after `ALTER SYSTEM RESET shared_buffers` and a restart. On
`bare`, twenty seconds after SSH answered, `systemd-analyze` and the same two
lines of `/proc/meminfo`; on `bench`, the same five seconds after a restart of
the server.

## Raw numbers

| | `bare` | `bench` |
| --- | ---: | ---: |
| Boot image | 232.9 MB | 330.8 MB |
| Packages | 194 | 219: `postgresql`, `postgresql-17`, `postgresql-client-17`, `postgresql-common`, `postgresql-client-common`, `postgresql-common-dev`, `libpq5`, `libllvm19`, `libz3-4`, `libicu76`, `libxml2`, `libxslt1.1`, `perl`, `libperl5.40`, `perl-modules-5.40`, `libjson-perl`, `libipc-run-perl`, `libio-pty-perl`, `libgdbm-compat4t64`, `locales`, `libc-l10n`, `libgcrypt20`, `libgpg-error0`, `netbase`, `ssl-cert` |
| Userspace boot | 3.477 s | 3.564 s |
| `atomos-postgresql.service` started in, `initdb` with it | — | 603 ms |
| `atomos-postgresql-databases.service` | — | 102 ms |
| `MemAvailable` at rest | 1,565 MB | 1,453 MB |
| `Shmem` (the root filesystem in memory) at rest | 190 MB | 298 MB |
| The server's processes, summed proportional set size, at rest | — | 25.6 MB, 6 processes |

What the 25 packages install, by Debian's `Installed-Size`: 329.4 MiB --
`libllvm19` 123.7, `postgresql-17` 56.2, `libicu76` 36.5, `libperl5.40` 28.6,
`libz3-4` 26.5, `perl-modules-5.40` 19.5, `locales` 15.4,
`postgresql-client-17` 10.3, `libc-l10n` 4.6, and the rest under 2 each.

`pgbench`, scale 20 (2,000,000 rows, 300 MB with its indexes), four clients:

| `shared_buffers` | TPC-B (sort of), transactions a second | latency | select only, transactions a second | latency |
| --- | ---: | ---: | ---: | ---: |
| 128 MB, first | 3,643 | 1.098 ms | 66,280 | 0.060 ms |
| 512 MB, first | 3,816 | 1.048 ms | 75,077 | 0.053 ms |
| 512 MB, second | 4,114 | 0.972 ms | 75,175 | 0.053 ms |
| 128 MB, again | 3,493 | 1.145 ms | 57,555 | 0.069 ms |
| 128 MB, again | 3,558 | 1.124 ms | 58,750 | 0.068 ms |

`MemAvailable` after the runs: 1,329 MB at 128 MB, 1,085 MB at 512 MB. The
initialisation took 1.5 s. `initdb` chose `max_connections` 100 and
`shared_buffers` 128 MB itself, and said data page checksums are off: the
pool's file system, btrfs, checksums every block it keeps.

## What it decides

- **The default `shared_buffers` stays**, as the module
  writes no setting of its own: 245 MB of a 2 GiB machine buy a tenth more of
  a write load and a fifth more of a read load that fits in them -- worth it
  on a machine that is a database server, not on one that runs a database
  beside its apps, which is atomos's case. A field for it, should a machine
  need one, is the operator's to ask for.
- **The image's cost is mostly what never runs**: `libllvm19` and `libz3-4`,
  150 MiB installed, for compiling queries the server is told not to
  compile, and Perl, 49 MiB, for Debian's `pg_ctlcluster` and its kin, which
  atomos's unit does not run. They come with Debian's packages
  ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)); whether
  atomos may take them out of the image again is Q-258.
- **The first boot costs nothing a person waits for**: `initdb` and the
  server's start together in 0.6 s, the declarations in 0.1 s.
- **No log file is written**: the server's every line is in the journal;
  `/var/log/postgresql` is an empty directory Debian's tmpfiles entry makes.

## What is not measured here

A data set larger than the machine's memory, where the pool's disk decides;
many clients at once, where `max_connections` and the machine's memory meet;
and a machine with a gibibyte, where 93 MB of image and 25 MB of server are a
larger part -- the long run of W12.
