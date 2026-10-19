# 0051 — What the connection table costs, and how large an image makes it

**Date:** 2026-10-19
**Question:** The image sets the size of the kernel's connection table itself,
to a measured value, and each client's ceiling is a fixed share of it (Q-156,
Q-196). What does one entry cost, what does the kernel choose on its own, and
what should the image choose?
**Answer:** **About 384 bytes an entry: `struct nf_conn` is 248 bytes, 256 in
its cache-aligned slab, and 128 more for its extensions.** The kernel's own
choice depends on the memory — 8,192 connections on a machine of 1 GiB, 65,536
up to 4 GiB, 262,144 above — so a ceiling that is a share of it would be a
different number on every machine. **The image makes it 131,072 everywhere —
48 MiB if every entry is taken, nothing until they are — with as many buckets,
and a client's ceiling is a sixteenth of it, 8,192 at once.**

---

## Input

The kernel this round's images boot, Debian's 6.12 (`6.12.107+deb13-amd64` on
the build machine, the same series). Its type information, which the kernel
publishes to every user at `/sys/kernel/btf/vmlinux`, read with a short reader
of the BTF format; the slab's own figures (`/sys/kernel/slab/nf_conntrack/`,
`/proc/slabinfo`) are root's alone.

A first attempt counted the kernel's unreclaimable slab before and after
100,000 conversations in a network namespace of its own, rootless: it measured
nothing — freed objects are reused, and an unanswered UDP conversation expires
while the next ones are made — and is not the answer.

## What one entry is

| Part | Bytes | Where it is |
| --- | --- | --- |
| `struct nf_conn` | 248 | BTF, `vmlinux` |
| … in its slab, `SLAB_HWCACHE_ALIGN` | 256 | rounded to the cache line |
| The extensions, where any is added — NAT for the way out (8), events (24), after `struct nf_ct_ext`'s header (16) | 128 | `kmalloc`, beside it: the kernel allocates at least `NF_CT_EXT_PREALLOC`, 128, in one go |
| A bucket of the hash table | 8 | one `hlist_nulls_head` a bucket |

About **384 bytes** an entry, and 8 a bucket.

## What the kernel chooses

`nf_conntrack_init_start` makes the table 262,144 buckets on a machine of more
than 4 GiB (the build machine's 62 GiB: 262,144), 65,536 on one of more than
1 GiB, and below that the memory divided by 16,384 and by the size of a bucket
— for 1 GiB, `2^30 / 16384 / 8` = **8,192** — and `nf_conntrack_max` is the same
number. A small gateway thus gets a table one client can fill — a browser opens
a hundred connections loading a page, a download manager or a misbehaving
device thousands — and once it is full the kernel drops every new connection
of everyone. And the number moves with the memory, where a client's ceiling is
to be a fixed share of it, written into the ruleset at build time.

## What the image chooses

| Setting | Value | Why |
| --- | --- | --- |
| `net.netfilter.nf_conntrack_max` | 131,072 | Room for a busy office; 48 MiB if every entry is taken — 5 % of a 1 GiB machine at the very worst — and nothing while it is not |
| `net.netfilter.nf_conntrack_buckets` | 131,072 | As many buckets as entries, the kernel's own ratio: 1 MiB |
| Concurrent forwarded connections a client | 8,192 | A sixteenth: sixteen clients at their ceiling fill the table, and no one client can |
| New forwarded connections a client, a second | 256, 1,024 at once | A page that opens a hundred connections at once loads; a client opening thousands a second is held back |

The two settings are the kernel's only where its module is loaded when they
are applied, so the image loads `nf_conntrack` at boot before `systemd-sysctl`
applies them, rather than when the ruleset first asks for it.
