# 0097 — Unbound and Kea: what a router's names and addresses cost

**Date:** 2026-12-14
**Question:** Unbound and Kea take dnsmasq's place on a router (M5.4,
decision 0047). What do the two cost in memory where dnsmasq cost 4.4 MB,
does Unbound's own cache keep a network's names as dnsmasq's 10,000 did, and
how long does Kea's program take to name a lease?
**Answer:** **Unbound takes 17.5 MB at rest and 18.7 MB after 2,000 names;
Kea 23.2 MB at rest: about 36 MB more than dnsmasq, on a machine that has
gigabytes.** Unbound's default caches kept every one of 2,000 names: the
second round forwarded none. Kea's program names a lease in 77 to 108 ms --
two shells, `awk` and `unbound-control` twice -- after the lease is handed
out, which it does not hold up (`sync: false`).
**Superseded in part:** the third number is of Kea's `run_script` hook,
which [decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)
replaced before it was committed: Kea runs no program now, and the reader
that names its leases from the lease file is not timed here. The memory and
the cache stand.

---

## Input

Unbound 1.26.3 and Kea 2.6.3 as Debian 13 ships them, extracted from their
packages and laid over `/usr` and `/etc` in a user and mount namespace, as if
installed; the files a build writes for the neighbouring router of the
modules' tests (a network with a pool and a subdomain, a project machine at
an address of its own, one on DHCP), mounted where they are read. Unbound
runs as root of the namespace (`username: ""`), validation left out and
`world.test` forwarded to dnsmasq on `127.0.0.2`, which stands for the world:
every name under it at `151.101.65.69`, with a time to live of five minutes.
Kea serves a dummy interface with the network's address.

## Hardware

An AMD Ryzen 7 PRO 8700G with 60 GB of memory, the workstation's other work
running beside it.

## Method

`measure.sh`, in a user, mount, network and process namespace of its own:
Unbound started and asked until its control socket answers, a second's rest,
its `VmRSS`; `dig -f` asking 2,000 distinct names of it from the network's
address, twice in a row, Unbound's `total.num.queries` and
`total.num.cachemiss` after each round (`unbound-control stats_noreset`), its
`VmRSS`; Kea started, two seconds' rest, its `VmRSS`; Kea's program run a
hundred times as the hook runs it (`leases4_committed`, a lease of
`host<n>.lan.office.example.com` at `192.168.10.<100+n>` each), timed whole,
and the last name asked. Three runs.

## Raw numbers

```
run 1: unbound at rest 17540 kB; round 1 2000 queries, 2000 missed, 0.73 s;
       round 2 4000 queries, 2000 missed, 0.64 s; unbound after 18700 kB;
       kea at rest 23344 kB; 100 leases named in 10.80 s;
       host99 -> 192.168.10.199; lease file 201 lines; unbound 18808 kB
run 2: 17504 kB; 2000/2000, 0.66 s; 4000/2000, 0.61 s; 18664 kB;
       23000 kB; 9.47 s; 192.168.10.199; 201 lines; 18772 kB
run 3: 17472 kB; 2000/2000, 0.84 s; 4000/2000, 0.61 s; 18632 kB;
       23164 kB; 7.68 s; 192.168.10.199; 201 lines; 18740 kB
```

A first run gave the world's answers dnsmasq's default time to live, none:
Unbound kept nothing, rightly, and the second round missed all 2,000 too.

## What the numbers say

**Memory is the price, and a small one.** dnsmasq did both jobs in 4.4 MB;
the two do them in about 41 MB. A router of atomos's runs ZFS's cache and
k3s beside them, in gigabytes.

**The cache needs no cut.** Unbound's 4 MiB of messages and 4 MiB of records
held all 2,000 names; dnsmasq needed `cache-size=10000` for that.

**A lease's name costs a tenth of a second, off the server's path.** The
hook runs the program and does not wait for it; a hundred clients asking at
once are named within ten seconds, and the file Unbound reads at its start
holds a line per name and one per reverse.

## Conclusion

- Unbound's caches as they are: `cache-size` has no counterpart to cut.
- The program as built: its cost is the shell's, and no client waits for it.
- Memory: noted on the [`unbound`](../modules/unbound.md) and
  [`kea`](../modules/kea.md) pages; no limit is set beyond the unit's.
