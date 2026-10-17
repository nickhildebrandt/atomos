# 0039 — dnsmasq: the cache, and answers that name a private address

**Date:** 2026-10-17
**Question:** Cutting dnsmasq to atomos (§12e). Debian's dnsmasq caches 150
names; how many of a network's names does that keep, and what does a cache of
10,000 cost? And what happens to an answer from upstream that names an
address of a private network — the means of a DNS rebinding attack — before
and after `stop-dns-rebind`?
**Answer:** **Debian's 150 kept none of 2,000 names between two rounds of
asking them: the second round sent all 2,000 upstream again. A cache of
10,000 answered every one of them itself**, for 1.1 MB more (5.6 MB against
4.4). Each answer kept is a round trip to the world not taken — 3 ms to the
nearest Quad9 from this machine, more for a name nobody near has asked. **An
answer naming `192.168.1.5` was passed on before and is stripped after**,
while the loopback is still let through and a public address untouched.

---

## Input

dnsmasq 2.91, as Debian 13 ships it, on the host — the same program and
version as in an image — run unprivileged on high ports: one as the resolver,
configured as atomos writes `00-upstream.conf` (`no-resolv`, the upstream,
`strict-order`) and with the cut's lines added for `after`; a second as the
world, answering every name under `world.test` with `151.101.65.69`,
`rebind.test` with `192.168.1.5` and `localhost.test` with `127.0.0.1`, each
with a time to live of five minutes, as the world's answers mostly have.

## Hardware

An AMD Ryzen 7 PRO 8700G with 60 GB of memory, nothing else running.

## Method

`dig -f` asks 2,000 distinct names (`name1.world.test` to `name2000…`) of the
resolver, twice in a row; after each round dnsmasq is sent `SIGUSR1`, at which
it logs how many queries it has forwarded and how many it answered itself.
Then one question each for the three names, and the resolver's `VmRSS`. The
script is `measure.sh` in the run's scratch directory; its configuration lines
are those below.

## Raw numbers

```
before (cache-size 150, Debian's default)
  round 1: 2000 names, 351 ms; forwarded 2000, answered locally 0
  round 2: the same 2000, 355 ms; forwarded 4000, answered locally 0
  rebind.test -> 192.168.1.5   localhost.test -> 127.0.0.1   world.test -> 151.101.65.69
  VmRSS 4400 kB

after (stop-dns-rebind, rebind-localhost-ok, cache-size=10000, edns-packet-max=1232)
  round 1: 2000 names, 345 ms; forwarded 2000, answered locally 0
  round 2: the same 2000, 292 ms; forwarded 2000, answered locally 2000
  rebind.test -> (nothing; status NOERROR)   localhost.test -> 127.0.0.1   world.test -> 151.101.65.69
  VmRSS 5560 kB

dig @9.9.9.9 debian.org: 3 ms, three times
```

## What the numbers say

**The times say little; the counts say it all.** The stand-in world answers
in microseconds, so a round of 2,000 takes about as long either way. What the
cache saves on a real network is the round trip each forwarded query is —
here 2,000 of them in the second round, a few milliseconds each at best.

**The documentation ranges count as private too.** A first run used
`198.51.100.7`, from the range RFC 5737 sets aside for examples, as the
world's address, and the cut refused every answer: dnsmasq treats those ranges
as no address the internet may answer with, which is right, and the
measurement moved to a public one.

## Conclusion

- **`cache-size=10000`**: a day's names of a network stay answered here, for
  about a megabyte.
- **`stop-dns-rebind` with `rebind-localhost-ok`**, where every resolver is on
  the internet — and not where an office's own resolver is asked, whose
  private answers are its job.
- **`edns-packet-max=1232`**, as DNS Flag Day 2020 settled: robustness, not
  speed, and nothing to measure on a machine whose answers fit either way.
