# 0126 -- The time to an address

**Date:** 2026-12-20
**Question:** [Decision 0137](../decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md)
makes `atomos-dhcp`'s client wait up to 50 ms before its first discovery,
where RFC 2131 asks one to ten seconds, and ask for a remembered address by
INIT-REBOOT. Against Kea as an atomos router runs it, how long does the
client take from its start to a bound lease, by discovery and by
INIT-REBOOT, and where does the time go? And busybox's client, which the
tests' other DHCP oracle is, beside it?
**Answer:** The four messages of a discovery take **1.7 to 1.9 ms**
(median) once the first discovery is sent; with the random wait before it,
a lease is bound **26 to 41 ms** after the start (median), 62 ms at most.
INIT-REBOOT binds in **1.3 ms**. busybox's `udhcpc`, from its start to its
exit, takes 172 to 224 ms -- most of it the program's own pacing, its
script and its release, not the exchange. The 50 ms are the cost that
matters, and are what keeps the clients of one power failure apart; the
exchange itself is two orders of magnitude below anything a person or a
service notices.

---

## Input and hardware

- This host: AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), Linux
  6.12.121+deb13-amd64, Debian 13; rustc 1.100.1; a load average of about
  three to six from other work during the runs.
- Kea 2.6.3, Debian's pinned (decision 0077), on one card of a pair of
  virtual wire in a network namespace of its own; the client on the other
  card in the test's namespace. Kea's configuration is the oracle's
  (`crates/atomos-dhcp/tests/oracle.rs`): one /24, leases of 20 s,
  multi-threading as Kea defaults to it.
- The conflict probe of a lease is answered clear at once: it is
  `atomos-dhcp`'s by design (decision 0137, item 4) and measured with the
  engine (M21.6); busybox's client probes nothing without `-a`.

## Method

The measurement test, in a release build, alone, three times:

```console,ignore
$ ATOMOS_ORACLES=$(cargo xtask oracles lay) cargo test --release -p atomos-dhcp \
    --test oracle -- --ignored time_to_an_address_from_kea --nocapture
```

Forty acquisitions each way. `atomos-dhcp, discovered`: a client of a
foreign network started, timed until it bound the lease; `from its
discovery sent`: the same, from the moment its first discovery left;
`INIT-REBOOT`: a client remembering the address just bound, started; the
lease then released, so that the next acquisition discovers anew.
`busybox udhcpc`: `udhcpc -n -q -R` timed from its start to its exit,
which runs its script and releases the lease on the way out. Times are
`Instant`'s, of the test's own driver -- the client's sockets, Kea's
answers heard on a packet socket.

## Results

| What | Run | Median | Fastest | Slowest |
|---|---|---|---|---|
| `atomos-dhcp`, from its start to bound | 1 | 41.4 ms | 9.0 ms | 57.8 ms |
| | 2 | 33.4 ms | 9.6 ms | 58.0 ms |
| | 3 | 26.2 ms | 5.6 ms | 61.6 ms |
| `atomos-dhcp`, from its first discovery sent | 1 | 1.9 ms | 1.7 ms | 2.1 ms |
| | 2 | 1.7 ms | 1.5 ms | 2.1 ms |
| | 3 | 1.8 ms | 1.4 ms | 2.0 ms |
| `atomos-dhcp`, INIT-REBOOT, from its start | 1 | 1.3 ms | 1.2 ms | 1.7 ms |
| | 2 | 1.3 ms | 1.1 ms | 1.4 ms |
| | 3 | 1.3 ms | 1.1 ms | 1.5 ms |
| busybox `udhcpc`, from its start to its exit | 1 | 172.4 ms | 132.1 ms | 279.9 ms |
| | 2 | 200.1 ms | 100.1 ms | 280.4 ms |
| | 3 | 224.1 ms | 127.7 ms | 332.1 ms |

## Reading

- The wait before the first discovery is drawn evenly from 0 to 50 ms, a
  median of 25 ms; the rest of the first row's median is the exchange's
  2 ms and the driver's wake-up on a loaded host. RFC 2131's one to ten
  seconds would make every boot of every machine wait for nothing: the
  wait is the client's one deliberate cost, and it is small.
- INIT-REBOOT, two messages, beats a discovery's four by a factor of
  about 1.4 on the wire and by the whole random wait from the start: on a
  network the machine recognised, a reboot or a carrier back has its
  address before a person notices the link was gone.
- busybox's number is not its exchange's: it starts a process, runs its
  script and sends a release before it exits. It is beside the others to
  show that the oracle's client is no yardstick of speed, not to rank it.
- Not measured here: the conflict probe (0.45 s at most by design, the
  engine's), and a lossy link, whose retransmissions follow the client's
  timers (decision 0137, item 3), held by the client's tests.
