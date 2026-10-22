# 0058 — A cable pulled out and plugged back

**Date:** 2026-10-22
**Question:** The disturbed world (Q-187) pulls every cable of the machine
under test for ten seconds and plugs them back in, then asks every claim
again. On the router of the `boxes` acceptance test the network's resolver
then did not answer from the network it serves, in some runs and not in
others. Why, and what keeps a machine's servers through a cable pulled out?
**Answer:** **NetworkManager took the network's written address away when
the carrier went, and `dnsmasq`, which binds to addresses as they come
(`bind-dynamic`), did not bind to it again when it came back**: in four of
nine runs under load the resolver stayed unanswered until the run ended,
85 s later. With the address kept while the cable is out
(`ignore-carrier=yes` for every wired network whose address is written), all
nine runs came back whole. Why `dnsmasq` misses the address coming back is
not found here; a machine that keeps its address does not depend on it.

---

## Input

The repository's `boxes` acceptance configuration as the QEMU test builds it
-- a router with a public DHCP uplink `wan` and one network it serves,
`office` at `192.168.10.1/24`, a container and a pod behind Caddy, a
PostgreSQL its container uses -- copied with two files added for the
measurement and nothing else changed:

- `/etc/dnsmasq.d/99-log.conf`: `log-queries` and `log-debug`, so that the
  serial log shows every query `dnsmasq` receives;
- for the last runs before the change, an operator's test that starts, once,
  a loop in the image: every five seconds, a DNS query for `localhost` sent
  to `192.168.10.1:53` from inside the machine through bash's `/dev/udp`, and
  `ss -Hlunpe 'sport = :53'`, both written to `/dev/kmsg`, which the serial
  console carries.

The image built by `atomos` from the working tree on `60e2071`, before and
after the change, its cache warm.

## Hardware

An AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; QEMU 10 with KVM. The image runs Debian 13's
NetworkManager 1.52.1 and dnsmasq 2.91.

## Method

```text
printf 'measure-passphrase-boxes\n' | atomos test boxes.atomos.yaml --yes \
    --cache ../cache --leave-out reset --leave-out reboot
```

Three such runs at once, on one cache: six machines at a time, each with two
processors. The cables only, so that a run's failure is the cable's. Each
run's result from its summary; for a run that failed, both machines' serial
logs, which a failed run keeps.

## Raw numbers

Before the change, every run that reached the cables:

| Runs | Came back whole | Did not | What did not hold |
| --- | ---: | ---: | --- |
| The acceptance test, alone, every disturbance | 0 | 1 | `services:resolver/office` |
| One run alone | 1 | 0 | |
| Three at once (the other two stopped earlier, at a race between two tests building the prober, since fixed) | 1 | 0 | |
| Three at once | 1 | 2 | `services:resolver/office` |
| Three at once, with a test that `192.168.10.1:53` is bound | 2 | 1 | `services:resolver/office`, and the test |
| Three at once, with the loop (the third failed its first round, at the [Caddy race](../modules/caddy.md#pitfalls)) | 1 | 1 | `services:resolver/office` |

Of nine runs under load, four did not come back whole; always the same claim,
asked by the prober from `office`: `udp/53 at 192.168.10.1 does not answer`.
The time server on the same address and DHCP on the same network answered in
the same round.

One failed run, by the image's clock, the cables pulled at about 96.9 s:

| Time | What |
| --- | --- |
| 101.8 s | The loop: answered; sockets on `10.88.0.1:53`, `127.0.0.1:53`, `192.168.10.1:53` |
| 103.0 s | NetworkManager: `wan` `activated -> unavailable (reason 'carrier-changed')` |
| 104.0 s | NetworkManager: `office` the same |
| 106.8 s | The loop: unanswered; no socket on `192.168.10.1:53` |
| 107.0 s | NetworkManager: `office` `carrier: link connected` |
| 107.2 s | NetworkManager: `office` `secondaries -> activated`, its address back |
| 110.9 s | The image's own round: every claim held |
| 111.8 s to 192.2 s | The loop, seventeen times: unanswered; no socket on `192.168.10.1:53` |

`dnsmasq` logged no query from the prober after the cables, where it had
logged three in the first round (`query[TXT] version.bind`, a
`non-query opcode`, `query[PTR] _services._dns-sd._udp.local` -- nmap's
probes of port 53).

After the change, the same three runs at once, three times:

| Batch | Came back whole | Did not | The cables' step |
| --- | ---: | ---: | --- |
| 1 | 3 | 0 | 1 min 35 s, 1 min 37 s, 1 min 36 s |
| 2 | 3 | 0 | 1 min 34 s, 1 min 35 s, 1 min 39 s |
| 3 | 3 | 0 | 1 min 39 s, 1 min 35 s, 1 min 35 s |

## What it decides

- **A wired network whose address is written keeps it while its cable is
  out** ([`networkmanager`](../modules/networkmanager.md)): a section of the
  backend's settings names those networks' devices with `ignore-carrier=yes`.
  NetworkManager leaves the connection up and the address on the device;
  every server bound to it keeps its socket, and nothing has to bind again.
  It also brings such a network up before a cable is in.
- **A network that asks for its address asks again** -- `dhcp`, `pppoe` --
  and a WLAN is left as it was: the cable may now be in another network, and
  a WLAN's carrier is its radio's.
- **`dnsmasq` keeps `bind-dynamic`**: it binds a network's socket when the
  network appears, after it starts ([`dnsmasq`](../modules/dnsmasq.md)), which
  is still needed at boot. What it does when an address goes and comes back
  is no longer asked of it by a cable.

## What is not measured here

Why `dnsmasq` 2.91 did not bind again: the address came back three seconds
after it went, in a later event, and was not bound for at least 85 s. A
machine whose address is taken away and given back by other means --
`nmcli connection up` by an administrator -- may still meet it. A cable
pulled for longer than ten seconds, and a network over a bond, whose own
device keeps its carrier while any port has one.
