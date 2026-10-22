# 0059 — DHCP gone for longer than a lease

**Date:** 2026-10-22
**Question:** The disturbed world (Q-187) takes away the DHCP server of the
network a machine joins by DHCP for longer than a lease, and asks every claim
again once it is back. What does the machine do while it is gone, how long
after it is back does it have its address again, and does that depend on how
long the server was gone?
**Answer:** **For an outage of a minute and a half the machine is back
within seconds; for one of five and a half minutes it was not back until
nearly three minutes after the server was, because NetworkManager gives up
after four tries and waits five minutes before it tries again.** A router's
uplink is worth trying for ever: a wired network that asks for its address
by DHCP now does (`autoconnect-retries=0`, as a PPPoE session already did),
and the same outage of five and a half minutes ended 7.8 s after the server
was back.

---

## Input

The repository's `boxes` acceptance configuration, a router with a public
uplink `wan` by DHCP and one network it serves, `office` -- copied with
three additions for the measurement: dnsmasq's query log, a loop in the
image that writes the address of `wan` to the kernel log every five seconds,
and an operator's test that fails the second time it is asked, so that the
run keeps both machines' serial logs. Built by `atomos` from the working tree
on `cd14159` with the DHCP disturbance, before and after the profile change;
for the long outage, the same program with the outage set to 330 s instead
of 90 s, built aside for the measurement.

## Hardware

An AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; QEMU 10 with KVM, the machine 2 processors. The image
runs Debian 13's NetworkManager 1.52.1, its internal DHCP client.

## Method

```text
printf 'measure-passphrase-boxes\n' | atomos test boxes.atomos.yaml --yes \
    --cache ../cache --leave-out cables --leave-out reset --leave-out reboot \
    --leave-out dns
```

The prober's DHCP server hands out a lease of a minute (`LEASE`), which the
machine renews every half minute. The disturbance tells the prober `gone
dhcp`, waits, tells it `back dhcp` -- the server started again as it was,
with the leases it kept -- and asks the image's round. The times are the
image's clock in its serial log; the prober's `back` is placed on it by the
image's `TESTD round 2`, which the test asks for the moment the prober said
it.

## Raw numbers

The outage of 90 s, before the change -- what `atomos test` does by default:

| Image's clock | What |
| --- | --- |
| 57.8 s | The lease renewed |
| about 95 s | The server taken away |
| 117.8 s | `dhcp4 (wan): state changed no lease`: the address gone |
| 163.0 s | `activated -> failed (reason 'ip-config-unavailable')`, and a new activation at once |
| about 185 s | The server back |
| 196.9 s | A lease, the same address; every claim held again |

The server's times in this run and the next are the program's, placed as in
the last run, where the prober's log was kept: its lease renewed and ran out
at the same tenth of a second.

The outage of 330 s, before the change:

| Image's clock | What |
| --- | --- |
| 57.9 s | The lease renewed |
| 117.9 s | No lease, the address gone |
| 163.0, 208.0, 253.0, 298.0 s | Each try of 45 s failed, and a new one begun -- four |
| about 425 s | The server back |
| 514.0 s | The image's round after the disturbance had ended: `networks:up/wan`, `networks:public/wan`, `dns:reaches/…`, `dns:validates`, `dns:refuses_forgeries`, `dns:refuses_rebinding` and `time:synchronised` did not hold |
| 598.0 s | `policy: auto-activating connection 'wan'`, five minutes after the fourth failed, and a lease at once |

The outage of 330 s, with `autoconnect-retries=0`:

| Image's clock | What |
| --- | --- |
| 57.7 s | The lease renewed |
| 94.9 s | The server taken away (the prober's 102.6 s) |
| 117.7 s | No lease, the address gone |
| 163.0 s to 388.0 s | A try of 45 s, failed, and a new one begun: six, and no end to them |
| 425.2 s | The server back (the prober's 432.8 s) |
| 433.0 s | The seventh try's first question answered: the same address |
| after | Every claim held again |

## What it decides

- **A wired network that asks for its address asks again for ever**
  ([`networks`](../modules/networks.md)): its profile says
  `autoconnect-retries=0`, and the claim `networks:asks_again/<network>`
  asks NetworkManager whether it does. The tries stay 45 s each, so a server
  that comes back is answered within one: here 7.8 s.
- **A WLAN is left as it is**: its tries are its radio's, and an access point
  out of reach is a different thing from a server that is gone.
- **The default disturbance stays at a minute and a half**: a lease runs out
  without a server and the machine comes back, which is what every test asks.
  An outage longer than four tries is the long run's (Q-188); until then the
  claim holds the setting.

## What is not measured here

A DHCP server that comes back with another address for the machine, and a
lease of a provider's length -- a day, a week -- whose renewals the machine
makes long before it runs out.
