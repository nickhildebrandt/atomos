# 0053 — What checking every name's signatures costs a router

**Date:** 2026-10-20
**Question:** A machine that serves networks checks every answer's DNSSEC
signatures before it passes it on (Q-151). What does that cost — in time per
name, in what the machine asks the world, in memory and in processor — and is
it enough to make the opt-out, `dns.dnssec: false`, worth its warning?
**Answer:** **About six milliseconds for each name the resolver has not
cached, and nothing for one it has.** Forty names asked of a resolver with an
empty cache took 340 and 360 ms checked and 81 and 116 ms unchecked; asked
again, 0 to 8 ms either way. Checking asks the world three times as often
(127 and 129 packets out against 40) and takes in twelve times the bytes (50
and 51 KB against 4.3 KB) — the zones' keys and signatures, fetched once and
cached. dnsmasq held 5.3 MB instead of 3.2 MB, and used at most 20 ms of
processor for all forty. It costs a router nothing it would notice; the
opt-out buys nothing worth giving up what it protects.

---

## Input

Two images of one configuration, `resolving` and `unchecked`, alike but for
`dns.dnssec: false` in the second (the warning acknowledged): a router with a
network it serves, `lan`, VLAN 10 at `192.168.10.1/24`, and one it joins by
DHCP and marks public, `wan`; `dns.upstream: [9.9.9.9, 149.112.112.112]`; SSH
on `lan` for one account with `sudo`. Built by `atomos build` with the
`dns.dnssec` field this measurement came with, on `bc6d07f`, and Debian 13's
dnsmasq `2.91-1+deb13u2`. The checking image's
`02-validating.conf`:

```
dnssec
conf-file=/usr/share/dnsmasq-base/trust-anchors.conf
dnssec-check-unsigned
dnssec-timestamp=/run/dnsmasq-dnssec/timestamp
```

Forty names, twenty of them signed — as the checking resolver itself marked
them, with `ad`:

| Signed | Not signed |
| --- | --- |
| isc.org, ietf.org, iana.org, cloudflare.com, debian.org, nic.cz, netnod.se, ripe.net, nlnetlabs.nl, quad9.net, internetsociety.org, denic.de, bund.de, sidn.nl, apnic.net, arin.net, verisign.com, icann.org, sparkasse.de, web.de | eff.org, mozilla.org, google.com, amazon.com, microsoft.com, apple.com, wikipedia.org, github.com, youtube.com, facebook.com, netflix.com, linkedin.com, ebay.com, zoom.us, spiegel.de, heise.de, tagesschau.de, bahn.de, dhl.de, kernel.org |

## Hardware

QEMU 10 with KVM, one virtual machine of 1 GiB and two processors at a time,
on an AMD Ryzen 7 PRO 8700G with 60 GiB, Linux 6.12.107+deb13-amd64 on host
and guest. `lan` on a restricted user network with SSH forwarded to it; `wan`
on QEMU's user network, unrestricted, to the internet through the host — and
through the host's router, which at times loses a question (no answer here
took longer than 28 ms, so none was lost).

## Method

Each image booted as a snapshot; twenty seconds after SSH answered, as the
account, on the router itself, three rounds of: restart dnsmasq — its cache
empty, Quad9's not — ask the forty names, then ask them again. Each name with
`dig +tries=1 +time=5 @127.0.0.1 <name> A`, as a client asks, without
DNSSEC's bit; its `Query time`, its status. Before and after each pass,
dnsmasq's processor time (`utime` and `stime` from `/proc/<pid>/stat`, in
hundredths of a second), its `VmRSS`, and the packets and bytes `wan` sent and
received. After the three rounds, each name once more with `+adflag`, to read
whether the resolver checked it.

The first two runs asked with `+dnssec`, as no client does: a resolver that
does not check forwards every such question uncached, so the unchecked one's
second passes went to the world too. Their cold numbers agree with these
(400 and 481 ms against 128 and 109); they are not the ones reported.

## Raw numbers

Each pass: the forty names' query times added up, and what `wan` carried.

| Pass | Checked: ms | packets out / in | bytes in | Unchecked: ms | packets out / in | bytes in |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| cold 1 | 692 | 126 / 128 | 50,016 | 448 | 41 / 41 | 4,330 |
| warm 1 | 4 | 32 / 40 | 17,201 | 0 | 8 / 8 | 876 |
| cold 2 | 360 | 127 / 129 | 50,492 | 116 | 40 / 40 | 4,266 |
| warm 2 | 0 | 1 / 1 | 270 | 4 | 1 / 1 | 270 |
| cold 3 | 340 | 129 / 131 | 51,032 | 81 | 40 / 40 | 4,266 |
| warm 3 | 8 | 0 / 0 | 0 | 4 | 2 / 2 | 540 |

All 480 answers `NOERROR`; none timed out. The longest single answers, cold 2,
checked: ebay.com 28 ms, isc.org 24, ripe.net, nic.cz and denic.de 16. The
first round is slower on both: Quad9 had not been asked some of the names
before.

| | Checked | Unchecked |
| --- | ---: | ---: |
| dnsmasq `VmRSS`, restarted | 3.7 to 3.8 MB | 3.2 to 3.3 MB |
| after a cold pass | 5.3 to 5.4 MB | 3.2 to 3.3 MB |
| processor, per cold pass | 1 to 2 hundredths of a second | none counted |

## What it decides

- **Checking stays on, for every machine that serves networks**, as Q-151
  decided: a name costs six milliseconds more the first time it is asked
  after the cache lost it, and nothing after; a client on the network waits
  on that once per name and cache life. What it buys is that a forged answer
  for a signed name — half of these — reaches nobody.
- **The cost is the world's keys, once**: three questions and about a
  kilobyte more per name, most of it the zones' keys and the signatures over
  them, which are cached like the answers. On a link that bills by the byte,
  a busy network would notice it before a person did.
- **The opt-out stays a field with a warning**, as the owner decided, and
  nothing measured here argues for it; [the warning's page](../warnings/dns-without-dnssec.md)
  says what it is for — a resolver upstream that strips what the checking
  needs.
- **Memory**: two megabytes for the keys and signatures of forty names, inside
  the cache dnsmasq already has (`cache-size=10000`, measurement 0039).

## What is not measured here

A client's own wait through the router, rather than the router's: the same
time plus a hop on the network. A resolver upstream that strips signatures,
whose answers a checking resolver refuses — Q-242 asks what a pure client does
there. And the names' answers in a cache dnsmasq keeps for their whole time to
live, which only a longer run over a day would show.
