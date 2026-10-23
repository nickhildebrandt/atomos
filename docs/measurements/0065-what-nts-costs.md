# 0065 — What NTS costs

**Date:** 2026-10-23
**Question:** Every atomos machine keeps its clock over NTS (Q-150), from two
servers each of PTB's and Netnod's, and plain NTP is a field that warns.
Measurement 0038 looked at what chrony exposes, before NTS was there. What
does proving who answered cost a machine against asking the same four
servers over plain NTP: the time to a clock it follows, the traffic, the
processor and the memory?
**Answer:** **Two seconds more to the first source it follows, eleven times the
traffic of the first minute and a half, and five megabytes.** Over NTS chrony
followed PTB's `ptbtime4` 6.8 s after it started, against 4.8 s over NTP; it
received 36 KB in its first 96 seconds against 3.3 KB -- the TLS handshakes
with four servers, once a boot -- used 60 ms of processor against 35, and
holds 8.6 MB against 3.5 MB. After the handshakes a server's answer carries
the next cookie, so nothing more is shaken hands for. Nothing of it is worth
a clock anybody on the path can set.

---

## Input

The measurement fixture of 0056 to 0064, on two networks: `lan`, which SSH
answers on, and `uplink`, marked `public`, its way out -- built twice, as
every machine keeps its clock (`nts`), and with `time.servers` naming the same
four servers and `time.nts: false` (`ntp`), which the build warned of. chrony
4.6.1 (Debian `4.6.1-3+deb13u2`), Linux 6.12.113+deb13-amd64.

## Hardware

An AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; QEMU 10.0.13 under KVM, `-cpu host`, two processors,
2 GiB; `lan` on QEMU's user network restricted to the host, `uplink` on one
that reaches the internet, from a home connection in Germany.

## Method

Each image booted three times, alternating, as a snapshot. Ninety seconds
after SSH answered: chrony's journal with the kernel's timestamps, `chronyc
-N sources`, `authdata` and `tracking`, the `uplink` card's byte counters,
and the unit's processor time and memory as systemd counts them. The time to
a clock is from `chronyd … starting` to its first `Selected source`.

## Raw numbers

| | NTS | NTP |
| --- | ---: | ---: |
| chronyd started to the first source selected | 6.86, 6.85, 6.80 s | 4.77, 4.78, 4.78 s |
| The first source | `ptbtime4.ptb.de` each time | `ptbtime4.ptb.de` each time |
| Received on `uplink` in the first 96 s | 35,986 B (93 packets) | 3,270 to 3,334 B (25 to 26) |
| Sent | 11,828 to 11,937 B (88 to 90) | 4,230 to 4,273 B (48 to 49) |
| chrony's processor time | 58 to 63 ms | 35 to 37 ms |
| Its memory, the most / now | 11.0 / 8.6 MB | 4.1 / 3.5 MB |
| Offset from the source followed, at the end | 0.7 microseconds to 0.7 ms | 2.5 microseconds to 1.1 ms |

Both counts of traffic hold what else the card carried in the time: a DHCP
lease and the four servers' names looked up, the same for both.

`chronyc -N authdata` over NTS, every boot:

```text
ptbtime1.ptb.de              NTS     1   15  256   91    0    0    8  100
ptbtime4.ptb.de              NTS     1   15  256   90    0    0    8  100
sth1.nts.netnod.se           NTS     1   15  256   82    0    0    8  100
sth2.nts.netnod.se           NTS     1   15  256   85    0    0    8  100
```

AES-SIV-CMAC-256 (type 15) with every server, no NAK, eight cookies held for
each. Netnod's key-exchange servers name another address for time than their
own, which chrony followed: `Source 194.58.207.74 changed to 194.58.207.80`.

## What it decides

- **NTS on every machine stays as decided** (Q-150): two seconds to a clock
  once a boot, 33 KB of handshakes and five megabytes are not a price that
  argues for a clock anybody on the path can set.
- **The first two seconds are the handshakes'**, which a machine pays once a
  boot and again only when it runs out of cookies -- after a way out was
  gone long enough for eight polls to go unanswered.

## What is not measured here

A slow or lossy way out, where a TLS handshake takes round trips plain NTP
does not; a key-exchange server that does not answer, which chrony waits for
before it tries again; and the hours after, where each poll carries a cookie
and an authenticator plain NTP does not.
