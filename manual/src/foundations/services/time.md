---
type: explanation
---

# Time, NTP and NTS

Almost every check a machine makes depends on the time: whether a
certificate is still valid, whether a DNSSEC signature has expired, whether
an update is too old to install, in which order two events of a log
happened. A machine's own clock drifts, and after a power cut it may not
know the time at all. The Network Time Protocol, NTP, sets clocks from
servers that know the time; Network Time Security, NTS, proves that the
answer came from the server asked and was not changed on the way. This page
explains how a computer keeps time, how NTP measures the distance to a
server's clock, how a client chooses among servers, and why a clock nobody
proved is a hole in every other protection.

This page builds on [TCP, UDP and ports](../networking/tcp-and-udp.md) and
[Certificates and TLS](../cryptography/certificates-and-tls.md).

## How a computer keeps time

A PC has two clocks. The *real-time clock*, RTC, is a small chip with a
battery that counts seconds while the machine is off. The *system clock*
is a counter the kernel keeps while it runs, driven by a crystal or by
the processor's own counters. Crystals are not exact: a typical one is off
by some tens of parts per million, which is a few seconds a day, and the
error changes with temperature.

Linux keeps several clocks for different purposes:

- `CLOCK_REALTIME`, the time of day in UTC, which can be set and can jump;
- `CLOCK_MONOTONIC`, which only ever counts forward from the start and
  never jumps, for measuring durations;
- `CLOCK_BOOTTIME`, which also counts the time the machine was suspended.

A program that measures how long something took uses a monotonic clock. A
program that judges whether a certificate has expired needs the time of
day, and so depends on whoever set it.

A clock can be corrected two ways. It can be *stepped*: set to the right
time at once, which can make time run backwards for the programs that
watch it. Or it can be *slewed*: run slightly faster or slower until it
agrees, which keeps time monotonic but corrects slowly, by at most half a
millisecond per second on Linux. A time service steps once at the start,
when the error is large, and slews afterwards.

## How NTP measures a clock

NTP, as RFC 5905 defines its fourth version, is a question and answer over
UDP, port 123. The client cannot simply ask the time, because the answer
spends time on the network before it arrives. So both sides write down
when they sent and received:

{{#diagram time-ntp}}

- t1, when the client sent the question, by the client's clock;
- t2, when the server received it, by the server's clock;
- t3, when the server sent the answer, by the server's clock;
- t4, when the client received it, by the client's clock.

From the four, the client computes two numbers:

```text
round-trip delay   d = (t4 - t1) - (t3 - t2)
clock offset       o = ((t2 - t1) + (t3 - t4)) / 2
```

The offset is how far the client's clock is from the server's, *if the way
there and the way back took equally long*. NTP cannot know whether they
did: any difference between the two directions shows up as an error of up
to half the round trip. On a local network that is well under a
millisecond; across the internet a few milliseconds.

Servers are arranged in *strata*. A stratum 1 server takes its time from a
reference clock, such as an atomic clock, a GPS receiver or a national
time signal. A stratum 2 server takes its time from stratum 1 servers, and
so on. A client learns each server's stratum and its own estimate of its
error, and adds them to what it measured.

## Choosing among servers

A client that asks one server believes whatever that server says. A client
that asks several can outvote a server that is wrong. NTP clients do this
in three steps:

1. **Filter.** Of the last few measurements of each server, keep the one
   with the shortest round trip, because its offset has the least room for
   error.
2. **Select.** Each server's answer is an interval: its offset, plus or
   minus its error. The client looks for the largest group of servers
   whose intervals overlap, an algorithm Marzullo described in 1984. Those
   are the *truechimers*; servers outside the group are *falsetickers* and
   are ignored.
3. **Combine.** The offsets of the truechimers are averaged, weighted by
   their quality, and the clock is slewed by the result.

Selection only works with a majority. With two servers that disagree, the
client cannot tell which one is wrong. With four from two independent
operators, a single operator that lies, or fails, is outvoted.

## Leap seconds

UTC is kept in step with the Earth's rotation by inserting a *leap second*
now and then, the last at the end of 2016. A leap second is announced in
advance, and NTP carries the announcement. Some large operators *smear* it
instead, slowing their clocks over a day, which disagrees with servers
that insert it. A client should therefore not mix servers that smear with
servers that do not. The General Conference on Weights and Measures decided
in 2022 to stop inserting leap seconds by 2035.

## Authenticated time with NTS

Plain NTP proves nothing. A server's answer is believed if it matches the
question, so anybody on the path can answer instead, or change the
timestamps. NTP's own authentication uses keys the client and server share
in advance, which does not scale beyond a few machines and is rarely used.

NTS, RFC 8915, adds authentication without shared keys, in two phases.

{{#diagram time-nts}}

1. **Key establishment.** The client opens a TLS 1.3 connection to the
   server's *NTS key establishment* service, on TCP port 4460, and checks
   the server's certificate as a browser would. Both sides derive two keys
   from the TLS session, one for each direction. The server also hands
   the client up to eight *cookies*: the keys, encrypted with a key only
   the server knows.
2. **Time.** The client then asks NTP questions over UDP as before, each
   with one cookie and authenticated with the client's key by an AEAD
   cipher, by default AES-SIV-CMAC-256. The server decrypts the cookie to
   recover the keys, so it keeps no state per client, checks the question,
   and answers authenticated with the other key, adding a fresh cookie.

Each cookie is used once, so that an observer cannot link the questions of
one client as it moves between networks. A client that runs out of cookies
establishes keys again over TLS.

## Caveats

- **NTS cannot stop delay.** An attacker on the path cannot forge or change
  an answer, but can hold a packet back in one direction. The client then
  computes an offset off by up to half the delay. Asking several servers
  over different paths limits what a single path can do.
- **The first start is circular.** Checking a server's certificate needs
  the time, and the time is what the client does not have yet. A client
  with no idea of the time either accepts a certificate whose validity it
  cannot check, or starts from a lower bound it trusts, such as the date
  its software was built. The same circle closes through DNSSEC, whose
  signatures also expire.
- **A clock set back reopens what expired.** A machine whose clock was
  set back by days accepts a revoked certificate, an expired signature or
  an update too old to install. A clock nobody proved is a hole in all of
  them at once.
- **Servers can be wrong without lying.** A reference clock fed by a
  forged GPS signal, or an operator's mistake, misleads every server
  below it. Only servers of independent operators, each with its own
  reference, outvote it.
- **Virtual machines lose time.** A paused virtual machine wakes up with a
  clock that stood still. A hypervisor can expose its own clock to the
  guest, as KVM's PTP device does, which the guest reads directly.
- **Plain NTP leaks little but proves nothing.** Serving plain NTP on a
  trusted local network is common; the clients then trust the network, not
  the server.

## Where atomos uses it

- Every atomos machine keeps its clock over NTS alone, from two servers each
  of PTB, which keeps Germany's legal time, and Netnod, which keeps Sweden's,
  unless the project names others. A single operator that lies finds no
  majority. Today chrony does this; ntpd-rs, an NTS client and server in
  Rust, is to replace it (planned).
- A machine that provides a network also serves time on it, because the
  network's DHCP names it as the clients' clock, and the project's own
  machines ask it first.
- A machine refuses a new version unless its clock was set from a server
  that proved who it is, because a version's validity and an
  administrator's key are judged by that clock, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains.
- The resolver validates DNSSEC from the start, and a machine whose clock
  is far behind refuses signed answers until its clock is set, as
  [DNSSEC](dnssec.md) states.

## Specifications

- [RFC 5905](https://www.rfc-editor.org/rfc/rfc5905), *Network Time
  Protocol Version 4*, its protocol and algorithms
- [RFC 8915](https://www.rfc-editor.org/rfc/rfc8915), *Network Time Security
  for the Network Time Protocol*
- [RFC 8633](https://www.rfc-editor.org/rfc/rfc8633), *Network Time Protocol
  Best Current Practices*
- [RFC 5297](https://www.rfc-editor.org/rfc/rfc5297), *Synthetic
  Initialization Vector (SIV) Authenticated Encryption Using the Advanced
  Encryption Standard (AES)*, the cipher NTS uses by default
- [RFC 2132](https://www.rfc-editor.org/rfc/rfc2132), section 8.3, the
  DHCP option that names a network's time servers

## Related

- [DHCP](dhcp.md), which tells a client its time servers
- [DNSSEC](dnssec.md), whose signatures expire by the clock
- [Certificates and TLS](../cryptography/certificates-and-tls.md), which NTS
  begins with
- [Virtual machines](../availability/virtual-machines.md), whose clocks
  need the hypervisor's help
