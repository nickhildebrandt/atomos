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
client cannot tell which one is wrong, and two operators that disagree set
nothing. With three independent operators or more, a single operator that
lies, or fails, is outvoted.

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

## What an NTS server keeps

The cookie is what lets a server answer many clients without remembering
any of them. RFC 8915, section 6, recommends its form: the identifier of a
*master key*, a random nonce, and the algorithm and both session keys
sealed under that master key with an AEAD cipher. The server keeps only its
master keys. A question carries its cookie; the server opens it, finds the
session keys inside, checks the question with one and seals the answer with
the other.

Master keys are replaced regularly, so that a key stolen today opens no
cookie of next month. The server keeps a few old keys for a while, so
that cookies handed out before the change still open; a cookie whose key
is gone is answered with a *negative acknowledgement*, the kiss code
`NTSN`, and the client establishes keys again. Nothing obliges the server
to keep its master keys across a restart: one that forgets them costs each
client one more key establishment.

An NTS server must not become an amplifier. An answer that is longer than
its question lets an attacker who forges the question's source address
flood a victim with more than the attacker sends. So a server returns no
more fresh cookies than the question made room for -- one for the cookie
it carried and one for each empty *placeholder* -- and its answer is never
longer than the question (RFC 8915, section 5.7).

A server that does not know its own clock to be set must not serve it. RFC
5905 gives it a way to say so: the *leap indicator* 3, an alarm, and
stratum 0, which no client takes the time from.

## The clock at start

A machine whose real-time clock lost the time -- a flat battery, a board
with none, a virtual machine started from an old disk -- starts with a
clock that may be years off. Two things bound how far:

- **A least time.** No machine can be running before the software it runs
  was built. systemd's PID 1 reads such a date as it starts, from the
  modification time of the empty file `/usr/lib/clock-epoch`, and moves a
  clock that is earlier forward to it.
- **The last time known.** A machine that saves the time while its clock
  is synchronised can start again from that time rather than from the
  build's. systemd-timesyncd keeps it as the modification time of an empty
  file, `/var/lib/systemd/timesync/clock`.

Neither is trusted as the time. Each only moves the clock forward, so
that the first authenticated answer has less to correct, and the first
authenticated answer may still step the clock either way.

{{#diagram time-at-start}}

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

- Every atomos machine keeps its clock over NTS alone, with atomos's own
  time service, from the servers of five operators -- PTB, Netnod and
  BEV, the national time services of Germany, Sweden and Austria, TimeNL,
  which carries the Netherlands' legal time, and Cloudflare -- unless the
  project names others. Agreement is counted per operator: at least two
  must agree, and more than half of those that answer, so a single
  operator that lies finds no majority, and one that does not answer
  leaves four. Their certificates come from two
  certificate authorities; the agreement does not count by authority, so
  this alone does not keep someone who can forge one authority's
  certificates from setting the clock. None of the nine servers had a
  post-quantum key exchange when they were measured on 2026-12-29 and
  2026-12-31: atomos
  asks every time server for one first, and takes the classical exchange
  from a time server until they offer more.
- The operators were not asked. The standard for running NTP, RFC 8633,
  asks a vendor to preset only servers it has permission to use; none of
  the five says in words that a product may preset it. PTB, Netnod, BEV and
  Cloudflare each offer their time to anybody without registration, which
  atomos takes as that permission; TimeNL's terms exclude presetting, and
  its servers are preset on the owner's own decision. The list is written into each new project's own file, where it can
  be changed, and reaches the machines with their next update; a project
  made earlier keeps the servers it was given until it changes them.
- The process that talks to the network holds no right to set the clock:
  it asks a second, small process that does, which steps the clock once a
  boot at most, only before the clock is first set, never before the
  image's date and never more than five years after it, and slews it alone
  afterwards.
- The clock starts as the preceding section describes. The image's date is
  `/usr/lib/clock-epoch`. The last authenticated time is saved where the
  machine has a storage pool; as atomos imports its pool after PID 1 reads
  the file, the time service applies the saved time itself as it starts,
  as systemd-timesyncd does.
- A machine that provides a network also serves time on it, because the
  network's DHCP names it as the clients' clock, and the project's own
  machines ask it first. It serves NTS where the project has a domain and
  a certificate authority, and plain NTP beside it for the devices that
  speak no NTS. Its server runs as a process of its own, which holds the
  certificate's key and the master keys -- in memory only, a new one each
  day, kept a week -- and no right to change the clock. It answers with
  the alarm while its own clock is not synchronised.
- A machine refuses a new version unless its clock was set from a server
  that proved who it is, because a version's validity and an
  administrator's key are judged by that clock, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains.
- The resolver validates DNSSEC from the start, and a machine whose clock
  is far behind refuses signed answers until its clock is set, as
  [DNSSEC](dnssec.md) states.

An answer names the server its sender follows by a *reference ID*. For an
IPv4 address that is the address itself; for an IPv6 address RFC 5905
takes the first four bytes of its MD5 digest, and atomos takes the first
four of its SHA-256 digest instead, as it computes MD5 for one old
protocol alone. The value only lets a client notice that a server follows
the client itself, a timing loop, and atomos's servers and clients agree
on it. A loop through a server of another make over IPv6 goes unnoticed;
atomos serves its own networks and follows independent operators, never a
machine it serves, so such a loop does not arise.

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
