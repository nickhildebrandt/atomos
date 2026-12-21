# 0207 -- The time service: a network process with no privilege, a steerer with bounds, and agreement counted per operator

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20: chrony replaced by
ntpd-rs adopted (R-110, the owner, about 22:12), the process that sets the
clock separate and confined (the owner, 2026-12-12), agreement counted per
operator and three operators by default (time-service Q1, about 23:08),
no chrony anywhere, tests included (time-service Q2, about 23:20); the
shape of the processes, the bounds and the formats the builder's, within
them · **Amends:** the `time` module's chrony
([measurement 0038](../measurements/0038-time.md),
[0065](../measurements/0065-what-nts-costs.md) stay as history) once the
image integration lands (roadmap M5.156) · **Paragraphs:** §3, §4, §5,
§11d, §12 · roadmap M5.151--M5.156,
[decision 0153](0153-the-network-time-protocol-adopted-from-ntp-proto.md),
the research `time-service.md` of 2026-12-20

## Context

Every machine keeps its clock over NTS (RFC 8915) from servers that prove
who they are (Q-150, Q-243). Until now chrony did it: one process, root at
its start, that talks to the internet, answers the network a router serves
and holds `CAP_SYS_TIME`; its TLS is GnuTLS, outside the one cryptography
library (§4, EX-6), without the hybrid key exchange (EX-8); and its server
certificate comes from the keyring, so the clock depended on a service
above it.

The owner decided on 2026-12-20 that ntpd-rs, adopted as code of
atomos's own, replaces chrony, and on 2026-12-12 that the part that sets
the clock is a small, separately confined process. Upstream's daemon is
the weak part of ntpd-rs -- one process holding `CAP_SYS_TIME`, tokio,
rustls on aws-lc, 115 `unsafe` in its helper crates and an observation
socket of mode 0666 (audit finding NTP-041) -- and its protocol core is the
audited part. So the core is adopted as `atomos-ntp` (decision 0153) and
the daemon is written here, as `atomos-time`.

## Decision

**One program, its role named by its first argument** (as decision 0067's
updater): `atomos-time synchronise`, `steer`, `wait`, `status` and
`check`; `serve` follows with the server slice (M5.155).

**The process that talks to the network sets nothing.** `synchronise`
holds no capability. It asks the NTS servers, reads the hypervisor's clock,
runs ntp-proto's filter, selection and controller, and asks `steer` to
change the clock: one fixed-size request over a `SOCK_SEQPACKET` socket
that systemd makes, owned by the synchronising account and open to it
alone, the peer's credentials checked. `steer` holds `CAP_SYS_TIME` and
nothing else, has no network (`PrivateNetwork=yes`, `AF_UNIX` alone) and
holds every request to its bounds before the kernel sees it
(`atomos_time::steering`):

- no step lands before the image's date (Q-244);
- no step lands after the image's horizon, 1827 days after its date --
  the longest five years are, two leap days among them, and the longest a
  Debian release is supported after its release, three years of security
  support and two of LTS (decision 0044), so the longest any image is
  supported after its own date: a clock pushed decades ahead would expire
  every certificate and every signature's date at once;
- until the clock is set after the machine booted, a step may be of any
  size within those dates -- it sets a clock that may have been anywhere,
  a dead battery. The clock is set by that step, or by `steer` marking it
  synchronised (`STA_UNSYNC` cleared), which a clock right at boot is,
  never stepped. From then on the steps together move it by no more than
  their allowance: 1000 seconds, RFC 5905's panic threshold (`PANICT`) --
  a clock already set drifts by milliseconds, and more is a meddling --
  and besides it the time the machine was suspended since, and a 2000th
  of the time since the clock was set. The allowance is a sum, so that no
  run of steps each under it walks the clock away a minute at a time; the
  time suspended is in it because the kernel moves the wall clock on by
  the sleep it measures, so a clock a sleep left off is off by no more
  than that sleep -- and where the kernel measures none, there is no
  resume to tell either; and the 2000th is what a frequency correction of
  500 parts per million slews anyway, so steps that keep a clock right
  month after month -- a guest saved and restored with its host -- never
  spend the allowance, and a meddler gains nothing it did not have. The
  time suspended is the boot clock less the monotonic one, which only the
  kernel moves; the moment between their two readings adds nanoseconds;
- no step under a second -- less is slewed by the frequency;
- one step a minute at most, counted on the boot clock;
- a frequency correction within the kernel's own 500 parts per million;
- no error estimate below nought;
- a leap second inserted or deleted only when the clock reads a month's
  last day (ITU-R TF.460-6): the kernel takes one at the first midnight
  after it is told, and none may fall at any other.

The steerer answers before it writes its journal line, so that a journal
slow to take a line never holds `synchronise` past the second it waits.
A request whose answer never comes -- silence, a broken connection, an
unreadable reply -- may have been made: `synchronise` neither puts such a
step back nor builds on it, but marks the clock unsynchronised, drops
every estimate and measures the clock afresh. Only a request that was
never sent, or one the steerer refused, counts as not made.

A network process taken over by whoever answers it so moves the clock only
within those bounds; chrony and ntpd-rs give such a process the whole of
`CAP_SYS_TIME`. This is the answer to audit finding NTP-062 (an
unbounded forward step at startup): the first step is bounded by the
image's dates on both sides, the later ones together by their allowance,
and the quorum below is what keeps a single operator from asking for
either. `atomos-time check` says both dates.

The price, stated openly: a clock already set that is then found off by
more than its allowance leaves -- a virtual machine *paused* for longer
than about 1000 seconds (its kernel sees no suspend, and QEMU's
`kvmclock` resumes where it stopped), or a clock whose RTC was reset
while it slept -- is not corrected. The controller steps every offset
over a second and never slews one, so the step it asks for is refused at
every update until the allowance has grown to it (a 2000th of the time,
some 43 seconds a day): the clock stays that far off and marked
unsynchronised, `atomos-time wait` and `time-sync.target` wait, and the
journal and `atomos-time status` say each refusal, until the machine
boots again. A hypervisor that pauses guests for long should resume them
with their clock set (libvirt's `domtime`), as it must for any guest; on
a virtual machine whose hypervisor's clock is read, that clock is one of
the sources, but no source lifts the bound. The allowance lives in
`steer`, so its unit starts once a boot and is never restarted (no
`Restart=`, M5.156): a `steer` that ended -- after a failure no request
is known to cause -- leaves the clock unsteered until the machine boots
again, rather than a new one granting a free step. One started again by
hand reads the kernel's mark before its first request is made -- before
`synchronise`, starting, marks the clock unsynchronised -- and finds the
clock set where the kernel marks it synchronised; else it takes it as not
set, as the kernel marks the clock unsynchronised at every step
(`ntp_clear`) until `steer` marks it again.

**The first boot with a dead clock** -- a battery gone flat, the clock at
1970 or at the day it was built, an image older than the certificates
its servers present now. The chain of a server's certificate is judged at
the later of the clock and the image's date (Q-244); a certificate not
yet valid at that moment -- the server's own and the intermediate
authority's that issued it, both issued after the image was built, as
authorities rotate theirs -- is taken while the clock is unsynchronised,
an expired one never is (see *Certificates and the clock*). So the first
key exchanges succeed, the quorum steps the clock forward from the
image's date to the present -- the first step since the boot, bounded
only by the image's horizon -- and from then on every certificate is
judged at the true time. What cannot be bootstrapped: a clock past the
image's horizon (the image is out of support); a server whose certificate
has ended; a root newer than the image's trust store, at any clock --
the store is the image's, and an image is rebuilt before its roots
retire; and a clock that reads past the end of the servers' certificates
(the price under *Certificates and the clock*). The unit tests hold each
piece (`atomos_cryptography::tls::nts`, `atomos_time::steering`); the
whole -- a virtual machine started with its clock at 1970 from an old
image, against servers with current certificates -- is an acceptance
test of the image integration (M5.156), where the time service first
runs in an image.

**Agreement is counted per operator, not per server** (time-service Q1).
Two servers of one operator share its fate -- its reference clocks, its
network, its mistakes -- so they are one vote. Every source carries its
operator; the selection (decision 0153's change to ntp-proto's
`select.rs`) is RFC 5905's clock select (section 11.2.1, Marzullo's
algorithm) over one interval per operator -- the intersection of its
servers' intervals, an operator whose servers do not meet counted as
wrong -- and sets the clock only where the operators that survive are a
strict majority of the operators answering, and at least the quorum of
*known* operators: two wherever the configuration names servers of two
known operators or more, one where it names one. On a virtual machine the
hypervisor's clock alone is enough -- the host holds the guest's clock in
its hands anyway -- and is still outvoted by a majority of operators that
agree elsewhere.

An operator is the **registrable domain** a server is named in: its public
suffix and one label more, by the Public Suffix List as Debian's
`publicsuffix` installs it (`/usr/share/publicsuffix/public_suffix_list.dat`;
the `time` module adds the package with the image integration, M5.156, as
the DHCP client's search-domain check needs it too, roadmap M21.8), read
by the one reader atomos has, `atomos-publicsuffix` -- a leaf crate, the
DHCP client's reader of the list until then, taken out of `atomos-dhcp`
so that the time service depends on no DHCP. An operator
registers one domain and names its servers under it in zones of any depth:
`ptbtime1.ptb.de` is `ptb.de`'s, and `sth1.nts.netnod.se` and
`nts.netnod.se` are both `netnod.se`'s -- where taking the name less its
first label, as the first cut of this decision did, made those two
operators of one and let Netnod alone meet a quorum of two. A server is
of **no known operator** where it is named by its address, by a name that
is a public suffix itself, by a name under a top-level domain the list
does not know (`lan`, `internal`: every network's own) or under `arpa`,
the infrastructure domain (RFC 3172) whose `home.arpa` is every home's
(RFC 8375). Since one operator could stand behind every address, where
the configuration names known operators all such servers are one voice
among them (`Origin::Unattributed`), never one of their quorum -- so
three routers of one site, wrong together, are outvoted by two operators
that agree. Where it names no known operator at all, each is a voice of
its own, so that one of several that lies is outvoted, and two of them
must agree -- one where it names one -- so that the first to answer
never sets the clock alone. `synchronise`
and `check` refuse to start without the list, and `check` says how many
servers are of no known operator.

The leap second is voted the same way: an operator says what most of its
selected servers say, and is counted as undecided where they are split; a
leap second needs a strict majority of the operators that speak of one,
and the clock is told there is none without it. The hypervisor's clock
carries no word of leap seconds and casts no vote. Its error, likewise, is
the guest's error in reading the host's clock -- microseconds -- and not
the host's own error against UTC, which the guest cannot know: a machine
that follows the hypervisor's clock alone states its maximum error against
the host, as it is set by the host.

**Three operators by default** (the owner's addition to Q1): PTB
(Germany), Netnod (Sweden) and TimeNL (the Netherlands: SIDN Labs with
VSL), all keepers or carriers of legal time over NTS --
`ptbtime1.ptb.de`, `ptbtime4.ptb.de`, `sth1.nts.netnod.se`,
`sth2.nts.netnod.se`, `ntppool3.time.nl`, `ntppool4.time.nl`. TimeNL's
`ntppool3` and `ntppool4` take UTC(VSL), the Netherlands' legal atomic
time, as their primary source (time.nl, read 2026-12-20); their NTS key
exchange was checked on 2026-12-20 with `openssl s_client -alpn ntske/1`:
TLS 1.3, ALPN `ntske/1` agreed, a certificate valid for the name. With
PTB unreachable, Netnod and TimeNL still set the clock; one operator alone
never does. `atomos init` writes them with the image integration (M5.156).

**The kernel's flag is the signal.** `steer` alone clears `STA_UNSYNC` and
sets the maximum error, and `atomos-time wait`, which `time-sync.target`
waits for, reads them -- as `timedatectl` and `systemd-time-wait-sync` do
-- in place of `chronyc waitsync`: synchronised when the kernel says so
with a maximum error of a second at most. The maximum error is RFC 5905's
root distance (the dispersion and half the round trip) and the offset
still to be slewed away, so that nothing waits on a clock as set while it
is still that far off.

**No listener.** What the service knows is a record written whole after
every poll into `/run/atomos-time/status` (beside it, then renamed over
it) and read by `atomos-time status`, which the claims and `atomos-node`
ask (`atomos_time::status`). Nothing answers on a socket for it.

**Names asked with checking disabled.** A validating resolver judges
signatures by its clock, and a clock far off finds every one invalid: the
names of the servers that would set it could never be resolved (Unbound's
"no clock gate yet"). `synchronise` asks the machine's resolver for its
NTS servers' addresses with the CD bit (RFC 4035 §3.2.2), and for nothing
else (`atomos_time::lookup`). That weakens nothing: the key exchange
proves the server's name with TLS whatever address DNS gave, and a forged
answer leads to a handshake that fails, not to a clock that is set.

**Certificates and the clock** (Q-244, narrowed): a server's chain is
verified at the later of the clock and the image's date; while the clock
is not yet synchronised, a certificate not valid yet is taken -- a clock
far behind would otherwise never be set -- and nothing else is excused: a
certificate that has ended is refused even at the first key exchange.
chrony's `nocerttimecheck 1` excused both.

The price, stated openly: a clock that reads past the end of every
server's certificate -- a battery-backed clock that failed forward, or one
set years ahead by hand -- is never corrected over NTS, for every key
exchange is refused. It recovers only from the hypervisor's clock, which
needs no certificate, or by a person setting it; `atomos-time status`
says each server's refusal, and the claims fail. The alternative, also
excusing an ended certificate while unsynchronised, accepts any
certificate that ever was valid for the name -- a key long retired and
perhaps leaked -- from an attacker who first moved the clock, which is the
attack the date check exists for. Refusing is the default here; whether a
machine without a hypervisor's clock should instead, while unsynchronised,
take a certificate that ended *after* the image's date -- one the clock
cannot be shown to be past -- is a question put to the owner, open while
this decision is written.

**Time depends on nothing above it.** No keyring, no vault, no pool: the
client needs the kernel, the links, a resolver and the trust store. The
server's certificate, which the keyring issues, comes with the server
slice, and only the serving process will wait for it.

**Where the build writes it:** `/etc/atomos/time.yaml`, one type the
module writes and the program reads (`atomos_time::configuration`): the
servers in the order they are asked (the clocks of the machines that run
its networks first, `nearby`), the hypervisor, the image's date, and in a
test image alone an extra authority the world's servers are signed by.

## Alternatives

- **Keep chrony.** One process with the network and `CAP_SYS_TIME`, GnuTLS
  outside §4, a dependency on the keyring; the owner decided against it.
- **Take ntpd-rs's daemon as it is.** It breaks §3 and §4 (tokio, rustls
  on aws-lc, RustCrypto, `unsafe` in helper crates) and keeps the one
  privileged process and the 0666 socket.
- **One process, `CAP_SYS_TIME` dropped after the first step.** A clock
  that drifts must be corrected for as long as the machine runs; the right
  cannot be given up.
- **Agreement per server**, as ntpd-rs (three) and chrony (one) count it.
  Two servers of one operator then outvote a third, and one operator whose
  servers lie together is believed.
- **The zone a server is named in for an operator** (the name less its
  first label; the first cut of this decision). It needs no list, and it
  is wrong wherever an operator names servers in a zone below its domain:
  Netnod's `nts.netnod.se` and `sth1.nts.netnod.se` were two operators. The
  Public Suffix List's registrable domain is the standard answer to whose
  a name is, and Debian ships the list.
- **The servers of no known operator always as one operator** (the second
  cut). Where the configuration names no known operator, one that lies
  then empties their intersection and none sets the clock, and the first
  to answer sets it alone.
- **Each server of no known operator always a voice of its own** (the
  third cut). Beside known operators, three routers of one site that are
  wrong together outvote two operators that agree, and two addresses of
  an attacker's make two lying operators of five a majority.

## Consequences

- `atomos-time` is the seventy-second crate (CONTRIBUTING §5): a program on
  the target, depending on nothing from the build side.
- `atomos-publicsuffix` is the seventy-third: the Public Suffix List's one
  reader, a leaf both `atomos-dhcp` and `atomos-time` depend on.
- This slice builds the client: `synchronise`, `steer`, `wait`, `status`
  and `check`, with their tests. The server (`serve`, the cookie keys, the
  rate limit), the `time` module's units, the claims and the removal of
  chrony from images and tests follow as one slice (M5.155, M5.156): a
  router serves time to its networks, and the test world needs an NTS
  server of its own before chrony can leave it, so neither half lands
  without the other.
- Measurement 0141 measures the alternatives the owner's standard asks
  for (time to the first synchronisation, traffic, processor and memory,
  a day's offset against the hypervisor's clock, kernel against user-space
  receive timestamps, a router pair's failover) once the units exist.

**Revisit:** when Statime 2.0 is released stable; whether paused virtual
machines need their own signal to the steerer; and the operator rule if a
project names servers of one operator under two registrable domains.
