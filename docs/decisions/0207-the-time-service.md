# 0207 -- The time service: a network process with no privilege, a steerer with bounds, and agreement counted per operator

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-20: chrony replaced by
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
the research `time-service.md` of 2026-12-20 · **Amended by:**
[decision 0295](0295-the-journal-kept-by-the-clock-as-set.md) (2026-12-22:
a sixth role, `retain-journal`) · **Amended 2026-12-22**
(the owner, voice, the coordinator's transcripts of that morning): (1)
the clock is stepped only until it is first set after the machine booted,
and slewed alone after that -- the bounded later steps of the first text
are gone; (2) while the clock is unsynchronised, a server's certificate
that ended *after the image's date* is taken, and its server counted only
where a second, independent operator agrees -- no Roughtime; (3)
`time-sync.target` is reached through `atomos-time-wait.service`, as
Debian's `chrony-wait.service` reaches it; (4) the steerer names its
caller through `atomos-peer` (decision 0216); (5) chrony stays on the
machines that serve time until the server slice (M5.155) lands. **Amended
again 2026-12-22, the server slice (M5.155; the owner, 2026-12-20 and
2026-12-22: "no chrony anywhere, not even in tests"):** (6) `atomos-time
serve`, a fourth process with an account of its own, serves NTS and NTP
from a router to its networks, and chrony is gone from every image and
every test -- the test world's time servers are this same server; (7) the
clock at start (the owner, 2026-12-22, the choice left to the
coordinator): the image's date is systemd's `/usr/lib/clock-epoch`, and
the last authenticated time is kept in systemd's
`/var/lib/systemd/timesync/clock` and applied by the time service as it
starts, as systemd-timesyncd applies it -- PID 1 cannot, on atomos
(below). Both are written in *The server* and *The clock at start*.
**Amended 2026-12-23** (the coordinator, after a security review of the
service): every certificate judged before the clock is set counts only
inside its window; every session agreed before the clock was set is
agreed again once it is; the server a key exchange names is checked where
it is read; and what is left is said in plain words. Each is written below
where it applies. **Amended 2026-12-24** (the coordinator, after the
effect run of line J found `time:nts_served` failing on gw-berlin): the
step that first sets the clock takes the whole offset the estimate is
sure of, under a second too, and the clock is marked synchronised only
after it, with what is left within the estimate's uncertainty; the floor
of a second goes from the step and stays for the raise to the time saved.
Written in *The first setting*. **Amended 2026-12-27** (the coordinator's
brief clockdevicewait, after an effect run's capture of 2026-12-27): the
hypervisor's clock is awaited by events, never by a patience or a reading
on a timer -- whether it comes is the kernel's word once the driver's unit
has ended, and udev's naming it wakes the process; written in *Decision*,
where the waiters' second marker is. **Amended 2026-12-27** (the brief
trialnetwork; the coordinator's ruling of 2026-12-26 17:36 on the brief
trialoffline's decision 2, under the owner's rule D-20261226-1701, no
stopgaps): `atomos-time.service` starts without the network -- no
`After=` or `Wants=network-online.target`, which `multi-user.target`
would wait for with it, so that a network that never answers held the
boot and failed a version's trial -- and acts when the network comes: it
hears the kernel's announcements of its routes over netlink, and a route
made has every server waiting after a failed key exchange asked again
without its wait -- 4 s after its last exchange began at the latest --,
its waits started over. Written in *A network that comes late*. ·
**Amended 2026-12-25** (the owner,
voice, 09:26, D-20261225-0926-2: the operators of the preset servers are
not asked; the coordinator's ruling on the reading of their terms that
day): four operators by default in place of three -- PTB, Netnod, BEV and
Cloudflare; TimeNL, whose terms exclude presetting, is gone -- each
preset on its published offer to anybody, taken as RFC 8633's permission.
Written in *Four operators by default*. · **Amended 2026-12-22** by
[decision 0295](0295-the-journal-kept-by-the-clock-as-set.md): a sixth
role, `retain-journal`, keeps the journal for `journal.keep` days by the
clock as the steerer's records say it was set. · **Amended 2026-12-24** (the
owner, D-20261224-1329-4, U1 of his report: "programs learn the clock's
state through a proper interface of the time service, not through
files"; the form, Varlink as the network service has it, the
coordinator's; brief timeinterface): the time service has an interface,
`de.ts13.atomos.Time` -- `Status`, and `Watch`, which answers at once and
again at each change -- served by the synchronising process on a socket
systemd listens on and hands it (socket activation), and asked by
`atomos-time wait`, `status` and `serve` and every other program through
its one client (`atomos-time-interface`). The two marker files the
waiter was woken by, `synchronised` and `unsettable`, and the status
record `/run/atomos-time/status` the server and `atomos-time status`
read, are gone. Before it the text read "No listener ... Nothing answers
on a socket for it", for the reason that ntpd-rs's observation socket,
mode 0666 and bounded by nothing, was its audit finding NTP-041; and the
waiter was woken by the markers and released by the kernel's word alone.
NTP-041 is answered by what the interface may do and by its bounds: it
reads, changes nothing, judges every caller by its user, and never waits
on one. Written in *The kernel's flag is the signal*, *The interface* and
*The server*. · **Amended 2026-12-25** (lane ntpswitch,
the Settings' Date & Time page, M22.128): a program on GLib's main loop,
which may not wait on its main thread (the desktop's rulebook, R12.1 and
R12.4), asks the interface through its own loop's Varlink follower, as
the Settings speak every service of theirs (decision 0217, point 4), and
reads every answer with the interface's one reader
(`atomos-time-interface`'s `wire`); where a watch that answered ends,
as the server ends a watcher fallen behind, it watches again at once --
once in a row, until a watch brings a change, and after that with its
follower's waits, where the one client watches again each time -- so
that a service that ends every watch keeps no page busy. Every other
program asks through the one client. The coordinator ratified this
amendment on 2026-12-25, on the ground of decision 0217's point 4 (the
lane's independent review, finding 1). One re-watch rule without I/O that
both callers drive is roadmap M5.232; until it lands, each of the two
rules names the other where it is written (`client::wait`,
`feeds::TimeWatch`). · **Amended 2026-12-26** (the coordinator's ruling on the fold
of train B onto develop, after the brief raiseunsaid had a path unit
watch a mark file the synchronising process made): the target of the
clock synchronised, `atomos-time-synchronised.target`, is reached by a
waiter with no bound whose success starts it, and no file marks the
clock synchronised, for systemd either. Written in *The target of the
clock synchronised*. · **Amended 2026-12-27** (the coordinator's ruling
on the fold of train P onto train B's line, where P's block `clockjudge`
met B's block `trialoffline`, d3aca3df14f): the updater learns whether
the clock is set from this interface alone, by one path and one word for
the clock in its units (`settable`, `unsettable`), its units keeping
`ProtectClock=yes`; and `trialoffline`'s properties stand on that path,
each held by a named test of `atomos-update`: a verdict the clock does not
decide asks it nothing, so that a machine offline for good still comes to
its verdict on a new version and keeps it; the wait is the minimum's two
minutes only where the version is of an earlier day than the minimum, and
once where nothing can set the clock; and a service that is not there or
does not answer is not known, within the client's bound, never a clock
set. Written in *The updater asks the interface itself*.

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
updater): `atomos-time synchronise`, `steer`, `wait`, `status`, `check` and,
on a machine that serves time, `serve` (M5.155, *The server* below). And
`retain-journal` (decision 0295, 2026-12-22): the journal's files removed
once `journal.keep` days have passed by the clock as set, read from the
steerer's own records of its steps in the journal.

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
- **one step a boot at most, and only before the clock is set**
  (amended 2026-12-22). Until the clock is set after the machine booted,
  a step may be of any size within those dates -- it sets a clock that
  may have been anywhere, a dead battery. The clock is set by that step,
  or by `steer` marking it synchronised (`STA_UNSYNC` cleared), which a
  clock right at boot is, never stepped. From then on every step is
  refused (`Refusal::AlreadySet`) and the controller slews every offset,
  however large. The owner approved on 2026-12-22 that the time service
  may jump the clock only before it first reports it synchronised and
  afterwards only adjusts it gradually -- so that every time read after
  the clock was trusted (a sealed journal's; a certificate's; a log's
  order) lies on one line that never jumps. The
  first text allowed later steps within a summed allowance of 1000
  seconds, the time suspended and a 2000th of the time since; that is
  withdrawn, and with it the steerer's readings of the boot and monotonic
  clocks;
- no floor on the step that sets the clock (amended 2026-12-24, *The
  first setting*): it takes the whole offset, a millisecond's as well as
  a year's;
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
unbounded forward step at startup): the one step is bounded by the
image's dates on both sides, there is none later, and the quorum below is
what keeps a single operator from asking for it. `atomos-time check` says both dates.

The price, stated openly: a clock already set that is then found far off
-- a virtual machine *paused* for long (its kernel sees no suspend, and
QEMU's `kvmclock` resumes where it stopped), a clock whose RTC was reset
while it slept -- is slewed back, never stepped: at the controller's
largest slew, 200 parts per million (ntp-proto's
`slew_maximum_frequency_offset`, within the kernel's 500), a second takes
some 83 minutes and an hour 208 days at the least. Measured after an
8-second pause on 2026-12-22 the slew was slower still: 115 and 21 parts
per million beyond the drift the clock was kept at, on two hosts, as the
slew's start corrects the frequency estimate the jump has just corrupted
(the time service's estimate put the clock 8.68 s behind the
hypervisor's where the host read 7.92 s); that is M5.176's to mend. The
maximum error the controller
states holds the offset still to be slewed, so `atomos-time wait` and
every claim read a clock that far off as unsynchronised, and the journal
and `atomos-time status` say it. chrony with Debian's `makestep 1 3`
behaves the same after its third update, though it slews by the tick
length (`ADJ_TICK`) at up to 83 333 parts per million; a slew by the
tick here is roadmap M5.176, not a step. No hypervisor sets a resumed
guest's clock for it: libvirt's `domtime` does so only through the QEMU
guest agent, which no atomos image ships. A guest paused for an hour so
runs an hour behind, slewed back over 208 days and more, and for all of them
`atomos-time wait` and every claim read it as unsynchronised -- the
updater and the floor judge by no clock that far off; on a virtual machine whose hypervisor's clock is read, that clock is
one of the sources, slewed towards like any other. The slew by the tick
(M5.176, built next by the coordinator's order of 2026-12-22) shortens
the hour to some twelve hours and a second to twelve seconds; stepping
after the first set stays closed (the owner, 2026-12-22).
Whether the clock is set lives in `steer`, so its unit starts once a boot
and is never restarted (no `Restart=`, M5.156): a `steer` that ended --
after a failure no request is known to cause -- leaves the clock
unsteered until the machine boots again, rather than a new one granting a
free step. One started again by hand reads the kernel's mark before its
first request is made -- before `synchronise`, starting, marks the clock
unsynchronised -- and finds the clock set where the kernel marks it
synchronised; else it takes it as not set, as the kernel marks the clock
unsynchronised at every step (`ntp_clear`) until `steer` marks it again.
A `synchronise` started afresh reads the kernel's mark before it marks the
clock unsynchronised itself, as the steerer does, and finds the clock set
where it is marked synchronised (a kernel that will not say counts as
set) or where an earlier process of the boot left the marker `set` in
its runtime directory (amended 2026-12-24: every process marks the clock
unsynchronised as it starts, and one cut off from its sources leaves it
so; the next asked the steerer for a step of a few milliseconds, refused,
once the first step had no floor -- the marker is the synchroniser's own
memory over its restart, no word between two programs; whether the
steerer, which knows the clock is set, should answer it instead is
01-timeinterface's question), else from the steerer's first refusal; it slews from then on, and
judges certificates by the image's dates only while it knows the clock
not set -- never by the kernel's mark of the moment, which a slew of more
than a second also clears.

**The first boot with a dead clock** -- a battery gone flat, the clock at
1970 or at the day it was built, an image older than the certificates
its servers present now. The chain of a server's certificate is judged at
the later of the clock and the image's date (Q-244); a certificate not
yet valid at that moment -- the server's own and the intermediate
authority's that issued it, both issued after the image was built, as
authorities rotate theirs -- is taken while the clock is unsynchronised,
and so is one that ended after the image's date, counted only beside a
second operator (see *Certificates and the clock*). So the first
key exchanges succeed, the quorum steps the clock forward from the
image's date to the present -- the first step since the boot, bounded
only by the image's horizon -- and from then on every certificate is
judged at the true time. What cannot be bootstrapped: a clock past the
image's horizon (the image is out of support); a server whose certificate
ended before the image was built; a root newer than the image's trust store, at any clock --
the store is the image's, and an image is rebuilt before its roots
retire; and a clock far ahead where fewer than two operators answer (the
price under *Certificates and the clock*). The unit tests hold each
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

**Four operators by default** (the owner's addition to Q1, three
operators; amended 2026-12-25): PTB, Germany's national metrology
institute, which keeps its legal time; Netnod, which carries Sweden's
legal time for its regulator; BEV, Austria's national metrology
institute, which keeps its national time scale; and Cloudflare, one name
for its servers worldwide by anycast; all over NTS --
`ptbtime1.ptb.de`, `ptbtime4.ptb.de` (Braunschweig and Berlin),
`sth1.nts.netnod.se`, `gbg1.nts.netnod.se` (Stockholm and Gothenburg,
two sites where the first text named two in Stockholm),
`bevtime1.metrologie.at`, `bevtime2.metrologie.at` and
`time.cloudflare.com`. Each of the seven names' key exchange was checked
on 2026-12-25 at 11:00 UTC with `openssl s_client -connect <name>:4460
-servername <name> -alpn ntske/1 -verify_return_error -verify_hostname
<name>`: TLS 1.3, `ntske/1` agreed, the chain verified against Debian's
trust store and valid for the name. And the time service's own client answered
for each ([measurement 0394](../measurements/0394-the-recommended-time-servers-answer-atomos-s-own-client.md),
from two build machines): every key exchange agreed with eight cookies, a
time proven by its keys from each within 0.7 s, and all seven taken as
agreeing by its selection after 248 and 116 s; the `measurements` stage
asks it again with every release. Agreement is counted per operator
(above): at least two must agree, and more than half of those that answer
-- three while all four answer, two while two or three do -- so an
operator that lies is outvoted, and with one unreachable the other three
still set the clock; one operator alone never does. Cloudflare states
that it does not smear leap seconds; none of the four is known to smear.
An operator that smears is never preset: RFC 8633 section 3.7.1 forbids
smearing on a public server and mixing smeared and unsmeared servers, as
the offsets part for the hours of a smear, and the operators here vote on
leap seconds. `atomos init` writes them (decision 0100,
`atomos_config::choices::TIME_SERVERS`).

*Preset without asking* (amended 2026-12-25). RFC 8633 (BCP 223)
section 6.2 bids a vendor preconfigure only the servers it has
permission to use, and points vendors to servers of their own or a
vendor zone of the NTP Pool. The terms of each operator were read on
2026-12-25 between 08:40 and 09:05 UTC (the reading timesourcesread,
whose report names every page): PTB's page on its time servers,
`zeit.ptb.de`, and its data sheet v1.0 of 2026-02-12; Netnod's pages on
NTS, `netnod.se/nts/network-time-security` and
`netnod.se/netnod-time/how-to-use-nts`; BEV's page *Internet Time
Synchronization* under its metrology service on `bev.gv.at`; Cloudflare's
time services pages, `developers.cloudflare.com/time-services/` with
their terms of service, and its website terms,
`cloudflare.com/website-terms/`; TimeNL's pages, `time.nl`, its vendor
questions among them. **No operator grants presetting in words.** PTB,
Netnod, BEV and Cloudflare each offer their time to anybody, without
registration, and nothing in their published terms excludes a product;
that offer is taken as the permission section 6.2 asks for. This reading
is atomos's own: every distribution the reading examined presets its own
servers or a vendor zone it applied for, and none presets another
operator's NTS servers without an arrangement. The owner decided on
2026-12-25 that the operators are not asked (D-20261225-0926-2), against
the alternative of asking each for its consent before 1.0. TimeNL's
terms exclude presetting its names in a product sold widely, and offer
vendors a name of their own on request, which asking would need: its
servers, `ntppool3.time.nl` and `ntppool4.time.nl`, recommended from
2026-12-20, are no longer recommended.

Should an operator object, or exclude presetting later, the next release
of atomos recommends another in its place. The list is a value of each
project, written into its file by `atomos init`: a project changes it in
one line (`atomos project set time.servers=...`), and its machines take
it with their next update. atomos changes no project's file, so a project
made earlier keeps the servers it was given -- those made between
2026-12-20 and 2026-12-25 TimeNL's among them -- until it changes them;
meanwhile the quorum bears an operator that stops answering, as it bears
one that is down.

*Two certificate authorities, and what they do not give.* PTB's,
Netnod's and BEV's certificates were issued by Let's Encrypt,
Cloudflare's by SSL.com (read 2026-12-25). This is a property of the
default set, said here; the quorum counts operators, never authorities,
and so the property protects nothing on its own:

- *Against a forged answer.* Whoever holds wrongly issued Let's Encrypt
  certificates for two of the three operators it certifies, answers in
  their place and keeps the other two from answering, is two of two
  operators answering, and sets the clock -- within the bounds above: the
  image's dates, the certificates' windows while the clock is not set,
  and slewing alone once it is. It is the threat *What is left* states
  for two keys, with one authority's mistake in place of the keys.
  Cloudflare's other authority changes this only where its answer reaches
  the machine: then two forged operators against two true ones set
  nothing.
- *Against an authority's failure.* Should Let's Encrypt's certificates
  fail for an image -- revoked together, or a root the image's trust
  store does not hold -- three of the four operators fail with them, and
  Cloudflare alone never meets the quorum of two: the clock is then set
  by none of them, as D-20261220-2249's two always available does not
  hold through that failure. A failure of SSL.com's leaves three.

The second authority is kept for what a later rule can build on it
(*Revisit*): agreement that must span two authorities, so that no one
authority's mistake sets a clock, or a default set in which no authority
certifies as many operators as the quorum. A project that names other
servers keeps whatever its own servers' authorities give it.

**The kernel's flag is the signal.** `steer` alone clears `STA_UNSYNC` and
sets the maximum error, and `atomos-time wait` reads them -- as
`timedatectl` and `systemd-time-wait-sync` do -- in place of `chronyc
waitsync`: synchronised when the kernel says so with a maximum error of a
second at most. It looks at them only when something happened that may
have changed them, never on a timer of its own (amended 2026-12-24), as
`systemd-time-wait-sync` does. **Amended again 2026-12-24
(D-20261224-1329-4): the waiter asks the time service, not the kernel,
and no file.** `atomos-time wait` follows the service's interface
(`Watch`, *The interface* below) and is released where it says the clock
`synchronised` -- the quorum met *and* the kernel's mark clear with a
maximum error of a second at most, the same bound, read by the
synchronising process after each round -- and ends at once, with the
status its time-out gives, 3, where it says `unsettable`, with why. A
service started again ends the watch, which the waiter makes again on a
new connection; the socket outlives the process, so its question waits
for the new one's answer. The text before this amendment, kept as
history: the clock set -- a timer on the wall clock
the kernel cancels as it is set (`TFD_TIMER_CANCEL_ON_SET`) -- or the
synchroniser's marker, `synchronised` beside its status record in its
runtime directory, which it keeps while the quorum and the kernel hold the
clock synchronised and takes away as either stops or it stops; watched
by inotify before the first look, so that nothing between is missed, and
the directory's parent too, so that a service started again is followed.
The marker wakes a waiter and releases none: the kernel's word does.
Where nothing the machine reaches can set its clock after all -- no server
to ask, and no hypervisor's clock the kernel holds, a virtual machine's
image on another hypervisor than KVM or on hardware --
the synchroniser knows it, says so once in its journal, and keeps a second
marker, `unsettable`, beside its record (amended 2026-12-24); a waiter
then ends at once with the status its time-out gives, 3, never taken for
synchronised, rather than holding `time-sync.target` and every calendar
timer behind it for its whole wait at every boot. `atomos-time status`
says why: the hypervisor's clock unreached, and its reason. A clock read
later withdraws the marker, and the clock is synchronised as ever.
Whether the hypervisor's clock is there is known by events alone (amended
2026-12-27): the synchroniser starts after the unit that loads KVM's
driver has ended, so the kernel's list of PTP clocks (`/sys/class/ptp`)
says at its first look whether a clock of KVM's is registered -- none is
said at once, and nothing is watched or read after it (a driver loaded by
hand later is read once the service starts again); one the kernel holds
and udev has not named yet is awaited by udev's act, the name made in
`/dev`, told by inotify and watched before the first look, its wait said
once as it begins -- the servers asked and judged meanwhile as ever. An
open clock is read every second, as a reference clock is sampled; a clock
the kernel takes away is let go and looked for anew. The first form
waited ten seconds for udev and looked for the device every second, on
every virtual machine and for ever where none came.
`time-sync.target` is reached the standard way
(systemd.special(7); amended 2026-12-22): `atomos-time-wait.service`, a
oneshot that runs `atomos-time wait` for a bounded time, pulls the target
in (`Wants=`) and orders itself before it, as Debian's
`chrony-wait.service` and systemd's own `systemd-time-wait-sync.service`
do -- on a machine where anything can set the clock (a server it reaches,
or its hypervisor's clock; `settable`, as the claims read it). Where
nothing can, there is no waiter: a wait that can only run out would hold
the target, and every calendar timer behind it, back at every boot. The waiter has none of systemd's default dependencies, so
`multi-user.target` is not held back, and a wait whose time ran out -- a
machine offline at its start -- ends with its own status, 3, which its
unit counts as no failure (`SuccessExitStatus=3`): a boot's assessment
would count it against the version that runs, and a clock no server set
is the world's doing. What orders itself after the target -- the
timers that run on the calendar -- pulls nothing in; what must judge by
the clock at a moment of its own -- the updater, the floor, the claims --
asks `atomos-time wait N` itself, bounded, on every machine, as chrony
marks the kernel's clock as the steerer does. As the clock is never
stepped once it is set, whatever reads it after the target reads a clock
that only moves forward from then on. The maximum error is RFC 5905's
root distance (the dispersion and half the round trip) and the offset
still to be slewed away, so that nothing waits on a clock as set while it
is still that far off.

**A network that comes late** (amended 2026-12-27, the brief
trialnetwork). The synchronising process starts with the machine, after
`nss-lookup.target` -- the machine's own resolver up, where it runs one --
and never after `network-online.target`: `multi-user.target` waits for it,
and on a socket with a link and no DHCP server, or a Wi-Fi not joined yet,
the network is never online, `NetworkManager-wait-online.service` fails
after its minute, and the boot's assessment marks a version on trial bad
for the world's doing (measured on the version before, decision 0078's
amendment of 2026-12-26). Started without a way out, each key exchange
fails and is asked again after 4 s, doubling to 1024 s; the process
therefore hears the kernel too: a socket of route netlink in the groups of
IPv4's and IPv6's routes, made before its first key exchange and waited on
with the servers' sockets (`atomos_time::synchronise::routes`; its unit
given `AF_NETLINK` for it). A unicast route made -- the route of a network
an address was given on, a default route -- has every server waiting after
a failure asked again without its wait, its count of failures started
over, and an exchange under way as the route came asked again so as it
fails -- each no sooner than 4 s after its last exchange began, so that
routes made one after the other ask no server faster than its first wait
would; a server that refused the client keeps its hour. A route taken
away, the kernel's local and broadcast routes of an address, and the
route to a link's own link-local addresses, which the kernel makes on
every link it brings up, change nothing, and announcements lost to an overrun are taken
for a route made. The machine's resolvers are read anew at every key
exchange, as before, so that a lease that names them is followed. The
clock is still set by the one signal, the kernel's mark; the route only
says when to ask.

**The target of the clock synchronised** (amended 2026-12-26).
What is to happen once the clock is set, whenever it is set -- the
minimum's raise ([decision 0078](0078-the-tpm-anchored-minimum-version.md)),
which a clock later than its own wait leaves outstanding -- is wanted by
`atomos-time-synchronised.target`, on every machine, reached once a
start and never by a wait running out. `atomos-time-synchronised.service`
runs `atomos-time wait` with no bound: it follows the interface (`Watch`)
past `unset`, `holdover` and `unsettable` -- which a hypervisor's clock
read later withdraws -- and ends with 0 only once the service says
`synchronised`; `OnSuccess=` the target starts it, which systemd.unit(5)
of systemd 257 has "activated when this unit enters the inactive state",
and a target stays active once reached. The waiter is up once executed
(`Type=exec`), wanted by `multi-user.target`, so that no job of the
boot waits for it, as a oneshot would stay activating and keep the boot
unfinished. A socket away -- stopped, or not there yet -- ends nothing:
the waiter says once that the time service is away, waits for the
socket's directory to change (inotify(7)), and says once that it is
back, so that the journal holds two lines for the whole of it and
systemd, which writes lines of its own for every start it makes again,
starts nothing again. It is started again where it failed for real
(`Restart=on-failure`, after a wait that grows from a second to a
minute, never given up), never where it was stopped, and orders itself
after the interface's socket without wanting it, so that a start of its
own never starts a socket somebody stopped; and it is killed at a stop
(`KillSignal=SIGKILL`). systemd.service(5) of systemd 257 counts an end
by `SIGTERM` -- as by `SIGHUP`, `SIGINT` and `SIGPIPE` -- as a clean
exit, so a stop by it, the machine's or a breaker's, would be a success
and reach the target; the waiter only reads a socket and holds nothing
to put away, so a stop is plainly no success, and a wait that ended
itself with 0 is the only one. Its account and walls are the waiter's of
`time-sync.target`. Why this way: the clock's state has one teller, the
interface (D-20261224-1329-4), and a file the synchronising process kept
for a path unit would be a second way of telling the same state; the
waiter is systemd's own means, `OnSuccess=` on a unit that waits, and
the time service gains no right to start units for it, nor does anything
poll. Before it, as the brief raiseunsaid first had it (the modules'
pages, not this decision): a path unit, `atomos-time-synchronised.path`,
watched `/run/atomos-time/synchronised` (`PathExists=`), a mark the
synchronising process made, and started the target ([measurement
0415](../measurements/0415-a-raise-the-clock-starts-later.md)).

**The interface** (amended 2026-12-24, D-20261224-1329-4; the text
before it said "No listener": a record written whole after every poll
into `/run/atomos-time/status`, read by `atomos-time status`, and nothing
answering on a socket for it, for NTP-041). What the service knows it
says over `de.ts13.atomos.Time`, on atomos's own Varlink ([decision
0136](0136-varlink-synchronous-for-the-network-manager-s-model.md)), at
`/run/atomos-time/de.ts13.atomos.Time`: `Status` -- how the clock stands
(`unset`; `synchronised`; `holdover`, set since the boot and no longer
synchronised; `unsettable`, with why), how far off it is thought and how
surely, from whom (each source's part), and what a server of it says
(RFC 5905 section 7.3) -- and `Watch`, the same at once and, called with
more, again at each change, as the synchronising process publishes it
after each round. systemd listens on the socket from the start of the
boot (`atomos-time.socket`) and hands it the synchronising process, which
it starts at the first connection: a program that starts before the time
service -- the waiter, ordered after the socket alone -- connects all the
same and is answered once the service has started, with no polling.
`atomos-time status` prints the answer; a person and the claims ask it
so. One crate, `atomos-time-interface`, holds its types, their wire
form, its one client and its one server, which atomos-testd's keeper of
the world's clock serves its world's time servers by too.
**Who may ask, and NTP-041.** Anyone on the machine: nothing it says is
secret -- the servers are the image's, the state is what `timedatectl`
tells anyone -- and no method changes anything. The server judges every
connection by the user the kernel names ([decision
0216](0216-a-peer-s-identity-by-its-pidfd.md)): 64 at once, 8 of one
account's, and the people of the machine (user IDs from 1000 on, a
subordinate ID a person maps among them, but not systemd's dynamic
users, 61184 to 65519, which the waiter runs as) 32 together, so that no person
crowds out the system's own callers -- the waiter, the updater, the
server of the clock. A call is 4 KiB at most and parameters are refused;
a connection's calls are answered in order, a few at a time; a watcher
more than four replies behind is cut off; every socket is read and
written without waiting, so the synchronising process never waits on a
caller. Nothing answers on the network.

**The updater asks the interface itself** (amended 2026-12-25, block
`clockjudge`; D-20261224-1329-4, and the owner's D-20261225-0926-5: the
update service may always ask the time service of its machine). Of what
must judge by the clock at a moment of its own, the updater runs no
`atomos-time wait` before itself and reads no kernel's discipline beside
it: `atomos-update` asks `Status` and follows `Watch` by the one client
(`atomos_time_interface::client::wait`) as long as its judgement may wait
([decision 0078](0078-the-tpm-anchored-minimum-version.md) and
[0098](0098-versions-pushed-without-a-management-server.md)), from inside
its units' sandboxes, which see of `/run` the interface's socket and what
the updater's own units left there (§12b). It takes the clock as set where
the service says `synchronised` alone -- `holdover` may be a clock another
moved since it was set. Where nothing the machine reaches can set the
clock (`settable`, judged by the build), its units ask once, the first
answer (`unsettable`), as the service, given every server the project names,
would say "not yet" for the whole wait; the claims still ask
`atomos-time wait N`. How long a caller gives the
service's first answer -- its start where the call started it, and a round
of its own -- is the client's one bound (`ANSWERED_WITHIN`, ten seconds),
which `atomos-time`'s own commands, the updater and atomos-testd's world
read alike.

**Names asked with checking disabled.** A validating resolver judges
signatures by its clock, and a clock far off finds every one invalid: the
names of the servers that would set it could never be resolved (Unbound's
"no clock gate yet"). `synchronise` asks the machine's resolver for its
NTS servers' addresses with the CD bit (RFC 4035 §3.2.2), and for nothing
else (`atomos_time::lookup`). That weakens nothing: the key exchange
proves the server's name with TLS whatever address DNS gave, and a forged
answer leads to a handshake that fails, not to a clock that is set.

**Certificates and the clock** (Q-244, narrowed; amended 2026-12-22 and
2026-12-23): a server's chain is verified at the later of the clock and
the image's date. While the clock is not yet set, the moment it is
verified at may not be the time, so:

- a certificate not valid yet is taken -- a clock far behind would
  otherwise never be set;
- a certificate that ended *after the image's date* is taken as lapsed
  (`atomos_cryptography::tls::Validity::Lapsed`), and its server counts
  only where a second, independent operator agrees with it: wherever the
  operators the controller selected are fewer than two, it selects again
  without the lapsed sources (`atomos_ntp::algorithm::kalman`), so one
  operator -- the quorum where a project names one -- never sets a clock
  on a lapsed certificate, and the hypervisor's clock is never outvoted by
  one;
- every chain judged so, lapsed or not, carries its **window**: from the
  latest start to the earliest end of its certificates
  (`atomos_cryptography::tls::Window`, inside `Validity::Within` and
  `Validity::Lapsed`). Its server counts only for a time inside that
  window -- the local clock and the source's offset -- and a time outside
  it is refused (`atomos_ntp::algorithm::kalman`). A certificate current
  only because the clock is not set, one that ended between the image's
  date and the true time, gives its server no time past that end and none
  before the certificate began, from one operator or from two;
- once the clock is set, every server whose keys were agreed while it was
  not -- lapsed or within its window, its key exchange done or still under
  way -- agrees its keys again, judged by the clock, where an ended
  certificate is ended (`atomos_time::synchronise`);
- a certificate that ended before the image's date is refused even at the
  first key exchange: no clock of this image's ever read a time it was
  valid.

The server a key exchange names for NTP (RFC 8915 section 4.1.7) reaches
the journal and the resolver. It is checked where it is read: an IP
address, or a host name by the one rule every crate holds a host's name
to (`atomos_dns::name::is_host_name`, whose top label is never a number,
so that neither `127.1` nor `0x7f.1` names a host; amended 2026-12-25,
ntpsound), and the answer is refused otherwise.

The owner decided this on 2026-12-22 (voice: "no Roughtime"), against the
alternative put to him the same morning, a Roughtime bootstrap
(draft-ietf-ntp-roughtime) before strict NTS. The reasoning: a clock far
ahead -- a battery-backed clock that failed forward, one set years ahead
by hand -- finds every server's certificate ended, and under the first
text was never corrected over NTS. What the rule admits is a certificate
that was valid at a time this image existed, for a time it was still
valid, and only from two operators at once -- where the first text's
alternative needed one key. chrony's `nocerttimecheck 1` excused every
date of every certificate at the first update, from one server.

The coordinator narrowed the owner's rule on 2026-12-22 (18:46) to a time
before the certificate's end, and on 2026-12-23 to a time inside the
chain's window, for every chain judged before the clock is set, keeping
its purpose: with a clock that runs ahead, the true time lies inside
every current certificate's window, so the narrowing refuses nothing the
rule exists for. The owner's rule itself stands as he decided it: a
certificate that ended after the image's date counts only where two
independent operators agree.

**What is left, in plain words.** The image's date is the only lower
bound a step is held to while the clock is not set: the last
authenticated time, kept where the machine has a pool, only raises the
clock as the time service starts, and bounds no step (*The clock at
start*), and a floor kept beside the minimum version in the TPM is briefed
on its own. So:

- *Two keys, any project.* Someone who holds the private keys of two
  independent operators' NTS certificates that ended after the image's
  date, and who answers the machine's key exchanges and NTP before its
  clock is set, can step the clock back once, to a time inside both
  certificates' validity and not before the image's date. The keys stay
  useful from their certificates' end until the machine runs an image
  dated after it: every update raises the floor. Never forward, never
  past either certificate's end, never before the image's date.
- *One key, a project of one operator.* There a quorum of one sets the
  clock. A key whose certificate ended after the image's date but before
  the true time is enough where the machine's clock at boot reads before
  that end -- a dead battery, a new virtual machine -- since the
  certificate then looks current. A clock that reads the true time finds
  it lapsed, and a lapsed certificate never sets a clock alone. In a
  project of two operators or more, one key alone sets nothing.
- *What it gains.* The clock stays set back for the rest of that boot --
  it is slewed only once set, half a millisecond a second at most -- and
  until the next boot that sets it from servers not answered for by the
  attacker. Meanwhile certificates that ended after that time read as
  current, and signatures and records dated after it as not yet made.

The price, stated openly: a clock far ahead on a machine that reaches
fewer than two operators -- one written, or the others unreachable --
stays wrong until a second operator answers, the hypervisor's clock sets
it, or a person does; `atomos-time status` says each refusal, the journal
says each lapsed admission and each window, and the claims fail.

**Time depends on nothing above it.** No keyring, no vault, no pool: the
client needs the kernel, the links, a resolver and the trust store. The
server's certificate, which the keyring issues, is the serving process's
alone (*The server*): only `atomos-time serve` waits for the keyring, and
a keyring that does not start leaves the machine's clock kept and its
networks unserved.

**Where the build writes it:** `/etc/atomos/time.yaml`, one type the
module writes and the program reads (`atomos_time::configuration`): the
servers in the order they are asked (the clocks of the machines that run
its networks first, `nearby`), the hypervisor and the image's date. The
authority a test's world signs its servers with is no part of it: a test
image tells `atomos-time` of it as every TLS client of atomos's, by
`SSL_CERT_DIR` in a drop-in of the test's over its unit.

## The server (amended 2026-12-22, M5.155)

**A fourth process, with nothing the other three hold.** A machine that
serves time on a network (a network of `role: provider`; Q-263, Q-278:
where it has a domain, a certificate) keeps its clock as every other machine
does -- `synchronise`, `steer`, `wait` -- and serves it with `atomos-time
serve`, under an account of its own, `atomos-time-serve`, with no
capability and an empty bounding set. It holds what the others never see:
the key of the certificate its key exchange presents, and the keys its
cookies are sealed under; the synchroniser, which parses what the internet
sends, holds neither, and the server, which parses what a served network
sends, can move no clock. It binds nothing: systemd binds its sockets
(`atomos-time-serve.socket`), a datagram socket on 123 and a stream socket
on 4460 for each address the machine serves on -- each served network's
own address, and a router pair's shared one (`FreeBind=yes`, so that the
member that does not hold it yet binds it too; decision 0128) -- so an
answer leaves from the address it was asked at, and nothing answers on an
address no network is served on. `IPAddressAllow=` names the served
networks and `IPAddressDeny=any` the rest, said twice with the firewall,
as chrony's `allow` lines were.

**What it answers with** is what the time service knows, followed over
its interface (*The interface*; amended 2026-12-24, D-20261224-1329-4:
before, the status record `/run/atomos-time/status`, read again at most
once a second): `Watch` says, besides the clock's standing and sources,
what a server says of its clock by RFC 5905 section 7.3 -- the stratum it
answers with, the reference ID of its system peer, the root delay and the
root dispersion at the last update (five of the estimate's own standard
deviations at its moment, a bound as RFC 5905 has it -- one deviation
until 2026-12-25, decision 0153's amendment -- grown by PHI to the
synchronisation's -- its moment a reading of the
clock, moved with a step, so that a step never counts as time elapsed;
the estimate's frequency variance is not extrapolated, as that of filters
still starting is no bound: grown so, the record said 7.07 times every
step), that update's time and the leap second
announced -- published by `synchronise` after every round. `serve` keeps
the newest it was told and adds to the root dispersion the clock's
dispersion since the update (PHI, 15 parts per million). The root
dispersion said holds the offset still to be slewed, as RFC 5905's clock
update adds it, so that a clock found far off after it was set -- a
virtual machine paused for long -- reads as far off as it is. While it
holds none -- none said yet, or the service stopped with its socket --
and where the one it holds says the clock is not synchronised, is stale,
is dated more than a second ahead of the clock (taken before the clock
was set back, it would otherwise never grow stale), or puts the root
distance (half the root delay and the root dispersion) past
RFC 5905's MAXDIST, 1 second (section 7.2), is answered with the alarm (leap indicator 3, stratum 0 on the wire), which
no client takes the time from -- a router never serves a clock it does not
know set.

**NTS (RFC 8915)**, its key exchange on 4460 and its time on 123:

- the key exchange's TLS is OpenSSL's, through `atomos_cryptography::tls`:
  TLS 1.3 alone, `ntske/1` required by ALPN (section 4: a client that
  offers other protocols is refused with the fatal
  `no_application_protocol` alert, RFC 7301 section 3.2, and one that
  offers none, with which OpenSSL's server completes the handshake as RFC
  7301 allows, is closed at once), the key agreed in the server profile's
  hybrids first, SecP384r1MLKEM1024 and X25519MLKEM768 -- the latter with
  every atomos client, which offers it first -- and in X25519, P-384 or
  P-256 for a client that offers no hybrid (EX-8; [decision
  0066](0066-post-quantum-key-exchange.md), whose GnuTLS exception goes
  with chrony), on the certificate the keyring
  issues the unit at every start for its names (Q-263) -- as it issued
  chrony's. **Amended 2026-12-25** (M0.129 fix round 1, the review's pair
  5): the classical groups for a client that offers no hybrid, and EX-8's
  clause for the NTS key exchange's clients of a served network (the
  builder's, 2026-12-20 to 2026-12-24), are superseded by Q-411 and roadmap
  M4.23 (the owner's voice, 2026-12-13), the owner's word over the
  builder's: what atomos provides is served only in its strongest form,
  the hybrid alone, and a client that cannot do it does not connect. The
  code serves the classical groups until M4.23, where
  `policy::NTS.server_groups` and EX-8's clause change;
- the request's records read by section 4.1: Next Protocol Negotiation,
  critical, naming NTPv4; the AEAD algorithms, the first of the client's
  the server has chosen (`AEAD_AES_SIV_CMAC_256`, which section 5.1 makes
  mandatory, or `AEAD_AES_SIV_CMAC_512`); an unrecognised critical record
  answered with Error 0, a malformed request with Error 1; Server and Port
  Negotiation not answered, as the time is served on the address asked;
- **cookies sealed under a rotated key set** (section 6, its recommended
  form): a cookie is the key's identifier, a nonce, and the algorithm and
  both session keys sealed under the key with `AEAD_AES_SIV_CMAC_512`, the
  identifier its associated data. A key of 64 bytes is made every 24 hours
  from the cryptography library's randomness, and the seven before it still
  open the cookies they sealed -- a week -- older ones answered with the
  negative acknowledgement (`NTSN`), after which a client agrees keys
  again. The set lives in the process alone and is never written: a
  restart, or a router pair's failover to the member that holds another
  set, costs each client one key exchange, as section 6 allows;
- a time request with an NTS cookie is opened with the cookie's keys, its
  authenticator verified, and answered sealed under the server-to-client
  key, its one unique identifier back -- the one it carries in the clear,
  as section 5.7 asks; a request with none, more than one, or one inside
  the seal is dropped, as an answer that echoed them would be longer than
  the request -- and one fresh cookie for each cookie and placeholder it
  carried, eight at most (as many as a client keeps) and as many as the
  request's length has room for, counted before any is sealed, so a
  request costs at most eight seals whatever it carries; one whose cookie
  or authenticator does not open is answered with the negative
  acknowledgement. Every answer passes one bound: one longer than its
  request is dropped, so the server amplifies nothing (section 5.7);
- **without a certificate** -- a machine whose instance has no domain
  -- the unit is handed NTP's datagram sockets alone
  and no credentials, and the server reads none: it answers NTP plain,
  and a request over NTS with the negative acknowledgement, as section
  5.7 bids for a cookie it cannot open (no key exchange ever handed out
  its keys); that tells a client holding cookies of an earlier run to
  agree keys anew at once, and amplifies nothing.

**The reference ID, and one departure from RFC 5905.** An answer names
the server the machine follows by its reference ID (section 7.3): an IPv4
address itself; of an IPv6 address, the RFC takes the first four bytes
of its MD5. MD5 is computed in atomos for CHAP's response alone (A-7,
EX-5), so atomos takes the first four bytes of the address's SHA-256 --
accepted by the coordinator on 2026-12-22: the value is opaque, compared
for loop detection alone. atomos's client makes that comparison (RFC
5905's loop check, built with this slice): an answer whose reference ID is
that of the address the request left from is a server that follows this
machine, and is not taken. Between atomos's own machines it holds for both
families. A foreign server that computes MD5 cannot recognise a loop
through an atomos server over IPv6, nor atomos one through it -- a loop
that does not arise, as atomos serves its own networks and follows
operators' servers, never a machine it serves.

**Plain NTP beside it** (Q-263: "beside it an ordinary NTP server as the
fallback for devices that cannot speak NTS"): a request without NTS's
fields is answered as RFC 5905 answers it, unauthenticated, in its own
version, 4 or 3, and no longer than the request. atomos's own machines never ask so (Q-243): their
synchroniser speaks NTS alone. Anything that is no client's request --
another mode, the control and private modes 6 and 7, a short packet -- is
dropped unanswered.

**Its bounds.** The firewall's per-source limits (60 time requests and 30
key exchanges a minute) are the one rate limit, written once; the server
bounds itself where only it can: 32 key exchanges at once and 4 of one
peer's address, each finished within 10 seconds or closed, and a key exchange's request of 1024 bytes
at most -- RFC 8915 sets no bound; an honest request is some twenty bytes,
and one that names a server some 255 more.

**The test world serves the same way.** Its time servers are `atomos-time
serve`, the program a router runs, started by the test daemon as a
transient service and socket of systemd's in each of the world's network
namespaces, with the world's certificate as its credentials; it reads a
record the test daemon writes, which says the prober's clock is
synchronised at stratum 1, while the daemon holds the prober's clock to
the true one -- the harness's on the virtual clock (decision 0132), the
hypervisor's, `/dev/ptp_kvm`, on the real clock. So no test asks another
implementation, and every test of a machine's clock tests this server too.

## The first setting (amended 2026-12-24)

**What was found.** The owner's words of 2026-12-22 are "jump only
before it first reports synchronised". The first text added a floor of
its own: no step under a second, less slewed. The controller stepped
only an offset over a second, and told the kernel the clock synchronised
with the first estimate the quorum agreed on, whatever was left to slew
-- counted in the maximum error the kernel was given (the estimate's
dispersion, half its delay and the offset still to slew). A slew runs at
200 parts per million at most, so an offset under a second took up to
5000 s to go. A guest's clock starts from the RTC's whole seconds, up to
a second off the hypervisor's: on line J's effect run gw-berlin started
1.02 s off and gw-hamburg 0.22 s. Berlin's maximum error stood above a
second, so `atomos-time wait` (which waits for a maximum error under a
second) waited 123 s where it had waited 8, and the root distance its
server gave flapped about the one second past which a server answers
that it is unsynchronised (`time:nts_served`, red). Hamburg was marked
synchronised at once with a maximum error of 220 ms, which it took
1100 s to slew away. chrony, replaced by the same decision, slewed such an
offset by the kernel's tick in seconds and hid it.

**What holds now.**

1. **The first setting waits for an estimate worth it.** The filter's
   gate stays: an offset is acted on once it lies past twice the
   estimate's standard deviation. Before the clock is set since the boot,
   every such offset is stepped, whole -- no share of the uncertainty
   left, no floor -- by the boot's one step. The clock is marked
   synchronised only after that step was made, with what is left of the
   offset within the estimate's uncertainty; an offset already within it
   is not stepped, and the clock is marked synchronised with it counted
   in the maximum error. A step the steerer refuses or that may not have
   been made leaves the clock marked unsynchronised, as before. Measured
   in the guest test of the controller (hypervisor clock read once a
   second): a guest 0.22, 0.6 or 1.02 s off is stepped by it at the first
   reading the filter trusts and marked synchronised right after, its
   maximum error 2 to 3 microseconds from then on, where it was 220,000,
   600,000 and 1,020,000 microseconds slewing away before
   (`a_guest_under_a_second_off_is_stepped_once_and_said_synchronised_after`,
   and a property over any offset up to five seconds either way,
   `no_offset_a_guest_starts_with_is_left_in_its_maximum_error`). The steerer
   takes a step of any size within the image's dates; the floor of a
   second stays for the raise to the time saved, where less is left to
   the step.
2. **Where servers alone keep the clock**, the same rule: their combined
   estimate is stepped whole at the first agreement of the quorum. The
   moment of the first setting does not change -- it was and is the first
   estimate the quorum agrees on -- only how right the clock is when it
   is marked synchronised. Measured on the QEMU time tests below.
3. **A step back before the first setting.** A clock up to a second ahead
   is now stepped back by it before it is set, where it was slewed. What
   ran before read the clock as it was: each bears a step back, as it
   bore one of more than a second, which the first text already allowed:
   - *the journal*: an entry is stamped by the wall clock and by the
     boot's monotonic one; `retain-journal` dates an entry stamped before
     a step by its monotonic stamp and the step's record, and one after
     by its stamp (decision 0295) -- tested for 1 microsecond, 0.22, 0.6
     and 1.02 s back (`a_step_back_under_a_second_dates_what_came_before_it_back_by_it`);
     journald itself rotates its file at a stamp earlier than its last,
     as at any step back;
   - *the brake's ledger*: what passed since an entry is the least of
     the wall clock, the boot's clock and the TPM's, so a clock set back
     lengthens a window and never shortens one (decision 0097) -- tested
     for the same steps (`a_step_back_before_the_clock_is_set_only_lengthens_a_window`);
     across boots the wall clock counts only where NTS set it both times,
     which it had not before the first setting;
   - *timers*: systemd re-arms every realtime timer at a change of the
     clock (`TFD_TIMER_CANCEL_ON_SET`); a calendar event that fell in the
     second stepped back over may run a second time, as at any step back
     -- monotonic timers are not moved;
   - *certificates judged*: every certificate judged before the clock was
     set is judged again once it is (*Certificates and the clock*), so a
     second's difference at its edge is judged again by the clock as set.
4. **A set clock found far off later** -- a paused machine resumed --
   stays slewed: roadmap M5.176 (slewing by the kernel's tick) is its
   own, and nothing here changes it.

## The clock at start (amended 2026-12-22)

**What the owner decided** (2026-12-22, the choice left to the coordinator:
"the best and cleanest solution, stable, secure, no tape"): the time
service keeps the last true time on the disk through systemd's own
mechanism, written at bounded intervals and at shutdown, only while the
time is authenticated, so that a machine starts at worst with the time it
was switched off.

**What systemd's mechanism is, and where it falls short on atomos.**
systemd(1), *System clock epoch*: PID 1 advances the clock to the latest of
its own build time, the modification time of `/usr/lib/clock-epoch` and
that of `/var/lib/systemd/timesync/clock` -- and does so only as it
starts: in the initrd and right after it switched root (systemd 257,
`src/core/main.c`, `clock_apply_epoch()` in `src/core/clock-warp.c`). On
atomos `/var` is then the writable layer in memory, and the pool that
keeps a place across starts is imported later ([decision
0094](0094-one-state-model.md)): PID 1 never sees a saved time. systemd's
own answer for that case is systemd-timesyncd's: the time service applies
the file as it starts. So:

- **The image's date is `/usr/lib/clock-epoch`** (Q-244's decided
  `clock-epoch`, built here): its modification time the image's date, the
  `epoch` of `time.yaml` (Q-277). PID 1 never starts the clock before it,
  in the initrd and after it alike.
- **The last authenticated time is `/var/lib/systemd/timesync/clock`**,
  systemd's file in systemd's form (an empty file whose modification time
  is the time). `synchronise` touches it while the clock is synchronised
  -- set from sources that met the quorum, and the kernel's maximum error a
  second at most -- at most every 60 seconds (systemd-timesyncd's
  `SaveIntervalSec=`) and as it stops, and only with a time within the
  image's dates. It is a kept place of the state model where the machine
  has a pool, one the clock never waits for (no `StateDirectory=`, an
  optional `ReadWritePaths=-`): a pool that did not import leaves the file
  in memory, never the machine without its clock.
- **Applied as the time service starts**: `synchronise`, before its first
  key exchange, asks the steerer to **raise** the clock to that time -- a
  request of its own, forward only, at most once a boot, only before the
  clock is set, only to a time within the image's dates; it is not the
  boot's one step, and it leaves the clock marked unsynchronised. The
  first authenticated time then steps the clock once, as before.

The saved file has one writer and one reader, both the synchroniser's,
and nothing else reads it: systemd-timesyncd is in no image, and PID 1,
which would, never finds it (above).

**The coordinator's ruling (2026-12-23).** The brief asked for the saved
time through systemd's own mechanism and no second one beside it; the
raise is the time service applying systemd's file, and the coordinator
ruled it the way, for two reasons:

- **Measured, beside the source.** On the QEMU tier's second starts of the
  saved-time tests (`clocked.rs`, four machines whose pool held the file
  written at their first start), PID 1's journal says each time only
  "System time advanced to timestamp on /usr/lib/clock-epoch", never the
  saved file's: as `clock_apply_epoch()` reads it, before the pool is
  imported. Only the raise brought each clock to its saved time.
- **Bounded as systemd bounds it, and no more.** One writer, the
  synchroniser, and one reader, the synchroniser as it starts; a time
  within the image's dates alone, written and raised to; the raise once a
  boot, before the clock is set, and forward only.

What a wrong or forged file can do at most: raise the clock, once, to a
time no later than the image's horizon. It never moves the clock back, it
grants no step the synchroniser could not already ask for, and the time
servers correct it at the first authenticated answer -- the threats below.

**What it does not cover, stated openly.** A machine without a pool, or
whose pool opens late or not at all, finds no saved time and starts at the
image's date (`clock-epoch`) at the earliest -- a battery gone flat then
costs the time since the image was built, until the first authenticated
step. And on every machine, everything written before the raise -- the
initrd's lines, the early boot's journal up to the time service's start --
carries the earlier time, the firmware's clock or the image's date, not
the saved one: the raise moves the clock forward, it does not rewrite what
was stamped before it. A retention or an order that counts time must know
that the boot's first entries may lie before the saved time, and before
the true time by as much as the machine was off. Measured on the QEMU
tier (2026-12-23, a dead battery after 91 days): the raise and the one
step held, and journald's 90-day retention (`journal.keep`) then removed
the boot's entries stamped before the step together with the boot before
-- which retention settles, not the clock; the test that reads the boot's
whole journal waits for it, ignored with that reason.

**The threats, stated openly.** A saved time rolled back (an old copy of
the pool restored) raises the clock less, or not at all: no lock-out, the
first authenticated step corrects it. A saved time in the future can come
only from a writer of the file -- the synchroniser, which writes the
kernel's clock and only within the image's dates, or whoever writes the
pool offline -- and is bounded by the image's horizon; the clock raised to
it is stepped back by the first authenticated time, which the raise leaves
granted, and certificates are judged meanwhile as on a clock that runs
ahead (*Certificates and the clock*: lapsed ones beside a second operator,
for a time before their end). The raise gives the synchroniser no power it
did not have: it could already ask for the boot's one step, within the
same dates. What remains: a clock raised into the future on a machine
that reaches fewer than two operators and no hypervisor's clock stays
there until one answers -- the price already stated for a clock that runs
ahead.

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
- **The server in the synchronising process** (one process for the
  network, as chrony and ntpd-rs have it). It would hand the process that
  parses the internet the key of the router's certificate and the cookie
  keys, and the process that parses a served network's packets the
  steerer's socket: two attack surfaces in one account.
- **One wildcard socket and `IP_PKTINFO`** for the answer's source
  address, as chrony does. A socket per served address, bound by systemd,
  answers from the address asked by construction and listens on no
  address no network is served on.
- **The cookie keys shared by a router pair's members**, through the
  vault. A failover costs each client one key exchange without it; a key
  distribution would be a secret moving between machines for a saving of
  one handshake.
- **PID 1 alone applying the saved time**, as the brief of 2026-12-22
  assumed. It reads the file only as it starts, before atomos's pool is
  imported (*The clock at start*); it would never read one.
- **The steerer keeping the saved time.** It would give the process that
  holds `CAP_SYS_TIME`, a user of the moment, a place on the disk, and the
  file nothing the synchroniser does not already decide.
- **Asking each default operator for its consent, and TimeNL for a name
  of atomos's own** (nick-bericht r57-2, option (a); 2026-12-24). What RFC
  8633 section 6.2 reads most strictly as asking; the owner decided on
  2026-12-25 that the operators are not asked (D-20261225-0926-2).
- **Servers of atomos's own, or a vendor zone of the NTP Pool** (RFC 8633
  section 6.2's own pointers, and what the distributions do). atomos runs
  no time servers, and no NTS pool exists outside experiments: the Pool's
  vendor zones speak no NTS, and sectime.org's terms exclude presetting.
- **DFM (Denmark's national metrology institute) as the fourth.** Open to
  anybody and silent on presetting as BEV is, but one name and Let's
  Encrypt's certificate again, where Cloudflare's adds a second authority.
- **Meta's NTS service, and others named in the reading** (2026-12-25).
  Meta smears leap seconds on its public NTP; the Observatoire de Paris
  asks regular users to tell it, FAU's terms ask a network of more than
  three machines to run its own server, NIC.br serves Brazil first, and
  NIST, NPL and METAS serve no NTS.
- **Each server of no known operator always a voice of its own** (the
  third cut). Beside known operators, three routers of one site that are
  wrong together outvote two operators that agree, and two addresses of
  an attacker's make two lying operators of five a majority.

## Consequences

- `atomos-time` is the seventy-second crate (CONTRIBUTING §5): a program on
  the target, depending on nothing from the build side.
- `atomos-publicsuffix` is the seventy-third: the Public Suffix List's one
  reader, a leaf both `atomos-dhcp` and `atomos-time` depend on.
- The steerer takes its socket from systemd as its standard input
  (`StandardInput=socket`), as every socket the unit builder writes is
  handed, and names its caller through
  `atomos-peer` (decision 0216) -- `User::of`, the uid the kernel recorded
  as the peer connected, compared with the socket's owner -- never by
  reading the credentials itself (amended 2026-12-22). The socket is the
  owner's alone (`SocketUser=`, mode 0600), so the user is the whole
  judgment: `Caller`, which judges a caller's unit or session, is for a
  socket several units may open.
- **One keeper on every machine** (amended 2026-12-22, M5.155): every
  machine keeps its clock with the time service, and a machine that serves
  time on a network serves it with `atomos-time serve` beside it. chrony is
  in no image and no test. Between the client slice and the server slice a
  machine that served time kept chrony, client and server, and every
  other ran the time service; that split ended with M5.155, which lands in
  the same line as M5.156, so no released image had two time services.
- **The units** (M5.156): the steerer's socket and service -- its unit
  started once a boot, by `Restart=no` and a start limit of one
  (`StartLimitBurst=1`, `StartLimitIntervalSec=infinity`, which only
  `systemctl reset-failed` lifts); the synchroniser, which may read the
  clock's discipline but not set it (`SystemCallFilter=@clock` with
  `ProtectClock=` left out, and no capability, so the kernel refuses every
  change); and the waiter. On a KVM guest `modprobe@ptp_kvm` loads the
  hypervisor's clock and a udev rule gives `/dev/ptp*` to the group
  `atomos-time`, read-only, as the device is otherwise root's. The image's
  date the build writes is the Debian archive's date (Q-277), and where
  none is known Debian 13's release (`atomos_config::debian::RELEASED`).
- The client slice built `synchronise`, `steer`, `wait`, `status` and
  `check`; the server slice (M5.155) builds `serve`, its unit and account,
  the cookie key set, the claims of a serving machine, the test world's
  servers, the clock at start, and takes chrony out of every image and
  every test. Both land in one line: a router serves time to its networks,
  and the test world needs an NTS server of its own before chrony can
  leave it.
- Measurement 0141 measures the alternatives the owner's standard asks
  for (time to the first synchronisation, traffic, processor and memory,
  a day's offset against the hypervisor's clock, kernel against user-space
  receive timestamps, a router pair's failover) once the units exist.

**Revisit:** when Statime 2.0 is released stable; whether paused virtual
machines need their own signal to the steerer; the operator rule if a
project names servers of one operator under two registrable domains;
the default operators when one of them objects, changes its terms, or
stops serving NTS, or when an operator grants presetting in words; and
whether agreement should also span two certificate authorities, or the
default set hold no authority behind as many operators as the quorum
(*Two certificate authorities*).
