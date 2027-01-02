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
its waits started over. Written in *A network that comes late*.
**Amended 2026-12-29** (roadmap M5.179, the block clockfloor; the
coordinator's ruling of 2026-12-23 on the brief clockfloor, after
timeservice's fix round 2): **the floor of an unset clock is the latest
time the machine vouches for** -- the later of the image's date and the
time its clock read once the quorum set it, kept in a TPM NV index beside
the minimum version, `NvIndex::Vouched` ([decision
0094](0094-one-state-model.md)'s table) -- for every step and raise and for
the certificates judged before the clock is set alike. Kept by the steerer,
the one process of the service given the TPM; never on a pool, as the clock
never waits for one ([decision 0094](0094-one-state-model.md)). Written in
*The floor the machine vouches for*. ·
**Amended 2026-12-30** (roadmap M5.179, the block clockfloor's third fix
round; the coordinator's ruling of 2026-12-30 after foldtrainmends35's
security review, which rated the hour held on the synchronising process's
word high): **the steerer holds the clock to its own hour before it keeps
a time, and caps what it keeps** -- an hour of the boot's time
(`CLOCK_BOOTTIME`) since it started and since its last step or raise, the
kernel's mark seen at every request between, a day for the boot's first
record after a step more than a day past where the boot began; and no
record further than where its hold began, the boot's time since and the
most it lets the clock be slewed in it. The synchronising process's own
hour is only the moment it asks. A refused key exchange of an unset clock
whose floor lies past the image's date names the record and the way back.
Written in *The hour held*, *The cap* and *A synchronising process taken
over*. ·
**Amended 2026-12-30** (the owner, D-20261224-1329-4, U1 of his report of
2026-12-24: "programs learn the clock's state through a proper interface
of the time service, not through files"; the form, Varlink as the network
service has it, the coordinator's; the brief timeinterface, laid onto cut
3): the time service has an interface, `de.ts13.atomos.Time` -- `Status`,
and `Watch`, which answers at once and again at each change -- served by
the synchronising process on a socket systemd listens on and hands it
(`atomos-time.socket`, socket activation), its connections taken through
atomos-serving's one core, and asked by `atomos-time wait`, `status`,
`trusted` and `serve`, by the updater's check of the minimum version and
by every other program through its one client (`atomos-time-interface`).
The status record `/run/atomos-time/status` and its crate,
`atomos-time-record`, and the two marker files the waiters were woken by,
`synchronised` and `unsettable`, are gone; so is the path unit
`atomos-time-synchronised.path` that watched the first of them (cut 3,
the brief raiseunsaid): `atomos-time-synchronised.target` is reached by a
waiter with no bound whose success starts it. A service that cannot be
reached, or gives no answer within the client's bound, is an error of its
own, never a clock set, and every wait has its deadline. Before it the
text read "No listener ... Nothing answers on a socket for it", for the
reason that ntpd-rs's observation socket, mode 0666 and bounded by
nothing, was its audit finding NTP-041; and the waiter was woken by the
markers and released by the kernel's word alone. NTP-041 is answered by
what the interface may do and by its bounds: it reads, changes nothing,
counts every caller by its user, and never waits on one. Written in *The
kernel's flag is the signal*, *The target of the clock synchronised*, *The
interface* and *The server*. ·
**Amended 2026-12-31** (the coordinator, 2026-12-31, after a security
reading of the selection, finding of severity medium): **the time the
agreeing operators give is held within the span they agree in** -- an
operator agrees by the intersection of its servers' intervals, but each
server's own offset weighed in the combination, so a lying operator's
server of small uncertainty whose interval only met the span set the
clock up to 0.25 s past the honest operator's interval. Written in
*Agreement is counted per operator*. ·
**Amended again 2026-12-31** (the coordinator, 2026-12-31, after the
year-before clock test of the block timefirstanswer waited 16.5 s with
two operators' overlapping answers in hand, and a security reading of
the first form): **an operator whose centre lies outside the agreed span
vouches for the time the others give where every centre in the span
lies within one of its standard deviations of its own; it agrees, and
gives no time** -- RFC 5905's count of centres outside counted the wide
one of two honest operators against the span wherever its centre fell
outside the narrow one's whole interval. Written in *Agreement is
counted per operator*. ·
**Amended a third time 2026-12-31** (the coordinator, 2026-12-31, after
the same reading found an older hole, finding foldtrainsys3-2, bounded):
**a time is set only where a majority of the operators' intervals
covers it** -- a span RFC 5905's select finds allowing for wrong
operators may hold a gap, and a liar's certainty set the clock where no
honest interval reached. Written in *Agreement is counted per
operator*. ·
**Amended 2026-12-29** (the coordinator's ruling of that day on the
clientdns review): a machine whose own resolver asks every name of the
project's resolvers over TLS asks them itself for its servers' names,
over TLS, their chain judged by the rule of *Certificates and the clock*.
Written in *Names over TLS*. ·
**Amended a fourth time 2026-12-31** (the owner, voice, 2026-12-25
09:26, D-20261225-0926-2: the operators of the preset servers are not
asked; his leave for TimeNL's, D-20261229-1147-17; the coordinator's
ruling D-20261230-1800): **five operators by default in place of three**
-- PTB, Netnod, BEV, TimeNL and Cloudflare, nine servers -- TimeNL's on the
owner's leave, the others each on its published offer to anybody, taken
as RFC 8633's permission. Written in *Five operators by default*. ·
**Amended a fifth time 2026-12-31** (the coordinator,
D-20261230-0038-3: a new unit brings its own confinement profile, never
a row of the unprofiled units):
the waiter with no bound, `atomos-time-synchronised.service`, runs under
its own `AppArmor` profile, enforced, loaded before it by its own loader;
before, the brief timeinterface had entered it as a debt row. Written in
*The target of the clock synchronised*. ·
**Amended 2026-12-29** (the coordinator's ruling on the long
run's crash test, roadmap M0.78): a crash of one service must never leave
a machine without a clock until the next boot. The steerer keeps what it
granted outside its process, before the grant takes effect, and is started
again after a failure; the waiter is started again too. Written in *The
steerer's grants across a crash*. ·
**Amended 2026-12-22** by [decision
0295](0295-the-journal-kept-by-the-clock-as-set.md): a sixth role,
`retain-journal`, keeps the journal for `journal.keep` days by the clock
as the steerer's records say it was set. ·
**Amended 2026-12-29** (block timerefusals, M5.277, the coordinator's
ruling and RFC 8915 sections 4.1.5 and 4.1.7): a server a key exchange
names may be written absolute, with one final dot, and is taken
relative; the server answers a request of no algorithm it has with an
empty list and no keys, and refuses End of Message or Next Protocol
Negotiation without its critical bit. Written in the paragraphs on the
key exchange's server name and *The server*. ·
**Amended 2026-12-31** (block timeinterface, timerefusals' part of the
interface, M5.277): the interface's one reader (`atomos-time-interface`'s
`wire`) refuses a root delay or a root dispersion below zero, each a
length of time (RFC 5905), so that none lowers the root distance a clock
is judged by; the offset stays signed. A connection past its account's
share is closed as it came by atomos-serving's one core, never answered
`PermissionDenied`: the core is the one form for every server of the
interface ([decision 0381](0381-atomos-reactor-the-one-i-o-engine.md)),
and a caller it does not take is written nothing. Written in the
paragraph *Who may ask, and NTP-041*. ·
**Amended 2026-12-25** (lane ntpswitch, the Settings' Date & Time page,
M22.128): a program on GLib's main loop, which may not wait on its main
thread (the desktop's rulebook, R12.1 and R12.4), asks the interface
through its own loop's Varlink follower, as the Settings speak every
service of theirs (decision 0217, point 4), and reads every answer with
the interface's one reader (`atomos-time-interface`'s `wire`); where a
watch that answered ends, as the server ends a watcher fallen behind,
the follower watches again at once, as it calls again every stream that
ran (decision 0217 as amended 2026-12-24) and as the one client watches
again until its deadline; the page says nothing of the first such end in
a row, and where the new watch ends again before it brought a change,
its row says the service does not answer. Every other program asks
through the one client. The coordinator ratified this amendment on
2026-12-25, on the ground of decision 0217's point 4 (the lane's
independent review, finding 1); laid on decision 0217's follower as
amended 2026-12-24, the page watches again at once each time, where the
lane's first form watched again at once only once in a row. One re-watch
rule without I/O that both callers drive is roadmap M5.232; until it
lands, each of the two rules names the other where it is written
(`client::wait`, `feeds::TimeWatch`).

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

- no step lands before the image's date (Q-244) -- nor, amended
  2026-12-29, before the latest time the machine vouches for, where that
  is later (*The floor the machine vouches for*);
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
What `steer` granted this boot -- whether the clock is set, how far it
was raised -- it keeps in a mark of its own under `/run`, written before
the grant takes effect, so that a `steer` started again after a crash
grants nothing a second time (amended 2026-12-29, *The steerer's grants
across a crash*; until then its unit started once a boot and was never
restarted, which left a machine whose steerer crashed without a clock
until the next boot). One started again reads the kernel's mark before its
first request is made -- before `synchronise`, starting, marks the clock
unsynchronised -- and finds the clock set where the kernel marks it
synchronised; else it takes it as not set, as the kernel marks the clock
unsynchronised at every step (`ntp_clear`) until `steer` marks it again.
A `synchronise` started afresh reads the kernel's mark before it marks the
clock unsynchronised itself, as the steerer does, and finds the clock set
where it is marked synchronised (a kernel that will not say counts as
set) or where an earlier process of the boot left the marker `set` in
its runtime directory (beside its status record until 2026-12-30, when
the record went; amended 2026-12-24: every process marks the clock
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
agree elsewhere. The time they give is held within the span they agree
in (*amended 2026-12-31*): each server's own offset weighs in the
combination, so one of an operator that agrees may say a time outside
it, and a lying operator's server of small uncertainty would otherwise
pull the clock past the honest operator's interval.

(*Amended again 2026-12-31*, the coordinator.) An operator whose centre
lies outside the span RFC 5905's select finds, but within one of whose
standard deviations (`vouching_statistical_weight`) every centre in the
span lies, **vouches for the time without giving it**: it is no centre
counted against the span, it counts for the majority and the quorum, and
it is no part of the combination -- the time is held within its core as
well as the span. The leap second is voted by every operator that
agrees, so that one giving the time alone decides none: of two, a leap
is taken only where both say it. A source whose certificate had lapsed
needs a second operator that gives the same time, not one that vouches.
A span holds one centre at least: two operators that only touch, or
meet beside both their centres, still set nothing; an interval wider on
a side than `maximum_source_uncertainty`, 0.25 s, neither counts nor
vouches. What it admits stays within today's reach: the case only
vouching sets lies within one honest standard deviation of the honest
centre, while RFC 5905's select alone let one lying operator reach 0.625
of the honest round trip while filters start (a starting filter's
deviation is half its round trip) and the honest interval's edge once
they are stable; of two operators, every case it set is set the same
(of more, an operator it counted outside may now vouch, which only
narrows where the time is held). About a third of
honest pairs of unequal width still wait for a later answer, as before:
two honest centres differ by about the wide one's deviation, normally
distributed, so the narrow centre lies within one of it two times in
three (68 %, 67.5 % for the year-before pair's ratio of 0.18) -- the
rest, 32 %, is no fault. Before, such pairs waited until a later answer
happened to fall inside the narrow interval: 16.5 s in the year-before
test of 2026-12-31.

(*Amended a third time 2026-12-31*, the coordinator.) **The time set
lies where a majority of every operator counted covers it with its
interval** -- two of three, three of four, both of two; every operator
the selection counted, not only those that give the time, so that a
liar does not pick the electorate. The combined time, held as above, is
moved to the nearest point of that hold a majority covers; where the
hold holds none, to the nearest such point of the span -- whose ends
always are, as `m - f` intervals overlap there and `2f < m` -- and the
vouchers' cores yield to it; its variance grows by the square of the
move. With one voice lying, the time so lies in an honest operator's
interval -- the servers of no known operator are one voice, and where a
liar stands behind them as well as its own operator it has two, as
before -- and the cover refuses nothing the selection took: no liar
keeps the clock unset by sitting where one honest interval does not
reach. What it bounds and no more: a liar beside an honest operator
whose path is held back sets the time within that honest interval --
0.4 s in the case found, the delayed path's own bound; and a liar that
moves from one side to the other between polls swings a running clock
across the honest intervals' extent, up to the width of two of them,
not one (honest [-10, 10] and [-1, 30] ms: -10 ms, then 30 ms), as
before this amendment. A span RFC 5905's select refuses -- an honest
operator held back so far that its own deviation no longer holds the
other's centre -- is still refused; the next poll decides.

An operator is the **registrable domain** a server is named in: its public
suffix and one label more, by the Public Suffix List as Debian's
`publicsuffix` installs it (`/usr/share/publicsuffix/public_suffix_list.dat`;
the `time` module adds the package with the image integration, M5.156, as
the DHCP client's search-domain check needs it too, roadmap M21.8;
*amended 2026-12-31, publicsuffixfile, D-20261229-0227: on an image whose
base is laid from the recipes the base line's libpsl recipe lays the file
at that path from its signed release, the list the library compiles in;
`atomos_publicsuffix::LIST` names the path*), read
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

**Five operators by default** (the owner's addition to Q1, three
operators; amended 2026-12-25 and 2026-12-31): PTB, Germany's national
metrology institute, which keeps its legal time; Netnod, which carries
Sweden's legal time for its regulator; BEV, Austria's national metrology
institute, which keeps its national time scale; TimeNL (the Netherlands:
SIDN Labs with VSL), whose servers take UTC(VSL), the Netherlands' legal
atomic time, as their primary source (time.nl, read 2026-12-20); and
Cloudflare, one name for its servers worldwide by anycast; all over NTS
-- `ptbtime1.ptb.de`, `ptbtime4.ptb.de` (Braunschweig and Berlin),
`sth1.nts.netnod.se`, `gbg1.nts.netnod.se` (Stockholm and Gothenburg,
two sites where the first text named two in Stockholm),
`bevtime1.metrologie.at`, `bevtime2.metrologie.at`, `ntppool3.time.nl`,
`ntppool4.time.nl` and `time.cloudflare.com`. Each of the seven names
other than TimeNL's had its key exchange checked on 2026-12-25 at 11:00
UTC with `openssl s_client -connect <name>:4460 -servername <name> -alpn
ntske/1 -verify_return_error -verify_hostname <name>`: TLS 1.3, `ntske/1`
agreed, the chain verified against Debian's trust store and valid for the
name; TimeNL's two were checked so on 2026-12-20, and all nine again on
2026-12-31 (measurement 0394, its second section). And the time service's
own client answered for each ([measurement
0394](../measurements/0394-the-recommended-time-servers-answer-atomos-s-own-client.md),
from two build machines for the seven, and its second section for the
nine on 2026-12-31): every key exchange agreed, a time was proven by its
keys from each, and the selection took all nine as agreeing; the
`measurements` stage asks it again with every release. Agreement is counted per operator (above): at least two must
agree, and more than half of those that answer -- three while four or
all five answer, two while two or three do -- so an operator that lies is
outvoted, and with one unreachable the other four still set the clock;
one operator alone never does. Cloudflare states that it does not smear
leap seconds; none of the five is known to smear. An operator that smears
is never preset: RFC 8633 section 3.7.1 forbids smearing on a public
server and mixing smeared and unsmeared servers, as the offsets part for
the hours of a smear, and the operators here vote on leap seconds.
`atomos init` writes them (decision 0100,
`atomos_config::choices::TIME_SERVERS`).

*Preset without asking* (amended 2026-12-25; a note of 2026-12-31). RFC
8633 (BCP 223) section 6.2 bids a vendor preconfigure only the servers it
has permission to use, and points vendors to servers of their own or a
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
that offer is taken as the permission section 6.2 asks for (the
coordinator's reading of 2026-12-25). This reading is atomos's own: every
distribution the reading examined presets its own servers or a vendor
zone it applied for, and none presets another operator's NTS servers
without an arrangement. The owner decided on 2026-12-25 that the
operators are not asked (D-20261225-0926-2), against the alternative of
asking each for its consent before 1.0. TimeNL's terms exclude presetting
its names in a product sold widely, and offer vendors a name of their own
on request.

*Note of 2026-12-31 on section 6.2.* TimeNL's servers stay preset, as they
were from 2026-12-20: the owner permits presetting them without asking
TimeNL (D-20261229-1147-17), and the coordinator ruled that its two stand
beside the seven, nine servers of five operators (D-20261230-1800). For
PTB, Netnod, BEV and Cloudflare section 6.2's permission is the open
offer read above; for TimeNL it is the owner's leave, against its terms'
words, which atomos states here rather than reads otherwise.

Should an operator object, or exclude presetting later, the next release
of atomos recommends another in its place. The list is a value of each
project, written into its file by `atomos init`: a project changes it in
one line (`atomos project set time.servers=...`), and its machines take
it with their next update. atomos changes no project's file, so a project
made earlier keeps the servers it was given -- from 2026-12-20, PTB's,
Netnod's two in Stockholm and TimeNL's -- until it changes them;
meanwhile the quorum bears an operator that stops answering, as it bears
one that is down.

*Two certificate authorities, and what they do not give.* PTB's,
Netnod's, BEV's and TimeNL's certificates were issued by Let's Encrypt,
Cloudflare's by SSL.com (read 2026-12-25; TimeNL's and all again
2026-12-31). This is a property of the default set, said here; the
quorum counts operators, never authorities, and so the property protects
nothing on its own:

- *Against a forged answer.* Whoever holds wrongly issued Let's Encrypt
  certificates for two of the four operators it certifies, answers in
  their place and keeps the others from answering, is two of two
  operators answering, and sets the clock -- within the bounds above: the
  image's dates, the certificates' windows while the clock is not set,
  and slewing alone once it is. It is the threat *What is left* states
  for two keys, with one authority's mistake in place of the keys. With
  three of the four forged, the quorum of three is met whatever the other
  two say. Cloudflare's other authority changes this only where its
  answer and one more true one reach the machine: then two forged
  operators against two true ones set nothing, where against Cloudflare's
  alone two of three set the clock.
- *Against an authority's failure.* Should Let's Encrypt's certificates
  fail for an image -- revoked together, or a root the image's trust
  store does not hold -- four of the five operators fail with them, and
  Cloudflare alone never meets the quorum of two: the clock is then set
  by none of them, as D-20261220-2249's two always available does not
  hold through that failure. A failure of SSL.com's leaves four.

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
`systemd-time-wait-sync` does. **Amended 2026-12-30 (D-20261224-1329-4):
the waiter asks the time service, not the kernel, and no file.**
`atomos-time wait` follows the service's interface (`Watch`, *The
interface* below) through its one client and is released where it says
the clock `synchronised` -- the quorum met *and* the kernel's mark clear
with a maximum error of a second at most, the same bound, read by the
synchronising process after each round -- and ends at once, with the
status its time-out gives, 3, where it says `unsettable`, with why. A
service started again ends the watch, which the waiter makes again on a
new connection; the socket outlives the process, so its question waits
for the new one's answer. A socket away -- not there, or refusing -- is
waited for by its directory's changes within the waiter's time, as the
clock is. A service that cannot be reached by then, or gives no
answer within the client's bound of 10 seconds
(`atomos_time_interface::client::ANSWERED_WITHIN`), is no clock set and no
clock unset either: the waiter ends with 255, an error of its own, and
never with 0 or 3 -- the status a unit's `ExecCondition=` fails by rather
than skip (REQ-TIME-200, as amended 2027-01-01). The text before this amendment, kept as history: the clock
set -- a timer on the wall clock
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

**The target of the clock synchronised** (amended 2026-12-30).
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
and a target stays active once reached. No overall bound is no wait
without an end: each step of it has its deadline -- its connection, the
service's first answer, each read of the watch -- and a step past its
deadline ends the connection and begins anew. The waiter is up once
executed (`Type=exec`), wanted by `multi-user.target`, so that no job of
the boot waits for it, as a oneshot would stay activating and keep the
boot unfinished. A socket away -- stopped, or not there yet -- ends
nothing: the waiter says once that the time service is away, waits for
the socket's directory to change (inotify(7)), and says once that it is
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
`time-sync.target`, and it runs under its own `AppArmor` profile,
enforced, loaded before it by a loader of its own: a new unit brings its
own profile (D-20261230-0038-3), and the waiter's grants its program,
the libraries, local sockets and its own temporary files, no capability
and nothing more (amended 2026-12-31). Why this way: the clock's state
has one teller, the interface (D-20261224-1329-4), and a file the synchronising process kept
for a path unit would be a second way of telling the same state; the
waiter is systemd's own means, `OnSuccess=` on a unit that waits, and
the time service gains no right to start units for it, nor does anything
poll. Before it, as cut 3 had it (the brief raiseunsaid, in the modules'
pages, not this decision): a path unit, `atomos-time-synchronised.path`,
watched `/run/atomos-time/synchronised` (`PathExists=`), a mark the
synchronising process made, and started the target ([measurement
0415](../measurements/0415-a-raise-the-clock-starts-later.md)).

**The interface** (amended 2026-12-30, D-20261224-1329-4; the text
before it said "No listener": a record written whole after every poll
into `/run/atomos-time/status` (beside it, then renamed over it) and read
by `atomos-time status`, which the claims and `atomos-node` asked
(`atomos-time-record`, the record's one definition, a leaf the time
service and atomos-testd's keeper of the world's clock both wrote by),
and nothing answering on a socket for it, for NTP-041). What the service
knows it says over `de.ts13.atomos.Time`, on atomos's own Varlink
([decision 0136](0136-varlink-synchronous-for-the-network-manager-s-model.md)),
at `/run/atomos-time/de.ts13.atomos.Time`: `Status` -- how the clock
stands (`unset`; `synchronised`; `holdover`, set since the boot and no
longer synchronised; `unsettable`, with why), how far off it is thought
and how surely, from whom (each source's part), what a server of it says
(RFC 5905 section 7.3), and this boot's last trusted moment and whether
its clock jumped since -- and `Watch`, the same at once and, called with
more, again at each change, as the synchronising process publishes it
after each round. systemd listens on the socket from the start of the
boot (`atomos-time.socket`, `ListenStream=`) and hands it the
synchronising process as its standard input, starting it at the first
connection: a program that starts before the time service -- the
waiters, ordered after the socket alone -- connects all the same and is
answered once the service has started, with no polling. `atomos-time
status` prints the answer, `atomos-time trusted` judges by it; a person
and the claims ask it so. One crate, `atomos-time-interface`, holds its
types, their wire form, its one client and its one server, which
atomos-testd's keeper of the world's clock serves its world's time
servers by too. **A service that does not answer is no clock.** Every
wait of the client has its deadline -- a connection made, a call sent
and a first answer had within `client::ANSWERED_WITHIN`, 10 seconds, or
the bound its caller names -- and a service that cannot be reached, or
does not answer in time, is an error of its own: never the clock set,
and never waited for without an end.
**Who may ask, and NTP-041.** Anyone on the machine: nothing it says is
secret -- the servers are the image's, the state is what `timedatectl`
tells anyone -- and no method changes anything. The server has no accept
loop of its own: it takes its connections through atomos-serving's one
core (`atomos_serving::Serving`, [decision
0381](0381-atomos-reactor-the-one-i-o-engine.md)), which counts each by
the user the kernel names at its `connect` -- caps in all and per user:
one account no more than its share, and the people of the machine (user
IDs from 1000 on, a subordinate ID a person maps among them, but not
systemd's dynamic users, 61184 to 65519, which the waiters run as) half
of the connections together, the other half a reserve kept for the
system's own callers -- the waiters, the updater, the server of the clock
-- so that no person crowds them out. A connection past its account's
share is closed as it came, in the core, and answered nothing -- no
`PermissionDenied` (amended 2026-12-31, M5.277). A connection the kernel
will not hand over -- no descriptor left -- pauses the accepting by the
core's one backoff while the connections held are served, so that the
loop never turns without an event. A call is 4 KiB at most and parameters
are refused; a connection's calls are answered in order, a few at a time;
a watcher more than four replies behind is cut off; every socket is read
and written without waiting, so the synchronising process never waits on
a caller. Nothing answers on the network.

**The updater asks the interface itself** (amended 2026-12-25, block
`clockjudge`; D-20261224-1329-4, and the owner's D-20261225-0926-5: the
update service may always ask the time service of its machine). Of what
must judge by the clock at a moment of its own, the updater runs no
`atomos-time wait` before itself: `atomos-update` asks `Status` and follows `Watch` by the one client
(`atomos_time_interface::client::wait`) as long as its judgement may wait
([decision 0078](0078-the-tpm-anchored-minimum-version.md) and
[0098](0098-versions-pushed-without-a-management-server.md)), from inside
its units' sandboxes, which see of `/run` the interface's socket and what
the updater's own units left there (§12b). It takes the clock as set where
the service says `synchronised` -- `holdover` may be a clock another
moved since it was set -- and, where its answer cannot be undone -- whether an older version may
be written or run, whether evidence is taken away -- only where the
kernel's flag agrees
(amended 2026-12-31, the coordinator's ruling on clockjudge:
`client::for_what_cannot_be_undone`, `adjtimex(2)` read only, the guard against a
service that lies; [decision 0078](0078-the-tpm-anchored-minimum-version.md)). Where nothing the machine reaches can set the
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

**Names over TLS** (amended 2026-12-29, the coordinator's ruling on the
clientdns review). A machine whose own resolver asks every name of the
project's resolvers over TLS -- a machine on a network a router of its
project runs, which asks nothing in the clear on port 53 (Q-634) --
cannot have its servers' names answered while its clock is wrong: Unbound
judges the router's certificate by that clock, finds it not valid yet,
and answers every name with SERVFAIL, and the clock that would make it
right is never set. So `synchronise` asks those resolvers itself, for its
NTS servers' names and nothing else: over TLS on port 853 under each
one's name, as the machine's resolver asks them
(`atomos_time::lookup::over_tls`, `atomos_cryptography::tls::ResolverClient`).
The build hands it the resolvers and the root in its file
(`names_over_tls`), written by the `time` module from what the `unbound`
module forwards to (`atomos_modules::unbound::names_over_tls`). The chain
must end in the project's root -- the file the machine's resolver proves
them by, never the store of the world's authorities -- and name the
resolver, whatever the clock; its dates are judged by the rule of
*Certificates and the clock*: while the clock is not set, a certificate
not valid yet is taken, one that ended after the image's date is taken
as lapsed, and one that ended before it is refused; once the clock is
set, by the clock. Three things bound a certificate taken while the clock
is not set: it chains to the project's own root alone, so no authority of
the world's can vouch for a resolver; the image's build date is the floor
of the moment it is judged at, so one that ended before the image was
built is refused at any clock; and it stands only until the clock is set,
when the connection it was taken for is judged anew. Each lookup is a
connection of its own, judged by the
dates of the key exchange it is made for, and a key exchange made while
the clock was not set is made again once it is: its names are asked again
over a connection judged by the clock, and a resolver the clock refuses
gives no address, so its answer is dropped and the server is not asked. A
resolver that does not answer fails the key exchange, which says so in
its one line (`NTS_KEYS_NOT_AGREED`), naming the resolver and its
address, and is asked again at the key exchange's own pace: no wait or
loop of its own. Nothing is asked in the clear, and the machine's resolver
is not asked for these names. This is the general rule for a wrong
clock. A router leaf that begins no later than the oldest image's epoch
(06-issuingkey, roadmap M4.207) makes it needed less often and does not
replace it: a clock ahead of the leaf's end, or a leaf issued anew after
an image's date, still needs it.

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
address, or a host name, written relative or absolute, with one final
dot, and taken relative (amended 2026-12-29, timerefusals, M5.277), by
DNS's one reader of a host name's text, the one the configuration names
its own servers by (`atomos_dns::name::relative_host_name`; amended
2026-12-25, ntpsound: before, `atomos_ntp::key_exchange::host_name`), and
the answer is refused otherwise.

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
on its own. (*Amended 2026-12-29:* that floor is built -- *The floor the
machine vouches for* -- and "the image's date" in the three items below
reads "the latest time the machine vouches for", which is the image's
date only on a machine whose clock no quorum set since its TPM was laid,
or whose record was forgotten.) So:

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
its networks first, `nearby`), the hypervisor, the image's date and,
where the machine asks its servers' names over TLS, the resolvers and the
project's root (*Names over TLS*). The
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
its interface (*The interface*; amended 2026-12-30, D-20261224-1329-4:
before, the status record `/run/atomos-time/status`, read again at most
once a second where its file changed): `Watch` says, besides the clock's
standing and sources, what a server says of its clock by RFC 5905 section 7.3 -- the stratum it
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
holds none -- none said yet, or the service stopped with its socket, or
not answering within the client's bound -- and where the one it holds
says the clock is not synchronised, is stale, is dated more than a
second ahead of the clock (taken before the clock was set back, it would
otherwise never grow stale), or puts the root distance (half the root
delay and the root dispersion) past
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
  the hybrid alone, and a client that cannot do it does not connect.
  **Amended 2026-12-28** (block highestexchange,
  [decision 0066's amendment of 2026-12-28](0066-post-quantum-key-exchange.md#amendment-2026-12-28-block-highestexchange-the-highest-level-everywhere)): the server serves
  `SecP384r1MLKEM1024:X25519MLKEM768` in one tuple and refuses a client
  that offers no hybrid, unless the project's declared exception for its
  name (`served:`) lets it in; atomos's client asks a server of the
  world's `SecP384r1MLKEM1024:*X25519MLKEM768`, a `nearby` clock
  `SecP384r1MLKEM1024` alone;
- the request's records read by section 4.1: Next Protocol Negotiation,
  critical, naming NTPv4; the AEAD algorithms, the first of the client's
  the server has chosen (`AEAD_AES_SIV_CMAC_256`, which section 5.1 makes
  mandatory, or `AEAD_AES_SIV_CMAC_512`); an unrecognised critical record
  answered with Error 0, a malformed request with Error 1 -- End of
  Message or Next Protocol Negotiation without its critical bit among it;
  a request of no algorithm the server has answered with NTPv4, an empty
  AEAD Algorithm Negotiation record and End of Message (section 4.1.5;
  amended 2026-12-29, timerefusals, M5.277); Server and Port Negotiation
  not answered, as the time is served on the address asked;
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
namespaces, with the world's certificate as its credentials; it follows
the test daemon's own server of the time service's interface (amended
2026-12-30: a record the daemon wrote before), which says the prober's
clock is synchronised at stratum 1, while the daemon holds the prober's clock to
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
  image's dates. (Amendment note, 2026-12-31: while synchronised it is
  touched once an hour, reckoned on the wall clock -- within "at most
  every 60 seconds" --, so that a pool at rest takes no write of it every
  minute: roadmap M19.78, REQ-TIME-274,
  [measurement 0577](../measurements/0577-what-writes-a-resting-pool.md).)
  It is a kept place of the state model where the machine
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

## The floor the machine vouches for (amended 2026-12-29)

**Why.** The image's date alone is a floor as old as the image. Whoever
holds the key of one time operator's certificate that ended after that
date -- a key the operator retired -- can step back the clock of a machine
whose clock is not set, to a time that certificate was still valid at,
where the other operators are out of reach (*What is left*, the first two
items). Every time the machine's own clock was right at, once a quorum set
it, lies after every certificate's end the machine saw then: it is a floor
nothing the machine was told since can be below.

**Where it is kept.** In the TPM, beside the minimum version: the ordinary
NV index `NvIndex::Vouched`, eight bytes, whole seconds since 1970,
written and read by its own empty authorization, no dictionary-attack
lockout, not orderly ([decision 0094](0094-one-state-model.md)'s table, as
amended the same day). Laid by atomos Setup with every index and never
written there; nothing at run time defines it. Not on a pool: the clock
never waits for one (decision 0094; *The clock at start*), and a pool's copy
put back would lower it. Not under PCR 7's policy, as the record of the
last version proven is: a time set ahead must be lowered on the machine
itself, and a firmware's `dbx` update would leave the record unwritable.

**Who reads and writes it.** The steerer alone (`atomos_time::vouched`),
which holds the clock's bounds -- the one process of the service given the
TPM, in its role `TpmRole::ClockFloor` ([decision
0065](0065-the-signed-pcr-policy.md), amended the same day), so that the
process that talks to the network reaches none:

- **As it starts**, it reads the record and takes the floor -- the later of
  the image's date and the time the record holds -- for every step and
  raise. A record it cannot read (no TPM, none there, another's, a TPM that
  refuses) is said, the image's date alone holds that boot, and nothing is
  written into it; a time past the image's horizon -- damaged, or kept by
  a later image -- is said and not taken, and nothing written over it.
- **When the synchronising process asks** (`Request::Vouch`), once the
  clock has stayed synchronised by the quorum and the kernel alike an hour
  without a break, and hourly while it stays so: the steerer writes the
  time its own clock reads -- never one it is handed -- where the clock is
  set since the boot and the kernel marks it synchronised, the time lies
  within the bounds, a day has passed since the time the record holds or
  since the last write it tried, its own hold has passed (*The hour
  held*), and the time lies within its cap (*The cap*). (*Amended
  2026-12-30:* until then the hour was the synchronising process's word
  alone.)
- **To whoever asks** (`Request::Floor`): the synchronising process asks it
  as it starts, where it finds the clock not set already, and judges
  certificates by it while the clock is not set
  (`Dates::floor`), where it judged them by the image's date; and raises a
  clock behind it to it, as it raises one to the time saved -- to the later
  of the two, in the boot's one raise (*The clock at start*) -- so that an
  unset clock never reads before a time the machine itself saw, as PID 1
  starts none before the image's date.

**The wear, over ten years.** Every write raises the record by a day at
least, and no write takes it past the horizon of the image that runs: over
ten years the newest image's horizon lies those ten years and the five of
an image's life at most beyond the record's first time, some 5,500 days,
and so some 5,500 writes of the eight bytes at the very worst -- however
often the machine starts and however far ahead a clock is driven (below).
A clock that keeps the true time writes 3,653 at the most, as many as the
minimum's counter counts in that time (decision 0078's table, some 3,650
by 2036). Each time the record is forgotten begins the count anew. A TPM
that limits its rate of NV writes answers so (`TPM_RC_NV_RATE`), which is
said and tried again a day later.

**The hour held** (amended 2026-12-30). The steerer keeps a time only
once it has held the clock an hour itself (`atomos_time::vouched::HELD`):
an hour of the boot's time (`CLOCK_BOOTTIME`, which runs through a
suspend) since its own start and since the last step or raise it made, the
kernel's mark of a synchronised clock read at every request in between. A
request that finds the mark gone -- or a kernel that will not say it --
begins the hour anew. It makes every step and raise, and reads the mark
itself, so it needs nobody's word for the hour: until 2026-12-30 it was the
synchronising process's count, kept by the process that speaks with the
network, which is the one an attacker would hold (*A synchronising process
taken over*). That process still asks only once the clock has stayed
synchronised by its quorum an hour without a break, and hourly while it
stays so (`VOUCH_ASKED_EVERY`); its hour is the moment to ask, no more, and
a time asked for before the steerer's hour has passed is refused unsaid
(`Unheld`) and asked again an hour later.

The hour is for faults the clock corrects minutes later: a first write
within seconds of the first synchronised round would keep, until root
forgets it, a time ahead the quorum set by one operator's servers that
answer before the other's, a source that falls out of the quorum at its
next poll, the kernel's mark lost as the error the steerer reports grows
past a second. The cost: the first time a boot keeps is an hour later
than the clock was first set, and the floor so an hour less fresh at most
where the clock stays synchronised; a machine whose clock never stays
synchronised an hour at a time -- one started for minutes, on a network
that comes and goes -- keeps nothing, and its floor stays where it was,
the image's date at the worst.

**A day after a step far ahead** (amended 2026-12-30). The boot's first
record after a step or raise that lands more than a day
(`atomos_time::vouched::KEPT_EVERY`) past where the boot began is held a
day of the boot's time, not an hour: where the boot began is the later of
the time the record held as the steerer started and the clock as the
steerer's first request found it -- the real-time clock's time as the
kernel took it at the start, or the image's date PID 1 raised a clock
behind it to. The steerer opens no device but the TPM's and reads no
real-time clock of its own: the kernel's reading of it at the start is
the hardware clock to the steerer. A step so far ahead is what a
synchronising process taken over makes to set the floor where it wants
it: held a day, the attack must hold that process and the kernel's mark
a day without a break -- within one boot (a restart, below, carries the
step over). For it: no machine whose real-time clock runs
waits longer -- its clock starts within a day of the true time and its
first step is small -- and the machine it does concern, one whose battery
died or which was off for longer than its clock kept, gets its record a
day later, from a floor no lower than before. Against: such a machine
started for less than a day at a time keeps no new time while its clock
is not right at the start, and its floor stays the last it kept, the
image's date at the worst -- as it stood before the floor was built; and
a raise to the time saved more than a day past the record (a machine that
ran unsynchronised for days) is held a day too, which costs that boot's
record and nothing else. Nothing in this decision asks a fresher floor:
*What it does not cover* gives what a staler one leaves.

The day does not outlast a restart. The kernel writes a clock it holds
marked synchronised into the real-time clock (`CONFIG_RTC_SYSTOHC`, at
once and every eleven minutes while the mark stands), so the step a
process taken over makes and marks is in the real-time clock by the next
start, where the clock starts there and no step is needed: that boot
began from it, and the hour holds. The attack then takes seconds in one
boot and an hour, the mark held, in the next -- still the synchronising
process taken over in both, as an honest one at the next start steps the
clock back to the quorum's time, above the floor. Measuring the day
against the record alone would close it, at a cost decided against here:
every machine off for more than a day would hold its first record a day,
and one started for less than a day at a time would keep none after its
first such pause, its floor standing still for good; the kernel's write
of the real-time clock cannot be left out without leaving every running
clock's drift in it. Open, the owner's to weigh (the block clockfloor's
report of 2026-12-30).

**The cap** (amended 2026-12-30). In one boot, the steerer keeps no time
further than the last value it went on from -- the clock as its hold
began, at its start, its last step or raise or a request that found the
mark gone, or the time it last kept this boot -- plus the boot's time
passed since, plus the most it lets the clock be slewed in that time --
the frequency's bound of 500 parts per million (`MOST_FREQUENCY`, a
two-thousandth of the time passed, rounded up by a nanosecond) -- and
three seconds for a leap second, the kernel's half second of phase and the
whole second the record keeps. A time beyond it is refused
(`BeyondTheCap`) and said once a boot with its figures -- the time, where
it went on from, the boot's time since, the most it allows -- as something
other than the steerer moved the clock. The kernel slews the boot's time
with the wall clock and adds a suspend's sleep to both, so the slew term
is room, not need; and every step the kernel makes -- `settimeofday`,
`clock_settime`, an offset set -- takes the mark away, which begins the
hold anew from the moved clock. What the cap alone catches is a clock
moved and marked again outside the steerer between two of its requests:
another holder of `CAP_SYS_TIME` -- root, a time daemon a person
installed -- that steps the clock and writes the mark itself. The cap is
the boot's alone, never one across starts: a machine that was off for
three months is rightly three months further on at its next start, and a
cap of the record plus the boot's time would refuse it every time kept
from then on.

**A time ahead, by an operator's fault.** Two operators that agree on a
wrong time ahead -- or one, where the project names one -- set the clock
ahead, and the steerer keeps it. Every later boot raises an unset clock
to that floor and refuses each step to the true time below it, saying at
each refusal what the floor is and how it is lowered -- or, where the
floor lies past the end of the servers' certificates, finds every
certificate ended and asks no step at all, each key exchange said
refused; the steerer's entry at every start names the floor and that the
TPM keeps it, and its remedy how it is lowered. The clock stays unset, as
one set far ahead on a machine that reaches fewer than two operators stays
(*What is left*), and the claim that it is synchronised fails.
Nothing lowers it by itself (detect and warn, never self-repair). **Root on
the machine lowers it**: `atomos-time vouched forget` writes nought into
the record, so that the image's date alone bounds the clock from the next
boot on, and the first clock the quorum sets then is kept anew;
`atomos-time vouched` prints what it holds. Whoever may open the TPM's
resource manager -- root, and the group `tss` -- can write it as well, and
another system the firmware starts can, as every index of atomos's while
the owner's authorization is empty: lowered, the floor is the image's date
again; raised, it is said at every refused step. An administrator's way to
lower it from afar is the remote administration's -- an act of the
Management Server's catalogue (decision 0096's rights; roadmap M17.32) --
not built.

**A synchronising process taken over** (amended 2026-12-30). The steerer
keeps only the time its own clock reads, but in the boot that set it the
synchronising process chose that time: within the image's dates, one step
a boot, and then the mark the kernel holds. Until 2026-12-30 a process
taken over by whoever answers it could so step an unset clock to just
below the image's horizon, mark it, and, saying an hour had passed, have
the steerer keep it at once -- a fault a restart undid before this floor,
and which then stayed, said at every start, until root forgot it.
What the hold and the cap close: the hour is the steerer's own, from the
step it made, so a time is kept only after the clock stayed where the
process took it, marked at every request, for an hour of the boot's time
-- a day where the step went more than a day past where the boot began,
which a step years ahead does; and from then on, the cap holds every time
kept to the clock the steerer itself went on from, so that nothing but its
own step and slew moves what it keeps. A process taken over for less than
that within one boot -- a single answer, a restart of the synchronising
process, an attacker on the network for an afternoon the machine is not
restarted in -- keeps nothing, and the next start's floor is the old one
(the QEMU test
`clocked::floor::a_synchroniser_taken_over_that_steps_years_ahead_and_asks_at_once_is_refused`).
What stays open: a synchronising process taken over for longer than the
hold -- a day of the boot's time after a step far ahead, an hour after a
small one, the mark kept all through -- has its time kept, as a quorum of
servers agreeing on a wrong time does (*A time ahead, by an operator's
fault*); one taken over across a restart needs the hour alone after it,
as the real-time clock carries its step (*A day after a step far ahead*);
and the 500 parts per million of frequency the steerer allows move the
clock, and the boot's time with it, so that no cap sees it, some 43
seconds a day ahead. The steerer has
nothing but the network's word for the true time, and no bound it could
hold the kept time to across starts -- the real-time clock's reading as it
started, the time since -- survives a dead battery without keeping the
floor at the image's date, which is the attack this floor is for. Root
forgets such a record (above), and the remote administration's way stays
M17.32's.

**What a person sees, and the way back** (amended 2026-12-30). Where the
floor lies years ahead, the unset clock is raised to it, and every
server's certificate seems to have ended. Each refused key exchange of an
unset clock whose floor lies past the image's date says, after the TLS
refusal, the floor it was judged at as the latest time the machine
vouches for, and the way back: as root, `atomos-time vouched forget`, and
the machine started again -- in the journal (`nts-keys-not-agreed`, whose
remedy says it too) and in `atomos-time status`'s reason for each server,
beside the steerer's entry at every start (`clock-floor-held`), which names
the floor and that the TPM keeps it. An administrator still signs in to
such a machine: SSH admits by public key alone (`AuthenticationMethods
publickey`, [decision 0268](0268-ssh-host-certificates-from-the-project-s-vault.md)), which judges
no time, no user certificate among them; the machine's host certificate is
judged by the administrator's own client against its own clock; and the
console's login asks no clock. What the clock years ahead breaks is the
machine's own clients -- every certificate it judges seems ended, an update
among them -- not the way in.

**What it does not cover.** A machine whose clock no quorum set since its
TPM was laid, or whose record was forgotten, has the image's date alone. A
key whose certificate ended after the last time the machine vouched for --
at most a day and an hour before the machine last ran synchronised, where
its clock had stayed so an hour without a break, two days after a step far
ahead -- keeps what *What is left* says.

## The steerer's grants across a crash (amended 2026-12-29)

The long run's crash test (roadmap M0.78) kills every service of the
machine's own at once and asks that the machine come back. The steerer,
started once a boot so that a second start could grant no second step,
did not: `atomos-time` asked a socket nobody served, once a second, for
the rest of the boot, `time-sync.target`'s waiter stayed failed, and the
clock was never synchronised again. The protection was right and its
place was wrong: what the steerer grants once a boot stays granted once a
boot, but whether it granted it lived in a process a crash takes away. A
crash of one service must never leave a machine without a clock until the
next boot (the coordinator, 2026-12-29).

- **The mark.** The steerer keeps what it granted -- the clock set, the
  raise made and how far -- in `/run/atomos-time-steer/granted`
  (`atomos_time::steering::GRANTED`), two lines of text, written to a file
  beside it and renamed over it, so that it is read whole or not at all.
  It is kept *before* the grant takes effect: a crash between keeping and
  making leaves the grant counted as made, which closes the step to the
  next steerer though the clock was not stepped -- a clock then slewed,
  never a second step. A grant whose mark cannot be kept is refused
  (`Refusal::Unrecorded`), and one the kernel refuses is taken back from the
  mark. A clock the kernel marks synchronised as the steerer first looks
  is kept as set in the mark before any request is made, so that a
  `Leap(Unsynchronised)` that clears the kernel's mark and a crash after it
  open no way to a step either.
- **Its directory.** A runtime directory the steerer's own account alone
  may enter (`RuntimeDirectoryMode=0700`), kept past its run
  (`RuntimeDirectoryPreserve=yes`) and gone with the boot, as `/run` is
  memory. Only that account and root can write or remove it; a crash of
  the steerer cannot.
- **Read as it starts.** No mark: the boot's first start, which writes a
  mark of nothing granted before it takes a request. A mark read whole:
  the steerer started again, which holds what it says as granted and says
  so in the journal. A mark torn, or that cannot be read: every grant taken
  as made -- the clock set, the raise made -- and said as a warning: a
  crash must not be a way to a second grant.
- **Started again.** The steerer's unit restarts after a failure, at once
  and then after waits that grow to five seconds, and its socket starts it
  for the next connection as well; it needs no limit of its starts, as no
  start grants anything a second time. `atomos-time-wait.service` restarts
  after a failure by the same reasoning: it grants nothing, and a wait
  killed before its end otherwise stays failed and holds
  `time-sync.target` from a machine whose clock is set.
- **The hold after a start again.** How far the boot's grant moved the
  clock, the hold of a time to be kept and the value its cap goes on from
  (*The floor the machine vouches for*, amended 2026-12-30) live in the
  process and go with a crash. A steerer started again over a grant its
  mark says the boot made -- a step or a raise -- therefore keeps no time
  before a day of its own hold, as after a step far ahead, and its cap goes
  on from the clock as it first looks: a crash after a step far ahead is no
  way to the hour's hold. A steerer started by hand over a clock the kernel
  marks synchronised and no mark keeps the hour, as before.
- **What it does not see.** A mark removed between two starts of the same
  boot reads as the boot's first start: without a second witness outside
  `/run` the two cannot be told apart. Only the steerer's own account and
  root can remove it, and either could step the clock anyway; no crash
  removes it.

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
- **The synchronising process keeping the time vouched for in the TPM**
  (amended 2026-12-29). It decides when the quorum holds, but it parses
  what the internet sends: given `/dev/tpmrm0`, a process taken over could
  count the minimum version's counter ahead, which no start of the
  machine's versions then passes. The steerer, which takes one fixed-size
  request and reads the clock itself, is given the TPM instead.
- **The time vouched for in a file on the pool** (the first logic of
  2026-12-23, `/var/lib/atomos-time/synchronised`). The clock never waits
  for a pool, so a pool imported late leaves the floor unread at the boot
  it matters for, and an older copy of the pool put back lowers it.
- **Asking each default operator for its consent, and TimeNL for a name
  of atomos's own** (nick-bericht r57-2, option (a); 2026-12-24). What RFC
  8633 section 6.2 reads most strictly as asking; the owner decided on
  2026-12-25 that the operators are not asked (D-20261225-0926-2), and
  on 2026-12-29 that TimeNL's are preset without asking
  (D-20261229-1147-17).
- **Servers of atomos's own, or a vendor zone of the NTP Pool** (RFC 8633
  section 6.2's own pointers, and what the distributions do). atomos runs
  no time servers, and no NTS pool exists outside experiments: the Pool's
  vendor zones speak no NTS, and sectime.org's terms exclude presetting.
- **DFM (Denmark's national metrology institute) beside them.** Open to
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
  started again after a failure (`Restart=on-failure`), its mark in a
  runtime directory its own alone, `0700`, kept past its run
  (`RuntimeDirectoryPreserve=yes`) and gone with the boot (amended
  2026-12-29; until then started once a boot, by `Restart=no` and a start
  limit of one); the synchroniser, which may read the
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
