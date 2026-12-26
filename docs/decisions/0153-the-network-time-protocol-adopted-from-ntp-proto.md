# 0153 -- The Network Time Protocol is atomos's own crate, adopted from ntp-proto, pure and counted by operator

**Date:** 2026-12-20 · **Status:** accepted (the owner's, by voice,
2026-12-20: chrony replaced by ntpd-rs adopted, R-110; agreement counted
per operator, time-service Q1); the crate's shape, its interface and the
changes below the builder's, within them · **Paragraphs:** §3, §4, §5,
§7, §11d · roadmap M5.151 · amended 2026-12-25, a starting filter's
uncertainty and the moment of the estimates (item 6's third and fourth,
the builder's; M5.197); amended 2026-12-29, the hypervisor's clock
taken from its first reading wherever nothing waits for it (item 4's
last paragraph, the builder's; roadmap M0.621, measurement 0522);
amended 2026-12-29, one authenticator, a message authentication code
told by its length, the kiss `RATE` and names written absolute (items 9
to 11, timerefusals, M5.277);
amended 2026-12-31, the time held within the span, and an operator
whose standard deviation holds every centre in the span vouching without
giving the time, and the time set only where a majority of the
operators' intervals covers it (item 4's selection; the coordinator's,
recorded in decision 0207);
amended 2026-12-25, its upstream, the server half, RFC 8915's server rules
and the first setting (item 5, items 12 and 13; ntpsound, M5.183;
*Amendment of 2026-12-25* below) ·
amended 2026-12-26, a measurement weighed by its round trip (item 14;
clocksteer, M5.239; *Amendment of 2026-12-26* below) ·
amended 2026-12-26, the path's floor of the last hour and half a
deviation left by a slew, the poll interval judged by the path as it is
now, a path that changed for good taken as it is (items 15 to 17;
clocksteer2, M5.239; *Second amendment of 2026-12-26* below) ·
[decision 0207](0207-the-time-service.md) ·
[decision 0125](0125-atomos-syscall.md)

## Context

Decision 0207 replaces chrony with a time service of atomos's own,
`atomos-time`, whose network process holds no privilege and asks a
separate, confined process to set the clock. It needs the protocol: NTP
version 4's packets (RFC 5905), NTS's extension fields and key exchange
(RFC 8915), and a filter, selection and control of the clock that are
known to keep good time. ntpd-rs has them in its crate `ntp-proto`; its
daemon around them is what atomos does not take (decision 0207 says why).
(Amended 2026-12-25: the one public audit found, Radically Open Security's
of 2023, read ntpd-rs's code of that year -- not ntp-proto 1.9.0, not this
rewrite of it and not the server atomos wrote beside it; the first text
said "which two audits have read".)

`ntp-proto` 1.9.0 is 22,481 lines. Most of it is what atomos's client
does not do: the server and its key set, NTP version 5 and its draft
extension fields, the message authentication code with MD5, pools and SRV
records, PPS, GPSd and socket sources, periodic sources. It reaches the
clock through a trait the daemon implements and its parts through traits
the daemon plugs together; it speaks TLS through rustls, logs through
`tracing`, draws randomness through `rand` and reads its configuration
through `serde`. Its controller ends the process where an offset passes a
panic threshold, and its selection counts servers, so that two servers of
one operator outvote a third.

## Decision

**`atomos-ntp` is a crate of atomos's own, adopted from `ntp-proto` 1.9.0
under decision 0125's rules**: held to every rule of the project, not
offered back, not kept compatible; its upstream watched through
`ci/adopted.tsv` and `ci/adopted/ntp-proto.sha256`, the 21 files it
follows named in its `ATTRIBUTION.md`. It is Apache-2.0, as ntp-proto
allows. It depends on `atomos-cryptography`, `atomos-secret` (the box a
session's keys are wiped in), `atomos-dns` (DNS's one reader of a host
name's text), `jiff` (the calendar a leap second's day is told by,
decision 0107) and `thiserror` alone (amended 2026-12-25; the first text
named the first and the last). *Amended 2026-12-24* (block originmanifest, roadmap M0.377;
[decision 0125](0125-atomos-syscall.md)'s amendment of that day):
`ci/adopted.tsv` is deleted; the crate's manifest declares ntp-proto 1.9.0
with its checksum, its `ATTRIBUTION.md` lists every file of its `src/`
against the file it follows and names the units of ntp-proto it did not
take, and `ci/adopted/ntp-proto.units` records those units. *Amended
2026-12-25* (item 12): the upstream the manifest declares is
`statime-ntp`, ntp-proto 1.9.0's successor, followed at 2.0.0;
`ci/adopted/statime-ntp.sha256` holds the 13 files the protocol half
still follows, and `ci/adopted/statime-ntp.units` its units.

1. **Pure: no process, no socket, no clock, no thread.** The crate takes
   bytes and moments and gives bytes and actions. The time service reads
   the sockets and the clocks and hands their bytes and readings in.
   - The NTS key exchange is `key_exchange::request()` for the client's
     message, `key_exchange::complete()` for whether the bytes read so far
     hold a whole answer, and `key_exchange::read()` for the answer; the
     TLS around it, with its ALPN `ntske/1` and the exporter label and
     contexts for the keys (`key_exchange::context`), is the caller's.
   - The controller says what to do to the clock as `ClockAction`s --
     a step, a frequency, the error estimates, a leap second -- instead of
     holding a clock: the actions go to the process that sets it, which
     holds them to its bounds (decision 0207). Upstream's traits
     (`NtpClock`, `TimeSyncController`, `SourceController`) are gone, the
     controller's types are the crate's own.
   - The time is handed in: every call that needs the present takes it.
2. **A client of NTS alone.** A source is made with its session -- the
   two keys and the cookies -- and sends nothing unsealed; an answer is
   read only where its authenticator opens under the session's key, but
   for NTS's negative acknowledgement, which no key seals. Plain NTP,
   NTP version 3 and 5, the message authentication code and MD5 are not
   taken: a packet that ends in a message authentication code is refused
   as framing it cannot read, and so is any version but 4.
3. **A server's answer, written by the same types.** `Packet::answer`
   writes the answer to a request read under the client-to-server key, its
   unique identifier back and new cookies sealed under the
   server-to-client key (RFC 8915 section 5.7); `negative_acknowledgement`
   writes the kiss `NTSN`; `packet::read_unopened` reads a request before
   the key is known, for its cookie. The time service's tests answer their
   client with them, and the serve slice (M5.155) does. (Amended
   2026-12-25: the serve slice put the server's half into this crate, of
   atomos's own, not ntp-proto's -- `server::cookie`, the master keys and
   RFC 8915 section 6's cookies; `server::key_exchange`, the key exchange
   answered; `server::request`, an NTP request read and answered over NTS
   or plain (Q-263) -- some 1,900 lines; the first text left them to the
   slice.)
4. **Agreement counted by operator, by RFC 5905's clock select.** Every
   source belongs to an operator (`configuration::Operator`, which the time
   service derives from the server's name, its registrable domain), to no
   known operator (`Origin::Unattributed`: an address, or a name of no
   registrable domain -- all one voice beside known operators and never
   one of their quorum, each a voice of its own where no known operator is
   written), or is the hypervisor's clock.
   An operator is one interval: the intersection of its servers' -- an
   honest operator's servers all hold the true time, so their intersection
   does; an operator whose servers do not meet counts as wrong. Over the
   operators' intervals the selection is RFC 5905 section 11.2.1's, after
   Marzullo: allowing for `f` wrong operators of `m` while `2f < m`, the
   lowest and highest points where `m - f` intervals overlap, with at
   least one centre inside and no more than `f` centres outside -- a
   centre outside counting only where its operator does not vouch, every
   centre inside within one of its standard deviations. The operators
   whose centre lies in that span survive with all their servers and give
   the time, held within that span and every voucher's core and set at
   the nearest point a majority of the operators' intervals covers;
   those that
   vouch agree without giving it, and every operator that agrees votes
   the leap second (amended 2026-12-31). The clock is set only where the
   operators that agree
   are a strict majority of the operators and at least
   `Synchronisation::agreeing_operators` known ones -- two by default --
   and `Synchronisation::agreeing_unattributed` servers of none known (two
   where only such servers are written, one where only one is, else
   none), or where the
   hypervisor's clock is among them, enough alone on a virtual machine and
   still outvoted by a majority. Upstream sweeps for the point most
   intervals overlap and takes the first stretch that reaches it: it counts
   two servers of one operator twice, and where two stretches tie it takes
   the leftmost, which may be a liar's that only touches an honest
   interval. Property tests hold that an honest majority decides, that two
   servers of one lying operator never outvote two honest operators, that
   one operator never meets a quorum of two, and that the hypervisor alone
   meets it. The leap second is voted the same way: each operator votes
   what its selected servers agree on, or abstains where they differ, and
   the operators' majority decides -- upstream counts servers there too.
   The vote reaches the clock only on a month's last day, the only day a
   second is inserted or deleted at the end of (ITU-R TF.460-6): servers
   announce one up to a month ahead, and the kernel would take it at the
   first midnight after it is told.
   The hypervisor's clock, a source read directly, is taken from its
   first reading wherever nothing waits for it (amended 2026-12-29,
   measurement 0522): once the clock is set -- a keeper started again in
   the boot, after which every offset is slewed whoever gives it -- and
   where no server is written. Until the clock is set where servers are
   written, it is taken from its eighth reading, seven seconds after its
   first, so that servers answering in that time take the boot's one
   step before the host's clock is taken (`ClockController::taken`);
   a majority of operators that agree elsewhere outvotes the hypervisor's
   clock from then on as before (decision 0207). While a slew runs, an estimate
   a starting filter is part of -- the hypervisor's or a server's --
   changes no frequency: a starting filter's estimate has none and
   follows no change of it, so it would undo the slew's at each reading
   (a server's has done so since the amendment of 2026-12-25 counted its
   first answers, every sixteen seconds); a slew lasts eight seconds at
   least. Its filter starts with the round
   trip it runs with, four times a reading's accuracy -- microseconds, a
   reading's error being the guest's in reading the host's clock
   (decision 0207) -- where the builder's placeholder second stood from
   2026-12-23, whose quarter alone filled the selection's interval and
   kept it out until its eighth reading whatever the clock's state. Every
   start of the keeper on a virtual machine waited those seven seconds
   before the clock was set again: some 9 to 10 s of each
   `updates:clock_wait_unprivileged`, and the alarm (LI 3) a router's
   server answered after its keeper's restart. A first form took the
   hypervisor's clock at its first reading at the boot too; it stepped a
   router to its host's time before the servers answered, which the
   servers, 60 ms away, could then only slew, and the link's test waited
   some 75 s longer for its time's claims (measurement 0522). Nothing
   else changes: the hypervisor's clock votes on no leap second, and the
   quorum of operators and the steerer's bounds are as they were.
5. **No panic threshold, and one step, before the clock is set.** The
   controller steps only before the clock is first set after the boot --
   the whole offset the estimate is sure of, of any size and with no
   floor, once a quorum agrees -- and slews every offset after it, however
   large; it never ends the process (amended 2026-12-25, after decision
   0207's amendments of 2026-12-22 and 2026-12-24 and f10521da7d "fix(time):
   the first step sets the clock whole, then it is synchronised"; the first
   text stepped "where the correction exceeds a second -- at the start or
   later").
   Upstream's startup and running panic thresholds, its accepted-step
   counts and its `process::exit` are gone: the steerer's bounds are the
   limit (decision 0207). Nothing is done before a quorum agrees. A step
   the steerer refused is put back (`System::handle_step_refused`); one
   whose outcome is not known -- the steerer was asked and never answered
   -- is neither put back nor built on (`System::handle_step_unknown`):
   every snapshot is dropped and every source's filter starts again
   (`ControllerMessage::Restart`), so that no estimate of the clock
   before it can ask for the same step twice. The error estimates carry
   the offset still to be corrected, which the clock is off by until a
   slew has taken it away.
6. **Four faults of upstream's corrected.**
   - A source's filter passes over a measurement whose round trip is an
     outlier, unless the one before was passed over too. Upstream never
     clears that flag after a good measurement, so after the first outlier
     it never passed over another; atomos clears it.
   - A leap indicator of 3, unsynchronised, reaches the leap vote only as
     unknown; upstream panics there where a selection let one through.
   - A filter still starting up -- before its eighth sample -- gives the
     selection the mean of its samples with half their longest round trip
     as its standard deviation (amended 2026-12-25, M5.197): an NTP
     measurement's offset lies within half its round trip of the true one,
     however unevenly the delay falls on the two ways (RFC 5905 section
     8), and so does a mean of several. Upstream put the round trip itself,
     in seconds, where the variance in seconds squared belongs (its
     "quick startup", eb1978f7f of 2023-06-15, whose issue #725 asked for
     "some fixed large value" and gave no reason for that form; unchanged
     to 1.9.0, and its Kalman filter is gone from its 2.0 line): the
     selection, which takes an interval of two standard deviations and a
     quarter of the round trip up to a quarter of a second, took no source
     whose first answer took more than some 15 ms before its eighth, two
     minutes on at the shortest poll interval -- on the internet, where
     20 to 50 ms are common, nearly every start. Now 1.25 round trips are
     the bound: a source counts from its first answer over a path of up to
     200 ms. Nothing gets easier for who delays an answer or answers
     falsely. Who delays every answer near the client, whatever the
     operator, moves the first step by at most half the round trip, 100 ms
     at 200 ms -- some 7.6 ms before, at 15 ms -- and never more than the
     same delay moves a source after its eighth sample, which the
     selection takes up to a round trip of a second. A liar chooses its
     own round trip, the time it held the request being its word, so its
     uncertainty was its choice under either form; where honest operators
     agree, it pulls the step no further than their interval reaches,
     1.25 of their round trip and never more than the quarter of a second
     the selection allows any source -- where upstream gave a source over
     a 10 ms path some 0.2 s already. The quorum of operators and RFC
     5905's span decide as before, and the steerer's bounds are unchanged.
     The crate's integration tests hold to it a liar an hour off over a
     millisecond beside honest operators, a liar just inside and just
     outside honest intervals of 40 ms round trips, and an answer held back
     150 ms one way.
   - Every estimate is taken at the latest moment any source was measured
     at, and a starting filter's frequency is as uncertain as the Kalman
     filter's own start, 100 ppm (amended 2026-12-25, M5.197). Upstream
     left an answer measured before another source's latest -- its
     request sent first, its answer read second, microseconds apart -- to
     wait for its source's next poll, and then moved that estimate forward
     the whole interval with a starting frequency uncertainty of 100,
     seconds a second squared: ten seconds a second, which takes any
     estimate moved more than some 12 ms out of the selection. Where the
     answers fell in that order, as they do by chance in every round
     alike, no two sources were taken together before both had eight
     samples: the clocked tests' second mode on atomos-build17, some
     100 s longer in about one run of four, and on develop on
     atomos-build20 and -5 the clock set some 116 s after the keys
     instead of 0.1 s in 7 starts of 70, with first round trips of 0.3 to
     1.0 ms, so the round trip was not its cause (2026-12-25; the
     selection's word printed on atomos-build21 showed the answer left to
     wait and then outside it). Corrected, 32 starts, 6 of them out of
     order, set the clock 0.1 to 0.3 s after the keys. A source's own
     estimate is moved forward only, never back, as before; the selection
     and the quorum are untouched. On a virtual machine a server's first
     answers now count beside the hypervisor's clock, which reads every
     second and left every answer measured before its latest reading to
     wait; two operators may outvote it from their first answers, as they
     may later. What holds it: answers handed over in every order give
     one step, alike to the microsecond, from the honest operators alone,
     a liar's server anywhere within an hour among them -- a property over
     generated moments, round trips and liars; an answer measured first
     and handed over second counts at once; a replayed answer, the next
     request outstanding, is refused by its source before the selection
     sees it. What was not shown: that upstream's forms never took a liar
     -- run against them, the property failed by a step that never came,
     in the case it was reduced to, and no more was asked of them.
     Upstream's newest stable release, 1.9.0, still has both rules
     (`ntp-proto/src/algorithm/kalman/mod.rs` lines 107 to 119,
     `source.rs` lines 270 and 834 to 835); its 2.0 line's estimator has
     neither (the crate's manifest, `[package.metadata.atomos.origin]`).
7. **A negative acknowledgement counts.** A source asks for a new key
   exchange (`SourceAction::Reset`) when its cookies are gone, when
   three polls in a row went unanswered -- as upstream -- and after two
   negative acknowledgements in a row, which upstream passes over and
   leaves to the unanswered polls: one may be forged, as no key seals it,
   but a server that lost its cookie keys, or a name whose addresses moved
   to the other server of a pair, sends one to every request, and a new
   key exchange then comes after two polls instead of three.
8. **Its own randomness and its own errors.** Nonces, unique identifiers
   and transmit timestamps come from `atomos_cryptography::random`; the
   cipher is `atomos_cryptography::nts`, AES-SIV-CMAC-256 and -512 through
   OpenSSL; errors are `thiserror` enums named by their condition. `rand`,
   `md5`, `zeroize`, `rustls`, `tokio`, `serde` and `tracing` are not
   dependencies. The time service's configuration is its own (decision
   0207), so no type here is deserialised.

## Consequences

- The crate is 10 modules, 9 of them public (`algorithm`, `configuration`,
  `identifiers`, `key_exchange`, `packet`, `server`, `source`, `system`,
  `time`) and the private `cookies`, each with its tests: every packet
  reads back as written, a changed byte of a sealed packet never reads as
  an answer, the readers of packets and of the key exchange never panic on
  any bytes, a filter's uncertainty is never negative and grows without
  measurements, and the selection's properties above. An integration test
  drives two sources and the system through the public interface alone;
  recorded packets of independent implementations, read by the RFCs'
  layout, are known answers beside it (amended 2026-12-25). Four fuzz
  targets feed its readers: `read_ntp_packet` and `read_ntp_request`, each
  past the authenticator as well, `read_nts_key_exchange` and
  `read_nts_key_exchange_request` (amended 2026-12-25; the first text
  counted 9 modules and two targets).
- The time service's synchronising process is what holds sockets and
  timers: `System::new`, a source per server and one for the hypervisor's
  clock; each source's timer gives a request to send and an update for the
  system; each answer read gives an update; the system's actions are a
  clock action for the steerer, a word for every source and a timer of its
  own.
- What a server must have is written once: the serve slice adds its key
  set, its cookies and its key exchange server, not a second packet
  writer.
- A tie between two stretches of agreement, and two operators whose
  centres lie outside each other's intervals, set nothing; two of unequal
  width agree where the narrow centre lies within the wide one's standard
  deviation, the narrow one giving the time (amended 2026-12-31). A clock
  left alone a while is the lesser harm, and five operators by default
  (decision 0207, three until 2026-12-31) make the case rare.
- Measured against what it replaced in [measurement
  0401](../measurements/0401-atomos-time-beside-chrony-s-figures.md)
  (2026-12-25, roadmap M5.198): on the long run's router on the virtual
  clock it held the clock synchronised at every look of five boots and
  left at most 3.4 to 7.9 ms to correct where chrony left 57 ms
  (measurement 0120); its clock fell 12 to 22 ms behind the world's over
  each run's 70 minutes, which its stated offsets did not show -- the
  clock's drift, not the world reading's, as [measurement
  0414](../measurements/0414-atomos-time-s-steering-against-an-independent-reference.md)
  found against the kernel's own clock, and its filter's, item 14 below
  (roadmap M5.239);
  its synchronising process and steerer held more resident memory than
  chronyd's processes and less, as systemd counts their units -- a count
  the boot's restart of the synchronising unit favours -- than chrony's
  unit over NTS (measurements 0038 and 0065).

## Amendment of 2026-12-29 (timerefusals, roadmap M5.277)

The builder's, after a security finding the coordinator ruled on: one
hostile datagram cost the server 56 times an honest request, and the
client 114 times.

9. **One authenticator, opened at most once, and a message
   authentication code told by its length.** A packet's fields are
   framed whole before any authenticator is opened: a second
   authenticator is refused at once (`packet::Error::SecondAuthenticator`;
   RFC 8915 section 5.7, "exactly one"), so that a packet costs one
   opening at most however many it carries -- a request with 168 of
   them cost the server up to 806 us, and now costs 30 ns. 4 to 24 bytes
   after the header or the last field are a message authentication code
   (`packet::Error::MessageAuthenticationCode`), which RFC 7822 section
   7.5.1.4 tells from an extension field by that length, refused as one
   after a header of version 4 as of version 3. A client opens only what
   claims to answer its request, as read in the clear
   (`Packet::claims_to_answer`: the request waited for within its
   window, its origin timestamp the request's transmit timestamp, no
   unique identifier in the clear another's), so that a packet anybody
   sends costs it no opening; and it takes no time from an answer whose
   transmit timestamp is nought (`SourceAction::Untaken`, RFC 5905
   appendix A.5.1's receive check), the source not reached by it.
10. **A sealed kiss `RATE` keeps its source.** It slows the source, at
    least doubling its shortest interval, and keeps it with the cookies it
    carries -- no new key exchange while its latest answers are such
    kisses -- but counts as no reach: RFC 5905's reference implementation
    stops a packet of stratum 0 at its sixth test, before `reach |= 1`,
    and a kiss gives no time, so a server that answers only `RATE` leaves
    the selection once its reach has drained, never selected on an
    estimate that ages with each poll, and comes back with its next timed
    answer. Only `DENY` and `RSTR` give a server up.
11. **A key exchange's records by their critical bit, and names written
    absolute.** End of Message and Next Protocol Negotiation without the
    critical bit are refused (RFC 8915 sections 4.1.1 and 4.1.2); an
    answer is read up to 65,536 bytes, the least section 4 has a client
    accept; no record is written whose body is longer than its length can
    say; and a server an answer names may end with one dot, absolute
    (RFC 1034 section 3.1; section 4.1.7), and is taken as its relative
    form by DNS's one reader of a host name's text,
    `atomos_dns::name::relative_host_name` (the crate's own rule of a
    host's name, `key_exchange::host_name`, until the amendment of
    2026-12-25 below, item 13). A server answers a request of no algorithm
    it has with NTP version 4, an empty algorithm list and End of Message
    (section 4.1.5), and agrees no keys.


## Amendment of 2026-12-25 (ntpsound, roadmap M5.183)

The builder's, within the owner's decisions D-20261223-0713 (the newest
stable version of all software atomos builds) and D-20261222-1959 (time
tested against no other implementation). Written on 2026-12-25 as items
10 and 11, it landed after the amendment of 2026-12-29 above, whose items
took those numbers first.

12. **Its upstream moved, and the crate follows it where it still can.**
    ntpd-rs was renamed Statime; its protocol crate is `statime-ntp`, of
    which 2.0.0 (2026-12-22) follows ntp-proto 1.9.0 -- the last release
    under that name, after which ntp-proto published only
    `2.0.0-alpha.20261113`. Every file the protocol half follows was read
    against 2.0.0, entry by entry: none of its fixes applies to atomos's
    code (its stratum 16 sent as 0 is in `atomos-time serve` already; its
    padding field, key-set file and address filter are code atomos did not
    take), and the crate's manifest declares `statime-ntp` 1.9.0, followed
    at 2.0.0, for the 13 files still there (`ci/adopted/statime-ntp.sha256`
    and `.units`). The algorithm half did not move with them:
    `statime-algo` 0.3.0 is a new filter for a network of clocks -- link
    noise, an estimator, storage -- with no file that follows 1.9.0's
    Kalman filter, its configuration, matrices, selection or combiner, nor
    `clock.rs`. So `algorithm` and the clock's actions follow no upstream
    now: atomos's own, ntp-proto 1.9.0 their origin, kept in
    `ATTRIBUTION.md` as history. One difference of 2.0.0 is taken: a
    root dispersion is a bound (RFC 5905 sections 4 and 7.3 -- the most a
    clock may be off by besides half its root delay, which a client's root
    distance and `MAXDIST` read as one), where a filter's estimate is a
    standard deviation; a server said one deviation, which a client of
    chrony or of statime-ntp 2.0.0 took for a bound five times tighter
    than the clock's. So a server says
    `atomos_ntp::system::ROOT_DISPERSION_DEVIATIONS`, five, of its
    deviations -- PHI's growth, a bound already, once -- and a client
    reads a server's root dispersion as that many of the server's, as
    statime-ntp 2.0.0 does (`NTP_ROOT_DISPERSION_SD`, CHANGELOG
    beta.20261222, after NTPv5's definition); the kernel's estimated error
    stays the deviation (2026-12-25, the review's ruling on finding 2).
    Two are not taken: upstream's stratum 16 while nothing is selected,
    where atomos keeps its last and RFC 5905's hold-over grows its
    dispersion to `MAXDIST`; and its new initial burst of requests.
13. **RFC 8915's server rules, by construction.** `packet::read` gives a
    packet only where its one authenticator opened under the key
    (`packet::Error::Unsealed` where there is none, `Unauthenticated`
    where it did not open; a second is refused before any is opened, item
    9); NTS's negative acknowledgement, which carries none, is read
    unopened by the one source that takes it. A client's authenticator
    whose nonce and additional padding give fewer than 16 octets is
    discarded (section 5.6, `Unpadded`). A placeholder's contents are
    ignored and its length must be the cookie's (section 5.5);
    placeholders inside the seal count as well as those before it (section
    5.7). Any of NTS's fields -- an authenticator alone among them -- makes
    a request NTS's, answered over NTS or not at all, never plain. A key
    exchange's answer naming port 0 or a cookie of no byte is refused
    (sections 4.1.8, 4.1.6); a server it names is an IP address or a host
    name, relative or absolute, as DNS's one reader of a host name's text
    reads it (`atomos_dns::name::relative_host_name`, item 11), the one
    every crate that takes a host's name calls.

## Amendment of 2026-12-26 (clocksteer, roadmap M5.239)

The builder's, by the owner's standard that what atomos writes itself is
at least as good as what it replaces. Written on 2026-12-26 as item 12,
it landed after the amendments of 2026-12-29 and 2026-12-25 above, whose
items took the numbers up to 13 first.

14. **A measurement is weighed by its round trip.** Upstream's filter
    gave every measurement of a source one uncertainty, a quarter of the
    variance of its last eight round trips, however long the round trip
    it came by. But a measurement's offset is off by up to half of what
    its round trip took beyond the path's least (RFC 5905 section 8), and
    off one way where the excess falls on one way: on QEMU's virtual
    clock the answers wait on their way back, after the server read its
    clock, and the offsets measured fell by 0.3 of the round trip's excess
    over the shortest ([measurement
    0414](../measurements/0414-atomos-time-s-steering-against-an-independent-reference.md)).
    Weighed alike, those measurements pulled the clock 12 ms behind the
    world in the 70 minutes looked at, steadily, while each source's filter stated a
    few milliseconds. Now `AveragingBuffer::noise_estimate` gives a
    measurement the scatter of the four shortest of the last eight round
    trips, a quarter of their variance, as upstream's for its paths' own
    jitter, and adds the square of half its own round trip's excess over
    the shortest of them: a measurement over the path's least counts by
    its path's scatter alone, one held up 40 ms as one of a 20 ms
    deviation besides, and the filter follows the shortest round trips --
    a likeness of RFC 5905 section 10's least-delay principle, not section
    10's algorithm. The four shortest, not all eight, as a scatter of
    eight that holds the held-up ones would widen every measurement's
    uncertainty alike, the short ones' too -- what drew the clock off.
    The filter's outlier rule, its selection's radius and the delay it
    reports read the round trips as before. The variance does more than
    weigh the offset: the filter's probability and weight of each
    measurement come from it, and they set the source's poll interval and
    its estimate of the clock's wander, so an answer held up weighs
    little there too and a source held up often may poll less often. On
    the machine the intervals came out alike under both filters -- 16 s
    at the start, 64 s at the median during the looks and 128 s in their
    second half (measurement 0414); in simulation, answers held up at half
    the exchanges settle at 256 s where clean paths settle at 128 to 256,
    at three quarters at up to 512, which the property of answers held up
    bounds. Replayed through the filter,
    the recorded answers of that run keep the clock within 0.9 ms of the
    world's line at the median and 2.0 ms at the 95th percentile, where
    upstream's filter, replayed, left it 4.9 and 12.8 ms off, as it had
    run; every server stays selected at every look, and an operator made
    to say a time 50 ms ahead is selected at none
    (`crates/atomos-ntp/tests/steering.rs`). On the machine, three runs
    with it held the clock 1.7 to 2.6 ms from the line at the median and
    2.8 to 3.9 ms at the 95th percentile, where upstream's had been 5.0
    and 12.5. The alternatives were
    replayed against the world's readings themselves, before its line was
    fitted, where upstream's filter is 13.2 ms off at the 95th percentile
    and this one 3.7: upstream's variance with the excess added, 6.5 ms
    and the drift still 5 ms over the run; a floor of a third of the
    least round trip's half, squared, in place of the scatter, 3.6 ms --
    as close, but on a long path of the internet, even both ways, an
    uncertainty of several milliseconds no jitter shows, which would
    leave a near server's answers outweighing a far one's for nothing;
    and the selection's radius widened from a quarter of the round trip
    to RFC 5905's half, no difference on these answers and a liar's
    reach widened, so not taken. What it does not reach: where all eight
    round trips a source holds were held up, the shortest of them is long
    and the source's estimate leans by what it was held; in simulated
    worlds of answers held at up to 60 % of exchanges, an honest operator
    was outvoted for 13 minutes at the most, once in some 1,100 worlds,
    the clock within 0.8 ms throughout, and on the machine one run's
    clock still fell behind, less than half as fast. A longer memory of
    the path's least round trip would close it (roadmap M5.239).

## Second amendment of 2026-12-26 (clocksteer2, roadmap M5.239)

The builder's, within item 14 and decision 0207. Written on 2026-12-26
as items 13 to 15, renumbered as item 14 was (*Amendment of 2026-12-26*
above).

15. **The path's floor is the last hour's, and a slew leaves half a
    deviation.** Item 12 weighed a measurement by its round trip's excess
    over the shortest of the source's eight latest, and took its path's
    scatter from the four shortest of those eight. Where all eight were
    held up -- on the virtual clock three answers in four are held more
    than 10 ms -- their shortest was long, an answer held up as long
    weighed as a prompt one, and the estimate leaned: one run's clock fell
    5.8 ms behind over the hour, two more of the runs that followed 4 to 6
    ms (measurement 0414, runs 4 to 6). Now a server's round trips are
    `RoundTrips`: the eight latest, whose mean and variance the outlier
    rule, the selection's radius and the delay reported read as before,
    and those of the last hour of the monotonic clock -- the eight latest
    always among them, at most 256, the hour's at the shortest poll
    interval the defaults allow -- whose four shortest are the path's
    floor: the scatter a measurement counts by and the shortest its excess
    is taken over. An hour, as replayed on the seven recorded runs of
    measurement 0414 and judged against the servers' time -- the world's
    line moved by what the servers' answers of under 1.5 ms read it off,
    the one error a client can steer away, since it follows its servers
    and nothing past them: memories of 5, 10, 15, 20, 30, 45 minutes, an
    hour, 90 minutes, two hours, four and without end, the hour's and
    every longer one nearest at the mean of the seven 95th percentiles,
    0.97 ms, 20 and 45 minutes within 0.03 ms of it (0.99), 30 minutes
    1.13 and 15 minutes 1.37; against the line itself 15 and 20 minutes
    come out nearer, by a clock that leans further from its servers (at 15
    minutes 3.2 ms off them in the first run), which the line, standing
    0.9 to 1.3 ms behind them, rewards. No longer than the hour, so that a
    path that changed for good -- a new route, a machine moved to another
    network -- is weighed as it is within it (item 17 takes it sooner,
    which the hour alone did not: it left the clock free for that hour).
    A floor that ages instead,
    its shortest lengthened by a rate since it was measured, did worse at
    every rate replayed (1, 0.2 and 0.05 microseconds a second; explore
    runs of clocksteer2, the report's). Replayed, the seven runs hold the
    clock within 0.57 to 1.37 ms of their servers' time at the 95th
    percentile, where item 14's filter, replayed on the same answers, left
    it 1.05 to 5.11 ms off; every server is selected at every look; in
    simulated worlds of answers held up at 20 to 60 % of exchanges, the
    clock was 0.52 ms off at the most in 1,101 worlds and a server
    outvoted for three minutes once, where it was 0.8 ms and 13 minutes
    (`crates/atomos-ntp/tests/steering.rs`). The controller's gate stays
    at twice the estimate's deviation (decision 0207, *What holds now*,
    1); the share of the offset a slew leaves is half a deviation, where
    upstream left one. With the floor of the hour the deviation no longer
    carries the held-up answers, and leaving one, three quarters, a half,
    a quarter and none of it were replayed: they lie within 0.03 ms of one
    another at the mean of the seven 95th percentiles against the servers'
    time (0.98, 0.97, 0.96, 0.97 and 0.96 ms) and within 0.17 ms at any
    one run, none nearer on all seven. A half is nearer than one on the
    mean and on five runs of seven, up to 0.04 ms further on the other
    two, and keeps the first run's replay within the bounds against the
    line its test holds it to, 1.0 ms at the median and 2.1 at the 95th
    percentile (0.98 and 2.08), which one, now that the clock follows its
    servers more closely, no longer keeps (2.13 at the 95th percentile); a
    quarter and none keep the 95th percentile and leave the median (1.02
    and 1.06). A gate of one and a half deviations, leaving three
    quarters, came nearer than upstream's band, or as near, on all seven,
    and is not taken: decision 0207 fixes the gate the first setting waits
    for at two, and the controller has one gate for steps and slews alike.
16. **The poll interval judges an answer by the path as it is now.** With
    item 15's floor alone, the four shortest round trips of an hour can lie
    so close together that a prompt answer weighs nearly all, and one off by
    the path's own jitter seems a step, which drops the poll interval to
    its shortest: on the machine the servers were asked twice as often as
    before -- every 32.5 to 33.4 s at the median in four runs, 65 s in
    the seven before (measurement 0414, runs 8 to 11) -- and replayed,
    the poll interval at the looks was 16 s at the 10th percentile in six
    runs of nine and 32 s at the median in four, with up to 21 drops to
    the shortest in one run. The floor read from the 8, 16 or 32 shortest
    of the hour dropped less and still halved the median, and at 32 lost
    accuracy (1.19 ms against the servers' time at the mean of the 95th
    percentiles, where four gave 1.10); the eight latest's scatter for the
    estimate too gave item 14's poll back and all of the accuracy away
    (2.99 ms). Now the poll interval -- its count towards a
    longer or shorter one and its drop to the shortest -- judges an answer
    by the noise the eight latest give it: the scatter of their four
    shortest, as item 14 took it, and the answer's excess over the hour's
    floor, as the estimate counts it (`RoundTrips::poll_noise_estimate`).
    It is never less than item 14's noise, since the hour's shortest is
    never longer than the eight latest's. The estimate and the wander are
    weighed as item 15 weighs them, and the replays, whose answers come
    when they came, keep its figures to the hundredth of a millisecond;
    the poll interval at the looks is 32 s at the 10th percentile
    in all nine runs and 128 s at the median in five and 64 s in four,
    where item 14 had 128 s in six and 64 s in three, with 7 drops to the
    shortest in the nine where item 14 had 11; in simulated clean worlds
    the poll interval fell below 64 s in 7 of 100, where item 14's did in
    71 (explore runs of clocksteer2, the report's). In the simulated
    worlds of held-up answers, whose answers come when the poll interval
    asks them, the clock was 0.85 ms off at the most in 1,358 worlds over
    two runs, every server selected at every minute, the poll interval
    512 s at the longest. One departure stands: replayed, run 3 asks at
    64 s at the median where item 14 asked at 128 s -- the one run of the
    nine whose median halved; run 1 is at 64 s under both, the rest at
    128 s under both. The replay test holds each run's median at these
    figures and the 10th percentile at 32 s, runs 13 and 14 of the
    filter handed over at 128 s. On the machine, where the poll interval
    is what the servers bear, it did not shorten: runs 13, 14 and 16 asked
    their servers every 65.7, 65.1 and 65.1 s at the median and 131.7,
    132.1 and 131.3 s in the second half, as item 14's runs 2 to 4 did,
    65.3 s (measurement 0414). Of the filter handed over (item 17),
    run 18 asked every 65.3 s at the median and run 17 every 33.4 s in its
    first half, 131 s in its second: run 17's reference and answers were
    the most disturbed of all its runs, and its replay asks at 64 s with
    item 17 or without it (measurement 0414).
17. **A path that changed for good is taken as it is at the eighth
    answer that says so** (fix round 1 of the review clocksteer2). With
    the hour's floor alone, a path that lengthened for good -- a failover
    to another link, a tunnel come up -- had every answer weighed by its
    excess over the paths before it, 20 to 50 ms, for up to the hour:
    weighed out, the answers left the clock free. In simulated worlds
    whose clean paths of 1 to 10 ms each way lengthened by 20 to 50 ms
    after an hour while the clock's own rate moved by up to 20 ppm, the
    clock stood, from half an hour after the change on, 36 times a
    millisecond and half the jitter off the true time at the median and
    66 times at the most, in 60 worlds; item 14's eight latest, replayed
    in the same worlds, left it 21 ms off at the most over the two hours
    after the change, 6.5 at the median. Now the eight latest round
    trips, where they lie together more than three of their own
    deviations above the floor's shortest, say the path changed, and the
    floor's memory is cut back to them (`RoundTrips`, `CHANGED_PATH`).
    Held-up answers scatter as widely as they are held, eight held ones
    within about one of their deviations of the floor; eight of a changed
    path lie tens of them above it. Four latest answers were replayed
    too, and held-up answers on the virtual clock seemed a change: the
    first recorded run's clock stood 2.42 ms off its servers' time at the
    95th percentile, where eight leave it 1.12. With eight: from half an
    hour after the change, the clock within 0.36 of that bound at the
    most in 1,101 worlds, every server selected at 113 of the 120 minutes
    after it at the least; over the whole two hours 22 ms off at the
    most and 10 at the median in the 60 worlds -- the change and the
    rate's step together, where either alone left it 0.25 and 5.8 ms
    off: the answers of the changed path weigh again once eight of them
    have come. The recorded runs replay as before but for runs 3 and 5,
    which the rule moved by 0.02 ms or less at the 95th percentile
    against their servers' time; held-up worlds 0.77 ms off at the most
    in 1,101, drifting clean ones within 0.51 of their bound
    (`crates/atomos-ntp/tests/steering.rs`,
    `a_path_that_lengthens_for_good_is_taken_as_it_is_within_half_an_hour`).
    The floor is read once for each answer taken in, in one pass over the
    memory, not sorted for each estimate.

## Alternatives

- **ntp-proto as a dependency.** Its server, its NTP version 5, its MD5
  and its traits would come along, and its selection could not count by
  operator without a fork.
- **Keeping upstream's selection and adding an operator count to it.** The
  sweep for the most-overlapped point has no answer for a tie that is not
  arbitrary; RFC 5905's span with its count of centres outside is the
  standard, and refuses the case where a liar touches an honest interval.
- **Refusing every tie, as the first draft of this crate did.** It refused
  a liar who agreed with two honest operators of three as often as one who
  did not, leaving the clock unset with an honest majority present.
- **Keeping the panic threshold.** A process that ends where the time is
  far off cannot set it, and decision 0207's steerer bounds every step.
