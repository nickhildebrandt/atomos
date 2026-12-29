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
amended 2026-12-29, an initial burst that covers a lost first answer
(item 12, the builder's within the coordinator's reopening of M5.190
on 2026-12-27) ·
[decision 0207](0207-the-time-service.md) ·
[decision 0125](0125-atomos-syscall.md)

## Context

Decision 0207 replaces chrony with a time service of atomos's own,
`atomos-time`, whose network process holds no privilege and asks a
separate, confined process to set the clock. It needs the protocol: NTP
version 4's packets (RFC 5905), NTS's extension fields and key exchange
(RFC 8915), and a filter, selection and control of the clock that are
known to keep good time. ntpd-rs has them in its crate `ntp-proto`, which
two audits have read; its daemon around them is what atomos does not
take (decision 0207 says why).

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
allows. It depends on `atomos-cryptography` and `thiserror` alone. *Amended 2026-12-24* (block originmanifest, roadmap M0.377;
[decision 0125](0125-atomos-syscall.md)'s amendment of that day):
`ci/adopted.tsv` is deleted; the crate's manifest declares ntp-proto 1.9.0
with its checksum, its `ATTRIBUTION.md` lists every file of its `src/`
against the file it follows and names the units of ntp-proto it did not
take, and `ci/adopted/ntp-proto.units` records those units.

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
3. **A server's answer, written by the same types.** `NtpPacket::answer`
   writes the answer to a request read under the client-to-server key, its
   unique identifier back and new cookies sealed under the
   server-to-client key (RFC 8915 section 5.7); `negative_acknowledgement`
   writes the kiss `NTSN`; `packet::read_unopened` reads a request before
   the key is known, for its cookie. The time service's tests answer their
   client with them, and the serve slice (M5.155) will; the server's key
   set, its cookies' contents and its key exchange are that slice's.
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
   step before the host's clock is taken (`KalmanClockController::taken`);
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
5. **No panic threshold, and a step above a second.** The controller steps
   where the correction exceeds a second -- at the start or later, once a
   quorum agrees -- and slews below it; it never ends the process.
   Upstream's startup and running panic thresholds, its accepted-step
   counts and its `process::exit` are gone: the steerer's bounds are the
   limit (decision 0207). Nothing is done before a quorum agrees. A step
   the steerer refused is put back (`System::handle_step_refused`); one
   whose outcome is not known -- the steerer was asked and never answered
   -- is neither put back nor built on (`System::handle_step_unknown`):
   every snapshot is dropped and every source's filter starts again
   (`KalmanControllerMessage::Restart`), so that no estimate of the clock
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
     neither (`ci/adopted.tsv`).
7. **A negative acknowledgement counts.** A source asks for a new key
   exchange (`NtpSourceAction::Reset`) when its cookies are gone, when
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

- The crate is 9 modules, each with its tests: every packet reads back as
  written, a changed byte of a sealed packet never reads as an answer, the
  readers of packets and of the key exchange never panic on any bytes, a
  filter's uncertainty is never negative and grows without measurements,
  and the selection's properties above. An integration test drives two
  sources and the system through the public interface alone, answered by
  the crate's own server writer. Two fuzz targets, `read_ntp_packet` and
  `read_nts_key_exchange`, feed its readers.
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
  left alone a while is the lesser harm, and three operators by default
  (decision 0207) make the case rare.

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
   (`NtpPacket::claims_to_answer`: the request waited for within its
   window, its origin timestamp the request's transmit timestamp, no
   unique identifier in the clear another's), so that a packet anybody
   sends costs it no opening; and it takes no time from an answer whose
   transmit timestamp is nought (`NtpSourceAction::Untaken`, RFC 5905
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
    form by the crate's own rule of a host's name,
    `key_exchange::host_name`. A server answers a request of no algorithm
    it has with NTP version 4, an empty algorithm list and End of Message
    (section 4.1.5), and agrees no keys.

## Amendment of 2026-12-29 (timeburst, roadmap M5.190)

12. **An initial burst, where the caller grants one** (amended
    2026-12-29; REQ-TIME-256, M5.190). Since item 6's corrections a
    source counts from its first answer, and two operators' first answers
    step the clock a tenth of a second after the keys; but where one of
    them is lost, upstream asks again only at the shortest poll interval,
    16 s on, and the clock of a machine just started -- `time-sync.target`,
    every calendar job and every check of one with it -- stays unset that
    long (1 of 69 captured runs of the clocked test, 2026-12-24 to 12-27).
    A source granted a burst (`SourceConfiguration::initial_burst`) asks
    again 2 s after each request (`source::BURST_INTERVAL`), RFC 5905
    section 13's burst as ntpd's and chrony's `iburst` ask, whether or not
    the last one's answer came, until its first answer is taken; then the
    timer that burst set is set anew to the poll interval after the last
    request, as a source granted none would ask. It is at most three
    requests (`source::BURST_REQUESTS`), the requests a source asks a
    server that never answers before it starts again from the key
    exchange: a burst moves those requests forward in time and adds none
    where answers come within 2 s, the same cookies spent and the server
    given up at the same request. Where nothing is lost it is the one
    request a source granted none sends. An answer later than the burst's
    next request is not taken -- one that took two seconds measures nothing
    a selection takes, which takes a source over a round trip of up to
    200 ms (item 6) -- so a server that answers only after 2 s to 5 s is
    asked three times, where a source granted none takes its first answer. A step ends it, the timer it set running out as it was; a
    `RATE` kiss ends it at once and sets the timer anew past the shortest
    interval, from the kiss, stretched by the last request's jitter -- for
    every source, granted a burst or not: upstream let the timer set before
    run out. Every request says the poll interval, never the
    burst's spacing. The samples, the filter, the selection and the quorum
    are untouched. Whom to grant one is the caller's: the time service
    grants a server's first source of the boot one, while the clock is not
    set, where its operator's own published rules allow it -- one whose
    rules say nothing of it is listed in
    `atomos_time::configuration::NO_BURST` and gets the ordinary first
    question (the coordinator's rule, 2026-12-29). Read on 2026-12-29:
    Netnod's "How to use NTS" gives `iburst` for its NTS servers in its own
    examples and states no poll minimum, burst rule or limit; TimeNL's own
    examples give `iburst`, for NTS too, under a fair-use policy the usual
    programs' defaults keep within, and it may filter or limit rates; RFC
    8633 says nothing of bursts (5.4: a kiss-of-death is respected and the
    poll interval raised; 3.6: only servers one may use). PTB's page
    answered 404 that day; its data sheet v1.0 of 2026-02-12, read on
    2026-12-24 and not again, says "Rate Limiting: ausgeschaltet" and
    nothing of bursts, so `ptb.de` is listed. A marker in `/run` keeps a process
    started again in the boot from granting another. The first form of this
    item (2026-12-24) asked a source's first eight requests 2 s apart to
    fill the starting filter sooner and ended at the first answer lost --
    the one case it is now for; item 6's corrections made the eight
    samples needless, and it was withdrawn before it landed (2026-12-25).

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
