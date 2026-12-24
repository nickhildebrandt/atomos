# 0153 -- The Network Time Protocol is atomos's own crate, adopted from ntp-proto, pure and counted by operator

**Date:** 2026-12-20 · **Status:** accepted (the owner's, by voice,
2026-12-20: chrony replaced by ntpd-rs adopted, R-110; agreement counted
per operator, time-service Q1); the crate's shape, its interface and the
changes below the builder's, within them · **Paragraphs:** §3, §4, §5,
§7, §11d · roadmap M5.151 · amended 2026-12-24, the initial burst (item
9, the builder's; M5.190) ·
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
allows. It depends on `atomos-cryptography` and `thiserror` alone.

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
   lowest and highest points where `m - f` intervals overlap, with no more
   than `f` centres outside. The operators whose centre lies in that span
   survive with all their servers, and the clock is set only where they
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
6. **Two faults of upstream's corrected.**
   - A source's filter passes over a measurement whose round trip is an
     outlier, unless the one before was passed over too. Upstream never
     clears that flag after a good measurement, so after the first outlier
     it never passed over another; atomos clears it.
   - A leap indicator of 3, unsynchronised, reaches the leap vote only as
     unknown; upstream panics there where a selection let one through.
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
9. **An initial burst, where the caller grants one** (amended 2026-12-24,
   M5.190). A source's filter averages its first eight samples before its
   Kalman filter starts, and until then no selection takes it over a round
   trip longer than some 15 ms; upstream asks a new source at the shortest
   poll interval, 16 s, so a machine that started with its clock unset
   knew the time two minutes after its first answers, and
   `time-sync.target`, every calendar job and every check of one waited
   that long (measured: keys agreed with six servers at 11.3 s into the
   boot, the first step at 126.6 s). A source granted a burst
   (`SourceConfiguration::initial_burst`) sends its first eight requests
   2 s apart instead (`source::BURST_INTERVAL`, `source::BURST_REQUESTS`),
   RFC 5905 section 13's burst as ntpd's and chrony's `iburst` ask it, and
   then at its poll interval as before; every request says the poll
   interval, never the burst's spacing. The samples, the filter, the
   selection and the quorum are untouched: the burst moves the same
   requests forward in time, so no step comes on fewer samples or fewer
   operators. It never cuts an answer's window short -- the next request
   waits for the last one's answer as long as an answer is taken -- and it
   ends at the first answer lost, so a server that does not answer is
   given up after the same three requests as before, spending the same
   cookies. A `RATE` kiss ends it at once and sets the timer anew past the
   shortest interval (upstream let the timer set before run out, for
   every source); a step ends every burst. Whom to grant one is the
   caller's: the time service grants a server's first source of the boot
   one, while the clock is not set, where its operator's published rules
   allow it (`atomos_time::configuration::NO_BURST`, empty: Netnod's "How
   to use NTS" and TimeNL's instructions configure `iburst`, PTB's data
   sheet v1.0 of 2026-02-12 says "Rate Limiting: ausgeschaltet" and sets
   clients no rule, and RFC 8633 says nothing of bursts -- read on
   2026-12-24); a marker in `/run` keeps a process started again in the
   boot from granting another.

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
- A tie between two stretches of agreement, and two agreeing operators
  whose centres lie outside each other's intervals, set nothing. A clock
  left alone a while is the lesser harm, and three operators by default
  (decision 0207) make the case rare.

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
