# 0253 — Realtime scheduling is granted by a service of its own

**Date:** 2026-12-22 · **Status:** accepted (coordinator, 2026-12-22; amends
the place R22.47 names, not its contract); amended 2026-12-25 (§7, the
canary on duty) and 2026-12-26 (§6, the unit's layer, and "Only realtime
threads starve it") · **Amends:**
[0220](0220-the-media-stack-is-a-module-of-its-own.md) (point 3: the grant
is this program's, not the login daemon's; the rest of the point stands) · **Paragraphs:** §5, §12, §12b,
§15 · rulebook R22.35, R22.47 · roadmap M22.150, M22.100, M22.16, M22.9 · decisions
[0216](0216-a-peer-s-identity-by-its-pidfd.md), 0220 (the media stack), the
coordinator's
disposition of media1's review (2026-12-21: "one realtime mechanism ... no
RTKit and no polkit dependency"), and the coordinator's decisions on the
block's review (2026-12-22: a separate service on RealtimeKit's interface;
the starvation canary built now; the threads capped at what PipeWire uses);
[measurement 0188](../measurements/0188-the-realtime-threads-the-sound-server-holds.md)

## Context

A thread that must keep a deadline runs ahead of every ordinary thread only
under a realtime policy: the compositor's KMS thread, which commits a frame
before the screen's next refresh, and the sound server's data threads, which
fill the card's buffer before it runs dry. No program of a person's may set
one for itself -- the desktop's services run with `RestrictRealtime=yes`,
nobody's `RLIMIT_RTPRIO` is raised, and Debian's `pipewire` group with its
limit of 95 is never used (decision 0220) -- so the policy is granted from
outside.

R22.47 and M22.100 say how: a caller-checked grant, `SCHED_RR` with
`SCHED_RESET_ON_FORK` at a bounded priority, to a thread of the caller's own
that has set `RLIMIT_RTTIME`, within RealtimeKit's bounds -- priority 20 at
most, 200 ms of realtime time at most -- answered on the interface PipeWire's
`module-rt` already speaks, RealtimeKit's `org.freedesktop.RealtimeKit1` on
the system bus. They name the login daemon as the one that grants it.

The login daemon was built (M22.16, `docs/desktop/login.md`) as a service
account in group `shadow`, which runs PAM and reads the passwords' hashes,
with **no capability** and `ProtectProc=invisible`: it reads only its own
pidfd's `fdinfo`, logind's records and the scopes' `cgroup.procs`. The grant
needs what that design rules out:

- **`CAP_SYS_NICE`.** `sched_setscheduler(2)` on another user's thread, and a
  realtime policy above the caller's `RLIMIT_RTPRIO`, are refused without it
  -- RealtimeKit holds it for the same reason.
- **Another user's `/proc/<pid>`.** That the caller bounded its realtime
  time is said only in `/proc/<pid>/limits` (or by `prlimit(2)`, which needs
  `CAP_SYS_RESOURCE` for another user's process), and that the thread is the
  caller's only in `/proc/<pid>/task/<tid>`; `ProtectProc=invisible` hides
  both.
- **`RestrictRealtime=` lifted.** systemd's filter refuses a realtime policy
  in every `sched_setscheduler(2)` of the unit's, whoever's thread it names.
- **An endpoint every user's process may send to**: the system bus, whose
  messages a service parses before it judges their sender.

## Decision

1. **The grant is a program of its own, `atomos-realtime`** -- a crate,
   a system service and an account of its own -- the one process that holds
   `CAP_SYS_NICE`. The login daemon stays as it was built: no capability,
   `ProtectProc=invisible`, no bus endpoint of its own. A process that reads
   password hashes and runs PAM's modules does not also hold a scheduling
   capability and parse what any process sends on the system bus; a process
   that holds that capability does not read password hashes (CONTRIBUTING
   §12, one job and least privilege per program). The contract is R22.47's
   and M22.100's unchanged; only its place moves.
2. **One interface, RealtimeKit's.** The service owns
   `org.freedesktop.RealtimeKit1` on the system bus and answers
   `MakeThreadRealtime` and `MakeThreadRealtimeWithPID`, and the properties
   `MaxRealtimePriority` (20, the sound server's bound), `RTTimeUSecMax`
   (200000) and `MinNiceLevel` (0). PipeWire asks it as it is; Mutter's KMS thread asks the same
   interface, and the atomos compositor's KMS thread (M22.9) is to ask it
   too, through `atomos-dbus` -- one way for both, where R22.47 named a
   method of the login daemon's Varlink interface for the compositor. A
   raised nice level (`MakeThreadHighPriority`) is refused: the grant is
   realtime scheduling alone.
3. **Who may ask**, judged by the bus's pidfd of the caller
   (`GetConnectionCredentials`' `ProcessFD`) through `atomos-peer` (decision
   0216), never by a number the caller says:
   - the **compositor**: the leader of a logind session of class `user`
     opened through the PAM service `atomos-desktop`, that session in the
     foreground of its seat (`SEAT=`, `ACTIVE=1`), at priority 1 at most --
     R22.47's `SCHED_RR` 1 for the KMS thread, so that a frame never waits
     on the sound;
   - the **sound server**: a process of `pipewire.service` or of
     `pipewire-pulse.service` -- PipeWire's server of PulseAudio's
     protocol, whose data threads carry the sound of every PulseAudio
     program -- in `session.slice` of a person's own manager, the person
     having a session in the foreground of a seat (`ACTIVE_SEATS=`), at
     priority 20 at most.
   WirePlumber asks as well and is refused: it decides where sound goes and
   moves none, so a late WirePlumber delays a change of route, never a
   buffer. A login over SSH is at no seat. Within one person the sound server's unit
   is a hurdle, not a boundary (decision 0216, "What it holds"); the
   boundary is the person at the screen.
4. **What is granted.** The priority asked for, within the caller's bound;
   the thread one of the caller's own, named by a pidfd of the thread
   (`PIDFD_THREAD`) and found among `/proc/<pid>/task`; the caller's hard
   `RLIMIT_RTTIME` set by itself and at most 200 ms; the caller and the
   thread both still there after the checks. Then `SCHED_RR |
   SCHED_RESET_ON_FORK` -- round robin, not first-in first-out: the brief
   of this block asked for "`SCHED_FIFO`/`SCHED_RR`", R22.47 and
   RealtimeKit grant round robin alone, which shares the processor between
   threads of one priority where `SCHED_FIFO` lets one keep it. A thread
   that ended between the last check and the call may have left its number
   to another: the scheduling read of the number just before the call is
   set back on it, and the call refused. Nothing raises a limit of the
   caller's.
5. **Said and limited.** Every grant and every refusal is a journal line
   with the thread, the process, the user and why -- refusals of a raised
   nice level and of malformed arguments among them. A user is answered at
   most 25 times in 20 s (RealtimeKit's burst limit), counted per user, the
   first refusal of a window said and the rest not; the calls whose caller
   the bus cannot tell (it left before it was asked about) are counted
   together alike. A person's sound server holds at most 2 threads at
   realtime at once -- one data loop each of `pipewire` and
   `pipewire-pulse`, all PipeWire asks for on the desktop (measurement
   0188) -- and their compositor 1, its KMS thread; each held by its pidfd
   until it ends: the rate bounds how fast, this how much. RealtimeKit's
   `threads-per-user-max` of 25 is as many processors as a person could
   keep busy; this is the two a sound server runs on. What a call costs is
   bounded before it is read: arguments are decoded only of the methods'
   own signatures, property names read in place, and an error repeats at
   most 64 characters of a caller's text.
6. **The unit.** Its own account (§12b), `Type=notify`, started by the
   system bus for its name's first call through systemd
   (`SystemdService=`); one capability; under the baseline but for two
   directives, a case of the closed list (`Exception::RealtimeGrant`):
   `RestrictRealtime` and `ProtectProc` lifted, `ProcSubset=pid` kept. The
   bus's policy lets its account alone own the name, and every account call
   it. It is laid with the desktop session. Its memory (96 MiB) holds a
   call of the system bus's largest size, 32 MiB, beside the 16 MiB its
   connection keeps waiting, so that no caller ends it by size; should it
   end all the same, it is started again after a wait that grows, with no
   start limit, so that no caller stops it for good. The policy file is
   XML from its first line: the system bus skips a file of `system.d` it
   cannot parse -- a `#` header line makes one -- and goes on refusing
   every call to the name. Three threads, and one task spare.
   **Amended 2026-12-26** (block realtimeplace, the coordinator's brief from
   breakwaits' reading of train T, [measurement
   0424](../measurements/0424-the-realtime-grant-s-canary-beside-a-fork-bomb.md)):
   **the unit stands in the base, in the agent's layer**
   (`base-agent.slice`, [decision 0152](0152-layer-isolation.md) §1-2: what
   looks after the machine). It had no layer said, and a unit nobody placed
   stands in the workload, where it shared the workload's processors, tasks
   and memory with whatever floods them: beside the exhaustion claims' fork
   bomb its canary went unheard past 750 ms in 10 of 20 storms (750 to
   941 ms) and it left 265 of 400 calls unanswered within that bound, where in the base
   it answered every call within 67 ms and its canary waited 4.2 ms at most
   -- so that the sound server's threads were demoted and refused for 300 s
   with no realtime thread at fault (a sound test of train T waited 438.7 s
   for it, against its 190). The canary is the machine's guard against
   realtime threads, and has to see those alone. The claim
   `exhaustion:realtime_grant_beside_fork_bomb` holds it, while the catalogue's
   fork bomb is at its bound, below `base.slice`, answering within the
   canary's 750 ms, the same run, its canary never said starved; broken by
   the unit placed in the workload again. Nothing below it waits for it:
   its callers, the compositor and the sound server, ask it over the system
   bus, which starts it. The canary's 750 ms and 300 s stay.
7. **The starvation canary**, on RealtimeKit's model, built with the grant
   (`atomos_realtime::canary`): a thread of the service's own at the top of
   ordinary scheduling, nice -20, cheeps every 250 ms, and a watchdog
   thread, `SCHED_FIFO` at 21 -- above every grant -- looks as often.
   Unheard past 750 ms, realtime threads have kept the processors from
   ordinary ones: every thread granted is demoted to `SCHED_OTHER` at once,
   by its pidfd as it was granted, grants are refused for 300 s
   (RealtimeKit's `canary-refuse-sec`), and one warning says how long the
   canary went unheard and which threads were demoted, written after the
   demotion; a thread that could not be demoted is an error line of its
   own. The threshold is under a second because the kernel's throttle
   (`sched_rt_runtime_us`, 950 ms of every second) gives ordinary threads
   the rest of each second: RealtimeKit's ten seconds are never reached
   under it. A look of the watchdog's more than twice the cheep after its
   last says the machine stood still -- suspended, or a virtual machine's
   processors not run -- and the silence counts from then. The grant and
   the watchdog share one lock: a grant is judged and made holding it, and
   the demotion takes every thread held holding it, so no thread is
   granted unseen while the others are demoted. Where the canary's nice
   value or the watchdog's policy cannot be set, nothing guards the grants,
   and no thread is granted at all, said once as the service starts and
   in each refusal.
   **Amended 2026-12-25** (block canaryonneed, roadmap M22.405; the
   coordinator's brief of 2026-12-24 23:22, from the idle record of the
   test laptop that night, where the grant was the largest waker of the
   whole machine, 4796 wakeups in 600 s): the canary and its watchdog are
   **on duty only while there is something to guard** -- from the grant
   that holds a thread until a look of the watchdog's finds no thread held
   running and no refusal under way; each held thread's pidfd is asked at
   that look, which the watchdog makes every 250 ms on duty anyway, so the
   end costs no wakeup of its own and the duty ends at most one look after
   the last holder. Both threads still start with the service and set
   their scheduling then, so that a service that cannot guard says so as
   it starts; off duty both wait on a condition no timer wakes, and the
   service is woken by nothing but a call -- and once an hour by the
   thread that answers, whose wait on the bus is bounded so. The duty is
   begun and ended under the lock the grant and the demotion share, so no
   grant comes between. While a thread is held, and through a refusal, the
   watch is unchanged: the same 250 ms, 750 ms and 300 s, the same
   demotion and its lengthening. What is given up: with no thread held, a
   starvation by realtime threads the grant never gave (the kernel's,
   another service's) is no longer found before the next grant -- there
   was nothing to demote, only grants to refuse; that grant now puts the
   canary on duty, and a starvation that goes on is found at the
   watchdog's first look past 750 ms of silence after it, and the grant
   demoted and refused, as any is. And with no thread held, such a
   starvation is no longer said: the warning "no thread granted ran to
   demote" was the machine's one word of realtime starvation no grant
   caused. It is the node's health readout's to say (roadmap M7.80, the
   coordinator's ruling on this block's review, 2026-12-25), from the
   kernel's own word and with no polling at rest -- this service's remedy
   cannot reach those threads. **The canary and the watchdog share no
   lock** (the same review): the shift is one atomic word and each waits
   on a lock of its own, so that a canary preempted inside its lock keeps
   the watchdog from nothing. **Not taken: ending the process when
   idle**, for the bus to start it again by its name: off duty it wakes
   once an hour and holds a few MiB, below the ten largest processes of
   the record; ending would have to keep a refusal and the calls' windows
   across the end (or wait them out) and release its name before it
   drains its queue, to lose no call -- and on a desktop with sound it is
   never idle: PipeWire and its PulseAudio server hold their data loops at
   realtime for the whole session (measurement 0188).

## Alternatives not taken

- **In the login daemon, as R22.47 first said.** It would give
  `CAP_SYS_NICE`, every other user's `/proc` and a system-bus endpoint to
  the process that runs PAM and reads `/etc/shadow`, and it would wait for
  the login daemon's wiring into the desktop module, which waits for the
  desktop's session template. If the owner prefers it there, the crate's
  service loop runs as a thread of the login daemon's unchanged; the
  login daemon's unit then takes the exception and the capability.
- **RealtimeKit.** A daemon with polkit beside it, root with three
  capabilities, and a polkit policy deciding by `allow_active` -- what
  decision 0220's disposition ruled out.
- **The callers' units with `LimitRTPRIO=` and no grant.** Any process of
  the person may move into the unit's group and inherit nothing, but a
  realtime priority limit is a process's own to use on any of its threads,
  with no caller check and no per-thread bound.
- **Reading the realtime limit with `prlimit(2)`** instead of
  `/proc/<pid>/limits`: it needs `CAP_SYS_RESOURCE`, which can raise any
  limit of any process.
- **No canary, the kernel's throttle and the bounds alone** (this
  decision's first proposal): the throttle leaves ordinary threads a
  twentieth of each processor, which is what a process of the person's
  that joined the sound server's group, its threads each blocking now and
  then, could leave everyone else. The coordinator decided best by
  default: the protection built now, not after a measurement.
- **RealtimeKit's thresholds** (a cheep every 5 s, 10 s unheard): under
  the throttle an ordinary thread is never kept waiting a full second, so
  they never fire.
- **RealtimeKit's 25 threads a person**: as many processors kept from
  ordinary threads as a person could have granted.
- **`sched_setattr(2)`**, which systemd's `RestrictRealtime=` filter does
  not see: setting a realtime policy past a filter that exists to refuse it
  is a bypass, not a grant. The filter is lifted for this one unit, said in
  it.

## Consequences

- R22.47's grant is built for the sound server (M22.150, for M22.100) and
  ready for the compositor: no KMS thread exists yet (the compositor commits on its main
  thread, M22.9), so the compositor's caller check is tested against
  logind's records alone until M22.9 asks.
- The login daemon's row (M22.16) no longer carries the realtime grant;
  `oom_score_adj` stays `OOMScoreAdjust=` of the system units (DQ-3).
- **Only realtime threads starve it** -- within its own group of the
  processors. Ordinary threads, however many and however busy, never keep
  the canary from running among the threads it shares a group with: the
  kernel's fair scheduler (EEVDF) places a thread that slept first as it
  wakes. Measured on the build VM: a canary under `SCHED_IDLE`, on the one
  processor 25 busy threads of nice 0 shared, waited 2.5 ms a wake on
  average. So no ordinary load demotes a grant -- and no test without
  `CAP_SYS_NICE` can starve it: the service's tests stand its silence in at
  the clock it reads (`Settings::clock`). *(Amended 2026-12-26: that holds
  where the grant's slice is not the one flooded. Each slice is given its
  share of the processors as a whole, and the canary's nice value counts
  only inside its own unit's group: in `workload.slice`, beside a fork bomb
  there, it went unheard past its 750 ms in 10 of 20 storms ([measurement
  0424](../measurements/0424-the-realtime-grant-s-canary-beside-a-fork-bomb.md));
  hence the unit's place in the base, §6.)*
- **What the canary does not see.** It sees processors taken from ordinary
  threads; it does not see a share cut short. A granted thread that leaves
  its processor at times, or more processors than such threads, lets the
  canary run between, and the machine keeps the rest: that case is bounded
  by the two threads a sound server holds. Nor does it tell one processor
  of a virtual machine not run by its host, while another runs the
  watchdog, from starvation: there the grants are demoted in error, said
  as any demotion is.
- Tests: unit and property tests of the bounds, the limits reader, the
  caller check, the rate and the canary's judgement; the grant against
  real threads with a scheduler of the test's own; the service on a bus of
  the test's own, with the review's scenario -- 25 threads granted, each
  running 150 ms and blocking a moment on one processor, the canary's
  silence stood in for at the clock it reads -- demoted and the next grant
  refused; the program on it, and
  the policy file on a bus that refuses as the system bus does; the fuzz
  target `read_realtime_files`; and in QEMU, the grant's canary at nice -20
  and its watchdog at `SCHED_FIFO` 21, one data thread each of PipeWire and
  of its PulseAudio server at the granted priority for the person at the
  screen, refusals for WirePlumber, for a process of the person's over SSH
  and for root's, the refusal as at no seat's screen once the person is
  logged in over SSH alone (one session held open), and the canary never
  found starved.

## Amended 2026-12-23: the person at the screen judged by atomos-peer's one rule (proposed by block admission, archreview-r11 R11-2 item 3, for the coordinator to accept)

Point 3 named two readings of "the person at the machine's screen" -- a
session's `SEAT=` and `ACTIVE=1` for the compositor, the person's
`ACTIVE_SEATS=` for the sound server -- beside the power service's third.
They are read in one place now, atomos-peer's rule (decision 0216 as
amended on 2026-12-23), and judged the same: a session in the foreground
of a seat (`STATE=active`, `SEAT=`) and opened at the machine
(`REMOTE=0`). The compositor's session is the caller's own, as polkitd
places it (`Rule::ActiveLocalSession`); the sound server's is any session
of its person's (`Rule::ActiveLocalUser`).

- **The compositor**: the leader of a desktop session (`judged_session_pidfd`,
  as before), and that process of the person in front. A desktop session
  opened from afar is refused, which `ACTIVE=1` let pass.
- **The sound server**: a process of `pipewire.service` or
  `pipewire-pulse.service` (`Rule::PersonUnit`), while its person is in
  front: a session of theirs, whichever, in the foreground of a seat and
  opened at the machine (`Rule::ActiveLocalUser`) -- what `ACTIVE_SEATS=`
  asked, and now without a remote session on a seat. Their text console
  in front with the desktop behind it counts: the coordinator ruled on
  2026-12-28 ("keep what was") against judging the sound server by its
  placement in the display session, which the block proposed. The refusal
  protects nobody -- it is the same person at the same machine --, and it
  can hurt: a sound server that asks while its person is on a text console
  would run without its priority after they return. Another person in
  front, or nobody, is refused as before.
- `atomos_peer::seated`, `logind::active_seats`, `Record::in_foreground`
  and `InSession::foreground` are gone; the refusals keep their words.

## Amended 2026-12-30: an ask refused at no screen is granted once the person comes to it (the coordinator's ruling on block sessionunits, item 2)

The person's sound server is a unit of the system's manager, started with
their first login (decision 0220, docs/modules/media.md). That login's
runtime directory comes before their desktop session reaches the screen,
so PipeWire and its PulseAudio server ask for their data threads while the
person is at no seat's screen, are refused as such, and never ask again:
measured in QEMU on 2026-12-30, the sound of the whole first session ran
without realtime until a test started the servers again. A person who
leaves the screen and comes back, or another who comes to it, meets the
same.

- **The grant asks again, as logind saves its records.** A sound server's
  ask refused as its person is at no seat's screen is kept -- the caller's
  pidfd, the thread and the priority, at most as many for a person as
  their sound server is granted threads -- and judged again whenever
  logind saves one of the records the judgment reads, of a session or of a
  person (`/run/systemd/sessions`, `/run/systemd/users`): each directory
  watched through the one event loop's `FileWatch::directory`, never its
  files, as logind saves a record by writing a file under another name
  and renaming it over the old one. Every change of a name there judges
  every ask kept again, and so do saves lost to an overflow of the
  kernel's queue. The watches stand before the service takes its name, so
  before anything is judged, and a directory gone ends the service, said.
  That is the event sd-login's own monitor follows
  (`sd_login_monitor_new(3)`), and the records are the judgment's one word
  on who is in front (decision 0216, point 4): the answer never hangs on
  when logind saves them, and nothing beside them is asked.
- **A kept ask has an end.** It goes when its caller's connection to the
  bus goes (the bus's `NameOwnerChanged` of the caller's unique name,
  followed while an ask of it is kept, its standing asked once the rule
  stands), when it is granted, or when its process has ended. At most as
  many are kept for a person as their sound server is granted threads,
  the oldest let go, and at most 32 of every person together
  (`MOST_KEPT`): past that a new ask is refused as it is and not kept, and
  none kept before is let go for it. Before a new ask is refused at that
  bound, the bus is asked once of each kept caller whether its connection
  still stands, and the asks of those gone are let go: a word of a
  connection's end the bus lost keeps no ask that lasts. Nothing is asked
  below the bound, and a caller the bus does not answer for stays kept
  (coordinator, 2026-12-31). A first
  form of this amendment judged again on logind's `PropertiesChanged` of
  a seat, after a `Ping` of logind; in QEMU on 2026-12-30 (run q10) a
  sound server's two asks were refused at no seat's screen while its
  person's session was already at seat0, and nothing judged them again:
  each judgment after a seat's word read records that did not yet say the
  person in front, and the save that came to say it was followed by no
  word of a seat. A unit test stands the case -- the session's record
  saved `STATE=opening` as the seat's word comes, `active` after it with
  no word -- red on the first form and green on this one. Which of
  logind's saves comes without a seat's word was not proven against
  logind's source (the guest's systemd is 263); the mend does not rest on
  it, as it judges again on every save. The judgment
  is the one a call gets: the same rule (`Rule::ActiveLocalUser`), the
  records read afresh, the same bounds; a grant is said as a call's grant
  is, and the refusal at no screen is said once, as before. A process
  that ended is let go unsaid. The service ends, said, where the
  directories cannot be watched, before it takes its name.
- **Not yet: a demoted sound server granted again.** A sound server's
  threads demoted by the starvation canary (point 7) are not kept as
  asks yet: a sound server demoted once stays demoted until it is started
  again, as on develop before this amendment, since it asks once at its
  start. By the coordinator's ruling of 2026-12-31 00:05 (finding
  speed-r14-5) it is granted again through these same kept asks, once
  the refusal has ended and at most once a minute for one caller; that
  follows as an entry of its own.
- **Not taken: ordering the sound units after the session.** It would
  mend the first login alone; a session that comes back to the screen, or
  another person's, would have the same gap.
- **When the session leaves the screen, nothing is taken back.** A thread
  granted keeps `SCHED_RR` until it ends, as before this amendment: the
  held bound and the canary still hold it, and no grant is withdrawn when
  its person leaves the screen. Withdrawing it is not part of this block.

## Amended 2026-12-30: the sound units' realtime refused by their limit (the coordinator's ruling on denialsall's review)

The desktop's sound units -- each person's instance of PipeWire's,
WirePlumber's and the PulseAudio server's, units of the system's manager
(decision 0220) -- no longer carry `RestrictRealtime=yes`: their realtime
limit is 0, soft and hard (`LimitRTPRIO=0`), in its place. Every other
confined unit keeps `RestrictRealtime=yes`. The units that get the limit
are one list, `atomos_config::media::REALTIME_LIMITED`; the media module
says so in each one's manifest (`Realtime::Limited`), and the compiler of a
program's walls (`atomos_program_manifest::Walls`) writes the limit in the
filter's place with the reason above it
(`atomos_program_manifest::REALTIME_LIMITED_BECAUSE`), and the filter in
every other unit: the one form or the other, never neither, never both.

- **Why.** Since every enforcer's refusal fails a test (D-20261227-1526-6,
  roadmap M4.283), the filter's refusals are recorded: `module-rt`, asking
  RealtimeKit's interface, first sets its thread `SCHED_OTHER` with
  `SCHED_RESET_ON_FORK` -- no realtime policy -- and the filter refused
  that on every start (measured on a desktop boot, 2026-12-30). The limit
  is the same wall, set by the kernel, and refuses what nobody asks.
- **Not a loosening.** A process of a sound unit, as its person, is refused
  `SCHED_FIFO`, `SCHED_RR` and `SCHED_DEADLINE` -- each with
  `SCHED_RESET_ON_FORK` and without -- with `EPERM`; it cannot raise the
  limit again, its hard limit 0 and no `CAP_SYS_RESOURCE` held; and
  `atomos-realtime`'s grant, made from outside by the one holder of
  `CAP_SYS_NICE`, still takes. The QEMU test of realtime scheduling asks
  each of these of a probe each unit runs as its own program, in its own
  sandbox and limits; `media:sound/realtime_limited/<unit>` (level 3)
  claims the limit of each as the system's manager reads it. The units'
  exposure score rises by exactly the one check, `RestrictRealtime=`
  (systemd 257's weight 500): as the units were first laid, user units of
  the person's manager, measured by `systemd-analyze security`, 1.5 to 1.6
  for `pipewire.service` and `pipewire-pulse.service` and 2.0 to 2.1 for
  `wireplumber.service`; as units of the system's manager, 0.6 to 0.7 for
  `pipewire@<uid>.service` and `pipewire-pulse@<uid>.service` and 1.1 to
  1.2 for `wireplumber@<uid>.service`, as atomos's derivation of systemd
  257's score says them in each unit (`X-AtomosExposure=`), which the
  score's oracle holds to `systemd-analyze security`.
- **WirePlumber.** It loads `module-rt` through its own reader of its
  configuration, which the media module's section in `wireplumber.conf.d`
  did not reach: its own attempt at `SCHED_FIFO` stands, and with the limit
  at 0 the kernel refuses it without a record. No drop-in of WirePlumber's
  says otherwise.
- **The nice level.** PipeWire's configurations ask a raised nice level
  (`nice.level = -11`), which `atomos-realtime` never grants. The media
  module's drop-in of each configuration that loads `module-rt` leaves it
  at `module-rt`'s "do not change", 20, so PipeWire and its PulseAudio
  server ask none; WirePlumber, which that drop-in does not reach, asks it
  once a start and is refused on the bus, said once. No patch of PipeWire.
