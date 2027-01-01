# 0464 -- When memory runs out, the system and running work are kept: the system reserved, what is idle given way first, what grows held at what it holds, the person asked, and an end only where this record names it

**Date:** 2026-12-31 · **Status:** accepted (the owner's
D-20261231-1857-7, dictated 2026-12-31 18:50 and 18:53, answering sm-1;
the coordinator's rulings of 2026-12-31 20:4x under it, none of them the
owner's own words: D-20261231-2117, a held service never restarted by
atomos on its own, item 7; D-20261231-2117-2, systemd-oomd never built,
item 4; D-20261231-2118, Q-229's caps become holds, item 9;
D-20261231-2118-2, the workload's band-wide throttle goes, item 7;
D-20261231-2118-3, the session's parts at `-999` with the steward's hold,
item 6) · **Supersedes in part:**
[0354](0354-oomd-one-rule-on-every-device-and-a-protected-list.md)
(items 1, 2's form `ManagedOOMPreference=omit`, 4's second bound -- oomd,
now the steward's hold -- and 5); with it D-20261223-0822-4 (systemd-oomd
off until the laptop's measurement speaks for it), which the coordinator
ruled replaced by the owner's later D-20261231-1857-7 (D-20261231-2117-2),
and D-20261223-0852 (oomd may end whatever uses the memory up, services
included, except a protected list), whose rule of who may be ended stands
as item 6's last line, no longer as oomd's; and roadmap M7.36's watcher
that ends workloads before the kernel chooses, which holds them instead
(item 7), the ranking by what they declared kept inside a state (item 6)
· **Amends:** [0152](0152-layer-isolation.md) (§4: the workload's
band-wide throttle goes, item 7; §5: the session's weight, the kill order
the last line, ordered by state, item 6), Q-229 (the per-login and
per-account hard caps become holds, item 9),
[0209](0209-work-that-writes-holds-the-session-off-and-asks-before-its-window-closes.md)
(its inhibitions read as facts of running work, item 3),
[0411](0411-rights-and-separation-of-every-program-as-one.md) (item 2's
B7: "oomd's treatment" read as the kernel's weight by state, items 4 and
6) · **Builds on:** 0323 and 0411 (one description per program; 0411 item
8: `MemoryHigh=` throttles, `MemoryMax=` only for a parser of hostile
input), 0335 (the operations service), 0094 (reservations of places), 0216
(a peer by its pidfd), D-20261223-0828 (no server or desktop distinction),
D-20261226-1701 (no stopgaps) · **Paragraphs:** §12, §13 · research
`memoryconcept` (its report §5 the lab, its outputs run1 to run3)

## Context

The owner, 2026-12-31 18:50 (D-20261231-1857-7): running processes and
running work are never ended or interrupted -- never the music that plays, a
file copy, an AI agent at work; rather what is inactive, and only what can
be ended without trouble; judged by the programs' states, not by mere
exception lists; for the whole system, servers too; tested. 18:53: system
services may never be stopped (on his GNOME machine, with memory and disk
full, what serves the media keys was stopped); a fixed list for them if need
be; "far more reliable than GNOME". The study memoryconcept drafted this
record; the coordinator's rulings of 20:4x named in the Status settled its
questions.

Today the kernel alone decides (speed-r12-1: the person's whole session
lost; speed-r8-1: the keyring and the way in; speed-r8-2: a runaway held
for ever, without a word, beside a starved nginx). 0354 item 1 let
systemd-oomd end "whatever uses the memory up, a service included"; oomd
judges a group by its pressure or swap alone, never by what the program does
(oomd.conf(5)), and has ended GNOME's shell, terminals and sessions where it
is the default (Fedora's and systemd's trackers; the study's report §2).

## Decision

1. **What the system never chooses to end.** A program is *at work* while a
   fact of item 3 holds for it. Neither a program at work nor *the system*
   (item 5) is ended, frozen or paged out by atomos's choice. The ends that
   remain are named, and only these: (a) a parser of hostile input at its
   own `MemoryMax=` (0411 item 8, a security wall), started again by its rule
   (0354 item 3); (b) the person's word; (c) the kernel inside a band whose
   hard bound is reached by what is at work in it together (item 6), in the
   order of item 6. Nothing else: a service held at its bound, however
   long, is never restarted by atomos on its own (item 7). Step 2.6's
   hold slows a program at work and lets it page itself out up to a bound;
   it ends nothing. Item 1 (c) is a physical limit, not a choice: where all
   work together outgrows the machine, the kernel's last line can end work,
   and the notice says so.
2. **The order of steps**, each driven by the kernel's pressure events
   (PSI triggers) and the facts' own notifications; readings of use
   (`cpu.stat`, `io.stat`, counters) are taken at those events, never on a
   timer:
   1. *Reserved by guarantee:* the system holds `memory.min` of its measured
      working set, and every ancestor of a reserved group holds at least the
      sum beneath it (`memory_recursiveprot`), the sums fitted by the build
      at the image's least memory (Q-505).
   2. *Caches given back:* the kernel's reclaim of file pages; atomos
      programs give their caches back on their unit's own pressure watch
      (`MEMORY_PRESSURE_WATCH`, which systemd hands every unit).
   3. *What is idle gives way:* each unit at work holds `memory.low` of its
      working set, set by the memory steward (item 4) as its state changes,
      so that the kernel's reclaim takes from what is idle into compressed
      swap; the steward pages an idle unit out itself (`memory.reclaim`)
      only where the measurement of 01-memorysteward shows it helps (the
      study's lab did not show it: the steward's own page-out gained
      nothing over the kernel's reclaim with `memory.low` by state).
   4. *New starts wait, with a word:* an app's start whose measured need
      does not fit what steps 1-3 can still free waits, and the person is
      told why, with "open anyway". A service's start never waits; the
      plan is refused at `validate` when the declared needs exceed the
      image's least memory.
   5. *Idle programs that end cleanly are closed,* one at a time, the
      largest first, a pause after each: only an app whose description says
      it restores itself (its state stored, every edit in the draft store,
      its windows where they were, 0361), idle by item 3, and whose state's
      place has room (item 8). Never a service, never a foreign program.
   6. *What grows is held and the person asked:* the unit whose anon and
      swap together grow most (never `memory.current`, which counts file
      pages) over the trigger's window, above its declared need, gets
      `memory.high` at what it holds and `memory.swap.max` at what it has
      paged out and a margin, through systemd's runtime properties; it runs
      on, slowed and alone. The person is asked: end it, or give it room up
      to its own ceiling. Taken at once, beside steps 3-5, when one unit's
      growth outruns what they can free in the window. Whether the pressure
      is gone is judged by the units not held (their own pressure), never by
      the band that includes the held one; then the hold is given back.
   7. *Only then an end,* as item 1 names it.
3. **The facts of a program's state**, each read from the one service that
   owns it and mapped to the program's unit by its control group (pidfd,
   0216): a window visible or focused, and the person's input to it (the
   compositor); a sound stream or a capture (the sound server's registry);
   an inhibition held (the session manager's: writing, unsaved, playing,
   kept awake, 0209; logind's and the portal's for foreign programs); an
   operation of the operations service (0335); every edit stored (the draft
   store, M22.384); processor, disk or network use above the idle line since
   the last event (the unit's `cpu.stat`, `io.stat`, and a counter on its
   firewall rule, 0411's rule per cgroup); a command of the person's (a
   terminal's, a login's scope: always at work). A foreign program is judged
   by the same facts and is never "clean". Where a source has no interface
   yet, the block that builds it is named (the study's report §8); nothing
   stands in.
4. **One steward** -- `atomos-memory-steward`, a base-layer service of
   atomos's own, its policy one pure function of the facts and the pressure
   -- takes steps 2.3 to 2.6 and writes every act to the journal with the
   unit, its memory and the deciding fact. systemd-oomd is never built: it
   cannot see a program's state, and in the study's lab, with Fedora's
   settings for GNOME, the program at work was ended at its start in 66 of
   66 fills (the lab's window recorded oomd's own line in 2 of the 66 and
   not who took the others); the kernel alone ended it in 3 of 150 and the
   newcomer, just opened and so at work (item 3), in the other 147; the
   concept ended neither in 180. The systemd recipe's `-Doomd=false` names
   this record as its reason. 0354 item 1's reason -- an attacker using
   memory up through a service -- is met by the service's own hold (it is
   the grower), the band's hard bound (0152's attack round) and a parser's
   own `MemoryMax=`.
5. **The system, from one source:** a unit is the system's when it stands in
   a base layer (the layer the unit builder or the drop-in writer places it
   in, 0152 §2, packaged units included) or in a person's session slice
   (`Slice::Session`); every other unit is a program. The "fixed list" the
   owner allows is this derivation; its only hand-written part is the
   `-1000` subset 0354 item 2 names by purpose (05-oomprotected). A system
   unit that grows is held at its own throttle (05-unitbounds) and said as a
   defect, never ended (but item 1 (a)).
6. **The last line, ordered by state:** inside a band at its hard bound,
   `oom_score_adj` follows the state -- idle and clean highest, idle,
   visible, at work lowest; within one state, by the priority a program's or
   workload's description declares (M7.36); the system `-999` and the
   protected subset `-1000`, the session's parts with it (0152 §5's
   compositor at 0 is amended). The steward writes the weights, so the
   kernel's choice is the steward's order even when the steward is not
   scheduled. The session's parts move to `-999` only with the steward's
   hold (step 2.6), in the same landing, never before it: until a session
   part that grows without end is held at its throttle, it stays in the
   kernel's reach. The bands' hard bounds (the workload's, 0152 §4; the
   persons' `user.slice`, Q-229) stay: they are where a band's room ends
   and what contains an attack.
7. **Servers by their own case:** a service's description states its need
   (`memory_needed`, 05-unitbounds); it runs at `MemoryHigh=` there; held
   services are those above their declared need, largest overshoot first; a
   service within its need is never held. The band-wide throttle of the
   workload (0152 §4, `MemoryHigh=` a twentieth below its bound), which
   holds every service at once, goes. The workload's `TasksMax=` keeps its
   present figure (0152 §4, measurement 0432): as many processes as half of
   what the bound less a twentieth of the memory holds, at 280 KiB a
   process, so the fork bomb's bound does not move with the throttle. The
   operator is told once per hold (05-unitbounds' collector, its addendum
   (c)). A database keeps its cache by `memory.min` and its supervisor out
   of the kernel's reach (PostgreSQL's postmaster `-1000`, its backends
   `0`); a backend the kernel ends still costs every open transaction of its
   cluster (the postmaster's crash recovery), so the database is held, never
   chosen by the steward. A held service is never restarted by atomos on its
   own, on any machine, however long it is held: it is held and said until
   the operator acts, since the owner's words are "never" for running work
   and services, servers included. The notice names the one command that
   restarts it. A setting that allows a restart per service is not built
   unasked.
8. **Full disk beside full memory:** swap is compressed memory only, never a
   disk; while a program's state cannot be written (its place without
   room), step 2.5 closes nothing of it; the draft store's place keeps a
   reservation of its own (0094's rule) so unsaved work can always be
   stored; the notice names both causes, the disk first.
9. **Holds, not caps, for a person's logins:** Q-229's hard caps per login
   (`MemoryMax=20%`) and per other account (`25%`) end a person's work with
   memory free; they become `MemoryHigh=` and `MemorySwapMax=` at the same
   shares, told when met, and the steward's step 2.6 applies; the
   compositor's login scope carries no cap of its own (05-sessionscope).
10. **The person sees a notice** (sm-1, answered yes): after step 2.5, which
    programs were closed and that they open where they were; at step 2.6,
    which program grows, by how much, that it is slowed, and the choice; at
    step 2.4, why a start waits; on a machine without a seat the journal
    line and the catalogue's alert.
11. **Tested:** every step by a claim on a desktop and a server image that
    fills memory to the end and asserts each time that sound plays on, a
    copy completes with its checksum, the media keys answer, the session and
    its compositor stand, a login from afar comes in, and that what was
    ended is only what item 1 names; thousands of rounds by seed in the
    release tier.

## Alternatives

- **systemd-oomd with `ManagedOOMPreference=`, pre-kill hooks or rule sets:**
  state-blind; its victim is the group with the most reclaim or swap.
- **A list of programs never to end, by name:** the owner's words rule it
  out; a list cannot see that a music app plays now and is idle later.
- **Ending the largest at pressure (the kernel's, earlyoom's way):** the
  largest is often the one at work (an agent's model, a render).
- **Asking first, before anything is held (macOS's dialog):** it asks when
  the machine already stalls; holding first makes room to ask.
- **Freezing idle programs (Android's way):** no gain for memory in the
  lab, and a frozen peer stalls its callers on D-Bus and Wayland.

## Consequences

- 0354 item 3 (an ended service starts again by its rule, every end
  reported) and item 4's first bound (each service's own bound first)
  stand; item 4's second bound, oomd, is the steward's hold (step 2.6);
  item 2's purpose stands as item 5's `-1000` subset.
- The blocks that build it: 01-memorysteward (the steward on the system
  manager's units: steps 2.3 and 2.6; items 4, 6, 7 and 9),
  02-memorystewardapps (the person's apps: the facts of item 3, step 2.5,
  the draft store's "every edit stored" answer and the drafts'
  reservation), 02-systemreserved (step 2.1 and item 5, after
  05-unitbounds), 02-memoryadmission (step 2.4), 03-memorynotice (item
  10), 03-memorysoak and 05-sessionmemory (item 11's claims),
  03-databasememory (item 7's database).
- The oomd measurements' purpose is measured of the steward:
  05-memorymeasure, 06-memoryserver and 06-memorylaptop take the place of
  05-oomdmeasure, 06-oomdserver and 06-oomdlaptop.
- Q-229's caps become holds (item 9), the workload's band-wide throttle
  goes (item 7) and the session's parts move to `-999` (item 6) in
  01-memorysteward, with the steward's hold that tells each, never before
  it: a hold that nobody tells is speed-r8-2's silent hang.
- Programs that want to be closed cleanly must say so: atomos's own by the
  draft store and their restoration; foreign ones cannot, and only give way
  by the kernel's reclaim.
