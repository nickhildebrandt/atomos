# 0193 — The memory of a machine with a desktop session

**Date:** 2026-12-22
**Question:** Measurement 0052 held every login together to a quarter of the
memory, none of it in swap, so that no login takes a machine's services down
(Q-229). On a machine with a desktop session the person's session runs in
`user.slice` as logins do -- the compositor in logind's scope for the
session, every app and the session's services in the person's service
manager -- and QA found the quarter starved it: on the desktop test machine
the kernel killed the Calculator, and the compositor kept the windows of
apps that had stopped. What may the logins hold there, so that the session
runs and no login -- an SSH login, or a program of the session itself --
takes the services down?
**Answer:** **All but the services' floor.** Every login together holds three
fifths of the memory and three twentieths more in compressed swap, protected
from the machine's own background work up to three tenths; the quarter left
is the kernel's and the services', who are guaranteed 8 % of the memory of
it, and logind, the journal, the network, the clock and the consoles each
their working set measured here. Each login keeps its fifth, none of it in
swap, and each account a quarter, but the person's, which holds what every
login together may. On the desktop test
machine the session with every app running holds a third of the memory; an
SSH login that filled its directories was killed at its fifth, inside its
own scope, the session untouched; and a program of the session that read
what does not compress without end pushed 431 MiB of the session's cold
pages into compressed swap -- the logins' whole share, compressed 6.7 to 1 --
and was then killed at the logins' bound, alone, while the services lost
nothing: in one run 65 of their 46,000 pages to reclaim, in the next two not
one. A second account's service manager that ran 1.5 GiB in pieces of
250 MiB was killed at its account's quarter, inside its own slice, the
person's account untouched.

---

## Input

The desktop QEMU machine of the acceptance test: 3 GiB for the guest
(`MemTotal` 2,942,864 kB, 2.81 GiB), two processors under KVM, QEMU's VGA
(Mesa's software rasteriser), zRAM of half the memory with zstd; the bounded
fixture with a desktop session for `ada`, who also logs in over SSH. QA's
run that found the starvation: QA's effect stage on atomos-build9, 2026-12-22
(serial console and screen kept by the coordinator). The runs here:
`a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory`,
run 3 on atomos-build12, 167 s, every number below read back from its
readout, run 4 on the same VM after the review's changes, 209 s, which
read the reclaim counters by kind as well, and run 5 on the same VM with
each account's bound and the survivors' guarantees, 176 s, which read every
service's own slice too (`READ memory` lines: `/proc/meminfo`, `/proc/pressure/memory`,
zRAM's `mm_stat`, and `memory.current`, `.peak`, `.swap.current`,
`.swap.peak`, `.min`, `.low`, `.max`, `.swap.max`, `.events` and the reclaim
counters of `memory.stat` for every control group the logins and the
services are in).

## What QA found under the quarter

`user.slice`'s bound was 718 MiB. At the kill, the kernel's account of it:
688 MiB anonymous memory, 16 MiB files, 15 MiB kernel; no swap allowed. The
six apps held 76 to 109 MiB anonymous memory each (llvmpipe's compiler
intermediate representation, measurement 0186), the compositor 119 MiB, and
the kernel picked the largest of the apps with the highest `oom_score_adj`
-- the Calculator, 200 -- `constraint=CONSTRAINT_MEMCG,oom_memcg=/user.slice`.
Nothing outside the logins came near: the bound was the session's, not the
machine's, limit.

## The session at rest

All six apps running, before anything was filled:

| Control group | Holds | Of it |
| --- | --- | --- |
| `user.slice` | 910 MiB | 32 % of the memory |
| — the compositor's scope, `session-c1.scope` | 191 MiB | |
| — the apps, `app.slice` of the person's manager | 673 MiB | six apps, 112 MiB each |
| — the session's services, `session.slice` | 19 MiB | PipeWire, WirePlumber, the bus, the keyring |
| `system.slice` | 183 MiB | of it 136 MiB file pages, 18 MiB anonymous; the largest udev 18, journald 11, NetworkManager 11, SSH 6 MiB |
| the kernel | about 190 MiB | slab 125, vmalloc 50, page tables 9, stacks 4 MiB |

`MemAvailable` 1,727 MiB; zRAM empty; no pressure.

So the session alone is more than a quarter, and a login beside it at its
fifth (575 MiB here) brings the logins to 1.5 GiB. What the kernel and the
services need is about 375 MiB, 13 %, before the watermarks the kernel keeps
free (`min_free_kbytes` 67 MiB with transparent huge pages always, measurement
0186) and any page cache of theirs beyond.

## The shares, and why

| | Share | On this machine | Why |
| --- | --- | --- | --- |
| Every login together, in memory | 60 % | 1,724 MiB | The session at rest (32 %) and a login at its fifth beside it (20 %), with room for the session to work |
| … and in compressed swap | 15 % | 431 MiB | What is cold of the session -- the apps' idle heaps compress well -- moves there before anything is killed; counted at what it holds, as what does not compress costs that much |
| The services' floor | 25 % | 718 MiB | The rest: twice what the kernel and the services hold at rest |
| … guaranteed the services, `memory.min` | 8 % | 230 MiB | More than `system.slice` held at its peak (193 MiB): not reclaimed from them while they hold no more, so their pages do not go for a login |
| The logins protected, `memory.low` | 30 % | 862 MiB | The session at rest: an update writing the other slot, or the journal, reclaims from the services' cache first |
| Each login | 20 % | 575 MiB | As before (measurement 0052) |
| Each account: its logins and its own service manager | 25 % | 718 MiB | Above a login's fifth, so that a login meets its own bound first, as measurement 0052 found for a login below the logins together -- were the two equal, the account's slice could be met first and the kernel would pick among everything of the account, its manager among it; and below what every login together holds, so that a second account's service manager, which no login's fifth holds, meets its own bound before the one the person's session shares |
| The desktop session's person's account | 60 %, 15 % in swap, 30 % protected | as every login together | What the bound is follows from what the machine runs: with a desktop session, the person's account is held as every login together is, not to an account's quarter |

**Why an account's own bound.** A login is no account's service manager: an
SSH login can start a unit in its account's manager (`systemd-run
--user`), which no login's fifth holds. Under the bound every login shares,
the kernel picks what to kill by its badness -- the resident set and swap,
plus `oom_score_adj` thousandths of the bound -- and an app of the session
runs with 200: the Calculator, 110 MiB, scores 110 + 345 MiB at the logins'
1,724 MiB, more than a piece of 250 MiB of a manager's unit with 100, 250 +
172 MiB. The kernel would kill the app. Held to its account's quarter, the
manager meets its own bound first, and the kernel picks among its own
processes.

**What the services that must survive are kept.** The services' 8 % is
laid on `system.slice`, and the kernel shares it out among the units there
by what each holds (`memory_recursiveprot`): a large service's cache --
an update writing the other slot, a backup -- would take its part. So each
service that must survive is kept its own working set beside it,
`MemoryMin=` in mebibytes: what it held at most here (`memory.peak` of its
unit through all of run 5), with at least a quarter to spare, rounded up to
a power of two -- what it runs in does not grow with the machine. No
console's getty ran there -- the session holds the first console -- so the
serial console's, the same program, `agetty`, sizes both. A template's slice is
kept as much, as a unit's protection is bounded by its slice's.

| Service | Held at most | Kept |
| --- | --- | --- |
| `systemd-logind.service` | 2.6 MiB | 4 MiB |
| `systemd-journald.service` | 11.2 MiB | 16 MiB |
| `NetworkManager.service` | 11.1 MiB | 16 MiB |
| `chrony.service` | 4.0 MiB | 8 MiB |
| `getty@.service`, each instance -- and `system-getty.slice` as much for each of logind's six consoles (`NAutoVTs=`) | -- (none ran) | 4 MiB, the slice 24 MiB |
| `serial-getty@.service`, each instance, and `system-serial\x2dgetty.slice` for the one serial console the kernel's command line names | 2.1 MiB | 4 MiB |

Together, every console at once, 72 MiB, a part of the services' 8 % on the
smallest machine a desktop runs on.

The logins' memory and swap together, 75 %, never take the floor, even for
what does not compress. systemd 257 reads `MemorySwapMax=15%` as 15 % of the
memory, not of the swap as its manual says (measured on this host and in the
guest: `memory.swap.max` 452,022,272 bytes, 15 % of `MemTotal`); the claim
`memory:logins/swap` holds the kernel's value as a share of `MemTotal`, so a
systemd that reads it otherwise fails it.

## Driven to the bounds

**An SSH login of the person's own fills its `/tmp`, `/var/tmp` and
`/dev/shm`** with 400 MiB from `/dev/urandom` each. Each is refused at its
tenth; together they meet the login's fifth, and the kernel kills four
processes of that scope alone. `user.slice` peaked at 1,481 MiB, below its
bound: the session was never reclaimed from, nothing of it went to swap, the
compositor and every app kept their process, and `system.slice` neither lost
a page to reclaim nor a process.

**A second account's service manager runs more than its account may
hold**: root's -- the machine's other login, over SSH -- starts a unit of
six pieces, each `tr -d '\n' < /dev/urandom | head -c 250M` into a `tail
-n 1` that holds it, 1.5 GiB together. Run 5:

| | Before | After it was killed |
| --- | --- | --- |
| `user-0.slice`, root's account | 7.5 MiB, `max` 718 MiB, no swap | peak 718 MiB, its bound; `oom_kill` 1, inside it |
| `user-36398.slice`, the person's account | 847 MiB, `max` 1,724 MiB, `low` 862 MiB | 870 MiB; no event of its own |
| `user.slice` | 854 MiB | peak 1,577 MiB, below its bound of 1,724 |
| `system.slice` | 180.0 MiB, no `oom_kill` | 180.0 MiB, no `oom_kill` |

The kernel killed one piece at the account's quarter,
`oom_memcg=/user.slice/user-0.slice`, and systemd stopped the unit with it
(`OOMPolicy=stop`); the compositor and every app kept their process. Under
the bound every login shares, the same pieces would have been weighed
against the apps.

**A program of the session reads what does not compress, without end**: a
unit of the person's service manager, `tr -d '\n' < /dev/urandom | head -c
4000M | tail -n 1`, whose `tail` holds the one endless line it is given.

| | Before | After it was killed |
| --- | --- | --- |
| `user.slice` peak | 1,481 MiB | 1,724 MiB, its bound |
| `user.slice` swap peak | 0 | 431 MiB, its bound |
| zRAM, `mm_stat` | empty | `orig_data_size` 328 MiB in `compr_data_size` 49 MiB (6.7 to 1); `mem_used_max` 102 MiB, the most zRAM itself held while the program ran |
| the apps, resident | 673 MiB | 225 MiB, 370 MiB of them in swap |
| the compositor's scope | 214 MiB | 144 MiB (peak 227): file pages reclaimed, nothing in swap |
| `system.slice` | 180 MiB, `pgsteal` 0 | 181 MiB, `pgsteal` 65 pages; run 4: 181 MiB, `pgscan` and `pgsteal` 0 by `kswapd`, direct reclaim and `khugepaged` alike |
| memory pressure, `full avg10` | 0 | 8.35 % |
| kills | -- | one, the program, `oom_memcg=/user.slice`, `Result=oom-kill` |

The kernel moved the session's cold pages to swap first -- the apps', which
compress well -- until the logins' swap was full, then killed the largest
process under the bound, the program; the compositor and every app kept
their process, and every claim of the machine held again afterwards. The
services lost 65 pages to the kernel's reclaim in run 3 -- of which kind,
that run's readout did not say -- and none in run 4, every reclaim counter
of `system.slice` 0; they held what they held before, and none was killed.
Run 4 again: the logins' swap at 431 MiB, its bound; the apps with 383 MiB
in swap after the program's death; zRAM 347 MiB in 55 MiB, at most 99 MiB;
the compositor's scope down from 219 to 139 MiB; pressure `full avg10`
4.67 %. Run 5, with the person's account held as every login together is:
the same -- the logins' swap peak 431 MiB, zRAM 316 MiB in 49 MiB, every
reclaim counter of `system.slice` 0, 180.0 MiB before and 180.6 MiB
after.

## What it decides

- On a machine with a desktop session (Q-465: what its configuration holds,
  never a label), every login together holds three fifths of the memory and
  three twentieths more in swap, protected up to three tenths; the services
  are guaranteed 8 %, and each that must survive its working set; each login
  keeps its fifth, its directories their tenth. A machine without one keeps
  measurement 0052's quarter (`atomos_config::memory::Shares`, and the
  `memory` module's drop-ins).
- On every machine each account holds a quarter, none of it in swap
  (`user-.slice`); a desktop session's person's account holds what every
  login together may (the `desktop` module's drop-in over the account's
  slice, by the id the image gives it).
- `atomos validate` and `atomos build` say so for every machine with a
  desktop session (§6a).

## What it leaves open

- **The compositor is not protected on its own.** Under the session's own
  program it lost 70 MiB of file pages -- its libraries and shader caches --
  and had none of its memory in swap (its scope's swap is none, as every
  login's). It runs in logind's scope for the seat session, held to a
  login's fifth, and its unit's own cgroup is empty; moving it into a unit
  of its own, with its protection, is roadmap M22.182. The size it needs is
  measured here: 191 to 227 MiB on the software rasteriser.
- **The person's own service manager is their session.** A unit the person
  starts over SSH runs beside their apps, in the account that holds what
  every login together may: pieces of it smaller than an app would be
  weighed against the apps. That is the person's own work, as on any
  machine with a desktop session; another account cannot do it.
- **The floor is a share.** A quarter is right for 2.8 GiB; on 32 GiB it is
  8 GiB the session does not get. A floor in bytes for the very hardware is
  Q-340's next step.
- **What a survivor is kept is this machine's.** NetworkManager with many
  networks, or a journal under a flood, holds more than here; what is kept
  is its floor, not its bound, and the 8 % of the slice stands behind it.
- **The kiosk** runs Chromium in its login's scope, held to a fifth, none of
  it in swap: its seat is held as the logins of a machine without a
  desktop session are. Not measured here. *(Amended 2026-12-24: it ran
  among the services, held by nothing; see the amendment of that day.)*

## Amendment of 2026-12-23: one slice between two readouts, and a manager's late notice

**An account's slice lives as long as a login of the account.** logind
stops the account -- its service manager, every unit of it, whatever they
still run, and its slice with the kernel's counters -- `UserStopDelaySec=`
after the account's last login ended (systemd's default of ten seconds,
which atomos leaves), and makes the slice anew, its counters at nought, at
the account's next login. The second account's step logged in over SSH
once for each thing it did, and line I's effect run (build9, commit
39a365310c) read its `oom_kill` before the kills and after them in two
different slices. On the serial console the start login ended at 48.53 s;
the account's quarter killed four pieces between 52.22 and 55.36 s; logind
began to stop `user@0.service` at 58.77 s, 10.24 s after that login, and
removed `user-0.slice` (718.4 MiB at its peak) at 58.98 s; the next login
made a new one at 60.62 s, whose readout said a peak of 10 MiB and no kill.
With a pause of fifteen seconds after the kills -- longer than the delay,
and only in the experiment -- the step failed so in the one run made
(atomos-effectmemory-qemu-20261223T102019-3429055, its journal showing the
slice removed 10.24 s after the start login), and passed with root's login
held open and the same pause
(atomos-effectmemory-qemu-20261223T103524-4032991). The step now holds that
login (`HeldLogin`), every readout names each control group's id -- the
inode the kernel gives it for its life alone -- and two readouts are
compared only of one group, its id the same in both.

**The second account's service manager noticed the kills late.** In the
red-at-will run above the manager stopped the unit 0.15 s after the first
kill (`Failed with result 'oom-kill'`, `OOMPolicy=stop`), and the account's
quarter killed once. In line I's effect run it said nothing of the four
kills until PID 1 stopped it, 3.4 s after the last one, when the slice was
below its bound again; PID 1, outside the bound, noted each kill in
`user@0.service` within a second. The manager learns of a kill through an
inotify watch on the unit's `memory.events`; the kernel charges such an
event to the listener's own control group, the account's slice, which sat
at its bound with nothing to reclaim (`anon` 714 MiB of its 718.5, `file`
12 KiB, no swap; 6,591 failed charges in 3.2 s), and drops an event it
cannot allocate as a queue overflow. That reading of the kernel's and
systemd's source is not yet checked against their text here, no run has
shown the overflow itself, and a notice read only when the stop came fits
the console as well. If it holds, a program can blind its own account's
service manager to the kills its bound makes. The persons' own service
managers go (Nick, 2026-12-23 08:22), and the work that removes them takes
this up: the main manager, outside every login's bound, starts a person's
programs.

## Amendment of 2026-12-23: what the bound follows

(roleout; D-20261223-0828, the owner: a kind of machine cannot be known and
nothing is built on it.) The reasons said "the person's session is the
machine's work" and, of the kiosk, "a machine whose work is its seat";
they now say what the bound follows from: what the machine runs -- a
desktop session, a kiosk --, never what the machine is for. The numbers
and the runs stay as measured.

## Amendment of 2026-12-24: a kiosk is a seat session

**Where the kiosk's program ran.** A graphical kiosk's compositor is the
session logind knows, in `session-c1.scope` of the compositor's account; the
program -- Chromium, or an application -- runs in a unit of its own with no
session, and so ran in `system.slice`, among the services: held by no bound,
and its memory, not the logins', was what the services' bound-free slice
lost to it. A kiosk on the console runs its program as its session's
leader, in the session's scope, held to a login's fifth. The line above was
wrong for the first.

**What decides.** A machine with a seat session -- a desktop session or a
kiosk (Q-465: what its configuration holds) -- has the one memory model this
measurement found, derived from that one fact
(`atomos_config::seat::SeatSession`), not from two fields: every login
together three fifths and three twentieths more in swap, protected up to
three tenths; the services 8 % and each survivor its working set; the
account the seat session runs its programs as -- a desktop session's person,
a kiosk's `user` -- what every login together may
(`user-<uid>.slice.d/30-atomos-seat-account.conf`, the memory module's one
step for it, which the desktop and the kiosk module each place). The kiosk's
program now runs in that account's slice (`Slice=user-<uid>.slice`), as a
person's programs live in the person's user slice (D-20261223-0720-3), and
the claim `memory:seat/<account>` is made of either.

**A page that needs more than a quarter.** On the kiosk test machine
(`MemTotal` 3,975,348 kB, the software rasteriser), a page written
with a sequence that does not compress, held in pieces of 64 MiB:

| | The page ready | The page holding 1,280 MiB |
| --- | --- | --- |
| the browser's unit, `atomos-kiosk-program.service` | 506 MiB | 1,795 MiB, 46 % of the memory |
| the kiosk's account, `user-763.slice` | 506 MiB, `max` 2,329 MiB | 1,795 MiB |
| the compositor's account, `user-298.slice` | 190 MiB, `max` 971 MiB | 190 MiB |
| `user.slice` | 708 MiB, `max` 2,329 MiB, `low` 1,165 MiB | 1,998 MiB |
| `system.slice` | 157 MiB, `min` 311 MiB | 157 MiB |
| kills | -- | none, `oom_kill` 0 in every group |

The page held it in 1.3 s and answered a key in 0.50 s (0.39 s in the run
before), every process of the browser in its unit
(`0::/user.slice/user-763.slice/atomos-kiosk-program.service`). Held to the
quarter a machine without a seat session keeps its logins and each account
to, it would have been killed at 971 MiB.

**A page that holds without end.** The page then took a piece of 64 MiB
after another, written as the first, until the kernel killed:

| | Before | After it was killed |
| --- | --- | --- |
| `user.slice` | 2,005 MiB | peak 2,329 MiB, its bound; swap peak 582 MiB, its bound; one OOM, `oom_kill` 3, `oom_group_kill` 1 |
| the kiosk's account | 1,795 MiB | peak 2,207 MiB; the three kills its own |
| the compositor's account | 202 MiB | 137 MiB: file pages reclaimed, nothing killed |
| `system.slice` | 157 MiB | 155 MiB, no `oom_kill` |

The kernel met `user.slice`'s bound (`oom_memcg=/user.slice`), chose the
renderer that held the page (2.2 GiB, `oom_score_adj` 300), and killed the
browser's every process with it; systemd started the unit again and the
page was shown anew. The compositor, logind, the journal, NetworkManager and
chrony kept their processes, and every claim of the machine held again
(`a_kiosk_s_page_holds_what_its_seat_session_may_and_meets_its_bound`,
atomos-kioskmemory-qemu-20261224T020249-3733041).

**Why the browser is killed whole.** The first run killed the renderer
alone (`OOMPolicy=stop`, systemd's default). 0.24 s later the browser's
main process allocated again while the renderer's memory was still being
given back: `user.slice` still at its bound (`anon` 1.2 GiB in no task the
kernel listed), and the only processes under it the browser's main process
(`oom_score_adj` 0), the compositor (0) and two service managers -- the
compositor's account's and root's, whose SSH login the test reads through
(`OOMScoreAdjust=100`, systemd's own for `user@.service`). The kernel killed
root's manager (atomos-kioskmemory-qemu-20261224T012106-936355, serial
console 37.84 and 38.33 s); without that login it would have been the
compositor's account's. A program of many processes leaves remains that
allocate on, and the bound every login shares then weighs the other
accounts' processes. The unit of a seat session's program in its account's
slice is therefore killed whole (`OOMPolicy=kill`, the unit's
`memory.oom.group`): the run above counted one OOM and one group kill, its
three kills the account's own, and the run before it
(atomos-kioskmemory-qemu-20261224T014632-2575636) logged one kill, "Tasks in
/user.slice/user-763.slice/atomos-kiosk-program.service are going to be
killed due to memory.oom.group set", and no other.

**Still open.** The seat account holds what every login together may, so the
bound that kills is `user.slice`'s, not the account's own, and the kernel
picks among every account under it; the group kill keeps the second pick
from happening, not the first from weighing the compositor -- which it did
not choose here, its score a small part of the renderer's. The kiosk on the
console keeps a login's fifth: its program is its session's leader in the
session's scope, whose drop-in holds every login to a fifth, and Debian's
`pam_systemd` sets no swap bound a scope of its own would need. Both are
roadmap M22.286's open part, the text kiosk with M22.182's mechanism.
