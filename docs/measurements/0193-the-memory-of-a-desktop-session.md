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

## Amendment of 2026-12-24: the shell's parts in the person's account

**Where they are counted.** The shell's three parts -- the top bar, the
overview and the switcher -- are system units of the person's session
since block 00-shellinimage (D-20261222-2030): `atomos-shell-<part>.service`,
`User=` the person, in `user-<uid>-session.slice` under the person's
account's slice; the compositor stays in logind's scope for the session.
Both count in the person's account, which holds what every login together
may.

**The account's quarter reached the parts' slice by its name.** systemd
applies a drop-in of `user-.slice.d/` to every slice whose name begins
`user-`, and `user-<uid>-session.slice` is one: the parts' own slice was
held to an account's quarter, none of it in swap (`memory.max` 753,369,088
bytes in the guest), while the account above it held three fifths. The
first run of the shell's memory through a session (atomos-build14,
2026-12-24) met that bound at its two hundredth opening of the overview:
the kernel killed the top bar, `oom_memcg` the session slice, and its unit
started it again. The session slice now has a drop-in of its own,
`user-<uid>-session.slice.d/30-atomos-seat-account.conf`, the account's three
shares again; drop-ins sort by their file's name across the directories, so
it comes after the account's quarter, `20-atomos-account.conf`, and wins. The desktop's QEMU
test reads both slices' `memory.max`, `memory.swap.max` and `memory.low`
from the running machine and holds them equal (atomos-build15: the session
slice's `DropInPaths` names the file, and the values are the account's).

**What a part holds: Mesa's softpipe.** The parts and the compositor run
with `MemoryDenyWriteExecute=yes`, which refuses llvmpipe's compiled
shaders, so they draw with Mesa's softpipe (`GALLIUM_DRIVER=softpipe`).
Mesa 25.0.7's softpipe allocates, for every GL context, a texture tile
cache for each of the 6 shader stages' 128 sampler views
(`sp_context.c`, lines 244 to 246): 768 caches of 16 tiles of 32 x 32
pixels of four floats, 262,368 bytes each, 201.5 MB (192 MiB) of address space per
context whatever the window's size, made resident as it is touched. GTK
makes a context for each surface it draws. Read from the running parts
(heap profile of one part: 604,495,872 bytes from that one site, three
contexts):

| Part | At its first frame | Later |
| --- | --- | --- |
| the top bar | 287 MiB | 421 MiB once its quick settings opened: one surface more, 145 MiB; then flat over 24 openings |
| the overview | 7.7 MiB until opened | 309 MiB at its first opening; flat after |
| the switcher | 7.7 MiB | never drawn in the run |

A program of GTK 4.18.6 alone, one window on a headless compositor, holds
295 MiB of anonymous memory on softpipe, 87 to 101 MiB on llvmpipe, 33 MiB
with GTK's cairo renderer -- the same at 1280 x 32 as at 1280 x 800.

**Growth over time is the kernel's, not a leak.** Transparent huge pages
are `always`, and `khugepaged` (`max_ptes_none` 511) fills the parts'
sparse heaps into huge pages over minutes: the overview went from 309 to
447 MiB with 422 MiB of it in huge pages, the compositor from 80 to 236 MiB
idle, and the top bar rose 0.34 MiB with each opening of the overview.
With huge pages off the top bar held 275,784 kB at the second opening of
the overview and 275,716 kB at the 146th.

**Weighed below the apps.** The kernel kills, under a bound, the process
with the highest badness: its resident set and swap, plus `oom_score_adj`
thousandths of the bound. The apps run with 200 (the person's manager's
100 and their own 100); the compositor and the parts now say
`OOMScoreAdjust=0` (the coordinator's ruling of 2026-12-24), read back
from `/proc/<pid>/oom_score_adj` by the test. Under the person's bound of
1,808,084,992 bytes (1,724 MiB) an app scores its memory -- its anonymous memory, its file pages and its
swap -- and 345 MiB more; a part, its memory alone:

| Process | Anonymous memory | Badness, at least |
| --- | --- | --- |
| the smallest app, Files, reclaimed under pressure | 44 MiB | 389 MiB |
| the largest app, the Calculator | 107 MiB | 452 MiB |
| the top bar on softpipe, its quick settings opened | 421 MiB | 421 MiB |
| the overview on softpipe, its huge pages filled | 447 MiB | 447 MiB |
| a part on llvmpipe | 71 to 123 MiB | 71 to 123 MiB |
| the compositor on softpipe | 80 to 236 MiB | 80 to 236 MiB |

On softpipe a part can outweigh an app, and the kernel would kill the part
-- whose unit starts it again at its first wait, 0.1 s -- before that app.
On llvmpipe every part weighs less than every app.
The desktop's QEMU test that fills the session's memory reads each weight
and each process's size from the running machine before it fills
(`READ memory the session's processes and their weights`).

**What draws the shell where the machine draws in software: GTK's cairo
renderer** (the coordinator's ruling of 2026-12-24). softpipe costs some
192 MiB of address space per surface; llvmpipe needs memory both written
and executed, which `MemoryDenyWriteExecute=` refuses; GTK's cairo
renderer needs neither: it draws the same widgets on the processor,
without GL. Each run below is the desktop's QEMU guest (bochs-drm's card,
no render node) on a shared Azure build machine, the shell's memory
measured through a session (`desktop_session::the_shell_s_memory_through_a_session_*`);
memory is each part's anonymous memory, the times the median of ten
openings from the key or the click to the part on the screen, each run
named by its machine and the time it ended (2026-12-24, CET):

| The parts draw with | The compositor draws with | The parts' memory | The compositor's processor | Search shown | Quick settings shown | Run |
| --- | --- | --- | --- | --- | --- | --- |
| GSK's GL on softpipe | softpipe | top bar 287 to 421 MiB, overview 309 to 447 MiB | 97 to 99 % | not timed | not timed | atomos-build14, 05:19 |
| GSK's GL on llvmpipe, `MemoryDenyWriteExecute=no` | softpipe | top bar 71 to 123 MiB, overview 87 MiB | 98 to 99 % | 1.38 s | 4.67 s | atomos-build14, 05:50 |
| GSK's GL on llvmpipe, `MemoryDenyWriteExecute=no` | llvmpipe, `MemoryDenyWriteExecute=no` | top bar 72 to 159 MiB, overview 87 MiB | 28 to 31 % idle, 50 to 121 % at work | 0.38 s | 0.18 s | atomos-build13, 07:50 |
| GTK's cairo | softpipe | top bar 9 to 10 MiB, overview 8 to 11 MiB, switcher 8 MiB | 98 to 99 % | 1.15 s | 1.88 s | atomos-build13, 08:40 |

With cairo the session slice holds 43 MiB at rest and 52 MiB at most
through the run, where it held some 324 MiB on softpipe. The compositor
stays on softpipe, under `MemoryDenyWriteExecute=`: security ranks above
the frame times here (the coordinator's ruling), and the slow software
path is roadmap M22.356's. On a GPU nothing of this applies: the parts and
the compositor draw on it with no renderer variable (the laptop, Iris Xe,
2026-12-24: the compositor, the top bar and the Calculator on
`renderD128`, the shell's slice 83 MiB, at most 85).

**Who says which.** `atomos-drawing.service` finds, before each start of
the session, whether the machine draws on a GPU, and writes the parts'
and the compositor's environment: none, or exactly `GALLIUM_DRIVER=softpipe`
and `GSK_RENDERER=cairo` (the desktop module's page).

## Amendment of 2026-12-25: the parts' own row among the desktop's memory budgets

**Where the budgets met them.** The desktop's memory budgets
(`crates/atomos-cli/tests/fixtures/desktop/memory-budgets.tsv`, measurement
0186) were measured on images without the shell, and counted every process
of the person's outside the compositor's login session as "the person's
other processes", 40 MiB. With the parts in the image, units of her
session, that sum held 87.1 and 87.4 MiB, past it. The parts are now a row
of their own, `shell-parts`, judged apart as the compositor's login session
is, and the person's other processes hold what they held before.

**What they hold.** The proportional set size of each part's unit with the
session idle and no app, in the person's second login, on the desktop's
QEMU guest (bochs-drm's card, no render node: the parts draw with GTK's
cairo renderer), each run named by its machine and the time it ended
(2026-12-25, CET):

| Run | The top bar | The overview | The switcher | The parts | The person's other processes |
| --- | --- | --- | --- | --- | --- |
| atomos-build8, 05:42 (block laptopround6) | 25.3 MiB | 15.9 MiB | 15.7 MiB | 57.0 MiB | 30.5 MiB |
| atomos-build13, 05:48 | 24.9 MiB | 15.5 MiB | 16.1 MiB | 56.6 MiB | 30.6 MiB |

Each part's own anonymous memory is the 8 to 11 MiB of the amendment
before; the rest is its share of the pages of GTK's, GLib's and the C
library's files it maps, which a part holds more of than an app's share
because fewer processes share them at rest. The budget is the table's
rule: the largest run plus a tenth, rounded up to the next 5 MiB -- 65 MiB,
a regression budget of today's state, as the other processes' (M22.322).
The test's breaker moves its ballast into the top bar's unit and reads the
row refused.

## Amendment of 2026-12-25: the session's and the compositor's rows with the shell and the drawing unit

**Where the budgets met them.** With the shell's parts and the drawing
unit in the image, the session idle and no app held 663.4 MiB in the first
effect run of the image's caches (block shellinimage), past the
`session-idle` row's 655. The runs below decide its row and the
compositor's, by the table's rule.

**What they hold.** Each run is the desktop's QEMU test
`a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`,
the second login, the figure read before any app, on the machine named
(2026-12-25, CET). All numbers are MiB.

| Run | Held | The compositor's login session | On no list and in no counter | The processes' anonymous pages |
| --- | --- | --- | --- | --- |
| atomos-build23, QA's run 1 | 623.7 | 195.7 | 11.9 | -- |
| atomos-build23, QA's run 2 | 619.3 | 196.5 | 9.9 | -- |
| the effect run of the caches | 663.4 | 208.0 | 43.4 | -- |
| atomos-build16, 11:21 | 657.8 | 209.6 | 35.3 | 236.6 |
| atomos-build17, 11:34 | 621.7 | 187.1 | 15.8 | 216.0 |
| atomos-build20, 11:42 | 611.1 | 189.5 | 14.1 | 207.0 |
| atomos-build21, 11:50 | 642.6 | 197.3 | 17.4 | 226.7 |
| atomos-build13, 11:53 | 674.5 | 226.2 | 30.4 | 254.9 |
| atomos-build17, 11:55 | 626.2 | 197.2 | 12.0 | 225.3 |

The rest of the account stays the same from run to run:

- the zones' watermarks and reserves, 227.1 to 237.0;
- reclaimable slab, 69.9 to 70.1;
- unreclaimable slab, 64.9 to 65.7;
- vmalloc, 49.8 to 49.9;
- page tables, 4.0 to 4.1;
- the shell's parts, 56.4 to 58.0;
- the person's other processes, 30.5 to 30.8.

**The spread is the compositor's and the kernel's together.** From the
lowest runs to the highest, two figures rise together:

- the compositor's login session, by up to 39 MiB, as its anonymous
  memory;
- what no list and no counter of the kernel's holds, by up to 33 MiB.

The runs do not fall into two groups: 642.6 lies between them.

**No display buffer is held more.** At idle, a low run (626.2) and the
highest (674.5) were read side by side: the kernel's DRM debugfs
(`framebuffer`, `vram-mm`, `clients`, `gem_names`), TTM's page pool, and the
compositor's maps and open files. They hold the same things:

- one framebuffer of the compositor's and fbcon's, all three buffers in
  bochs-drm's video memory, none in system memory;
- TTM's pool empty;
- five opens of the card;
- the same memfds: keymap, DMA-BUF formats, lock, three cursor pools, GDK's.

Nothing of a passage or an earlier session is kept, so no leak of the
display's is mended here. What else rises together in the compositor's
anonymous memory and the kernel's uncounted memory is roadmap row
**M22.423**'s.

**The drawing unit at idle: nothing.** While it decides, its control
group peaks at 74.6 to 75.2 MiB: Mesa's renderer, made to ask what draws.
It holds the render node until the compositor opens the card, and its
process ends there, at 14.6 s of the kernel's clock in the runs above. That
is long before the session idles, so none of it is in the figures.

**The rows.**

- **`session-idle`**: 745 MiB. The largest run, 674.5, plus a tenth is
  742.0, which rounds up to 745. Median 626.2.
- **`compositor`**: 250 MiB. The largest run, 226.2, plus a tenth is
  248.8, which rounds up to 250. Median 197.2.

Both are regression budgets of today's state, not goals. M22.322 lowers
them with the compositor's profile, and M22.423 names the spread.

## Amendment of 2026-12-25: the close dialog, the fourth part

**What changed.** The dialog that asks whether to wait for a window that
does not answer or to force it to quit is the shell's fourth part, a unit
of the person's session as the other three are (the coordinator's ruling
of 2026-12-25), up while the session is. At rest it holds what the
overview and the switcher hold, and it takes a share of the libraries'
pages the other three held before.

**What they hold.** As the amendment before, each run named by its machine
and the time it ended (2026-12-25, CET):

| Run | The top bar | The overview | The switcher | The close dialog | The parts |
| --- | --- | --- | --- | --- | --- |
| atomos-build19, 11:40 (block foldtrain3) | 23.0 MiB | 14.9 MiB | 14.6 MiB | 14.6 MiB | 67.0 MiB |
| atomos-build19, 11:58 (block foldtrain3) | 23.1 MiB | 13.9 MiB | 13.6 MiB | 14.6 MiB | 65.2 MiB |
| atomos-build19, 12:12 (block foldtrain3) | 22.5 MiB | 13.7 MiB | 14.8 MiB | 14.5 MiB | 65.5 MiB |

The close dialog's own anonymous memory is 8.4 MiB, the overview's and
the switcher's 7.5 to 8.4 MiB, the top bar's 9.2. By the table's rule -- the largest run
plus a tenth, rounded up to the next 5 MiB -- the row is 75 MiB, a
regression budget of today's state, as before (M22.322). Whether the
dialog need be up at rest at all, started at its first need or drawn by a
part that runs anyway, is a question to be measured (M22.422).

**The idle session's machine, in the same runs.** What the machine held
(in use less the processors' free lists) and the part of it the zones'
watermarks and reserves keep free:

| Run | Held | Watermarks and reserves | Processes' anonymous pages | In no counter | The compositor's login session |
| --- | --- | --- | --- | --- | --- |
| atomos-build19, 11:40 | 630.7 MiB | 212.5 MiB | 235.8 MiB | 8.5 MiB | 207.3 MiB |
| atomos-build19, 11:58 | 697.3 MiB | 259.2 MiB | 247.5 MiB | 14.9 MiB | 208.8 MiB |
| atomos-build19, 12:12 | 694.4 MiB | 249.7 MiB | 229.9 MiB | 34.8 MiB | 196.8 MiB |

Between the first and the second, 66.6 MiB, 46.7 MiB is the watermarks',
the page cache level; the third holds 37.2 MiB more watermarks than the
first and 26.3 MiB more in no counter: a second source of the spread
M22.423 finds beside the compositor's anonymous memory there. The cause
still open, the session-idle row takes the table's rule over the largest
run, 770 MiB; the median of these three runs and the nine of the
amendment before is 636.7 MiB.

## Amendment of 2026-12-29: the overview held ready

**What changed.** Since block firstoverview (M22.738) the overview's part
draws its window whole as it starts and keeps it. The compositor hides the
window while the overview is left, so the first opening of a session shows
the search and the dock in the overview's first frame, as every later
opening does. Before, the part built its window but drew it only at its
first opening. At rest -- the person's second login, idle, the overview not
yet opened in it -- it held what an undrawn window holds, as the switcher
and the close dialog still do. Now it holds its drawn picture too.

**What they hold.** As the amendments before: each part's proportional set
size, each run named by its machine and the time it ended (2026-12-29, CET),
all in block firstoverview:

| Run | The top bar | The overview | The switcher | The close dialog | The parts |
| --- | --- | --- | --- | --- | --- |
| atomos-build18, 12:29 | 20.2 MiB | 29.3 MiB | 14.1 MiB | 14.9 MiB | 78.4 MiB |
| atomos-build18, 14:24 | 19.7 MiB | 29.6 MiB | 14.0 MiB | 13.8 MiB | 77.1 MiB |

The overview's share, by kind, beside the switcher's, which is never drawn
at rest:

| Run | The overview: shared memory, anonymous, files | The switcher: shared memory, anonymous, files |
| --- | --- | --- |
| atomos-build18, 12:29 | 7.8, 10.7, 10.8 MiB | 0.0, 7.6, 6.5 MiB |
| atomos-build18, 14:24 | 7.8, 11.5, 10.4 MiB | 0.0, 7.6, 6.4 MiB |

- **Shared memory, 7.8 MiB:** the two buffers GTK's cairo renderer draws the
  window into and hands to the compositor. Each is the screen's size:
  1280 x 800 pixels at 4 bytes, 4,000 KiB. A part that has not drawn holds
  2 KiB of it.
- **Anonymous, 3 to 4 MiB more than the switcher's:** what the drawn window
  keeps -- its widgets laid out, the dock's apps and their icons.
- **Files' pages, 4 MiB more than the switcher's:** the pages of the files
  it read to draw. They are not taken apart here.

In all, the overview holds 14.4 to 15.9 MiB more than the 13.7 to 14.9 MiB
of the runs of 2026-12-25: what its drawn window holds, now from the part's
start on. Before, the window was drawn at the first press and unmapped at
each leave; what it held after a leave was not measured. On a GPU the buffers are the
GPU's, and GSK's renderer holds its context from the start too: the
laptop's figure is not measured (M22.738).

**The row.** By the table's rule -- the largest run plus a tenth, rounded
up to the next 5 MiB -- `shell-parts` is 90 MiB (78.4 plus a tenth is 86.2),
its median 77.8 MiB: a regression budget of today's state, as before
(M22.322). The other rows hold in both runs: the session held 623.5 and
618.3 MiB, the compositor's login session 142.0 and 142.5 MiB, the person's
other processes 39.3 and 38.7 MiB.

**At rest, what it costs** (the block's review, 2026-12-29, finding 4:
idle power). The claim
`desktop_shell::the_overview_held_ready_costs_nothing_at_rest` reads two
minutes at rest on the desktop machine, every app stopped. In the first
the component is held ready: hidden, its frame callbacks answered. In the
second it is stopped, as the session was before the block until the first
Super. For each minute it counts two things from the kernel:
- how often each process's main thread was switched from: each wake of its
  loop, so each frame the compositor drew and each commit the component
  made;
- the clock ticks of processor time all the process's threads took
  (10 ms each).

The compositor's frame records cannot count a minute at rest: it says
them in batches, once enough are kept, or as it stops.

| Run | The component held ready: its wakes, ticks | The compositor: wakes, ticks | The component stopped: the compositor's wakes, ticks |
| --- | --- | --- | --- |
| atomos-build17, 19:42 | 0, 0 (no proof the component was there) | 17, 13 | 18, 2 |
| atomos-build17, 20:23 | 0, 0 | 16, 12 | 15, 1 |

The first run's script read a component that was not there as 0, 0, so
that run does not prove the component was running; the second run's
script tells the two apart.

- **The component held ready woke not once in the minute** and took no
  processor time. It drew nothing and committed nothing: a toolkit that
  draws only what changed asks for no frame at rest, so the callbacks
  answered to it cost nothing while nothing changes.
- **The compositor woke as often with it as without it**, 16 and 15 times,
  for the top bar's clock and its own timers. No frame was drawn
  for the hidden component.
- **The compositor's processor time was larger in the first minute, 12
  and 13 ticks against 1 and 2.** In both runs the minute with the
  component held ready came first, right after the apps were stopped. With
  its wakes equal, these runs cannot tell whether that 0.1 s is the
  aftermath of the apps' stop or anything of the held component; it is no
  frame.

On the laptop's GPU the figure is taken by M22.743.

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

## Amended 2026-12-24 (netimage): the network under the preview

Under the atomos Network Manager's preview ([decision
0338](../decisions/0338-the-network-manager-s-preview-is-a-parameter-of-the-test-world.md))
the network that must survive is the service that owns the links,
`atomos-network-manager.service`, never NetworkManager, which such an
image does not carry. It was measured once on 2026-12-24 in the preview
router's QEMU run on atomos-build13 (run
`atomos-netimage-qemu-20261224T140552-2653950`, the fixture
`data/machines/previewed`: a fixed way out and a LAN it serves, every
claim of the image held), read by an operator test of that run alone:
its unit's `memory.peak` 3,272,704 bytes (3.1 MiB), `memory.current`
3,006,464 (`anon` 340 KiB, `file` 2.3 MiB, `kernel` 252 KiB), its
process's `VmHWM` 3,996 kB. By this measurement's rule it is kept
**4 MiB**. A router with more links, leases and sessions holds more:
roadmap M21.52 measures it beside NetworkManager before the switch.

## Amendment of 2026-12-27: the compositor off transparent huge pages, and what it frees given back

**What train U found.** The compositor's login session, read in the
person's second login with every app stopped, held 190 to 212 MiB on the
base without block appsondemand, 223 to 247 MiB with it, and 251.5 MiB in
U's line, past the `compositor` row's 250. The extra was the compositor's
anonymous memory, 107 to 116 MiB against 141 to 169 MiB; its heap and its
file mappings were the same.

**What the compositor holds, by name.** Five runs of the desktop's QEMU
test `a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`
with a diagnostic compositor -- never committed -- that said every two
seconds its textures, the C library's account of its allocator
(`mallinfo2`), its windows and their contents, and its anonymous memory by
mapping (`/proc/self/smaps`): on e5bdacdde66's parent, on e5bdacdde66, and
on train U's 327397a150. All numbers are of the last compositor at the
reading.

| Run | The compositor's login session | The session's `anon` | Of it in huge pages (`anon_thp`) |
| --- | --- | --- | --- |
| e5bdacdde66's parent, atomos-build20 | 210.8 MiB | 164.2 MB | 115.3 MB |
| e5bdacdde66, atomos-build16 | 239.0 MiB | 193.7 MB | 151.0 MB |
| 327397a150 | 174.8 MiB | 126.2 MB | 60.8 MB |

In every run the compositor held the same of its own at the reading: 10
textures of 302 KiB in all, an arena of about 26 MiB, and 773 to 775
mapped allocations of 201 to 207 MiB of address space -- 773 of them made
at its start, before any client connected, 768 of them its GL context's
caches of texture tiles, 262,368 bytes each, found above ("What a part
holds"), of which it touches a page or two. No window, content or texture
of an app that had gone was held. What varied was how much of those mappings was
resident: 55 MiB at each compositor's start, then rising in steps of
2 MiB every few seconds with nothing drawn and nothing changed --
`khugepaged`, which with `max_ptes_none` 511 makes each 2 MiB with one
page touched a huge page, 2 MiB held. In the parent's run the first
session's compositor went from 55 to 231 MiB, all 231 MiB mapped; at the
reading the last
compositor had run 69 s on the parent and held 115 MiB of those mappings,
84 s with e5bdacdde66 and held 142 MiB. What the session's `anon` held
outside huge pages was 39 to 65 MB in every run. So the compositor's
figure is the time since its start, not what its clients did:
e5bdacdde66's steps before the reading took longer.

**What was mended.** The compositor's memory is in no transparent huge
page from its start (REQ-COMPOSITOR-11), before Mesa or any client takes
any: measured with the compositor's own `PR_SET_THP_DISABLE`, held since
by every image backing only advised memory with huge pages, the
compositor advising none (decision 0443). And it fixes the threshold from which the C
library maps an allocation on its own at glibc's first, 128 KiB
(`M_MMAP_THRESHOLD`, REQ-COMPOSITOR-10). glibc raises the threshold, by
itself, to the size of each mapped allocation freed; the next textures of
that size then come from its heap, which keeps what they free. In a run
that opened and closed every app twenty times, the arena went from 19.7 to
43.4 MiB after the second round with 18.9 MiB in use in both; with the
threshold fixed it stayed at 19.7 MiB.

**What remains, and is no leak.** One anonymous mapping of 1,028 KiB --
a buffer of 1 MiB -- fills by some 56 KiB a round of every app opened and
closed, and once full it is freed and a new one begun (rounds 18 to 20 of
three runs). Read from the running compositor at round 8, it held vertex
data written one after another -- positions between -1 and 1 and colours,
as floats -- up to 440 KiB into it: Mesa's buffer of the vertices the
compositor's draws upload, which it takes anew once full. The test of
REQ-COMPOSITOR-10 therefore judges a slope over the rounds, as
`atomos_testkit::retained` judges a heap, never two readings: a figure
read at one round may lie anywhere in that buffer's cycle, up to 1 MiB.

**After.** The same QEMU test on 327397a150 with the mend, 2026-12-27,
the figure read where train U read it:

| Run | The compositor's login session |
| --- | --- |
| off huge pages alone, atomos-build16 | 143.1 MiB |
| off huge pages alone, atomos-build11 | 143.2 MiB |
| off huge pages alone, atomos-build20 | 142.8 MiB |
| both, atomos-build11 | 136.7 MiB |
| both, atomos-build13 | 136.8 MiB |
| both, atomos-build20 | 136.8 MiB |

From 190 to 251.5 MiB before, the spread now 0.1 MiB. Each of these runs
went on to fail later at the change of the machine's zone
(`desktop_shell.rs:1268`, the Clocks' line not said within 30 s), as train
U's own effect run of 327397a150 did without the mend. The `compositor`
row's budget by the table's rule would be 155 MiB: the largest run, 136.8,
plus a tenth is 150.5, which rounds up to 155. It stays at 250 MiB until
the coordinator takes the lower figure.

In the test of REQ-COMPOSITOR-10, every app opened and closed twenty
times, the compositor grew 29 to 39 KiB a round over the rounds after the
first in three runs, and four rounds each keeping one more app open grew
it 2,375 to 2,380 KiB a round. Without the mend the same test grew it
1,275 and 1,492 KiB a round, huge pages filling, and its control grew it
nothing: the heap that kept the earlier windows' textures took the new
ones.

**The time to an app's first frame.** From the start of the app's unit to
the first frame shown with its window, both read from the journal's
monotonic clock (a diagnostic compositor's line, never committed), in the
test of REQ-COMPOSITOR-10 -- every app opened together each round, but those
its control keeps open: 234 starts a run, two runs each.

| Compositor | Run | Median | 10th percentile | 90th percentile |
| --- | --- | --- | --- | --- |
| with the mend | atomos-build15 | 2,362 ms | 1,117 ms | 3,073 ms |
| with the mend | atomos-build18 | 2,600 ms | 1,436 ms | 3,242 ms |
| without | atomos-build3 | 2,320 ms | 991 ms | 3,093 ms |
| without | atomos-build7 | 2,662 ms | 1,410 ms | 3,338 ms |

The two runs of each differ by more than the two compositors do; of the
time, from the window's mapping to its first frame shown, the compositor's
own share had a median of 553 and 614 ms with the mend and 560 and 673 ms
without. No worse.

**The rest of the desktop.** The shell's parts draw with softpipe too, and
the same filling made the overview grow from 309 to 447 MiB above. They
are not mended here: whether each program of the desktop that draws in
software keeps itself off huge pages, or the image's `max_ptes_none` is
lowered for all, is a choice for the image as a whole.
