# 0401 -- atomos-time beside chrony's figures

**Date:** 2026-12-25, with runs 4 and 5 on 2026-12-26
**Question:** atomos replaced chrony with a time service of its own
(decisions 0153 and 0207) and never measured it against what it replaced.
What memory do its processes hold, and how closely does it keep a
router's clock on QEMU's virtual clock, against chrony's last figures --
which are cited from their records, since chrony is not run again, not
even in tests (D-20261222-1959)?
**Answer:** **On the long run's router on the virtual clock, with 0120's
load and looks, the time service held the clock synchronised at every look
of five boots and stated at most 3.4 to 7.9 ms left to correct, where
chrony left at most 57 ms; the six servers it asked were up to 7.8 to
18.6 ms off at the last look, where chrony's four were within 2.1 ms at
its end -- and nearer at the median than chrony's samples, 34 ms: the two
records hold no like figure of the sources. Its processes hold more memory
resident than chronyd's did; as systemd counts the units, less than
chrony's unit did over NTS, a count that leaves out most of the programs'
pages of the unit the boot's claims restarted.** Read against the world's
clock, a truth chrony's runs never read, the router's clock was 4.7 to
12.8 ms off at the median and 20 to 31 ms at the most (one look aside,
whose two readings of the world's clock lay 641 ms apart) -- short of the
second `atomos-time wait` holds it to by a factor of 32 at least -- but it
fell behind the world's steadily, by 12 to 22 ms over each run's 70
minutes (the first ten minutes' mean against the last's), which the
offsets the service states do not show; whether the clock or the world's
reading of it drifted, these runs do not tell, and roadmap M5.239 is to
settle it with the run's three other open findings ([measurement
0414](0414-atomos-time-s-steering-against-an-independent-reference.md),
2026-12-26: the clock, by its filter). The clock was set 34
ms to 3.5 s after the first keys were agreed, 4.8 to 8.5 s after the
service started (chrony over NTS, on KVM: 6.8 s to its first source). Its
synchronising process holds 12.5 to 12.7 MiB resident, its steerer 5.1
MiB, the router's server 9.3 to 9.4 MiB, against chronyd's 3.8 and 2.3
MiB in a machine whose clock it never set; two-thirds of it are the
programs' and libraries' pages, shared, and as systemd counts the units
the synchronising process and the steerer hold 5.3 MiB, 2.0 MiB more with
the server, against chrony's unit's 8.6 MB over NTS -- the synchronising
process's unit counted after the claims restarted it, its first start 5.1
to 5.2 MiB at its peak.

---

## Input

The router of the long run's project (`data/machines/behind`, the
machine measurement 0120's chrony stood in for), with a network besides,
`admin`, which the internet is not on, that root logs in from by the key
its build made. Its time comes from the six servers of three operators the
project names (`ptbtime1.ptb.de`, `ptbtime4.ptb.de`, `sth1.nts.netnod.se`,
`sth2.nts.netnod.se`, `ntppool3.time.nl`, `ntppool4.time.nl`), quorum two,
over NTS; it serves `lan`, which nobody joins, NTS and NTP from the
instance's CA, and carries the project's Management Plane.

The test as it stands forms the router from the long run's fixture, as
`tests/validate.rs` validates the same form (`OBSERVED` in
`crates/atomos-cli/tests/common/fixtures.rs`): `behind`'s project and
router as they are, the desk among the machines it lists and never booted,
and only these added -- the `admin` network in the project, the router's
card on it (`52:54:00:00:33:03`), root's key over SSH from it, and that
finding (`root-over-ssh`) acknowledged. Runs 1 to 4 ran on a copy of
`behind` made for them (`data/machines/observed`, since removed), which
differed from that form in these, none of them what the time service ran
with: the project was named `observed`, with a domain of its own; the desk
and its four tests were left out; the router's cards had other addresses
(`52:54:00:00:3d:01` to `:03`); and the project acknowledged the plane on
the perimeter, which nothing in it raised. Run 5 ran the form.

Built on fef8359384 with this block's changes as they stood when each run
started. Between the runs the test changed in what it reads and records
of the same looks -- run 3 first read the resident memory split by kind;
runs 4 and 5 count each unit's processes and the world's readings that go
back, and read the load's busy stretches from a mark the load sets for
them -- and in run 5 in how the router is formed and how long it is
watched (from the first setting, below); never in what the time service
runs on or how the machine is loaded.

The test is
`clocked::measured::the_time_service_of_a_router_on_the_virtual_clock_is_measured_beside_chrony_s_figures`
in `crates/atomos-cli/tests/qemu/clocked_measured.rs`, ignored but by hand:

```
vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- \
  clocked::measured::the_time_service_of_a_router_on_the_virtual_clock_is_measured_beside_chrony_s_figures \
  --exact --ignored --nocapture
```

- **The router** on QEMU's virtual clock as the long run starts it: `-accel
  tcg,thread=single -icount shift=auto,sleep=off -cpu max`, one processor,
  on the floor its plane asks; its way out on the prober's wire, `lan` on a
  wire nobody joins, `admin` on QEMU's user network, its port 22 forwarded.
  An emulated processor has no KVM clock: the time service says once that
  the hypervisor's clock is not there and keeps the clock from its servers
  alone (its status names the source `unreached` throughout).
- **The world**, the prober the long run stands, on KVM, its world's time
  servers `atomos-time serve` behind its relay, which serves at every
  request the machine's own time (decision 0132): the test answers the
  prober's clock port as `atomos test` does, by `atomos_qemu::timekeeping`
  -- the host's clock, read after QEMU's answer to `x-query-jit`, less how
  far the machine is behind, which QEMU gives in whole milliseconds.
- **The load**, 0120's: 100 s of the machine's own idle, then 20 s of
  `sha256sum /dev/zero` on its one processor (`timeout 20`), over and over.
- **A look** every 15 s of the machine's own (`/proc/uptime`), over one
  SSH session that lives for the whole measurement: the test reads the
  world's time, asks the machine for a look, and reads the world's time
  again once the machine's `EPOCHREALTIME` has come back; then whether the
  load is busy, `atomos-time status`, `atomos-time wait 0` (the waiter's
  word: synchronised, its maximum error a second at most -- `chronyc
  waitsync`'s place), and for each of `atomos-time.service`,
  `atomos-time-serve.service` and `atomos-time-steer.service` the count of
  its processes, its main process's `VmRSS`, `VmHWM`, `RssAnon` and
  `RssFile` (`/proc/<pid>/status`) and `Pss` (`smaps_rollup`), and the
  unit's `MemoryCurrent` and `MemoryPeak`. At least 280 looks, and at
  least 71 minutes of the machine's after the first setting (in runs 1 to
  4, after the first keys agreed); the looks begin once every claim of the
  boot was answered and root logs in.

## Hardware

Azure `Standard_D64ads_v7` Spot VMs, AMD EPYC 9V45, 64 vCPU, 251 GiB,
Debian 13.8, Linux 6.12.122+deb13-cloud-amd64, QEMU 10.0.13: atomos-build2
(run 1), atomos-build7 (run 2), atomos-build14 (runs 3 and 5) and
atomos-build19 (run 4), each beside other lanes' work. Two more boots of
run 5's test, on atomos-build19 and atomos-build5, were lost when their VMs
were restarted under them (the second after 70 looks); they have no
verdict and no figure here.

## Method

One boot a run, each on a VM of its own at the time, runs 1 and 2 at once.
The figures are the test's own `record` lines, printed from its looks,
where they are named so; those the test did not record in the form it had
at the run -- the memory's least in runs 1 to 3, the split by kind, the
sources' offsets, the signed and the drifting offsets, the world's
readings that went back in runs 1 to 3, the times to the first setting of
runs 1 to 3, the pooled percentiles and every MiB -- are computed by hand
from the same looks and the journal, which each run's log holds beside the
records as the machine said them. A percentile is the sample at its
nearest rank. Memory is in KiB as `/proc` gives it (its "kB") and in MiB
(2^20 bytes) where systemd's bytes are summed.

**Sample sizes.** Each run's percentiles are of its 280 looks, and an idle
or busy one of 211 or 69: each below the 300 samples a distribution is
said by, so each is said of its run alone, a p95 of 280 its 266th look.
Pooled over the 1,400 looks of the five runs they are given besides.

**Idle and busy** are told apart in runs 4 and 5 alone, by the mark the
load sets for its busy 20 s, read at each look. Runs 1 to 3 told them by
a timetable -- the last 20 s of each 120 s from the load's start -- which
the load leaves behind by what each start of its programs costs: there the
look a fraction of a second after a busy stretch began was counted idle,
and runs 4 and 5 found 69 busy looks of 280 where the timetable had 35.
Their split is not given.

**The first setting** is counted from the first keys agreed, and the 71
minutes in run 5 from the step. The service says no word of an NTP
answer: the first comes after its first keys and before its step, the two
moments it says around it. So the time to the first setting given is the
most it can be, and run 5's 71 minutes the least.

- **The offset stated**: `offset` of the status -- how far the time
  service holds the clock off, positive where behind: the offset of the
  server it follows in its last update, which it counts as still to be
  slewed (it adds it to the root dispersion it serves) -- and
  `uncertainty`, its standard deviation. Its counterpart in chrony is what
  `waitsync` reads as left to correct.
- **The sources**: each server's offset in the status.
- **The clock against the world's**: the machine's `EPOCHREALTIME` less
  the middle of the world's two readings around it, positive where the
  clock is ahead. This is no measurement the time service makes: it is
  the truth the world holds the servers to, read with the world's own
  error -- QEMU's whole milliseconds and the wait for its answer, which at
  times put the second reading before the first (see Figures). Half the
  two readings' distance and the millisecond is given as its bracket, but
  it is no bound.
- **chrony's figures**, cited, never measured again:
  [0038](0038-time.md) lines 44 and 54 (chronyd's two processes'
  `VmRSS`, 3,892 and 2,340 kB, a minute after boot, on KVM, plain NTP, in
  a machine that reached no server, its clock never set, stratum 0);
  [0065](0065-what-nts-costs.md) lines 48, 53 and 54 (chrony's unit over
  NTS, its memory as systemd counts it, the most / now 11.0 / 8.6 MB --
  the record names no unit, systemd's own `M` is MiB -- and 4.1 / 3.5 MB
  over plain NTP; 6.8 s from chronyd's start to its first selected source;
  offset from the source followed at the end 0.7 us to 0.7 ms -- on KVM,
  from PTB's and Netnod's servers on the internet);
  [0120](0120-the-world-keeps-the-machine-s-clock.md) lines 124 and 128
  (round 3: on the virtual clock, plain NTP from four servers that served
  the machine's own time: a source selected at 279 of 280 looks, the first
  before any sample; `waitsync` failed at 1 of 280, the first; at most
  0.057 s left to correct; at the end every source within 2.1 ms; 71
  minutes of the machine's, a look every 15 s of its own).

## Figures

Sample sizes: 280 looks a run, five runs, five boots on four VMs; 69.7 to
69.8 minutes of the machine's own from the first look to the last (280
looks 15 s apart), 87.1 to 91.0 minutes after the first keys agreed, and
67.2 to 70.0 minutes of the host's each from the first look to the turn of
the one after the last. The looks began at 1,321, 1,429, 1,412, 1,610 and
1,426 s of the machine's uptime, after the claims.

How the clock was kept (the time service's own figures and the world's;
p50 / p95 / most, ms):

| Run | \|offset\| stated | uncertainty | \|clock - world\| | its bracket | synchronised | root dispersion |
| --- | --- | --- | --- | --- | --- | --- |
| 1, build2 | 2.12 / 5.50 / 5.98 | 1.98 / 3.14 / 5.56 | 5.84 / 14.97 / 26.28 | 1.58 / 4.68 / 48.85 | 280 of 280 | 12.0 / 14.0 / 16.4 |
| 2, build7 | 1.64 / 3.18 / 3.39 | 1.75 / 2.47 / 3.45 | 5.43 / 15.86 / 20.93 | 1.75 / 4.77 / 14.93 | 280 of 280 | 9.8 / 13.0 / 14.3 |
| 3, build14 | 4.92 / 7.55 / 7.83 | 2.11 / 2.78 / 4.59 | 12.77 / 26.25 / 181.89 | 1.49 / 4.76 / 321.45 | 280 of 280 | 14.5 / 19.0 / 21.0 |
| 4, build19 | 4.23 / 7.43 / 7.93 | 2.10 / 2.88 / 3.61 | 4.68 / 11.41 / 20.38 | 1.55 / 5.02 / 24.06 | 280 of 280 | 13.9 / 19.3 / 20.5 |
| 5, build14 | 1.46 / 2.90 / 3.44 | 1.77 / 2.48 / 2.82 | 6.37 / 17.85 / 25.38 | 1.45 / 3.31 / 30.73 | 280 of 280 | 9.6 / 12.8 / 14.1 |
| the five, 1,400 looks | 1.99 / 6.99 / 7.93 | 1.92 / 2.79 / 5.56 | 6.11 / 20.71 / 181.89 | | 1,400 of 1,400 | |
| chrony, 0120 round 3 | at most 57 left to correct | | not read | | 279 of 280 | |

Run 3's most against the world is one look's, the 265th, whose two
readings of the world's clock lay 641 ms apart; the next is 30.80 ms, the
most of the five runs without it.

At the load's idle and busy looks apart, by the load's mark (|offset|
stated; |clock - world|; p50 / p95 / most, ms):

| Run | idle | busy |
| --- | --- | --- |
| 4 | 4.33 / 7.50 / 7.93; 4.43 / 11.10 / 20.38 (211 looks) | 4.13 / 7.26 / 7.85; 4.92 / 12.40 / 14.85 (69 looks) |
| 5 | 1.45 / 2.42 / 3.44; 5.72 / 18.26 / 25.38 (211 looks) | 1.53 / 2.90 / 3.39; 7.07 / 17.66 / 19.48 (69 looks) |

Signed, and over time:

| Run | offset stated, mean; looks behind | clock - world, mean; looks behind | the world's second reading before its first |
| --- | --- | --- | --- |
| 1 | -1.36 ms; 130 of 280 | -6.02 ms; 200 of 280 | 28 looks, by up to 4.9 ms |
| 2 | -1.80 ms; 0 of 280 | -5.50 ms; 202 of 280 | 21 looks, by up to 6.0 ms |
| 3 | +3.68 ms; 228 of 280 | -11.05 ms; 223 of 280 | 20 looks, by up to 4.0 ms |
| 4 | +3.65 ms; 255 of 280 | -4.08 ms; 194 of 280 | 32 looks, by up to 5.4 ms |
| 5 | +1.21 ms; 243 of 280 | -6.03 ms; 193 of 280 | 26 looks, by up to 0.7 ms |

The mean of each 40 looks in turn, ten minutes of the machine's each (ms;
the offset stated positive where the clock is behind, clock - world
negative where it is):

| Run | offset stated | clock - world |
| --- | --- | --- |
| 1 | 1.14, -3.36, -4.45, -3.25, -1.11, 0.93, 0.56 | 2.06, 1.57, -1.78, -6.10, -10.59, -13.13, -14.17 |
| 2 | -1.37, -1.33, -1.56, -1.84, -2.59, -1.77, -2.11 | 2.95, 1.39, -2.16, -5.40, -7.99, -11.98, -15.33 |
| 3 | -1.04, 0.73, 3.89, 5.54, 4.01, 5.56, 7.04 | 2.64, -1.21, -7.70, -12.87, -17.66, -21.40, -19.18 |
| 4 | 1.53, 1.91, 3.87, 5.80, 6.46, 5.50, 0.47 | 1.56, 1.39, -0.99, -4.57, -6.45, -8.96, -10.56 |
| 5 | -0.58, 0.19, 1.36, 1.90, 1.35, 2.11, 2.15 | 3.76, 2.76, -1.41, -5.51, -10.46, -13.90, -17.45 |

Its sources, the hypervisor's clock `unreached` at every look and quorum
two throughout: the six agreeing at every look of runs 2 to 5; in run 1 at
264 looks, and at the last 16 in a row the two of TimeNL outvoted (at the
last look offsets -18.6 and -7.5 ms, uncertainties 5.8 and 5.5 ms), PTB's
and Netnod's four agreeing. The server followed: in run 1 three in turn,
in run 4 two, in runs 2, 3 and 5 one throughout. The largest |offset| of
the six at a look, p50 / p95 / most: 12.9 / 18.5 / 18.6 ms (run 1), 5.7 /
8.5 / 8.7 ms (run 2), 8.1 / 13.4 / 14.7 ms (run 3), 10.7 / 15.1 / 15.6 ms
(run 4), 9.9 / 12.7 / 13.1 ms (run 5); at the last look 18.6 (11.9 of the
four agreeing), 8.7, 7.8, 15.6 and 10.2 ms (chrony: every source within
2.1 ms at the end, its samples 34 / 66 ms off at p50 / p95).

The first setting: one step a boot, of 0.186, 1.705, 0.085, 1.163 and
-0.055 s (the real-time clock's whole seconds), 330, 561, 34, 1,225 and
3,512 ms after the first keys agreed, 5.6, 4.8, 5.2, 6.6 and 8.5 s after
`atomos-time.service` started (chrony over NTS, on KVM: 6.8 s from its
start to its first selected source, 0065).

Memory, least / most over the looks; `VmRSS` was `VmHWM` at every look,
and each unit held one process at every look of runs 4 and 5:

| Process or unit | Run 1 | Run 2 | Run 3 | Run 4 | Run 5 |
| --- | --- | --- | --- | --- | --- |
| synchronising process, `VmRSS` | 12,852 / 12,948 KiB | 12,916 / 12,932 KiB | 12,776 / 12,788 KiB | 13,020 / 13,044 KiB | 12,768 / 12,788 KiB |
| `atomos-time.service`, `MemoryCurrent`; `MemoryPeak` | 4.15 / 4.18 MiB; 4.44 MiB | 4.17 / 4.19 MiB; 4.46 MiB | 4.18 / 4.19 MiB; 4.46 MiB | 4.15 / 4.18 MiB; 4.44 MiB | 4.16 / 4.18 MiB; 4.42 / 4.44 MiB |
| steerer, `VmRSS` | 5,216 KiB | 5,228 KiB | 5,192 KiB | 5,168 KiB | 5,268 KiB |
| `atomos-time-steer.service` | 1.13 MiB; 2.35 MiB | 1.14 MiB; 2.51 MiB | 1.15 MiB; 2.48 MiB | 1.14 MiB; 2.50 MiB | 1.14 MiB; 2.50 MiB |
| server, `VmRSS` | 9,648 KiB | 9,500 KiB | 9,536 KiB | 9,536 KiB | 9,480 KiB |
| `atomos-time-serve.service` | 1.97 MiB; 2.55 MiB | 1.99 MiB; 2.54 MiB | 1.98 MiB; 2.52 MiB | 1.98 MiB; 2.54 MiB | 1.99 MiB; 2.55 MiB |

Resident memory by kind (least / most, KiB; runs 3, 4 and 5):

| Process | `RssAnon` | `RssFile` | `Pss` |
| --- | --- | --- | --- |
| synchronising | 3,940 / 3,972 | 8,816 / 9,080 | 5,511 / 5,664 |
| server | 1,532 / 1,536 | 7,944 / 8,004 | 2,735 / 2,792 |
| steerer | 792 / 796 | 4,376 / 4,476 | 1,292 / 1,317 |

From one look to the next the synchronising process's `VmRSS` grew by 64
KiB at the most (run 1), 4 KiB in runs 2 to 5; the steerer's and the
server's not at all.

Which stands for which: chronyd was one daemon that asked the servers,
set the clock and, on a router, served -- the three roles atomos splits
into three processes, each its unit's one process (decision 0207).
chronyd's two processes in 0038 are, as the record names them, both
`chronyd`; it does not say which is which or what the second does, and it
is not looked up here. So the comparison is of the wholes: the
synchronising process and the steerer against chronyd's two, and, as
systemd counts them, their two units against chrony's one; on a router the
server besides.

## Reading

- **Less left to correct, sources further off.** Like for like with
  0120's round 3 -- the same world, serving the machine's own time per
  request -- the time service left at most 3.4 to 7.9 ms to correct where
  chrony left 57 ms, and held the clock synchronised at every look where
  chrony missed one. Of the sources the two records hold no like figure:
  chrony's four were within 2.1 ms at its end, a snapshot, and its samples
  34 / 66 ms off; the time service's six were up to 7.8 to 18.6 ms off at
  the last look, the largest of them 5.7 to 12.9 ms at the median -- each
  server's last estimate, scattered by the delays of the virtual clock,
  which its selection then sorts. Not like for like besides: chrony asked
  four servers over plain NTP, this six over NTS; 0120's machine was a
  Debian guest, this the router; and these looks began some 1,320 to 1,610
  s into the boot, after its claims, where chrony's one missed look was its
  first, before any sample -- what the clock did between its first setting
  and the first look, this measurement reads only from the journal (one
  step; the claims' restarts, below).
- **The clock fell behind the world's, and the service did not say so.**
  In every run the clock against the world's went from 1.6 to 3.8 ms
  ahead on the mean of the first ten minutes to 11 to 19 ms behind on the
  mean of the last, whose middles lie 60 minutes apart: 3.4 to 6.1 parts per
  million. The offset the service states stayed within 5 ms of nought on
  each ten minutes' mean in runs 1, 2 and 5 (6.0 ms at one look at most);
  in runs 3 and 4 it rose to 6 to 7 ms behind, and was brought back to 0.5
  ms in run 4's last ten minutes, not in run 3's. Either the clock drifted
  from the servers' time and the service, which reads the servers through
  the same virtual clock, did not see it all; or the world's own reading
  drifted -- 0120 found QEMU's `x-query-jit` taking twice as long to answer
  at a run's end as at its start (lines 108 to 114), and the world's time
  is the host's read after that answer. These runs cannot tell the two
  apart; the servers are read by the same reader, at other moments. The
  |clock - world| figures are therefore no measure of the service's error
  alone, and roadmap M5.239 is to settle it against a reference of its own
  (a run on KVM with the hypervisor's clock withheld, or on hardware).
- **Not the claim's step.** A claim of the machine,
  `updates:clock_wait_unprivileged`, restarts the service and leaves the
  clock up to some 18 ms behind, which the service slews away over minutes
  (clockslewmeasure, 2026-12-26). In these runs the claims ran at 781 to
  1,006 s of the machine's uptime; the looks began 530 to 630 s later, with
  at most 1.6 ms stated at the first, and the drift grew through the looks
  from there: neither it nor run 3's offset left standing is that step.
- **Behind on the mean.** The machine's clock lay behind the world's at
  most looks, by 4.1 to 11 ms on the mean -- the drift above, and before it
  0120's lean ("offsets lean towards half of that", line 309): the machine
  idles while it waits for an answer, so that a request's delay is not
  shared evenly between its two ways in the machine's time, as NTP
  assumes. The virtual clock's either way; on hardware the path is even.
- **Busy or idle, alike.** Where the load's mark tells them apart (runs 4
  and 5), the offset stated and the clock against the world's are of the
  same size at the busy looks as at the idle ones.
- **TimeNL outvoted at the last 16 looks** (run 1): the selection judges
  operators, not servers (decisions 0153 and 0207), and TimeNL's two lay
  apart from PTB's and Netnod's, though every server here serves one clock
  and `ntppool4`'s own interval overlapped two agreeing servers' -- the
  uncertainty the filter states on the virtual clock is at times short of
  what its delays scatter by. No look lost the quorum. M5.239's third part.
- **The first setting, later at times.** It came 34 ms to 1.2 s after the
  first keys in four runs, and 3.5 s in run 5, 8.5 s after the service
  started -- later than chrony's 6.8 s in 0065, which was on KVM from the
  internet's servers, not on the virtual clock.
- **More memory resident than chronyd, less as systemd counts it.** The
  synchronising process's resident set is two-thirds the program's and its
  libraries' pages (`RssFile` 8,816 to 9,080 KiB), shared with the other
  two processes of the same program and the machine's other programs; its
  own (`RssAnon`) is 3,940 to 3,972 KiB, and counted by share (`Pss`) 5.4
  to 5.5 MiB. systemd counts a page once, for the unit that first touched
  it, and by that count the client's two units hold 5.3 MiB now and 6.8 to
  7.0 MiB summed at their peaks, chrony's one 8.6 and 11.0 MB over NTS
  (0065). The synchronising process's unit was read after the claims
  restarted it, and its `MemoryCurrent`, 4.15 to 4.19 MiB, is about its
  anonymous pages alone: the program's pages its first start had touched
  are counted no more, and that start peaked at 5.1 to 5.2 MiB. chrony's
  unit in 0065 was not restarted. So this count favours the time service,
  by up to some 1 MiB by the first start's peak; the resident figures do
  not. chronyd's 3.8 and 2.3 MiB (0038) were held by a daemon that reached
  no server and never set the clock, and say nothing of chrony keeping
  time. Steady: 96 KiB more over 70 minutes at the most, run 1's.
- **What the boot's claims do.** The claims answered at boot restart the
  synchronising process twice (the journal: stopped and started at 781 and
  790 s of run 1's machine, 788 and 805 s of run 2's, 840 and 855 s of run
  3's, 990 and 1,006 s of run 4's, 832 and 841 s of run 5's): a claim of
  `atomos_config::expectations::time` or `updates::waiting` cuts the
  unit's addresses (`IPAddressDeny=any`) and restarts it, then lifts the
  cut and restarts it again. Between the two its resolver cannot be asked
  ("Operation not permitted" for each server), as the claim means. The
  looks began after them, so the process they read had run since 790 to
  1,010 s of the machine's, `VmHWM` its peak since then; systemd counted
  the first process's peak at 5.1 to 5.2 MiB (its `5.1M`, `5.2M`), against
  4.42 to 4.46 MiB the restarted one's.
- **An oddity, not followed here:** at each run's first key exchanges one
  or two of the six servers ended the TLS session without its
  `close_notify` (`unexpected eof while reading`), and keys were agreed
  with them 4 s later. Whether the world's server's own bound -- 4 key
  exchanges at once from one peer's address (decision 0207, *Its bounds*)
  -- is what refused them, six being asked at once, is not proven by these
  runs. M5.239's fourth part.
