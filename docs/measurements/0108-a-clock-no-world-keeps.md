# 0108 — A clock no world keeps

**Date:** 2026-12-20
**Question:** The long run (Q-266) failed in QA's effect lane on the writer's
claims, which ask first whether chrony set the clock -- `chronyc waitsync`,
a second at most left to correct -- and once on a DHCP flood the prober
counts against the machine's budget. Can a machine on the virtual clock be
kept within a second of the world's time servers, which the prober serves
on the real clock, and does a budget the machine refills by its own time
hold against the prober's seconds?
**Answer:** **No, to both.** The machine's time leaps ahead while it idles
and lags while it works: between two of chrony's polls, 64 s of its own,
chrony found it wrong by up to 16 s in its first round, of either sign, and
by about a whole poll's length at every poll once it was left to itself --
-52.6 to -73.7 s after a poll of 64 s, its clock running on while the
world's barely moved -- where chrony slews at most 83,333 parts per million,
5.3 s a poll. Whether
chrony "set the clock" when a claim asks is the luck of the moment: the same
router held the writer's claims in one run and failed them in the next. A
flood the prober sends for twelve of its seconds was answered with 214
offers where the machine's budget lets 69 through in twelve seconds: the
machine's own clock had run some four times as fast meanwhile. Such claims
are judged by a clock outside the machine; every claim is still asked
(Q-266), so the long run on the virtual clock fails on them until the world
keeps the machine's clock -- the next block's work. And the clock ran up to 2.8 hours ahead between
two of chrony's starts: the intermediate the keyring renewed meanwhile began
after the clock chrony then stepped back, and the router served NTS with a
certificate not yet valid by its own clock. The keyring now issues another
where its clock says the one there has not begun.

---

## Input

The router of `crates/atomos-cli/data/machines/behind`, its desk beside it,
in the long run of `crates/atomos-cli/tests/qemu.rs`
(`a_router_lives_some_eight_hours_on_the_virtual_clock_and_every_claim_holds`,
then named for a day and a half):
every disturbance but `time` and the breaking run left out. Two runs of QA's
effect lane, which keep a failed run's machines' logs:

- `20261218T171246Z-acec5a8c-full`, at commit `acec5a8c`;
- `20261218T221017Z-a64457ae-full`, at commit `a64457ae`.

And five runs of the test on atomos-build2, keeping the same logs:
`base-long-1` at `a64457ae`; `fix-long-1` with the claims below that a clock
outside the machine judges left out of the second round, as a trial; and
`fix-long-2` with the keyring issuing again as below. With `time:synchronised`
left out as well, the test passed three times in a row there (`fix-long-3`
to `fix-long-5`, 3,625 to 3,822 s), the keyring issuing again three times in
each, the NTS claims holding in both rounds. That leaving out is not kept:
every claim is asked (Q-266), and those passes say only that nothing else
failed.

## Hardware

atomos-build: an Azure `Standard_D64alds_v7`, AMD EPYC 9V45, 64 vCPU,
125 GiB, Debian 13, QEMU 10.0. The router on TCG on one host thread,
`-accel tcg,thread=single -icount shift=auto,sleep=off -cpu max`; the
prober on KVM.

## Method

`ATOMOS_TIER=release` and the test's own `ATOMOS_TEST_CLOCK=virtual`, as the
effect stage runs it. chrony's own lines read off the router's console
(`image.serial.log`), each `System clock wrong by` the offset chrony found
at a poll; the claims' answers off `atomos-testd`'s lines there; the
prober's off its console.

## Raw numbers

chrony on the router, its first round, the kernel's seconds:

| Run | Started | First steps | Later polls, wrong by | Writer's claims |
| --- | ---: | --- | --- | --- |
| acec5a8c | 79.9 | -5.13 at 120.7, -1.33 at 122.1 | +11.42 at 187.0, +2.27 at 316.7, -2.60 at 444.5 | held, 647 to 660 |
| a64457ae | 83.9 | -10.86 at 125.2, -1.23 at 126.8 | +15.98 at 191.9; no majority at 516.0 and 580.9 | failed at 581.5: "chrony has not set the clock" |

After the first round of acec5a8c, left to itself, from 1029.7 to 29863.9
(561 offsets in all): the first offset chrony found at a poll was about a
poll's length -- -52.6 to -73.7 s at every poll after one of 64 s,
-112.9 to -131.1 s after a gap of two, -186.6 to -383.4 s after three to
six, and three times thousands of seconds, -2442.0 at 3444.1, -5179.1 at
9204.1 and -7713.2 at 17724.1; the next source's, seconds later, -1.0 to
-9.2 s, once +2.05 -- what chrony had not yet slewed. At the clock's
exchange before the second round the router had run 28,409 s by its kernel
(28,409 at `TESTD clock`, its first round over at 717.4) in the 52 min 4 s
the step took of the host's: some ten of its seconds to one of the host's.
Its wall clock was 9,652 s ahead of the prober's: chrony had stepped and
slewed most of the race back.

The second round of acec5a8c lost seven claims: `updates:units` and the four
writer's claims (chrony set no clock), and both DHCP floods:

| Claim | First round | Second round | Budget the prober counts |
| --- | --- | --- | ---: |
| `ingress:dhcp_flood/lan` | 55 offers | 214 offers | 69 |
| `ingress:dhcp_flood_spoofed_source/lan` | 8 offers | 39 offers | 15 |

The budget is the machine's newcomers' (4 a second, 16 at once, per port; 1
a second, 4 at once, per source; `atomos_ingress::xdp::budgets`) over the
flood's ten seconds and the two after it, by the prober's clock; the
machine refills it by its own kernel's.

The prober's own chrony, after the exchange set its clock to the router's:
`Forward time jump detected!` at 3462.3, `Selected source PHC0` and `System
clock wrong by -9652.142995 seconds` at 3473.1 -- it follows its
hypervisor's clock back.

Both runs on atomos-build2 lost `time:nts/lan` and `time:nts_audited/lan`
in the second round: `certificate is not yet valid`, `not valid before Dec 20
03:05:03 2026 GMT` and `03:17:30`. On the router, each renewal of the
intermediate restarts chrony, which steps the clock at its start -- by how
far the clock ran ahead since the last:

| Run | Renewed at | Stepped by, 5 s later |
| --- | ---: | ---: |
| base-long-1 | 3368.6 | -2481.4 s |
| | 9188.7 | -5253.9 s |
| | 17768.7 | -7771.3 s |
| | 28868.7 | -10080.9 s |
| fix-long-1 | 9200.8 | -5273.0 s |
| | 17780.8 | -7774.7 s |
| | 28880.9 | -10123.7 s |

The intermediate renewed at 28868.7 (28880.9) began an hour before the
clock as it was, at 03:05:03 (03:17:30): 1 h 48 min (1 h 49 min) after the
clock as chrony then set it, about 01:17:02 (01:28:46) -- its beginning and
an hour less the step. The keyring looked every minute after and issued
nothing, as the intermediate was far from its end; at the clock's exchange,
minutes of the router's later, it read 01:19:00 (01:47:11).

## What it means

- **No clock outside the machine keeps a clock that leaps.** On `icount`
  with `sleep=off` the machine's time is its instructions' while it works
  and leaps to its next timer while it idles: it runs slower than the
  world's at one moment and many times faster at the next. A claim that
  asks whether chrony keeps it within a second of the world's servers is
  answered by when it is asked, not by the machine. On the real clock every
  other test of the same configuration asks it.
- **A rate the prober counts is not the machine's rate**: a budget the
  machine keeps by its own kernel's clock lets more through in the
  prober's twelve seconds the more the machine's clock ran meanwhile.
- **Nor whether chrony follows a server at a given moment.** The world's
  four time servers all serve the prober's one clock, so they agree; yet
  chrony on the router, its own clock leaping between two samples, took one
  after another for a falseticker (`Detected falseticker`, `Can't
  synchronise: no majority`, at 32785.3 `no selectable sources`), and
  `time:synchronised` failed in the second round of `base-long-1` and of
  `fix-long-2` (`follows none`), held in that of `fix-long-1`. Not the
  prober's clock set at the exchange: in `fix-long-2` chrony said `no
  majority` 384 times and named a falseticker 401 times before the exchange,
  9 of them in the router's first 1000 s.
- So the long run on the virtual clock fails on eight claims --
  `updates:units`, the writer's four, `time:synchronised` and both DHCP
  floods -- by the moment they are asked, not by the machine. It stays a
  known failure until the world's time servers and the prober's counters
  keep the machine's clock domain rather than the host's, which is the next
  block's.
- **A certificate issued by a clock set back since is not yet valid**, by
  the machine's clock and every client's. Its hour's grace covers a clock a
  little ahead; the virtual clock runs hours ahead between two of chrony's
  starts. The keyring's watch now issues another wherever its clock says
  the one there begins after it (`atomos_keyring::watch`), at its next
  look: a minute later in the long run, a day as shipped.
- **The long run ages some ten to one, not a day and a half**: its 45
  minutes are eight to nine hours of the router's (28,409 s at the clock's
  exchange in acec5a8c, 29,987 to 32,733 s in `fix-long-1` to `fix-long-5`),
  where measurement 0078 found 61 to 1 -- what wakes the machine is still
  open (the plan's "More speed"). The test is named for what it does: some
  eight hours.

## What is not measured here

What wakes the router ten times as often as 0078's; whether the prober's
clock, set to the machine's, should be held there for the round after it
rather than followed back to the hypervisor's.
