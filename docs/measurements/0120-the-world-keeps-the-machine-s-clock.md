# 0120 — The world keeps the machine's clock

**Date:** 2026-12-20
**Question:** How fast does a machine's clock run on QEMU's virtual clock,
per second of its host's, idle and at work -- and do time servers that
serve that machine's own time, read from its QEMU at each request, keep
chrony within the second `chronyc waitsync` allows, with a source selected
throughout?
**Answer:** **Its clock runs between a twenty-fifth of the host's and
fifty-eight times it, second by second, and the servers keep it: once
they serve it, chrony stays within a second the whole time and selects a
source the whole time.** Over a second of the host's, a machine at work ran
0.52 to 0.59 s of its own (the middle half) and a machine idling up to 58 s;
over a minute, 0.85 to 3.9 s; over 25 to 45 minutes, 2.8 to 3.0 s a second.
With four servers serving the machine's time, each request answered with
the host's clock read after QEMU's account less how far it says the machine
is behind, chrony had a source selected in 279 of 280 looks, every 15 s of
its own over 71 minutes of its own, the first before it had any sample.
`chronyc waitsync` held at 279 of 280. Every time, at most 0.057 s was left
to correct. In the same 71 minutes, servers that served the host's clock
were wrong by up to 2,717 s, and chrony followed none of them. The machine's
time costs QEMU 15 to 139 ms to state, its other work held meanwhile.
Read at the wrong moment of that, the servers' intervals did not contain
the truth, and chrony took all four servers for falsetickers for minutes at
a time. Over a long run of the router the account took 59 ms at the median,
about three times a second, a fifth of QEMU's main loop; resetting the
prober's clock every 10 s instead of every second saved a third of the
queries and corrected the prober's clock by two fifths more in the claim
rounds. The DHCP floods take no lease while their budget holds, on either
clock, and 113 once it is lifted.

---

## Input

A Debian 13 cloud image (`debian-13-genericcloud-amd64`, chrony 4.6.1,
stress-ng), set up once on KVM, and two overlays of it booted as the
long run boots the machine under test: `-accel tcg,thread=single -icount
shift=auto,sleep=off -cpu max`, one processor, 2 GiB, q35 with OVMF, a user
network. Its chrony:

```
server <a> iburst          (four times)
maxupdateskew 100.0
makestep 1 3
log measurements statistics tracking
```

-- the router's `makestep` and `maxupdateskew` (the time module), plain NTP,
as the selection is what is measured, not the authentication. A workload:
100 s of its own idle, then 20 s of `stress-ng --cpu 1`, over and over; a
probe: `chronyc -n waitsync 1 1 0 1` every 15 s of its own -- the claims'
question, a second at most left to correct -- and `chronyc -n -c tracking`
and `sources` beside it.

On the host, one helper process per overlay serving four NTP servers on
four ports, and reading the overlay's QEMU over its monitor once a second
besides:

- **`vt`**, the machine's time: per request, `x-query-jit`'s `Host - Guest
  clock` (the host's monotonic clock less the virtual one, in milliseconds),
  and the time served is the host's clock less it, offset to the host's real
  time at the start. Its receive and transmit stamps are both that time.
- **`ht`**, the host's real time, as the world served it before.

## Hardware

atomos-build5: an Azure `Standard_D64ads_v7`, AMD EPYC 9V45, 64 vCPU,
251 GiB, Debian 13.8, QEMU 10.0.13. Each overlay on one host thread, both at
once, beside other work of the block.

## Method

Three rounds, each with both overlays booted at once:

1. 2,700 s of the host's, the four servers at one address and four ports.
   chrony keeps one source per address, so this round measured one source.
2. 1,500 s, four addresses: the guest sends to `192.0.2.1` to `.4` and
   nftables DNATs each to its own port on the host. Here the helper took the
   host's clock at the midpoint of QEMU's answer.
3. 1,500 s, `vt` alone, as round 2 except that the helper took the host's
   clock after QEMU's answer. QEMU states the drift last, after walking
   every block it translated (`accel/tcg/monitor.c`: `dump_exec_info`, then
   `dump_drift_info`), so its account is of that moment. The harness takes
   the host's clock the same way (`atomos-cli`'s `testing::timekeeping`).

Rates come from the 1 Hz samples: the machine's time moved over each
host interval. chrony's figures come from its logs, copied out at the end;
the selection comes from the `sources` lines every 15 s of the guest's.

## Raw numbers

How fast the machine's clock runs (machine-seconds per host-second):

| Round | Host | Machine | Whole | 1 s: p25 / p50 / p75 / p95 / max | 60 s: min / max |
| --- | ---: | ---: | ---: | --- | --- |
| 1 `vt` | 2,705 s | 8,101 s | 2.99 | 0.535 / 0.567 / 0.585 / 23.9 / 58.1 | 0.91 / 3.86 |
| 1 `ht` | 2,707 s | 8,207 s | 3.03 | 0.534 / 0.567 / 0.584 / 25.0 / 59.5 | 1.87 / 3.86 |
| 2 `vt` | 1,506 s | 4,253 s | 2.82 | 0.525 / 0.561 / 0.581 / 28.3 / 45.0 | 0.52 / 3.84 |
| 3 `vt` | 1,506 s | 4,267 s | 2.83 | 0.531 / 0.566 / 0.586 / 27.6 / 45.0 | 0.85 / 3.90 |

At work, the machine runs at about 0.56 of the host's pace: its instructions,
one nanosecond each (`shift=auto` settles at 0). Idle, it leaps to its next
timer. As the idle stretches pass in moments, by the host's clock it is at
work most of the time: 1,334 of 1,506 seconds of round 3 ran slower than the
host's.

How long QEMU takes to state it (`x-query-jit`, ms of the host's):

| Round | First minute, median | Last minute, median | p95 | max |
| --- | ---: | ---: | ---: | ---: |
| 1 `vt` | 15.6 | 43.0 | 50.7 | 85.4 |
| 2 `vt` | 15.8 | 47.7 | 55.9 | 88.7 |
| 3 `vt` | 22.3 | 46.4 | 57.4 | 138.7 |

chrony on the machine:

| Round | Servers | Samples, \|offset\| p50 / p95 | Delay p50 / max | A source selected | All four falsetickers | `waitsync` failed | Left to correct, max |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 `vt` | machine's, one address | 40 / 67 ms | 83 / 135 ms | throughout | -- | 1 of 537 (before its first sample) | 0.028 s |
| 1 `ht` | host's, one address | 2,617 / 5,166 s | 0 / 0 ms | until it stopped updating | -- | 1 of 544 | 0 (chrony stopped) |
| 2 `vt` | machine's, midpoint | 35 / 67 ms | 75 / 140 ms | 228 of 257 looks | 20 looks | 23 of 280 | 0.206 s |
| 2 `ht` | host's | 1,282 / 2,591 s | 0 / 0 ms | never (`~`, too variable) | -- | 47 of 280 | 63.7 s |
| 3 `vt` | machine's, after the answer | 34 / 66 ms | 74 / 142 ms | 279 of 280 (the first before any sample) | none | 1 of 280 (the first) | 0.057 s |

In round 3, chrony took two of the four sources for falsetickers in 8 of
280 looks, about two minutes of the machine's, and selected one of the
other two throughout. At the end every source was within 2.1 ms. It
rejected 169 of 266 samples by its delay-deviation test (test C): the
delays vary from under a millisecond to 142 ms of the machine's.

In round 1, `ht` passed `waitsync` and still followed nothing: chrony's
skew reached 1,000,000 ppm, above `maxupdateskew`, so it stopped updating,
with nothing left to correct. The question "a second at most left to
correct" holds there by giving up. 0108's router failed it with four
sources that disagreed.

## What the account costs over a long run, and how often to ask it

The review of the block asked what the account costs the router over a
whole long run, and whether the prober could set its clock less often than
once a second with the same fidelity. Two long runs, each with the
harness's every `x-query-jit` timed and the prober's every setting of its
clock compared with what its clock said just before (the difference the
setting corrected), in windows of 50 settings, the largest and the mean of
each. The instruments were a patch of the runs alone, not of the tree. The
prober's clock is set at every time request it serves besides the reset,
so the reset is one of the reasons it is set, not the only one.

| Reset | Build VM | Run | Queries | A second | ms p50 / p95 / max | Main loop held |
| --- | --- | ---: | ---: | ---: | --- | ---: |
| 1 s | atomos-build2 | 4,344 s, passed | 13,276 | 3.31 | 58.8 / 105.1 / 176.7 | 21.9 % |
| 10 s | atomos-build | 4,663 s, passed | 9,539 | 2.15 | 88.3 / 114.6 / 325.0 | 18.6 % |

| Reset | Windows | Corrected, mean of a window: p50 / p90 | Largest | In the claim rounds, mean p50 / largest |
| --- | ---: | --- | ---: | --- |
| 1 s | 265 | 1.98 / 2.53 s | 16.6 s | 1.43 / 12.1 s |
| 10 s | 190 | 2.39 / 2.90 s | 18.3 s | 1.98 / 11.1 s |

A first run at 10 s (atomos-build2, beside the 1 s run) failed
`firewall:answers/lan` in its first round: the scan found tcp/4460 and
tcp/7443 not answering. What made it is the next section's.

- **The account costs more over a long run than in the guest above.** The
  router's QEMU translated more, and a query took 59 ms at the median and
  up to 177 ms at 1 s, and 88 ms and up to 325 ms in the run at 10 s, on
  a busier host. About three queries a second hold QEMU's main loop a
  fifth of the time: the machine's devices and timers wait meanwhile, and
  its processor at its next access to one. How much of the machine's own
  time that costs, these runs do not separate from the host's load.
- **Fewer resets do not give the same fidelity.** At 10 s the prober's
  clock was corrected by 2.39 s on the mean of a window instead of 1.98 s,
  and in the claim rounds, where it judges certificates and signatures, by
  1.98 s instead of 1.43 s, about two fifths more. A third fewer queries
  saved 3.3 points of the main loop. The reset stays at a second.
- **The time requests ask most of the queries.** The router's chrony,
  whose polls come by the router's clock, asks two of every three. Asking
  less often for them would serve a time read earlier, which round 2 above
  shows chrony cannot take.

## The scans' answers

Three long runs failed `firewall:answers/lan`, tcp/4460 and tcp/7443 found
not answering: the run at 10 s above, a run at 1 s after its disturbance
(atomos-build2, 4,637 s), and one in its first round (atomos-build). The
captures of the router's lan card show why: the router answered the open
ports' SYNs with SYN-ACKs, and the prober answered those not with an ACK
but with a bare RST -- the reply to a segment for a socket that no longer
is: nmap had given the probe up before the answer came.

| Scan, the third run | SYNs a second, of the router's clock | SYN-ACKs | Later than 100 ms | Latest |
| --- | ---: | ---: | ---: | ---: |
| uplink, 13 s | 9,000 to 10,900 | 29 | 0 | 3.3 ms |
| lan, 15 s and 64 s | 6,000 to 8,100 | 112 | 47 | 237 ms |

The router answered its uplink within milliseconds at the higher rate; on
its lan, where its XDP ingress program judges every frame in the emulated
processor, up to 237 ms of its clock later -- 0.42 s of the host's at the
0.56 the clock keeps while the machine works -- and nmap counts in the
prober's time, which also holds every pause of the machine's QEMU for
`x-query-jit`, 0.33 s at the most (above). nmap gives a probe up after
100 ms once its first answers came within milliseconds, which the lan's
first answers did.

nmap 7.95 counts by `gettimeofday` alone (`nm -D`), the wall clock the
prober sets to the machine's about three times a second. Holding that
clock steady while nmap ran, so that nmap counted on a clock not set under
it, was tried in nine runs -- two were cut short at 900 s by a bound of
develop's that the long run outlasts, four lost to the build machines'
evictions -- and taken out again:

| Runs | nmap | Time requests left unanswered | Prober's clock behind the world's | Came of it |
| --- | --- | ---: | ---: | --- |
| two, cut short in their first rounds | connecting, as before | 3, 6 | 57 to 147 ms | nothing failed before the cut |
| one | connecting, as before | 29 | | failed `firewall:answers/lan`, as above |
| two | connecting, a second for each answer | 64, 64 | up to 18.5 s | both failed `time:synchronised` and the writer's claims |
| two whole | its own SYNs, a second for each answer | 48, 32 | up to 22.4 s, 6.6 s | one passed (4,168 s); one failed `time:synchronised` and the writer's claims |

A probe by connecting holds a socket until it is answered or given up, and
nmap watches at most 1,014 -- `FD_SETSIZE` less ten: given a second for
each answer, it scanned at 1,014 to 1,017 ports a second, and the lan's
scan took 182 s of the router's clock, the prober's clock held throughout.
A time request that came meanwhile could not be answered with the
machine's time and was left unanswered; the last run's router started its
chrony during the first round's scan, and its first eight requests, each
spending one of its NTS cookies and the last carrying 664 bytes of
placeholders for new ones, went unanswered, and it set no clock in the
round. On the virtual clock nmap now sends its TCP probes as SYNs it hears
itself, which hold no socket, and waits at least two seconds for each
answer, with the prober's clock set as always (decision 0132, item 6):
the held clock fell 8.8 s behind over 34 s of the router's clock, about
25 s of the host's, so that the prober's clock runs some 1.4 times the
host's pace through the scans, and the 0.75 s an answer took at the most
is about a second of it.

## The floods' leases

Both DHCP floods took no lease in any round of the long run on the virtual
clock. The review of the block asked why. The evidence is from run 6
(atomos-build2): the router's LAN capture, which QEMU's `filter-dump` takes
before the guest and so before the XDP program, and Kea's log on the
router's console.

| Where | What |
| --- | --- |
| Prober | 55, 8, 114 and 23 offers counted in the four floods, 0 leases; a request sent for each offer |
| Capture, from the router | 200 broadcast replies carrying the floods' transaction ids |
| Capture, to the router | a request for each, 1.6 to 2.6 ms of the router's after the discovery it answers (two looked at) |
| Kea, received | 201 discoveries of the floods' transactions, no request |

One request in Kea's log carries the floods' mark, `0xa7`, in its top
byte (`0xa7a9ad70`). It came from `02:00:00:00:4e:05`, a client of another
claim whose random transaction id happened to begin so.

So the requests reach the router's card and never reach Kea. Between the
two stands the XDP program, and it is inferred to drop them: nothing in
the run reads its drop counters (the `dropped` map), so the capture before
it and Kea's log after it are the evidence, and the breaker below confirms
the reading. A flood's request is a newcomer's, held to the same budget as
the discovery it follows. `dhcp_flood` sends each from the made-up
hardware address its discovery came from, so both spend the newcomers'
budget on the port: 4 a second after a burst of 16.
`dhcp_flood_spoofed_source` sends every frame from one borrowed address,
so both spend that source's budget: 30 a minute after a burst of 4. Each
discovery let through spends what the budget has refilled, and the request
for its offer arrives milliseconds later, into a budget that the flood
keeps empty. The budget works as the claim says: a flood's lease takes two
of its frames through it, and the second loses the race to the flood's own
next discovery.

The real clock shows the same. Of the real-clock rounds whose prober logs
atomos-build kept, `dhcp_flood` took no lease in 37 of 54
and one to five in the other 17, and `dhcp_flood_spoofed_source` none in
53 of 54 and one in the last. The reviewer's "about 30" is the unit test's
fixture (`starvation.rs`), not a run. The virtual clock takes none at all:
the router works at about half the host's pace there, so more of the
flood's discoveries fall into each of its seconds, and a request finds the
budget refilled less often.

The leases' bound therefore never judges while the budget holds, on either
clock. The offers' bound does, and so do the two clients beside the flood.
That this is a claim and no formality the breaker showed on the virtual
clock (atomos-build5, the behind fixture's router as the long run boots it,
every disturbance and every other claim's breaker left out). With the
network's DHCP limit lifted:

| Claim | Broken | Mended |
| --- | --- | --- |
| `dhcp_flood/lan` | failed: the flood took 113 leases, and a new client found no free address after it | held: 22 offers and 0 leases in the machine's 2,723 ms, at most 31 and 18 |
| `dhcp_flood_spoofed_source/lan` | failed: the client that held a lease was leased nothing during the flood | held: 30 offers and 0 leases in the machine's 73,624 ms, at most 45 and 25 |

Unbudgeted, the flood takes leases on the virtual clock as on the real
one: 113 of them, the pool emptied. The 0 with the budget is the budget's.

## What it means

- **No rate the harness could scale by.** Second by second the machine's
  clock runs between 0.04 and 58 times the host's; even over a minute it
  runs 0.5 to 3.9 times. Only QEMU's own account of each moment gives the
  machine's time.
- **Served per request, the machine's time keeps chrony where the claims
  ask it.** A server that reads the machine's clock between the client's
  send and its receive serves a time inside the client's own interval. Its
  error is at most half the delay, here at most 71 ms, and every server's
  interval contains the truth, so no majority can fail. Round 3 kept a
  selected source and `waitsync` throughout.
- **When the clock is read is part of the design.** The machine idles while
  it waits for an answer, so its clock leaps while QEMU is asked. The delays
  are 50 to 140 ms of the machine's, and offsets lean towards half of that.
  An error of 20 host-ms, as round 2's midpoint was, does not scale with the
  machine's clock. When the machine works at half the host's pace, that
  error is larger than the half delay it must stay within. Then intervals
  miss the truth and the majority fails: round 2's 20 looks with all four
  sources falsetickers. The harness therefore reads the host's clock after
  QEMU's answer, never before it or at the midpoint.
- **QEMU's account costs tens of milliseconds and grows.** It walks every
  translated block, from 15 ms in the first minute to 40 to 50 ms after 25
  minutes, and once 139 ms, holding QEMU's main loop. The harness asks once
  per time request and once a second, never in a loop of its own, and
  twice for each DHCP flood.
- **The router is not this guest.** These rates are a Debian guest that
  idles 100 s of every 120 s. The router of the long run idles more, about
  ten of its seconds to one of the host's ([0108](0108-a-clock-no-world-keeps.md)).
  The long run itself is the test of the design: eight passes in a row on
  the block's code, over four of develop's commits, every claim asked ([decision 0132](../decisions/0132-the-world-keeps-the-machine-s-clock.md)).
