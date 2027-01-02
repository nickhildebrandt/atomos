# 0199 -- The switch holds a degraded link

**Date:** 2026-12-22
**Question:** Does the test world's switch hold the `delay` and `loss`
disturbances' profiles (M3.175) over a run of frames through its real
sockets and threads -- the delay within ITU-T Y.1541 class 0's bounds, a
mean of 100 ms and a variation of 50 ms at the most, every frame in the
order it came; the loss at 3GPP TS 23.203 QCI 1's 10^-2 within the
binomial bound -- and what does the switch itself add?
**Answer:** Yes, once the delay is a course in time. With a draw for each
frame, kept in order, a stream of a frame every half a millisecond was
held **101 to 132 ms, 120 on average**: each frame waited behind the
longest draw of those just before it, far above class 0's mean. With the
delay drawn afresh every 50 ms and followed in a straight line from one
draw to the next, two runs on two build machines held their 60,000 frames
**75.1 to 127.3 ms and 75.1 to 126.1 ms, 101.3 and 99.9 ms on average**,
every frame in its order; the 99.9th percentile was 124.6 and 124.3 ms,
the last 2.3 ms past 125 the host's scheduling of the line out, which a
clear link shows too. The loss lost **606 and 603 of 60,000 frames,
1.01 and 1.005 %**, within a quarter of a standard deviation of 600. A
clear link passed every frame in 0.038 ms at the median.

---

## Input and hardware

- **Hardware:** Azure build VMs of one size, Standard_D64ads_v7: 64
  vCPUs, Linux 6.12 (Debian 13 cloud kernel): `atomos-build3` (load per
  core 0.15, warm) and `atomos-build12` (its build warm from the first
  run).
- **Toolchain:** rustc 1.100.1, the test profile (unoptimised, as the
  command's tests run), [run as a QEMU test
  is](README.md#running-a-records-commands).
- **Method** (`crates/atomos-cli/src/testing/switch.rs`,
  `the_switch_holds_each_profile_over_a_run_of_frames`, an ignored test:
  `cargo test -p atomos-cli --bin atomos -- --ignored --nocapture
  the_switch_holds_each_profile`):
  - A switch of two cards' ports, in the test's process, its sockets and
    threads as `atomos test` starts them.
  - One card sends 60,000 broadcast frames, each numbered, one every half
    a millisecond by the clock (30 s); a thread of the test receives on the
    other card and stamps each arrival.
  - Three runs: the link clear, delayed by `Impairment::DELAY`, lossy by
    `Impairment::LOSS`. Each frame's time is its arrival less its send.
  - The switch's own count (`Conditions::clear`) of the frames it was
    handed and lost is read beside what arrived.

## Results

Milliseconds from a frame's send to its arrival.

| Run | Machine | Arrived | Least | Median | Mean | 99 % | 99.9 % | Most | In order |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Clear | build3 | 60,000 | 0.017 | 0.038 | 0.056 | 0.417 | 1.463 | 3.469 | yes |
| Clear | build12 | 60,000 | 0.017 | 0.038 | 0.053 | 0.280 | 1.508 | 5.405 | yes |
| Delay, a draw for each frame | build12 | 60,000 | 101.466 | 119.844 | 119.530 | -- | 128.243 | 131.957 | yes |
| Delay, the course | build3 | 60,000 | 75.139 | 101.513 | 101.302 | 123.340 | 124.648 | 127.327 | yes |
| Delay, the course | build12 | 60,000 | 75.146 | 100.068 | 99.906 | 122.560 | 124.336 | 126.063 | yes |
| Loss | build3 | 59,394 (606 lost) | 0.018 | 0.032 | 0.051 | 0.248 | 3.178 | 6.807 | yes |
| Loss | build12 | 59,397 (603 lost) | 0.015 | 0.022 | 0.039 | 0.154 | 3.656 | 6.127 | yes |

The first delay run was of 20,000 frames.

## Reading

- **A draw for each frame, kept in order, is not the profile.** With
  frames half a millisecond apart and a spread of 50 ms, about a hundred
  frames are within one spread of each other; each leaves no sooner than
  the one before it, so it is held until the latest of their draws -- the
  maximum of a hundred uniform draws, near 125 ms. The least was 101 ms
  and the mean 119.5 ms, against class 0's mean of 100 ms at the most.
  `tc netem` meets the same choice: with jitter it reorders, unless a
  queue in front of it keeps order, and then it bunches the same way.
- **The course keeps both.** A delay that changes by at most the spread
  in one spread of time never falls faster than time passes, so a frame
  that came later is never due before one that came earlier, and no
  frame waits behind another. Its value at any moment lies between two
  uniform draws of 75 to 125 ms, so its mean is 100 ms and its variation
  50 ms at the most: class 0's IPTD and IPDV at their bounds. A real
  link's queue changes its delay over time much so, rather than frame by
  frame.
- **The mean of one run** is the mean of a course of some 600 draws
  of 30 s: 101.3 and 99.9 ms are within 1.6 and 0.1 standard deviations
  of 100 ms (14.4 ms over the square root of half the draws).
- **What the switch adds** is the host's: a clear link passes a frame in
  38 microseconds at the median and 1.5 ms at the 99.9th percentile; the
  delay's last 0.1 % reaches 1.3 to 2.3 ms past 125 ms, the line out's
  thread woken by the clock a little late on a shared machine. The ignored
  test holds the 99.9th percentile to 125 ms and 5 ms.
- **The loss** is a Bernoulli draw for each frame: 606 and 603 lost of
  60,000 against an expectation of 600 and a standard deviation of 24.4.
  The frames that arrived came in their order; a lost frame is no
  reordering.

On real traffic the switch held the same: the QEMU acceptance (a router
and its desk tested together, `atomos_test_boots_a_project_s_machines_beside_each_other`,
on a build VM, 2026-12-22) counted, over every claim of both machines asked
through each profile, what the links did:

| Machine | Delay | Loss |
| --- | --- | --- |
| router | 331,907 frames held 75 to 124 ms, 99 ms on average | 3,373 of 331,819 frames lost, 1.01 % |
| desk | 262,231 frames held 75 to 124 ms, 99 ms on average | 1,317 of 131,151 frames lost, 1.00 % |

Every claim held meanwhile and again on both; the one test of the
project's whose bound (100 ms) the delay rules out was said apart, not
failed.

## Consequences

- The delay is the course (`testing/impairment.rs`, `Line::held`); the
  property test holds it to the bounds and to its order over generated
  streams, dense and idle, and its mean within the normal bound; the
  first run's model is gone.
- docs/cli.md, "A degraded link", says the profiles, their sources, the
  course, and these figures.

## Amendment of 2026-12-23: what the rounds cost (roadmap M3.197)

**Question:** QA's bisection found the rounds of M3.175 adding 81 % to the
two project tests (1,021.4 s before, 1,847.1 s after, on `atomos-build11`),
and every person's own `atomos test` pays the same. Where does the time go,
and what of it buys nothing?

**Method:** both acceptance tests,
`atomos_test_boots_a_project_s_machines_beside_each_other` and
`a_class_is_tested_as_two_devices_that_keep_out_of_each_other_s_way`, each
run as a QEMU test, with a temporary time line in the run: every line a daemon
said and every line told to it, stamped from the run's start (removed after).

**Where it went** (the time line on `atomos-build8`, 2026-12-23):

| Round | Desk, project | Router |
| --- | ---: | ---: |
| The image's daemon's round, clear | 8 s | 21 to 31 s |
| The prober's round, clear | 13 s | 58 to 60 s |
| The prober's round, delayed | **124 s** | 90 s |
| The prober's round, lossy | 13 s | 59 s |

Each of the two disturbances was four rounds: the image's and the prober's
while degraded, the image's and the prober's again once clear. Two things
cost: (1) the image's daemon was asked four times what it reads of the
machine itself -- files, units, settings -- which no frame crosses a link
for; (2) under the delay the prober's scan of every TCP port, nmap by
connecting, ran at its sockets over a probe's wait: nmap watches at most
1,014 sockets, and with every dropped port's probe waited for as long as
the slowest answers took, a desk's 65,535 ports took 124 to 140 s against
13 s on a clear link -- the mechanism decision 0132 (item 6) had found on
the virtual clock.

**What changed:** both machines are asked beside each other in a degraded
link's rounds, as in the first round: the image is told to answer its round,
and while its daemon reads the machine the prober asks its round and the
operator's tests it asks; the round lasts the longer of the two. The scan
sends SYNs of its own on either clock (decision 0132, amended). The
acceptance tests other than the project's leave `delay` and `loss` out, each
saying why.

Every claim of both machines is still asked meanwhile and again. A first
version asked the prober's claims alone -- those the image's daemon leaves to
it, `elsewhere` -- and let the daemon's keep their verdict; its review found
claims the daemon answers by sending frames itself (`dns:reaches/`, a `dig`
to the upstream resolver; `networks:named/`, a lookup at another machine's
resolver; a link's ping through its tunnel; a project's test asked by one
machine of another), so who answers a claim does not say whether it crosses
a link, and the claims file carries nothing that does. Beside each other the
daemon's round costs no time while the prober's is the longer, which it was
on every machine measured.

**After** (`atomos-build3`, the same VM as the first run before; the
first version, the image's daemon not asked -- the time beside each other is
the prober's round, as long or longer):

| Step | Before | After |
| --- | ---: | ---: |
| Router, `delay` | 208 s | 122 s |
| Router, `loss` | 173 s | 115 s |
| Desk of the project, `delay` | 180 s | 19.8 s |
| Desk of the project, `loss` | 54 s | 19.0 s |
| Desk of the class, `delay` and `loss` | 206 s | left out |
| Both tests | 2,189 s | 1,343 s |

Every claim asked held meanwhile and again on both machines; the router's
quick test was said apart under the delay as before; the links held 331,793
frames 75 to 124 ms (100 ms on average) and lost 3,397 of 331,788 (1.02 %) on
the router's segment.

**Reading:** the desk's rounds now cost a prober's round each, its scan
13 s however the link is degraded. The router's four rounds cost 58 s
each -- its prober's round, delayed or not: what it asks across its network
is what it asks. The project test is some 275 s, a little under two fifths,
slower with the rounds than without, not the fifth the brief asked for;
what the rest buys is four rounds of every claim of the router, two under
each profile, of which the prober's 16 across its network set the time.
Asking delay and loss as one round would halve it, and is left as a
question (M3.197).
