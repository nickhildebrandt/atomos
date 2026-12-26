# 0132 -- The world keeps the machine's clock

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-20, the builder's (the
brief named the direction, Q-533 logs it) · **Amended by:** Q-632 (the
owner, voice, 2026-12-20 ~22:53, and again 2026-12-22 19:59,
D-20261222-1959: no chrony anywhere, the test world included; tests judge
against the standard and a known true time; noted 2026-12-24) · **Measured by:**
[0120](../measurements/0120-the-world-keeps-the-machine-s-clock.md) ·
[the prober](../boot/testd.md#the-worlds-clock), [the long
run](../planning/the-long-run.md) · **Amended by:**
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)

> **Amended 2026-12-23** (disturbancecost, roadmap M3.197): **the scan of
> every port sends SYNs of its own on either clock**, not only on the
> virtual one (item 6). The mechanism item 6 found on the virtual clock --
> a probe by connecting holds one of nmap's 1,014 sockets until it is
> answered or given up, so the scan runs at those sockets over a probe's
> wait -- holds wherever answers come slowly, and the `delay` disturbance
> (M3.175) makes them so on the real clock: a desk's scan took 124 to 140 s
> under the delay against 13 s on a clear link (measurement 0199, its
> amendment). The waits of item 6 stay the virtual clock's alone; one
> port asked alone (`port-open`) is still asked by connecting, one socket.

**Amended 2026-12-22 ([decision 0207](0207-the-time-service.md), roadmap M5.155), in what it says of chrony:** chrony is in no image and no test. The world's time servers are `atomos-time serve`, the program a router serves its networks' clock with, which the test daemon starts in each namespace as a transient service and socket of systemd's, serving a record the daemon writes (synchronised, stratum 1, the true clock's kind as its reference). The prober runs no keeper of its own clock: the daemon holds it to the harness's answer on the virtual clock, as decided here, and to the hypervisor's clock, `/dev/ptp_kvm`, on the real one -- set at every request `serve-time` hands on and every second besides, and marked synchronised -- so the wait for the prober's chrony before the machine boots (`chronyc waitsync`, `chronyc makestep`) is gone with it. The relay and the harness's port stay as decided here ([the daemon](../boot/testd.md#the-worlds-clock)).

> **Amended 2026-12-24** (recordsconform; Q-632, the owner, voice,
> 2026-12-20 ~22:53, owner register N01565; restated 2026-12-22 19:59,
> D-20261222-1959): **no chrony anywhere, the test world included.** What
> items 2 and 3 and the paragraph on the real clock give chronyd -- the
> world's NTS servers, and the prober's own clock, stopped on the virtual
> clock and following its hypervisor on the real one -- the owner took
> away: chrony leaves the prober as it leaves the machine, and the
> coordinator's answer that kept it on the prober as a reference was
> withdrawn the same evening of 12-22. A test judges a machine's time
> against the standard (RFC 5905, RFC 8915) and a known true time -- on
> the virtual clock, the world's clock item 1 keeps -- never against
> another implementation, whose faults it would copy. The test world's
> NTS server becomes atomos's own time service on that true clock (roadmap
> M5.133 and M5.155, block timeserver); until it lands the prober runs
> what is described below. Item 1, the world keeping the machine's clock,
> and items 4 to 6 are untouched by it.

## Context

The long run boots the router on QEMU's virtual clock (`-icount
shift=auto,sleep=off`): its time leaps to its next timer whenever it idles
and runs at its instructions' pace while it works. Measurement 0108 found
eight claims judged by a clock outside the machine -- the prober's, which
keeps the host's -- and failed by the moment they were asked: whether chrony
set the clock (`chronyc waitsync`, a second at most left to correct), whether
it follows its servers (`time:synchronised`, the four servers taken for
falsetickers as the router's clock leapt between two samples), and both DHCP
floods, counted in the prober's seconds while the machine refills its budget
by its own. A clock exchange before the disturbance set the prober's clock
to the machine's once; the prober's own chrony then followed its
hypervisor's clock back.

## Decision

**On the virtual clock the world keeps the machine's clock, read from the
machine's hypervisor at every moment it is needed.**

1. **The machine's time is the host's less how far the machine is behind.**
   QEMU accounts for it: `x-query-jit`'s line `Host - Guest clock` is the
   host's monotonic clock less the virtual one, in milliseconds. The world's
   time is the host's real-time clock less that, read anew at every request:
   the host's time at the machine's start plus the machine's time since. The
   harness asks the machine's own monitor socket (`atomos_qemu::monitor::
   behind`) and answers on a port of the prober's, `de.ts13.atomos.clock`, a
   numbered question `now <n>` with `<n>` and the nanoseconds since the
   epoch (`atomos-cli`'s `testing::timekeeping`, reading and answering it
   by `atomos_qemu::timekeeping`, as an acceptance test that stands the
   prober beside a machine of its own does too). The number tells a late
   answer -- to a question the prober gave up on -- from the one it
   awaits, which it passes over rather than taking a time read seconds
   before. The line is said once for the harness, the prober's daemon and
   its relay (`atomos_test_world::clock`, read by `read_world_clock` under
   the fuzzer). A machine not yet started is the host's, so a prober that
   boots first keeps the host's until it does.
2. **The prober's clock is set to it at every time request it serves.** Its
   world's time servers stay chronyd (`local stratum 1`, serving its own
   clock, with NTS), bound to `127.0.0.123` in each namespace and reached
   through `atomos-testd serve-time`, which listens at the servers'
   addresses: a time request has the prober's clock set to the machine's
   time, then is handed to chronyd and its answer handed back -- one the
   clock could not be set for is left unanswered, as a lost packet, and
   said on the prober's console, never answered with a time no world keeps;
   a key exchange is piped as it is. chronyd's receive and transmit stamps are then
   the machine's time to within the relay's milliseconds. chronyd in local
   mode survives steps of the clock it serves: it serves a normal leap
   status whatever it detected, and its reference time is renewed to a
   second before its clock's whenever that clock ran more than 64 s past it
   or fell behind it (chrony 4.6.1, `reference.c`), so that no answer's
   reference time follows its transmit time.
3. **Its own chrony is stopped**, which would pull its clock back to its
   hypervisor's, and it sets its clock every second besides, so that what
   else it judges by its clock -- a certificate's dates, a signature's time
   -- is behind the machine's by at most what the machine's clock runs in a
   second of the host's: under a second where it works, up to a minute where
   it idles (0120). Over a long run its settings corrected it by 2 s on the
   mean and 16.6 s at most (0120). A certificate valid for days, or a signed
   message's window of minutes (TSIG's fudge is 300 s), is judged the same
   by either.
4. **A flood is counted in the machine's milliseconds**: the prober asks the
   world's clock before and after a flood and its counting, and the budget's
   bound is the burst plus the rate over that span. The flood itself is
   sent, and its answers listened for, over the same twelve seconds of the
   prober's own on either clock.
5. **The clock exchange is removed** (`clock` on the testd line, `TESTD
   clock`, the disturbance's read of the machine's console): the world keeps
   the machine's clock from before it boots.
6. **nmap waits at least two seconds for each answer of an emulated
   machine, and sends its TCP probes as SYNs of its own** (`probe::ports::
   nmap_scanning`). It gives a probe up after 100 ms once its first answers
   came quickly, and the router on the virtual clock answered its lan up to
   237 ms of its own clock after a probe -- 0.42 s of the host's at the pace
   it keeps while it works -- with its QEMU stopped for `x-query-jit` up to
   0.33 s besides: long runs failed `firewall:answers/lan` so, an open
   port's SYN-ACK arriving after nmap had closed its socket (0120). nmap
   7.95 counts by `gettimeofday` alone (its binary links no
   `clock_gettime`), the wall clock the prober sets to the machine's, which
   ran ahead of the host's during the scans, some 1.4 times its pace: the
   0.75 s an answer took at the most is about a second of it, and two
   seconds leave as much again. A probe by connecting holds a socket until it is answered or given
   up, and nmap watches at most 1,014 (`FD_SETSIZE` less ten), so that at a
   second each the scan ran at a thousand ports a second; a SYN nmap sends
   and hears itself holds none, and the scan keeps its rate. The real
   clock's scan is as measurement 0060 tuned it, by SYNs since 2026-12-23
   (the amendment above).

On the real clock nothing of this runs. The prober's QEMU is given no port,
and the port's absence is what the daemon reads: it keeps no clock and
answers no socket, no relay is started, and chronyd is written and started
exactly as before -- listening at the servers' addresses itself, with no
`bindaddress`. The prober's own chrony follows its hypervisor's clock, as
the machine's does. A flood's span is read off the prober's monotonic
clock (`std::time::Instant`), which on the real clock runs at the machine's
pace: the span differs from the one the machine's budget was refilled over
only by the two clocks' rates, parts per million.

## Alternatives

- **An NTS server of testd's own, stamping the machine's time.** It would
  need a second TLS server stack -- CONTRIBUTING §4's one cryptography crate,
  and `ci/cryptography-dependents.tsv` only shrinks -- and chrony's GnuTLS in
  Debian 13 offers no hybrid key exchange, which the project's TLS server
  policy requires. chronyd keeps serving NTS.
- **The pcap timestamps of `filter-dump`** carry the virtual clock too, but
  only for frames, after the fact.
- **Slowing the machine's clock (`shift=N`)** keeps the leaps; only the
  account of them is exact.
- **Holding the prober's clock steady while nmap runs**, so that nmap
  counts on a clock that is not set under it. A time request that comes
  meanwhile cannot be answered with the machine's time, and was left
  unanswered: where the scan ran long -- by connecting, at a thousand ports
  a second -- or where the router's chrony started during it, its first
  requests, each spending one of its eight NTS cookies, went unanswered,
  and it set no clock: of five long runs of the held clock that ran whole
  or failed, three failed `time:synchronised` and the writer's claims
  (0120). Without the hold, nmap is given time enough on the clock as it
  is set (item 6).
- **Scanning an emulated machine at a lower rate** instead of waiting
  longer for its answers: it answered its uplink within milliseconds at
  10,000 probes a second of its clock and its lan up to 237 ms late at
  6,000 to 8,000, so what delays an answer is the work each frame takes on
  the lan and QEMU's pauses, not the rate alone; a lower rate lengthens
  every scan and bounds neither.
- **Leaving the claims to the real clock** is Q-266's "nothing left out"
  broken.

## Consequences

- QEMU walks every block it translated to answer `x-query-jit`, holding its
  main loop meanwhile: 15 to 139 ms in a Debian guest, and over a long run
  a median of 59 ms, at most 177 ms, about three times a second, a fifth of
  the main loop (0120). The harness asks once for each time request the
  router's chrony sends, once a second for the reset, and twice for each
  DHCP flood -- never in a loop of its own. A reset every 10 s instead saved a third of the
  queries but corrected the prober's clock by about two fifths more in the
  claim rounds (0120), so the second stays. The command is QEMU's unstable `x-`
  interface: a QEMU that drops or rewords it is answered on the port with
  why there is no time, every time request is left unanswered and said so
  on the prober's console, and the clock's claims fail -- loudly, not
  silently. A port the harness stopped answering has why written beside its
  socket (`prober.clock.log`) in the run's directory.
- The desk beside the router is on the virtual clock of its own QEMU, and
  the world keeps the router's: the desk is not asked (it is beside), and a
  desk that is would need a world of its own.
- Reversal costs the relay, the port and the flood's span; the decision
  holds only for machines on the virtual clock.
