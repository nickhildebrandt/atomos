# 0477 -- A start that hangs, and the start limit that ends it

**Date:** 2026-12-28
**Question:** The desktop's session is a notify unit started again
whatever ended it (`Restart=always`, `RestartMode=direct`). A compositor
that never says it serves was ended after systemd's 90 s and started
again, 17 times in a row in laptopround7's QEMU run, before a black
screen: systemd's default start limit, five starts in ten seconds, never
counts starts 90 s apart, so the session never failed and its
`OnFailure=` never put the consoles on the screen. How long does a real
start of the session take, and of the other services of the desktop that
say they are up -- the slowest machine we have figures for, the first
start of a boot among them? Which start timeout and which start limit
end a hang within a few minutes and still let a slow start come?
**Answer:** **Thirty seconds a try, five tries, each killed at its
timeout, the session stopped within fifteen seconds, and a window of
385 s.**
Of 1,933 starts of the session's unit on loaded build machines, the
processor drawing, the slowest took 2.32 s from systemd's start to the
compositor's word that it serves (1.41 s at the 99th percentile; the
first start of a boot alike, 1.49 s at the 99th percentile of 937 and the
same 2.32 s at most); the test laptop draws its first frame 0.19 to
0.42 s after the unit's start (measurement 0237). Thirty seconds is
thirteen times the slowest start and three times the longest wait the
compositor's start holds, ten seconds for a card while the machine
boots. A start ended at its timeout is started again 0.22 to 0.39 s
later (70 timeouts), so five tries of a hang that a kill ends fill
5 x 30.4 s, and the sixth start is refused about 152 s after the first.
A try whose processes the kernel holds past the kill -- one waiting
uninterruptibly in a driver -- lasts up to three stop timeouts longer;
the compositor's own stop is bounded at 10.2 s (its content concealed
within 3.2 s, its graphical session asked to end within 2 s, its apps
waited for 5 s; 423 stops took 1.71 s at most), so its stop timeout is
15 s, and a window of 5 x (30 + 3 x 15 + 2) = 385 s holds five such
tries too: the consoles come within six and a half minutes of the
start that opens the window. Where a start a little before -- a crash,
a restart by hand -- opened it, the hang is given up within two windows
and a try: 2 x 385 + 30 + 3 x 15 + 2 = 847 s, about fourteen minutes,
where the kernel holds each try. Replayed
over every start of the same runs, that limit -- any from 235 s to
610 s alike -- refuses none but in a run whose compositor
failed at every start, in two whose stand-in never served -- which it is
there to end -- and in a test that started the session 36 times in
340 s on purpose.

---

## Input and hardware

- **The runs.** Every serial console kept under `~/tcc/offload-logs` in
  plain text that holds systemd's `Starting atomos-desktop.service`: 1,172
  files, written between 2026-12-23 23:25 and 2026-12-28 00:16, of QEMU
  test runs on the Azure build VMs (64 vCPUs each, several gates at
  once) -- the effect stage's, QA's gates' and the lanes' `vm-qemu.sh`
  runs, desktop machines drawing on the processor (QEMU's standard VGA or
  bochs-drm, no render node). Of 1,986 starts there, 1,933 came up and 53
  timed out (two runs: a stand-in in the compositor's place that never
  said it served). Compressed logs were not read, but for laptopround7's
  `r8-qemu-desktop-serial.log.gz`, read by hand for the loop and its
  timeouts.
- **What a start is.** From systemd's `Starting <unit>` to its `Started
  <unit>` (or `<unit>: start operation timed out`), both systemd's own
  lines with the kernel's time: for a notify unit, the span systemd waits,
  the PAM session and everything before the compositor's `READY=1` within
  it.
- **The test laptop's figure** is measurement 0237's: from the unit's
  start to the first page flip, 14 rounds, an HP EliteBook 650 G10.

## Method

The spans, by unit, from each log (`unitstarts.sh atomos-desktop.service
FILES...`, as for the other units):

```sh
#!/bin/bash
# unitstarts.sh UNIT FILES...: the span from systemd's "Starting UNIT" to
# its "Started UNIT" or "UNIT: start operation timed out", per log.
u=$1; shift
for f in "$@"; do
  case "$f" in *.gz) r="zcat";; *) r="cat";; esac
  $r "$f" 2>/dev/null | grep -a "systemd\[1\]: \(Starting $u\|Started $u\|.*$u: start operation timed out\)" \
   | sed -n 's/^.*\[ *\([0-9][0-9]*\.[0-9]*\)\] systemd\[1\]: \(.*\)$/\1 \2/p' \
   | awk -v f="$f" '{t=$1; if ($2=="Starting") s=t; else if (s!="") { printf "%.3f %s %s\n", t-s, ($0 ~ /timed out/ ? "TIMEOUT" : "ok"), f; s="" } }'
done
```

The time from a timeout to the next start is read the same way, from
`start operation timed out` to the next `Starting atomos-desktop.service`;
a stop's span from `Stopping <unit>` to `Stopped <unit>` (or `<unit>:
State 'stop-sigterm' timed out`), with `stops.sh`, the same script for
those lines.

A start limit is replayed over a log's starts as systemd counts them
(`src/basic/ratelimit.c`, `ratelimit_below`, systemd 257: a window that
begins at the first start past the last window; a start refused once
more than the burst came in it; the kernel's time going back is a new
boot):

```sh
#!/bin/bash
# ratesim.sh W B FILES...: each log whose starts the limit of B starts in
# W seconds would have refused, with how many.
W=$1; B=$2; shift 2
for f in "$@"; do
  case "$f" in *.gz) r="zcat";; *) r="cat";; esac
  $r "$f" 2>/dev/null | grep -a 'systemd\[1\]: Starting atomos-desktop.service' \
   | sed -n 's/^.*\[ *\([0-9][0-9]*\.[0-9]*\)\] systemd.*$/\1/p' \
   | awk -v W="$W" -v B="$B" -v f="$f" 'BEGIN{begin=-1; last=-1; refused=0}
      { t=$1+0; if (t < last) { begin=-1 } last=t;
        if (begin < 0 || t > begin + W) { begin=t; n=0 }
        if (n < B) n++; else refused++ }
      END { if (refused) print refused, f }'
done
```

The replay sees only starts that happened: a run whose own start limit
refused a start is read up to that start, and a shorter timeout would
have brought a hang's starts closer together than they were.

## Raw numbers

The starts that came up, in seconds:

| Unit | Starts | Median | 99th percentile | Longest |
| --- | --- | --- | --- | --- |
| `atomos-desktop.service`, every start | 1,933 | 0.480 | 1.412 | 2.321 |
| `atomos-desktop.service`, a boot's first | 937 | 0.653 | 1.492 | 2.321 |
| `atomos-session-manager.service` | 829 | 0.116 | 0.358 | 0.447 |
| `atomos-power.service` | 462 | 0.188 | 0.557 | 1.276 |
| `atomos-ssh-host-key-agent.service` | 724 | 0.436 | 1.350 | 1.894 |

The scan service started in none of the runs: its socket starts it, and
no test asked it. One start of the power service hung 88.9 s, in a run
whose machine a fork bomb had starved for minutes (its watchdog had
ended the service 11 s earlier); its next start came up in 0.07 s.

From a timeout to the next start of the session: 70 timeouts, 0.220 s
at least, 0.319 s at the median, 0.385 s at most -- systemd's 100 ms
before the restart and the drawing unit's run among it.

The stops, in seconds, none of them timed out:

| Unit | Stops | Median | 99th percentile | Longest |
| --- | --- | --- | --- | --- |
| `atomos-desktop.service` | 423 | 0.469 | 1.086 | 1.714 |
| `atomos-session-manager.service` | 50 | | | 0.073 |
| `atomos-power.service` | 38 | | | 0.099 |

The scan service handles no `SIGTERM` (`atomos-scand` sets no handler),
which ends it at once (signal(7)).

What systemd waits for processes that outlive their kill, read in two
runs of 2026-12-26 (the lane foldtraink's, a fork bomb's units, whose
processes the kernel held): `State 'stop-sigterm' timed out. Killing.`,
then `Processes still around after SIGKILL. Ignoring.`, then `State
'final-sigterm' timed out. Killing.`, then `Processes still around after
final SIGKILL. Entering failed mode.` -- each a stop timeout after the
one before. A start ended by `TimeoutStartFailureMode=kill` enters the
same chain at the kill: three stop timeouts at most before the unit is
dead and started again.

The limits replayed over the 1,172 logs:

| Window | Burst | Logs with a start refused |
| --- | --- | --- |
| 10 s | 5 | 0 (systemd's own: the loops ran on) |
| 80 s | 4 | 2 |
| 85 s | 5 | 1 |
| 100 s | 5 | 1 |
| 105 s | 3 | 5 |
| 110 s | 5 | 2 |
| 125 s | 5 | 2 |
| 160 s | 5 | 2 |
| 175 s | 5 | 2 |
| 185 s | 5 | 2 |
| 220 s | 5 | 2 |
| 235 s | 5 | 4 |
| **385 s** | **5** | **4** (read as 235 s and 610 s refuse the same four) |
| 610 s | 5 | 4 |

At 160 s to 220 s and 5 the two are a run of 2026-12-24 whose compositor ended
with status 1 about ten seconds into every start (no card: `/dev/dri/card0`
had no device), 14 starts in a row
before the run was stopped (`desktop_session::a_desktop_session_s_timer_
wakes_the_suspended_machine_at_its_end`, the lane shellinimage), and the
lane stopwords' test `a_desktop_machine_s_services_keep_their_last_words_
under_their_unit` of 2026-12-27, which stopped and started the session 36
times in 340 s (not on develop). Every limit of a window long enough to
end a hang refuses that test's series; it lifts the limit before it with
`systemctl reset-failed`, or its series is ended at the sixth start. At
235 s to 610 s the two more are runs of 2026-12-26 (the lane
foldtrainc's effect stage and QA's gate 9) whose session's compositor was
killed three times and then replaced by a stand-in that never served,
started again 90 s apart: the hang the limit is there to end.

## Conclusions

- **A try of 30 s.** Thirteen times the slowest start measured, the
  first of a boot among them, and three times the longest wait the
  compositor's own start holds (a card awaited ten seconds while the
  machine boots, `atomos_compositor::drawing::AWAITED`). A machine
  starved for longer -- the fork bomb's 89 s -- ends a try; it is tried
  again, five times, before it is given up.
- **Five tries in a window of 385 s** (235 s for the other services). `count x (each + 3 x stop + 2 s)`:
  the 2 s after each try are five times the longest 0.39 s measured, and
  three stop timeouts are what systemd waits for processes that outlive
  a try's kill, so a window that begins with a hung start is full before
  it ends, however long the kernel holds each try. Whatever starts came
  before -- a logout, a restart by hand -- a hang is given up within two
  windows and a try (the property tests of `atomos-program-manifest`'s
  `tests/tries.rs`, against systemd's `ratelimit_below`).
- **The session stopped within fifteen seconds** (`TimeoutStopSec=15s`):
  its compositor's own stop is bounded at 10.2 s -- concealing 3.2 s
  (`STOP_BOUND_US`), asking its graphical session to end 2 x 1 s
  (`ASKING`), its apps waited for 5 s (`ENDING`) -- and 423 stops took
  1.71 s at most; the other services within five, fifty times their
  slowest stop. With systemd's 90 s the window would be 1,510 s -- a hang
  ended after 25 minutes, and six starts in 25 minutes given up.
- **Each try killed at its timeout** (`TimeoutStartFailureMode=kill`). A
  compositor that hangs before its loop answers no `SIGTERM` -- it blocks
  the signal before its screen's driver starts its threads -- and asked
  would hold each try a stop timeout longer.
- **What it costs.** The session now fails for good at a sixth start
  within 385 s, where systemd's own limit asked for six within 10 s: a
  compositor that crashes more often than about every 77 s, five times
  running, ends at the consoles rather than being started again without
  end; and a stop of the session that takes longer than 15 s is cut
  short by `SIGKILL`. The replay found no such series in any run but the one
  whose compositor failed at every start.
- The same tries hold the desktop's other services that say they are up
  and are started again within the limit: the session manager, the power
  service and the scan service, each of whose starts measured took
  1.28 s at most, each stopped within five seconds, a window of 235 s. A scan
  service ended after its minute unasked is started again a minute apart
  at least: five such starts never fill the window.

- **Seen on a machine.** The QEMU check of the hang
  (`desktop_start::a_session_that_never_serves_is_given_up_to_the_consoles`
  as it was named then -- since its failure gives the screen to the login
  screen, `a_session_that_never_serves_is_given_up_to_the_login_screen` --,
  2026-12-28, a build VM): five starts, each killed 30.2 s after it began
  and started again 0.29 to 0.30 s later, the sixth refused 152.5 s after
  the first ("Start request repeated too quickly."), the consoles' unit
  finished 0.12 s after. With `RestartMode=direct` the unit's result stays
  the first failure's, `timeout`, not `start-limit-hit`.

## Caveats

- The runs are QEMU's, drawing on the processor on loaded machines: the
  slowest figures we have. The laptop's own starts are an order of
  magnitude faster (0237); a slower real machine than either is not
  measured.
- The spans end at systemd's `Started`, which the compositor's
  `READY=1` causes; its first frame comes after, outside the timeout.
- Compressed logs were not read; they are older runs of the same tests.
- No try was seen whose processes the kernel held past its kill: the
  three stop timeouts are systemd's chain as its journal says it for
  other units, not a hung compositor's measured.
- The scan service's stops and starts are not measured: no run started
  it.
