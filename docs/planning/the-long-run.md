# The long run

The plan for Q-266: every image of the example library living at least a
day and a half of its own -- thirty-six hours of machine time, measured by
its own clock -- in a night of the release tier, every period of its own
made short, so that what it does over a year it does dozens of times, and
disturbed between its legs as the world disturbs it.

Decided (Q-266, 2026-10-25): **shortened periods in the test image, on
accelerated virtual time** -- QEMU's `icount`, which runs a machine on a
clock that leaps to its next timer whenever it idles (measurement 0061: an
idle machine's hour in 110 s, 32 to 1). An hour at most, in the nightly
tier; a developer's test, not the operator's. And: look for more speed.
**Widened by the owner on 2026-12-20** (Q-266, roadmap M0.78): at least 36
hours of machine time, nightly in the release tier, for every image of the
example library (D-20261223-0828: by image, never by a kind of machine) --
resources filling up, things breaking and every timed event, each a claim
with a breaker, proving both that it works and that it keeps working; and
the one test pattern of Q-622 and Q-623, the upper layer killed while the
lower keeps serving.

## What lives by a period

Every mechanism in an image that does something because time passed, and
the period it does it by:

| Mechanism | Where | Its period | Short |
| --- | --- | --- | --- |
| The servers' intermediate, issued at every start, renewed thirty days before it ends | `atomos-keyring` watch | a year; checked every day | an hour; checked every minute, renewed five minutes before |
| A server certificate (`issue`), for as long as its intermediate | `atomos-keyring` | as the intermediate | as the intermediate |
| The root's warning, sixty days before it ends | `atomos-keyring` watch | ten years | never reached: claimed apart (`trust:root_lasts`) |
| The journal's retention, by the clock as the time service set it (decision 0295) | `journal`, `atomos-time retain-journal` hourly | `retention.security_evidence` days | hours |
| A lease the machine hands out | `kea` | twelve hours | two minutes |
| A lease the machine takes | NetworkManager, its provider's | the provider's | as it is: the prober's is a minute |
| The address told to the dynamic DNS provider | `atomos-dyndns` | five and ten minutes | as it is: already short |
| chrony's polling | `time` | minutes to an hour | as it is |
| Systemd timers atomos leaves on | the units | daily and more | each as the timer says, in virtual time |

What is shortened is said in one place and written into the test image
alone: the test fitting's one switch for a machine under test on the
virtual clock (`TestFitting::short_periods`, atomos-test-image), which writes the configuration of each
program that keeps a period, by that program's own writer, into the test's
layer. Nothing in an image as built says it: one build, the difference made
by configuration alone ([decision
0318](../decisions/0318-one-build-for-every-image.md)), and each program
says at its start which periods it keeps. **Built for the keyring**:
`/etc/atomos/keyring.yaml` says `periods: short`, and its intermediate ends
an hour after it is issued, renewed five minutes before, looked at every
minute ([`atomos-keyring`](../boot/atomos-keyring.md)). Not a word on the
kernel's command line: a variable systemd hands every unit is a switch no
program says it read.

## What is claimed after

Every claim the image makes, asked as at the first boot -- after its hours
of renewals, rotations and leases -- and these, of the run itself:

- each mechanism ran as often as its short period says, within one: the
  intermediate renewed and handed on, every lease renewed, the journal
  rotated and its old files removed;
- nothing grew past its bound: the journal within `SystemMaxUse`, the
  writable layer and each pool within what they were plus what the run
  wrote on purpose, the memory a service holds within its `MemoryMax`;
- no unit failed, and none restarted but those a renewal restarts.

**Built: the world keeps the machine's clock** ([decision
0132](../decisions/0132-the-world-keeps-the-machine-s-clock.md)). Eight
claims are judged by a clock outside the machine ([measurement
0108](../measurements/0108-a-clock-no-world-keeps.md)), and on the virtual
clock they failed by the moment they were asked, not by the machine. The
machine's time leaps while it idles and lags while it works, tens of seconds
against the host's between two of chrony's polls, of either sign:

- whether chrony set the clock (`chronyc waitsync`): the updater's units,
  and the writer's four, which start only once the clock is set;
- `time:synchronised`: servers that serve one clock look to chrony like
  falsetickers when its own clock leaps between two samples;
- the DHCP floods, whose answers the prober counted against its own seconds
  while the machine refills its budget by its own.

So the world keeps the machine's clock instead of the host's: the harness
reads how far the machine's clock is behind the host's from its hypervisor
and answers the prober the host's time less that, the prober sets its clock
to it before each time request its servers answer, and counts a flood's
answers against the machine's milliseconds it took ([measurement
0120](../measurements/0120-the-world-keeps-the-machine-s-clock.md)). Every
claim is still asked (Q-266): none is left out, no bound widened.

It passed eight times in a row on the block's code (2026-12-20 and 21),
twice over each of develop's 6fa85eb5c (4,172 and 4,334 s), 48891121d
(4,300 and 4,733 s), 688b27f96 (4,209 s both) and d81f3e026 (4,253 and
4,206 s), on four build VMs: every claim held in both rounds, 260 of the
router's and 23 of the prober's, and the relay left no time request
unanswered. The router asked them again after 4.9 to 6.8 hours of its own
(17,658 to 24,655 s, the seven runs read). On the
virtual clock nmap scans the router with SYNs of its own and waits two
seconds for each answer ([decision 0132](../decisions/0132-the-world-keeps-the-machine-s-clock.md),
item 6): the trees before it failed `firewall:answers/lan` in three runs of
eleven, the router's answers on its lan later than nmap waited. How much of
its own time the router lived depended on the host's load: the step's "some
eight hours" was not measured. It is now ([below](#thirty-six-hours-measured-in-legs)).

What the machine's own clock judges is asked. Between two of chrony's starts
that clock ran up to 2.8 hours ahead of the world's, faster than chrony
slews; the intermediate renewed meanwhile began an hour before that clock,
and chrony, restarted to take it, stepped the clock back past that
beginning. The machine then served its time over NTS with a certificate
that, by its own clock and by every client's, was not yet valid. The keyring
issues another wherever its clock says the one there has not begun
([the keyring](../boot/atomos-keyring.md)), at its next look -- a minute
later in the long run.

## How it runs

- On `icount` (TCG), not KVM: booting takes minutes, not seconds
  (0061: 3 min 26 s; 0077: 1 min 48 s). **The prober keeps the real clock**
  (`ATOMOS_TEST_CLOCK=virtual` moves only the machine under test, 0077): on
  the virtual one, every timeout of its own passed in a moment of the real
  one while it idled for an answer, and it found nothing answering on any
  network. Its timeouts keep the real clock; its calendar time is the
  world's, the machine's (decision 0132): a lease the prober hands the
  machine is renewed by the machine's clock, early and often, which is
  harmless; a lease the machine hands the prober runs out by the machine's
  clock long before the prober asks again -- the long run claims what the
  machine does with leases from a client of its own clock, not the
  prober's.
- **Built: the disturbance `time`** ([`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine)),
  on a machine on the virtual clock alone: left to itself for its legs of
  the long run, and asked every claim again
  ([below](#thirty-six-hours-measured-in-legs)). Its clock races ahead of the
  host's, and the world keeps it all along (decision 0132): before, a
  certificate the machine issued by its own clock was not yet valid by the
  prober's, two days behind it ([measurement
  0078](../measurements/0078-the-first-long-run.md)), where on a network the
  world keeps the time its machine serves. The router of the `reached`
  fixture: two days of its own, its intermediate renewed some fifty times,
  every claim held again.
- **What wakes an idle machine costs its age**, as only a leap of the clock
  to its next timer ages it
  ([measurement 0166](../measurements/0166-what-wakes-an-idle-router.md)):
  the router told Unbound its leases' names every ten seconds, eight
  programs started each time; the kernel collected every one of the
  firewall's sets whose elements expire once a second; and KFENCE's timer
  woke the idle processor ten times a second. Now the names are told when
  Kea writes a lease ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md)),
  the sets are collected every tenth of their timeout, and KFENCE samples
  when the processor is awake anyway: on the long run as it is, some eight
  hours of the router's own in the 45 minutes become twenty (26.7 to one);
  with the long run's own wake-ups taken away as well -- the prober's minute
  lease, testd's line left unread -- 47 to one, 35.7 hours. What is left
  then is mostly the emulator's own round for every leap.
- One machine a release, the next of the configuration's pairwise variants,
  as the merge tier boots one a day.
- In the release tier, as a test of ageing of its own (P3, Q-326); its time
  judged as every test's is (Q-269). **Until each image has a VM of its
  own (03-longrun2)**, by the coordinator's ruling of 2026-12-29 on the
  block's review (finding 2), the release tier runs the router's alone
  (`RELEASE_TIER_TESTS`, ci/legacy.sh): fourteen images, each with its
  neighbours and a prober, beside each other on its one VM cannot end
  within its night and starve its other tests, which then give no verdict
  either. The images' (`aged`) are no tier's (`NIGHTS_OF_THEIR_OWN_TESTS`):
  the continuous jobs run each by its name, one a night, on a VM of its
  own, with `ATOMOS_TIER=release`; their reds stand in the open reds with
  measurement 0516's evidence, and roadmap M0.78 stays short of done until
  each has passed a whole night.

## Thirty-six hours, measured, in legs

**Built 2026-12-28** (roadmap M0.78). The span is the machine's own and
measured by its own clock, never the host's: `atomos test` tells the
machine's daemon `live <seconds>`, and the daemon sleeps through that much
of the machine's time and says how much passed by `/proc/uptime`, the
machine's time since it booted (`CLOCK_BOOTTIME`, which no setting of the
clock steps), read at either end (`TESTD lived <seconds> <hundredths>`,
[the daemon](../boot/testd.md)). The host waits for the line as it waits
for every answer of the daemon's, never by a clock of its own.

The thirty-six hours are shared by every disturbance the run does, a leg
before each, the long run's own first -- where all fifteen apply, a leg of
8,640 s, two hours and twenty-four minutes of the machine's own, before each:
the link delayed and lossy, its cables pulled, its provider hung up, its
access points off the air, its first way out gone, DHCP and the resolvers
gone, its disk filled, every service of its own crashed, a member of its
cluster stopped, a start with every other member of its cluster gone, its
reset button and a reboot -- so that every
disturbance meets a machine that has aged,
and the renewals, rotations and timers of each leg run on one that was
disturbed: an intermediate renewed after a reset, a journal rotated after
the disk was full. Each leg is rounded up to whole seconds,
so the legs together are never less than the thirty-six hours.

**Services crashing** is a disturbance of its own, `crash`: every system
service in the base's and the workload's slices -- every unit atomos writes
is placed in one (decision 0152) -- killed one right after another by the
kernel through its control group's `cgroup.kill`, as a crash kills it, so that systemd sees it
end by a signal and starts it again as its `Restart=` says. Every claim
that held is asked again after it, as after every disturbance: a service
that does not come back fails the claims about it. It is the long run's: a
run on the real clock does not crash its services unless a test's step
asks it to (`disturb: crash`), as the acceptance tests on the real clock
each choose the disturbances they are about.

Its first run on a booted machine (2026-12-29,
`stepped::a_step_crashes_every_service_of_the_machine_s_own_and_the_machine_comes_back`,
KVM, the real clock) found a crash the clock did not come back from: the
time service's steerer started once a boot, as whether it had stepped the
clock lived in its process, so `atomos-time`, started again, found its
socket refusing for the rest of the boot, and `time-sync.target`'s waiter
stayed failed. Mended by the coordinator's ruling of that day (decision
0207, amended 2026-12-29): the steerer keeps what it granted in a mark
under `/run` before the grant takes effect, starts again after a failure,
and grants nothing a second time; the waiter starts again too. The crash
spares no unit.

A leg is given a sixth of its span of the host's time
(`disturbing::SLOWEST`): thirty-six hours in six of the host's, which
leaves the run's build, boots and rounds within the eight hours the effect
stage gives a release-tier test that never passed (REQ-CI-401), and the
acceptance test's own bound is those eight hours (`Timeout::LongRun`). A
machine that ages more slowly fails its leg, saying the pace the night
holds: the span is never shortened to fit. The summary says what passed of
the machine's own time over every leg, in how much of the host's, how
many times as fast, and each disturbance the leg before it.

Every image of the example library lives it, each by a test of its own
(`aged`, in atomos-cli's QEMU tests): the example checked out as a person
checks it out and founded as its build is, every machine's networks bound
to sockets of the test's own where its file binds none, and `atomos test`
of the machine on the virtual clock with every disturbance and the
breaking run left out; a registry test holds the table to every machine of
every example. The router of the `behind` fixture lives it too, time alone
in one leg, beside the keyring's claim of its short periods.

## Rule 3.4

The cost is measured, never only stated: one host thread for the machine
on the emulated processor, the prober beside it on KVM as in every test,
and as much of the night as its legs take. On 2026-12-28 and 29 (block
longrun) each of the fourteen images and the `behind` fixture's router ran
it once through `vm-qemu.sh`, each stopped by the round of claims before
its first leg, which `atomos test` disturbs only once it held:

- office's gw01: before the prober's mend (Open) 2,262 s of the host's,
  its round 34 min 10 s, its own clock some 0.64 s to the host's second
  while it boots and answers; after it, 4,492 s, its round 70 min 45 s,
  the prober answering 46 of 46 and 6 of the machine's 497 claims failing;
- laptop-desktop's kq7zvx: 1,412 s, its round 20 min 21 s, 5 of 330 failing;
- studio's router: 2,632 s before the mend and 3,943 s after it, its round
  42 min 57 s, its line to the world never dialled (Open);
- ci's runner: its round 16 min 18 s, 4 of 246 failing;
- lobby's kiosk01: its round 27 min 22 s, 9 of 260 failing;
- studio's files: 6,220 s, 10 of the 289 of its 368 claims answered
  failing before its machine stopped ahead of the summary of its answers
  (Open); its desk: its round 14 min 49 s, 8 of 282 failing; its
  intranet: 2,598 s, stopped so 142 claims in;
- office's files: its round 20 min 16 s, 14 of 312 failing;
- company's gateways, gw-berlin, gw-vienna and gw-zurich: their rounds
  23 to 24 min, 21 or 22 of some 440 failing, their probers asking nothing
  (Open); its files: its round 19 min 33 s, 13 of 312 failing; its
  laptop: 1,064 s, stopped so 221 claims in;
- the `behind` fixture's router: 5,212 s, 14 of 386 failing before its
  machine stopped so too.

These ran with QEMU's `-icount shift=auto`, which kept each machine's
clock beside the host's and left its work a twentieth of each of its
seconds. Since 2026-12-29 every machine on the emulated processor runs
with `shift=0`, each instruction a nanosecond of its own time (measurement
0516): run again so, ci's runner failed 3 of 246 claims (its round 12 min
39 s), lobby's kiosk01 4 of 260 (19 min 42 s), office's gw01 2 by 432 s of
its own, and studio's router dialled its line and failed 9 of 516 inside
and 28 of the prober's -- its round 154 min 54 s of the host's for some
740 s of its own.

No leg was lived, so the pace of a leg is not measured yet: the summary's
`The long run` row of the first run that lives one says it. What is
measured already says the night is not held as the run is now: a round
that asks every claim again after each of fourteen disturbances costs
studio's router some fourteen times two and a half hours of the host's,
whatever its legs cost. The split the figures ask for (Open): every claim
asked at the start and at the end of the 36 hours, and after each
disturbance the claims of what it disturbed -- its family's, and the
layers' and the base's that say the machine still serves -- so that a
night holds fourteen legs and two whole rounds an image, the images beside
each other, a VM each.

## Open

- What the first runs of the example library's images found, each before
  its first leg (2026-12-28):
  - The prober waited 180 s of the host's for a lease of a network the
    machine runs, and a machine on the emulated processor starts its DHCP
    server some 470 s of the host's after it starts (office's gw01: Kea at
    188 s of its second start, the prober done asking at about 120 s of
    it), so it stood without an address and every claim that needs the
    world failed. Mended in the same block: `atomos test` hands the prober
    how many times as long it waits for such a machine (`slower`,
    docs/boot/testd.md), and waits for the prober's round as many times as
    long.
  - The attack round's bounds, measured on KVM, do not hold on the
    emulated processor: `exhaustion:memory_bomb`, `file_descriptors`,
    `log_flood` and `disk_fill` on gw01, `file_descriptors` on kq7zvx
    ("the attacker still advanced after 52 seconds, the most an attacker
    is given"); and `hardening:stops_reach_their_services` (not answered
    within 60 s) and `hardening:modules/needs_met` on gw01. It is wider
    than the attack round: every bound a claim is held to is a span of the
    host's real time -- testd's patience with any one claim (60 s,
    `atomos_test_world::patience::PATIENCE`) and the `timeout` a claim's
    own command is run under (`updates:*`, `layers:*`) -- while the machine
    runs some twenty times slower than on KVM. The `behind` fixture's
    router failed 14 of its 386 claims so, studio's files nine `updates:*`
    claims (`checks_fall_back` ended by its own `timeout 30`, exit 124);
    ci's runner failed
    `exhaustion:file_descriptors` and `disk_fill` as gw01 did, lobby's
    kiosk01 `hardening:stops_reach_their_services` and
    `modules/needs_met`. Until each bound is asked at
    the machine's pace, no image's first round holds on the virtual clock,
    and no leg is lived: the one blocker every image run so far shares.
    Mended for the bounds inside the machine by a fixed `icount` shift
    (measurement 0516): the patience, the claims' `timeout`s and the
    services' own waits now pass at the pace of the machine's work. Left:
    the prober's waits, the host's real time against a machine that
    answers at its own pace -- nmap's `--host-timeout 20s`, NTS's 10 s and
    30 s a claim failed 28 of studio's router's -- to be stretched by the
    `slower` it is handed, as its wait for the machine's arrival is; and
    the attack round's bounds that are a processor's measured speed, the
    attacker's 52 s and the base's 200 ms stall under a memory bomb, which
    an emulated processor does not judge as hardware does.
  - lobby's kiosk01: `atomos-kiosk-console.service`, of the base, was
    started again during each of six `exhaustion:*` attacks (a new
    invocation, ended with `success`), so "the base did not keep serving":
    the compositor, `atomos-kiosk.service` of the workload,
    `WatchdogSec=10s`, missed its watchdog under the attack and was
    started again, and the console's holder, `PartOf=` it, with it -- a
    unit of the base that follows one above it (Q-623), which the claims
    rightly fail; on `shift=0` still in four claims.
  - studio's router, on `shift=0`: four `backup:*/state` claims, "Unit
    atomos-pool-key-state.service not found", and `backup:endpoint`.
  - Four machines stopped, QEMU ending with status 0, before testd's
    summary: the `behind` fixture's router some 5,012 s into its own
    clock, studio's files 5,505 s, company's laptop 605 s and studio's
    intranet 2,017 s -- the last during the `updates:receiver_*` claims,
    just after their `systemctl daemon-reload`, so at no one point of the
    round and at no one age. The console says no shutdown and QEMU's own
    log nothing. `atomos test` asks QEMU to end on a reboot, and its own
    patience, run out, says "did not get as far", so a reset the machine
    does not log is the lead, not established: its hardware watchdog's,
    which every image arms at a minute (`RuntimeWatchdogSec`), missed by
    a PID 1 busy for a minute of the machine's own time.
  - `updates:floor` and `updates:recorded` failed on office's files and
    company's files, gw-berlin, gw-vienna and studio's desk: "the TPM's
    counter is 1, the record of the last version marked good beside it
    unread" -- a bound too (`timeout 1240`), or the record's own fault,
    not established.
  - The probers of company's three gateways asked nothing: "ip -n probe2
    route replace 10.1.0.0/24 via 198.18.0.10: Error: Nexthop has invalid
    gateway" -- the prober without an address on the line the route goes
    through when it laid the route.
  - ci's runner: `time:synchronised` and `time:synchronised_target` failed
    ("quorum 0; stratum 16"): its time servers are in no world `atomos
    test` gives a machine without a prober.
  - studio's router: the keyring's one call letting NetworkManager dial
    `uplink` was refused ("Unable to determine UID of the request",
    `org.freedesktop.NetworkManager.Settings.PermissionDenied`, at 246 s
    of its start) and never made again, so its PPPoE session never came
    up: no world, the prober waiting for anything on the line, and the
    claims of the world, the line, the clock, the feeds and the backups
    failing. Its Keas, started before their networks' addresses, ended and
    were started again by their units as designed, and handed the prober
    its leases at 254 s. NetworkManager's lookup of its caller ran out of
    the machine's own time on `shift=auto`: on `shift=0` the same call was
    taken at 63 s and the line dialled (measurement 0516).
  - laptop-desktop's kq7zvx: `/srv/work` not mounted and its person's home
    not theirs under `atomos test`.

- Which periods the keyring reads from a file and which are constants now;
  the journal's retention is a configuration value and needs no file.
- More speed: past what the image wakes for (0166), the emulator's round for
  every leap of the clock, and what of the kernel's own housekeeping
  (`clocksource_watchdog`, `kcompactd`, `psi_avgs_work`) an image may quiet.
  A fixed `icount` shift (`0`, measurement 0516) holds the bounds inside a
  machine; what it costs a long leg is measured once a leg is lived.
- The split of the night (Rule 3.4): the whole round at the start and the
  end, the disturbed family's claims after each disturbance.
