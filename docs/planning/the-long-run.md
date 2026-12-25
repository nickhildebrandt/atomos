# The long run

The plan for Q-266: a machine living a day and a half inside an hour of the
night -- so far eight to nine hours of its own (measurement 0108), and the
test named for that -- every period of its own made short, so that what it does over a year
it does dozens of times -- on real clocks, all of them together.

Decided (Q-266, 2026-10-25): **shortened periods in the test image, on
accelerated virtual time** -- QEMU's `icount`, which runs a machine on a
clock that leaps to its next timer whenever it idles (measurement 0061: an
idle machine's hour in 110 s, 32 to 1). An hour at most, in the nightly
tier; a developer's test, not the operator's. And: look for more speed.

**Ruled again (the coordinator, 2026-12-31, the eight-hour router, open-reds
dc3e7067f8): eight hours of the real clock, under KVM.** On `icount` each
machine keeps a clock of its own: the router's desk, booted beside it,
raced to 39.6 hours of its own while the router lived 1.4, found the
router's certificate expired and every answer it waited for missing, and
the router's own bounds, sized for KVM, ran out. Now the long run is asked
by its own word, `ATOMOS_TEST_LONG_RUN=<hours>`, on the clock every machine
of its test shares; its certificate periods short, a short set of its
claims (a lease's name, the name service, trusted time, room, the journal,
memory) asked after each hour, every claim at its start and its end. It is
a release-tier test of its own (`RELEASE_TIER_TESTS`, `ci/legacy.sh`), run
once a release, never in stage 2 or a landing's set, within nine hours
(`atomos_testkit::timeout::Timeout::LongRun`). It lives 3 hours at the
fewest, the least in which its resources can be judged by their slope
(`LongRun::shortest`, from the slope's warm-up, its fewest samples and
how often it samples; the coordinator's ruling of 2027-01-01): the
two-hour run of that day held every claim, and its slope was unjudged.
A run of that length goes by a unit of its own, as the release tier's
does, never by a job bounded at three hours, such as a lane's test VM's.
The ruling asked for it weekly too; nothing runs it so yet, and that run
waits, a row of its own (roadmap M0.815). The virtual clock stays for a
machine alone: a run that boots a neighbour on it is refused, with what
to do instead. Below, what was built and measured on the virtual clock
before.

## What lives by a period

Every mechanism in an image that does something because time passed, and
the period it does it by:

| Mechanism | Where | Its period | Short |
| --- | --- | --- | --- |
| A server certificate (`issue`), issued at every start from the machine's issuing intermediate, renewed thirty days before it ends | `atomos-keyring` watch | a year, never past the intermediate, which lasts ninety days; woken at the renewal, a failure tried again every day | an hour; renewed five minutes before, a failure tried again every minute |
| The machine's issuing intermediate, issued by the root at the build, again sixty days before it ends; said thirty days before it ends, where no update brought another | the build; `atomos-keyring` watch | ninety days | never reached: the build's (Q-485) |
| The root's warning, sixty days before it ends | `atomos validate` and `atomos build` (`ca-root-ending`) | ten years | never reached: claimed apart (`trust:root_lasts`) |
| The journal's retention, by the clock as the time service set it (decision 0295) | `journal`, `atomos-time retain-journal` hourly | `retention.security_evidence` days | hours |
| A lease the machine hands out | `kea` | twelve hours | two minutes |
| A lease the machine takes | NetworkManager, its provider's | the provider's | as it is: the prober's is a minute |
| The address told to the dynamic DNS provider | `atomos-dyndns` | five and ten minutes | as it is: already short |
| chrony's polling | `time` | minutes to an hour | as it is |
| Systemd timers atomos leaves on | the units | daily and more | each as the timer says, in virtual time |

What is shortened is said in one place and written into the test image
alone: the test fitting's one switch for a machine living the long run
(`TestFitting::short_certificate_periods`, atomos-test-image), which writes the configuration of each
program that keeps a period, by that program's own writer, into the test's
layer. Nothing in an image as built says it: one build, the difference made
by configuration alone ([decision
0318](../decisions/0318-one-build-for-every-image.md)), and each program
says at its start which periods it keeps. **Built for the keyring**:
`/etc/atomos/keyring.yaml` says `periods: short`, and its intermediate ends
an hour after it is issued, renewed five minutes before, a failure tried
again every minute ([`atomos-keyring`](../boot/atomos-keyring.md)). Not a word on the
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
  and nothing grows so that it would within thirty days ([judged by its
  slope](#its-resources-judged-by-their-slope));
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
its own time the router lives depends on the host's load: the step's "some
eight hours" is not measured.

What the machine's own clock judges is asked. Between two of chrony's starts
that clock ran up to 2.8 hours ahead of the world's, faster than chrony
slews; the intermediate renewed meanwhile began an hour before that clock,
and chrony, restarted to take it, stepped the clock back past that
beginning. The machine then served its time over NTS with a certificate
that, by its own clock and by every client's, was not yet valid. The keyring
issues another wherever its clock says the one there has not begun
([the keyring](../boot/atomos-keyring.md)), at its next look -- a minute
later in the long run.

## Its resources judged by their slope

**Built (roadmap M0.138, 2026-12-25); no booted run has reached the
judgement yet.** Nothing a machine holds may run out
in the thirty days it runs between two updates, and the long run is the only
place that lives long enough to see a slow growth: no run of its own, the
same machine and hours. As its long run begins, `atomos test` tells the
machine's test daemon `sample` and, once it is over, `endured`
([the daemon](../boot/testd.md#asked-on-its-line)): every ten minutes of the
machine's own, the daemon samples its memory and tasks; each unit's memory
it cannot give back, its tasks and the descriptors of its process nearest
its limit, against the lowest limits of it and its slices; the journal's
bytes against journald's share; each writable file system's -- a ZFS
pool's -- room taken against what it could hold at first, and its inodes,
the journal's taken out -- each a level and the
ceiling it is exhausted at -- and judges each, at the end, by its slope
(`atomos_test_world::endurance`):

- over its samples after its own first hour, when every short period has
  run once and made what it keeps;
- Sen's slope -- the median of the slopes between every two samples, which
  one outlier moves by a rank, not by its size -- with Kendall's interval
  at 99 %, widened by Hamed and Rao's factor where samples in a row go
  together, as a resource that steps up and stays has them;
- a resource exhausts where its interval shows a growth that would use up
  what is left within thirty days -- the interval's low end above the
  slope that does -- or where nothing is left. Everything else lasts: a
  gate fails on a growth it shows, never on one the noise merely allows,
  as atomos's comparison of times fails only a slowdown its interval shows;
- the journal is held to its share, not judged by its slope: journald
  removes its oldest files there -- its bound, decision 0295 -- so a
  journal at its share lasts, and one that holds more than its share
  exhausts, journald having broken its own bound; its growth is judged
  once, with its file system's, whose ceiling the share is kept from;
- fewer than ten samples after the hour judge nothing; the machine's own
  memory and threads, which last the whole run, fail then -- a run too
  short proves nothing -- and so does a run that judged no unit's
  descriptors, no journal or no file system.

One resource that exhausts, one that had to be judged and was not, or a
judgement the console lost fails the disturbance, named with its figures
in the run's summary ("Not shown to last thirty days"). Every image kind
M0.78 boots for its long run takes the same sampling and judgement with no
change: the daemon is in every test image.

What is not judged, and why: the machine's open files -- systemd sets the
kernel's `file-max` to 2^63 - 1, and what a leak of descriptors exhausts is
its process's own limit, which each unit's line judges; the page cache and
reclaimable slab of a unit, which the kernel takes back before anything
runs out; the slope of a journal, which ends at journald's share; a unit
restarted during the run is judged across its restarts, as its group is
made again under the same name -- a leak a restart clears every hour does
not exhaust anything in thirty days. How sharp the judgement is depends on
the run's length: an eight-hour run tells a growth from its noise only
where the noise is small beside it; M0.78's 36 hours give it some two
hundred samples.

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
  on a machine on the virtual clock alone: left to itself for 45 minutes of
  the host's, and asked every claim again. Its clock races ahead of the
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
  judged as every test's is (Q-269).

## Rule 3.4

TCG for an hour a night is the cost: one host thread for the machine, an
hour of the night's; the prober beside it on KVM as in every test. It is reported before it is
built, with the run that measures it.

## Open

- Which periods the keyring reads from a file and which are constants now;
  the journal's retention is a configuration value and needs no file.
- More speed: past what the image wakes for (0166), the emulator's round for
  every leap of the clock -- whether a fixed `icount` shift paces it better
  than `auto` -- and what of the kernel's own housekeeping
  (`clocksource_watchdog`, `kcompactd`, `psi_avgs_work`) an image may quiet.
