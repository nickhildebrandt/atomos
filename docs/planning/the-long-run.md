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

## What lives by a period

Every mechanism in an image that does something because time passed, and
the period it does it by:

| Mechanism | Where | Its period | Short |
| --- | --- | --- | --- |
| The servers' intermediate, issued at every start, renewed thirty days before it ends | `atomos-keyring` watch | a year; checked every day | an hour; checked every minute, renewed five minutes before |
| A server certificate (`issue`), for as long as its intermediate | `atomos-keyring` | as the intermediate | as the intermediate |
| The root's warning, sixty days before it ends | `atomos-keyring` watch | ten years | never reached: claimed apart (`trust:root_lasts`) |
| The journal's retention | `journal` | `journal.keep` days | hours |
| A lease the machine hands out | `kea` | twelve hours | two minutes |
| A lease the machine takes | NetworkManager, its provider's | the provider's | as it is: the prober's is a minute |
| The address told to the dynamic DNS provider | `atomos-dyndns` | five and ten minutes | as it is: already short |
| chrony's polling | `time` | minutes to an hour | as it is |
| Systemd timers atomos leaves on | the units | daily and more | each as the timer says, in virtual time |

What is shortened is said in one place and written into the test image
alone: the test fitting puts `systemd.setenv=ATOMOS_PERIODS=short` on the
command line of a machine under test on the virtual clock, systemd gives
every unit the variable, and what keeps a period reads it. Nothing in an
image as built says it. **Built for the keyring**: its intermediate ends an
hour after it is issued, renewed five minutes before, looked at every minute
([`atomos-keyring`](../boot/atomos-keyring.md)).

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

**Left: a known failure.** Eight claims are judged by a clock outside the
machine ([measurement 0108](../measurements/0108-a-clock-no-world-keeps.md)),
and on the virtual clock they fail by the moment they are asked, not by the
machine. The machine's time leaps while it idles and lags while it works,
tens of seconds against the world's between two of chrony's polls, of
either sign, so these fail:

- whether chrony set the clock (`chronyc waitsync`): the updater's units,
  and the writer's four, which start only once the clock is set;
- `time:synchronised`: servers that serve one clock look to chrony like
  falsetickers when its own clock leaps between two samples;
- the DHCP floods, whose answers the prober counts against its own seconds
  while the machine refills its budget by its own.

Every claim is still asked (Q-266): none is left out. The long run on the
virtual clock fails on these until the world's time servers and the
prober's counters keep the machine's clock domain rather than the host's --
the next block, measured first.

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
  network. So the two clocks drift apart as the machine idles: a lease the
  prober hands the machine is renewed by the machine's clock, early and
  often, which is harmless; a lease the machine hands the prober runs out by
  the machine's clock long before the prober asks again -- the long run
  claims what the machine does with leases from a client of its own clock,
  not the prober's.
- **Built: the disturbance `time`** ([`atomos test`](../cli.md#disturbing-it)),
  on a machine on the virtual clock alone: left to itself for 45 minutes of
  the host's, and asked every claim again. Before it is, **the prober's clock
  is set to the machine's**, which raced ahead of it: a certificate the
  machine issued by its own clock was not yet valid by the prober's, two
  days behind it ([measurement 0078](../measurements/0078-the-first-long-run.md)),
  where on a network the world keeps the time its machine serves. The
  router of the `reached` fixture: two days of its own, its intermediate
  renewed some fifty times, every claim held again.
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
