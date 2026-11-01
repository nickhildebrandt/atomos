# The long run

The plan for Q-266: a machine living a day and a half inside an hour of the
night, every period of its own made short, so that what it does over a year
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
| The root's warning, sixty days before it ends | `atomos-keyring` watch | ten years | never reached: claimed apart (`sites:root_lasts`) |
| The journal's retention | `journal` | `journal.keep` days | hours |
| A lease the machine hands out | `dnsmasq` | twelve hours | two minutes |
| A lease the machine takes | NetworkManager, its provider's | the provider's | as it is: the prober's is a minute |
| The address told to the dynamic DNS provider | `atomos-dyndns` | five and ten minutes | as it is: already short |
| chrony's polling | `time` | minutes to an hour | as it is |
| Systemd timers atomos leaves on | the units | daily and more | each as the timer says, in virtual time |

What is shortened is said in one place, read by what keeps the period, and
written into the test image alone -- the test fitting already lays the
daemon and its claims over the root; a file of periods is one more of its
parts. Nothing in the shipped image reads a shortened period.

## What is claimed after

Every claim the image makes, asked as at the first boot -- after a day and
a half of renewals, rotations and leases -- and these, of the run itself:

- each mechanism ran as often as its short period says, within one: the
  intermediate renewed and handed on, every lease renewed, the journal
  rotated and its old files removed;
- nothing grew past its bound: the journal within `SystemMaxUse`, the
  writable layer and each pool within what they were plus what the run
  wrote on purpose, the memory a service holds within its `MemoryMax`;
- no unit failed, and none restarted but those a renewal restarts.

## How it runs

- On `icount` (TCG), not KVM: booting takes minutes, not seconds
  (0061: 3 min 26 s). The prober beside it on real time would hand out a
  lease the machine's clock, running ahead, asks for again long before the
  prober's has passed: the prober on `icount` too keeps the two clocks
  together -- what that costs it is to be measured.
- One machine a night, the next of the configuration's pairwise variants,
  as the merge tier boots one a day.
- In the long tier, as a test of its own; its time judged as every test's
  is (Q-269).

## Rule 3.4

TCG for an hour a night is the cost: one host thread for the machine and
one for the prober, an hour of the night's. It is reported before it is
built, with the run that measures it.

## Open

- Which periods the keyring reads from a file and which are constants now;
  the journal's retention is a configuration value and needs no file.
- More speed: what wakes an idle machine once a second (0061 did not look),
  and whether a machine under test can sleep longer.
