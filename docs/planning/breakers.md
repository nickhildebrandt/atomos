# Breakers: every claim shown able to fail

The proposal of [round 14's testability analysis](round-14.md#a1--testability-from-far-enough-away),
taken with the module contract (Q-230): **a claim that holds whatever the
machine does is the most expensive kind of test** — it costs a boot and proves
nothing. So every claim carries how to make it untrue on a running machine,
and a run shows it failing when it is.

## What a breaker is

For each claim, one of four:

- **Of its kind** — the daemon's own, for what a claim's kind is about and
  nothing else: a file's content replaced, its mode or owner changed, a link
  pointed elsewhere, a path moved aside, a key or a log file put where none may
  be. Put back afterwards exactly as it was.
- **The module's commands** — for a claim whose kind cannot know how to break
  it, which is every claim answered by a command: a script that makes the
  property untrue on a running machine, and one that makes it true again. The
  module that makes the claim writes both beside it: whoever knows why a
  hostname is `gw` knows what makes it something else.
- **The module's units stopped** — for a claim untrue while units are
  stopped, which is every breaker that stops a unit: the module names the
  units, and the daemon stops them, holds them stopped while the claim is
  asked and starts them again, with a script of the module's after the stop
  and one before the start where the rest needs one
  (`atomos_config::expectations::Stopped`). A stop alone does not last:
  systemd starts the unit again for any start that pulls it in (the
  [specification](../boot/testd.md#how-each-claim-is-broken) says how it is
  held).
- **Unbreakable, and why** — a property nothing on a running machine changes
  without harm, said in one sentence, which a reviewer reads, and of one of a
  fixed list of kinds (`atomos_config::expectations::Why`, M0.17): set as
  something started, moved by the kernel one way only, said in this boot's
  journal, the hardware's own word, stood on by other services, where data
  lies, an operator's own test, a claim turned round, or shown able to fail
  elsewhere. A claim of another kind does not compile; a new kind is a
  variant a reviewer reads.

Each breaker of the first three kinds also names **the outcome its fault
makes of its claim** (M3.226) -- another answer, a refusal, no answer or a
stopped unit, the four of `atomos_test_world::answer::Outcome` -- filled in
from what the fault does, never from what a run showed: a file's content
replaced is another answer; a question dropped on its way, no answer; one
refused with a reset, a refusal. What the fault does is met through the
claim's check, and a check can fail only in its own ways: a claim a command
answers fails as another answer on any exit but 0, so its breaker plants
that, until a module's check says why it fails as a type (M3.320); a test
holds every breaker's outcome to those its claim's check can fail with. Every failed answer says how it failed in
the same words, set where the failure arises, so that a run counts a claim
as shown able to fail only where it failed as its fault makes it fail. In
the bound flagship run of 2026-12-23 a short name "failed" while its
breaker, which plants another answer, had not worked at all: the prober's
first question after a flood had gone unanswered. A silence counts only
where the planted fault is a silence.

A module's commands that change a systemd unit write it through one type
(`atomos-config`'s `expectations::unit_files`): a **drop-in** over the unit,
always `/run/systemd/system/<unit>.d/<name>.conf`, which systemd reads after
the image's own unit and drop-ins of a name before it, or an **added unit**
of a name the image does not carry, where the claim is that systemd knows no
such unit, always under `/etc/systemd/system`, which systemd reads before
every other directory. A unit of the image's own name written whole under
`/run` would be overridden by the image's under `/etc` and break nothing;
neither form writes under `/run` but a drop-in, and a section is a word
systemd reads, never free text. What the type does not hold: an added unit's
name is not checked against the image's units, and a breaker's free shell
text can still write any file; the breaking run's oracle, that no claim holds
while broken, holds those.

## How a run asks

A test image booted with `atomos.break` on its command line: the daemon answers
every claim as always, and then, for each it answered as holding, breaks it,
asks again — it must fail — mends it and asks a third time — it must hold
again. One line each, `TESTD broken` and what came of it:

| Line | Means |
| --- | --- |
| `TESTD broken failed <id>` | It failed when broken, as its fault makes it fail, and held again when mended: as it should; and why it failed while broken |
| `TESTD broken held <id>` | It held while broken: the claim proves nothing — a failure |
| `TESTD broken unproven <id>` | It failed when broken, but never as its fault makes it fail, and what was seen: it shows nothing of the breaker — a failure |
| `TESTD broken unmended <id>` | It did not hold again once mended: the breaker is wrong — a failure |
| `TESTD broken none <id>` | No breaker, and why |

Claims answered from a network — the prober's — are broken by a run of their
own, when the prober and the daemon agree on when; claims about what is not
built are not broken.

## Where it travels

The breakers a configuration derives travel in the image beside its claims, in
a section of their own (`.breaks`), so that `atomos test` breaks what it finds
in an image wherever it was built. A shipped image carries them as it carries
its claims: text, nothing that runs.

## How it is held

- A unit test in `atomos-config`: every claim of every module, as every
  example, every fixture the acceptance tests boot and every configuration a
  module's page shows makes it, is broken as its kind is — the kinds [the
  specification](../boot/testd.md#how-each-claim-is-broken) lists, which the
  daemon is held to as well, and never a file the kernel keeps, which nothing
  writes — or carries its module's commands or a reason. The claims about
  hardware used to be the exception, listed because no acceptance test booted
  a radio; the radio fixture's does, through an access point the test stands
  for, and they have their breakers now: a package dpkg says was removed,
  another country asked for, another name in a WLAN's profile, a passphrase
  written down where the profiles are.
- The acceptance tests: the flagship example booted from its ESP with
  `atomos.break`, no claim held while broken, none left unmended and none
  without a breaker; and on their wires, with their disks and the world at
  the other end, through [`atomos test`'s breaking run](../../manual/src/concepts/how-a-machine-is-tested.md#breaking-what-it-claims)
  (Q-239) — the gateway with four networks, a machine that dials, a vault
  with its pools in both ways it opens, the vault and its tunnel beside a
  wire and the program that keeps its domain, a machine that joins a WLAN —
  and the runner booted again from its disk, with the filesystems somebody
  else made and its kiosk on the console.

**What breaking found.** A claim that cannot fail is a claim that was never
looked at closely, and a few were not:

- The services' hardening held with `ProtectSystem=no` laid over it:
  `DynamicUser=` implies `strict`, and systemd overrules the drop-in.
- The journal's settings were asked of the file atomos wrote, which an
  override would not change: they are asked of the value in effect now.
- A pool's mount, and a dataset's, held with another filesystem laid over
  it: `findmnt` lists both, and the claims now ask the one that is seen.
- An exact answer held with an empty line after it — the shell drops every
  line break at the end of what a command says: the comparison now counts
  them.
- The kernel's own files cannot be written, so a breaker of their kind was
  no breaker: the claims about them carry their module's.
- The compressed swap held while it was broken, once in ten runs: a unit's
  start that pulled the swap in started it again 12 to 40 ms after the
  breaker's stop. Every unit a breaker stops is held stopped since, by a
  drop-in no start meets, which a runtime mask is not -- atomos's own units
  lie under `/etc`, which overrides it ([measurement
  0392](../measurements/0392-how-a-stopped-unit-stays-stopped.md)).

**Not held yet:** a claim no configuration in the corpus makes — the kiosk's
`kiosk:waits`, whose ordering a drop-in cannot take away — is not seen by the
unit test; and `atomos test` cannot ask what only a peer of a WireGuard
network of the image's own asks until the prober is one
([W7](round-14.md#w7--wireguard-and-dyndns)).

## In what order

1. The framework: the breaker on every claim, its wire format and section, the
   daemon's breaking run, the breakers of each kind; the `system` module's
   commands; the acceptance run with its count.
2. Module by module, every claim a command answers given its commands, the
   count going down with each. **Done** for every claim the flagship makes
   that holds without wires.
3. The breaking run on a machine on its wires, with its disks and the world
   at the other end — `atomos test` booting it a second time — and the
   listed claims given their commands. **Done** but for the hardware's.
4. The prober's claims, broken while the prober asks: the image's daemon
   breaks one when told to on its line, as its kind is or as its module
   says, the prober asks it, and the two take turns until each was broken
   and mended ([asked on its line](../boot/testd.md#asked-on-its-line)).
