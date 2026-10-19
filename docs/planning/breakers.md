# Breakers: every claim shown able to fail

The proposal of [round 14's testability analysis](round-14.md#a1--testability-from-far-enough-away),
taken with the module contract (Q-230): **a claim that holds whatever the
machine does is the most expensive kind of test** — it costs a boot and proves
nothing. So every claim carries how to make it untrue on a running machine,
and a run shows it failing when it is.

## What a breaker is

For each claim, one of three:

- **Of its kind** — the daemon's own, for what a claim's kind is about and
  nothing else: a file's content replaced, its mode or owner changed, a link
  pointed elsewhere, a path moved aside, a key or a log file put where none may
  be. Put back afterwards exactly as it was.
- **The module's commands** — for a claim whose kind cannot know how to break
  it, which is every claim answered by a command: a script that makes the
  property untrue on a running machine, and one that makes it true again. The
  module that makes the claim writes both beside it: whoever knows why a
  hostname is `gw` knows what makes it something else.
- **Unbreakable, and why** — a property nothing on a running machine changes,
  said in one sentence, which a reviewer reads.

## How a run asks

A test image booted with `atomos.break` on its command line: the daemon answers
every claim as always, and then, for each it answered as holding, breaks it,
asks again — it must fail — mends it and asks a third time — it must hold
again. One line each, `TESTD broken` and what came of it:

| Line | Means |
| --- | --- |
| `TESTD broken failed <id>` | It failed when broken, and held again when mended: as it should |
| `TESTD broken held <id>` | It held while broken: the claim proves nothing — a failure |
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
  example and every configuration a module's page shows makes it, is broken
  as its kind is — the kinds [the specification](../boot/testd.md#how-each-claim-is-broken)
  lists, which the daemon is held to as well — or carries its module's
  commands or a reason. The claims that hold only on a machine on its wires
  and with its disks are listed until the breaking run boots one; the list
  only gets shorter.
- The acceptance tests: the flagship example booted once with `atomos.break`,
  no claim held while broken, none left unmended and none without a breaker.

## In what order

1. The framework: the breaker on every claim, its wire format and section, the
   daemon's breaking run, the breakers of each kind; the `system` module's
   commands; the acceptance run with its count.
2. Module by module, every claim a command answers given its commands, the
   count going down with each. **Done** for every claim the flagship makes
   that holds without wires.
3. The breaking run on a machine on its wires, with its disks and the world
   at the other end — `atomos test` booting it a second time — and the
   listed claims given their commands.
4. The prober's claims, broken while the prober asks.
