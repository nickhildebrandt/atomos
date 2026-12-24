---
type: explanation
area: testing
---

# Expectations and claims

Every declaration in a configuration is a claim about the finished machine:
`keyboard: gb` claims that the console has a British layout, and a service
reachable from one network claims that it answers there and nowhere else.
atomos derives these claims from the configuration before anything is
built, carries them in the image, and asks each of the running machine with
`atomos test`. This page explains what a claim is, where it comes from, how
much each one proves, and how a test shows that a claim can fail.

## Every declaration is a claim

atomos reads the configuration and derives from it a set of
**expectations**: each property the running machine is to have, with the
declaration it follows from. The derivation is a function of the
configuration alone, so the same configuration always gives the same
claims, and it runs before any machine exists.

The claims are derived as systematically in the negative as in the
positive. A service reachable from `private` is a claim that it answers
from `private`, and also that it does not answer from `guest`, from
`external` or anywhere else. A rule that is only ever asked from the side
that should succeed is not tested.

No field is left unchecked by accident. Every field of the schema either
yields at least one claim, or is listed among the fields that cannot be
observed on a running machine, with the reason. A field in neither place
fails atomos's own tests, so a field added to the language cannot quietly
go unasked.

## Counted before anything is built

`atomos validate` says how many claims a configuration makes, as its
**Expectations** row, every time. That count is the point of the check:
you learn how many claims you have just made before anything is built, and
without a virtual machine. `atomos validate --expectations` lists them, and
each entry says three things:

- **The claim's id**, `<area>:<facet>`: `system:hostname/live`,
  `identity:image_id`. The id stays the same from one build to the next,
  and every report of `atomos test` uses it.
- **Its level**, from One to Four, below.
- **Where it comes from**: the field and the line it was written on. A
  line of the project file rather than of the machine's own is said with
  the file before it, since a machine of a project takes its name, its
  domain, its clock and its networks from there.

A claim derived from something the file does not contain -- atomos's
standard, where the field is left out -- is marked `(default)` instead of a
line. That is deliberate: pointing at a line you never wrote is worse than
saying there is no line.

## How much a claim proves

Each claim has a level, which says how much it proves when it holds:

| Level | What holds |
| --- | --- |
| One | The mechanism works: the file a module writes is there and says what it should |
| Two | The operating system adopted the setting |
| Three | The setting is effective: the service behaves that way |
| Four | The whole stack does what it should, in the running machine |

Level One is never proof on its own. Reading back the file a module has
just written shows only that a file was written. So atomos asks the live
system as well: the host name the kernel holds, not only the one in
`/etc/hostname`, and the answer of the service, not only its configuration.
Whether a service is reached on its port from a network is asked at level
Four. An account is asked at levels Two and Three, and a file the
configuration places at levels One and Two.

## Carried in the image

The build writes the claims into the image's signed boot image, so the
image carries its own list of what it promises. `atomos test` reads that
list from the image it is given, and so tests an image built on another
computer as well as one built on yours. The project's own tests, from a
machine's `tests` block, are claims of the same list, `tests:<name>`,
asked in the same way ([Write tests of your
own](../guides/testing/write-tests-of-your-own.md)).

## Who asks each claim

`atomos test` starts the image in a virtual machine and asks every claim
where it can be answered:

- **The test daemon** runs inside the machine, in the test's copy of the
  image only, and answers what a machine can say about itself: a file's
  contents and mode, what a command prints, what the journal holds, the
  time zone and the keyboard layout in use.
- **The prober** is a second machine beside it, with a network card on
  each of the machine's networks. It asks what only another network can
  see: whether a port answers from that network, and whether traffic
  crosses from one network to another. Asking the machine whether it is
  listening is not the same question.
- **The run itself** asks what crossed the wires and what the build wrote.

A claim that one of them cannot answer is said to be asked elsewhere, never
counted as held. A checker that treats what it cannot see as correct is
worse than none, because it gives a passing result. [How a machine is
tested](how-a-machine-is-tested.md) explains the two machines, the
networks between them and the world the test stands up around them.

## Showing that a claim can fail

A claim that holds proves something only if it could have failed. So,
after every claim has been asked, `atomos test` breaks each one that held
on purpose, asks it again, mends it and asks it once more. The claim must
fail while it is broken and hold once it is mended. What breaks it is its
**breaker**: its content replaced for a file, the packets dropped for a
port that should answer, a port opened for one that should not. A claim
whose module knows no way to break it says why, and is reported as such
rather than as proven.

[The test record and its reports](the-test-record.md) explains the outcome
of each claim in each of these phases, and how each report format says it.

## Related

- [The configuration language](the-configuration-language.md)
- [How a configuration is checked](how-a-configuration-is-checked.md)
- [How a machine is tested](how-a-machine-is-tested.md)
- [The test record and its reports](the-test-record.md)
- [Write tests of your own](../guides/testing/write-tests-of-your-own.md)
- [Test your project](../guides/testing/test-your-project.md)
- [Claims](../reference/claims.md)
