---
type: reference
---

# Warnings

Every finding atomos says has an identifier, and every identifier has a page
here: what a finding of it says, why it matters, an example where a run
shows one, and what to do. A command names the identifier in the label of
each finding, such as `warning[clients-not-isolated]`, and after the last
finding it names every identifier it said with where each one's page is.
The pages are made from the program's own
catalogue when the manual is built, so they say exactly what the program
says.

## Four kinds

Every finding is of one kind, which decides what it does:

| Kind | Stops the command | Acknowledged | Said as |
| --- | --- | --- | --- |
| Held until acknowledged | `atomos validate` and `atomos build`, until the configuration acknowledges it | in the configuration, with a reason | `warning[<id>]` |
| Operational | never by itself | never: it is recorded with the run and shown | `warning[<id>]` |
| Information | never | never | `note[<id>]` |
| Refused | always: an error at its line | never | `error[<id>]` |

A held finding is about what the configuration describes. An operational
finding is about what one run met, such as an archive that did not answer
or a key that ends soon. Information says what a command did and warns of
nothing. A refusal is a configuration that cannot work.

## Severity

Every held finding has a severity: low, medium, high or critical, the words
of CVSS. It starts from what the finding puts at stake by itself, its own
impact in the table below. The machine's exposure and the size of its
project raise it. A severity orders what to mend first. It never changes
whether a finding holds the build: a low one holds it as a critical one
does.

## Acknowledging a finding

A held finding is acknowledged in the file whose line raised it, by its
identifier, with a reason and the digest of its facts, which the refusal
prints to copy. Where an entry raises one finding for each pool, network or
account, the acknowledgement names that one as its subject. The guide
[Acknowledge a warning](../guides/projects/acknowledge-a-warning.md) shows
how.

## Below the recommendation

Five held findings say that a machine has less of one part than its image
recommends, and each says what the image recommends and what the machine
has: `below-recommended-capabilities`, `below-recommended-disks`,
`below-recommended-memory`, `below-recommended-ports` and
`below-recommended-processors`.

They are raised where the machine's hardware is known: by `atomos install`
before it writes anything, by `atomos doctor`, and on the machine before an
update is written. A build never raises them, as it knows no machine's
hardware ([Hardware](../overview/hardware.md)).

Below the image's *minimum* none of them is raised: the installer refuses
the machine, and the machine refuses an update that needs more than the
version it runs.

Each is acknowledged in the machine's file, with why this machine is right
anyway. `atomos install` writes nothing until it is. On the machine, an
update below the recommended level is written all the same and each
shortfall said in the journal.
