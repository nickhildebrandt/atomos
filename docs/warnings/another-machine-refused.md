# another-machine-refused

**Another machine's file is refused, and tells this one nothing.** ·
Category: configuration sense · Kind: [operational](README.md#four-kinds) --
recorded and shown, never acknowledged. It goes when the other machine's
file is mended.

## What it says

A command about one machine of a project -- `validate`, `build`, `publish`,
`install`, `restore`, `journal verify`, `protection show`, `coverage show`,
`dns why` or `scan` naming that machine, or naming machines of a project --
reads every file of the project, as what a machine is told of the others is
part of it.
Another machine's file is refused, and the machine the command is about is
told nothing that file says: the refusal is said whole, each of its
diagnostics as an error says it, its line shown with every value masked
([D-20261225-0413-6](../decisions/0018-what-a-template-error-says.md)),
under this entry's label as the project is read -- once to each machine
the command names, however often it reads that machine, and once to a
router pair, whose two members are of one file -- and the command goes on:

```text
warning[another-machine-refused]: the file of desk is refused, and files is told nothing it says: schema-mismatch: unknown field `colour`, expected one of description, variables, [..]
 --> ./desk.atomos.yaml:7:1
  |
7 | colour: ********
  | ^^^^^^
```

After the refusals it says what waits for the refused file. The project's
own checks are made of what is read: of the files that read, and of what
the refused file tells the others -- the networks it is on and provides,
the addresses it writes, the variables it uses -- so that a network nobody
provides, a tunnel nobody ends, an address two hosts hold or a VLAN id two
networks of a site share is refused as the project's whatever else is.
What it does not tell the others waits:

```text
warning[another-machine-refused]: what the project's checks need of the file of desk beyond what it tells the others -- the resolver an allowance holds on, the threat feeds, the location lookup, the backups -- is checked of files without it, and again once that refusal is mended
```

A file that does not read at all tells nothing, and may provide any
network: it refuses nothing of the project by itself. Nor does a file
that misspells `networks` or `pools` -- a key of its own the reader takes
for one of them -- which is read as telling nothing, never as being on no
network.

A variable of the other file's that cannot be filled -- a command that
failed, a file not there -- is that file's refusal too, said as this
warning. Its text then reads with no value for the variable, so it tells
the others nothing readable: a machine it may tell a fact of is stopped,
naming it. In a build from a record, which holds every file of the project
to it, it stops the build as before.

Where the project's vault holds entries no machine read refers to, they are
said with it rather than as
[`vault-entry-unused`](vault-entry-unused.md): the refused file may refer to
them.

## What a machine is told of the others

Each fact by the rule that tells it (`atomos_config::project::told`):

- the provider of a network is told the machines on it -- their names,
  addresses and what they open there;
- a machine on a network is told its provider -- its resolver, its clock,
  its way out;
- a single machine's address derived from its name moves past the hosts the
  others on the network hold;
- every machine trusts the clocks the project's internal CA certifies, where
  the project has a domain;
- a cluster's members are told each other's addresses;
- a link's two ends are told each other;
- a site's backup hub and the machines it pulls are told each other;
- the machine the project's Management Plane runs on, where it is on the
  perimeter, is told where it would stand better;
- an allowance of the project's that names the machine holds on its
  resolver, which only its file says: every machine is told it.

A fact told of a machine is read from what its file says the fact is made of:
the networks it is on, with its role and address there, and its pools. Where
its file as a whole is refused, those are read on their own, so that a
mistake elsewhere in it hides nothing; where they do not read either, the
machine may be on any network, provide any, and hold any host. A machine's
address, which every fact but the plane's tells, follows from the hosts the
others hold, and its openings, which the provider of its network is told,
from its backups, links and cluster: a fact told through it is told of what
those follow from.

## When it stops the command instead

A refusal of a file that says a fact the machine is told stops the command,
naming the fact before every refusal of the project's files:

```text
error[schema-mismatch]: gw01 is told the machines on the network "private" it provides -- their names, addresses and openings there, which desk's file says, and desk's file is refused: unknown field `colour`, expected one of description, variables, [..]
 --> ./desk.atomos.yaml:7:1
  |
7 | colour: ********
  | ^^^^^^
error: refused: 1 refusal above
```

A refusal of the machine's own file or of the project's stops it as always,
every refusal of the project's files said at once; so does a check of the
project's that what is read refuses, as above. A command about every
machine of the project -- `atomos validate <project>`, `atomos build
<project>` -- says each machine's file's refusal as that machine's own, and
none as this warning: the project's check refuses the project for any of
them.

What the modules of the machines read need of the project (Q-464) is judged
among them: a need only a refused machine may meet stops the command, naming
that machine's file before its refusal.

## What to do

Mend the other machine's file, as its refusal says; until then, the machine
the command is about is built and published from the files that read.
