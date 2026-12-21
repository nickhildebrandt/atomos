# single-administrator

**The project has one administrator, and no four eyes approve its brake's
releases.** · Category: security · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), the project's file.

## What it says

The project admits one administrator who holds `full` -- one owner, the
only approver a machine verifies ([decision
0096](../decisions/0096-the-administrators-rights.md)) -- and it is no small
one: it has more than ten machines, or the machine built serves a network
or hosts services ([decision 0097](../decisions/0097-the-velocity-brake.md)).
Administrators of narrower rights do not count: no machine takes their
signature on a version or an approval. Said at the project's first
administrator, naming why the project is no small one, for every such
machine.

## Why it is held

With one administrator, every version is published on that
administrator's signature alone -- where several are, each wants a second
one's -- and what the velocity brake blocks they release alone: the brake
still stops a burst, but no second person looks at a version or a release. And their key lost or stolen is
the project's whole administration -- the recovery key aside, nobody else
can admit a new one.

## What to do

A second person makes their key, `atomos admin init <name> --mail
<address>`, and the owner admits it as a second owner, `atomos admin add
<name> --right full`: from then on every
published version, every release and every plan of the brake needs both. Where the project has one
person who can administer it, acknowledge the warning in the project's
`acknowledge` with the reason.
