# too-many-owners

**More than four owners administer the project.** · Category: security ·
Kind: [held until acknowledged](README.md#four-kinds) -- [acknowledged in
the configuration](README.md#acknowledging-a-finding), the project's file.

## What it says

More than four persons hold `full` -- the project's *owners* ([decision
0096](../decisions/0096-the-administrators-rights.md)) -- at whatever
scale. The owners are counted as
[`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md)
counts them, by one count: the entries of the administrator list that an
administrator admitted and that are granted `full`, one per mail address,
never by their keys. Administrators of narrower rights do not count. Said
at the project's `administrators` line, once in a run of `atomos validate`
of the whole project, naming the owners:

```text
warning[too-many-owners]: 5 administrators hold `full` -- ada, bert, carl, dora, erin -- where at most 4 are asked ...
```

Only a project with a Management Plane can raise it: one without has one
administrator (the owner, D-20261225-0852 and D-20261229-2152-16), and
`atomos validate` refuses a second person there before any finding is
weighed.

Its facts, which an acknowledgement's digest binds, are the owners by
name: another owner, or one fewer, is another finding. Its own impact is
medium, weighed against the project's tier in the risk matrix after NIST
SP 800-30 Rev. 1 ([the severity](README.md#severity)).

## Why it is held

The owner decided that a few hold all rights, single rights are
recommended for the rest, and atomos warns when that group grows large
(the owner, voice, 2026-12-25 08:52). Each owner's key reads every secret
of the project alone (D-20261225-0846), and the owner decided that no act
of atomos waits for a second person (D-20261227-1912) -- decided, and
carried into the admission register's and the velocity brake's rules by
their own lanes (roadmap M18.57): from then each owner's key does alone
whatever atomos does, publish a version every machine takes and change
the administrator list among it. So every owner beyond what continuity
needs is one more key whose loss or theft is the whole administration.
Where every administrator of a team holds `full` and there are four or
fewer, [`every-administrator-an-owner`](every-administrator-an-owner.md)
says so as a hint instead.

The bound is the published one, and does not grow with the organisation:
control 1.1.3 of the CIS Microsoft 365 Foundations Benchmark asks "between
two and four global admins", and Microsoft recommends fewer than five
Global Administrators in Entra ID. Two is the least
([`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md));
four is the most.

## What to do

Give each administrator whose work is narrower the rights that work needs,
where it is done: `rollout` to run rollouts, `enrol` to enrol devices,
`diagnostics` to look, `lock` to keep watch -- each on named machines or
sites where it is held there alone -- `atomos admin set <name> --right
<right>`. Where the project needs more than four owners, acknowledge it
with the reason:

```yaml
acknowledge:
  - warning: too-many-owners
    digest: <the digest its refusal says>
    because: five owners share the night watch of five sites
```
