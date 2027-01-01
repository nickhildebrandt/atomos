# every-administrator-an-owner

**Every administrator of the project holds `full`.** · Category: security
· Kind: [information](README.md#four-kinds) -- said as a note, never
acknowledged: a hint.

## What it says

Every administrator in force of a team of three or more holds `full`:
each is an *owner* ([decision
0096](../decisions/0096-the-administrators-rights.md)), and none holds a
single right. The administrators are counted as
[`too-many-owners`](too-many-owners.md) counts the owners: the entries of
the administrator list that an administrator admitted, one per mail
address, never by their keys; an entry nobody admitted counts as nobody.
Said at the project's `administrators` line, naming the owners:

```text
note[every-administrator-an-owner]: all 3 administrators of the project hold `full` -- ada, bert, carl: a single right is the better choice ...
```

Where there are more than four owners,
[`too-many-owners`](too-many-owners.md) is said instead, as it asks the
same. A team is a plane's: a project without a Management Plane has one
administrator (the owner, D-20261225-0852 and D-20261229-2152-16).

## Why it is a hint

The owner decided that a small group holds all rights and that single
rights are recommended for everyone else (the owner, voice, 2026-12-25
08:52). Two owners are the fewest a large project is held to
([`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md));
a third who holds `full` too is the first whose right was chosen rather
than needed. A key that holds one right does only that when it is lost or
misused -- `rollout` runs rollouts, `lock` locks -- where one that holds
`full` reads every secret of the project (D-20261225-0846) and admits
anyone. That is least privilege (NIST SP 800-53, AC-6), and control 1.1.3
of the CIS Microsoft 365 Foundations Benchmark keeps the role that holds
everything to between two and four people for the same reason.

A team may choose otherwise -- three people who each stand in for the
whole project -- and nothing is wrong with it today, so the finding holds
nothing back and is never acknowledged.

## What to do

Give each administrator whose work is narrower the right that work needs,
where it is done: `rollout` to run rollouts, `enrol` to enrol devices,
`diagnostics` to look, `lock` to keep watch -- each on named machines or
sites where it is held there alone -- `atomos admin set <name> --right
<right>`. Where every one of them needs `full`, leave it: the note says it
again and asks nothing.
