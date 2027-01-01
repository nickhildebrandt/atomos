# sole-owner-at-organisation-scale

**Fewer than two owners administer a large project.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
project's file.

## What it says

Fewer than two persons hold `full` -- the project's *owners* ([decision
0096](../decisions/0096-the-administrators-rights.md)) -- and the project
is large. The owners are counted once, as persons: the entries of the
administrator list that an administrator admitted and that are granted
`full`, one per mail address -- the list refuses an address written twice
-- and never by their keys. Administrators of narrower rights do not
count, nor an entry nobody admitted
([`administrator-not-admitted`](administrator-not-admitted.md)). The same
count says when there are too many
([`too-many-owners`](too-many-owners.md)).

Too few owners are judged by proportion (the owner, voice, 2026-12-23
02:48 and 2026-12-27 19:12, D-20261227-1912; [decision
0097](../decisions/0097-the-velocity-brake.md) as amended, [roadmap
M4.83](../planning/roadmap.md), Q-617). For
one person, a household, a handful of people or machines, or an
enterprise short of large, one owner is appropriate, and nothing is said:

- **The scale** is the people of all the project's sites together -- each
  site's `people` -- and its machines: a pair's two members count two, and
  a class's devices count as the people who use them, not as machines.
  The greater of the two is put in a tier of the European Commission's
  Recommendation 2003/361/EC: micro (fewer than 10), small (fewer than
  50), medium-sized (fewer than 250), large (250 or more).
- **It is raised from the large tier**, 250 people or machines and more:
  the owner's words, "only where the infrastructure is large", as the
  Recommendation draws that line (the coordinator's ruling of 2026-12-23
  on the review of roadmap M4.83).
- **Two persons** is the least: control 1.1.3 of the CIS Microsoft 365
  Foundations Benchmark asks "between two and four global admins", and
  Microsoft Entra and Google Workspace ask at least two holders of the
  role that holds everything. No published guidance asks more by size, so
  none is asked here.
- **The impact** of too few owners is high: the whole administration
  rests on one person and one key. Against a large project's tier it is
  critical, in the risk matrix after NIST SP 800-30 Rev. 1
  ([the severity](README.md#severity)).

What one machine keeps or how the internet reaches it never raises it nor
its severity: it is about the project, said at the project's
`administrators` line -- once in a run of `atomos validate` of the whole
project, however many machines raise it -- naming the owner, the project's
people and machines and its tier:

```text
warning[sole-owner-at-organisation-scale]: ada is the one administrator who holds `full` of a project of 300 people at its sites and 60 machines -- large by the European Commission's measure: ...
```

Its facts, which an acknowledgement's digest binds, are the owners and the
tier, never the counts: a machine added lapses nothing, another owner or a
project grown out of the large tier does.

## Why it is held

The owner decided that no act of atomos waits for a second person
(D-20261227-1912): whoever holds the right an act asks does it alone,
under their own signature. That is decided and not yet built everywhere --
until the admission register's and the velocity brake's own rules carry it
(roadmap M18.57), the step from one owner to two still asks the recovery
key's signature, as [What to do](#what-to-do) shows. Either way the reason for a second owner is not a second signature
but the two things one owner leaves without anybody else:

- **Notice.** Every act is signed, logged and alarmed to the other
  administrators; with one owner, nobody else is there to notice what that
  owner does, or what a thief of their key does in their name.
- **Continuity.** With one owner away, ill or gone, or their key lost,
  nobody can admit, publish or act for the whole project -- the recovery
  key aside, which brings back an owner, not a colleague.

For a household that is a fair trade; for a large organisation, whose work
stops with its machines, it is a single point of failure.

## What to do

A project without a Management Plane has one administrator (the owner,
D-20261225-0852 and D-20261229-2152-16): a second owner is a plane's. The
project writes its `plane`, whose atomos Identity admits several
administrators, and the finding's text says so where the project has none.
With a plane, a second person makes their key, `atomos admin init <name>
--mail <address>`, and an owner admits them as a second owner, `atomos
admin add <name> --right full`, with the recovery key's signature, which
the step from one owner to two still asks of a machine's brake until the
owner's decision is built there (D-20261227-1912; roadmap M18.57): they are
an owner once the admission is signed (D-20261228-0305-4). Where the
project has one person who can administer it, acknowledge the warning
once, in the project's `acknowledge`, with the reason:

```yaml
acknowledge:
  - warning: sole-owner-at-organisation-scale
    digest: 7c3dd07a74e048e7f45e77a4df0053400e4c1e4a20ab9b0d8f0d43dd87bac652
    because: one person administers; a second owner is hired in the spring
    expires: 2027-06-30
```
