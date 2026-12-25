# sole-owner-at-organisation-scale

**One owner administers a large project, and no four eyes approve its
brake's releases.** · Category: security · Kind: [held
until acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), the project's file.

## What it says

The project admits one administrator who holds `full` -- one owner, the
only approver a machine verifies ([decision
0096](../decisions/0096-the-administrators-rights.md)) -- and the project
is large. Administrators of narrower rights do not
count: no machine takes their signature on a version or an approval.

One owner is judged by proportion (the owner, voice, 2026-12-23 02:48;
[decision 0097](../decisions/0097-the-velocity-brake.md) as amended that
day, [roadmap M4.83](../planning/roadmap.md), Q-617). For one person, a
household, a handful of people or machines, or an enterprise short of
large, one owner is appropriate, and nothing is said:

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
- **The impact** of one owner is high: the whole administration rests on
  one person and one key. Against a large project's tier it is critical,
  in the risk matrix after NIST SP 800-30 Rev. 1
  ([the severity](README.md#severity)).

What one machine keeps or how the internet reaches it never raises it nor
its severity: it is about the project, said at the project's
`administrators` line -- once in a run of `atomos validate` of the whole
project, however many machines raise it -- naming the owner, the project's
people and machines and its tier:

```text
warning[sole-owner-at-organisation-scale]: ada is the one administrator who holds `full` of a project of 300 people at its sites and 60 machines -- large by the European Commission's measure: ...
```

Its facts, which an acknowledgement's digest binds, are the owner and the
tier, never the counts: a machine added lapses nothing, another owner or a
project grown out of the large tier does.

## Why it is held

With one owner, every version is published on that owner's signature
alone -- where several are, each wants a second one's -- and no count of
the velocity brake stops them: a burst of theirs is executed and alerted,
and only the recovery key's holder can close the alert, so no second
person looks at a version or a burst before it happens. And their key lost
or stolen is the project's whole administration: the recovery key aside,
nobody else can admit a new one. For a household that is a fair trade; for
a large organisation, whose work stops with its machines, it
is a single point of failure and of abuse.

## What to do

A second person makes their key, `atomos admin init <name> --mail
<address>`, and the owner admits it as a second owner, `atomos admin add
<name> --right full`, with the recovery key's signature: from then on
every published version, every release and every plan of the brake needs
both. A second administrator makes an image project a managed one, which
writes its Management Plane (`plane`), unless the team shares one identity
([the shared project
key](../../manual/src/concepts/the-management-plane.md#the-shared-project-key)).
Where the project has one person who can administer it, acknowledge
the warning once, in the project's `acknowledge`, with the reason:

```yaml
acknowledge:
  - warning: sole-owner-at-organisation-scale
    digest: 7c3dd07a74e048e7f45e77a4df0053400e4c1e4a20ab9b0d8f0d43dd87bac652
    because: one person administers; a second owner is hired in the spring
    expires: 2027-06-30
```
