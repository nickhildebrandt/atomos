# brake-raised

**A limit of the velocity brake is raised above atomos's default.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding),
the project's file, naming the limit, by its field and window, as its subject.

## What it says

The project's `brake` block writes a rate above atomos's default for its
class: how many acts of one class one administrator may make in an hour or
a day before the next is past it -- blocked where its administrator holds
no `full`, and where they hold `full` done all the same, recorded as
exceeded and said at the highest priority, as no count blocks an owner
([decision 0097](../decisions/0097-the-velocity-brake.md), [decision
0418](../decisions/0418-every-act-on-its-actor-s-permission-alone.md)). Said at the rate's line,
naming the class, the window, the rate written and the default, by every
command that reads a machine of the project -- once for each limit raised,
whose subject is its field and its window, `brake.device_admissions per
hour` say: a field writes a rate for each window, each a limit of its own,
and a reason for the hour's never answers the day's.

## Why it is held

The brake is what stops a stolen key of narrower rights, or a script gone
wrong, before it adds fifty administrators or deletes every backup, and what
raises the alarm when an owner's key does the same: the limits are how much
is done before anything stops it or every administrator is alarmed. A limit
raised lets that much more through unseen, on every machine that counts the
class. Lowering a limit is never warned of.

## What to do

Leave the default, and approve known bulk work as a plan instead:
`atomos publish --planned`, then `atomos approve --machine <name>` signed
by two administrators -- or the one, where the project has one -- names
exactly the acts it lets pass. A raised limit takes effect on a machine
only once the version raising it was admitted under the old limits, with
four eyes. Where the project's ordinary work really is above the default,
acknowledge the warning in the project's `acknowledge` with the reason,
naming the limit's field and window; it is said with it, as acknowledged,
at every build:

```yaml
acknowledge:
  - warning: brake-raised
    subject: brake.device_admissions per day
    digest: <the digest its refusal says>
    because: the help desk admits a class of forty laptops on the first day of each term
```
