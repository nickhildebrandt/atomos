# unbuilt-roles

**The project's roles give nobody anything yet.** ·
Category: not built yet · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The project writes `roles` -- what its people may use -- and nothing holds
a role yet: no person has one, and none of them gives anybody anything.

## Why it is held

Permissions arise only in configuration (Q-356): a role is declared in the
project's file, and a person is to hold it because atomos Identity assigns
it to a group the person is in, at run time and never in the YAML. Neither
half is built: Identity's assignments (roadmap M6.10), and every kind of
thing a role permits -- dashboards and an application's data, metrics and
logs (M7.6), printing (M12.2). A role written and then held by nothing is
a decision made silently unless it is said
([the rules](../schema/rules.md#roles-and-groups)).

Nothing is opened in the meantime: a role written gives no person anything
they would not have without it, and the administrators' rights are the
administrator list's alone, never a role's (Q-482).

## What to do

Acknowledge it in the project's file, once, for every machine: the
catalogue is checked as it is written -- each role named once, by the
grammar of names and by no word of the administrators' rights -- and it is
held once Identity assigns roles and a kind of thing a role permits is
built. Or take the `roles` block out until then.

```yaml
# atomos.project.yaml
acknowledge:
  - warning: unbuilt-roles
    digest: <the digest its refusal says>
    because: Identity's assignments and what a role permits are not built yet
```
