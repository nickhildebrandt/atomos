# unbuilt-roles

**The project's roles give nobody anything yet.** ·
Category: not built yet · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The project writes `roles` -- what its people may use -- and one of them
is held by nothing yet: in a project a plane manages, no role holds
anybody, and in one it does not, a role without `sign_in` gives nobody
anything. Said at the first such role.

## Why it is held

Permissions arise only in configuration (Q-356): a role is declared in the
project's file. Of the kinds of thing a role permits only signing in is
built -- a role's `sign_in` and `groups`, which each machine it names
carries in its table of who may sign in
([the rules](../schema/rules.md#roles-and-groups)); dashboards and an
application's data, metrics and logs (M7.6) and printing (M12.2) are not.
Where a plane runs atomos Identity a person is to hold a role because
Identity assigns it to a group the person is in, at run time and never in
the YAML, and those assignments are not built either (roadmap M6.10):
there a role's `sign_in` admits nobody yet, and on a machine it names
administrators alone sign in, where root is theirs and the way in is
shown their key -- which the login screen is not yet. A role written and
then held by nothing is a decision made silently unless it is said.

Nothing is opened in the meantime: a role held by nothing gives no person
anything they would not have without it, and the administrators' rights
are the administrator list's alone, never a role's (Q-482). Where a plane
runs Identity, a role that names a machine closes it: every person the
machine let sign in by its default -- on an image with a person's
session, every person of the project -- is refused there until
Identity's memberships reach it, and its administrators alone sign in.

## What to do

Acknowledge it in the project's file, once, for every machine: the
catalogue is checked as it is written -- each role named once, by the
grammar of names and by no word of the administrators' rights, each place
and group it names one the project has -- and it is held once Identity
assigns roles and a kind of thing the role permits is built. Or give the
role a `sign_in` in a project no plane manages, or take it out until
then.

```yaml
# atomos.project.yaml
acknowledge:
  - warning: unbuilt-roles
    digest: <the digest its refusal says>
    because: Identity's assignments and what a role permits are not built yet
```
