# 0388 -- atomos Identity's directory model

**Date:** 2026-12-25 · **Status:** accepted (the coordinator, 2026-12-26,
on the review of the block identityowner, roadmap M6.10: a withdrawn role
ends its assignments, read and confirmed before they end; a name an image
comes to use is refused while held, naming the two remedies); taken where
the rulebook was silent, under the owner's Q-356, Q-346 as changed on
2026-12-22 and roadmap M6.15 as changed on 2026-12-22 · **Paragraphs:**
§5, §5d, §7a rule 17, §12b

## Context

atomos Identity owns four kinds of runtime data (Q-356): people, groups,
devices and assignments to roles. Rights arise only in configuration: a
role is the configuration's, and a group has no right until a role is
assigned to it. Identity is written new under Apache-2.0 (Q-346 as changed
on 2026-12-22); Kanidm is studied, never copied, and its directory engine
-- entries of attributes and values -- is not Identity's (decision 0230,
DDS-011 and DDS-012). Roadmap M6.10 asks for the model: the role
catalogue, referential integrity, and the names images use for system
accounts refused. Nothing of Identity was built; [decision
0280](0280-atomos-identity-written-new-from-the-standards.md) lays out its
crates, `atomos-identity` the engine with no input or output, and this
model is that engine's directory.

Three things had no answer written down. Who a role is assigned to: Q-356
says "a group ... has no right until it is assigned a role", and the owner
changed roadmap M6.15 on 2026-12-22 to "persons assigned to roles in the
runtime data through Identity groups". What becomes of a reference when
what it names goes. And where the names of an image's accounts come from:
no record of a build listed them, and the configuration's own lists of
atomos's service accounts are kept by hand and incomplete.

## Decision

**The engine.** `atomos-identity` is a leaf of decisions with no input or
output. Every act is a value, `Act { actor, operation }`, with one
variant of `Operation` for each act and one function deciding it: from the
store's records and the act to an `Outcome` -- every change, in the order
a store makes them -- or a `Refusal` naming the one rule it breaks
(`Rule::word`: `identifier-used`, `name-held`, `system-account`,
`system-account-held`, `withdrawal-unconfirmed`, `mail-held`, `device-name-held`, `no-such-person`, `no-such-group`,
`no-such-device`, `role-not-in-catalogue`, `still-active`, `unchanged`).
A refused act changes nothing. `decide` is the decision alone, a preview;
`apply` has the store make the outcome's changes together. `held_roles` is
the one query of what a person holds. The actor is
carried, never judged: whether an actor may ask an act is the management
API's, by the administrators' rights and the scopes (decision 0096).

**The records.**

- A **person**: an account name, a display name, a mail address or none,
  and a life cycle, `active` or `disabled`.
- A **group**: a name, persons alone as its members (a `Membership` names
  a group and a person, so no group can be a member), no nesting and no
  rule that computes members.
- A **device**: a name and the person it belongs to, or nobody (Q-486,
  Q-487); its register, compliance and approvals are roadmap M6.11's.
- An **assignment**: a role of the catalogue given to a group. Groups
  alone are assigned roles, so a person holds a role in one way only, by
  a membership, and an access review reads one relation.

Each person, group and device is kept under a 128-bit identifier the act
that adds it carries, never under its name: a name is given again once its
holder is removed, and an entry of the ledger, a token's subject or a
provider's SCIM record (RFC 7643 section 3.1) must not come to mean the
next holder. Carried by the act, the same acts played again make the same
directory. One identifier names one record of any kind, and is never given
again once its record is removed: the store keeps every identifier it ever
held (`Store::used`).

**Names.** A person's and a group's name are one namespace, as a machine's
account and its own group are one: the one grammar of names
(docs/schema/rules.md), 32 characters at most, read by the configuration's
reader, and never beginning with `atomos-`: what atomos names itself is told
apart by its spelling (rules.md), so no person or group is named as an
account atomos makes, today or in a later image. A device's name and a
role's are the grammar's, 63 at most; devices' names are a namespace of
their own. A display name is one line -- no control character, no line or
paragraph separator, no space but U+0020 and none at either end, none of
Unicode's bidirectional controls (UAX #9), so that a name is shown in the
order it is stored -- 256 characters at most. A mail address is the configuration's
grammar, held by one person, compared with its letters in lower case.

**The published configuration.** `Published` holds the role catalogue --
read from the project's `roles` (roadmap M3.34) by `Catalogue::of` -- and
the names the project's images use for their accounts and groups. A
directory begins from one (`Memory::new`), so that no record is ever
written before the directory knows the roles it may assign and the names
it may not give. Taking a new one is an act of its own, `publish`, and
the decisions read the catalogue and the images' names from that one
record (`Store::published`), never from a second answer a store could
keep apart from it. A publish is refused as `unchanged` where it is the
one taken last. It is refused while a person or a group holds a name its
images use (`system-account-held`), naming each, and the rule names the
two remedies: remove that person, once disabled, or that group, or the
package that makes the account. A person keeps their name until a rename
is an act of its own (Consequences).

A publish ends every assignment of a role its catalogue lacks and says
one finding for each such role, `RoleWithdrawn`, with every group it was
assigned to: one finding per cause, proportionate. Ending them is a
destructive change, so the act confirms it as `atomos restore --confirm`
confirms what a restore destroys: without its `confirm`, a publish that
would end an assignment is refused (`withdrawal-unconfirmed`), naming
each assignment it would end, role and groups, and changes nothing.
`atomos publish` asks the same decision before it signs (roadmap M9), so
that a configuration Identity would refuse is never published and
Identity's catalogue never stays behind the configuration's; its preview
shows the operator each assignment a withdrawal ends before signing, a
stated requirement of M9's row, and until that preview exists `atomos
publish` says each assignment a withdrawal ends and takes it only with
the option that confirms it.

**System accounts' names.** The build records in each image's manifest
every account its `/etc/passwd` and every group its `/etc/group` defines,
read from the finished tree by `atomos-accounts` (decision 0290), and every
user of the moment a service unit runs as (`DynamicUser=yes`), by its
`User=` or the unit's name without instance and type -- `runner` for the
template `runner@.service`, as systemd names it -- which no database
lists and systemd takes an existing account of the same name for
(`accounts.passwd`, `accounts.group`, `accounts.dynamic`; REQ-BUILD-716). The union over the
project's images, in lower case, is `SystemAccounts`: no person or group
takes one of those names, whatever the case of its letters
(`Debian-exim` and `debian-exim`). The set is the images' own, never a
list kept by hand.

**Referential integrity.** A membership names an existing person and
group, an assignment an existing group and a role of the catalogue, a
device's owner an existing person. A removal ends every reference to what
it removes in the same act, each listed among the outcome's changes before
the removal itself: a group's memberships and assignments; a person's
memberships and their devices' ownership. A person is removed only once
disabled, so that losing every role is its own act first. An act that
would change nothing is refused (`unchanged`), so the ledger records only
changes.

**The store.** `Store` is the reads the decisions need and one write,
`commit`, which makes an outcome's changes all or none. `commit` takes a
`Decided`, which only `apply` makes, from the outcome it has just decided
on the same store: no outcome decided on other records, an earlier preview
among them, is ever made. `Memory` keeps the records in memory, for the
tests and a preview.
PostgreSQL's store (roadmap M6.9) holds the same invariants by
constraints, so that a store written another way cannot hold what the
engine refuses:

- a table of names held by persons and groups together, unique, the
  images' names among them under a holder of their own, so that the
  uniqueness alone refuses a person or group named as a system account;
- an act's reads and its commit in one transaction, serialisable, so that
  no concurrent act makes its decision stale, a conflict retried as a new
  decision;
- `persons`, `groups` and `devices` keyed by their identifier, every
  identifier ever issued kept in a table of its own, unique, which no
  removal deletes from;
- a unique index on the folded mail address, and on a device's name;
- memberships with foreign keys to a person and a group, assignments to a
  group and to the catalogue's table of roles, a device's owner to a
  person, every one `ON DELETE RESTRICT`, never `CASCADE`: the engine lists
  every reference it ends, and the ledger records each;
- the statement that removes a person removes only a disabled one
  (`WHERE life_cycle = 'disabled'`), and says so when it removed none.

## Alternatives

- **Roles assigned to persons as well as groups.** Two ways for one
  thing, and the owner's change of roadmap M6.15 names groups. A person
  alone in a role is a group of one.
- **Names as the records' keys.** One type fewer; a removed person's name
  given again would inherit every reference made to the first holder
  outside the directory.
- **Refusing a removal that leaves a reference.** Every removal of a
  person in groups would need its memberships ended by hand first; the
  outcome lists them instead, and the brake on mass changes is roadmap
  M6.18's.
- **Keeping assignments of a withdrawn role, said but inert.** A record
  that grants nothing and names nothing the configuration defines; when
  the role came back under the same name it would grant again without
  anyone having assigned it.
- **Refusing a publish until acts have ended a withdrawn role's
  assignments one by one.** Each would be counted by M6.18's brake, but a
  role renamed in `roles` would need as many acts as it has groups before
  the configuration could be taken; the confirmation names every one of
  them at once instead.
- **Taking a publish whose images use a held name, and disabling its
  holder.** The configuration would disable a person without an act
  asking it; a rename act (M6.14, M6.27) is the remedy that keeps the
  person, and until it exists removal or the package are the two.
- **The system accounts from the configuration's lists**
  (`atomos_config::accounts`). They hold eight of atomos's service
  accounts by hand while the modules make about twenty, and none of the
  packages an application adds.
- **An empty published configuration before the first publish.** Every
  name would be free until then: a person named `root` taken, and every
  publish refused after it.
- **Nested or dynamic groups.** Neither is decided (evening item 15.8,
  Q4); a dynamic group is a rule and belongs in configuration (Q-356).
  The membership's type keeps nesting out; a later answer adds a kind, it
  does not change this one.

## Consequences

The engine is pure and its rules are types and one function per act:
`atomos-identityd` (roadmap M6.6) reads the published configuration and
the images' records, and the management API (M9.17) turns each request
into an act. A person's account name is fixed once added: the home
dataset and a machine's account are named by it (roadmap M6.14, M6.27),
and a rename is an act of its own when those can follow it; until then a
person whose name an image comes to use is removed, or the package that
makes the account left out. Externals
with a sponsor and an end date are roadmap M6.25's, invitations M6.26's,
credentials M6.6's, and the ledger's records of acts M6.16's on
`atomos-ledger` (decision 0307).
