# Migrations: the state a module keeps, and how it moves

A machine's state outlives its image. A pool keeps a database's files, an
etcd cluster keeps Kubernetes' objects, an S3 store keeps its blobs in an
encoding, and the next image may need any of them in another form. atomos
moves that state forward with one mechanism for atomos and every module:
**migrations**, declared as data by the module that owns the state, composed
into a plan by the planner, and carried out by the executor. This page is the
artefact a module declares (roadmap M16.1); the planner (M16.2), the
[simulation](migration-simulation.md) (M16.12) and the executor (M16.7) are
built on it. The design and
its prior art are the research `atomos-migrations.md`, sections 2.2, 2.3 and
2.10; the code is `atomos_modulekit::migration`.

## Why the state is migrated by a plan, and never by a service

Three failures recur wherever fleets are upgraded, and each rule below answers
one of them.

- **A migration that runs inside a service's own start.** During a rolling
  update the first new instance rewrites shared state while old instances
  still serve it. Nobody planned it, nobody can halt it, and nothing says where
  it stands when it fails. atomos therefore never lets a service migrate on its
  own: a module declares what its application does at start, and the planner
  runs the migration as an explicit step (rule 6).
- **An irreversible step before the fleet has proven the new code.** If a
  faulty version has already converted the data, the next version cannot fix
  it, because it can no longer read the old form. Every irreversible step
  therefore waits for **finalisation**: the recorded moment when every member
  of a group runs the new version and the observation window has passed (rule 3).
- **A promise nobody measured.** "Zero downtime" is the most common claim in
  upgrade notes and the least often checked. A migration may call itself
  invisible only when a stage-3 test shows it under load, and otherwise the
  plan says pause or outage (rule 4).

## The vocabulary

| Term | Meaning |
| --- | --- |
| **Component** | The software whose state a migration changes: atomos's release, OpenZFS, a module's own schema. One module owns each, under one name across all modules. |
| **Generation** | A component's state format version: one to three numbers (`13`, `1.34`, `3.5.32`), only ever rising. It is written as its upstream writes it, so `13` and `13.0` are two generations, and a component keeps to one spelling. It is read by the component's carrier, the one reader (see "The generation vector"). |
| **Scope** | Where the state lives: a unit (a machine, a pod), a consistency group (a CloudNativePG cluster, an S3 store, etcd, a VRRP pair, a service's replicas) of a stated number of members, a cluster, a site, a project. |
| **Shape** | How the migration runs: `rolling`, unit by unit; `collective`, once for the whole group, either online or `exclusive` with every member stopped; `background`, a throttled conversion while the store serves. |
| **Phase** | When it runs: an `expand` is compatible with the generation before and runs before or during the roll; a `contract` and a `convert` run after finalisation. |
| **Reversibility** | What can be done about it afterwards: `compatible` (the old generation still reads the result), `checkpointed` (restored if the trial falls back), `snapshotted` (a snapshot taken first, restored on failure, then fixed forward), `irreversible`. |
| **Impact** | What it does to availability: `invisible`, `pause` (one instance, for a modelled or measured range of time), or `outage` (the service is unavailable). |

## The declaration

A module declares, in Rust, through `Module::migrations`:

- its **components**, each with its step rules (`Component::new`, with its
  row of `atomos_modules::generations`), where a build carries it
  (`Component::carried_by`, see "The generation vector") and, where its
  module pins one release of an upstream project, that release
  (`Component::pinned`, a `Pin` naming the constant the module builds from
  and the first generation atomos shipped);
- the **migrations** between each component's generations, declared on the
  component they migrate, so a migration of a component nobody declared
  cannot be written;
- the **applications** it wraps, and what each does when it starts;
- the **isolation** of each role it owns (see "Isolation" below).

A migration has every field of the research's section 2.3: the component, its
`from` and `to` generations and its name; its trigger (`version`, a `topology`
fact such as "the storage machines changed the stripe", or a `feature`); its
scope, shape, phase and reversibility; its preconditions; its steps, each an
operation with a time limit; the checks that verify it; its impact; and its
failure policy. Its identifier is assembled from those fields as
`<module>/<component>/<from>-><to>/<name>`, so the identifier and the fields
cannot disagree.

### The rules a declaration keeps

A declaration that breaks a rule is refused as it is declared: the component
keeps the refusal with the line that declared it, and the registry reports it
(`migration-declaration-refused`, below). A migration that exists has
therefore passed all of them, and no part of atomos ever sees one that has
not. Some rules hold by construction, since what breaks them cannot be
written. The numbers are those of the research's section 2.3.

1. **Steps are operations, not scripts.** A migration moves forward, from a
   generation to a later one, and has one step at least. A step is one of a
   closed list of operations that atomos implements and tests once: `drain`,
   `cnpg.switchover`, `cnpg.major_upgrade`, `cnpg.backup`, `sql.apply`,
   `zfs.snapshot`, `zfs.rollback`, `zpool.raise_compatibility`,
   `k8s.storage_version_migration`, `s3.recode`, `vrrp.demote`, `image.hop`
   and `job.run`. `job.run` is the one general operation: it runs a
   third-party application's own migration command, pinned by image digest,
   under the application's migrator role. A migration that contains one is
   snapshotted, and the snapshot is its first step. A snapshotted migration
   that rewrites a database -- `sql.apply`, `cnpg.major_upgrade`, `job.run`
   -- begins with `cnpg.backup`, the database's own backup with its WAL
   position: a database is restored by point-in-time recovery, never from a
   ZFS snapshot of an instance's volume. What a migration's leading steps
   save is read by the same type that builds a foreign image's snapshot
   (`SnapshotFirst`), so there is one meaning of "a snapshot first".
2. **Progress is marked on the data.** An operation that rewrites state marks
   what it did where the data is: a ZFS user property, a row of the schema's
   migrations table, the form recorded in each blob row, a pool's own
   `compatibility`. A restore then takes the mark back together with the
   data. An operation atomos implements knows its mark; `job.run`, whose
   command atomos does not know, names its marker, and one without it cannot
   be written. A marker names a *form*, never a version number
   (CONTRIBUTING §13a).
3. **Irreversible means after finalisation.** An irreversible migration is a
   contract or a convert, never an expand.
4. **Invisible needs proof.** `invisible` names the stage-3 claim that runs
   the migration under load with no failed request. It is accepted only where
   at least two instances of the state serve, a group of two members or more,
   and only when the migration is rolled or runs online. A cluster is no
   such group: it may run on one server (Q-580), so a migration of a
   cluster's state declares its pause or outage.
5. **No step without a limit** (decision 0051). A step cannot be written
   without one, and a limit of an hour or more states its reason.
6. **No migration in a service's own start.** An application that migrates
   when it starts is declared with how that is switched off, or as
   unavoidable (see "Applications, and foreign images" below).
7. **DDL only through `sql.apply`,** in the lock-light forms of
   [the database standards](../database/access.md); it belongs to an expand
   or a contract, never to a convert.

Two more hold beside them:

- **What fails is decided in advance.** On failure a migration is undone
  (only where it is compatible or checkpointed), restored from its snapshot
  (only where it is snapshotted), or held. There is no "continue".
- **The shape and the impact agree.** An exclusive collective migration stops
  every member, so it is declared as an outage. A background migration is a
  conversion after finalisation, so its phase is convert.

The research's rule 8, no version field in atomos's own state, is
CONTRIBUTING §13a's, and holds of atomos's formats, not of a declaration.

### The rules over every declaration of a build

Some faults appear only when all the modules' declarations are put together.
The module registry checks them when it is made and refuses itself if any
fail, just as it refuses `after` lists that go round in a circle. Because both
`atomos validate` and `atomos build` make the registry, both stop with
`error[<rule>] <file>:<line>: ...` at the line that declared the fault. A
finding is an error, never acknowledged, and one cause gives one finding: a
component declared a second time is that finding alone, and its own
migrations are not checked besides.

These findings are faults in atomos's own code, as a cycle of `after` lists
is, and not statements about a project's configuration. In the terms of
[decision 0154](../decisions/0154-one-taxonomy-of-findings.md) they are of
the kind *refused*: they stop every build and nothing acknowledges them. They
are therefore no entries of the configuration's catalogue of findings, which
holds what a configuration describes and may acknowledge with a reason.

| Rule | What it holds |
| --- | --- |
| `migration-declaration-refused` | Every declaration keeps the rules above; one that does not is named with its reason. |
| `migration-component-declared-twice` | A component's state has one owner. |
| `migration-role-declared-twice` | A role's isolation is declared once, by the module that owns the role. |
| `migration-declared-twice` | One migration, one identifier. |
| `migration-edge-claimed-twice` | One migration of a component for each edge and phase: two expands of one edge, or two contracts, or two converts, would run in an order nobody declared. |
| `migration-edge-refused` | No migration crosses an edge that the component's step rules refuse. |
| `migration-edge-missing` | From every generation the declarations name -- those the migrations go from and to, refused ones among them, and a pinned component's first generation -- the newest one is reached; where it is not, the missing edge is named. A refused declaration that goes forward bridges its generations, so that it is its one finding. |
| `migration-contract-without-its-expand` | A contract that names the expand it completes names one of its own component. A contract that completes no expand -- a field no longer written, taken away -- names none. |
| `migration-contract-before-its-expand` | That expand comes at the contract's edge or an earlier one: expand, migrate, contract, as the database standard orders them (`docs/database/access.md`). |
| `migration-application-without-its-job` | An application whose migration on start is switched off is migrated by the module's migrations of the name it gives, with its command as a `job.run` (rule 6); otherwise nothing would migrate it. |
| `migration-shipped-generation-not-newest` | A pinned component ships the newest generation its declarations name -- the first it shipped and every generation its migrations, refused ones among them, go from and to. A raise of the pin within a generation (a patch release) is asked nothing; a raise across one is refused until the migration to it is declared, and a migration declared before the raise that ships its generation is refused too. A pinned release its carrier reads no generation from, or a pin with no carrier, is named. |
| `migration-upstream-without-its-claim` | Every migration of a pinned component, an upstream's release, names a claim among its checks: the claim of the machine its stage-3 test runs on data of the generation before (see "Upgrade paths" below). That the claim exists, and is that test's, the rule does not see. |

Some faults are not on this list because they cannot be written at all. A
migration of a component its module does not declare cannot be written,
since a migration is declared on its component. An application that migrates
on start without saying how that is switched off cannot be written, because
`Start::Migrates` requires the declaration. Cycles between generations cannot
occur either, since every migration moves forward. The order and
reachability over migrations are computed by atomos-graph (decision 0159).

## Upgrade paths: a raise brings its migration and its test

Every component follows the newest stable release of its upstream, with its
fixes: watched, built, all of atomos tested, migrated where needed, released
(the owner's decision D-20261224-0130-2). "Migrated where needed" is held by
the two rules above, so that a block cannot raise a component across a
generation alone:

1. A module that pins one release of a component in its code declares it
   with `Component::pinned` and that release -- for OpenZFS, `zfs`'s
   `VERSION` itself, which a test of the module holds; k3s the same way once
   its module ships it -- so that raising the pin raises the generation a
   build ships. That generation is read from the pinned release by the
   component's carrier, the same reading as of the installed package's
   version, so that what the rule checks and what a machine carries are one
   generation. Its first generation stays as written. A PostgreSQL major is no such pin: it is each cluster's, raised only by a
   planned major upgrade and never by an atomos release (DAS-1300); and
   etcd ships inside k3s with no pin of its own. Their carriers (M5.9,
   M16.13) model them; the rows of the table below hold their step rules,
   and a test plants a raise for every row at each granularity a carrier
   reads, which the rule refuses.
2. A patch release keeps the generation and is asked nothing.
3. A release of another generation is refused when the registry is made --
   by every `atomos validate`, every build, and every test that makes the
   registry -- until the block that raises it declares the migration to it,
   with a claim among its checks.
4. What the rules cannot see is the block's to write and the review's to
   hold. The migration's steps follow the upstream's own procedure: k3s one
   minor at a time with the Kubernetes storage-version migration; `zpool`
   features raised only after bless, the pool's `compatibility` pinned to the
   fallback slot (M16.16). The claim is the one its stage-3 test runs on data
   of the former release (roadmap M16.13): a machine of the former release
   filled by the module's fixture, updated, and its data compared with the
   same fixture read on a fresh installation of the new release; then the
   fallback forced before bless and the data compared again. Until stage-3
   claims have a registry (M16.13), the rule checks that a claim is named,
   and its name against nothing.

atomos's own components pin nothing: before 1.0 their
forms break freely (see "Before 1.0"), and from 1.0 their readers read every
earlier form.

## Step rules and mixed generations

How a component's generations may follow each other is decided by its
upstream software, not by a project. atomos keeps these facts in one table in
code, `atomos_modules::generations`, and each row cites the upstream
statement it follows.

| Component | Skipping | Mixed | Source |
| --- | --- | --- | --- |
| atomos's release | one-step | n-minus 1 | today the Debian release a root is laid from, read from the major version of its `base-files`: Debian 13's release notes, 4.2.1, upgrades only from Debian 12; the mixed window is atomos's own |
| Kubernetes minor (k3s) | one-step | n-minus 1 | Kubernetes' version skew policy; k3s's manual upgrades |
| etcd minor | one-step, 3.6 only from 3.5.32 | n-minus 1 | etcd's upgrade guides |
| PostgreSQL major | free | none | `pg_upgrade` from 9.2; replicas stream from a primary of their own major |
| OpenZFS | free | n-minus 1 | zpool-features(7): new features stay disabled until the pool's compatibility is raised; the mixed window is atomos's own |
| atomos's own components | free | n-minus 1 | CONTRIBUTING §13a and Q-583, binding from 1.0 |

- **Skipping.** `free` lets a step jump straight to any later generation.
  `one-step` makes a unit pass through every published generation in turn.
- **Floors.** A floor names the least a unit must run before it may take a
  given generation.
- **Denied generations.** A denied generation is never the end of a step,
  and carries the upstream advisory that explains why. A `free` component
  steps over it; a `one-step` component cannot, so its road ends before it
  until a later generation is published and the denial is lifted.
- **Mixed.** `n-minus k` lets the members of a group run up to `k`
  generations apart while a rollout moves them; `none` keeps the whole group
  on one generation.

## The generation vector

A component's generation is read from where its build carries it, and the
component declares that place: its **carrier**
(`atomos_modulekit::migration::vector::Carrier`). Today every carrier is a
package, with how many of its upstream version's leading numbers make the
generation: atomos's release is the major of `base-files` (13.8 is 13),
OpenZFS the minor of `atomos-openzfs` (2.4.5 is 2.4). A Debian epoch and
everything after the leading numbers are left out. A version with too few
leading numbers is refused, naming the component, its carrier and the
version.

The **generation vector** of a build is the generation of each declared
component that it carries, read from the packages its record names
(`atomos_engine::recorded::Head::generations`). A component the build does
not carry is absent: a machine without a pool has no OpenZFS in its vector. The
vector is the one reading of generations; nothing else derives one from a
version, a Debian release's name or a build date.

`atomos publish` chains a machine's versions by the vector's entry for
atomos's release (`publish/store.rs`): each kept version's generation is
read from its record, and the skipping of atomos's release's row in
`atomos_modules::generations` decides which barrier a version requires. That
row is the only place the rule is written down, and the `updates` module
declares the component and its carrier. The chain reads that row's skipping
alone, so a floor or a denied release on it would go unread: atomos does
not compile if that row has one. A version that carries an older release
than a version kept before it is refused: a release never goes back. When atomos
leaves Debian (decision 0300), the entry is read from the composition record
(decision 0264) instead of `base-files`; only the carrier changes, not the
rule or the chain.

## Applications, and foreign images

A module that wraps an application which migrates on start says so, and says
how that is stopped:

- `disabled_by` an environment variable or a flag, naming the module's
  migrations that run the application's command as a `job.run`: the planner
  (M16.2) starts the application with the switch and runs those migrations
  instead, and the registry refuses a module that declares none
  (`migration-application-without-its-job`);
- `unavoidable`: nothing stops it, so every version change of the application
  is the whole group stopped, with a snapshot first.

A **foreign image without a module** has no contract, so atomos cannot know
whether its version change migrates data. Its project writes an update
strategy for each application, either `one-at-a-time` or `stop-all`, and there
is no default: the project's configuration refuses an unwritten one as
`choice-not-written` when it is settled (Q-603, decision 0100; the field is
roadmap M5.87). A module that declares the contract replaces the choice.

Every change atomos has no contract for begins with the same steps, which one
constructor (`SnapshotFirst`) builds:

- a ZFS snapshot of the application's volumes;
- a CloudNativePG on-demand backup of its database, together with the WAL
  position it is restored to by point-in-time recovery; its time limit is
  modelled, and the planner sizes it to the database. A database is never
  restored from a ZFS snapshot of an instance's volume.

The change is therefore snapshotted by construction, and on failure that
snapshot is restored. What the application keeps -- volumes, a database --
is today said by the planner that asks; once workload entries exist (roadmap
M5.87) it is read from them, so that no caller can leave a snapshot out. Its impact is a pause when instances are replaced one at
a time while another serves, and an outage when all are stopped or there is
one instance alone; it is never invisible, which only a module's tested
contract can claim.

## Isolation: how a unit leaves a role's service

A rolling migration takes one unit out of service at a time. No request
arriving at a unit is necessary for that, but not enough: a drained node can
still hold leases, replication roles and jobs. A unit is therefore isolated
only when, for each role it holds, that role's isolation has completed and
been verified, and it counts again only once its rejoin is verified as well.
The module that owns a role declares this row for it, as data
(`atomos_modulekit::migration::isolation`): the role, the isolation, what
verifies it, and what verifies the rejoin. A role that never rejoins, such
as a replaced instance, has no rejoin.

| Role | Isolate | Verified by | Rejoin |
| --- | --- | --- | --- |
| Kubernetes node | `drain` | no evictable pod left | `Ready`, its claims hold |
| CloudNativePG primary | `cnpg.switchover` | the replica promoted | streams with no lag |
| S3 storage server | `s3.drain` | no write in flight | its inventory reconciled |
| etcd member | `etcd.leadership_transfer` | another member leads | healthy, caught up |
| Lease holder | `lease.release` | another holder | -- |
| VRRP router | `vrrp.demote` | its partner is master | -- |
| VM-set instance | `replace` | the replacement ready | -- |
| VM with a zvol | `move` | it runs on the target | -- |

The executor admits a unit and runs these isolations (M16.7); the isolations
themselves are roadmap M16.9's. The test component
`atomos-test-generation`, whose replicas are drained and count again once
they roll under load with no failed request, comes with its first caller,
the rehearsal of M16.3 (it left atomos-modules on 2026-12-29, having none;
its text is kept as a patch the rehearsal's brief names). The
modules that will hold the roles (k3s, CloudNativePG, the S3 store)
declare theirs as they are built.

## Phases against finalisation

```text
 generation N-1                                                    generation N
 ------------------------------------------------------------------------------>
 | expand      | roll: unit by unit, N-1 and N   | observation | finalise |
 | (compatible | side by side within "mixed"     |   window    | (record) |
 |  with N-1)  |                                 |             |          |
                                                                 | contract, convert,
                                                                 | background
                                                                 | (may be irreversible)
 <-------- a faulty N is fixed by N+1, ------------------------>|<- a fix works with
           which still reads and writes N-1's form              |   the new form
```

## The planner

The planner (`atomos_migrate::planner`, roadmap M16.2) is a pure function. It
reads three things: the fleet as observed, the signed target and the
modules' declarations. From them it returns either a plan or the reason
there is none.

- **Observed.** Each machine has the version it runs, its generation vector,
  the bindings it holds and its place: site, cluster, role (server, agent or
  alone), and whether it is a machine of the plane. Each consistency group
  has its component, its members, the generation it made effective and, for
  a database cluster, its primary.
- **Target.** The releases a machine may stop at, each with the vector its
  build carries; the last of them is the target. Also the bindings the
  target's images need, the sites in order, the applications of foreign
  images that change, and whether the update is automatic.

The same inputs give the same plan, byte for byte, whatever order they are
given in. The plan is a graph on atomos-graph: each instance is bound to its
subject (the fleet, a machine, a group or an application) and is one act,
with the impact it has and whether it can be undone. Each edge says why one
instance follows another.

### Paths

Machines that share a group of two members or more move together, as a
**cohort**. A cohort's path is the list of releases it stops at. A step from
one stop to the next must be allowed for every component the cohort carries:

- the component's step rules allow it, so one-step generations are visited
  in turn, floors hold, and no step ends on a denied generation;
- no declared migration of the component is crossed only in part. A step
  that skips over a declared migration's edge takes a declared direct edge,
  or it is not taken.

A target no path reaches is refused. The refusal names the component, the
two generations, and what is missing: the step rule that refuses the step,
with a denied generation's advisory, or the declared migration the step
would cross. The planner also refuses a target that has no release, a
member or primary that is not a machine of the fleet, a machine that runs
ahead of the target, and orders that contradict each other.

### Mixed windows

A group whose members would run further apart than its component's mixed
window can only take the step in an **exclusive pass**: all of the group's
members are stopped, moved and started together, which is an outage. Of the
paths that reach the target, the planner takes the one with the fewest
exclusive passes, and then the one with the fewest passes. When the path with
the fewest passes is a different one, the plan shows it beside the planned
one. So two invisible rolling passes are preferred to one exclusive pass,
and the administrator sees the alternative. A machine in no group skips as
freely as its rules allow.

### Order

- **Phases.** Every group's expands of its first pass lead the roll: they
  run before any machine of the fleet takes a release, in no wave, since
  an expand is compatible with the generation before it. A later pass's
  expands need the generation the pass before reached, so they come after
  that pass and before the first of the group's own members takes the
  pass's release. The group's finalisation comes after the last member;
  contracts, converts and background conversions come after the
  finalisation, and the next pass comes after all of it.
- **Inside a cluster.** Servers go before agents: an agent takes a version
  only after each server of its cluster has taken it, whatever cohort each
  moves in. A database cluster's
  primary goes last, after a switchover. The plane's machines go after every
  other machine of their pass, and the cohorts of the plane go last of all
  (Q-472, Q-511).
- **Sites.** Each pass moves the sites in the order the target gives them
  (Q-385).

### Foreign images

A foreign image without a module is changed by the strategy its project
wrote. `one-at-a-time` replaces its instances in turn (rolling), and
`stop-all` stops them all (exclusive). The class is at least a pause, and
an outage where all instances stop or there is only one; it is never
invisible. Its snapshot comes first, before any instance stops.

### The breaking-change check

An update is breaking, and needs its administrators' approval, when any of
these holds:

- it is not automatic: the administrators publish it;
- a machine's images need a binding it does not hold (a port, a pool, a
  secret, a partitioning);
- a step stops a group or an application (an outage);
- a step converts a group's state.

An automatic update (Q-381) runs only where none holds. decided.md lists the
new binding. The outage and the convert follow from Q-358 and Q-480, since a
convert cannot be undone and an outage is never automatic; the research adds
them (atomos-migrations §2.9). The plan names every reason it found.

### Its text and its digest

`Plan::canonical` writes the plan as one text, and the digest is that text's
SHA-256. The text starts with the approval and its reasons, then each
cohort's stops, exclusive groups and shorter path with its exclusive
groups, then each group with its members and, where derived, its budget,
then each instance (its
stage, subject, act, impact and whether it can be undone), then each edge
with its reason. The administrator's approval of a plan is bound to this
digest (M9.16).

The simulation of a rollout runs this planner (`atomos_migrate::planner::Composer`
behind the contract's `Planner`), and its schedule under the same
invariants (below).

### Budgets and admission

A group's budget is derived, never written (atomos-migrations §2.6;
`atomos_migrate::planner::budget`). What a group needs of its members is
its kind's own arithmetic, `Need`:

| Group | Needs | Budget |
| --- | --- | --- |
| A stateless service of `n` replicas | `max(1, ceil(minimum_capacity * n))` (decision 0084) | the most out that leave room for one more failure, at least one: `max(1, n - needs - 1)` |
| A CloudNativePG cluster | one, its primary | one at a time |
| etcd | its quorum, `floor(n / 2) + 1` | one at a time |
| The S3 store | all but its parity: one from three to seven machines (k+1), two from eight (k+2) | one at a time |
| A VRRP or Kea pair | one, its master | one at a time, the backup first |

The budget is the structure function's answer for the group (decision
0159): the most members out that still leave the group up with one more
failed, one at a time where nothing is left for that margin, and one where
the group can spare none -- its member's window is then its pause. For
replicas this is `max(1, n - needs - 1)`, one fewer than the formula
§2.6's table once wrote, `n - needs`: the section's own rule that every
budget leaves room for one unplanned failure takes that one back, and the
coordinator ruled on 2026-12-27 that the rule is kept -- at five replicas
needing one, three leave at once, not four. One
predicate, `Redundancy::admits`, asks every group of a set of units whether
they may leave together; a property test holds it equal to the structure
function's own answer on any group. The schedule asks it, and so will the
run-time admission of roadmap M16.9, which adds what only the running fleet
shows (a member down, a healing backlog: repair comes first).
`Redundancy::of` builds the groups from the observed ones; it is the place
the project model of dependency-model DM-d replaces. Where the
administrators accept an outage of a group (Q-607), its budget is its whole
membership. The accepted outage is an input of the plan
(`Target::accepted`): the plan carries the lifted budget and an `accepted`
line in its canonical text, so the approvals sign it with the digest, and
the breaking-change check counts it as an outage. A group the fleet does not
have is refused. An exclusive pass is not held back by the budget of the
group it stops for the members it stops -- their outage is the plan's own --
and for those alone: with a member of the group out that the pass does not
stop, the pass and that member are held to the budget as any other leave:
whichever leaves first, the other waits for room (REQ-MIGRATIONS-64, the
coordinator's ruling of 2026-12-30). The wait always ends -- a property holds
it from now and back from the deadline. Every other group of its members
still holds the pass back, and in every other pass the group's budget holds
as before. The budget oracles of the schedule's property test
and of the simulation's harness spare a group's own pass by the same rule: a
moment beyond the budget passes only where every member out is one the
group's running passes stop. Units that no budget or cap ever lets out
together, even with nothing else out, have no timetable:
`Unplannable::Refused` names them and what refuses them, and accepting that
outage or raising the cap is the administrators' to decide.

### The schedule

`schedule::schedule` lays the plan in time (Q-607; dependency-model §3.5).
With a deadline, it is laid from the deadline backwards, as late as the
budgets let each instance go: every unit's isolated window, the trial
included, ends by the deadline less a reserve and less the unit's repair
time. The list is roadmap M3.109's (`atomos_graph::Scheduler`), the shortest
first, the rule that serves a deadline; a unit leaves only where every group
of its admits it and its site's cap holds, and only wholly inside one of its
maintenance windows. A version that fixes a finding exploited in the wild
overrides the windows, never a budget. The slack is how long before the
first start it is now.

The list is held to the dependency-model lab's 20-unit rollout instance
(roadmap M3.109), frozen in the schedule's tests with CP-SAT's proven optima:
fed to the schedule's core directly -- its resources as budgets and a site's
cap -- it reaches both, 4,346 s from now and a slack of 13,399 s summed back
from the deadline, on the lab's own bound of 3,097 s. On the lab's 2,500-unit
instance the same list came 0.62 % above its bound (20,993 s against 20,864
s), the gap the lab accepted.

A negative slack is a real shortage. It is named by the deadline and every
budget, site cap and window that holds it back: each constraint that
refused an instance is lifted in turn and kept lifted where the shortage
remains, so that what is left is one cause, a fewest set; with that cause
lifted the filter runs again over the rest, round by round, until the
causes found, lifted together, end the shortage. Two groups each short on
its own are both named, not only the one whose lifting ends it last. Each
set is fewest by the runs made: a list schedule can grow longer where a
constraint is lifted (Graham's anomalies), so it is not proven fewest over
every schedule.
The groups among them are the blocking groups the executor's alarm names
(roadmap M16.7). The plan then shows the shortest it can do from now, every
budget kept. Without a deadline the plan is laid from now, the longest way
to the end first.

Beside every schedule stand its lower bound -- the critical path, and each
budget's and capped site's work over what it lets out at once -- and the
gap to it; for every unit's window -- a hop of its own, or an exclusive
pass from its stop to its start -- how many of each of its groups' members
are out at most meanwhile and whether the group still tolerates one more
failure ("during node b's window, etcd tolerates no further server failure",
§2.6; REQ-MIGRATIONS-65); and the units whose staged manifest expires before
their window and is pushed again first (decision 0078). No machine needs a
person at its start: none has a start PIN (decision
[0080](../decisions/0080-physical-access-and-the-pin.md), amended
2026-12-30), so a machine's restart is planned as any other's. Deadlines,
windows, caps and the accepted outages are handed in until roadmap M9.63
writes them in the configuration.

### Costs and impact

Every instance takes a range of seconds, never a point, with what it rests
on (`cost::Estimate`, §2.9): measured on the machine by its ledger, in this
project's rehearsal (M16.3), in atomos's stage 3 by a claim, modelled by its
module, or, where nothing was measured, the limit the plan bounds the wait
by (decision 0051) from nothing up. The schedule plans by a range's most.

`impact::impacts` says what the plan does to each service: invisible; a
pause, bounded by the longest window that takes its group below what it
needs -- a member another group's exclusive pass moves is out from that
pass's stop to its start; or an outage, from an exclusive pass's stop to its
start, a declared migration's or an accepted one -- each with its range and
its source, and every outage counted, those that overlap as one: the
members' windows inside their own group's pass are that pass's outage.

### Re-planning

A re-plan is to be held to the approved plan's impacts (Q-604): where
any service's class got worse, or a new outage appears, the rollout holds
for a new approval; reordering within the same class goes on. The
comparison and the hold are the executor's (M16.7): the comparison was
built ahead of it and, having no caller, left the planner on 2026-12-29;
it comes back with the executor from a patch the executor's brief
names.

### The ledger per machine

`atomos-machine-ledger` keeps a machine's path (update-compatibility §2.5):
a line per event -- a version written with its manifest's digest, the
machine leaving service for its hop, its trial, its blessing or fallback,
each conversion of its own state with its snapshot and result -- appended to
a log of the one engine, `atomos-ledger` (decision 0307). It is a crate of
its own on the engine and nothing from the build side, so that the
machine's updater writes it and the planner and the plane read it by one
format. Each field is a type that holds only its form -- a version, a
snapshot, a name in kebab case, a generation -- so that every entry made
reads back, and `Ledger::record` appends an entry only where `path` takes
it: an entry out of order is refused before it is written, and the log,
append-only, never holds what its readers refuse. `path` holds the events
to their order, and `isolated_windows` gives the planner the machine's
measured windows (`cost::Estimate::isolated`). It is no security anchor:
the TPM's counter and the proven manifest stay the anchors, and a
conversion is read from the data, never from the ledger alone. Which key
signs the ledger on the device is open: decision 0307 lets the TPM's signer
of roadmap M18.4 sign behind the engine's `Signer`, and a software key only
as the composite; no decision chooses between them for this log yet.

## The executor

The executor (roadmap M16.7; `atomos_migrate::executor`) is the reconciler
the simulation's contract describes: handed the signed plan, one
observation and a context, it decides the next admissible step and keeps
nothing it cannot derive again, as the device's updater goes on "where the
machine is" (decision 0098). So that a restart, a second incarnation or a
late observation cannot confuse it, every fact it decides by is one the
world shows.

**The per-unit state machine.** A unit goes along one line -- planned,
prepared, admitted, isolating, isolated, migrating, verifying, rejoining,
observed, done -- and leaves it by one of three exits (§2.7):

| Exit | From | Meaning |
| --- | --- | --- |
| released | admitted, isolating, isolated | given back before it migrated: nothing changed, it rejoins as it was |
| fallen back | migrating, verifying | its own boot assessment failed the trial before bless: it runs its previous generation and rejoins on it (Q-383, decision 0078) |
| held | migrating, verifying, rejoining | its wait ran out once it migrated: it stays out, its budget consumed, fixed forward by a new version |

`Machine::after` is the one function that moves a unit, and a `Machine` is
made by nothing else: every (stage, event) pair the diagram does not draw
is refused, so that a unit is never in a stage the diagram does not reach,
and no event moves a blessed unit back -- not to a release, not to a
fallback, not to an earlier stage. A step declared `compatible` or
`checkpointed` is undone inside the window only by the device's own
fallback; nothing undoes a blessed version.

**A unit's course, derived again each time.** What the world shows of a
unit -- its admission for this plan, whether it serves, the generation it
blessed or tries, its groups' marks and effective generation -- implies the
events it went through; `Course::of` reads them in the diagram's order
through `Machine::after`; an admission the world does not show was never
granted, unless the unit gave it back by an exit or by rejoining once
blessed. A unit out of service, writing or on trial without an admission
is on no path of the diagram, one that writes or tries another
generation than the plan's target is no step of it, and one that rejoins
on its old generation while it holds its admission skipped the hop and
the bless the diagram puts between them: each is a
`Deviation`, and the executor asks nothing of it -- its second part halts
on it, as the row's note of 2026-12-25 says a deviation the plan did not
intend is warned of and halts, never reconciled. The stage
reached says the one step asked of the world -- an isolation once
admitted, a hop once isolated, a rejoin once blessed -- written against the
version observed and fenced by the plan's digest and the lease this
incarnation holds.

**Every wait has a deadline and a declared consequence.** A wait is made
by the plan (`Plan::wait`): its limit is the plan's for its kind (decision
0051), and its beginning a moment the world shows -- the admission's grant
for an isolation, the hop's own beginning (its system writing the target)
for the hop, its trial's start, its bless for its rejoin, its failure for
its repair once it migrated. The one wait the plan has no limit for is
the hop's beginning: it ends where the admission's grant recorded its end
(`Admission::until`, `Wait::ending`) -- one deadline in one place, as a
schedule's window may end an admission earlier than any limit would (the
coordinator's ruling of 2026-12-30). Its consequence is not
the caller's to choose: `Waiting::consequence` is §2.7's table, said once.

| Wait | §2.7's row | On expiry |
| --- | --- | --- |
| the lease | -- | hold |
| a repair | -- | hold; nothing is admitted in its groups meanwhile |
| an isolation | drain, `CloudNativePG` switchover | release the admission, undo the primitive, hold |
| an admission, the hop not begun within it | -- | release the admission: nothing changed; hold |
| a hop | image hop | hold; the device falls back by itself within 0098's hour, and its unit rejoins on its previous slot |
| a trial | verification | hold; what undoes the trial's `compatible` or `checkpointed` steps is open, for part 2 (`migrateexec2`) |
| a rejoin | catch-up before rejoin | hold isolated |
| a window | -- | proceed |
| a migration | -- | hold; the migration's failure policy (`on_failure`: revert or restore) is open, for part 2 (`migrateexec2`) |

A role's own primitive (a node's drain, a switchover) is waited for as its
unit's isolation, whose limit the planner derives; the per-role limits come
with the isolation primitives (M16.9), and the background batch's wait with
background migrations (M16.11).

**The halt.** A wait that ran out, or a unit fallen back while it holds its
admission, makes the halt alone the decision, recorded in the world; once
the world shows the rollout halted, the admission of every unit released
or fallen back is given back, and nothing else moves until an act of the
`rollout` right resumes it (decision 0096).

**Fenced effects, judged by one function.** A store of a rollout's effects
-- the Kubernetes API server by the `resourceVersion` (the cluster
controller, M16.8), a PostgreSQL table by a conditional update, a device by its one
writer connection, and the simulation's world -- implements
`contract::Store`: it says the plan and the lease as they stand and the
version of the object an action names, and `contract::write` judges the
effect -- the fence first, the plan's digest and the generation granted
last to the incarnation it names, then the precondition -- and hands the
store's `apply` only a `Judged` effect, which nothing outside the crate
makes. A stale generation, another plan or a moved object is refused
unchanged.

**What is left.** The executor's part 1 is the unit's course. Part 2
(`migrateexec2`) admits units against every budget they count in, runs the
groups' migrations, halts on the fleet's signals and resumes by the
`rollout` right, holds a worse re-plan for approval and starts by the
schedule (Q-607); finalisation is M16.10's. Until then it admits nothing
and never says a plan complete. Its retries and reconnections wait by the
one jittered backoff once that has its home (`atomos-monotonic`).

## The canonical form

`atomos_modulekit::migration::canonical::text` writes a module's
declarations as one text: one line per fact -- what a build ships of a
component among them -- with hand-written text escaped.
What is a list keeps its order (a migration's steps run in it); what is a set
(the components, a component's migrations, the applications) is sorted by its
text. Equal declarations give equal bytes and different declarations give
different bytes, which is what the plan's digest (M9.16) needs. The line where
a declaration was written is not part of the text, so moving a declaration
within its file changes no plan.

## Before 1.0

Nothing here applies to atomos's own formats before 1.0 (Q-452, decision
0082). Those formats break freely until then. What is built now is the
mechanism for third-party state (Q-506): atomos's release, OpenZFS, and
later k3s, etcd and PostgreSQL. From 1.0 on, rewriting atomos's own stored
state into a new form is a declared migration too (CONTRIBUTING §13a).

## Related

- [The specification of migrations](../specification/migrations.md) -- the
  requirements this page explains, and the tests that verify them
- [What a module is](modules.md#the-state-a-module-keeps) -- where a module
  declares its migrations
- [The database standards](../database/access.md) -- `sql.apply`, expand and
  contract
- [The simulation of a rollout](migration-simulation.md) -- the planner and
  the executor run against a simulated fleet and an adversary
- [Decision 0051](../decisions/0051-every-step-has-a-time-limit.md) -- every
  step has a limit
