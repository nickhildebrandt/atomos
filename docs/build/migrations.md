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
| **Generation** | A component's state format version: one to three numbers (`13`, `1.34`, `3.5.32`), only ever rising. It is written as its upstream writes it, so `13` and `13.0` are two generations, and a component keeps to one spelling. For a release of an upstream project it is read from the release's version by the upstream's **numbering**: the major alone (a PostgreSQL major) or the major and the minor (a Kubernetes or etcd minor, an OpenZFS series), the numbers whose change may change what is stored. |
| **Scope** | Where the state lives: a unit (a machine, a pod), a consistency group (a CloudNativePG cluster, an S3 store, etcd, a VRRP pair, a service's replicas) of a stated number of members, a cluster, a site, a project. |
| **Shape** | How the migration runs: `rolling`, unit by unit; `collective`, once for the whole group, either online or `exclusive` with every member stopped; `background`, a throttled conversion while the store serves. |
| **Phase** | When it runs: an `expand` is compatible with the generation before and runs before or during the roll; a `contract` and a `convert` run after finalisation. |
| **Reversibility** | What can be done about it afterwards: `compatible` (the old generation still reads the result), `checkpointed` (restored if the trial falls back), `snapshotted` (a snapshot taken first, restored on failure, then fixed forward), `irreversible`. |
| **Impact** | What it does to availability: `invisible`, `pause` (one instance, for a modelled or measured range of time), or `outage` (the service is unavailable). |

## The declaration

A module declares, in Rust, through `Module::migrations`:

- its **components**, each with its step rules and what a build ships of
  it: a release of an upstream project (`Component::upstream`, with the
  upstream's row of `atomos_modules::generations` and a `Pin` naming the
  constant the module builds from and the first generation atomos shipped),
  or atomos's own (`Component::own`);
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
| `migration-edge-missing` | From every generation the declarations name -- those the migrations go from and to, refused ones among them, and an upstream's first generation -- the newest one is reached; where it is not, the missing edge is named. A refused declaration that goes forward bridges its generations, so that it is its one finding. |
| `migration-contract-without-its-expand` | A contract that names the expand it completes names one of its own component. A contract that completes no expand -- a field no longer written, taken away -- names none. |
| `migration-contract-before-its-expand` | That expand comes at the contract's edge or an earlier one: expand, migrate, contract, as the database standard orders them (`docs/database/access.md`). |
| `migration-application-without-its-job` | An application whose migration on start is switched off is migrated by the module's migrations of the name it gives, with its command as a `job.run` (rule 6); otherwise nothing would migrate it. |
| `migration-shipped-generation-not-newest` | An upstream's component ships the newest generation its declarations name -- the first it shipped and every generation its migrations, refused ones among them, go from and to. A raise of the pin within a generation (a patch release) is asked nothing; a raise across one is refused until the migration to it is declared, and a migration declared before the raise that ships its generation is refused too. A pinned release that begins with no generation's numbers is named. |
| `migration-upstream-without-its-claim` | Every migration of an upstream's component names a claim among its checks: the claim of the machine its stage-3 test runs on data of the generation before (see "Upgrade paths" below). That the claim exists, and is that test's, the rule does not see. |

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
   with `Component::upstream`, the upstream's row and that release -- for
   OpenZFS, `zfs`'s `VERSION` itself, which a test of the module holds; k3s
   the same way once its module ships it -- so that raising the pin raises
   the generation a build ships. Its first generation stays as written. A
   PostgreSQL major is no such pin: it is each cluster's, raised only by a
   planned major upgrade and never by an atomos release (DAS-1300); and
   etcd ships inside k3s with no pin of its own. Their carriers (M5.9,
   M16.13) model them; the rows of the table below hold their step rules.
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

atomos's own components (`Component::own`) pin nothing: before 1.0 their
forms break freely (see "Before 1.0"), and from 1.0 their readers read every
earlier form.

## Step rules and mixed generations

How a component's generations may follow each other is decided by its
upstream software, not by a project. atomos keeps these facts in one table in
code, `atomos_modules::generations`, and each row cites the upstream
statement it follows.

| Component | Numbering | Skipping | Mixed | Source |
| --- | --- | --- | --- | --- |
| atomos's release | -- (atomos's own) | one-step | n-minus 1 | today the Debian release a root is laid from: Debian 13's release notes, 4.2.1, upgrades only from Debian 12; the mixed window is atomos's own |
| Kubernetes minor (k3s) | minor | one-step | n-minus 1 | Kubernetes' version skew policy; k3s's manual upgrades |
| etcd minor | minor | one-step, 3.6 only from 3.5.32 | n-minus 1 | etcd's upgrade guides |
| PostgreSQL major | major | free | none | `pg_upgrade` from 9.2; replicas stream from a primary of their own major |
| OpenZFS | minor (its series) | free | n-minus 1 | zpool-features(7): new features stay disabled until the pool's compatibility is raised; the mixed window is atomos's own |
| atomos's own components | -- | free | n-minus 1 | CONTRIBUTING §13a and Q-583, binding from 1.0 |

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

`atomos publish` reads the skipping of atomos's release's row to decide which
barrier a version requires (`publish/store.rs`). The row in
`atomos_modules::generations` is the only place that rule is written down,
and the `updates` module declares the component. The store orders releases
by their barriers and knows no release's number, so it could not read a
floor or a denied release: atomos does not compile if that row has one.
Today a version's release
is read as the Debian release its root was laid from, as its build's record
says. When atomos leaves Debian, the record names atomos's own release; only
that reading changes, not the rule.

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
themselves are roadmap M16.9's. Today only the test component
`atomos-test-generation` declares a row: its replicas are drained, and they
count again once they roll under load with no failed request. The modules
that will hold the other roles (k3s, CloudNativePG, the S3 store) declare
theirs as they are built.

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
