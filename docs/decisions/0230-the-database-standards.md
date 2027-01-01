# 0230 -- The database standards: how a schema is designed and how a service reaches it

**Date:** 2026-12-17 · **Status:** accepted 2026-12-17, at the owner's
request by voice (Q-581); the precedence and every point the sources leave
open are the builder's, which the owner may overrule; revised the same day
after an independent review, again after the owner's corrections of
that evening, and once more that night after a second independent review,
and on 2026-12-21 to the owner's decisions of 2026-12-18 to 2026-12-21:
the cluster per service or consistency group, the pooler, the written
database entries, the planner's migrations, outside systems and people's
access (all below) · extends Q-362, Q-606 and roadmap M5.29, M5.84,
M5.85, M5.87, M5.91, M5.106, M6.9 · **Paragraphs:** §3, §4, §5a, §6a, §7, §11a, §12, §12f, §12g

> **Amended 2026-12-23** (Nick, voice, 01:40, D-20261223-0140; recorded
> here 2026-12-28 with the first part of roadmap M5.29): the database
> client is Diesel on libpq, no client of atomos's own. The crate is
> `diesel` 2.4, pinned exactly, with its PostgreSQL backend alone
> (`postgres_backend`): not its binding of libpq (`pq-sys`, the `postgres`
> feature), which the bindings standard rules out for atomos's own
> (D-20261227-1953-5), and not its `serde_json`
> feature, whose JSON value tree in a row DAS-700 forbids. `atomos-db`
> binds its checked `jsonb` document with it now; the connection, the pool
> and the migration runner follow on atomos's own binding. Weighed:
> `tokio-postgres`, which this record first named, and a client of
> atomos's own over `atomos-pgwire`, which the amendment replaced; to drop
> it costs every service's queries and schema types written again on
> another client.

## Context

PostgreSQL is decided (Q-362): a CloudNativePG cluster in k3s -- one per
project as first decided, one per service or consistency group since the
owner's amendment of 2026-12-18 -- a database and a least-privilege role
per service, client certificates from atomos CA, tokio-postgres with
postgres-openssl and Diesel with diesel-async, migrations embedded and
reversible, pools sized from the derived `max_connections`. Since
2026-12-20 every connection goes through atomos's own pooler, one per node
(Q-606, decision 0158). Identity is to be its first user (Q-347, M6.9;
Q-512). No schema of atomos's own exists yet.

The owner asked on 2026-12-17 for two normative standards at the level of
the [API Standard](../api/standard.md) -- "extremely important",
"outstanding" -- one for designing a database and one for reaching it,
merged from PostgreSQL's documentation and wiki, the SQL standard,
GitLab's database guidelines, the cloud providers' and operators'
guidance, Winand, Celko and Date, CloudNativePG, Diesel and diesel-async,
with hard general rules and a per-service review that honours each
service's needs.

What the sources leave implicit was measured on PostgreSQL 19.0
([measurement 0165](../measurements/0165-postgresql-behaviour-the-database-standards-rest-on.md));
the design standard's worked example ran on 19.0 and 18.7, its scripts
and breakers in the measurement. The measurement covers:
key widths and WAL, an unindexed foreign key, heap-only updates by
fillfactor, rewrites by `ALTER TABLE`, a `jsonb` update's WAL, a
serialization failure, the lock queue behind a waiting `ACCESS
EXCLUSIVE`, PostgreSQL's default names, the builtin collation, identity
values made visible out of commit order, what the server log and
`auto_explain` reveal, two ways of giving a ledger gapless positions
under serializable writers, what applications in one cluster share and
can do to each other, whose rights a maintenance step runs an
application's code with, partitions' triggers and detach, and UUIDv7's
write throughput.

## Decision

Three documents, each rule with an identifier, a BCP 14 level, a source
and a check:

- **The [Database Design Standard](../database/design.md)** (`DDS-`):
  the schema. Its central choices:
  - **A precedence by domain.** PostgreSQL's documentation, the SQL
    standard and a measurement first; then the rulebook and the API
    Standard for names and values; relational theory for the model;
    Winand for indexes; GitLab for change at scale; operators for running
    it.
  - **Five table classes** -- entity, relation, record, ephemeral,
    reference -- each fixing its key, storage parameters, retention and
    partitioning, so that a rule is said once per class.
  - **Keys**: an entity's key is the API's `uuid`, a UUIDv7 made by
    `uuidv7()`; a record's a `bigint`; a relation's the foreign keys it
    joins. A position a follower reads in order is given by one
    sequencer to the pending entries of transactions that have ended
    (below `pg_snapshot_xmin`), with the hash chain of `atomos-ledger`:
    identity values become visible out of commit order (L17), and a locked
    head row failed 65 % of serializable writers where the sequencer
    failed none (L19).
  - **Types**: `timestamptz`, bounded `text`, enumerations as `text` with
    a named `CHECK` (PostgreSQL's enum types cannot lose a value), the
    builtin `PG_UNICODE_FAST` collation (deterministic, independent of
    glibc and ICU), a reader's order asked per query.
  - **Foreign keys `NO ACTION`**, dependents deleted by the service so
    that the ledger sees each; every foreign key indexed.
  - **Every application's database**, a user's included: one
    application, one ORM, one database; its schema written by its own
    migrations alone, through one migration tool; its data maintained by
    the application itself; restorable on its own, in a CloudNativePG
    cluster of its own service or consistency group, never shared across
    a trust boundary, as the owner amended Q-362 on the per-service
    restore research's evidence (the design standard's
    [cluster layout](../database/design.md#the-cluster-layout)).
  - **No soft deletion**, records append-only against the roles that run
    the service, retention by dropping monthly partitions -- the one class
    that still needs them, since an append-only row can end only as a
    whole partition -- made ahead from the clock by the service's own
    partitions step; no pg_partman, no default partition.
  - **A ledger's authoritative log is `atomos-ledger`'s**, outside the
    database; the table is its outbox and replica, prefix-checked and
    refilled forward after a restore.
  - **Secrets sealed by the service** through `atomos-cryptography`'s
    seal with associated data, never pgcrypto; personal data in records
    under a key per person for cryptographic erase, complete in the
    backups when their retention has passed.
  - **Changes without downtime** by expand and contract from 1.0 (before
    it, decision 0082), enforced by a migration lint, a catalogue test and
    a plan test.
  - **Identity's tables worked through**, run on PostgreSQL 18 and 19.
- **The [Database Access Standard](../database/access.md)** (`DAS-`):
  - **`atomos-db` alone** reaches a database for a service of atomos's
    own, and **every connection goes through the node's pooler** (Q-606):
    an application speaks to a socket in its own pod and holds no
    credential; the pooler holds the roles' keys of its node's pods alone
    and opens TLS 1.3 to the cluster; the servers admit the poolers alone.
  - **Segregation**: no role spans applications, no do-everything user,
    the superuser used by nobody at run time and never over an
    application's code; each application reaches its own database alone,
    named by a stable endpoint that survives a restore.
  - **Three roles per application**: owner (no login, owns the schema;
    the database is the superuser role's, so no application makes
    schemas or installs extensions), migrator (acts as the owner by its
    own session default), runtime (privileges by table class for
    atomos's services, by default privileges for a user's application).
    No role has a password. Extensions from a reviewed list (M5.85).
  - **Self-service**: a cluster and its databases written in the project
    (`database_clusters`), a workload referring to its database by name,
    its migrations a fact it states; the access a socket and libpq's
    variables, nothing secret; a renewal restarts nothing.
  - **Outside systems and people**, through the pooler's public listener
    only: a client certificate by default, SCRAM-SHA-256-PLUS inside TLS
    only acknowledged, unencrypted never; a person's certificate of a few
    hours for the runtime role, issued through the management API, every
    session recorded.
  - **`pg_hba`**: a `hostssl ... cert clientname=DN` line per role from
    the poolers' addresses, mapped by the certificate's whole name, and a
    closing `reject` before CloudNativePG's own SCRAM fallback.
  - **TLS 1.3** with the hybrid group and direct negotiation; the pooler
    verifies atomos CA and the stable name.
  - **The pooler's model**: one automatic mode, sessions lent a server
    connection a transaction at a time while their state can be made
    again and pinned while it cannot; atomos's own databases transparent
    to it by construction; no PgBouncer.
  - **Connections counted** per cluster against what the hardware allows,
    at build time.
  - **Timeouts** per connection purpose, as startup parameters.
  - **Writes `SERIALIZABLE`**, retried whole on 40001 and 40P01; a
    queue's consumer and a log's sequencer `READ COMMITTED`, named.
  - **Errors** mapped from SQLSTATE and constraint name, never from the
    message; the pooler's defined errors 57P01, 40001 and 08007.
  - **Migrations**: Diesel's embedded migrations marked expand or
    contract and run by the update's planner as steps of their own, under
    the executor's lease, never in a service's start; a user's migration
    a step with a snapshot first; never a last attempt without
    `lock_timeout`.
  - **Switchovers and failovers**: planned ones held and carried by the
    pooler; an unplanned one's commits resolved with a commit-timestamp
    fence, open transactions replayed only when verified; one writer
    fenced by an epoch; a listener resynchronised.
  - **Observability**: `pg_stat_statements`; `auto_explain` loaded and
    off but for a recorded investigation, since custom plans carry values
    (L20); a server log that holds no value of a row (L18).
  - **Upgrades and restores**: a major upgrade in place (Q-605); the
    steps after it, run as each application's owner; a restore into a new
    cluster and a switch; a restore tested monthly; a new stream epoch
    after a point-in-time restore.
- **The [design review](../database/review.md)**: the per-service
  checklist -- the data dictionary, the workload in figures, every named
  query with its plan at the five-year size, the migrations -- before a
  schema lands and every six months after.

Each service declares its tables in a **data dictionary**, a typed Rust
declaration beside its migrations, which the catalogue test reads. A
departure from a SHOULD is written there; a MUST is changed only by
changing its standard. CONTRIBUTING §12g binds both standards. The docs
stage holds their form (`check_database_standards`: identifiers once,
levels, checks, no rule named that is not there), as it holds the API
Standard's.

The tests that need a PostgreSQL server ask it as an oracle (CONTRIBUTING
§3: "a test may invoke a reference implementation as an oracle"), its
package pinned and laid out as decision 0077 lays out Unbound and Kea.
Debian 13 carries PostgreSQL 17, so the pinning takes the PostgreSQL
project's Debian archive beside Debian's (M0.70).

## The independent review

A reviewer who knew only the files and the sources found one blocker and
fifteen major points; each was resolved before this record was accepted.
The blocker -- a locked head row under serializable writers -- was measured
(L19) and replaced by the sequencer. The plan test lost its
restored-statistics variant, which plans an empty table as empty.
Non-transactional migrations gained timeouts set by the runner.
`NOT VALID` was confined to the constraints that allow it. `auto_explain`
is off by default (L20). The keeper gained a role of its own (the
keeper itself withdrawn that evening, below). The `public` schema stays, for extensions. The column `position`, an SQL reserved word,
became `ledger_position`. Sealing and hashing are named through
`atomos-cryptography`. The worked example now holds to every rule it
illustrates, with its trigger and grants. Certificates are mapped by
their whole name. The ledger's chain is `atomos-ledger`'s, and the
measurement carries its scripts verbatim. Major upgrades, restores,
keepalives, predicate locks, invalid indexes and statistics targets
gained rules. The progress log of the work records each finding and its
resolution.

## The owner's corrections

The owner corrected the first version the same evening (voice, about
22:35, with follow-ups at 22:50 and 23:00), and the standards were revised
to match:

- **No central maintenance service.** The keeper -- one `atomos-db`
  process maintaining every service's database as a fourth role -- went.
  Each application does its own maintenance; atomos's services through
  `atomos-db`'s maintenance library, run as `<service> maintain` on their
  own schedule, acting as their owner through the migrator's login.
  Re-examined: the one planned user among atomos's services is Identity;
  partitions remain only for a record table with a retention by time,
  argued by append-only rather than by size; summaries kept after their
  rows had no user and were withdrawn (DDS-620).
- **One application, one ORM, one database**, stated as the first rule
  of both standards and generalised to every application's database.
- **Segregation**: three roles for every application; the database not
  owned by the application, since a database's owner may install any
  trusted extension (L24); the migrator acting as the owner and the
  search path set by each role's own default, which needs no privileged
  helper (L22, L25: the first version wrongly said it needed
  `CREATEROLE`); default privileges for an ORM that grants nothing (L23).
- **Self-service for users' databases**, with the configuration surface
  under decision 0100's classes, the handover, the rotation, and what a
  user may and may not do. What came before carries over in part: the
  machine's native PostgreSQL module, removed on 2026-12-16 with its
  `postgres:` block (Q-362, M1.8), declared databases in the project, each
  owned by a role that logged in as nobody, and let clients in by
  certificate alone; its owner without login, its certificates and its
  absence of passwords carry over, and what it lacked is added -- a
  database per application rather than a list, the migrator and runtime
  roles, the handover into exactly the application's containers, and
  rotation. The `apps:` block was dropped with round 16; a database is
  part of a workload (Q-396), built as M5.84, and the refusal of the
  removed block names it once it is built.
- **Backup and restore** through atomos's one backup facility, for every
  database. How each application is restored on its own to a point --
  PostgreSQL's point-in-time recovery is of a whole cluster -- was left
  to the per-service restore research; the owner withdrew a split into
  atomos's and users' state in favour of restore per service,
  dependency-aware, with security-relevant data protected from rollback.
  The research has since recommended a cluster per service or
  consistency group (below).

## The second independent review

A second reviewer, given the files, the sources and the finished
per-service restore research, ran a probe of its own on PostgreSQL 17
and found three blocking points, six major ones and seven minor ones.
Each was resolved, its probes run again on 19.0 and new ones added (L26
to L35), and the progress log of the work records each:

- **The cluster layout.** The standards had called the layout "open" and
  said nothing depended on it. The probes showed otherwise: in a shared
  cluster a user's application can lift its own timeouts and memory
  limits for good (L26), hold Identity's sequencer (L21), refuse every
  new connection of the cluster from one idle session (L27), and end
  every session by one backend killed for memory (L28). The standards now
  follow the research: a cluster per service or consistency group, none
  across a trust boundary (DDS-005, DDS-006), each application reached
  through a stable endpoint that survives a restore into a new cluster
  (DAS-003, DAS-1303), the connections and each instance's measured cost
  counted per cluster (DAS-301, DAS-302). This amended Q-362, and was
  recorded as recommended until the owner decided it on 2026-12-18
  (below).
- **The ledger.** Its authoritative log is `atomos-ledger`'s, outside
  every unit a restore rolls back; the table in the database is the
  outbox and a replica, checked as a prefix and refilled forward after a
  restore (DDS-801, DAS-1302), and kept at least as long as the oldest
  backup (DDS-604).
- **No application code with another's rights.** A superuser's
  `VALIDATE CONSTRAINT` or read of a view runs the application's own
  function as the superuser (L29). Every step of atomos inside an
  application's database now runs as its owner (DAS-014), the steps after
  a major upgrade in a job of the application's own (DAS-1300), a
  restore's counts as well (DAS-1301).
- **The rest**: the roles CloudNativePG and the backup need named as the
  only exceptions to segregation (DAS-010, L30); the search path
  `<application>, public` (DAS-105, L31); the example's extension from the
  list; append-only stated against the roles that run the service, each
  partition with its own `TRUNCATE` trigger (DDS-101, L33); maintenance
  split into rows as the runtime and partitions as the owner (DDS-603);
  partitions made from the clock before the first start, a pending detach
  finished first, the detach's bounds above the runtime's longest
  transaction (DDS-612, DDS-613, L34); the drivers' key formats and a
  rolling restart after each handover (DAS-1402, DAS-1405; both replaced
  by the pooler on 2026-12-21, below); what a user's
  application sees and may set, from the catalogue (DAS-1404, L26); the
  exporter's databases named (DAS-1200); one migration tool per schema
  (DDS-003); channel binding the client's alone (DAS-206; since
  2026-12-21 the pooler's to demand on its public listener).

Two points of the research itself do not match the standards and go back
to it: "migrations are forward-only" (§4.5) stands against Q-362's
reversible migrations, which the standards keep (a restore migrates old
data forward, which a reversible migration also does), and "one
least-privilege role per service" (§6.3.3) is three roles under DAS-100.

## The revision of 2026-12-21

The standards were staged on 2026-12-17 and not landed; meanwhile the
owner decided most of what they had left open or recommended. Revived on
the current `develop` (reconciliation R-34, R-71; the owner, 2026-12-21
~02:20), with fresh numbers -- this record 0230, the measurement 0165, the
rows M0.66 to M0.71 -- they were rewritten to the decisions:

- **A cluster per service or consistency group** (Q-362 amended,
  2026-12-18) is decided; the design standard's
  [cluster layout](../database/design.md#the-cluster-layout) lost its
  "if the owner keeps one cluster per project" and states the decision.
- **The written entries** (M5.87, M5.91): a cluster and its databases are
  `database_clusters` entries with their major version, machines, memory,
  size, extensions and, where a cluster holds several databases, a
  `connection_limit`; a workload refers to its database by name. The
  workload's `connections` went: the share follows from the cluster
  (DAS-106, DAS-1401).
- **The reviewed extension list** (M5.85) replaced the two extensions of
  the first list (DAS-108).
- **The pooler** (Q-606; its questions Q2 to Q7, 2026-12-20; decision
  0158) replaced the in-process pools against the servers and with them
  the certificates mounted into an application's containers, the drivers'
  key formats, the password roles with alternating logins and the rolling
  restart after a renewal: every connection goes through the node's
  pooler, which holds the keys (DAS-004, DAS-200 to DAS-207, DAS-300 to
  DAS-307, DAS-1402, DAS-1405). The reasons against PgBouncer stand, and
  are answered by a pooler that carries or pins session state exactly. The
  ambassador's amendments of the standard (M5.90) fell with its
  PostgreSQL role.
- **Migrations** (M5.29, research `atomos-migrations.md` §2.3) moved from
  the pod's init container under an advisory lock to the update's
  planner: Diesel files marked expand or contract, run as `sql.apply`
  steps before the roll and after finalisation under the executor's lease;
  a user's migration a `job.run` with a snapshot first (DAS-900, DAS-901,
  DAS-905, DDS-603).
- **Failover**: the commit in flight resolved by the pooler with a
  commit-timestamp fence, since `pg_xact_status` alone can report a
  reused transaction id's outcome (DAS-505, DAS-1000); reads from
  replicas only where an application says it tolerates lag (DAS-1001); a
  listener closed or resynchronised (DAS-1010); the writer's lock carried
  by the pooler and still fenced by its epoch (DAS-1020). A major upgrade
  runs in place (Q-605, DAS-1300).
- **Outside systems and people** (M5.106, M5.108; the owner, 2026-12-18,
  and 2026-12-21 ~02:20 and ~02:25) entered scope as a section of their
  own: a client certificate by default, SCRAM-SHA-256-PLUS inside TLS only
  acknowledged, unencrypted never, with no acknowledgement path; a
  person's certificate of a few hours for the runtime role, its key made
  on the person's device, issued through the management API under
  decision 0096's rights, withdrawn early if need be, every session
  recorded (DAS-1500 to DAS-1505).
- **Q-512** keeps Identity on PostgreSQL, and the plane's services may use
  it; the worked example is Identity's first schema.
- **The client of `atomos-db`** (reconciliation R-62): Q-362 named
  asynchronous crates, which CONTRIBUTING §14 rules out of the engine
  tree. The rules are now written without naming a client, and the choice
  is the owner's open question, with a recommendation (the access
  standard's [Open points](../database/access.md#open-points)).

Every finding of the second review was checked again against this
revision: its resolution holds, or was replaced by a decision named above
and the replacement keeps what the finding asked for; none is open.

## Alternatives

- **PgBouncer between the services and the cluster** (CloudNativePG's
  `Pooler`, the cloud providers' advice). Refused: it breaks `LISTEN`,
  `SET` and session advisory locks in the mode that saves connections,
  ends the certificate identity, and parses unauthenticated input with a
  record of defects; the owner decided for a pooler of atomos's own
  (Q-606).
- **In-process pools against the servers, no pooler** (this record's
  first version). Superseded by Q-606: a switchover ended every session,
  and every application held its role's key.
- **A pooler per cluster, or per pod.** Not chosen: a central pooler is a
  failure domain of its own, a sidecar multiplies the server connections
  (research `atomos-pooler.md` §3).
- **`bigint` entity keys with a separate public UUID.** Refused: two keys,
  two unique indexes and a mapping at every edge, for an index 29 %
  smaller at ten million rows (L1).
- **PostgreSQL enum types.** Refused: a value cannot be removed, which
  expand and contract need.
- **`CASCADE` foreign keys** (GitLab's default). Refused: a cascade
  deletes rows the ledger never records.
- **pg_partman.** Refused: a background worker with its own CVE history,
  and a default partition that hides misplaced rows.
- **A central keeper in `atomos-db`** maintaining every service's
  database (this record's first version). Withdrawn by the owner: each
  application maintains its own data.
- **One cluster per project** (Q-362 as first decided) and **a cluster
  for the plane with shared clusters for users' applications** (the
  research's options A and C). Not chosen by the owner's amendment: a
  restore of one application only logical, and a user's application able
  to stop Identity (L21, L27).
- **The superuser running the steps after an upgrade** (the usual
  practice). Refused: some of them run the application's code as the
  superuser (L29).
- **The application owning its database** (CloudNativePG's default).
  Refused: the owner of a database may make schemas and install any
  trusted extension (L24).
- **A password for a role in PostgreSQL** (CloudNativePG's `DatabaseRole`
  default, and this record's earlier password deviation with alternating
  logins). Refused: an outside system's password is checked by the pooler
  against a verifier, and no password of any role exists in a cluster.
- **A person's access by a role of their own, or a shared administrator's
  login.** Refused: a role per person would span the application's
  privileges a second time and drift, and a shared login names nobody; a
  short-lived certificate for the runtime role records the person.
- **A locked head row for the ledger's position.** Refused after
  measuring it (L19): under serializable writers it serialised them all and
  failed 65 % after five tries.
- **READ COMMITTED with explicit locks** (PostgreSQL's default). Refused
  for writes: the manual's own recommendation is Serializable with
  retries, and `atomos-db` is the retrying framework it presumes.
- **An ICU or libc collation for the database.** Refused: an index whose
  order changes with a library's version corrupts silently (the wiki's
  glibc 2.28 case).
- **pgcrypto for sensitive columns.** Refused: its keys and plaintext pass
  through the server and its logs.

## Consequences

- `atomos-db` (M5.29) carries the client and its small pool to the pod's
  socket, the runner, the error mapping, the migrations the planner runs,
  the preparation step, the maintenance library each service runs itself
  (rows as the runtime, partitions as the owner), the step after a major
  upgrade, the sequencer with its outbox to `atomos-ledger`, and
  `Document<T>`; the problem codes of its error table join atomos's
  catalogue of errors. TLS, certificates, failover and session carrying
  are the pooler's (M5.135 to M5.149). It also carries the three checks,
  each its own roadmap row: the migration lint (M0.69), the catalogue
  test (M0.70) and the plan test (M0.71). Until each exists, its rules
  bind review.
- Identity's schema (M6.9) is the first built to the standards.
- The figures -- fillfactors, scale factors, timeouts, pool shares,
  partition sizes, a person's certificate's lifetime -- are the builder's
  from the sources until M0.44 measures them on atomos's hardware.
- PostgreSQL is 19 since 2026-11-19; the standards hold from 18, and say
  where a rule needs 19.
- A user's database is built with the workloads (M5.84, M5.87, M5.91):
  the entries, the derived manifests, the preparation step, the handover,
  and their claims; outside systems and people's access with M5.106 and
  M5.108; the warnings `database-password` and `database-migrates-at-start`
  get their pages with them.
- One question goes to the owner, with a recommendation (the access
  standard's [Open points](../database/access.md#open-points)): the client
  `atomos-db` is built on, a synchronous one over `atomos-pgwire`
  recommended against a §14 exception (R-62). The three questions of the
  first version -- the cluster layout, the extensions, a person's access
  -- were decided by the owner on 2026-12-18.

> **Amended 2026-12-31** (block libpqbinding, by decision 0422 and
> D-20261227-1953-5): Diesel's connection is `atomos-db`'s own, on
> atomos's binding of libpq, `atomos-libpq`, with Diesel's feature for a
> third party's backend; `pq-sys` stays banned. It starts under a
> deadline -- `establish` asks the URL for its `connect_timeout` -- and
> bounds every command, a command past its bound closing the connection,
> in UTF-8 and UTC, prepares a statement once where Diesel's cache keeps it,
> keeps Diesel's transactions to the status the server reports, and says
> every notice in the journal as `database-notice` (one of `DEBUG` as a
> debug line, decision 0352). libpq is a component
> of the project's sysroot, Debian's libpq5 of PostgreSQL 17.
