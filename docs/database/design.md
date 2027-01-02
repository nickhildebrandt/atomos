# The atomos Database Design Standard

One normative standard for the databases on the PostgreSQL atomos runs. Its
first section binds **every application's database**, a user's included:
one application, one ORM, one database, written by nothing but its own
migrations, maintained by the application itself, restorable on its own.
The rest binds every PostgreSQL schema a service of atomos's own owns:
how its tables, keys, types, constraints and indexes are designed, how its
data ends, how it stays fast when it is very large, and how it changes
without downtime. Its companion, the [Database Access Standard](access.md),
governs how a service reaches the database -- roles, connections,
transactions, migrations, errors. The per-service
[design review](review.md) holds each service's schema to both. The roadmap
item is [M0.66](../planning/roadmap/M0.md); the first schema built to it is
Identity's ([M6.9](../planning/roadmap/M6.md)).

**Status.** Written 2026-12-17 at the owner's request (Q-581), before any
schema of atomos's own exists, revised the same day after an independent
review, and revised again after the owner's corrections of that evening
(voice, about 22:35): no central maintenance service, each application
maintaining its own data; one application, one ORM, one database, for
atomos's services and users' applications alike; atomos's databases
segregated from users'; users' databases made by self-service
([access standard](access.md#a-users-application-gets-its-database));
each database backed up and restored through atomos's one backup facility.
Revised a third time that night after a second independent review: the
layout of the clusters follows the finished per-service restore research
([The cluster layout](#the-cluster-layout)), a ledger's authoritative log
lies outside the database ([DDS-801](#history-audit-and-time)), and no
step of atomos runs an application's code with rights the application
does not have ([DAS-014](access.md#every-applications-database)). The rules are binding from the first migration of a
service; the checks that hold them (the migration lint, the catalogue
test, the plan test) are built with `atomos-db` (M5.29), and until a check
exists its rule binds review. Every claim about an outside source was read
at the source on 2026-12-17; what the sources leave implicit was observed
on PostgreSQL 19.0 and recorded in
[measurement 0165](../measurements/0165-postgresql-behaviour-the-database-standards-rest-on.md),
cited as **L0**--**L35**. A claim that cannot be read at its source is
marked **[source check]**, a task until it is read.

**The major.** PostgreSQL is always its newest major (Q-429), through
CloudNativePG (Q-362): **19** since 19 November 2026, which CloudNativePG's
images carry. Every rule here holds from 18; where a rule needs 19 it says
so. Section numbers cited as "PG §" are the PostgreSQL 18 manual's, read at
<https://www.postgresql.org/docs/18/> and checked against 19 where 19
changed the point.

## Contents

- [How to read this standard](#how-to-read-this-standard)
- [Precedence](#precedence)
- [Every application's database](#every-applications-database)
- [Scope](#scope)
- [The relational model](#the-relational-model)
- [Table classes](#table-classes)
- [Names](#names)
- [Types](#types)
- [Constraints](#constraints)
- [Indexes](#indexes)
- [Data that ends: retention, partitions, compaction](#data-that-ends-retention-partitions-compaction)
- [Bloat, vacuum and storage](#bloat-vacuum-and-storage)
- [History, audit and time](#history-audit-and-time)
- [Personal and secret data](#personal-and-secret-data)
- [Tenancy and row security](#tenancy-and-row-security)
- [Changing a schema without downtime](#changing-a-schema-without-downtime)
- [Testing a schema](#testing-a-schema)
- [Worked example: Identity](#worked-example-identity)
- [The checks](#the-checks)
- [Conflicts between the sources, and how the precedence resolves each](#conflicts-between-the-sources-and-how-the-precedence-resolves-each)
- [Sources](#sources)
- [Open points](#open-points)

## How to read this standard

- **Requirement levels.** MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are
  BCP 14's ([RFC 2119], [RFC 8174]) when, and only when, in capitals. A
  SHOULD that a service departs from is written in its data dictionary at
  the table or column, with the rule's identifier and the reason; a
  departure nobody wrote down is a defect. A MUST has no departure: a
  service whose need a MUST cannot meet changes this page, through review.
- **Rule identifiers.** `DDS-` and three digits or more, given once, never
  reused or renumbered; a withdrawn rule keeps its row, its level
  `withdrawn`, its check `--` and its text the reason. Each section owns a
  block of numbers (`DDS-00x` the scope, `DDS-01x` the relational model,
  `DDS-1xx` table classes, and so on to `DDS-12xx` testing).
- **Roles.** **The owner** decides atomos's product and risk questions
  ([QUESTIONS.md](../QUESTIONS.md)); **the builder** -- atomos's developers
  and their agents -- decides what the sources leave open, by what is best
  and most usual, and writes it in the
  [conflicts table](#conflicts-between-the-sources-and-how-the-precedence-resolves-each).
- **One level per rule.** A point of another level is a rule of its own.
- **Every rule names its source** -- the manual's section, the guideline's
  page, the paper, the measurement -- or `builder`.
- **Every rule names its check**, one or more of:

  | Check | What it is | When it runs |
  | --- | --- | --- |
  | `lint` | The migration lint: a static check of each migration's SQL, rule by rule | Stage 1 (it compiles nothing) |
  | `catalogue` | Every migration applied to a fresh PostgreSQL of the current major, its catalogue read against the rule and the service's data dictionary | Stage 2 |
  | `plan` | The plan test: each named query of the service explained against a database holding the statistics of its declared size, its plan held to its expectation | Stage 2 |
  | `test` | The service's own tests against a real PostgreSQL: integration, property, fault injection | Stage 2 |
  | `system` | On a booted cluster, through CloudNativePG, as a claim of `atomos test` with its breaker | Stage 3 |
  | `review` | The per-service [design review](review.md), and every change's review | Every change |

  A rule a program could hold and does not is a debt, named in
  [The checks](#the-checks).

**The data dictionary.** Every service declares its tables in one place
beside its migrations, read by the catalogue test: each table's purpose,
[class](#table-classes), expected rows at one and at five years, retention,
the columns that hold personal data or secrets, every nullable column and
what its absence means, every named query and the index it uses, and every
departure from a SHOULD. Its form is a typed Rust declaration in the
service's database module, so that the compiler reads it and no parser of
its own is needed.

## Precedence

The owner asked for the sources merged "with a precedence of your
proposal" (Q-581). Each source rules **in its own domain**; an earlier rank
overrides a later one wherever both speak:

| Rank | Source | Rules over |
| --- | --- | --- |
| 1 | **PostgreSQL's documentation** of the major atomos runs, the SQL standard where PostgreSQL implements it, and a measurement on that major ([0165](../measurements/0165-postgresql-behaviour-the-database-standards-rest-on.md)); the PostgreSQL wiki, the project's own community, below the manual | What a type, a constraint, an index, a lock, a setting does. A fact is not a guideline: where a source of a lower rank describes PostgreSQL otherwise, PostgreSQL is right |
| 2 | **The configuration's rulebook** ([rules.md](../schema/rules.md)) and the **[API Standard](../api/standard.md)** | Names and values a schema shares with the API: one word for one thing from the YAML to the table |
| 3 | **Relational theory**: Codd, Fagin, Date; Celko for SQL style | The logical model: normal forms, keys, missing information |
| 4 | **Markus Winand**, *Use The Index, Luke* | How an index serves a query |
| 5 | **GitLab's database development guidelines** | Change at scale: migrations, adding indexes and foreign keys, size limits, review |
| 6 | **Operators' practice**: CloudNativePG first, then Microsoft Azure, Amazon, Google, Crunchy Data, EDB, pg_partman, Citus | Running it: vacuum, partitions kept, connections, monitoring |

Three further rules complete it:

1. **A source outside its domain ranks below the domain's owner**; among
   sources none of which owns the point, the order of the table holds.
2. **Above all of it stand CONTRIBUTING and the owner's decisions** --
   Q-362's clusters (as amended on 2026-12-18:
   [The cluster layout](#the-cluster-layout)), roles and client
   certificates, Q-606's pooler, Q-347, the owner's
   corrections of 2026-12-17 to Q-581 (one application, one database,
   maintained by itself; segregation; self-service), decision 0082's
   no compatibility before 1.0, CONTRIBUTING §6a (no silent behaviour), §11a
   (correctness, stability, integrity and security first) and §12
   (hardening). Nothing here relaxes them.
3. **A conflict the sources leave open is the builder's**, decided by what
   is best and most usual, and written in the conflicts table with the
   reason.

## Every application's database

The owner's rule (Q-581, 2026-12-17): **one application, one ORM, one
database.** An *application* is whatever keeps data of its own on an
PostgreSQL atomos runs: a service of atomos's own (Identity, Q-347), an
application a module ships, or a user's workload (Q-396). Its *ORM* is the
one tool that writes its schema -- Diesel's migrations for atomos's
services; for another application its framework's (Django's, Rails's,
Prisma's) or the migration tool it uses in place of one (Flyway, Alembic).
The rules of this section bind every application's database, a user's
included; the rest of the page binds the schemas of atomos's own services.

The reasons are the ones that make a database per service the practice of
the field: a schema with one writer has one place where its truth is
decided, one order of migrations and one owner who answers for it; two
applications in one database cannot be migrated, upgraded, maintained or
restored apart, and a fault of one reaches the other's rows. The
[access standard](access.md#every-applications-database) adds what follows
for roles, segregation and connections.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-002 | MUST | Every application owns exactly one database of its PostgreSQL cluster, and one database belongs to exactly one application: no two applications share a database, and no application keeps its data in two. | Owner, Q-581 (2026-12-17); Q-362 (a database per service); GitLab "Multiple databases" (no cross-database joins or transactions) | catalogue, system, review |
| DDS-003 | MUST | An application's schema is written by its own migrations alone -- by exactly one migration tool, its ORM's or the one it uses in place of one, run as its migrator ([access standard](access.md#roles-and-privileges)), so that the schema has one order of changes and one record of what was applied -- and, where it keeps partitions, by its own maintenance ([DDS-603](#data-that-ends-retention-partitions-compaction)). Nothing else writes it: no person by hand, no other application, no component of atomos. atomos prepares the database -- its schema, roles, privileges and extensions, a step that changes nothing once it is done ([DAS-1403](access.md#a-users-application-gets-its-database)) -- and writes into it nothing else but a restore. | Owner, Q-581 (2026-12-17); Q-362 ("migrations embedded and reversible"); CloudNativePG "Declarative database management" (it "does not manage database content beyond extensions and schemas") | review, system |
| DDS-004 | MUST | Every application maintains its own data -- the retention of its records, its expired rows, its partitions -- in its own process or in a scheduled job of its own (a CronJob of its workload, a systemd timer where it runs on the host), as its own roles. No central maintenance service exists, and no role maintains several applications' databases. | Owner, Q-581 (2026-12-17); GitLab "Date range partitioning" (`partitioned_by ... retain_for`, kept by the application itself) | review, system |
| DDS-005 | MUST | Every application's database is backed up and can be restored on its own, to a point in time, through atomos's one backup facility and automatically -- without rewinding another application's database, and with what is security-relevant protected from being rolled back. It lies in a CloudNativePG cluster of its own application's, or of the consistency group the application belongs to ([The cluster layout](#the-cluster-layout)), so that a restore is CloudNativePG's own recovery of that cluster into a new one, to a time, a named point or a WAL position, followed by a switch of the application's stable endpoint ([DAS-1303](access.md#upgrades-backups-and-restores)); a restore's order among applications that depend on each other, and what never rewinds, are the per-service restore research's (research `per-service-restore.md` §4, §5). A restore by PostgreSQL's continuous archive is of a whole cluster: "this method can only support restoration of an entire database cluster, not a subset" (PG §25.3), which is why the owner amended Q-362 to a cluster per service or consistency group. | Owner, voice 2026-12-17 (about 22:50 and 23:00); Q-362 as amended (2026-12-18); research `per-service-restore.md` §4.3, §6.3; PG §25.3; CloudNativePG "Backup and recovery"; M10.5 | system |
| DDS-006 | MUST | No CloudNativePG cluster holds applications of different trust: every service of the Management Plane has a cluster of its own, every user's application has one of its own, and two applications share a cluster only as members of one consistency group -- a group the restore research derives from `joint` edges, which a service of the plane never has with a user's workload. Each application in a shared cluster still has its own database and roles (DDS-002, [DAS-100](access.md#roles-and-privileges)). | Owner, Q-581 (2026-12-17: segregation); research `per-service-restore.md` §4.2, §4.3, §6.3; L21, L26, L27, L28 | system, review |

### The cluster layout

Q-362 placed every database of a project in one CloudNativePG cluster.
The per-service restore research (§6.3) recommended one cluster per
service, or per consistency group, and the owner amended Q-362 so on
2026-12-18 ([QUESTIONS.md](../QUESTIONS.md), Q-362, Q-347): a cluster and
its databases are written in the project (`database_clusters`,
[access standard](access.md#a-users-application-gets-its-database)), and
the databases of one cluster restore together, which is how a consistency
group is said. Its cost was measured on atomos-build (research §6.3.2): about
190 MB of resident memory (PSS) for one more CloudNativePG instance, of
which about 115 MB are the operator's per-pod machinery and 76 MB
PostgreSQL 19 itself, and up to 0.5 GB of disk for the WAL kept; a
further bare PostgreSQL cluster costs 18 to 29 MB against a further
database.

**What applications in one cluster share**, measured where PostgreSQL's
manual does not say it, and none of it bounded by any setting a role can
be given, since a role may set its own defaults for itself (L26):

| Shared | What one application can do to the others | Evidence |
| --- | --- | --- |
| Transaction ids and the snapshot horizon | An open writing transaction holds every other database's `pg_snapshot_xmin`, and with it a ledger's sequencer (DDS-806) | L21 |
| The lock table | One idle session holding session advisory locks -- outside any transaction, so no transaction timeout ends it -- refused every new connection of the cluster, the superuser's included: "out of shared memory" | L27 |
| The predicate-lock table | Sized for the cluster, `max_pred_locks_per_transaction` times the connections; a serializable transaction of another database fails when it is full | PG §19.12 |
| The notification queue | 8 GB for the cluster; a listener stuck in a transaction stops its cleanup for everyone | PG `NOTIFY` |
| Memory | A role sets its own `work_mem` and `hash_mem_multiplier` (64 GB and 1000 accepted); one backend killed by the kernel ends every session of the cluster while the server reinitialises | L26, L28 |
| Connections | `max_connections` is the cluster's; a role's `CONNECTION LIMIT` holds (a role cannot raise its own) | L26 |
| WAL, disk, checkpoints, I/O | One application's writes fill the WAL and the volume of all | PG §28 |
| Restores and upgrades | A point-in-time restore and a major upgrade are of the whole cluster | PG §25.3 |
| What it sees | Every database's and role's name, every role's memberships and per-database settings, other databases' statistics (`pg_stat_database`, `pg_stat_statements`' counts), other sessions' role, state and transaction | L23, L26 |

Under this layout each row is confined to one application, or to the
members of one consistency group, which the operator joined on purpose by
writing their databases into one cluster: L21, L23, L26 and L27 then bound
only what those members may do to each other. It is the layout that
restores one application natively to any instant, the one CloudNativePG
itself recommends (research §6.3.1), and the one that keeps a user's
application from stopping Identity (L27): in one cluster for a project,
Identity's ledger, its cache invalidation by `LISTEN`, its leader's
advisory lock, its serializable writes and its very connections would
depend on no application of the project misbehaving, held by alarms alone.

## Scope

The section above binds every application's database. The rest of this
page binds every schema that a service of atomos's own creates and
migrates in a database of its CloudNativePG cluster
([The cluster layout](#the-cluster-layout)): Identity's first (Q-347,
M6.9), and every later service that keeps runtime data there. Some of its
rules depend on that layout, and say so: Identity's ledger, its cache
invalidation and its serializable writes rely on no application of
another trust sharing its cluster (DDS-006). Beyond the section above, the page does not bind a user's
application or one a module ships from its maker: that application's
schema is its maker's. It does not bind what is not relational data:
metrics and logs belong to the telemetry stores (VictoriaMetrics and
VictoriaLogs, Q-476), the Management Server's state to its log engine
(M9.26, M9.33), and the CA's to its embedded store (Q-345).

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-001 | MUST NOT | A time series of observations -- a measurement every interval, a log line, a counter's history -- is not kept in PostgreSQL; it goes to the telemetry stores, which compact it themselves. A service keeps in PostgreSQL only records it acts on or must prove. | Q-476; Q-359; builder | review |

## The relational model

A schema is designed logically first: what the facts are, which attributes
determine which, what identifies each thing. The physical design -- types,
indexes, partitions -- follows, and never changes what the model says.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-010 | MUST | Every table is at least in Boyce-Codd normal form: every attribute that determines another is a key. A fact is stated once, in one row of one table. | Codd 1970 §1.4, 1971; Codd 1974 (BCNF, named by Fagin 1977); Date 2019 ch. 4--5 **[source check]** | review |
| DDS-011 | MUST | A multi-valued fact -- a person's groups, a device's addresses -- is a table of its own with one row per value (fourth normal form), never a list in a column: no comma-separated text, no array of references, no `jsonb` array of keys. A column of an array type holds one value that is itself a sequence (a key's parts, a vector), never a set of facts about other rows. | Fagin 1977 (4NF); GitLab "Serializing data" ("don't store serialized data ... This includes storing of comma-separated values"); Karwin 2022 ch. 2 "Jaywalking" | review, catalogue |
| DDS-012 | MUST NOT | Attributes are not modelled as rows of names and values (entity-attribute-value): every attribute is a column of its own type and constraints. | Celko, "Avoiding the EAV of Destruction" (2009); Karwin 2022 ch. 6 | review |
| DDS-013 | MUST NOT | A reference that may point into one of several tables is not one column with a column naming the table ("polymorphic association"): each target is a column of its own with its foreign key, and a `CHECK` that exactly one is written; or the targets share a parent table the reference points to. | Karwin 2022 ch. 7; API-305 (one type per field); builder | review, catalogue |
| DDS-014 | MUST | Every table has a primary key, and every other candidate key -- what identifies a row to the outside, such as an API resource's `name` -- is declared `UNIQUE`. | PG §5.5.4 ("Relational database theory dictates that every table must have a primary key"); Codd 1970 §1.3 | catalogue |
| DDS-015 | MUST | Data is denormalised only on a measured need, written in the data dictionary with the plan test that shows it: the copy names its source and is kept equal to it by the database -- a generated column, or a write in the same transaction held by a `CHECK` or a test -- never by a later job. | Date 2019 ch. 8 **[source check]**; GitLab "Multiple databases" (denormalisation where "there isn't much data" and it "does not update often"); builder | review, test |
| DDS-016 | MUST | A record of what was -- a ledger entry, a value as it stood when something happened -- is a fact about the past and is no denormalisation: it is copied deliberately, never kept equal to the present, and never referenced by a foreign key from it to the present ([History, audit and time](#history-audit-and-time)). | Snodgrass 1999 §8.10 ("A transaction-time table is append-only"); builder | review |
| DDS-017 | SHOULD | A missing value is modelled by a row that is absent rather than a column that is `NULL` where the absence is a fact of its own (a person who has no passkey has no `passkeys` row); `NULL` is kept for an attribute that is not applicable or not yet known, as [DDS-410](#constraints) allows. | Date 2015 ch. 4 and App. C **[source check]**; builder | review |

## Table classes

Every table belongs to one class. The class decides its key, its storage
parameters, its retention and whether it is partitioned, so that a rule is
said once per class and not invented per table.

| Class | What it holds | Key | Changes | Examples |
| --- | --- | --- | --- | --- |
| **Entity** | A thing with an identity and a life of its own; usually an API kind | `uuid`, UUIDv7 ([DDS-300](#types)) | Inserted, updated now and then, deleted | `people`, `groups`, `devices`, `credentials` |
| **Relation** | A fact linking entities, which lives as long as they and the fact do | The foreign keys it joins, composite | Inserted and deleted; seldom updated | `memberships` |
| **Record** | A fact about the past: what happened, who did it, what it was | A position its log's sequencer gives, or an identity ([DDS-301](#types)) | Inserted only; never updated; removed by retention | `ledger_entries` |
| **Ephemeral** | A short-lived row with an expiry, made and removed at a high rate | `uuid` or its own natural key | Inserted, updated in place, deleted soon | `sessions`, `ledger_pending`, idempotency records (API-611) |
| **Reference** | A small set the release itself defines and seeds | Its natural key | By migrations alone | A catalogue whose values carry attributes ([DDS-321](#types)) |

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-100 | MUST | Every table's class is declared in the data dictionary, and its storage parameters, retention and partitioning are its class's ([Bloat, vacuum and storage](#bloat-vacuum-and-storage), [Data that ends](#data-that-ends-retention-partitions-compaction)), any departure argued there. | builder | catalogue |
| DDS-101 | MUST | A record table is append-only against every role that runs the service: its runtime role holds `INSERT` and `SELECT` on it and nothing else -- no `UPDATE`, `DELETE` or `TRUNCATE`, and no privilege on a partition (L33: refused on the parent and on each partition). A row trigger on the table refuses every `UPDATE` and `DELETE`, and a `BEFORE TRUNCATE` trigger refuses `TRUNCATE` on the table and on each of its partitions, made with the partition, since a statement trigger is not cloned to partitions (L33: the parent's alone let the owner truncate a partition). Against the owner the triggers guard against an accident and no more -- the owner may disable or drop them (L33) -- so the record's integrity against its owner rests on the authoritative log outside the database ([DDS-801](#history-audit-and-time)). Retention removes whole partitions ([DDS-602](#data-that-ends-retention-partitions-compaction)), which fires no trigger. | Q-362 (least privilege); M5.29 (the ledger's table append-only); PG §5.8, §37.1, `CREATE TRIGGER` (a row-level trigger is cloned to every partition; a statement on a table fires "statement-level triggers attached to the explicitly named table, but not statement-level triggers for its partitions"); L33 | catalogue, test |
| DDS-102 | MUST | A relation table's primary key is the foreign keys it joins, and it has no surrogate key of its own. | Karwin 2022 ch. 4 "ID Required"; Celko, "Naming Conventions" (2007: no "magical universal id") | catalogue |
| DDS-103 | MUST | The class of a table is a statement about its rows, not about one query; a table whose rows have two lives (a session that is also a record of sign-in) is two tables, each of its class. | builder | review |
| DDS-104 | MUST | A table that extends a row of another one to one -- a credential's kind beside the credential -- is of its parent's class, its key the parent's key. | builder | catalogue |

## Names

A schema speaks the project's one language. The rulebook's words are the
API's (API Standard, [Names](../api/standard.md#names)), and the API's are
the database's: a person reading `people.display_name` in a plan and
`display_name` in a response reads one thing.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-200 | MUST | Every identifier -- schema, table, column, constraint, index, type, function, trigger, role -- is lowercase ASCII letters, digits and single underscores, beginning with a letter, at most 63 bytes, and never quoted: `^[a-z][a-z0-9]*(_[a-z0-9]+)*$`. | PG §4.1.1 (names longer than 63 bytes "will be truncated"; quoting "makes it case-sensitive"); PG wiki "Don't Do This" ("use names_like_this"); squawk `identifier-too-long` | lint, catalogue |
| DDS-201 | MUST NOT | No identifier is a key word PostgreSQL or SQL:2023 reserves (PG Appendix C): a column the API names with one (`from`, `to`, `user`, `order`, `group`) takes the word and the kind of value it holds (`from_address`, `group_uuid`). | PG Appendix C; builder | lint, catalogue |
| DDS-202 | MUST | A table is named as the API names the collection of its rows: the kind's plural noun (`people`, `groups`, `devices`); a relation table by the relation, a plural noun (`memberships`); a record table by what each row is, plural (`ledger_entries`); never a prefix such as `tbl_` and never the schema's name repeated. | API-103; Celko, "Naming Conventions" (2007: "a table is a collective or plural noun"; "tbl- is silly"); ISO/IEC 11179-5 §9 | lint, review |
| DDS-203 | MUST | A column that holds what the API calls a member has the member's name (`name`, `display_name`, `description`, `created`, `updated`, `expires`, `state`); an instant is a past participle or a verb, never `_at`, `_time`, `_date` or `_timestamp`; a quantity's unit is in its type, never in its name. | API-202, API-208, API-209; Rulebook "The glossary" | lint, review |
| DDS-204 | MUST | A column holding a reference is named for the kind or the relation it refers to and the key it holds: `person_uuid`, `owner_uuid`, `group_uuid`; a log's position `<log>_position` (`ledger_position`); never a bare `id`, and never the referenced table's name alone. | ISO/IEC 11179-5 §9 (object class, property, representation terms); Celko, "Naming Conventions" (name a key "for what it is"); API-207; builder | lint, catalogue |
| DDS-205 | MUST | Every constraint and index is named explicitly, in PostgreSQL's own convention, so that the name written is the name PostgreSQL would have given: `<table>_pkey`, `<table>_<columns>_key` (unique), `<table>_<columns>_fkey`, `<table>_<columns>_check`, `<table>_<columns>_excl`, `<table>_<column>_not_null`, and an index `<table>_<columns>_idx`; a partial or expression index adds what selects it (`sessions_person_uuid_active_idx`). Where PostgreSQL's own name says nothing -- a `CHECK` over several columns, which it names `<table>_check` -- the constraint is named for the column it constrains (`people_updated_check` for `updated >= created`). | L15; GitLab "Constraint naming convention" (explicit names; its prefixes not taken, see conflicts) | lint, catalogue |
| DDS-206 | MUST | A service's objects live in one schema named for the service (`identity`), owned by its owner role; nothing of a service is in `public`, and every name in a migration is qualified by the schema. | PG §5.10.6 (the secure usage pattern); squawk `require-table-schema`; Q-362 | lint, catalogue |
| DDS-207 | MUST | A boolean column names the property positively, without `is_`, `has_` or `no_`; where a yes or no would hide a third answer, it is an enumeration ([DDS-320](#types)). | API-204, API-205 | lint, review |

## Types

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-300 | MUST | An entity's primary key is `uuid uuid NOT NULL DEFAULT uuidv7()`, the value the API carries as the resource's `uuid` (API-130, API-133): one identifier from the row to the response, made by the database and never written by the application. | RFC 9562 §2.1 (time-ordered UUIDs for "database-index locality"), §5.7; PG §9.14 (`uuidv7()`, new in 18); L1; builder (see the reasoning below) | catalogue, lint |
| DDS-301 | MUST | A record's key is a `bigint`: a position given by its log's sequencer where anyone follows the log by position ([DDS-806](#history-audit-and-time)), else `GENERATED ALWAYS AS IDENTITY`. Never `serial`, never `integer`. | PG §5.3 (identity columns), §9.17 (sequences are not gapless); PG wiki "Don't use serial"; squawk `prefer-identity`, `prefer-bigint-over-int`; L17 | catalogue, lint |
| DDS-302 | MUST NOT | A UUID is never a secret or a capability: a token whose possession grants anything is 256 random bits, stored only as its SHA-256 digest ([DDS-904](#personal-and-secret-data)). A UUIDv7 reveals the order and the instant of its making, and a schema relies on neither. | RFC 9562 §8 ("MUST NOT be used as security capabilities"), §6.12 (opacity); PG §9.14 (`uuid_extract_timestamp`) | review |
| DDS-310 | MUST | An instant is `timestamptz`, with no precision modifier. `timestamp` without a zone, `timetz` and `timestamptz(p)` are not used, but for [DDS-312](#types). | PG §8.5.1.3 ("stored internally as UTC"), §8.5.3 ("We do not recommend using the type time with time zone"); PG wiki "Don't Do This" (timestamp, timetz, `timestamptz(0)` rounds); squawk `prefer-timestamptz`; GitLab migration style guide (timestamps with time zone); L11 | lint, catalogue |
| DDS-311 | MUST | A calendar day is `date`; a period is a range with a closed lower and open upper bound, `[)` -- `tstzrange` or `daterange` -- or two columns compared as `>= lower AND < upper`; never `BETWEEN` on instants. | PG §8.17; Kulkarni and Michels 2012 §2.1 ("closed-open period model"); PG wiki "Don't use BETWEEN" | review, lint |
| DDS-312 | MAY | A civil time in the future that people set in a place -- a maintenance window at 03:30 Berlin time next March -- is stored as a `timestamp` without zone beside the IANA zone's name (`text`, checked by the service against the zone database the image carries -- a `CHECK` cannot read `pg_timezone_names`), and the instant is computed when it is needed, since the zone's rules may change before it comes. | IANA tz "Theory and pragmatics" ("current predictions will be incorrect after future governments change the rules"); Skeet 2019 (secondary); PG §8.5.3 | review |
| DDS-313 | MUST | Every session of a service runs with `TimeZone` UTC, and no query depends on the session's zone; an instant is converted for a person only at the edge that shows it. | PG §8.5.1.3; Diesel and diesel-async set `TIME ZONE 'UTC'` on connect | test |
| DDS-314 | MUST | A duration is `interval`, written from the rulebook's units (`30s`, `90d`); a month or a year is used only where a calendar month is meant, since `interval` keeps months, days and microseconds apart. | PG §8.5.4 ("stored as three integral fields: months, days, and microseconds"); Rulebook "Values" | review |
| DDS-315 | MUST | Text is `text` with a `CHECK` on its length in characters and, for what a person writes, on its form (API-309: NFC, no control or directional characters but where allowed). `varchar(n)`, `char(n)` and an unbounded text column are not used. | PG §8.3 ("There is no performance difference among these three types"); PG wiki "Don't use char(n)", "Don't use varchar(n) by default"; GitLab "Strings and the Text data type" ("text columns should always have a limit set"); squawk `ban-char-field`, `prefer-text-field`; API-309 | lint, catalogue |
| DDS-316 | MUST | A database is created with the builtin locale provider and `PG_UNICODE_FAST` (`initdb --locale-provider=builtin --builtin-locale=PG_UNICODE_FAST`, encoding UTF-8): text compares and sorts by code point, deterministically, exactly as the API compares names (API-222), and no index depends on the C library's or ICU's version. | PG §23.1.4, §23.2.2.1 (builtin collations "stable within a PostgreSQL major version"); PG wiki "Locale data changes" (glibc 2.28: "a query could fail to find data that is actually there"); CloudNativePG "Bootstrap" (`localeProvider`, `builtinLocale`); L16 | catalogue, system |
| DDS-317 | MUST | An order meant for a reader -- a list of display names -- is asked for explicitly with an ICU collation in the query (`ORDER BY display_name COLLATE "und-x-icu"`), never by a column's or the database's collation, and is never the order of a key or of paging. | PG §23.2.2.3; API-705 (paging stable); builder | review, plan |
| DDS-318 | SHOULD NOT | A nondeterministic collation is not used; a value compared without case is held in its folded form beside it or behind an expression index on `casefold(...)` (18). Where one is used, the data dictionary argues it, since B-tree deduplication is lost and pattern matching is limited. | PG §23.2.2.4 ("their use leads to a performance penalty ... B-tree cannot use deduplication"), §9.4 (`casefold`, new in 18); L10 | review, catalogue |
| DDS-319 | MUST | An exact number -- money, a quota, a count beyond `bigint` -- is `numeric` with a precision and scale fit for it, or an integer of the smallest unit; an amount of money is a pair of the amount and its ISO 4217 currency code (`text`, `CHECK (currency ~ '^[A-Z]{3}$')`), the minor unit taken from ISO 4217's list. `money`, `real` and `double precision` are never used for them. | PG §8.1.2, §8.1.3 ("If you require exact storage ... use the numeric type"), §8.2 (`money` depends on `lc_monetary`); PG wiki "Don't use money"; ISO 4217 List One (SIX, 2026-09-17: JPY 0, BHD 3 minor units); Karwin 2022 ch. 10 | lint, catalogue |
| DDS-320 | MUST | An enumeration of fixed values is `text` with a named `CHECK (column IN (...))` of the API's `snake_case` values, mapped to one Rust enum; PostgreSQL enum types are not used. | PG §8.7.4 ("Existing values cannot be removed ... nor can the sort ordering ... be changed"); L9; API-206; builder (see conflicts) | lint, catalogue |
| DDS-321 | MUST | Values that carry attributes of their own, or that runtime data adds to, are rows of a reference or entity table with a foreign key to them, not an enumeration. | Celko 2005 ch. 5 **[source check]**; builder | review |
| DDS-322 | MUST | An address is `inet`, a network `cidr`, a hardware address `macaddr8`; a key, a digest or a ciphertext is `bytea` with a `CHECK` on its length; never text holding hexadecimal or base64 -- but a value whose own specification defines it as text, such as a password hash in the PHC string form, which is stored in that form. | PG §8.9, §8.4; Winand, "Numeric strings" ("Use numeric types to store numbers"); PHC string format; builder | lint, catalogue |
| DDS-323 | MUST | `jsonb`, never `json`, and only for a document whose structure another specification or another component owns and the service stores and returns whole -- an event's payload, a registration's metadata of RFC 7591 -- through the checked layer ([access standard](access.md#the-checked-layer-for-jsonb)). An attribute that is filtered, joined, ordered, constrained, referenced or updated on its own is a column. | PG §8.14 ("most applications should prefer to store JSON data as jsonb"), §8.14.2 ("any update acquires a row-level lock on the whole row ... limiting JSON documents to a manageable size"); GitLab "Serializing data"; L12; M5.29 | review, catalogue |
| DDS-324 | MUST | A `jsonb` column has a `CHECK` on its top-level type and on its size, `octet_length(column::text) <= <bound>`, the bound at most 64 KiB and argued in the data dictionary. | GitLab migration style guide ("New JSONB and JSON columns must also have a database-level size limit", 64 KB); PG §66.2 (out of line above about 2 kB) | lint, catalogue |
| DDS-325 | MUST NOT | Large binary objects (`lo`, `oid` references) are not used, and no value larger than 1 MiB is stored in a row; a larger object is the backup hub's or the object store's, the row keeping its digest. | GitLab migration style guide ("use object storage and store references"); Karwin 2022 ch. 12; builder | lint, catalogue |
| DDS-326 | SHOULD | Columns are ordered widest fixed alignment first -- 8-byte types, then `uuid`, 4-, 2- and 1-byte types -- and variable-length types last, so that no row carries padding. | PG §52.64 (`typalign`: "padding is inserted before a datum"); GitLab "Ordering table columns"; L5 | catalogue |

**Why UUIDv7 keys and not `bigint` (DDS-300).** The API gives every
resource a `uuid` (API-130). With a `bigint` key, each entity table would
carry two keys, two unique indexes and a mapping between them at every
edge; with a random UUID key, the index loses locality. Measured at ten
million rows (L1): the UUIDv7 key's index is 41 % larger than a `bigint`'s
and the heap 18 %, with the same 90 % leaf density, while UUIDv4 costs 83 %
more index, leaves a third of each page empty and writes 61 % more WAL.
Loading those ten million rows in one statement took UUIDv7 1.9 times as
long as `bigint` (18.1 s against 9.4 s, L1), a bulk load being nothing but
key generation, index and WAL. Writes as a service makes them -- single
rows from 16 concurrent clients -- showed no difference beyond the spread
between runs (L35: 77 000 to 123 000 transactions a second for either
key), since each commit's WAL flush dominates; PostgresAI's measurement at
a hundred million rows (5 November 2026, secondary) likewise finds
UUIDv7's throughput within 1 % of `bigint`'s. At Identity's
scale -- hundreds of thousands of records (M6.22) -- the width costs
megabytes; one identifier from the database to the API, made where the row
is made, independent of any sequence and mergeable across sites, is worth
it. The value is made by `uuidv7()`, whose sub-millisecond fraction (RFC
9562 §6.2, method 3) keeps it increasing within a session -- behaviour of
PostgreSQL's source, not a documented guarantee, and none is needed: the
key's order is locality, never meaning ([DDS-302](#types)). Records, which
are inserted in volume, are referenced by nobody and are followed by
position, keep `bigint` ([DDS-301](#types)).

## Constraints

The database holds every invariant it can state: what the service checks
first for a good error, the database holds for every path, including the
ones not yet written.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-400 | MUST | Every column is `NOT NULL` unless the data dictionary names it and says what its absence means, in the API's terms (API-303: an absent member means its documented default). | PG §5.5.2 ("In most database designs the majority of columns should be marked not null"); Date 2015 ch. 4 **[source check]**; API-303 | catalogue |
| DDS-401 | MUST NOT | A boolean is never nullable: a third answer is an enumeration. | API-205; builder | catalogue |
| DDS-402 | MUST | Every rule a row must keep that the database can express -- a range, a form, an order of two instants, exactly one of several columns -- is a named `CHECK`, and the service's own validation and the `CHECK` agree, held by a property test that feeds both the same generated values. A rule several columns share -- API-309's free text -- is one immutable SQL function of the schema that every such `CHECK` calls, its `search_path` set and its `EXECUTE` granted to the runtime role alone. | PG §5.5.1, `CREATE FUNCTION`; API-302, API-309; builder | catalogue, test |
| DDS-403 | MUST | Every reference between rows of one database is a foreign key, `NOT DEFERRABLE` unless a cycle requires otherwise. | Codd 1970 §1.3; PG §5.5.5 | catalogue |
| DDS-404 | MUST | A foreign key's action is `NO ACTION`, and the service deletes or changes the rows that depend on a row itself, in the same transaction, so that each change is in its ledger (API-1106). `CASCADE` is used only for rows the service records nowhere and whose life ends with their parent's (API-101), argued in the data dictionary; `SET NULL` only for an optional reference whose loss the API documents. | PG §5.5.5 ("If the two tables represent independent objects, then RESTRICT or NO ACTION is more appropriate"); API-137, API-138, API-1106; builder (GitLab's `CASCADE` default not taken, see conflicts) | catalogue, review |
| DDS-405 | MUST | The columns of every foreign key are the leading columns of an index of the referencing table, or a unique index of that table covers a subset of them (a kind's table keyed by its parent's key), made before the foreign key. | PG §5.5.5 (a delete of the referenced row "will require a scan of the referencing table"); GitLab "Foreign keys" ("Indexes are required for all foreign keys and they must be added before the foreign key"); L2 (73 times faster) | catalogue |
| DDS-406 | MUST NOT | Nothing has a foreign key to a record table, and a record has none to an entity: a record outlives what it is about ([DDS-016](#the-relational-model)), and refers to it by its `uuid` alone. | builder | catalogue |
| DDS-407 | MUST | A rule over several rows that a unique index cannot hold -- no two overlapping periods for one key -- is an exclusion constraint, or from 18 a key `WITHOUT OVERLAPS` over a range, never a check in the service alone. | PG §5.5.6, `CREATE TABLE` (`WITHOUT OVERLAPS`, new in 18; `btree_gist` "the expected way to use this feature"); PG §8.17.10 | catalogue, test |
| DDS-408 | MUST NOT | A constraint is not `NOT ENFORCED` (18), and no trigger enforces what a declarative constraint can. | PG `CREATE TABLE` ("It is then up to the application code to ensure that the constraints are satisfied"); Celko 2009 ("Triggers are procedural and not declarative"); builder | catalogue |
| DDS-409 | MUST | A `UNIQUE` constraint over a nullable column says which it means: `NULLS NOT DISTINCT` where one absent value may stand once, the default where any number may. | PG §5.5.3 (`NULLS NOT DISTINCT`, new in 15) | review, catalogue |
| DDS-410 | MAY | `NULL` stands for "not applicable" or "never" in an optional attribute whose absence the API exposes as an absent member -- a membership without expiry, a device without owner -- since the types that map an instant to Rust have no infinity. | API-303; builder | review |

## Indexes

An index is a promise to a query. Each one is paid on every write
(Winand: "The number of indexes on a table is the most dominant factor for
insert performance"), so each one names the query it serves.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-500 | MUST | Every index serves a constraint or a named query of the data dictionary, and the plan test shows that query using it. | Winand, "Insert" ("Use indexes deliberately and sparingly"); GitLab "Adding database indexes" ("Is the overhead of maintaining the index worth the reduction in query timings?") | plan, catalogue |
| DDS-501 | MUST | A multicolumn index puts the columns compared for equality first and the one compared by range last, and has at most three key columns unless the data dictionary argues more. | Winand, "Greater, Less and BETWEEN" ("index for equality first -- then for ranges"); PG §11.3 ("Indexes with more than three columns are unlikely to be helpful") | review, plan |
| DDS-502 | MUST NOT | No index is a prefix or a duplicate of another (`(a)` beside `(a, b)`), and no unique constraint is indexed twice -- but for a unique constraint of the key and a discriminator (`UNIQUE (uuid, kind)`) that composite foreign keys refer to, which the key's own index cannot serve. | PG §11.6 ("doing so would just duplicate the automatically-created index"); GitLab database review (a composite index makes its prefixes redundant); PG wiki "Index Maintenance" | catalogue |
| DDS-503 | MUST | A predicate on a function of a column is served by an index on exactly that expression, or the query is written on the column; an index on an expression is used only where the plan test shows the expression. | Winand, "Case-insensitive search" ("The database can use a function-based index if the exact expression of the index definition appears"); PG §11.7 | plan |
| DDS-504 | SHOULD | A query over a small, stable part of a large table -- the open rows of a queue, the active sessions -- is served by a partial index whose predicate is a constant the query repeats; many partial indexes in place of one index or a partition are not used. | PG §11.8 ("This is a bad idea!" of many partial indexes; "look into using partitioning instead"); Winand, "Partial indexes" | plan, review |
| DDS-505 | MAY | A column is added with `INCLUDE` only where the plan test shows an index-only scan the query needs, on a table whose visibility map is kept current (record and relation classes). | PG §11.9 ("a win only if a significant fraction of the table's heap pages have their all-visible map bits set"); Winand, "Index-only scan" ("Do not design an index for an index-only scan on suspicion only") | plan |
| DDS-506 | SHOULD | The instant of a large record table, whose rows arrive in time order, is indexed by BRIN, not B-tree. | PG §65.5.1 ("columns ... with some natural correlation with their physical location") | plan, review |
| DDS-507 | MUST NOT | No GIN index covers a whole `jsonb` document; a document that is searched breaks [DDS-323](#types). | PG §8.14.4; DDS-323 | catalogue |
| DDS-508 | MUST | A table has at most 15 indexes. | GitLab "Adding database indexes" ("GitLab enforces a limit of 15 indexes per table") | catalogue |
| DDS-509 | MUST | An index that no query has used over a review period of six months -- on the primary and on every replica, since a replica's reads count -- is removed, unless it serves a constraint. The six months are read from the exported time series of each index's scans, never from `pg_stat_user_indexes` alone, whose counters start again after a crash, a failover and a major upgrade. | GitLab "Adding database indexes" (`idx_scan` "for at least the last 6 months"); Crunchy Data, "Top 10 Postgres Management Tasks" (2023: "An unused index on the primary might be used on the replica") | review, system |
| DDS-510 | MUST | A list is paged by its key (keyset), never by `OFFSET`, ordered by a unique column or a unique tail (`ORDER BY created, uuid`), the order's columns indexed. | API-704, API-705; Winand, "Paging Through Results" ("Paging requires a deterministic sort order"), "no-offset"; GitLab "Pagination guidelines" | plan, review |
| DDS-511 | MUST NOT | A list does not count its total (API-704); a figure shown to a person is a bounded count ("1000+") or an estimate from the statistics. | API-704; GitLab "Pagination guidelines" ("Avoid presenting total counts, prefer limit counts") | review |

## Data that ends: retention, partitions, compaction

Data that is kept for ever grows for ever. Every table says when its rows
end and what removes them, and the removal is cheap by design.

**Who removes them: the application itself** ([DDS-004](#every-applications-database)).
The first version of this page had one keeper in `atomos-db` maintain every
service's database. The owner withdrew it (2026-12-17), and the reasons it
had are mostly gone: series of observations, the bulk of what a
maintenance service would compact, are not kept in PostgreSQL at all
([DDS-001](#scope)), and a service that knows its own data is the one to
remove it, on its own schedule, under its own tests. What is left for
atomos's own services, honestly counted: the Management Server keeps its
state in its log engine and the CA in its embedded store, so the one
planned user of PostgreSQL is Identity (Q-347; Q-512 keeps it there, and
lets the plane's other services follow). Its maintenance is expired sessions (an hour after
`expires`), idempotency records (after 24 hours, API-611), finished
operations (after 7 days, API-806) and its ledger's retention (years,
M6.21's).

**Partitions, re-examined.** Only one class still needs them: a record
table with a retention by time. The reason is not size but integrity. A
record is append-only ([DDS-101](#table-classes)): no role that runs the
service may delete one, and a trigger refuses it to the owner as well. Rows that must end after
their retention can then end only as a whole partition, detached and
dropped -- which no row trigger sees and which needs no `DELETE` on the
ledger for anyone. The alternative, batched `DELETE`s of old entries,
needs a role allowed to delete ledger entries and a trigger that lets it:
the very path append-only closes. It also costs a vacuum of what it
removed, where dropping a month of seven million rows took 24 ms and no
vacuum (L6). An ephemeral table needs no partitions: its rows live hours
or days, so it stays small and bounded batches remove them. An entity
table is not partitioned below 100 GiB. Summaries kept after their rows
had no user among atomos's services and were withdrawn (DDS-620).

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-600 | MUST | Every table declares in the data dictionary how long its rows are kept and what ends them, by class: an entity's row and its relations end with its deletion; an ephemeral row a bounded time after its expiry; a record when its retention has passed. Nothing is kept "until somebody cleans up". | GDPR Art. 5(1)(e), Art. 30(1)(f); EDPB Guidelines 4/2019 ¶53, ¶82 ("Deletion of certain personal data should be automated"); Brandur Leach 2022 (secondary) | catalogue, review |
| DDS-601 | MUST | The retentions atomos's own rules fix are kept as written: an idempotency record at least 24 hours (API-611), an operation at least 7 days after it is final (API-806), an event position as long as the stream promises (API-821). The ledger's retention and what it keeps of a person are M6.21's to decide. | API-611, API-806, API-821; M6.21 | test, review |
| DDS-602 | MUST | Rows that end are removed by the cheapest means of their class: a record table's by dropping a whole partition; an ephemeral table's by deleting in batches of at most 10 000 rows in short transactions, ordered by an indexed instant, with a pause between batches; never one statement over an unbounded set. | PG §5.12.1 ("far faster than a bulk operation ... entirely avoid the VACUUM overhead caused by a bulk DELETE"); GitLab "Batching best practices" ("The safe limit is generally at most 10k rows"); L6 | test, review |
| DDS-603 | MUST | A service of atomos's own maintains its data ([DDS-004](#every-applications-database)) through `atomos-db`'s maintenance library, which it embeds, in two runs split by privilege, so that each holds the least it needs. **Rows**: `<service> maintain`, a CronJob of the service's own workload (a systemd timer of its own where it runs on the host), scheduled at least as often as its shortest retention needs, runs as the **runtime** role, which already holds `DELETE` on the ephemeral tables whose rows it removes. **Partitions**: making them ahead, detaching and dropping them need the table's owner, so `<service> partitions` logs in as the migrator and acts as the owner, under the lease the planner's executor holds for the database, so that it and a migration never run at once; it runs in the migration's step after the expanding migrations ([DDS-612](#data-that-ends-retention-partitions-compaction), [DAS-901](access.md#migrations)) and once a day in a CronJob of its own, the only two places the pooler presents the migrator's certificate ([DAS-205](access.md#connection-security)). Each run's removals, partitions made, detached and dropped, and outcome are logged and exported ([DAS-1203](access.md#observability)). | Owner, Q-581 (2026-12-17); PG `ALTER TABLE` ("You must own the table to use ALTER TABLE"); Q-362 (least privilege); independent review (the owner's key on an hourly timer); research `atomos-migrations.md` §2.3 (rule 6: `_migrator`'s scope) | test, review |
| DDS-604 | MUST | A ledger's entries -- in its authoritative log and in its replica in the database ([DDS-801](#history-audit-and-time)) -- are kept at least as long as the oldest backup the service can be restored from, which DDS-906 bounds, so that every restore point can be bridged to the present by the entries since; and retention never removes the partition that holds the newest entry, which the sequencer continues from. | Research `per-service-restore.md` §4.5 (a restore older than the ledger can bridge is refused), §5.3 (prefix check, forward refill); DDS-906 | test, review |
| DDS-610 | MUST | A record table with a retention by time is range-partitioned by its instant from its creation, a partition per month unless a month would exceed 50 GiB (then per week or day) or the retention exceeds twenty years (then per year), so that it holds at most a few hundred. No other table is partitioned unless it would exceed 100 GiB: an ephemeral table is kept small by its batches, an entity table stays whole. | DDS-101 (append-only: rows end only as whole partitions); L6; PG §5.12.6 ("Never just assume that more partitions are better"); GitLab "Partitioning" ("tables can only be partitioned at their creation"), "Large tables limitations" (keep all tables under 100 GB) | catalogue, review |
| DDS-611 | MUST | A partitioned table holds at most a few hundred partitions at once, and its queries name its partition key so that all but a few are pruned, shown by the plan test. | PG §5.12.6 ("up to a few thousand partitions fairly well, provided that typical queries allow the query planner to prune all but a small number"); L6 | plan |
| DDS-612 | MUST NOT | A partitioned table has no default partition: a row outside every partition is refused, loudly (L34: "no partition of relation ... found for row"). The migration that creates the table creates the parent alone, since a migration is fixed when the service is compiled and cannot know the period in which it first runs; `<service> partitions` then makes the current period's partition and three ahead from the clock, in the same init container, after the migrations and before the service starts ([DDS-603](#data-that-ends-retention-partitions-compaction)), and keeps at least three periods ahead each day; an alarm is raised when fewer than two lie ahead. Its test starts the service the first time with the clock a year past the migration's writing. | PG `ALTER TABLE` (`DETACH ... CONCURRENTLY` "is not allowed if the partitioned table contains a default partition"); CONTRIBUTING §6a; pg_partman 5.5 (`p_premake` 4; its default partition not taken, see conflicts); L34 | catalogue, test |
| DDS-613 | MUST | A partition is removed by `DETACH PARTITION ... CONCURRENTLY` and then dropped, each as its own transaction. The detach waits, as a lock wait, for every transaction that may still see the partition, and a `lock_timeout` cuts it, leaving the partition *pending detach*, after which every further detach on the table is refused (L34); so the detach's `lock_timeout` and `statement_timeout` lie above the longest transaction a runtime connection may hold (its `transaction_timeout`, [Sessions and timeouts](access.md#sessions-and-timeouts)), and every run first finishes a pending detach (`pg_inherits.inhdetachpending`) with `DETACH PARTITION ... FINALIZE`. Every partition is made one way, as a table of its own -- `LIKE` the parent `INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE`, with its class's storage parameters written, which `LIKE` does not copy, and its own `BEFORE TRUNCATE` trigger ([DDS-101](#table-classes)) -- with a `CHECK` matching its bounds, attached (`ATTACH PARTITION` takes `SHARE UPDATE EXCLUSIVE` on the parent, where `CREATE TABLE ... PARTITION OF` takes `ACCESS EXCLUSIVE`), and the `CHECK` dropped. The catalogue test holds every partition's storage, parameters and triggers to its class. | PG §5.12.2.2 ("it is recommended to avoid this scan by creating a CHECK constraint matching the expected partition constraint"; `ATTACH PARTITION` "requires only a SHARE UPDATE EXCLUSIVE lock on the partitioned table rather than the ACCESS EXCLUSIVE lock required by CREATE TABLE"), `ALTER TABLE` (`DETACH ... CONCURRENTLY`, 14; "If FINALIZE is specified, a previous DETACH CONCURRENTLY invocation that was canceled or interrupted is completed"); squawk `require-concurrent-partition-detach`; L33, L34 | lint, test |
| DDS-614 | MUST | Partitions are kept by the application that owns them ([DDS-603](#data-that-ends-retention-partitions-compaction)), never by an extension or a service outside it: for atomos's services, one implementation in `atomos-db`'s maintenance library, in Rust, under its tests. | Owner, Q-581 (2026-12-17); DAS-108 (no extension off the list); builder (pg_partman's background worker and default partition not taken, see conflicts) | review |
| DDS-620 | withdrawn | Withdrawn 2026-12-17 with the central keeper: no service of atomos's own keeps a summary that must outlive its rows -- a count over time is a series of observations, the telemetry stores' ([DDS-001](#scope)). A service that one day needs one adds the rule here, through review. | Owner, Q-581 (2026-12-17) | -- |
| DDS-621 | MUST | Out-of-line values are compressed with `lz4` (`default_toast_compression`, 19's default; set for 18); a column that holds incompressible bytes -- a ciphertext, a digest -- is `SET STORAGE EXTERNAL`, so that no compression is tried. | PG §66.2 ("EXTERNAL allows out-of-line storage but not compression"), PG 19 release notes ("Change the default TOAST compression method from pglz to the more efficient lz4"); L0 | catalogue |

## Bloat, vacuum and storage

An `UPDATE` or `DELETE` leaves the old row version behind until vacuum
removes it; a table that is vacuumed too seldom grows, and one that is
never frozen stops the cluster. The cluster's settings are derived from the
hardware (Q-362, M5.9); this section sets what is the table's.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-700 | MUST | Every table carries its class's storage parameters, set when it is created: **entity** `fillfactor = 90` where rows are updated in place, else 100, `autovacuum_vacuum_scale_factor = 0.05`, `autovacuum_analyze_scale_factor = 0.05`; **relation** `fillfactor = 100` and the entity's scale factors; **record** (each partition) `fillfactor = 100`, `autovacuum_vacuum_insert_scale_factor = 0.05`, `autovacuum_analyze_scale_factor = 0.02`; **ephemeral** `fillfactor = 80` where rows are updated in place, else 100, `autovacuum_vacuum_scale_factor = 0.01`, `autovacuum_vacuum_threshold = 1000`, `autovacuum_analyze_scale_factor = 0.02`; **reference** the defaults. | PG `CREATE TABLE` "Storage Parameters" ("in heavily updated tables smaller fillfactors are appropriate"), §66.7 (HOT), §24.1.6 (thresholds); Vondra 2024 (`0.01` and `1000` for large tables); Azure "Autovacuum tuning" (0.05--0.1); L3; builder (the figures, to be measured by M0.44) | catalogue |
| DDS-701 | MUST | A column that is updated often -- a session's `seen`, a counter -- is in no index, so that its updates stay heap-only, and is written no more often than its purpose needs: a session's last use at most every five minutes. | PG §66.7 ("The update does not modify any columns referenced by the table's indexes"); L3; builder | catalogue, review |
| DDS-702 | MUST | A table expected above ten million rows has `autovacuum_vacuum_scale_factor = 0.01` and `autovacuum_vacuum_threshold = 1000` whatever its class, so that a vacuum never waits for a fifth of the table to be dead. | PG §24.1.6 (vacuum threshold = base + scale factor × tuples, capped by `autovacuum_vacuum_max_threshold`, 18); Vondra 2024 ("for a 1TB table this means we can accumulate up to 200GB of dead rows"); Azure "Autovacuum tuning" ("a table containing a billion rows needs to change 200 million rows") | catalogue |
| DDS-703 | MUST NOT | No table has autovacuum switched off, and no schema change or job holds a lock that conflicts with `SHARE UPDATE EXCLUSIVE` on a table for longer than a statement. | PG §24.1.6 ("can effectively prevent autovacuums from ever completing"); PG wiki "Tuning" ("vacuum more often, not less") | catalogue, review |
| DDS-704 | MUST | Bloat is measured, not guessed: each table's dead rows, its last vacuum, its share of heap-only updates, and the age of the oldest unfrozen transaction per database are metrics of the dashboards, with an alarm at a transaction age of 500 million and a critical one at a billion. | PG §27.2.19 (`n_dead_tup`, `n_tup_hot_upd`, `last_autovacuum`); AWS "Autovacuum" (alarms at 500 million, 1 and 1.5 billion); PG §24.1.5 | system |
| DDS-705 | MUST | A table that has bloated beyond what vacuum gives back is rewritten by `REPACK ... CONCURRENTLY` (19), never by `VACUUM FULL` or `CLUSTER`, which hold `ACCESS EXCLUSIVE` for the whole rewrite. Its limits are planned for: it is not MVCC-safe (a transaction older than the rewrite sees the table empty), it needs a primary key or an index as replica identity and a free slot of `max_repack_replication_slots`, and it rewrites a partitioned table partition by partition. On 18 there is no online rewrite: a bloated table is rewritten in a declared maintenance window, or replaced by expand and contract. | PG 19 release notes ("Allow REPACK to rebuild tables without access-exclusive locking"), PG 19 `REPACK`; PG §24.1.1 ("VACUUM FULL requires an ACCESS EXCLUSIVE lock"); squawk `prefer-repack`; L8 | lint, review |
| DDS-706 | MUST | Extended statistics (`CREATE STATISTICS`) are declared for columns a named query filters together whose values depend on each other, where the plan test shows an estimate wrong by more than ten times without them; a column whose skewed values the default statistics target (100) misestimates by as much gets its own target (`ALTER COLUMN ... SET STATISTICS`). | PG §14.2.2 ("an assumption that does not hold when column values are correlated"), §19.7.4 (`default_statistics_target`); builder (the factor) | plan |
| DDS-707 | MUST | No index is invalid: the catalogue test refuses an index whose `indisvalid` is false, and a bloated index is rebuilt by `REINDEX ... CONCURRENTLY`, its bloat a metric of the dashboards beside the tables'. | PG `CREATE INDEX` (an invalid index "will be ignored for querying purposes because it might be incomplete; however it will still consume update overhead"), `REINDEX` (`CONCURRENTLY`) | catalogue, system |

## History, audit and time

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-800 | MUST NOT | There is no soft deletion: a deleted row is deleted (API-144); what happened is in the ledger, and a thing set aside to be taken back has a `state` that says so. No `deleted` column and no query filtering it. | API-144; Brandur Leach 2022 (secondary: "soft deletion logic bleeds out into all parts of your code"; "foreign keys are effectively lost"); GDPR Art. 17; AIP-164 (optional, not taken) | catalogue, review |
| DDS-801 | MUST | Every change of runtime data and its ledger entry are written in one transaction (API-604), the entry into the ledger's pending table -- the transactional outbox -- so that no change is made unrecorded and no entry records a change that was rolled back. The **authoritative** ledger is `atomos-ledger`'s chained log (M18.6, M6.16), anchored in the TPM and kept outside the service's database and every unit a restore may roll back; the table in the database is its **replica**. The sequencer ([DDS-806](#history-audit-and-time)) gives each ended entry its position and chain value through `atomos-ledger`, appends it to the log, and only then, in one transaction, writes it into the replica and deletes it from the pending table; the pending entry's `uuid` makes a repeated append a no-op, so that a crash between the two leaves the log ahead and the next run completes the replica from it. After a point-in-time restore the replica must be a prefix of the log -- its newest chain value equal to the log's at that position, or the restore is refused before anything is switched -- and is then refilled forward from the log, a `restored` entry appended, and a new epoch of the stream begun (API-821). | API-604, API-821, API-1106; M6.16; M9.17; M18.6; research `per-service-restore.md` F2, §5.3 (the in-database ledger "the transactional outbox and a replica", the prefix check as a consistency proof of RFC 9162) | test |
| DDS-802 | MUST | A ledger entry records the change as it was then -- the instant, the actor, the kind and `uuid` of what changed, the action, the request's idempotency key and trace -- and the values it needs to be read later, its personal data as [DDS-903](#personal-and-secret-data) says; it is never updated. | API-615, API-1106; Snodgrass 1999 §8.10 ("transaction time is defined only in the past"); DDS-101 | catalogue, test |
| DDS-803 | MUST | History of the system's own changes (transaction time) is kept by the service writing its ledger, not by triggers and not by an extension: PostgreSQL has no system-versioned tables, and a trigger cannot know the actor, the request or the reason. | PG Appendix D.2 (T180 "System-versioned tables" unsupported); Kulkarni and Michels 2012 §2.3 | review |
| DDS-804 | MUST | Where the domain itself keeps periods -- a price valid from one day to another, of which every past period is kept -- the period is a range column under a key `WITHOUT OVERLAPS` (18), and a reference that must hold for the whole period is a temporal foreign key (`PERIOD`). | PG `CREATE TABLE` (`WITHOUT OVERLAPS`, `PERIOD`, new in 18; temporal foreign keys allow `NO ACTION` alone); Kulkarni and Michels 2012 §2.2; PG 19 release notes (a section on temporal tables) | catalogue, test |
| DDS-805 | MUST | `created` is set by the database (`DEFAULT now()`, the transaction's instant, one for everything a change writes) and never changed; `updated` is set by the service in every `UPDATE`, held by `CHECK (updated >= created)`; a `revision bigint` counts the changes and is the source of the entity tag (API-600, API-601), which the API derives from it so that the count itself is never shown. | PG §9.9.5 (`now()` is the transaction's start); API-130, API-600, API-601; builder | catalogue, test |
| DDS-806 | MUST | A position that a follower reads in order (the event stream's `Last-Event-ID`, API-820, API-821) is given without gaps and never to an entry an earlier reader could have missed: the writing transaction inserts its entry into the log's pending table with its `pg_current_xact_id()`; one sequencer at a time -- the service's leader, `READ COMMITTED` -- moves in batches the entries whose transaction id is below `pg_snapshot_xmin(pg_current_snapshot())`, every one of which has ended, into the log with the next positions and their chain values, deleting them from the pending table in the same transaction. An identity column, a sequence and a locked head row under `SERIALIZABLE` writers are never such a position. | L17, L19; PG §9.17 ("cannot be used to obtain gapless sequences"), §9.27.8 (`pg_current_xact_id`; xmin: "All transaction IDs less than xmin are either committed and visible, or rolled back and dead"); API-821 ("none twice and none missed") | test |

## Personal and secret data

The best protected data is the data not kept. What is kept is classified,
bounded in time, and, where it is secret, never in the clear in the
database.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-900 | MUST | A column exists only for a purpose of the service that the data dictionary names; personal data not needed for that purpose is not stored, not "for later", not for statistics. | GDPR Art. 5(1)(c), Art. 25(2) ("by default, only personal data which are necessary for each specific purpose"); EDPB Guidelines 4/2019 | review |
| DDS-901 | MUST | Every column that holds personal data is marked in the data dictionary, the same marking the API carries (`x-atomos-personal-data`, API-1115), and the service's export and erasure of a person reach every such column (GDPR Art. 15, 17, 20; M6.21). | GDPR Art. 4(1), 15, 17, 20, 30(1)(c); API-1115 | catalogue, test |
| DDS-902 | MUST | A secret the service must use again in the clear -- a one-time-password seed, a key it signs with -- is sealed by the service before it reaches the database, by `atomos_cryptography::seal` (the algorithm `policy::SEAL` names) under a key from the vault that the database never holds, its associated data the table, the column and the row's `uuid`, so that a ciphertext copied to another row does not open. `pgcrypto` is not used: its keys and its plaintext pass through the server. | PG F.26.8.3 ("all the data and passwords move between pgcrypto and client applications in clear text"), §18.8 ("unencrypted data never appears on the database server"); OWASP Cryptographic Storage ("encryption keys should be stored in a separate location"); GDPR Art. 32(1)(a); CONTRIBUTING §4 "The one cryptography crate"; decision 0074 | review, test |
| DDS-903 | MUST | Personal data in an append-only record is sealed under a key per person, kept in a table of its own; a person's erasure deletes that key, which makes the records unreadable in the live database and its replicas at once without rewriting them (cryptographic erase). A backup and the archived WAL still hold the deleted key until the last of them expires, so erasure is complete only after the backups' retention ([DDS-906](#personal-and-secret-data)), which the records of processing state. What else erasure needs -- pseudonyms, what the ledger keeps -- is M6.21's. | NIST SP 800-88r2 (cryptographic erase "making recovery of the decrypted target data infeasible"); EDPB Guidelines 02/2025 ¶51 (deleting the key), 01/2025 ¶22 (ciphertext stays personal data until anonymity holds); M6.21 | test, review |
| DDS-904 | MUST | A secret only compared -- a bearer token, a recovery code -- is stored as its digest (`atomos_cryptography::digest`, SHA-256) when it has at least 128 bits of entropy, else as a password hash in the PHC string form at the cost `policy::PASSWORD` names (Argon2id, at least OWASP's minimum); a password is always the latter. Nothing reversible is stored for it. | OWASP Password Storage (Argon2id, "the modular PHC string format"); NIST SP 800-63B-4 §3.1.1.2 ("salted and hashed using a suitable password hashing scheme"); Karwin 2022 ch. 20 | review, catalogue |
| DDS-905 | MUST NOT | No personal data and no secret is in a name the database logs or shows: a table, a constraint, an index name, a schema, a role, or a value of a `CHECK`'s message; and no personal data is the key of a unique constraint whose violation the server would log ([access standard](access.md#observability) sets the log so that it does not). | API-1107; L18 | review |
| DDS-906 | MUST | Backups and the archived WAL keep personal data no longer than the retention the records of processing state; the backup's retention is part of every personal-data column's declared retention. | GDPR Art. 30(1)(f); EDPB Guidelines 4/2019 ¶82 ("Backups/logs"); M10.5 | review |

## Tenancy and row security

A project is a tenant of its own: its databases lie in CloudNativePG
clusters of its own (Q-362), so a schema of atomos serves one project, and
the pool model's tenant column has no place in it. Within a project the
same silo model holds twice more: each service or consistency group has a
cluster of its own ([DDS-006](#every-applications-database)), and each
application a database of its own ([DDS-002](#every-applications-database)).

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-1000 | MUST NOT | No table carries a tenant column for projects: a project's isolation is its own clusters, the silo model. | Q-362; AWS "SaaS Storage Strategies" (silo, bridge, pool); Azure "Multitenant SaaS patterns" (database per tenant: "strong tenant isolation") | review |
| DDS-1001 | MUST | A service that one day keeps data of parties within a project that must not see each other's -- an organisation inside a project -- puts the party's key first in every key and foreign key of those tables, and forces row security on them with policies that read only the row's own columns. | Citus "Multi-tenant applications" (composite keys "including company_id"); PG §5.9 (policies over "the current values in the row" "the simplest and best-performing case"); Azure "Storage and data in multitenant solutions" | review, test |
| DDS-1002 | MUST NOT | Row security is never the only check of a right: rights come from the configuration and are checked by the service (API-1105); a policy is a second wall, and where one is used, it is `FORCE`d, so that the table's owner is bound too. | PG §5.9 ("Table owners normally bypass row security as well"; integrity checks "always bypass row security"); API-1105; Beardsley 2020 (AWS) | catalogue, review |

## Changing a schema without downtime

A service's pods are replaced one by one (Q-498), so an old and a new
release run against one schema at once. The [access standard](access.md#migrations)
says how migrations are run; this section what each step may do.

**These rules bind from the release of 1.0.** Before it there is no
compatibility of any kind ([decision 0082](../decisions/0082-no-compatibility-before-1-0.md)):
a service's migrations may be rewritten and its database made anew, and
none of the steps below is owed. The lint runs from the first migration,
so that the discipline is practised before it is owed.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-1100 | MUST | A change that is not additive is split into expand and contract across releases: the release that stops reading or writing a column, a table or a constraint's old form ships before the release whose migration drops it; a column is renamed by adding the new one, writing both, backfilling, reading the new one, and dropping the old -- never by `RENAME`. | GitLab "Avoiding downtime in migrations" (a column dropped over "three steps in three releases"; a column renamed over releases); squawk `renaming-column`, `renaming-table`, `ban-drop-column`; Q-506 (barriers) | lint, review |
| DDS-1101 | MUST | A migration takes no lock that blocks reads or writes for longer than its `lock_timeout` allows. On a table with rows: a `CHECK`, a foreign key or a `NOT NULL` (`ADD CONSTRAINT ... NOT NULL ... NOT VALID`, 18) is added `NOT VALID` and validated in a later migration (`VALIDATE CONSTRAINT` holds only `SHARE UPDATE EXCLUSIVE`), the validation under a statement bound its migration declares; a unique constraint or primary key is added by building its index `CONCURRENTLY` and then `ADD CONSTRAINT ... USING INDEX`; an exclusion constraint or a key `WITHOUT OVERLAPS`, which cannot be added online, only with a new table, by expand and contract. | PG `ALTER TABLE` ("With NOT VALID, the ADD CONSTRAINT command does not scan the table"; `NOT VALID` "is currently only allowed for foreign-key, CHECK, and not-null constraints"; `ADD table_constraint_using_index`); PG 18 release notes (NOT VALID not-null constraints); squawk `constraint-missing-not-valid`, `adding-not-nullable-field`; GitLab "NOT NULL constraints"; L7 | lint |
| DDS-1102 | MUST | An index on a table with rows is made and removed `CONCURRENTLY`, each alone in a migration that runs outside a transaction; a failed build leaves an invalid index, which the migration runner drops before the next attempt ([DAS-902](access.md#migrations)). | PG `CREATE INDEX` ("must perform two scans ... leave behind an invalid index ... drop the index and try again"); squawk `require-concurrent-index-creation`, `require-concurrent-index-deletion`; GitLab `add_concurrent_index` | lint |
| DDS-1103 | MUST | A column is added either nullable, or `NOT NULL` with a constant default (no rewrite since 11); never with a volatile default, as an identity or stored generated column, or with a domain carrying constraints on a table with rows, each of which rewrites the table. | PG `ALTER TABLE` Notes ("will cause the entire table and its indexes to be rewritten"); L4; squawk `adding-field-with-default` | lint |
| DDS-1104 | MUST NOT | A column's type is not changed in place unless the change is binary-coercible (`varchar` to `text`, a `CHECK` widened); any other change is a new column, expand and contract. | PG `ALTER TABLE` Notes ("Changing the type of an existing column will normally cause the entire table and its indexes to be rewritten"); squawk `changing-column-type` | lint |
| DDS-1105 | MUST | A bound or a set of values is changed by adding the new `CHECK` `NOT VALID`, validating it, and dropping the old, never by altering a type's length. | GitLab "Strings and the Text data type" ("first adding the new limit ... then dropping the previous limit"); PG `ALTER TABLE` | lint |
| DDS-1106 | MUST | A change of data -- a backfill, a rewrite of values -- runs in batches of [DDS-602](#data-that-ends-retention-partitions-compaction)'s kind, through `atomos-db`'s maintenance library and run by the service's own maintenance -- as the runtime role where its privileges suffice, else in the owner's run of [DDS-603](#data-that-ends-retention-partitions-compaction) -- idempotent and resumable, never in the same migration as a change of schema, and is finished before the release that depends on it. | GitLab "Batched background migrations" ("Make sure the batched background migration jobs are idempotent"), not-null page ("combining data modifications (DML) and schema changes (DDL) in a single migration is not allowed") | lint, review |
| DDS-1107 | MUST | Every migration is reversible: its `down.sql` undoes it, and the migration test runs each one up, down and up again on a database holding rows. A migration that cannot be undone -- a drop after its contract -- says so in its `down.sql` and why. | GitLab migration style guide ("Your migration must be reversible"); Diesel `migration redo`; Q-362 ("migrations embedded and reversible") | test |

## Testing a schema

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DDS-1200 | MUST | Every rule above whose check is `catalogue` is held by one test of `atomos-db`, run for every service: the service's migrations applied to a fresh PostgreSQL of the current major, the catalogue (`pg_catalog`, `information_schema`) read and compared with the rule and the service's data dictionary, both ways -- nothing in the database that the dictionary does not declare, nothing declared that is missing. | builder; CONTRIBUTING §7 | catalogue |
| DDS-1201 | MUST | Every named query has a plan test: run against a database holding rows generated to the table sizes the data dictionary expects at five years -- never statistics restored into empty tables, which the planner scales by their actual size -- it is explained and its plan held to its expectation: the index it uses, no sequential scan of a table above 10 000 rows, the partitions it prunes, and an estimate within ten times of the rows. A plan that changes fails the test until its expectation is updated in review. | GitLab "Query performance" (cold and warm caches; "Timings from the GDK ... are a best case"); PG §14.1; builder (the independent review showed `pg_restore_relation_stats` on an empty table planned as zero rows) | plan |
| DDS-1202 | MUST | Every named query also has a budget: under the plan test's data it reads at most the buffers its expectation states, and the service's integration tests hold each request's queries to the budget of its route, so that a change that multiplies a query's work fails before it merges. | GitLab "Understanding EXPLAIN plans" ("retrieving ten rows shouldn't require 1 GB of buffers"); GitLab "Query performance" (100 ms); builder | plan, test |
| DDS-1203 | MUST | The schema's invariants are tested by their breakers: for every `CHECK`, foreign key, unique and exclusion constraint, a test that writes a row breaking it and expects the refusal with its constraint's name. | CONTRIBUTING §7 (claims with breakers); builder | test |

## Worked example: Identity

Identity is the first service on PostgreSQL (Q-347, M6.9; Q-512, the
owner, 2026-12-17: "a professional IdM belongs in PostgreSQL"). It shows each class, the
naming, the types, and the three ways a secret is held. Attributes beyond
what illustrates the standard are Identity's own design (M6.5--M6.11);
credential kinds and states shown here are placeholders for it. The SQL
runs on PostgreSQL 18.7 and 19.0 as it stands, with its breakers -- every
noncharacter, directional control and decomposed form refused, a passkey
on a password credential refused, a membership's `created` not writable,
the ledger unchangeable by the runtime role and, through its triggers, by
the owner by accident, a partition's `TRUNCATE` included, and a write
refused before its first partition is made; in a migration, a grant
follows its object, as DAS-103 asks. The scripts and their output are in
[measurement 0165](../measurements/0165-postgresql-behaviour-the-database-standards-rest-on.md#the-worked-example).

**Roles** ([access standard](access.md#roles-and-privileges)):
`identity_owner` owns the schema and every object, and logs in as nobody;
`identity_migrator` logs in by certificate and acts as the owner, for
Identity's migrations and for its partitions (`identity partitions`, run
after the expanding migrations in their step of the update and once a day
by a CronJob of Identity's own, DDS-603); `identity_runtime` logs in by certificate, holds
the rows' privileges alone, and runs Identity and its maintenance
(`identity maintain`, a CronJob that removes expired sessions, idempotency
records and finished operations, DDS-603). Identity's cluster holds
Identity alone (DDS-006).

```sql
-- Made by CloudNativePG from the manifests (DAS-107), not by a migration.
CREATE SCHEMA identity AUTHORIZATION identity_owner;
-- The migrator acts as the owner by its own session default (DAS-101);
-- run by hand, as here, the same is SET ROLE.
SET ROLE identity_owner;

-- Free text as API-309 holds it, one definition for every CHECK: NFC, no
-- control character but a line feed where `lines`, no directional control,
-- no noncharacter (RFC 9839's Unicode Assignables; a surrogate cannot be
-- stored in UTF-8 at all).
CREATE FUNCTION identity.free_text_check(value text, lines boolean)
    RETURNS boolean
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    SET search_path = pg_catalog, pg_temp
    RETURN value IS NFC NORMALIZED
        AND value !~ CASE WHEN lines THEN '[\u0001-\u0009\u000b-\u001f]'
                                     ELSE '[\u0001-\u001f]' END
        AND value !~ '[\u007f-\u009f\u202a-\u202e\u2066-\u2069\ufdd0-\ufdef\ufffe\uffff]'
        AND value !~ '[\U0001fffe\U0001ffff\U0002fffe\U0002ffff\U0003fffe\U0003ffff\U0004fffe\U0004ffff\U0005fffe\U0005ffff\U0006fffe\U0006ffff\U0007fffe\U0007ffff\U0008fffe\U0008ffff]'
        AND value !~ '[\U0009fffe\U0009ffff\U000afffe\U000affff\U000bfffe\U000bffff\U000cfffe\U000cffff\U000dfffe\U000dffff\U000efffe\U000effff\U000ffffe\U000fffff\U0010fffe\U0010ffff]';

-- Entity: a person. The API's kind `person`, its collection `people`.
CREATE TABLE identity.people (
    created      timestamptz NOT NULL DEFAULT now(),
    updated      timestamptz NOT NULL DEFAULT now(),
    revision     bigint      NOT NULL DEFAULT 1,
    uuid         uuid        NOT NULL DEFAULT uuidv7(),
    name         text        NOT NULL,
    display_name text        NOT NULL,
    state        text        NOT NULL,
    CONSTRAINT people_pkey PRIMARY KEY (uuid),
    CONSTRAINT people_name_key UNIQUE (name),
    CONSTRAINT people_name_check CHECK (
        name ~ '^[a-z][a-z0-9-]{0,62}$' AND name !~ '-$'
        AND name !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    CONSTRAINT people_display_name_check CHECK (
        char_length(display_name) BETWEEN 1 AND 256
        AND identity.free_text_check(display_name, false)),
    CONSTRAINT people_state_check CHECK (state IN ('active', 'locked')),
    CONSTRAINT people_revision_check CHECK (revision > 0),
    CONSTRAINT people_updated_check CHECK (updated >= created)
) WITH (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.05,
        autovacuum_analyze_scale_factor = 0.05);

-- Entity: a group. `description` may hold line feeds (API-309).
CREATE TABLE identity.groups (
    created      timestamptz NOT NULL DEFAULT now(),
    updated      timestamptz NOT NULL DEFAULT now(),
    revision     bigint      NOT NULL DEFAULT 1,
    uuid         uuid        NOT NULL DEFAULT uuidv7(),
    name         text        NOT NULL,
    display_name text        NOT NULL,
    description  text        NOT NULL DEFAULT '',
    CONSTRAINT groups_pkey PRIMARY KEY (uuid),
    CONSTRAINT groups_name_key UNIQUE (name),
    CONSTRAINT groups_name_check CHECK (
        name ~ '^[a-z][a-z0-9-]{0,62}$' AND name !~ '-$'
        AND name !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    CONSTRAINT groups_display_name_check CHECK (
        char_length(display_name) BETWEEN 1 AND 256
        AND identity.free_text_check(display_name, false)),
    CONSTRAINT groups_description_check CHECK (
        char_length(description) <= 4096
        AND identity.free_text_check(description, true)),
    CONSTRAINT groups_revision_check CHECK (revision > 0),
    CONSTRAINT groups_updated_check CHECK (updated >= created)
) WITH (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.05,
        autovacuum_analyze_scale_factor = 0.05);

-- Relation: a person's membership of a group. Its key is the two references;
-- the key's leading column serves the foreign key to `groups`, the second
-- index the one to `people` and the query "the groups of a person".
-- `expires` absent means the membership does not end (DDS-410); it is the
-- one attribute of the fact, and the one column the runtime role may update.
CREATE TABLE identity.memberships (
    created     timestamptz NOT NULL DEFAULT now(),
    expires     timestamptz,
    group_uuid  uuid        NOT NULL,
    person_uuid uuid        NOT NULL,
    CONSTRAINT memberships_pkey PRIMARY KEY (group_uuid, person_uuid),
    CONSTRAINT memberships_group_uuid_fkey FOREIGN KEY (group_uuid)
        REFERENCES identity.groups (uuid),
    CONSTRAINT memberships_person_uuid_fkey FOREIGN KEY (person_uuid)
        REFERENCES identity.people (uuid),
    CONSTRAINT memberships_expires_check CHECK (expires > created)
) WITH (fillfactor = 100, autovacuum_vacuum_scale_factor = 0.05,
        autovacuum_analyze_scale_factor = 0.05);
CREATE INDEX memberships_person_uuid_idx ON identity.memberships (person_uuid);

-- Entity: a device of the directory (Q-486). Its public key is public and
-- stored as such; its owner is optional, and deleting a person who owns a
-- device is refused until the device is given to another or released.
CREATE TABLE identity.devices (
    created      timestamptz NOT NULL DEFAULT now(),
    updated      timestamptz NOT NULL DEFAULT now(),
    revision     bigint      NOT NULL DEFAULT 1,
    uuid         uuid        NOT NULL DEFAULT uuidv7(),
    owner_uuid   uuid,
    name         text        NOT NULL,
    display_name text        NOT NULL,
    state        text        NOT NULL,
    public_key   bytea       NOT NULL,
    CONSTRAINT devices_pkey PRIMARY KEY (uuid),
    CONSTRAINT devices_name_key UNIQUE (name),
    CONSTRAINT devices_public_key_key UNIQUE (public_key),
    CONSTRAINT devices_owner_uuid_fkey FOREIGN KEY (owner_uuid)
        REFERENCES identity.people (uuid),
    CONSTRAINT devices_name_check CHECK (
        name ~ '^[a-z][a-z0-9-]{0,62}$' AND name !~ '-$'
        AND name !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    CONSTRAINT devices_display_name_check CHECK (
        char_length(display_name) BETWEEN 1 AND 256
        AND identity.free_text_check(display_name, false)),
    CONSTRAINT devices_state_check CHECK (state IN ('enrolled', 'locked', 'retired')),
    CONSTRAINT devices_public_key_check CHECK (octet_length(public_key) BETWEEN 32 AND 2048),
    CONSTRAINT devices_revision_check CHECK (revision > 0),
    CONSTRAINT devices_updated_check CHECK (updated >= created)
) WITH (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.05,
        autovacuum_analyze_scale_factor = 0.05);
CREATE INDEX devices_owner_uuid_idx ON identity.devices (owner_uuid);

-- Entity: a credential, the parent of one row in exactly one table of its
-- kind. The unique (uuid, kind) is what the kinds' tables refer to, so that
-- a passkey row can only belong to a credential of kind `passkey`; it is
-- the one index DDS-502 allows beside the key it extends.
CREATE TABLE identity.credentials (
    created     timestamptz NOT NULL DEFAULT now(),
    updated     timestamptz NOT NULL DEFAULT now(),
    used        timestamptz,
    revision    bigint      NOT NULL DEFAULT 1,
    uuid        uuid        NOT NULL DEFAULT uuidv7(),
    person_uuid uuid        NOT NULL,
    kind        text        NOT NULL,
    CONSTRAINT credentials_pkey PRIMARY KEY (uuid),
    CONSTRAINT credentials_uuid_kind_key UNIQUE (uuid, kind),
    CONSTRAINT credentials_person_uuid_fkey FOREIGN KEY (person_uuid)
        REFERENCES identity.people (uuid),
    CONSTRAINT credentials_kind_check CHECK (kind IN ('passkey', 'password', 'one_time_password')),
    CONSTRAINT credentials_revision_check CHECK (revision > 0),
    CONSTRAINT credentials_updated_check CHECK (updated >= created),
    CONSTRAINT credentials_used_check CHECK (used >= created)
) WITH (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.05,
        autovacuum_analyze_scale_factor = 0.05);
CREATE INDEX credentials_person_uuid_idx ON identity.credentials (person_uuid);

-- A passkey: public material, stored as it is. A credential's kind tables
-- are of its class, the entity's (DDS-104); the key on `credential_uuid`,
-- unique, serves the composite foreign key (DDS-405).
CREATE TABLE identity.passkeys (
    sign_count      bigint NOT NULL,
    credential_uuid uuid   NOT NULL,
    kind            text   NOT NULL,
    credential_id   bytea  NOT NULL,
    public_key      bytea  NOT NULL,
    CONSTRAINT passkeys_pkey PRIMARY KEY (credential_uuid),
    CONSTRAINT passkeys_credential_id_key UNIQUE (credential_id),
    CONSTRAINT passkeys_credential_uuid_kind_fkey FOREIGN KEY (credential_uuid, kind)
        REFERENCES identity.credentials (uuid, kind),
    CONSTRAINT passkeys_kind_check CHECK (kind = 'passkey'),
    CONSTRAINT passkeys_sign_count_check CHECK (sign_count >= 0),
    CONSTRAINT passkeys_credential_id_check CHECK (octet_length(credential_id) BETWEEN 16 AND 1023),
    CONSTRAINT passkeys_public_key_check CHECK (octet_length(public_key) BETWEEN 32 AND 2048)
) WITH (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.05,
        autovacuum_analyze_scale_factor = 0.05);

-- A password: only its Argon2id hash, in the PHC string form, which is
-- text by its own specification (DDS-322, DDS-904); rehashed in place when
-- the policy's cost rises.
CREATE TABLE identity.passwords (
    credential_uuid uuid NOT NULL,
    kind            text NOT NULL,
    hash            text NOT NULL,
    CONSTRAINT passwords_pkey PRIMARY KEY (credential_uuid),
    CONSTRAINT passwords_credential_uuid_kind_fkey FOREIGN KEY (credential_uuid, kind)
        REFERENCES identity.credentials (uuid, kind),
    CONSTRAINT passwords_kind_check CHECK (kind = 'password'),
    CONSTRAINT passwords_hash_check CHECK (
        hash ~ '^\$argon2id\$v=19\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/]{11,}\$[A-Za-z0-9+/]{43,}$'
        AND char_length(hash) <= 256)
) WITH (fillfactor = 90, autovacuum_vacuum_scale_factor = 0.05,
        autovacuum_analyze_scale_factor = 0.05);

-- A one-time-password seed: used again in the clear, so sealed by the
-- service (`atomos_cryptography::seal`), its associated data the table, the
-- column and the credential's uuid (DDS-902); never compressed (DDS-621);
-- never updated in place, so its fillfactor is 100 (DDS-700).
CREATE TABLE identity.one_time_passwords (
    credential_uuid uuid  NOT NULL,
    kind            text  NOT NULL,
    sealed_seed     bytea NOT NULL,
    CONSTRAINT one_time_passwords_pkey PRIMARY KEY (credential_uuid),
    CONSTRAINT one_time_passwords_credential_uuid_kind_fkey FOREIGN KEY (credential_uuid, kind)
        REFERENCES identity.credentials (uuid, kind),
    CONSTRAINT one_time_passwords_kind_check CHECK (kind = 'one_time_password'),
    CONSTRAINT one_time_passwords_sealed_seed_check CHECK (octet_length(sealed_seed) BETWEEN 44 AND 128)
) WITH (fillfactor = 100, autovacuum_vacuum_scale_factor = 0.05,
        autovacuum_analyze_scale_factor = 0.05);
ALTER TABLE identity.one_time_passwords ALTER COLUMN sealed_seed SET STORAGE EXTERNAL;

-- Ephemeral: a session. The bearer token is 256 random bits the client holds;
-- the table keeps its SHA-256 digest alone (DDS-904). `seen` is written at
-- most every five minutes and is in no index, so its updates stay heap-only.
-- A session is no API resource with an entity tag: it is made and ended,
-- never edited, so it has no `updated` and no `revision` (DDS-805).
CREATE TABLE identity.sessions (
    created      timestamptz NOT NULL DEFAULT now(),
    expires      timestamptz NOT NULL,
    seen         timestamptz NOT NULL DEFAULT now(),
    uuid         uuid        NOT NULL DEFAULT uuidv7(),
    person_uuid  uuid        NOT NULL,
    device_uuid  uuid,
    token_digest bytea       NOT NULL,
    CONSTRAINT sessions_pkey PRIMARY KEY (uuid),
    CONSTRAINT sessions_token_digest_key UNIQUE (token_digest),
    CONSTRAINT sessions_person_uuid_fkey FOREIGN KEY (person_uuid)
        REFERENCES identity.people (uuid),
    CONSTRAINT sessions_device_uuid_fkey FOREIGN KEY (device_uuid)
        REFERENCES identity.devices (uuid),
    CONSTRAINT sessions_token_digest_check CHECK (octet_length(token_digest) = 32),
    CONSTRAINT sessions_expires_check CHECK (expires > created),
    CONSTRAINT sessions_seen_check CHECK (seen >= created)
) WITH (fillfactor = 80, autovacuum_vacuum_scale_factor = 0.01,
        autovacuum_vacuum_threshold = 1000, autovacuum_analyze_scale_factor = 0.02);
CREATE INDEX sessions_person_uuid_idx ON identity.sessions (person_uuid);
CREATE INDEX sessions_device_uuid_idx ON identity.sessions (device_uuid);
CREATE INDEX sessions_expires_idx ON identity.sessions (expires);

-- Ephemeral: a change's ledger entry as its transaction writes it (API-604),
-- with that transaction's id; the sequencer moves it into the ledger once
-- the transaction has ended (DDS-806). Never updated: fillfactor 100.
CREATE TABLE identity.ledger_pending (
    created         timestamptz NOT NULL DEFAULT now(),
    transaction_id  xid8        NOT NULL DEFAULT pg_current_xact_id(),
    uuid            uuid        NOT NULL DEFAULT uuidv7(),
    subject_uuid    uuid        NOT NULL,
    actor_uuid      uuid        NOT NULL,
    idempotency_key uuid,
    kind            text        NOT NULL,
    action          text        NOT NULL,
    trace           bytea       NOT NULL,
    sealed          bytea       NOT NULL,
    CONSTRAINT ledger_pending_pkey PRIMARY KEY (uuid),
    CONSTRAINT ledger_pending_kind_check CHECK (kind IN ('person', 'group', 'membership', 'device', 'credential', 'session')),
    CONSTRAINT ledger_pending_action_check CHECK (action IN ('created', 'updated', 'deleted', 'read', 'refused')),
    CONSTRAINT ledger_pending_trace_check CHECK (octet_length(trace) = 16),
    CONSTRAINT ledger_pending_sealed_check CHECK (octet_length(sealed) <= 65536)
) WITH (fillfactor = 100, autovacuum_vacuum_scale_factor = 0.01,
        autovacuum_vacuum_threshold = 1000, autovacuum_analyze_scale_factor = 0.02);
CREATE INDEX ledger_pending_transaction_id_uuid_idx
    ON identity.ledger_pending (transaction_id, uuid);
ALTER TABLE identity.ledger_pending ALTER COLUMN sealed SET STORAGE EXTERNAL;

-- Record: the ledger's replica in the database; the authoritative log is
-- atomos-ledger's, outside it (DDS-801). A position is given by the
-- sequencer alone, gapless, with the hash chain atomos-ledger computes over
-- the entries in position order (DDS-806). Entries refer to what they are about by uuid alone
-- (DDS-406); a person's data in them is sealed under that person's key
-- (DDS-903).
CREATE TABLE identity.ledger_entries (
    created         timestamptz NOT NULL,
    ledger_position bigint      NOT NULL,
    subject_uuid    uuid        NOT NULL,
    actor_uuid      uuid        NOT NULL,
    idempotency_key uuid,
    kind            text        NOT NULL,
    action          text        NOT NULL,
    trace           bytea       NOT NULL,
    chain           bytea       NOT NULL,
    sealed          bytea       NOT NULL,
    CONSTRAINT ledger_entries_pkey PRIMARY KEY (ledger_position, created),
    CONSTRAINT ledger_entries_ledger_position_check CHECK (ledger_position > 0),
    CONSTRAINT ledger_entries_kind_check CHECK (kind IN ('person', 'group', 'membership', 'device', 'credential', 'session')),
    CONSTRAINT ledger_entries_action_check CHECK (action IN ('created', 'updated', 'deleted', 'read', 'refused')),
    CONSTRAINT ledger_entries_trace_check CHECK (octet_length(trace) = 16),
    CONSTRAINT ledger_entries_chain_check CHECK (octet_length(chain) = 32),
    CONSTRAINT ledger_entries_sealed_check CHECK (octet_length(sealed) <= 65536)
) PARTITION BY RANGE (created);
ALTER TABLE identity.ledger_entries ALTER COLUMN sealed SET STORAGE EXTERNAL;

-- Append-only (DDS-101): the runtime role has no privilege to change or
-- remove an entry; these triggers refuse it to the owner too, by accident;
-- retention drops whole partitions, which fires no trigger. The row trigger
-- is cloned to every partition; the TRUNCATE trigger is not, so each
-- partition gets its own (below).
CREATE FUNCTION identity.ledger_entries_refuse_change()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    RAISE EXCEPTION 'ledger entries are append-only'
        USING ERRCODE = 'insufficient_privilege';
END
$$;
CREATE TRIGGER ledger_entries_refuse_change
    BEFORE UPDATE OR DELETE ON identity.ledger_entries
    FOR EACH ROW EXECUTE FUNCTION identity.ledger_entries_refuse_change();
CREATE TRIGGER ledger_entries_refuse_truncate
    BEFORE TRUNCATE ON identity.ledger_entries
    FOR EACH STATEMENT EXECUTE FUNCTION identity.ledger_entries_refuse_change();

-- The person keys of DDS-903: deleting a row erases the person from every
-- entry of the live database at once, and from the backups when the last
-- backup holding the row has expired (DDS-906). Never updated.
CREATE TABLE identity.person_keys (
    created     timestamptz NOT NULL DEFAULT now(),
    person_uuid uuid        NOT NULL,
    sealed_key  bytea       NOT NULL,
    CONSTRAINT person_keys_pkey PRIMARY KEY (person_uuid),
    CONSTRAINT person_keys_sealed_key_check CHECK (octet_length(sealed_key) BETWEEN 44 AND 128)
) WITH (fillfactor = 100, autovacuum_vacuum_scale_factor = 0.05,
        autovacuum_analyze_scale_factor = 0.05);
ALTER TABLE identity.person_keys ALTER COLUMN sealed_key SET STORAGE EXTERNAL;

-- Privileges (DAS-102--DAS-104); in a migration each follows its object.
REVOKE ALL ON FUNCTION identity.free_text_check(text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity.ledger_entries_refuse_change() FROM PUBLIC;
GRANT USAGE ON SCHEMA identity TO identity_runtime;
GRANT EXECUTE ON FUNCTION identity.free_text_check(text, boolean) TO identity_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON identity.people, identity.groups,
    identity.devices, identity.credentials, identity.passkeys,
    identity.passwords, identity.one_time_passwords, identity.sessions
    TO identity_runtime;
GRANT SELECT, INSERT, DELETE ON identity.memberships, identity.ledger_pending,
    identity.person_keys TO identity_runtime;
GRANT UPDATE (expires) ON identity.memberships TO identity_runtime;
GRANT SELECT, INSERT ON identity.ledger_entries TO identity_runtime;
-- The migration ends here: the ledger has no partition yet, and a write
-- into it is refused (DDS-612).

-- `identity partitions`, after the expanding migrations in their step and
-- once a day (DDS-603, DDS-612, DDS-613): the current month and three
-- ahead, from the clock, each made the one way -- a table of its own with
-- the columns' storage, the class's parameters and its own TRUNCATE
-- trigger, the bounds' CHECK so that attaching scans nothing, attached, and
-- the CHECK dropped. One month shown.
CREATE TABLE identity.ledger_entries_2027_01
    (LIKE identity.ledger_entries INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING STORAGE)
    WITH (fillfactor = 100, autovacuum_vacuum_insert_scale_factor = 0.05,
          autovacuum_analyze_scale_factor = 0.02);
CREATE TRIGGER ledger_entries_2027_01_refuse_truncate
    BEFORE TRUNCATE ON identity.ledger_entries_2027_01
    FOR EACH STATEMENT EXECUTE FUNCTION identity.ledger_entries_refuse_change();
ALTER TABLE identity.ledger_entries_2027_01
    ADD CONSTRAINT ledger_entries_2027_01_created_check
    CHECK (created >= '2027-01-01 00:00+00' AND created < '2027-02-01 00:00+00');
ALTER TABLE identity.ledger_entries ATTACH PARTITION identity.ledger_entries_2027_01
    FOR VALUES FROM ('2027-01-01 00:00+00') TO ('2027-02-01 00:00+00');
ALTER TABLE identity.ledger_entries_2027_01
    DROP CONSTRAINT ledger_entries_2027_01_created_check;
RESET ROLE;
```

Notes on the example, each the standard applied:

- **No `CASCADE`** ([DDS-404](#constraints)). Deleting a person deletes,
  in one transaction, their sessions, credentials (and the kind's row),
  memberships and the person, each with its ledger entry; a device they own
  is refused with `409` naming it (API-138) until it is given away.
- **`person_keys` has no foreign key to `people`.** A person's key outlives
  the person until erasure (M6.21 decides when), and the ledger's entries
  about a deleted person still decrypt until then.
- **The ledger** ([DDS-101](#table-classes), [DDS-801](#history-audit-and-time),
  [DDS-806](#history-audit-and-time)): `identity_runtime` holds
  `INSERT, SELECT` on `ledger_entries` and `SELECT, INSERT, DELETE` on
  `ledger_pending`, nothing more; the triggers refuse every `UPDATE`,
  `DELETE` and `TRUNCATE` of entries, a partition's included, to the owner
  as well, by accident; against the owner the entries are held by
  `atomos-ledger`'s log, of which the table is a replica. `identity
  partitions` detaches and drops expired partitions as the owner
  (DDS-603), never the one holding the newest entry (DDS-604). The
  sequencer runs on Identity's one writer (Q-347) as the runtime role:
  `READ COMMITTED`, it reads the last position and chain value, takes up
  to a thousand pending entries of ended transactions in the order of
  their transaction ids, gives them the next positions and their chain
  values through `atomos-ledger` and appends them to its log, then
  inserts them into `ledger_entries` and deletes them from
  `ledger_pending` in one transaction (L19). Since an entry's `created`
  is its change's instant and positions follow transaction ids, a follower
  reading "after position P" prunes partitions from `created` of P less
  the longest transaction (`transaction_timeout`).
- **Named queries and their indexes** (the data dictionary's, each with a
  plan test): a person by name (`people_name_key`); a session by its
  token's digest (`sessions_token_digest_key`); a person's groups
  (`memberships_person_uuid_idx`); a group's members
  (`memberships_pkey`); expired sessions for the maintenance
  (`sessions_expires_idx`); the sequencer's pending entries
  (`ledger_pending_transaction_id_uuid_idx`); ledger entries after a
  position (`ledger_entries_pkey`, pruned as above).
- **Classes, sizes and retention**, at Identity's scale (M6.22: hundreds
  of thousands of records): `people`, `groups`, `devices` entities of up to
  10⁶ rows; `memberships` a relation up to 10⁷; `sessions` ephemeral,
  deleted within an hour of `expires`; `ledger_entries` a record of about
  10⁸ rows over five years, retention M6.21's; none needs more partitions
  than the ledger's.
- **Personal data** ([DDS-901](#personal-and-secret-data)): `people.name`,
  `people.display_name`, `devices.display_name` where a person named it,
  `sessions` as a whole (when and from which device a person was signed
  in), `ledger_entries.sealed`; secrets: `passwords.hash`,
  `one_time_passwords.sealed_seed`, `sessions.token_digest`,
  `person_keys.sealed_key`, `ledger_pending.sealed`.
- **Departures argued here** (the data dictionary's): `person_keys`,
  `ledger_pending` and `memberships` grant fewer privileges than their
  class allows, since their rows are never updated or only in `expires`;
  `credentials_uuid_kind_key` is the exception of DDS-502.

## The checks

The checks are built with `atomos-db` (M5.29), as roadmap tasks of their
own; until each exists, its rules bind review.

- **The migration lint** ([M0.69](../planning/roadmap/M0.md)) reads each
  migration's `up.sql` and `down.sql` and holds every rule marked `lint`:
  names, types, lock-safe forms, concurrency, timeouts set
  ([access standard](access.md#migrations)). Squawk -- Rust, Apache-2.0 or
  MIT, 80 rules, a parser of its own -- is the prior art; whether atomos
  takes its crate as a dependency (a decision record, §4) or writes the
  rules over a parser of its own is that task's, and Squawk's guide is
  right that "a migration that passes Squawk's lint is not automatically
  safe to run": the lint is one wall, the timeouts and the review the
  others.
- **The catalogue test** ([M0.70](../planning/roadmap/M0.md)) applies each
  service's migrations to a fresh PostgreSQL and holds every rule marked
  `catalogue` against the catalogue and the data dictionary.
- **The plan test** ([M0.71](../planning/roadmap/M0.md)) explains every named
  query against its declared sizes and holds the plan and its buffers to
  their expectations.
- **A real PostgreSQL in stage 2.** The catalogue, plan and integration
  tests ask a PostgreSQL server of the current major. A test may ask a
  reference program as an oracle (CONTRIBUTING §3, §5d rule 33): the
  server is an oracle package, pinned and laid over the machine's own in a
  namespace of the test's (decision 0077), and the mechanism stage runs
  it, as it runs Unbound and Kea. Debian 13 carries PostgreSQL 17, so the
  oracle's pinning takes the PostgreSQL project's own Debian archive
  (apt.postgresql.org, from which CloudNativePG's images are built) beside
  Debian's, under its signing key; that extension is M0.70's.

Until then, the docs stage holds the form of this page: every rule row has
an identifier used once, a level of BCP 14 or `withdrawn`, a source and a
check of the six kinds, and every rule the page names is one of its rows
(the rule C-DATABASE-1 of `atomos-conformance`, the docs stage's `rules` job).

## Conflicts between the sources, and how the precedence resolves each

| # | Point | The sources | atomos | Decided by |
| --- | --- | --- | --- | --- |
| C-01 | Constraint and index names | PostgreSQL names `<table>_<columns>_<suffix>` (L15); GitLab prefixes, `index_<table>_on_<columns>`, `fk_...`, `check_...` | PostgreSQL's convention, written out explicitly (DDS-205) | Rank 1: a name PostgreSQL would give is the one a reader of any plan, log or error already knows; GitLab (rank 5) is a house style |
| C-02 | `ON DELETE` | GitLab: "in 99% of the cases this should be set to CASCADE"; PG §5.5.5: independent objects RESTRICT or NO ACTION | `NO ACTION`, dependents deleted and recorded by the service (DDS-404) | Rank 1's semantics with the ledger's rule (API-1106): a cascade deletes rows the ledger never sees |
| C-03 | Adding `NOT NULL` to a column with rows | GitLab and squawk: a `CHECK (col IS NOT NULL)` instead; PostgreSQL 18: `NOT NULL ... NOT VALID`, then `VALIDATE` | PostgreSQL 18's own form (DDS-1101) | Rank 1: the native constraint is "more efficient" (PG §5.5.2) and named; the workaround predates 18 |
| C-04 | A new column on a table with rows | squawk `adding-required-field`: make it optional | `NOT NULL` with a constant default, or nullable then expand (DDS-1103) | Rank 1 (no rewrite since 11, L4) over a lint's simplification |
| C-05 | Keys | GitLab: `bigint` for every key and foreign key; Celko: natural keys first; RFC 9562: time-ordered UUIDs for index locality | UUIDv7 for entities, `bigint` for records, natural keys `UNIQUE` (DDS-300, DDS-301, DDS-014) | Rank 2: the API's `uuid` is the entity's identity; L1 measured the cost; Celko's natural key kept as a candidate key |
| C-06 | Enumerations | PostgreSQL enum types (no value removed, L9); Diesel 2.4's `derive(Enum)` maps them; text with `CHECK` | `text` with `CHECK` (DDS-320) | Rank 1's facts: a value cannot be removed from an enum type, and expand and contract need removal; the API's values are strings already (rank 2) |
| C-07 | The size of a `jsonb` document | PG: "a manageable size"; GitLab: a database limit, 64 KB recommended | A `CHECK`, at most 64 KiB (DDS-324) | GitLab (rank 5) gives the figure PostgreSQL (rank 1) leaves open |
| C-08 | Column order | GitLab requires widest first; PostgreSQL describes padding and recommends nothing | SHOULD (DDS-326) | Rank 1 is silent; GitLab's rule taken at SHOULD, since readability may argue otherwise for a small table |
| C-09 | When to partition | PG: when the table "should exceed the physical memory"; GitLab: keep tables under 100 GB; Crunchy: "Do you need to partition a 200GB database? Probably not" | Record tables with a time retention always, from creation; others not below 100 GiB (DDS-610) | Builder: retention by dropping partitions is the reason (rank 1's "far faster"), size alone is not |
| C-10 | A default partition | pg_partman makes one always; PG: `DETACH CONCURRENTLY` is not allowed with one | None; partitions made ahead and alarmed (DDS-612) | Rank 1 with CONTRIBUTING §6a: a row with no partition is an error to see, not one to file away |
| C-11 | Who keeps partitions | pg_partman's background worker; GitLab's `partitioned_by` in the application; this page's first version: one keeper in `atomos-db` for every service | Each application itself, atomos's services through `atomos-db`'s maintenance library (DDS-603, DDS-614) | The owner (Q-581, 2026-12-17): no central maintenance service; GitLab's practice (rank 5) agrees; pg_partman is an extension off the list (DAS-108) and a worker with superuser-adjacent rights (pg_partman 5.5's CVE-2026-61821) |
| C-12 | Per-table autovacuum settings | Vondra 2024: prefer the global settings; Azure: per table for large tables | The class's settings per table, the cluster's derived globally (DDS-700) | Builder: a class is not a table's whim; it says once what differs by kind of table |
| C-13 | Soft deletion | AIP-164: optional; Brandur Leach: "probably isn't worth it"; GDPR: deletion by default | None (DDS-800) | API-144 (rank 2) |
| C-14 | Collation | libc and ICU collations order for readers and change with their libraries (wiki: glibc 2.28); builtin: code point, stable within a major | Builtin `PG_UNICODE_FAST`, readers' order asked per query (DDS-316, DDS-317) | Rank 1 with API-222's byte-for-byte names (rank 2) |
| C-15 | A NULL | Date: no NULLs in the relational model; PG: most columns not null | `NOT NULL` by default; `NULL` for "not applicable" where the API exposes absence (DDS-400, DDS-410) | Rank 3 tempered by rank 2: the API's absent member is a value of the model, and an absent row (DDS-017) where it is a fact of its own |
| C-16 | Clusters and databases | Q-362: one CloudNativePG cluster per project, a database per service; CloudNativePG: a cluster per database (research §6.3.1); PG §25.3: a point-in-time restore is of a whole cluster | A cluster per service or consistency group, a database per application in it (DDS-005, DDS-006) | The owner's amendment of Q-362 (2026-12-18), on the owner's granularity and segregation (Q-581, 2026-12-17) with rank 1's facts (PG §25.3; L21, L26--L28) and the research's measured cost |

## Sources

### PostgreSQL

- **The PostgreSQL 18 manual**, <https://www.postgresql.org/docs/18/>,
  cited "PG §" by its section numbers, and the **PostgreSQL 19 release
  notes**, <https://www.postgresql.org/docs/release/19.0/>; the 18 release
  notes, <https://www.postgresql.org/docs/18/release-18.html>; supported
  versions, <https://www.postgresql.org/support/versioning/> (19.0 released
  2026-11-19).
- **The PostgreSQL wiki**: "Don't Do This"
  (<https://wiki.postgresql.org/wiki/Don%27t_Do_This>, last edited
  2026-11-11), "Locale data changes", "Index Maintenance", "Tuning Your
  PostgreSQL Server", "Number Of Database Connections".
- **[Measurement 0165](../measurements/0165-postgresql-behaviour-the-database-standards-rest-on.md)**,
  L0--L35, on PostgreSQL 19.0 (the worked example on 18.7 too).

### Relational theory and SQL

- E. F. Codd, "A Relational Model of Data for Large Shared Data Banks",
  CACM 13(6), 1970, pp. 377--387; "Further Normalization of the Data Base
  Relational Model", IBM RJ909, 1971 **[source check]**; "Recent
  Investigations in Relational Data Base Systems", IFIP 1974 **[source
  check]**.
- R. Fagin, "Multivalued Dependencies and a New Normal Form for Relational
  Databases", ACM TODS 2(3), 1977, pp. 262--278.
- C. J. Date, *Database Design and Relational Theory*, 2nd ed., Apress
  2019; *SQL and Relational Theory*, 3rd ed., O'Reilly 2015 -- their tables
  of contents read; their text **[source check]**.
- J. Celko, *SQL Programming Style*, Morgan Kaufmann 2005 (its text
  **[source check]**); "Naming Conventions" (2007), "Avoiding the EAV of
  Destruction" (Simple Talk, 2009).
- B. Karwin, *SQL Antipatterns, Volume 1*, Pragmatic Bookshelf 2022 --
  its chapters as the publisher lists them.
- ISO/IEC 11179-5:2015, naming principles (the official preview).
- K. Kulkarni and J.-E. Michels, "Temporal features in SQL:2011", SIGMOD
  Record 41(3), 2012, pp. 34--43.
- R. T. Snodgrass, *Developing Time-Oriented Database Applications in
  SQL*, Morgan Kaufmann 1999, <https://www2.cs.arizona.edu/~rts/tdbbook.pdf>.
- M. Winand, *Use The Index, Luke*, <https://use-the-index-luke.com/>.

### Practice

- **atomos's per-service restore research**, `per-service-restore.md`
  (2026-12-17): the restore unit, consistency groups, the ledger outside
  the rollback unit, and the measured cost of a CloudNativePG cluster
  (§6.3.2); held in the project's coordination folder until its rows land.
- **GitLab**, database development guidelines,
  <https://docs.gitlab.com/development/database/>, the migration style
  guide and the database review guidelines; CC BY-SA 4.0.
- **Squawk** 2.75.0, <https://squawkhq.com/docs/rules>.
- **CloudNativePG** 1.31, <https://cloudnative-pg.io/docs/current/>
  (read from its documentation's source, branch `release-1.31`).
- **pg_partman** 5.5.1, <https://github.com/pgpartman/pg_partman>.
- **Citus** 13.0, "Multi-tenant applications".
- **Microsoft Azure Database for PostgreSQL**, "Autovacuum tuning",
  "Connection pooling best practices"; Azure Architecture Center,
  "Storage and data in multitenant solutions"; Azure SQL, "Multitenant
  SaaS patterns".
- **Amazon RDS for PostgreSQL**, "Autovacuum", "Transaction ID
  wraparound"; "SaaS Storage Strategies" (2021); M. Beardsley,
  "Multi-tenant data isolation with PostgreSQL Row Level Security" (2020).
- **Crunchy Data**: E. Christensen and K. Fiske, "Partitioning with Native
  Postgres and pg_partman" (2022); E. Christensen, "Top 10 Postgres
  Management Tasks" (2023). **EDB**: T. Vondra, "Autovacuum Tuning Basics"
  (2024).
- N. Samokhvalov, "UUIDv4 vs UUIDv7", PostgresAI, 2026-11-05 (secondary).
- B. Leach, "Soft Deletion Probably Isn't Worth It", 2022 (secondary).
- J. Skeet, "Storing UTC is not a silver bullet", 2019 (secondary).

### Specifications and law

- [RFC 2119], [RFC 8174] (BCP 14); [RFC 9562] (UUIDs), §2.1, §5.7, §6.2,
  §6.12, §8.
- The IANA time zone database, "Theory and pragmatics",
  <https://data.iana.org/time-zones/theory.html>.
- ISO 4217, List One, published by its maintenance agency SIX
  (2026-09-17).
- Regulation (EU) 2016/679 (GDPR), Art. 4, 5, 15, 17, 20, 25, 30, 32, read
  on a consolidation of the Official Journal's text, EUR-Lex being
  unreadable to the tools that day **[source check]** for the exact
  wording; EDPB Guidelines 4/2019 (Art. 25), 01/2025 (pseudonymisation),
  02/2025 (blockchain, ¶50--51).
- NIST SP 800-88 Rev. 2 (2025), cryptographic erase; NIST SP 800-63B-4
  (2025) §3.1.1.2.
- OWASP Password Storage and Cryptographic Storage cheat sheets.
- W3C Web Authentication Level 3, the credential ID's bound of 1023 bytes
  in the example **[source check]**.

[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119
[RFC 8174]: https://www.rfc-editor.org/rfc/rfc8174
[RFC 9562]: https://www.rfc-editor.org/rfc/rfc9562

## Open points

- **The ledger's retention and erasure** are M6.21's; DDS-903 fixes only
  the mechanism.
- **PostgreSQL 19's `pg_plan_advice`** can pin a plan per query; it is new
  and its stability unproven, so the plan test (DDS-1201) detects plan
  changes rather than preventing them. It is read again a year after 19.
- **The figures** of DDS-610 (50 GiB a partition), DDS-700 (fillfactors
  and scale factors) and DDS-702 (ten million rows) are the builder's from
  the sources; M0.44's performance runs measure them on atomos's hardware
  and this page follows the measurement.
