# The per-service database design review

The [Design Standard](design.md) and the [Access Standard](access.md) say
what holds for every schema; this review asks what each service of
atomos's own needs, and holds its answers to both. A user's application's
schema is its maker's: what binds it -- one database, its three roles, its
segregation, its backup -- is checked by atomos's derivation and its
claims ([Every application's database](design.md#every-applications-database)),
not by this review. It is a checklist, done by the service's
author and a second person, and its answers are written down where the
next reader finds them: the service's data dictionary
([design standard](design.md#how-to-read-this-standard)) and the change
that brings the schema.

The review honours a service's own needs rather than flattening them: a
queue is not a catalogue, a ledger not a session store. Where a service's
need departs from a SHOULD, the review is where the departure is argued
and written down; where it collides with a MUST, the review stops and the
standard is changed first, through its own review
([How to read](design.md#how-to-read-this-standard)).

The structure follows GitLab's database review guidelines -- the author
prepares, the reviewer checks -- which practise the same at scale; the
questions are atomos's.

## When it runs

| Occasion | What is reviewed |
| --- | --- |
| A service's first schema | Everything below |
| A change that adds or changes a table, a column, a constraint, an index or a named query | The sections the change touches, and [Migration](#migration) always |
| A change that adds personal data or a secret | [Personal and secret data](#personal-and-secret-data) in full |
| Every six months for every service in production | [Running it](#running-it): growth against the declaration, unused indexes, plans that changed, bloat |

## What the author prepares

- [ ] **The data dictionary**, complete for every table touched: purpose,
      class, rows at one and at five years, retention, personal-data and
      secret columns, every nullable column with what its absence means,
      every named query with its index, every departure from a SHOULD with
      its rule identifier and reason (DDS-100, DDS-400, DDS-500, DDS-600,
      DDS-901).
- [ ] **The workload**, in figures: reads and writes per second at the
      declared size, at peak; the share of each named query; the latency
      the routes need (API's time bounds); how stale a read may be.
- [ ] **Every named query**, as the SQL that runs -- Diesel's output, not
      the Rust -- with its plan from the plan test at the five-year size,
      and for each one: the worst-case parameters (the largest list, the
      most-rows state, a value that matches nothing), its buffers, and
      before-and-after plans for a changed query (DDS-1201, DDS-1202,
      DAS-605).
- [ ] **The migrations**, each with its `down.sql`, its lint result, and
      its duration on a database of the five-year size (DDS-1107, DAS-904).

## One application, one database

- [ ] The service owns one database, and no other application writes it;
      its schema is written by its own migrations alone, and its
      partitions by its own maintenance (DDS-002, DDS-003).
- [ ] Its maintenance is its own, through `atomos-db`'s maintenance
      library: `<service> maintain` as its runtime role, on a schedule
      its shortest retention needs, and `<service> partitions` as its
      owner, after the migrations and once a day (DDS-004, DDS-603).
- [ ] Its database lies in a cluster of its own, or of its consistency
      group, never shared across a trust boundary, and is reached through
      the node's pooler alone, by its stable endpoint; the service holds no
      database credential (DDS-005, DDS-006, DAS-003, DAS-004, DAS-205).
- [ ] No role of it spans another application, and it reaches no other
      database (DAS-010, DAS-012); no step of atomos runs its code as
      another role than its own (DAS-014).
- [ ] Its database is backed up and restorable on its own through the one
      backup facility (DDS-005, DAS-013).

## The model

- [ ] Each table is in Boyce-Codd normal form; every multi-valued fact is
      a table; no entity-attribute-value, no polymorphic reference
      (DDS-010--DDS-013).
- [ ] Every table has a primary key; every candidate key is `UNIQUE`
      (DDS-014).
- [ ] Every denormalisation is measured and kept equal by the database
      (DDS-015); every copy of the past is a record, not a denormalisation
      (DDS-016).
- [ ] Every table's class is right for its rows' life, and a table whose
      rows have two lives is two tables (DDS-100, DDS-103).
- [ ] The names are the API's names, in PostgreSQL's convention for
      constraints and indexes (DDS-200--DDS-207).
- [ ] Every type is the standard's: UUIDv7 entity keys, `bigint` records,
      `timestamptz`, bounded `text`, `text` enumerations, `inet`, `bytea`
      with lengths, `jsonb` only for a document another owns (DDS-300--DDS-326).
- [ ] Every invariant the database can state is a named constraint, and
      the service's validation agrees with it (DDS-400--DDS-410).

## Indexes and queries

- [ ] Every index serves a constraint or a named query, and every foreign
      key leads an index (DDS-405, DDS-500).
- [ ] No index duplicates or prefixes another; at most 15 per table
      (DDS-502, DDS-508).
- [ ] Each multicolumn index is equality first, range last (DDS-501).
- [ ] Lists page by key, never by `OFFSET`, and count no totals
      (DDS-510, DDS-511).
- [ ] No request issues one query per item; each route's query budget is
      stated and tested (DAS-606, DDS-1202).
- [ ] Every raw SQL query has its integration test and plan test (DAS-601).
- [ ] Each query's isolation is the standard's, and every departure --
      a queue's `READ COMMITTED`, a replica's read -- is named (DAS-500,
      DAS-501, DAS-503, DAS-1001).
- [ ] No transaction waits on anything outside the database (DAS-502).

## Data that ends

- [ ] Every table says how long its rows live and what ends them, and the
      atomos retentions (idempotency, operations, events) are kept
      (DDS-600, DDS-601).
- [ ] Record tables with a time retention are partitioned from creation,
      the creating migration making the parent alone and the partitions
      step the current period and three ahead from the clock before the
      first start, each partition with its own `TRUNCATE` trigger, and no
      default partition; no other table is partitioned below 100 GiB
      (DDS-101, DDS-610, DDS-612, DDS-613).
- [ ] A ledger's table is the outbox and replica of its authoritative
      log in `atomos-ledger`, kept at least as long as the oldest backup
      (DDS-604, DDS-801).
- [ ] Ephemeral rows are removed in bounded batches by the service's own
      maintenance (DDS-602, DDS-603).
- [ ] An observation series goes to the telemetry stores, not here
      (DDS-001).

## Personal and secret data

- [ ] Every column has a purpose, and personal data without one is not
      stored (DDS-900).
- [ ] Every personal-data column is marked, and export and erasure reach
      it (DDS-901).
- [ ] Every secret used again is sealed by the service with associated
      data; every secret only compared is a digest or Argon2id (DDS-902,
      DDS-904).
- [ ] Personal data in an append-only record is under a key per person
      (DDS-903).
- [ ] No personal data or secret is in a name, a log line, an error, a
      metric or a trace (DDS-905, DAS-702, DAS-801, DAS-1202, DAS-1203).
- [ ] The backups' retention is within every personal-data column's
      (DDS-906).

## Access

- [ ] The three roles exist, the database is not the service's own and
      the migrator acts as the owner by its default; the runtime role holds
      at most its classes' privileges, granted in the migration that
      creates each table; a relation's updatable attributes are named
      (DAS-100--DAS-103).
- [ ] Every extension the schema needs is on the standard's list (DAS-108).
- [ ] The service's share of connections follows from its cluster, and the
      project's count fits its hardware (DAS-106, DAS-301, DAS-302).
- [ ] No session state is left on a pooled connection, so the database
      stays transparent to the pooler: no function, trigger, default,
      policy or rule takes an advisory lock, sets a setting, listens, makes
      a temporary object or runs dynamic SQL (DAS-305, DAS-307).
- [ ] Every SQLSTATE the service can meet maps to its API answer, and each
      constraint to the member it stands for (DAS-800).
- [ ] A long-lived session -- a listener, a leader's lock -- has a
      connection of its own, the listener asks for the pooler's
      resynchronisation and reads its state afresh after it, and a single
      writer is fenced by its epoch (DAS-1010, DAS-1020).
- [ ] A route that reads from replicas says so at the service's database
      reference, and each such read tolerates the lag (DAS-1001).
- [ ] A log followers read by position has its pending table and one
      sequencer on the leader, its lag watched (DDS-806, DAS-1021).
- [ ] Every transaction that is not `SERIALIZABLE` is one of DAS-500's
      two exceptions, named.
- [ ] Every `jsonb` column is a `Document<T>` with its fuzz target
      (DAS-700, DAS-701).

## Migration

- [ ] Each migration passes the lint; any rule it needs to break is argued
      in the change (DAS-903, M0.69).
- [ ] Each runs within its timeouts on the five-year size, and data changes
      run in the maintenance library's batches, never with schema changes (DAS-904,
      DDS-1106).
- [ ] Each is reversible, tested up, down and up again on rows (DDS-1107,
      DAS-1102).
- [ ] Each migration's name marks it `expand` or `contract`; the planner
      runs the expanding ones before the roll and the contracting ones after
      finalisation, never in the service's start; from 1.0 release N and
      N-1 run on one schema (DDS-1100, DAS-900, DAS-901, DAS-905).
- [ ] No lock blocks readers or writers beyond `lock_timeout`: constraints
      `NOT VALID` then validated, indexes `CONCURRENTLY` (DDS-1101,
      DDS-1102).
- [ ] `schema.rs` matches what the migrations produce (DAS-906).

## Tests

- [ ] The catalogue test holds the schema to the dictionary both ways
      (DDS-1200).
- [ ] Every constraint has its breaker (DDS-1203).
- [ ] Every query has its plan test and budget (DDS-1201, DDS-1202).
- [ ] The retries, the error table and a failover are provoked (DAS-802,
      DAS-1103).

## Running it

- [ ] Growth matches the declaration; a table grown past its five-year
      figure is re-reviewed.
- [ ] Indexes unused for six months, on the primary and every replica,
      are removed (DDS-509).
- [ ] `pg_stat_statements` shows no query outside its budget; plans that
      changed are understood (DAS-1200).
- [ ] Dead rows, heap-only update share and transaction age are within
      their alarms, and no index is invalid (DDS-704, DDS-707).
- [ ] The last restore test passed (DAS-1301), and after the last major
      upgrade its steps ran (DAS-1300).

## The outcome

The review ends with one of three answers, written in the change:
**accepted**; **accepted with departures**, each written in the data
dictionary with its rule and reason; or **refused**, naming the rule and
what would satisfy it. A MUST that a service cannot meet is not departed
from: the standard is changed first, or the design is.

## Sources

- GitLab, "Database review guidelines",
  <https://docs.gitlab.com/development/database_review/> (the author's
  preparation and the reviewer's checks; growth stated in advance; a plan
  per query with worst-case parameters; no N+1).
- The [Design Standard](design.md) and the [Access Standard](access.md),
  whose rules each item cites.
