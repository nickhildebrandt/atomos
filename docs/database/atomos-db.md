# atomos-db: what every service shares of its database

`atomos-db` is the one library atomos's own services reach PostgreSQL
through (roadmap M5.29; [decision 0230](../decisions/0230-the-database-standards.md),
amended 2026-12-23). The [Design Standard](design.md) says how a schema is
designed and the [Access Standard](access.md) how a service reaches it;
this crate is where the Access Standard's rules that every service would
otherwise write again are written once, as data and pure functions, each
held to PostgreSQL itself by an oracle test.

It is built in two parts. The first, this page's, holds no connection: it
says what is to be done and how an answer is read. The second (roadmap
M5.29) carries it out -- the pool, the migration
runner, a service's wiring -- over Diesel on atomos's own binding of libpq
(D-20261223-0140; D-20261227-1953-5).

## Its parts

| Module | What it holds | Rules |
| --- | --- | --- |
| `name` | The names written into SQL: an application's -- a workload's, from whose name its schema and its three roles are named by the derivation the configuration names them by (`atomos-database-terms`) -- a database's, a `CHECK`'s word. Each an identifier PostgreSQL keeps whole, so that no name needs quoting or ends the statement it stands in. | DAS-100, DDS-320 |
| `migration` | A service's migrations as data: each name marks its phase, the versions ascend, a contract never comes before the expand it names, and one statement PostgreSQL refuses in a transaction runs alone, outside one, where its `metadata.toml` says so. A set that breaks a rule is never made; the refusal names the rule. | DAS-900, DAS-902, DAS-905 |
| `preparation` | The statements that prepare a database: the pooler's event trigger in `template1`, `PUBLIC`'s privileges on the database revoked, each login role's defaults, and what the owner grants the runtime. Each with who runs it. | DAS-101, DAS-103, DAS-104, DAS-105, DAS-012, DAS-1403; decision 0158 |
| `failure` | Every SQLSTATE's answer and retry as one table and one function, below. | DAS-500, DAS-505, DAS-800 to DAS-802, DAS-1010 |
| `document` | A `jsonb` column's value as a checked document of its own Rust type: made only within its column's bound, measured as PostgreSQL prints it, read only where it is the very document its type writes, and refused without its content. | DAS-700 to DAS-702, DDS-324 |
| `ledger` | The ledger's tables in a service's database: the outbox its changes write in their own transaction, and the replica of the ledger, to which the runtime may only add. | DDS-101, DDS-801 to DDS-806 |

Diesel is linked with its PostgreSQL backend alone: not its binding of
libpq, which atomos writes itself, and not its `serde_json` feature, whose
JSON value tree in a row DAS-700 forbids. A document is bound to Diesel's
`Jsonb` and read from it in `jsonb`'s binary form, a version byte and the
text, by the document's own type.

A document is read only where it is the very document its type writes: a
member its type does not know, or a default its type would fill in, is
refused, never filled. A member is added to a document across a roll as
the schema's columns are, by the parallel change (DAS-905; DAS-700,
Q-583): release N+1 declares it an `Option` that is not written while it
is `None` (`#[serde(skip_serializing_if = "Option::is_none")]`), and
writes it `Some` only once the update is finalised and N is gone. An
`Option` alone covers only `None`: a document N+1 wrote with the member
during the roll is one N's type does not write, which N refuses
(`NotItsForm`) and answers every read of with 500 until the roll ends. So
the release that first writes the member is a later one than the release
that declares it, as a contract is a later migration than its expand.

## Migrations around a roll

An update of a service changes its schema in two phases, the release
before it running beside the new one in between (DAS-900, DAS-901; the
update's planner, M16.2). The phase is in the migration's name,
`<version>_<expand|contract>_<subject>`, in the one vocabulary of phases
the module kit's declarations are written in too
(`atomos_database_terms::Phase`); the planner's step
`sql.apply(expand)` applies the expanding migrations in their order before
the roll, and `sql.apply(contract)` the contracting ones after the update
is finalised.

```text
 release N running           N and N+1 running             N+1 running
 ----------------------+-----------------------------+--------------------
                       |                             |
   sql.apply(expand)   |   roll: pods of N replaced  |   sql.apply(contract)
   adds what N+1 needs,|   by pods of N+1, one by    |   removes what only N
   compatible with N   |   one; both read and write  |   needed: N is gone
   (a column, a table, |   the expanded schema       |   (a column no longer
   an index made       |                             |   written, a table no
   CONCURRENTLY alone) |                             |   longer read)
                       |                             |
 ----------------------+-----------------------------+--------------------
        expand <name>  always before  the contract that completes it
```

A contract that completes an expand names it, by its directory's name, in
the first line of its `up.sql`, `-- completes: <name>` -- a comment
PostgreSQL reads past and Diesel embeds with the file -- and never comes
before it in a set (DAS-900): were it applied first, the release still
running would lose what it reads. The rule is the module kit's too, one
function of `atomos-database-terms` both call: of several expands of the
name, any one before the contract will do. A contract that names none
completes none -- it removes what an earlier update left -- and a subject
contracted may be expanded again years later, by a new expand that a
later contract names. A statement PostgreSQL refuses in
a transaction -- `CREATE INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`,
`REINDEX ... CONCURRENTLY`, `ALTER TABLE ... DETACH PARTITION ...
CONCURRENTLY` -- is a migration of its own, its `metadata.toml` holding
`run_in_transaction = false` and nothing else (DAS-902); each is held to
PostgreSQL 17's refusal (`25001`) by the oracle test.

## Preparing a database

The event trigger the pooler hears every change of a database's catalogue
by (decision 0158) needs the superuser: `CREATE EVENT TRIGGER` is the
superuser's alone, so no owner of a database can make it. CloudNativePG's
instance manager, the one user of the cluster's superuser (DAS-011), makes
it once in `template1` when the cluster is made
(`bootstrap.initdb.postInitTemplateSQL`), and every database made after is
a copy of `template1` that carries it. Shown on PostgreSQL 17: a database
made from `template1` notifies `atomos_catalogue` with its name when any
role changes its catalogue, and one made from `template0` notifies
nothing.

Each login role sets its own defaults in its database -- the migrator
acting as the owner (`SET role`), every login's `search_path`, a user's
application's idle transactions bounded (DAS-101, DAS-105, DAS-1403). An
ordinary role may set only its own defaults, and a migrator's session that
acts as the owner is not itself: PostgreSQL 17 refuses its `ALTER ROLE`
with `42501`. So the migrator's statements begin with `SET ROLE NONE`,
which sets its session back to its own role, and the preparation runs
again before every migration changing nothing. What the owner grants --
the schema's `USAGE` to the runtime, and for a user's application the
default privileges of DAS-103 -- runs through a migrator's new session, as
the owner.

A database made from another template, or before the cluster's
`template1` held the trigger, lacks it, and the pooler would never hear of
its changes. No role of the application can make it; the owner's step
asks whether the database holds it (`EVENT_TRIGGER_HELD`) and warns where
it does not.

## The answers

A database error is read by its SQLSTATE alone, never by its message
(DAS-800). A foreign key's violation names the referring table and the
constraint whichever side was written -- shown on PostgreSQL 17 -- so the
side is the statement's: the runner knows whether it wrote a reference or
removed what is referred to. A transaction is tried again only whole, at
most five attempts within the request's deadline, each after a pause drawn
with full jitter from 10 ms doubled at each attempt; a commit whose
outcome is unknown is resolved by reading what the transaction wrote, never
tried again (DAS-505).

The table is written from `atomos_db::failure` by its test, which fails
where the two part. Every row a lone server can provoke is provoked on
PostgreSQL 17 by the oracle test (DAS-802): 08xxx by a message of no type
the protocol has (`08P01`), 57P02 by the other sessions of a server one
of whose backends the superuser killed (`kill -9` through `COPY ... TO
PROGRAM`), and 57P03 by a login to a server shutting down. 08007 is the
pooler's alone, and 23001 PostgreSQL 18's -- 17 answers a `RESTRICT` with
23503 -- each decided by the unit tests alone.

<!-- the answers, written from atomos_db::failure -->
| SQLSTATE | Before the commit | After it | Status | `code` | `Retry-After` | Recorded as |
| --- | --- | --- | --- | --- | --- | --- |
| 40001 | again, on the same connection | again, on the same connection | 503 | `database-contended` | yes | an answer |
| 40P01 | again, on the same connection | again, on the same connection | 503 | `database-contended` | yes | an answer |
| 23505 | answered | answered | 409 | `already-exists` | no | an answer |
| 23P01 | answered | answered | 409 | `already-exists` | no | an answer |
| 23503, a reference written | answered | answered | 422 | `reference-not-found` | no | an answer |
| 23503, a row referred to removed | answered | answered | 409 | `still-referred-to` | no | an answer |
| 23001 | answered | answered | 409 | `still-referred-to` | no | an answer |
| 23514 | answered | answered | 500 | `internal-error` | no | a defect |
| 23502 | answered | answered | 500 | `internal-error` | no | a defect |
| 55P03 | answered | answered | 503 | `database-busy` | yes | an answer |
| 57014 | answered | answered | 500 | `internal-error` | no | a defect |
| 25P03 | answered | answered | 500 | `internal-error` | no | a defect |
| 25P04 | answered | answered | 500 | `internal-error` | no | a defect |
| 08007 | resolved | resolved | resolved (DAS-505); where not found, 503 | `database-unavailable` | yes | an answer |
| 57P01 | again, on a new connection | resolved | resolved (DAS-505); where not found, 503 | `database-unavailable` | yes | an answer |
| 08xxx | again, on a new connection | resolved | resolved (DAS-505); where not found, 503 | `database-unavailable` | yes | an answer |
| 57P02, 57P03 | again, on a new connection | resolved | resolved (DAS-505); where not found, 503 | `database-unavailable` | yes | an answer |
| 25006 | answered | answered | 503 | `database-unavailable` | yes | an answer |
| 53300 | answered | answered | 503 | `database-unavailable` | yes | an alarm |
| 42501 | answered | answered | 500 | `internal-error` | no | an alarm |
| anything else | answered | answered | 500 | `internal-error` | no | with its SQLSTATE |
<!-- end -->

Each `code` is an entry of atomos's catalogue of errors (API-502) once the
catalogue holds the API's problems; it holds none yet.

## What is left

- The pool, the migration runner and a service's wiring: the second part,
  on atomos's own libpq binding.
- The maintenance library of the record tables' partitions (DDS-603,
  DDS-614): their making ahead of time, each with its own `TRUNCATE`
  trigger, and their retention.
- The checked set is the set that runs: the second part's runner builds
  `Migrations` from what Diesel embeds (`embed_migrations!`, DAS-900), so
  that no migration of a service's `migrations/` directory runs unchecked.
  Today a set is a list of `Embedded` written by hand, which a directory
  added without its entry escapes.
- The connection services will use: every oracle test talks to the server
  over the test kit's own connection on `atomos-pgwire`, as atomos's own
  libpq binding has not landed and `pq-sys` is ruled out
  (D-20261227-1953-5). The second part re-runs the `jsonb` round-trip
  property and the SQLSTATE table through Diesel's connection, so that
  `ToSql`/`FromSql` and the reading of a SQLSTATE are exercised on the
  connection services use.
- A refusal that names the row: Diesel reads a column without its row, so
  the runner of the second part names the row of a document it could not
  read (`Unread::in_row`).
- The ledger's `uuidv7()` is PostgreSQL 18's; the pinned oracle server is
  17, on which the test lays a stand-in of the same type, until the oracle
  is 18 (roadmap M0.70). A position is unique by the sequencer, which alone
  gives it: a unique key over a partitioned table holds its partition's
  key too.
