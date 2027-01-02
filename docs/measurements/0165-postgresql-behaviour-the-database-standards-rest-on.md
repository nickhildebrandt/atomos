# 0165 -- PostgreSQL behaviour the database standards rest on

**Date:** 2026-12-17
**Question:** Which claims of the [Database Design Standard](../database/design.md)
and the [Database Access Standard](../database/access.md) does PostgreSQL's
documentation leave implicit, and do the ones it states hold on the major
atomos runs?
**Answer:** All thirty-six observations below hold on PostgreSQL 19.0.
Three are not stated in the documentation at all (L12, L14, L17); two
show settings that put personal data in the server's log (L18, L20); one
(L19) decided the ledger's design after an independent review measured
the first one failing. Five (L21--L25), added after the owner's
corrections of the same evening, show what applications' databases in one
cluster share and how an ORM that knows nothing of roles is made to keep
three of them; one of them (L25) corrected a claim of the access standard,
that a role's own session defaults need `CREATEROLE`. Ten (L26--L35),
added after a second independent review that night, decided the cluster
layout's evidence (L26--L28: one user's idle session refused every new
connection of a shared cluster), that no step of atomos runs an
application's code as the superuser (L29), the backup's role (L30), the
search path (L31), the partitions' timeouts (L33, L34), and that UUIDv7
keys cost no write throughput (L35). The design standard's worked example
ran with its breakers on 19.0 and 18.7 ([below](#the-worked-example)).

---

## Setup

The Azure build VM (`atomos-build`: 32 cores, 64 threads, 128 GiB, local
NVMe; Debian 13, kernel `6.12.122+deb13-cloud-amd64`). PostgreSQL 19.0 from the PostgreSQL Global Development Group's Debian
archive (`19.0-2.pgdg13+1`), a cluster made by `initdb` with its defaults
and `--locale-provider=builtin --builtin-locale=C.UTF-8`, `shared_buffers`
2 GiB, `max_wal_size` 8 GiB, `pg_stat_statements` preloaded, reached over
its Unix socket alone; a PostgreSQL 18.7 cluster beside it, made the same
way with `PG_UNICODE_FAST`, for the worked example of the design standard.
Each observation is one script, given verbatim
[below](#the-scripts-verbatim); the figures are of **one run** on an
otherwise idle machine, and a figure is compared only with the others of
its own row. One run is enough for what the rows decide -- an order, a
yes or a no, a factor of two or more -- and too little for any finer
claim, which none of them makes.

## What was observed

| # | What | Observed |
| --- | --- | --- |
| L0 | Defaults of 19.0 | `data_checksums` on (`initdb`'s default since 18), `default_toast_compression` `lz4`, `jit` off, `log_lock_waits` on, `password_encryption` `scram-sha-256`, `max_connections` 100, `autovacuum_vacuum_scale_factor` 0.2, `autovacuum_vacuum_max_threshold` 100 000 000, `io_method` `worker`; `uuidv7()` present |
| L1 | Keys: 10 000 000 rows each, one `INSERT ... SELECT`, a checkpoint before each | `bigint` identity: WAL 1351 MB, 9.4 s, heap 422 MB, key index 214 MB, leaf density 90.0 %. `uuidv7()`: WAL 1485 MB, 18.1 s, heap 498 MB, key index 301 MB, leaf density 90.0 %. `uuidv4()`: WAL 2176 MB, 34.9 s, heap 498 MB, key index 391 MB, leaf density 69.4 % |
| L2 | A foreign key without an index on the referencing column: 2 000 000 children of 2 000 parents, `ON DELETE CASCADE`, 20 parents deleted | 1093 ms; with an index on the referencing column, 14.8 ms |
| L3 | HOT: 500 000 rows, 50 000 updates of a column no index holds | `fillfactor` 100: 0 % of the updates heap-only; `fillfactor` 90: 100 % |
| L4 | `ADD COLUMN ... NOT NULL DEFAULT` | a constant default: no rewrite (the relation's file the same); `clock_timestamp()`: rewritten |
| L5 | Column order | `(boolean, bigint, boolean, bigint, boolean, integer)` 64 bytes a row; the same values ordered widest first, 47 bytes |
| L6 | Monthly range partitions, 7 000 000 rows | a constant predicate pruned at planning (one partition scanned); a generic prepared plan pruned at execution ("Subplans Removed: 2"); `DETACH PARTITION ... CONCURRENTLY` 0.4 ms and `DROP TABLE` 24 ms for a month of rows, no `VACUUM`; a primary key without the partition key refused: "must include all partitioning columns" |
| L7 | `ALTER TABLE ... ADD CONSTRAINT ... NOT NULL a NOT VALID`, then `VALIDATE CONSTRAINT` | accepted; the column then shown `not null` |
| L8 | `REPACK` | present, with `CONCURRENTLY`: "rewrite a table to reclaim disk space" |
| L9 | `ALTER TYPE ... ADD VALUE` in a transaction | accepted; using the new value in the same transaction refused: "New enum values must be committed before they can be used" |
| L10 | An ICU collation `und-u-ks-level2`, `deterministic = false` | a `UNIQUE` column refuses `ADA` after `Ada`; `=` and `LIKE` both compare without case |
| L11 | `TimeZone` `Europe/Berlin` | `'2026-03-29 02:30'::timestamptz` becomes 03:30+02, the skipped hour moved silently; `'2026-12-17 10:00+00'::timestamp` drops the zone (10:00), `timestamptz` converts it (11:00+01) |
| L12 | A `jsonb` document of 645 kB, stored out of line, one key changed by `jsonb_set` | 1594 kB of WAL for the one `UPDATE` |
| L13 | Write skew under `SERIALIZABLE`: two transactions each read the count of rows on call and set the other row off | the second to commit fails with SQLSTATE 40001, "could not serialize access due to read/write dependencies among transactions ... The transaction might succeed if retried." |
| L14 | The lock queue: a transaction holds `ACCESS SHARE` on a table; `ALTER TABLE ... ADD COLUMN` waits for `ACCESS EXCLUSIVE` | a plain `SELECT` begun after it waits behind the queued `ALTER TABLE` ("waiting for AccessShareLock") until its own `statement_timeout`; with `lock_timeout` 200 ms the `ALTER TABLE` gives up and the `SELECT` returns at once |
| L15 | PostgreSQL's own names | `<table>_pkey`, `<table>_<column>_key` (unique), `<table>_<columns>_fkey`, `<table>_<column>_check`, `<table>_<column>_excl`, `<table>_<column>_not_null`, and an index `<table>_<column>_idx` |
| L16 | A database with `LOCALE_PROVIDER builtin BUILTIN_LOCALE 'PG_UNICODE_FAST'` | `upper(U&'stra\00DFe')` (sharp s) = `STRASSE`, `casefold(U&'Stra\00DFe')` = `strasse`; `U&'\00C4' < 'B'` (A with diaeresis) false: the order is the code points', not a reader's |
| L17 | Identity values and commit order: a transaction takes position 1 and waits, a second takes 2 and commits | a reader then sees position 2 alone; one that next asks for "after 2" never sees 1 |
| L18 | Personal data in the server's log | a unique violation logs `DETAIL: Key (mail)=(ada@example.org) already exists.` under the default `log_error_verbosity`, and nothing of it under `terse`; `log_min_duration_statement` logs `DETAIL: Parameters: $1 = 'grace@example.org'` under the default `log_parameter_max_length` (-1), and no parameter under 0 |
| L19 | A gapless ledger position under `SERIALIZABLE` writers: `pgbench`, 16 clients, 4 threads, 10 s, `--max-tries=5`; each transaction inserts a row and its ledger entry | (a) the position from one head row (`UPDATE ... SET ledger_position = ledger_position + 1 RETURNING`): 50 701 transactions, 93 670 failed after five tries (64.9 %, every one a serialization failure), 90.4 % retried, 5 075 tps. (b) the entry into a pending table with its `pg_current_xact_id()`, and one sequencer beside it (`READ COMMITTED`, every 20 ms) moving the entries of finished transactions -- those below `pg_snapshot_xmin(pg_current_snapshot())` -- into the ledger with positions and a hash chain: 680 525 transactions, 0 failed, 0 retried, 68 126 tps; afterwards 680 525 entries, positions 1 to 680 525 without a gap, none left pending, and the rows of both runs (731 226) equal to the sum of their transactions |
| L20 | `auto_explain` and the log: `log_min_duration` 0, JSON, `auto_explain.log_parameter_max_length` 0, `log_parameter_max_length` 0, `terse` | a custom plan of a prepared statement logs its value inline, `"Index Cond": "(mail = 'grace@example.org'::text)"`; the same statement under `plan_cache_mode` `force_generic_plan` logs `"Index Cond": "(mail = $1)"` |
| L21 | Two databases, `plane` and `shop`; in `shop` a transaction inserts a row and waits 4 s; meanwhile in `plane` a transaction reads its own id and its snapshot, and 10 000 rows of a table are updated and vacuumed | `plane`'s snapshot horizon is held below its own transaction by `shop`'s (`pg_snapshot_xmin` 1931640, its own id 1931641), so a sequencer in `plane` would wait for `shop`; `plane`'s `VACUUM` still removed all 10 000 dead rows ("0 are dead but not yet removable") |
| L22 | An application's three roles, the migrator a member of the owner `WITH INHERIT FALSE, SET TRUE`, the schema the owner's | the migrator with no option: `CREATE TABLE` refused, "permission denied for schema shop"; with the startup option `-c role=shop_owner`: `current_user` the owner, the table the owner's; the option naming a role it is no member of: the connection refused, "permission denied to set role"; the default `ALTER ROLE shop_migrator IN DATABASE shop SET role = 'shop_owner'`: a session with no option acts as the owner |
| L23 | The owner's default privileges (`SELECT, INSERT, UPDATE, DELETE` on tables, `USAGE, SELECT` on sequences) for the runtime, then a table with a `bigserial` key made by the migrator | the runtime inserts and reads; `TRUNCATE` refused ("permission denied"), `DROP` and `ALTER` refused ("must be owner"), `CREATE` in the schema refused; another database refused ("User does not have CONNECT privilege"); it lists every database's name and counts 20 roles; of a session in another database it sees the database and the role, the query `<insufficient privilege>`; `COPY ... TO` a file, `pg_read_file` and `SET log_statement` refused |
| L24 | The database owned by the superuser role, `pg_trgm` installed by it; the application's owner, acting through its migrator | `CREATE EXTENSION IF NOT EXISTS pg_trgm`: "already exists, skipping", success; `CREATE EXTENSION citext` (trusted, not installed): refused, "Must have CREATE privilege on current database"; `CREATE SCHEMA` refused; a temporary table refused without `TEMPORARY`; `ALTER DATABASE ... SET` refused; `public.similarity()` refused without `USAGE` on `public`, answered with it, `CREATE` in `public` still refused. The same database owned by the application's owner: `CREATE EXTENSION citext` and `CREATE SCHEMA` succeed |
| L25 | Each login role sets its own defaults in its database (`ALTER ROLE <itself> IN DATABASE shop SET ...`) | accepted for the migrator's `role` and `search_path` and the runtime's `search_path` and `idle_in_transaction_session_timeout`; a new session has them (`shop_owner`, `shop, pg_catalog`, `10s`), and an unqualified table is made in `shop`, owned by the owner; the runtime then sets its timeout to 0 in its session, accepted; the runtime giving itself the owner's role as default: its sessions start as itself ("permission denied to set role"); the runtime altering the migrator's defaults: refused, "Only roles with the CREATEROLE attribute and the ADMIN option" |
| L26 | What a user's runtime role, in its own database, may set for itself and sees of another database's application in the same cluster; `pg_stat_statements` in both databases, as CloudNativePG installs it | `ALTER ROLE` of itself accepted for its password, for `idle_in_transaction_session_timeout` 0 in its database, and for `transaction_timeout` 0, `work_mem` 64 GB and `hash_mem_multiplier` 1000 in every database, a new session having them; its own `CONNECTION LIMIT` refused ("Only roles with the CREATEROLE attribute ... may alter this role"); of the other database: `pg_stat_database`'s inserts and commits, `pg_stat_statements`' calls and rows (3, 3; the text `<insufficient privilege>`), `pg_stat_activity`'s role, application name and whether a transaction id is held, its `pg_locks` rows; every row of `pg_auth_members`, `pg_db_role_setting` (every role's settings in full), `pg_roles` and `pg_database`; `pg_authid` refused |
| L27 | A user's runtime role holds session advisory locks, in batches of 100 until the lock table is full (`max_locks_per_transaction` 128, 19's default where 18's is 64; `max_connections` 100), then idles outside any transaction | about 17 400 locks held; then every new connection of the cluster refused, Identity's and the superuser's alike: "FATAL: out of shared memory", "You might need to increase max_locks_per_transaction"; when the session ended, Identity's leader lock and `CREATE TABLE` succeeded at once |
| L28 | A backend of one database killed by `SIGKILL`, as the kernel's OOM killer does, while a session of another database waits | the other session ended: "terminating connection because of crash of another server process"; the server log: "terminated by signal 9", "terminating any other active server processes", "all server processes terminated; reinitializing" |
| L29 | A function of the application's owner that reports `current_user`, called by a `CHECK ... NOT VALID`, an expression index, a view and a materialized view; each maintenance step run as the superuser, then as the owner through the migrator's own default | as the superuser: `VALIDATE CONSTRAINT` and `SELECT count(*)` from the view ran it **as `postgres`**; `ANALYZE`, `REINDEX INDEX CONCURRENTLY` and `REFRESH MATERIALIZED VIEW` as `shop_owner`; `count(*)` of the table ran nothing. As the owner: every step ran it as `shop_owner`, and a query re-checking the `CHECK` counted 0 rows breaking it |
| L30 | A login role `atomos_backup` with `CONNECT` on `postgres`; `EXECUTE` on `pg_create_restore_point` granted; a role `IN ROLE pg_monitor`, as CloudNativePG's exporter is, while a user's session runs a statement with a literal | before the grant: "permission denied for function pg_create_restore_point"; after it, the point made; `pg_switch_wal`, `pg_backup_start` and the application's database refused, no other session's query readable; the `pg_monitor` role read the user's statement in full: `select 'ada@example.org' as mail, pg_sleep(3)` |
| L31 | The owner's `shop.lower(text)` and an index with `btree_gist`'s `gist_int4_ops`, under `search_path` `shop, pg_catalog` and `shop, public` (`btree_gist` in `public`, `public` with `USAGE` and no `CREATE`) | `shop, pg_catalog`: `lower('A')` gave `shadowed`; `gist_int4_ops` "does not exist for access method gist"; a key `WITHOUT OVERLAPS` over an integer made (the default operator class is found by type, not by path). `shop, public`: `lower('A')` gave `a`; the index, an exclusion constraint and an unqualified table (made in `shop`) made; `CREATE` in `public` refused |
| L32 | The owner's `CREATE SCHEMA IF NOT EXISTS shop` of its existing schema; L22 and L23 again, the database owned by the superuser role | "permission denied for database shop": the `CREATE` check comes before the existence check. L22's and L23's results unchanged (the migrator without its default refused, with it the owner; the runtime's `TRUNCATE`, `DROP`, `ALTER` and `CREATE` refused); `CREATE EXTENSION plpython3u`: "not available" on this machine (not installed); `pg_trgm` and `citext`: "Must have CREATE privilege on current database" |
| L33 | A partitioned record table with a row trigger refusing `UPDATE` and `DELETE` and a statement trigger refusing `TRUNCATE`, on the parent; partitions made afterwards | the row trigger cloned to each partition, the `TRUNCATE` trigger not; the runtime refused everything on the parent and on a partition ("permission denied for table led_2026_12"); the owner refused `DELETE` and the parent's `TRUNCATE` by the triggers, but its `TRUNCATE` of a partition emptied it; with the partition's own `BEFORE TRUNCATE` trigger refused; the owner's `ALTER TABLE ... DISABLE TRIGGER` then let it through |
| L34 | A record table's parent alone; partitions made from the clock; `DETACH PARTITION ... CONCURRENTLY` while a reader holds a snapshot for 6 s, under `lock_timeout` 1 s and `statement_timeout` 20 s; then a further detach and `FINALIZE` | a write to the parent alone refused: `no partition of relation "led" found for row`; the detach cut after 1.0 s: "canceling statement due to lock timeout", "waiting for ShareLock on virtual transaction", the partition left `inhdetachpending`; every further detach of that table, of the same partition or another, refused: "already pending detach ... Use ALTER TABLE ... DETACH PARTITION ... FINALIZE"; `FINALIZE` completed it |
| L35 | Single-row inserts by `pgbench`, 16 clients, 4 threads, 20 s, three rounds alternating, a `bigint` identity key against `uuidv7()`; the shared build machine under a load of 9 to 38 | `bigint` 114 321, 123 024, 76 989 transactions a second; `uuidv7()` 116 211, 99 800, 112 672: no difference beyond the spread between runs; key indexes 134 MB and 197 MB for about 6.3 and 6.6 million rows |

## What follows

- **L1** is the measurement behind the design standard's keys: an ordered
  UUID costs 41 % more index than a `bigint` and 18 % more heap at ten
  million rows, a random one 83 % more index, 30.6 % of each leaf page
  empty (69.4 % density) and 61 % more WAL. The order, not the width, is what matters most;
  the width is the price of one identifier from the database to the API.
  PostgresAI's measurement at a hundred million rows (5 November 2026)
  agrees: 3 996 MiB, 3 012 MiB and 2 146 MiB for the three key indexes.
- **L2**, **L3**, **L4**, **L6**, **L12** and **L14** are the costs the
  rules on foreign keys, fillfactor, defaults, partitions, `jsonb` and
  `lock_timeout` avoid.
- **L17** is why a position that a follower reads in order is not an
  identity column, and **L19** why it is not a locked head row either
  when every write is `SERIALIZABLE`: the head row serialises every writer
  and fails two thirds of them, where a pending table and one sequencer
  lose nothing and add nothing to the writers' conflicts.
- **L18** is why the cluster's configuration sets `log_error_verbosity`
  to `terse` and `log_parameter_max_length` to 0, and **L20** why those do
  not make `auto_explain` safe: a custom plan carries its values as
  constants, so `auto_explain` is off unless an investigation turns it on.
- **L21** is why one application's long transaction is everyone's
  problem in a shared cluster: transaction ids are the cluster's, so a
  writer left open in any database holds back the snapshot horizon a
  ledger's sequencer waits on, though vacuum of another database's tables
  goes on. It is an input to the open question of a separate cluster for
  the Management Plane, with **L25**: a user's application may lift the
  timeouts atomos gives it as defaults.
- **L22**, **L23** and **L25** are how an ORM that knows nothing of roles
  is made to keep three: the migrator acts as the owner by its own
  default, the runtime gets its privileges by the owner's default
  privileges, and a role may set its own defaults but never another's or
  one it is no member of. **L24** is why the database is not the
  application's: its owner could install any trusted extension and make
  schemas, and without `CREATE` it can do neither, while the
  `IF NOT EXISTS` an ORM's migration writes for an extension atomos
  installed passes.
- **L26**, **L27** and **L28** are the evidence of the design standard's
  [cluster layout](../database/design.md#the-cluster-layout): a role sets
  its own timeouts and memory for good, so no default bounds a user's
  application; one idle session of it can refuse every connection of a
  shared cluster; and one of its backends killed ends every session. In a
  cluster of one application or one consistency group, they bound only
  what its members do to each other. **L23** and **L26** are also why a
  name or a setting never carries personal data.
- **L29** is why no step of atomos runs an application's code with rights
  it does not have (DAS-014): PostgreSQL confines some maintenance
  commands to the table's owner and not others, and a superuser's read of
  a view runs the view's functions as the superuser.
- **L30** is the backup's role, and why the exporter exports figures and
  never statements' text. **L31** is the search path `<application>,
  public`. **L32** is why a migration tool must not make its own schema.
  **L33** is why each partition carries its own `TRUNCATE` trigger and why
  the ledger's integrity against its owner rests on `atomos-ledger`'s log;
  **L34** why a detach's bounds lie above the runtime's longest
  transaction and every run finishes a pending one first.
- **L35** answers what **L1**'s bulk load leaves open: loading ten million
  rows in one statement took UUIDv7 1.9 times as long as `bigint`, where
  key generation, index and WAL are the whole work; written one row per
  transaction, as services write, the commit dominates and the key makes
  no difference that the shared machine's spread would show.
- **L22** and **L23** first ran with the database owned by the
  application's owner (`lab8.sh` below), the layout DAS-100 forbids;
  **L32** ran them again with the database the superuser's, with the same
  results.
- **L9** is stated by the manual too (`ALTER TYPE`: the new value "cannot
  be used until after the transaction has been committed"); the row
  shows it.

## Reproducing it

Make the cluster of [Setup](#setup) in `/srv/work/dbstd` on the build
VM, the directory the scripts name -- its `run` the socket's, its
`pg19.log` the server's log, its `r3` the SQL files they write and read,
the worked example's four among them -- from there (`initdb -D data19
--locale-provider=builtin --builtin-locale=C.UTF-8`, then `pg_ctl -D data19
-o "-p 54319 -k /srv/work/dbstd/run -c shared_buffers=2GB -c
max_wal_size=8GB -c shared_preload_libraries=pg_stat_statements" -l
pg19.log start`) and run each script below from there as the cluster's
superuser: the `.sql` files by `psql -X -h /srv/work/dbstd/run -p 54319 -f
<file>`, the `.sh` files as they are, with PostgreSQL 19's `bin` first in
`PATH`. L0 is `SHOW` of each named setting. A PostgreSQL 18 cluster gives
the same answers but for L0 (18's `default_toast_compression` is `pglz`,
`jit` on, `log_lock_waits` off) and L8 (`REPACK` is new in 19). `bc` was
missing on the machine, so L14's two durations were not printed; the
waits themselves were seen in the output. The non-ASCII letters of L16
are written here as `U&` escapes, as CONTRIBUTING §1 asks; the script ran
with the letters themselves.

## The scripts, verbatim

L21--L25 ran later the same evening on the same cluster, restarted as
[Reproducing it](#reproducing-it) says (`lab8.sh` for L21--L23,
`lab9.sh` and `lab9b.sh` for L24, `lab10.sh` for L25), each as it is with
PostgreSQL 19's `psql`. L26--L35 ran that night on the same cluster,
restarted as before (`lab11.sh` for L26, `lab12.sh` for L27, `lab13.sh` for L28,
`lab14.sh` for L29 and L30, `lab15.sh` for L31 and L32, `lab16.sh` for
L33 and L34, `lab17.sh` for L35); `lab14.sh`'s last lines could not drop
`atomos_backup` while it held its grants, which were revoked by hand.


### `lab1.sql` (L1)

```sql
\timing off
\set QUIET on
drop table if exists k_bigint, k_v4, k_v7;
create table k_bigint (id bigint generated always as identity primary key, payload int not null);
create table k_v4 (id uuid primary key default uuidv4(), payload int not null);
create table k_v7 (id uuid primary key default uuidv7(), payload int not null);
create temp table m (k text, wal bigint, ms numeric);
checkpoint;
select pg_current_wal_lsn() as l \gset
select clock_timestamp() as t \gset
insert into k_bigint (payload) select g from generate_series(1,10000000) g;
insert into m select 'bigint identity', pg_wal_lsn_diff(pg_current_wal_lsn(), :'l'), extract(epoch from clock_timestamp()-:'t')*1000;
checkpoint;
select pg_current_wal_lsn() as l \gset
select clock_timestamp() as t \gset
insert into k_v7 (payload) select g from generate_series(1,10000000) g;
insert into m select 'uuidv7', pg_wal_lsn_diff(pg_current_wal_lsn(), :'l'), extract(epoch from clock_timestamp()-:'t')*1000;
checkpoint;
select pg_current_wal_lsn() as l \gset
select clock_timestamp() as t \gset
insert into k_v4 (payload) select g from generate_series(1,10000000) g;
insert into m select 'uuidv4', pg_wal_lsn_diff(pg_current_wal_lsn(), :'l'), extract(epoch from clock_timestamp()-:'t')*1000;
\pset format aligned
\set QUIET off
select k, pg_size_pretty(wal) wal, round(ms) ms from m;
select c.relname, pg_size_pretty(pg_relation_size(c.oid)) size from pg_class c where relname in ('k_bigint','k_v4','k_v7','k_bigint_pkey','k_v4_pkey','k_v7_pkey') order by 1;
create extension if not exists pgstattuple;
select 'k_v4_pkey' i, avg_leaf_density from pgstatindex('k_v4_pkey') union all select 'k_v7_pkey', avg_leaf_density from pgstatindex('k_v7_pkey') union all select 'k_bigint_pkey', avg_leaf_density from pgstatindex('k_bigint_pkey');
```

### `lab2.sql` (L2--L12)

```sql
\pset footer off
\echo == E2 FK index
drop table if exists child, parent cascade;
create table parent (id bigint generated always as identity primary key);
create table child (id bigint generated always as identity primary key, parent bigint not null references parent on delete cascade);
insert into parent select from generate_series(1,2000);
insert into child (parent) select 1 + (g % 2000) from generate_series(1,2000000) g;
analyze parent, child;
\timing on
delete from parent where id between 1 and 20;
\timing off
create index child_parent_idx on child (parent);
\timing on
delete from parent where id between 21 and 40;
\timing off
\echo == E3 HOT and fillfactor
drop table if exists h100, h90;
create table h100 (id bigint primary key, counter int not null, note text not null) with (fillfactor=100);
create table h90 (id bigint primary key, counter int not null, note text not null) with (fillfactor=90);
insert into h100 select g, 0, repeat('x',60) from generate_series(1,500000) g;
insert into h90 select g, 0, repeat('x',60) from generate_series(1,500000) g;
update h100 set counter = counter + 1 where id % 10 = 0;
update h90 set counter = counter + 1 where id % 10 = 0;
select pg_sleep(1);
select relname, n_tup_upd, n_tup_hot_upd, round(100.0*n_tup_hot_upd/nullif(n_tup_upd,0),1) hot_pct from pg_stat_user_tables where relname in ('h100','h90') order by 1;
\echo == E4 ADD COLUMN rewrite
select pg_relation_filenode('h100') before \gset
alter table h100 add column c1 timestamptz not null default '2026-01-01';
select pg_relation_filenode('h100') = :before as constant_default_no_rewrite;
alter table h100 add column c2 timestamptz not null default clock_timestamp();
select pg_relation_filenode('h100') = :before as volatile_default_no_rewrite;
\echo == E5 alignment
select pg_column_size(row(true, 1::bigint, true, 1::bigint, true, 1::int)) as unordered_bytes,
       pg_column_size(row(1::bigint, 1::bigint, 1::int, true, true, true)) as ordered_bytes;
\echo == E6 partition pruning and retention
drop table if exists event cascade;
create table event (created timestamptz not null, id bigint generated always as identity, kind text not null, primary key (id, created)) partition by range (created);
create table event_2026_10 partition of event for values from ('2026-10-01') to ('2026-11-01');
create table event_2026_11 partition of event for values from ('2026-11-01') to ('2026-12-01');
create table event_2026_12 partition of event for values from ('2026-12-01') to ('2027-01-01');
insert into event (created, kind) select timestamptz '2026-10-01' + (g * interval '1 second'), 'k' from generate_series(1, 7000000) g;
analyze event;
explain (costs off) select count(*) from event where created >= '2026-12-05' and created < '2026-12-06';
prepare p(timestamptz) as select count(*) from event where created >= $1 and created < $1 + interval '1 day';
set plan_cache_mode = force_generic_plan;
explain (analyze, costs off, timing off, summary off) execute p('2026-11-05');
reset plan_cache_mode;
\timing on
alter table event detach partition event_2026_10 concurrently;
drop table event_2026_10;
\timing off
\echo == E6b unique key must contain partition key
create table event_bad (created timestamptz not null, id bigint primary key) partition by range (created);
\echo == E7 NOT NULL NOT VALID (18+), CHECK NOT ENFORCED (19)
drop table if exists nn;
create table nn (a int);
insert into nn select g from generate_series(1,1000) g;
alter table nn add constraint nn_a_not_null not null a not valid;
alter table nn validate constraint nn_a_not_null;
\d nn
\echo == E8 REPACK
\h REPACK
\echo == E9 enum add value in transaction
drop type if exists st cascade;
create type st as enum ('active','locked');
begin; alter type st add value 'retired'; select 'retired'::st; rollback;
\echo == E10 ICU case-insensitive collation and LIKE
drop table if exists ci;
create collation if not exists ci_tr (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
create table ci (name text collate ci_tr unique);
insert into ci values ('Ada');
insert into ci values ('ADA');
select 'Ada' = 'ada' collate ci_tr as equal, ('Ada' collate ci_tr) like 'a%' as likes;
\echo == E11 timestamptz vs timestamp
set timezone = 'Europe/Berlin';
select '2026-03-29 02:30'::timestamptz as tz_gap, '2026-12-17 10:00+00'::timestamp as ts_drops_zone, '2026-12-17 10:00+00'::timestamptz as tstz;
\echo == E12 jsonb update rewrites the whole toasted value
drop table if exists doc;
create table doc (id int primary key, body jsonb not null);
insert into doc select 1, jsonb_build_object('n', 0, 'blob', (select jsonb_agg(md5(g::text)) from generate_series(1,20000) g));
select pg_column_size(body) stored_bytes from doc;
checkpoint;
select pg_current_wal_lsn() l \gset
update doc set body = jsonb_set(body, '{n}', '1');
select pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), :'l')) wal_for_one_key_change;
\echo == E13 serializable write skew
drop table if exists duty; create table duty (person text primary key, on_call bool not null);
insert into duty values ('a', true), ('b', true);
```

### `lab3.sh` (L13, L14)

```bash
#!/bin/bash
# E13 serializable write skew and E14 the lock queue behind an ALTER
P="/usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -U postgres -At"
$P -c "drop table if exists duty; create table duty (person text primary key, on_call bool not null); insert into duty values ('a', true), ('b', true);"
( $P <<'SQL'
begin isolation level serializable;
select count(*) from duty where on_call;
select pg_sleep(1);
update duty set on_call = false where person = 'a';
commit;
SQL
) > e13a.out 2>&1 &
( $P <<'SQL'
begin isolation level serializable;
select count(*) from duty where on_call;
select pg_sleep(1);
update duty set on_call = false where person = 'b';
select pg_sleep(0.5);
commit;
SQL
) > e13b.out 2>&1 &
wait
echo "== E13 serializable: session A"; cat e13a.out; echo "== session B"; cat e13b.out
echo "== E14 lock queue"
$P -c "drop table if exists q; create table q (a int); insert into q values (1);"
( $P -c "begin; select * from q; select pg_sleep(4); commit;" >/dev/null ) &
sleep 0.5
( $P -c "alter table q add column b int;" > e14alter.out 2>&1 ) &
sleep 0.5
start=$(date +%s.%N); $P -c "set statement_timeout = '1s'; select * from q;" > e14read.out 2>&1; end=$(date +%s.%N)
echo "plain read behind waiting ALTER: $(cat e14read.out | tr '\n' ' ') after $(echo "$end - $start" | bc) s"
wait
( $P -c "begin; select * from q; select pg_sleep(4); commit;" >/dev/null ) &
sleep 0.5
$P -c "set lock_timeout = '200ms'; alter table q add column c int;" 2>&1 | tr '\n' ' '; echo
start=$(date +%s.%N); $P -c "select count(*) from q;" 2>&1 | tr '\n' ' '; end=$(date +%s.%N); echo "read after ALTER gave up: $(echo "$end - $start" | bc) s"
wait
```

### `lab4.sh` (L15--L17)

```bash
P="/usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -U postgres -At"
echo "== L15 default constraint and index names"
$P <<'SQL'
drop table if exists nm_child, nm_parent;
create table nm_parent (uuid uuid primary key, name text unique, size int check (size > 0), r tstzrange, exclude using gist (r with &&));
create table nm_child (uuid uuid primary key, parent_uuid uuid references nm_parent);
create index on nm_child (parent_uuid);
select conname from pg_constraint where conrelid in ('nm_parent'::regclass, 'nm_child'::regclass) order by 1;
select indexname from pg_indexes where tablename in ('nm_parent','nm_child') order by 1;
SQL
echo "== L16 builtin PG_UNICODE_FAST database"
$P -c "drop database if exists ufast" -c "create database ufast template template0 encoding 'UTF8' locale_provider builtin builtin_locale 'PG_UNICODE_FAST'"
$P -d ufast -c "select datlocprovider, datlocale from pg_database where datname='ufast'" -c "select upper(U&'stra\00DFe'), lower(U&'\0130'), casefold(U&'Stra\00DFe'), U&'\00C4' < 'B' as cp_order_A_umlaut_lt_B"
echo "== L17 sequence values become visible out of order"
$P -c "drop table if exists led; create table led (position bigint generated always as identity primary key, what text not null)"
( $P -c "begin; insert into led (what) values ('first, slow'); select pg_sleep(2); commit;" >/dev/null ) &
sleep 0.5
$P -c "insert into led (what) values ('second, fast')"
echo "reader after the fast commit sees:"; $P -c "select position, what from led order by position"
wait
echo "after both:"; $P -c "select position, what from led order by position"
```

### `lab5.sh` (L18)

```bash
P="/usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -U postgres -At"
L=/srv/work/dbstd/pg19.log
$P -c "drop table if exists pii; create table pii (mail text primary key)" -c "insert into pii values ('ada@example.org')"
n=$(wc -l < $L)
$P -c "insert into pii values ('ada@example.org')" 2>/dev/null
echo "== default log_error_verbosity:"; tail -n +$((n+1)) $L
n=$(wc -l < $L)
$P -c "set log_error_verbosity = terse" -c "insert into pii values ('ada@example.org')" 2>/dev/null
echo "== terse:"; tail -n +$((n+1)) $L
n=$(wc -l < $L)
$P -c "set log_min_duration_statement = 0" -c "select count(*) from pii where mail = \$1" >/dev/null 2>&1
cat > q.sql <<'SQL'
set log_min_duration_statement = 0;
select count(*) from pii where mail = $1 \bind 'grace@example.org' \g
set log_parameter_max_length = 0;
select count(*) from pii where mail = $1 \bind 'grace@example.org' \g
SQL
$P -f q.sql >/dev/null
echo "== bind parameters in the duration log, default then 0:"; tail -n +$((n+1)) $L | grep -v "^$" | grep -i "grace\|duration\|DETAIL" | head
```

### `lab6.sh` (L19)

```bash
#!/bin/bash
# L19: a gapless ledger position under SERIALIZABLE writers.
# (a) every writer takes the position from one head row (the first design);
# (b) every writer inserts into a pending table; one sequencer assigns
#     positions to the entries of finished transactions (xid < snapshot xmin).
set -u
P="psql -X -q -h /srv/work/dbstd/run -p 54319 -U postgres"
B="pgbench -h /srv/work/dbstd/run -p 54319 -U postgres"
$P -d postgres -c "DROP DATABASE IF EXISTS lab6" -c "CREATE DATABASE lab6"
$P -d lab6 <<'SQL'
CREATE TABLE head (head boolean PRIMARY KEY CHECK (head), ledger_position bigint NOT NULL);
INSERT INTO head VALUES (true, 0);
CREATE TABLE entries_a (ledger_position bigint PRIMARY KEY, payload text NOT NULL);
CREATE TABLE things (uuid uuid PRIMARY KEY DEFAULT uuidv7(), payload text NOT NULL);
CREATE TABLE pending (uuid uuid PRIMARY KEY DEFAULT uuidv7(),
  xid xid8 NOT NULL DEFAULT pg_current_xact_id(), payload text NOT NULL);
CREATE INDEX pending_xid_idx ON pending (xid);
CREATE TABLE entries_b (ledger_position bigint PRIMARY KEY, uuid uuid NOT NULL UNIQUE,
  chain bytea NOT NULL, payload text NOT NULL);
SQL
cat > /tmp/lab6a.sql <<'S'
BEGIN ISOLATION LEVEL SERIALIZABLE;
INSERT INTO things (payload) VALUES ('x');
WITH p AS (UPDATE head SET ledger_position = ledger_position + 1 RETURNING ledger_position)
INSERT INTO entries_a SELECT ledger_position, 'x' FROM p;
COMMIT;
S
cat > /tmp/lab6b.sql <<'S'
BEGIN ISOLATION LEVEL SERIALIZABLE;
INSERT INTO things (payload) VALUES ('x');
INSERT INTO pending (payload) VALUES ('x');
COMMIT;
S
cat > /tmp/lab6seq.sql <<'S'
BEGIN ISOLATION LEVEL READ COMMITTED;
SELECT pg_advisory_xact_lock(6);
WITH last AS (SELECT coalesce(max(ledger_position), 0) AS p,
                     coalesce((SELECT chain FROM entries_b ORDER BY ledger_position DESC LIMIT 1), '\x'::bytea) AS c
              FROM entries_b),
     ready AS (SELECT uuid, xid, payload FROM pending
               WHERE xid < pg_snapshot_xmin(pg_current_snapshot())
               ORDER BY xid, uuid LIMIT 5000),
     moved AS (DELETE FROM pending WHERE uuid IN (SELECT uuid FROM ready) RETURNING uuid)
INSERT INTO entries_b (ledger_position, uuid, chain, payload)
SELECT last.p + row_number() OVER (ORDER BY r.xid, r.uuid), r.uuid,
       sha256(last.c || r.uuid::text::bytea), r.payload
FROM ready r CROSS JOIN last;
COMMIT;
S
echo "== (a) head row, SERIALIZABLE, 16 clients, 10 s, up to 5 tries"
$B -n -c 16 -j 4 -T 10 --max-tries=5 --failures-detailed -f /tmp/lab6a.sql lab6 2>&1 | grep -E 'processed|failed|retried|tps|serialization'
echo "== (b) pending table, SERIALIZABLE, 16 clients, 10 s, sequencer running beside"
( for i in $(seq 1 400); do $P -d lab6 -f /tmp/lab6seq.sql >/dev/null; sleep 0.02; done ) &
SEQ=$!
$B -n -c 16 -j 4 -T 10 --max-tries=5 --failures-detailed -f /tmp/lab6b.sql lab6 2>&1 | grep -E 'processed|failed|retried|tps|serialization'
wait $SEQ
$P -d lab6 -f /tmp/lab6seq.sql >/dev/null
echo "== (b) after the last sequencer run"
$P -d lab6 -Atc "SELECT 'things '||count(*) FROM things" \
  -c "SELECT 'entries_a '||count(*) FROM entries_a" \
  -c "SELECT 'entries_b '||count(*)||' min '||min(ledger_position)||' max '||max(ledger_position) FROM entries_b" \
  -c "SELECT 'pending '||count(*) FROM pending"
rm -f /tmp/lab6a.sql /tmp/lab6b.sql /tmp/lab6seq.sql
```

### `lab7.sh` (L20)

```bash
#!/bin/bash
# L20: what auto_explain writes to the server log with log_parameter_max_length 0.
set -u
P="psql -X -q -h /srv/work/dbstd/run -p 54319 -U postgres"
LOG=/srv/work/dbstd/pg19.log
$P -d postgres -c "DROP DATABASE IF EXISTS lab7" -c "CREATE DATABASE lab7"
before=$(wc -l < $LOG)
$P -d lab7 <<'SQL'
CREATE TABLE people (name text PRIMARY KEY, mail text NOT NULL);
CREATE INDEX people_mail_idx ON people (mail);
INSERT INTO people SELECT 'p'||g, 'p'||g||'@example.org' FROM generate_series(1,1000) g;
ANALYZE people;
LOAD 'auto_explain';
SET auto_explain.log_min_duration = 0;
SET auto_explain.log_format = 'json';
SET auto_explain.log_parameter_max_length = 0;
SET log_parameter_max_length = 0;
SET log_error_verbosity = terse;
PREPARE q(text) AS SELECT name FROM people WHERE mail = $1;
EXECUTE q('grace@example.org');
SET plan_cache_mode = force_generic_plan;
PREPARE g(text) AS SELECT name FROM people WHERE mail = $1;
EXECUTE g('grace@example.org');
SQL
sleep 1
echo "== log lines naming the value"
tail -n +$((before+1)) $LOG | grep -o '.\{0,40\}grace@example.org.\{0,20\}' | sort | uniq -c
echo "== generic plan's condition"
tail -n +$((before+1)) $LOG | grep -o '"Index Cond": "[^"]*"' | sort | uniq -c
$P -d postgres -c "DROP DATABASE lab7"
```

### `lab8.sh` (L21--L23)

```bash
#!/bin/bash
# L21-L23: what one cluster shares between applications' databases, and
# how an ORM's own migrations are made to create objects the owner owns.
set -u
P="/usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "drop database if exists plane" -c "drop database if exists shop" -c "drop database if exists other"
for r in shop_runtime shop_migrator shop_owner other_owner; do $S -c "drop role if exists $r"; done
$S -c "create database plane" -c "create database shop" -c "create database other"
$S -c "revoke connect, temporary on database plane, shop, other from public"

echo "== L21 a writing transaction in one database and another database's snapshot and vacuum"
$S -d plane -c "create table t (k int primary key, v int) with (autovacuum_enabled = false)" -c "insert into t select g, 0 from generate_series(1, 10000) g"
( $S -d shop -c "create table w (k int)" -c "begin; insert into w values (1); select pg_sleep(4); commit;" >/dev/null ) &
sleep 1
echo "plane: own xid, snapshot xmin, xmin below own xid:"
$S -d plane -c "begin; select pg_current_xact_id(), pg_snapshot_xmin(pg_current_snapshot()), pg_snapshot_xmin(pg_current_snapshot()) < pg_current_xact_id(); commit;"
echo "shop's open transaction as plane sees it in pg_stat_activity (datname, backend_xid not null):"
$S -d plane -c "select datname, backend_xid is not null from pg_stat_activity where datname = 'shop' and state like 'active%'"
$S -d plane -c "update t set v = v + 1"
echo "plane: vacuum while shop's transaction is open:"
$S -d plane -c "vacuum (verbose) t" 2>&1 | grep -E "tuples:|removable cutoff"
wait
echo "plane: vacuum after shop's transaction ended:"
$S -d plane -c "vacuum (verbose) t" 2>&1 | grep -E "tuples:|removable cutoff"

echo "== L22 an application's migrator acting as its owner without the application's knowing"
$S -c "create role shop_owner nologin" -c "create role shop_migrator login" -c "create role shop_runtime login"
$S -c "grant shop_owner to shop_migrator with inherit false, set true"
$S -c "alter database shop owner to shop_owner" -c "grant connect on database shop to shop_migrator, shop_runtime"
$S -d shop -c "drop table w" -c "create schema shop authorization shop_owner" -c "revoke all on schema public from public"
echo "migrator, no option (the failure the rule prevents): owner of the table it makes:"
$P -U shop_migrator -d shop -c "create table shop.a (k int)" 2>&1
$S -d shop -c "select tableowner from pg_tables where schemaname = 'shop' and tablename = 'a'" 2>&1
echo "migrator with the startup option -c role=shop_owner:"
PGOPTIONS="-c role=shop_owner" $P -U shop_migrator -d shop -c "select current_user, session_user" -c "create table shop.b (k int)" 2>&1
$S -d shop -c "select tablename, tableowner from pg_tables where schemaname = 'shop' order by 1"
echo "the startup option naming a role it is no member of:"
PGOPTIONS="-c role=postgres" $P -U shop_migrator -d shop -c "select current_user" 2>&1
echo "ALTER ROLE ... SET role, then a connection with no option:"
$S -c "alter role shop_migrator in database shop set role = 'shop_owner'"
$P -U shop_migrator -d shop -c "select current_user, session_user" -c "create table shop.c (k int)" 2>&1
$S -d shop -c "select tablename, tableowner from pg_tables where schemaname = 'shop' order by 1"
$S -c "alter role shop_migrator in database shop reset role"
$S -d shop -c "drop table shop.a"

echo "== L23 default privileges for what the ORM makes later"
PGOPTIONS="-c role=shop_owner" $P -U shop_migrator -d shop \
  -c "grant usage on schema shop to shop_runtime" \
  -c "alter default privileges in schema shop grant select, insert, update, delete on tables to shop_runtime" \
  -c "alter default privileges in schema shop grant usage, select on sequences to shop_runtime" 2>&1
PGOPTIONS="-c role=shop_owner" $P -U shop_migrator -d shop -c "create table shop.orders (id bigserial primary key, item text not null)" 2>&1
echo "runtime: insert, select:"
$P -U shop_runtime -d shop -c "set search_path = shop" -c "insert into orders (item) values ('x') returning id" -c "select count(*) from orders" 2>&1
echo "runtime: truncate, drop, create, alter:"
$P -U shop_runtime -d shop -c "truncate shop.orders" 2>&1
$P -U shop_runtime -d shop -c "drop table shop.orders" 2>&1
$P -U shop_runtime -d shop -c "create table shop.z (k int)" 2>&1
$P -U shop_runtime -d shop -c "alter table shop.orders add column y int" 2>&1
echo "runtime: another application's database:"
$P -U shop_runtime -d plane -c "select 1" 2>&1
echo "runtime: what it sees of the cluster from its own database:"
$P -U shop_runtime -d shop -c "select string_agg(datname, ',' order by datname) from pg_database" -c "select count(*) from pg_roles"
$S -d plane -c "select pg_sleep(2)" >/dev/null &
sleep 0.5
$P -U shop_runtime -d shop -c "select datname, usename, query from pg_stat_activity where datname = 'plane'" 2>&1
wait
echo "runtime: a server file, a program, an untrusted language:"
$P -U shop_runtime -d shop -c "copy (select 1) to '/tmp/x'" 2>&1
$P -U shop_runtime -d shop -c "select pg_read_file('postgresql.conf')" 2>&1
PGOPTIONS="-c role=shop_owner" $P -U shop_migrator -d shop -c "create extension if not exists plpython3u" 2>&1
PGOPTIONS="-c role=shop_owner" $P -U shop_migrator -d shop -c "create extension pg_trgm" 2>&1
PGOPTIONS="-c role=shop_owner" $P -U shop_migrator -d shop -c "set log_statement = 'all'" 2>&1
PGOPTIONS="-c role=shop_owner" $P -U shop_migrator -d shop -c "set idle_in_transaction_session_timeout = 0" -c "show idle_in_transaction_session_timeout" 2>&1

$S -c "drop database plane" -c "drop database shop" -c "drop database other"
for r in shop_runtime shop_migrator shop_owner; do $S -c "drop role $r"; done
```

### `lab9.sh` (L24)

```bash
#!/bin/bash
# L24: a database the application does not own -- what its owner role may
# still do: schemas, trusted extensions, an extension atomos installed.
set -u
P="/usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "drop database if exists shop" >/dev/null 2>&1
for r in shop_runtime shop_migrator shop_owner; do $S -c "drop role if exists $r" >/dev/null 2>&1; done
$S -c "create role shop_owner nologin" -c "create role shop_migrator login" -c "create role shop_runtime login" \
   -c "grant shop_owner to shop_migrator with inherit false, set true" -c "create database shop"
$S -c "revoke all on database shop from public" -c "grant connect on database shop to shop_migrator, shop_runtime"
$S -d shop -c "revoke all on schema public from public" -c "create schema shop authorization shop_owner" -c "create extension pg_trgm"
M() { PGOPTIONS="-c role=shop_owner" $P -U shop_migrator -d shop "$@" 2>&1; }
echo "== owned by the superuser; the application's owner role, acting through its migrator:"
echo "database owner:"; $S -c "select pg_get_userbyid(datdba) from pg_database where datname = 'shop'"
echo "CREATE EXTENSION IF NOT EXISTS pg_trgm (installed by atomos):"; M -c "create extension if not exists pg_trgm"; echo "exit $?"
echo "CREATE EXTENSION pg_trgm (installed):"; M -c "create extension pg_trgm"
echo "CREATE EXTENSION citext (trusted, not installed):"; M -c "create extension citext"
echo "CREATE EXTENSION IF NOT EXISTS citext (trusted, not installed):"; M -c "create extension if not exists citext"
echo "CREATE SCHEMA:"; M -c "create schema other"
echo "a temporary table:"; M -c "create temporary table x (k int)"
echo "ALTER DATABASE ... SET:"; M -c "alter database shop set work_mem = '1GB'"
echo "a table in its own schema, and similarity() of the installed extension in public:"; M -c "create table shop.t (s text)" -c "select public.similarity('abc', 'abd') > 0"
echo "== the same, the database owned by the application's owner role:"
$S -c "alter database shop owner to shop_owner"
echo "CREATE EXTENSION citext:"; M -c "create extension citext"; echo "exit $?"
echo "CREATE SCHEMA:"; M -c "create schema other"; echo "exit $?"
$S -c "drop database shop"
for r in shop_runtime shop_migrator shop_owner; do $S -c "drop role $r"; done
```

### `lab9b.sh` (L24)

```bash
set -u
P="/usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "create role shop_owner nologin" -c "create role shop_migrator login" -c "grant shop_owner to shop_migrator with inherit false, set true" -c "create database shop" -c "revoke all on database shop from public" -c "grant connect on database shop to shop_migrator"
$S -d shop -c "revoke all on schema public from public" -c "create schema shop authorization shop_owner" -c "create extension pg_trgm" -c "grant usage on schema public to shop_owner"
M() { PGOPTIONS="-c role=shop_owner -c search_path=shop" $P -U shop_migrator -d shop "$@" 2>&1; }
echo "CREATE EXTENSION citext SCHEMA shop, the database not its own:"; M -c "create extension citext schema shop"
echo "CREATE EXTENSION citext, search_path shop:"; M -c "create extension citext"
echo "public.similarity with USAGE on public:"; M -c "select public.similarity('abc', 'abd') > 0"
echo "CREATE in public with USAGE alone:"; M -c "create table public.t (k int)"
$S -c "drop database shop" -c "drop role shop_migrator" -c "drop role shop_owner"
```

### `lab10.sh` (L25)

```bash
set -u
P="/usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "create role shop_owner nologin" -c "create role shop_migrator login" -c "create role shop_runtime login" -c "grant shop_owner to shop_migrator with inherit false, set true" -c "create database shop" -c "revoke all on database shop from public" -c "grant connect on database shop to shop_migrator, shop_runtime"
$S -d shop -c "create schema shop authorization shop_owner"
echo "the migrator sets its own defaults in its database: role and search_path"
$P -U shop_migrator -d shop -c "alter role shop_migrator in database shop set role = 'shop_owner'" -c "alter role shop_migrator in database shop set search_path = shop, pg_catalog" 2>&1
echo "the runtime sets its own search_path and timeouts"
$P -U shop_runtime -d shop -c "alter role shop_runtime in database shop set search_path = shop, pg_catalog" -c "alter role shop_runtime in database shop set idle_in_transaction_session_timeout = '10s'" 2>&1
echo "a new migrator session with no option: user, session user, path; a table made unqualified:"
$P -U shop_migrator -d shop -c "select current_user, session_user, current_setting('search_path')" -c "create table orders (k int)" 2>&1
$S -d shop -c "select schemaname, tableowner from pg_tables where tablename = 'orders'"
echo "a new runtime session: path and timeout; then the runtime overrides its own timeout in session:"
$P -U shop_runtime -d shop -c "select current_setting('search_path'), current_setting('idle_in_transaction_session_timeout')" -c "set idle_in_transaction_session_timeout = 0" -c "show idle_in_transaction_session_timeout" 2>&1
echo "the runtime tries to give itself the owner's role as default:"
$P -U shop_runtime -d shop -c "alter role shop_runtime in database shop set role = 'shop_owner'" 2>&1
$P -U shop_runtime -d shop -c "select current_user" 2>&1
$S -c "alter role shop_runtime in database shop reset role" >/dev/null 2>&1
echo "the runtime tries to set a default for the migrator:"
$P -U shop_runtime -d shop -c "alter role shop_migrator in database shop reset role" 2>&1
$S -c "drop database shop" -c "drop role shop_runtime" -c "drop role shop_migrator" -c "drop role shop_owner"
```

### `lab11.sh` (L26)

```bash
#!/bin/bash
# L26: what a user's application's login sees of, and may set for, a cluster
# it shares; the database the superuser's, three roles (DAS-100), the
# statistics extension installed in every database as CloudNativePG's
# managed extensions do.
set -u
P="timeout 30 /usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "create database plane" -c "create database shop"
$S -c "revoke connect, temporary on database plane, shop from public"
$S -c "create role shop_owner nologin" -c "create role shop_migrator login" -c "create role shop_runtime login connection limit 5" -c "create role identity_runtime login" \
   -c "grant shop_owner to shop_migrator with inherit false, set true" \
   -c "grant connect on database shop to shop_migrator, shop_runtime" -c "grant connect on database plane to identity_runtime"
for d in plane shop; do $S -d $d -c "create extension pg_stat_statements"; done
$S -d shop -c "create schema shop authorization shop_owner"
$S -d plane -c "create schema identity" -c "create table identity.sessions (k int)" -c "grant usage on schema identity to identity_runtime" -c "grant all on identity.sessions to identity_runtime"
R() { $P -U shop_runtime -d shop "$@" 2>&1; }
echo "== runtime changes its own password:"; R -c "alter role shop_runtime password 'chosen-by-app'"; echo "exit $?"
echo "== runtime persists its own timeouts, in its database and in every database:"
R -c "alter role shop_runtime in database shop set idle_in_transaction_session_timeout = 0"; echo "exit $?"
R -c "alter role shop_runtime set transaction_timeout = 0"; echo "exit $?"
echo "== runtime raises its own CONNECTION LIMIT:"; R -c "alter role shop_runtime connection limit 1000"
echo "== runtime sets work_mem and hash_mem_multiplier as its own default:"; R -c "alter role shop_runtime set work_mem = '64GB'" -c "alter role shop_runtime set hash_mem_multiplier = 1000"; echo "exit $?"
echo "== a new runtime session has them:"; R -c "select current_setting('idle_in_transaction_session_timeout'), current_setting('transaction_timeout'), current_setting('work_mem'), current_setting('hash_mem_multiplier')"
echo "== Identity's activity, seen from shop_runtime in its own database"
for i in 1 2 3; do $P -U identity_runtime -d plane -c "insert into identity.sessions values ($i)"; done
echo "-- pg_stat_database (datname, tup_inserted, xact_commit):"; R -c "select datname, tup_inserted > 0, xact_commit > 0 from pg_stat_database where datname = 'plane'"
echo "-- pg_stat_statements (datname, calls, rows, query):"; R -c "select d.datname, s.calls, s.rows, left(s.query, 30) from pg_stat_statements s join pg_database d on d.oid = s.dbid where d.datname = 'plane' and s.query <> '<insufficient privilege>' or (d.datname = 'plane' and s.calls = 3)"
( $P -U identity_runtime -d plane -c "begin; insert into identity.sessions values (9); select pg_sleep(3); commit" >/dev/null 2>&1 ) & sleep 1
echo "-- pg_stat_activity (datname, usename, application_name, backend_type, backend_xmin known, state, query):"
R -c "select datname, usename, application_name, backend_type, backend_xid is not null, state, query from pg_stat_activity where datname = 'plane'"
echo "-- pg_locks of the other database (count):"; R -c "select count(*) from pg_locks l join pg_database d on d.oid = l.database where d.datname = 'plane'"
wait
echo "-- pg_auth_members rows, pg_db_role_setting rows, pg_roles rows, pg_database names:"
R -c "select count(*) from pg_auth_members" -c "select count(*) from pg_db_role_setting" -c "select count(*) from pg_roles" -c "select string_agg(datname, ',' order by datname) from pg_database"
echo "-- pg_db_role_setting readable in full (role, settings):"; R -c "select r.rolname, s.setconfig from pg_db_role_setting s join pg_roles r on r.oid = s.setrole order by 1"
echo "-- rolpassword of its own role, as itself:"; R -c "select rolpassword from pg_authid where rolname = 'shop_runtime'"
$S -c "drop database plane" -c "drop database shop"
for r in shop_runtime shop_migrator shop_owner identity_runtime; do $S -c "drop role $r"; done
```

### `lab12.sh` (L27)

```bash
#!/bin/bash
# L27: the shared lock table, exhausted from one database by a user's
# runtime role holding session advisory locks while idle -- outside any
# transaction, so that no transaction timeout ends it -- and what another
# database's application then can and cannot do.
set -u
P="timeout 60 /usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "show max_locks_per_transaction" -c "show max_connections" -c "show max_prepared_transactions"
$S -c "create database plane" -c "create database shop" -c "revoke connect, temporary on database plane, shop from public"
$S -c "create role shop_runtime login" -c "create role identity_runtime login" -c "grant connect on database shop to shop_runtime" -c "grant connect on database plane to identity_runtime"
$S -d plane -c "create schema identity" -c "create table identity.people (k int)" -c "create table identity.groups (k int)" -c "create table identity.devices (k int)" \
   -c "grant usage, create on schema identity to identity_runtime" -c "grant all on all tables in schema identity to identity_runtime"
cat > /srv/work/dbstd/r3/hog.sql <<'SQL'
\set QUIET on
do $$
declare n bigint := 0; i int;
begin
  loop
    begin
      for i in 1..100 loop perform pg_advisory_lock(n + i); end loop;
      n := n + 100;
    exception when out_of_memory then
      raise notice 'session advisory locks held: about %', n;
      return;
    end;
  end loop;
end $$;
\! sleep 12
SQL
$P -U shop_runtime -d shop -f /srv/work/dbstd/r3/hog.sql 2>&1 &
sleep 6
echo "-- shop_runtime's session while it holds them (state):"
$S -c "select state, backend_xid is null from pg_stat_activity where usename = 'shop_runtime'"
I() { $P -U identity_runtime -d plane "$@" 2>&1; }
echo "-- Identity: its leader's advisory lock:"; I -c "select pg_try_advisory_lock(42)"
echo "-- Identity: a serializable insert into one table:"; I -c "begin isolation level serializable" -c "insert into identity.people values (1)" -c "commit"
echo "-- Identity: a transaction touching three tables:"; I -c "begin" -c "insert into identity.people values (2)" -c "insert into identity.groups values (2)" -c "insert into identity.devices values (2)" -c "commit"
echo "-- Identity: a migration's CREATE TABLE:"; I -c "create table identity.t2 (k int)"
wait
echo "-- after the hog's session ended: Identity's lock and CREATE TABLE:"; I -c "select pg_try_advisory_lock(42)" -c "create table identity.t3 (k int)"
$S -c "drop database plane" -c "drop database shop" -c "drop role shop_runtime" -c "drop role identity_runtime"
```

### `lab13.sh` (L28)

```bash
#!/bin/bash
# L28: one backend killed by SIGKILL, as the kernel's OOM killer does, in one
# database; a session of another database of the same cluster.
set -u
P="timeout 60 /usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "create database plane" -c "create database shop"
( $S -d plane -c "select 'plane session started'" -c "select pg_sleep(8)" -c "select 'plane session finished'" 2>&1 | sed 's/^/plane: /' ) &
$S -d shop -c "select pg_sleep(20)" >/dev/null 2>&1 &
sleep 2
pid=$($S -c "select pid from pg_stat_activity where datname = 'shop' and query like 'select pg_sleep(20)%'")
echo "killing shop's backend $pid with SIGKILL"; kill -9 "$pid"
wait
sleep 3
grep -E "terminated by signal|terminating any other active|all server processes terminated|database system is ready" /srv/work/dbstd/pg19.log | tail -4
$S -c "drop database plane" -c "drop database shop"
```

### `lab14.sh` (L29, L30)

```bash
#!/bin/bash
# L29: whose rights an application's own code runs with when a maintenance
# step reaches it -- the superuser's, or its owner's through the migrator.
# L30: a backup role allowed only the named restore point; CloudNativePG's
# metrics exporter (a member of pg_monitor) and a user's query text.
set -u
P="timeout 60 /usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "create database shop" -c "revoke connect, temporary on database shop from public"
$S -c "create role shop_owner nologin" -c "create role shop_migrator login" -c "create role shop_runtime login" \
   -c "grant shop_owner to shop_migrator with inherit false, set true" -c "grant connect on database shop to shop_migrator, shop_runtime" \
   -c "alter role shop_migrator in database shop set role = 'shop_owner'"
$S -d shop -c "create schema shop authorization shop_owner"
M() { $P -U shop_migrator -d shop "$@" 2>&1; }
M -c "create function shop.f(int) returns boolean language plpgsql immutable as \$\$begin raise notice 'f runs as %', current_user; return true; end\$\$" \
  -c "create table shop.t (k int)" -c "insert into shop.t values (1)" \
  -c "alter table shop.t add constraint t_k_check check (shop.f(k)) not valid" \
  -c "create index t_f_idx on shop.t ((shop.f(k)))" \
  -c "create view shop.v as select k from shop.t where shop.f(k)" \
  -c "create materialized view shop.mv as select k from shop.t where shop.f(k)" >/dev/null
echo "== L29 as the superuser"
echo "-- VALIDATE CONSTRAINT:"; $S -d shop -c "alter table shop.t validate constraint t_k_check" 2>&1
echo "-- ANALYZE:"; $S -d shop -c "analyze shop.t" 2>&1
echo "-- REINDEX INDEX CONCURRENTLY:"; $S -d shop -c "reindex index concurrently shop.t_f_idx" 2>&1
echo "-- REFRESH MATERIALIZED VIEW:"; $S -d shop -c "refresh materialized view shop.mv" 2>&1
echo "-- count(*) of the table (relkind r):"; $S -d shop -c "select count(*) from shop.t" 2>&1
echo "-- count(*) of the view:"; $S -d shop -c "select count(*) from shop.v" 2>&1
M -c "alter table shop.t drop constraint t_k_check" -c "alter table shop.t add constraint t_k_check check (shop.f(k)) not valid" >/dev/null
echo "== L29 as the owner, through the migrator's own default"
echo "-- VALIDATE CONSTRAINT:"; M -c "alter table shop.t validate constraint t_k_check"
echo "-- ANALYZE:"; M -c "analyze shop.t"
echo "-- REINDEX INDEX CONCURRENTLY:"; M -c "reindex index concurrently shop.t_f_idx"
echo "-- a CHECK re-checked by a query, as the owner:"; M -c "select count(*) from shop.t where not shop.f(k)"
echo "-- count(*) of every table and partitioned table of the schema, as the owner:"; M -c "select c.relname, c.relkind from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = 'shop' and c.relkind in ('r', 'p')" -c "select count(*) from shop.t"
echo "== L30 a backup role, named restore point alone"
$S -c "create role atomos_backup login" -c "grant connect on database postgres to atomos_backup"
B() { $P -U atomos_backup -d postgres "$@" 2>&1; }
echo "-- before the grant:"; B -c "select pg_create_restore_point('atomos-before')"
$S -c "grant execute on function pg_create_restore_point(text) to atomos_backup"
echo "-- after the grant:"; B -c "select pg_create_restore_point('atomos-after') is not null"
echo "-- pg_switch_wal, pg_backup_start, an application's database, pg_read_all_data's view:"
B -c "select pg_switch_wal()"; B -c "select pg_backup_start('x')"; $P -U atomos_backup -d shop -c "select 1" 2>&1; B -c "select count(*) from pg_stat_activity where query <> '<insufficient privilege>' and usename <> 'atomos_backup'"
echo "== L30 the metrics exporter (pg_monitor) and a user's query text"
$S -c "create role cnpg_metrics_exporter login in role pg_monitor" -c "grant connect on database shop to cnpg_metrics_exporter"
$P -U shop_runtime -d shop -c "select 'ada@example.org' as mail, pg_sleep(3)" >/dev/null 2>&1 &
sleep 1
$P -U cnpg_metrics_exporter -d postgres -c "select usename, query from pg_stat_activity where usename = 'shop_runtime'" 2>&1
wait
$S -c "drop database shop"
for r in shop_runtime shop_migrator shop_owner atomos_backup cnpg_metrics_exporter; do $S -c "drop role $r" 2>&1; done
```

### `lab15.sh` (L31, L32)

```bash
#!/bin/bash
# L31: search_path for an application's logins: unqualified names of an
# extension in public; shadowing of pg_catalog. L32: CREATE SCHEMA IF NOT
# EXISTS by the owner; L22 and L23 again with the database the superuser's.
set -u
P="timeout 60 /usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "create database shop" -c "revoke connect, temporary on database shop from public"
$S -c "create role shop_owner nologin" -c "create role shop_migrator login" -c "create role shop_runtime login" \
   -c "grant shop_owner to shop_migrator with inherit false, set true" -c "grant connect on database shop to shop_migrator, shop_runtime"
$S -d shop -c "create schema shop authorization shop_owner" -c "create extension btree_gist"
echo "database owner:"; $S -c "select pg_get_userbyid(datdba) from pg_database where datname = 'shop'"
echo "== L22 again: the migrator with no default (the failure the rule prevents):"; $P -U shop_migrator -d shop -c "create table shop.a (k int)" 2>&1
$P -U shop_migrator -d shop -c "alter role shop_migrator in database shop set role = 'shop_owner'" 2>&1
echo "-- with its own default: current_user, and the owner of a table it makes:"; $P -U shop_migrator -d shop -c "select current_user, session_user" -c "create table shop.b (k int)" 2>&1
$S -d shop -c "select tableowner from pg_tables where schemaname = 'shop' and tablename = 'b'"
M() { $P -U shop_migrator -d shop "$@" 2>&1; }
echo "== L32 CREATE SCHEMA IF NOT EXISTS of its existing schema, as the owner:"; M -c "create schema if not exists shop"
echo "== L23 again: default privileges, then a table with a bigserial key:"
M -c "grant usage on schema shop to shop_runtime" -c "alter default privileges in schema shop grant select, insert, update, delete on tables to shop_runtime" -c "alter default privileges in schema shop grant usage, select on sequences to shop_runtime" -c "create table shop.orders (id bigserial primary key, item text not null)"
R() { $P -U shop_runtime -d shop "$@" 2>&1; }
R -c "insert into shop.orders (item) values ('x') returning id" -c "select count(*) from shop.orders"
echo "-- runtime: truncate, drop, alter, create:"; R -c "truncate shop.orders"; R -c "drop table shop.orders"; R -c "alter table shop.orders add column y int"; R -c "create table shop.z (k int)"
echo "-- owner: plpython3u, pg_trgm (not installed), citext (trusted, not installed):"; M -c "create extension if not exists plpython3u"; M -c "create extension pg_trgm"; M -c "create extension citext"
echo "== L31 search_path"
M -c "grant usage on schema public to shop_runtime" >/dev/null
M -c "create function shop.lower(text) returns text language sql immutable return 'shadowed'" -c "grant execute on function shop.lower(text) to shop_runtime"
echo "-- 'shop, pg_catalog': lower('A'), an index with gist_int4_ops unqualified, a key WITHOUT OVERLAPS:"
M -c "set search_path = shop, pg_catalog" -c "select lower('A')"
M -c "set search_path = shop, pg_catalog" -c "create table shop.r1 (k int, during tstzrange)" -c "create index r1_k_idx on shop.r1 using gist (k gist_int4_ops)"
M -c "set search_path = shop, pg_catalog" -c "create table shop.r2 (k int, during tstzrange, constraint r2_pkey primary key (k, during without overlaps))"; echo "exit $?"
echo "-- 'shop, public' (pg_catalog implicitly first): the same:"
M -c "set search_path = shop, public" -c "select lower('A')"
M -c "set search_path = shop, public" -c "create table shop.r3 (k int, during tstzrange)" -c "create index r3_k_idx on shop.r3 using gist (k gist_int4_ops)"; echo "exit $?"
M -c "set search_path = shop, public" -c "create table shop.r4 (k int, during tstzrange, constraint r4_excl exclude using gist (k with =, during with &&))"; echo "exit $?"
echo "-- 'shop, public': an unqualified table made in shop, and nothing in public:"; M -c "set search_path = shop, public" -c "create table s5 (k int)" -c "select schemaname from pg_tables where tablename = 's5'"; M -c "create table public.s6 (k int)"
$S -c "drop database shop"
for r in shop_runtime shop_migrator shop_owner; do $S -c "drop role $r" 2>&1; done
```

### `lab16.sh` (L33, L34)

```bash
#!/bin/bash
# L33: append-only on a partitioned record table -- which triggers reach a
# partition, what the runtime and the owner can do. L34: a first start with
# no partition; DETACH ... CONCURRENTLY against an open reader, under
# lock_timeout and statement_timeout; an interrupted detach and FINALIZE.
set -u
P="timeout 60 /usr/lib/postgresql/19/bin/psql -X -q -h /srv/work/dbstd/run -p 54319 -At"
S="$P -U postgres"
$S -c "create database ident" -c "revoke connect, temporary on database ident from public"
$S -c "create role identity_owner nologin" -c "create role identity_migrator login" -c "create role identity_runtime login" \
   -c "grant identity_owner to identity_migrator with inherit false, set true" -c "grant connect on database ident to identity_migrator, identity_runtime" \
   -c "alter role identity_migrator in database ident set role = 'identity_owner'"
$S -d ident -c "create schema identity authorization identity_owner"
M() { $P -U identity_migrator -d ident "$@" 2>&1; }
R() { $P -U identity_runtime -d ident "$@" 2>&1; }
M -c "create table identity.led (created timestamptz not null, p bigint not null, constraint led_pkey primary key (p, created)) partition by range (created)" \
  -c "create function identity.refuse() returns trigger language plpgsql set search_path = pg_catalog, pg_temp as \$\$begin raise exception 'append-only' using errcode = 'insufficient_privilege'; end\$\$" \
  -c "create trigger led_refuse_change before update or delete on identity.led for each row execute function identity.refuse()" \
  -c "create trigger led_refuse_truncate before truncate on identity.led for each statement execute function identity.refuse()" \
  -c "grant usage on schema identity to identity_runtime" -c "grant select, insert on identity.led to identity_runtime" >/dev/null
echo "== L34 the parent alone, no partition: a write"; R -c "insert into identity.led values (now(), 1)"
echo "== premade from the clock (this month and three ahead), as the owner:"
M -c "do \$\$declare m date; begin for i in 0..3 loop m := (date_trunc('month', now()) + make_interval(months => i))::date; execute format('create table identity.%I partition of identity.led for values from (%L) to (%L)', 'led_' || to_char(m, 'YYYY_MM'), m, (m + interval '1 month')::date); end loop; end\$\$" \
  -c "select string_agg(c.relname, ',' order by c.relname) from pg_inherits i join pg_class c on c.oid = i.inhrelid where i.inhparent = 'identity.led'::regclass"
R -c "insert into identity.led values (now(), 1)" -c "insert into identity.led values (now() + interval '40 days', 2)"; echo "exit $?"
L=$(M -c "select c.relname from pg_inherits i join pg_class c on c.oid = i.inhrelid where i.inhparent = 'identity.led'::regclass order by 1 limit 1")
echo "-- triggers on partition $L (name, level by tgtype bit 0, internal clone):"; $S -d ident -c "select tgname, (tgtype & 1) = 1 as row_level, tgparentid <> 0 as cloned from pg_trigger where tgrelid = 'identity.$L'::regclass order by 1"
echo "== L33 the runtime: UPDATE, DELETE, TRUNCATE of the parent and of a partition"
R -c "update identity.led set p = 9"; R -c "delete from identity.led"; R -c "truncate identity.led"; R -c "truncate identity.$L"; R -c "delete from identity.$L"
echo "== L33 the owner: DELETE through the parent, TRUNCATE of the parent, TRUNCATE of a partition (no trigger of its own):"
M -c "delete from identity.led"; M -c "truncate identity.led"; M -c "begin" -c "truncate identity.$L" -c "select count(*) from identity.led" -c "rollback"
M -c "create trigger ${L}_refuse_truncate before truncate on identity.$L for each statement execute function identity.refuse()" >/dev/null
echo "-- the partition with its own BEFORE TRUNCATE trigger:"; M -c "truncate identity.$L"
echo "-- the owner disables it (a trigger guards against accident, not against the owner):"; M -c "begin" -c "alter table identity.$L disable trigger ${L}_refuse_truncate" -c "truncate identity.$L" -c "select count(*) from identity.led" -c "rollback"
B=$(M -c "select pg_get_expr(relpartbound, oid) from pg_class where relname = '$L'")
echo "== L34 DETACH ... CONCURRENTLY of $L while a reader holds a snapshot for 6 s"
( R -c "begin isolation level repeatable read" -c "select count(*) from identity.led" -c "select pg_sleep(6)" -c "commit" >/dev/null ) & sleep 1
t0=$(date +%s.%N)
M -c "set lock_timeout = '1s'" -c "set statement_timeout = '20s'" -c "alter table identity.led detach partition identity.$L concurrently"; echo "exit $?"
t1=$(date +%s.%N); echo "detach took $(python3 -c "print(round($t1 - $t0, 1))") s (lock_timeout 1 s, statement_timeout 20 s)"
wait
M -c "alter table identity.led attach partition identity.$L $B"
echo "-- the same with statement_timeout 2 s against a 6 s reader:"
( R -c "begin isolation level repeatable read" -c "select count(*) from identity.led" -c "select pg_sleep(6)" -c "commit" >/dev/null ) & sleep 1
M -c "set lock_timeout = '1s'" -c "set statement_timeout = '2s'" -c "alter table identity.led detach partition identity.$L concurrently"
wait
echo "-- pg_inherits.inhdetachpending:"; $S -d ident -c "select inhrelid::regclass, inhdetachpending from pg_inherits where inhdetachpending"
echo "-- a new DETACH ... CONCURRENTLY, of the same and of another partition:"; M -c "alter table identity.led detach partition identity.$L concurrently"
L2=$(M -c "select c.relname from pg_inherits i join pg_class c on c.oid = i.inhrelid where i.inhparent = 'identity.led'::regclass order by 1 desc limit 1")
M -c "alter table identity.led detach partition identity.$L2 concurrently"
echo "-- FINALIZE:"; M -c "alter table identity.led detach partition identity.$L finalize"; echo "exit $?"
$S -d ident -c "select count(*) from pg_inherits where inhdetachpending"
$S -c "drop database ident"
for r in identity_runtime identity_migrator identity_owner; do $S -c "drop role $r" 2>&1; done
```

### `lab17.sh` (L35)

```bash
#!/bin/bash
# L35: single-row inserts under concurrency, bigint identity against uuidv7()
# keys: pgbench, 16 clients, 4 threads, 20 s, three rounds alternating.
set -u
export PATH=/usr/lib/postgresql/19/bin:$PATH
P="psql -X -q -h /srv/work/dbstd/run -p 54319 -U postgres -At"
$P -c "create database keys"
$P -d keys -c "create table k_bigint (id bigint generated always as identity primary key, payload int not null, created timestamptz not null default now())" \
           -c "create table k_v7 (id uuid primary key default uuidv7(), payload int not null, created timestamptz not null default now())"
echo "insert into k_bigint (payload) values (1);" > /srv/work/dbstd/r3/ins_bigint.sql
echo "insert into k_v7 (payload) values (1);" > /srv/work/dbstd/r3/ins_v7.sql
for round in 1 2 3; do
  for k in bigint v7; do
    printf "round %s %s: " $round $k
    timeout 60 pgbench -h /srv/work/dbstd/run -p 54319 -U postgres -n -c 16 -j 4 -T 20 -f /srv/work/dbstd/r3/ins_$k.sql keys 2>&1 | grep -E '^tps' | sed 's/ (without initial connection time)//'
  done
done
$P -d keys -c "select 'rows', (select count(*) from k_bigint), (select count(*) from k_v7)" \
           -c "select 'key index MB', pg_relation_size('k_bigint_pkey') / 1048576, pg_relation_size('k_v7_pkey') / 1048576"
$P -c "drop database keys"
```

## The worked example

The design standard's [worked example](../database/design.md#worked-example-identity)
ran on 19.0 and on the 18.7 cluster of [Setup](#setup), each in a
database made with `PG_UNICODE_FAST`, by `ex-run.sh` below. Its SQL is
the example's own block, cut in two where the example says the migration
ends: `ex-migration.sql` is the block up to that line, with a closing
`RESET ROLE`, and `ex-partitions.sql` the rest, opened by `SET ROLE
identity_owner`; neither is repeated here. On both majors, with the same
output:

- the migration and `identity partitions` ran without error;
- before the partitions, a ledger entry was refused: `no partition of
  relation "ledger_entries" found for row`;
- every breaker was refused, each by its constraint or privilege: the
  three malformed names (`people_name_check`), the five malformed display
  names (`people_display_name_check`), a line feed in a group's display
  name, a passkey on a password credential
  (`passkeys_credential_uuid_kind_fkey`), a membership's `created`
  ("permission denied for table memberships"), the runtime's `UPDATE`,
  `DELETE` and `TRUNCATE` of the ledger and of its partition ("permission
  denied"), the owner's four by the triggers ("ledger entries are
  append-only"), and the runtime's insert without `EXECUTE` on the
  free-text function;
- what had to pass passed: the accepted display names and description,
  the membership's `expires`, a serializable change with its pending
  entry, the sequencer moving it into the ledger at position 1 with a
  32-byte chain value, and the detach and drop of the partition;
- the partition held `sealed` as `EXTERNAL` (`e`) and its class's
  parameters, and had its own `TRUNCATE` trigger beside the cloned row
  trigger.

### `ex-run.sh`

```bash
#!/bin/bash
# The design standard's worked example, on 19.0 (port 54319) and 18.7
# (port 54318): the migration, a write before the first partition, the
# partitions step, the breakers.
set -u
for port in 54319 54318; do
  major=$([ $port = 54319 ] && echo 19 || echo 18)
  P="timeout 60 /usr/lib/postgresql/$major/bin/psql -X -q -h /srv/work/dbstd/run -p $port -U postgres"
  echo "######## PostgreSQL $($P -Atc 'show server_version')"
  $P -c "create role identity_owner nologin" -c "create role identity_migrator login" -c "create role identity_runtime login" \
     -c "grant identity_owner to identity_migrator with inherit false, set true" \
     -c "create database ident template template0 encoding 'UTF8' locale_provider builtin builtin_locale 'PG_UNICODE_FAST'" \
     -c "revoke connect, temporary on database ident from public" -c "grant connect on database ident to identity_migrator, identity_runtime"
  $P -d ident -c "create extension btree_gist"
  echo "== the migration:"; $P -d ident -v ON_ERROR_STOP=1 -f /srv/work/dbstd/r3/ex-migration.sql; echo "exit $?"
  $P -d ident -f /srv/work/dbstd/r3/ex-before.sql 2>&1
  echo "== identity partitions:"; $P -d ident -v ON_ERROR_STOP=1 -f /srv/work/dbstd/r3/ex-partitions.sql; echo "exit $?"
  $P -d ident -f /srv/work/dbstd/r3/ex-breakers.sql 2>&1
  $P -c "drop database ident" -c "drop role identity_runtime" -c "drop role identity_migrator" -c "drop role identity_owner"
done
```

### `ex-before.sql`

```sql
\set ON_ERROR_STOP off
\echo == before identity partitions: a ledger entry refused, no partition (DDS-612)
SET ROLE identity_runtime;
INSERT INTO identity.ledger_entries (created, ledger_position, subject_uuid, actor_uuid, kind, action, trace, chain, sealed)
  VALUES ('2027-01-15 10:00+00', 1, uuidv7(), uuidv7(), 'person', 'created', '\x00112233445566778899aabbccddeeff', sha256('\x00'), '\x00');
RESET ROLE;
```

### `ex-breakers.sql`

```sql
\set ON_ERROR_STOP off
SET ROLE identity_runtime;
SET search_path = identity, public;
INSERT INTO identity.people (name, display_name, state) VALUES ('ada', 'Ada Lovelace', 'active');
\echo == names refused: upper case, a UUID, a trailing hyphen
INSERT INTO identity.people (name, display_name, state) VALUES ('Ada', 'x', 'active');
INSERT INTO identity.people (name, display_name, state) VALUES ('abcdef01-2345-6789-abcd-ef0123456789', 'x', 'active');
INSERT INTO identity.people (name, display_name, state) VALUES ('bob-', 'x', 'active');
\echo == noncharacter U+FDD0, U+FFFE, U+10FFFF, bidi, NFD: each refused
INSERT INTO identity.people (name, display_name, state) VALUES ('b1', U&'x\FDD0', 'active');
INSERT INTO identity.people (name, display_name, state) VALUES ('b2', U&'x\FFFE', 'active');
INSERT INTO identity.people (name, display_name, state) VALUES ('b3', U&'x\+10FFFF', 'active');
INSERT INTO identity.people (name, display_name, state) VALUES ('b4', U&'x\202E', 'active');
INSERT INTO identity.people (name, display_name, state) VALUES ('b5', U&'e\0301', 'active');
\echo == accepted: U+200F, an astral letter, a line feed in a description
INSERT INTO identity.people (name, display_name, state) VALUES ('ok1', U&'x\200F', 'active');
INSERT INTO identity.people (name, display_name, state) VALUES ('ok2', U&'\+01D400', 'active');
INSERT INTO identity.groups (name, display_name, description) VALUES ('g', 'G', E'two\nlines');
\echo == refused: a line feed in a display name
INSERT INTO identity.groups (name, display_name) VALUES ('g2', E'two\nlines');
\echo == a passkey on a password credential refused
INSERT INTO identity.credentials (person_uuid, kind) SELECT uuid, 'password' FROM identity.people WHERE name = 'ada';
INSERT INTO identity.passkeys (sign_count, credential_uuid, kind, credential_id, public_key)
  SELECT 0, uuid, 'passkey', '\x00112233445566778899aabbccddeeff', '\x00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff' FROM identity.credentials;
\echo == membership expires updatable, created not
INSERT INTO identity.memberships (group_uuid, person_uuid) SELECT g.uuid, p.uuid FROM identity.groups g, identity.people p WHERE p.name = 'ada';
UPDATE identity.memberships SET expires = now() + interval '1 day';
UPDATE identity.memberships SET created = now();
\echo == a change and its pending entry, SERIALIZABLE
BEGIN ISOLATION LEVEL SERIALIZABLE;
UPDATE identity.people SET display_name = 'Ada King', revision = revision + 1, updated = now() WHERE name = 'ada';
INSERT INTO identity.ledger_pending (created, subject_uuid, actor_uuid, kind, action, trace, sealed)
  SELECT '2027-01-15 10:00+00', uuid, uuid, 'person', 'updated', '\x00112233445566778899aabbccddeeff', '\x00' FROM identity.people WHERE name = 'ada';
COMMIT;
\echo == the sequencer, READ COMMITTED, as the runtime role (the chain here a stand-in for the one atomos-ledger computes)
BEGIN ISOLATION LEVEL READ COMMITTED;
WITH last AS (
       SELECT coalesce((SELECT ledger_position FROM identity.ledger_entries ORDER BY ledger_position DESC LIMIT 1), 0) AS p,
              coalesce((SELECT chain FROM identity.ledger_entries ORDER BY ledger_position DESC LIMIT 1), '\x'::bytea) AS c),
     ready AS (
       SELECT * FROM identity.ledger_pending
       WHERE transaction_id < pg_snapshot_xmin(pg_current_snapshot())
       ORDER BY transaction_id, uuid LIMIT 1000),
     moved AS (DELETE FROM identity.ledger_pending WHERE uuid IN (SELECT uuid FROM ready))
INSERT INTO identity.ledger_entries (created, ledger_position, subject_uuid, actor_uuid,
       idempotency_key, kind, action, trace, chain, sealed)
SELECT r.created, last.p + row_number() OVER (ORDER BY r.transaction_id, r.uuid),
       r.subject_uuid, r.actor_uuid, r.idempotency_key, r.kind, r.action, r.trace,
       sha256(last.c || r.uuid::text::bytea), r.sealed
FROM ready r CROSS JOIN last;
COMMIT;
SELECT ledger_position, kind, action, octet_length(chain) FROM identity.ledger_entries;
\echo == refused to the runtime: UPDATE, DELETE, TRUNCATE of the ledger and of its partition
UPDATE identity.ledger_entries SET action = 'read';
DELETE FROM identity.ledger_entries;
TRUNCATE identity.ledger_entries;
TRUNCATE identity.ledger_entries_2027_01;
RESET ROLE;
\echo == refused to the owner by the triggers: UPDATE, DELETE, TRUNCATE of the ledger and of its partition
SET ROLE identity_owner;
UPDATE identity.ledger_entries SET action = 'read';
DELETE FROM identity.ledger_entries;
TRUNCATE identity.ledger_entries;
TRUNCATE identity.ledger_entries_2027_01;
\echo == the partition: storage of sealed, parameters, triggers
SELECT c.relname, a.attstorage, c.reloptions FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
 WHERE c.relname = 'ledger_entries_2027_01' AND a.attname = 'sealed';
SELECT tgname, tgparentid <> 0 AS cloned FROM pg_trigger WHERE tgrelid = 'identity.ledger_entries_2027_01'::regclass ORDER BY 1;
\echo == retention: finalize what is pending, detach and drop (as identity partitions does)
SELECT count(*) AS pending_detach FROM pg_inherits WHERE inhdetachpending;
ALTER TABLE identity.ledger_entries DETACH PARTITION identity.ledger_entries_2027_01 CONCURRENTLY;
DROP TABLE identity.ledger_entries_2027_01;
RESET ROLE;
\echo == runtime without EXECUTE on the check function
REVOKE EXECUTE ON FUNCTION identity.free_text_check(text, boolean) FROM identity_runtime;
SET ROLE identity_runtime;
INSERT INTO identity.people (name, display_name, state) VALUES ('noexec', 'N', 'active');
RESET ROLE;
```
