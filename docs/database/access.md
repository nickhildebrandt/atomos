# The atomos Database Access Standard

One normative standard for how applications reach the PostgreSQL atomos
runs.
Its first sections bind **every application's database**, a user's
included: the segregation of applications, their three roles, how they
authenticate, and how a user's application gets its database from the
project's configuration without anyone writing SQL. The rest binds how
atomos's own Rust services reach their databases: who they are to the
database, how they connect, how they transact, how they change the schema,
what they make of an error, and how they are tested and watched. Its companion, the
[Database Design Standard](design.md), governs what the schema is; the
per-service [design review](review.md) holds each service to both. The
roadmap item is [M0.67](../planning/roadmap.md); the crate that carries it
out is `atomos-db` ([M5.29](../planning/roadmap.md)), and its first user
Identity ([M6.9](../planning/roadmap.md)).

**What is decided, and what this page adds.** The owner decided the frame
(Q-362, 2026-12-12) and amended it (2026-12-18): PostgreSQL is a
CloudNativePG cluster per service or consistency group in k3s, on the
evidence of the per-service restore research
([design standard, The cluster layout](design.md#the-cluster-layout));
a database and a least-privilege role per service; client certificates
from atomos CA and no passwords; Diesel; migrations embedded and
reversible; each service's pool sized from the derived `max_connections`.
The frame also named tokio-postgres with postgres-openssl, and
diesel-async, which CONTRIBUTING §14 rules out of the engine tree ("No
async, no tokio"); which client `atomos-db` is built on is the owner's
first question in [Open points](#open-points), and no rule here depends on
the answer. Roadmap M5.29 adds a checked layer for `jsonb` and the
ledger's table append-only, and binds migrations to M16. The owner's
corrections of 2026-12-17 (voice, Q-581) widened it: one application, one
ORM, one database, for atomos's services and users' applications alike; no
central maintenance service; atomos's databases segregated from users',
with no role spanning applications, no do-everything user and the
superuser used by nobody at run time; owner, migrator and runtime roles
for every application; a user's database made by self-service from the
project's configuration, its access handed to the application alone and
rotated automatically; and every database backed up and restored through
atomos's one backup facility. Decided since, and written in here:

- the reviewed list of extensions, named per database, never installed by
  a user (M5.85; the owner, 2026-12-18);
- a database cluster and its databases written as entries of the project,
  a workload referring to its database by name (M5.87, M5.91; the owner's
  rule of 2026-12-18 that what holds state is written, only wiring
  derived);
- migrations marked expand or contract and run by the update's planner
  (M5.29; the owner, 2026-12-20), and a major upgrade in place (Q-605);
- atomos's own connection pooler, one per node, through which every
  connection goes, atomos's own services' included, so that no application
  holds a database credential (Q-606; the pooler's questions answered
  2026-12-20; decision 0158 and roadmap M5.135 to M5.149, in flight);
- a database for a system atomos does not manage, reached by a client
  certificate by default, by SCRAM inside TLS only acknowledged, and
  unencrypted never (the owner, 2026-12-18, confirmed 2026-12-21 ~02:25;
  M5.106); and a person's short-lived access to a database (the owner,
  2026-12-18 and 2026-12-21 ~02:20; M5.106, M5.108).

This page researches each point at its sources, decides what the frame
leaves open, and writes it as rules; the questions it leaves to the owner
are in [Open points](#open-points).

**Status.** Written 2026-12-17 (Q-581), before `atomos-db` exists,
revised the same day after an independent review and the owner's
corrections, again that night after a second independent review, and on
2026-12-21 to the decisions of 2026-12-18 to 2026-12-21 listed above
([decision 0230, The revision of 2026-12-21](../decisions/0230-the-database-standards.md#the-revision-of-2026-12-21)).
Its conventions -- rule
levels, identifiers (`DAS-`), roles, sources, checks, the precedence, the
measurement 0165 cited as **L0**--**L35**, **[source check]** -- are the
design standard's ([How to read](design.md#how-to-read-this-standard),
[Precedence](design.md#precedence)), with two sources added to rank 1 for
this page alone: the documentation of the crates it names, for what
they do, and the pooler's design (research `atomos-pooler.md`, decision
0158), for what the pooler does. Versions read on 2026-12-17: diesel 2.4.1,
diesel_migrations 2.4.0, CloudNativePG 1.31.0, PgBouncer 1.26.2 (for what
the pooler replaces).

## Contents

- [The shape](#the-shape)
- [Every application's database](#every-applications-database)
- [Roles and privileges](#roles-and-privileges)
- [Connection security](#connection-security)
- [A user's application gets its database](#a-users-application-gets-its-database)
- [Outside systems and people](#outside-systems-and-people)
- [The pooler, connections and pools](#the-pooler-connections-and-pools)
- [Sessions and timeouts](#sessions-and-timeouts)
- [Transactions, isolation and retries](#transactions-isolation-and-retries)
- [Statements](#statements)
- [The checked layer for jsonb](#the-checked-layer-for-jsonb)
- [Errors](#errors)
- [Migrations](#migrations)
- [Replicas, failover, leadership and notifications](#replicas-failover-leadership-and-notifications)
- [Tests](#tests)
- [Observability](#observability)
- [Upgrades, backups and restores](#upgrades-backups-and-restores)
- [The checks](#the-checks)
- [Conflicts between the sources, and how the precedence resolves each](#conflicts-between-the-sources-and-how-the-precedence-resolves-each)
- [Sources](#sources)
- [Open points](#open-points)

## The shape

```text
 a pod in k3s: a service of atomos's     the node's pooler        the application's own
 own, or a user's workload               (atomos-pooler, class S, CloudNativePG cluster
 +----------------------------+          one on every node)       +------------------------+
 | the application (runtime), |  socket  +------------------+    | <app>-database-rw:     |
 | no credential, no key   ---+--------->| pools keyed by   |TLS | the primary; -ro: the  |
 | 127.0.0.1:5432 in the pod: |  in the  | (role, database) |1.3 | replicas               |
 | a socket the pooler owns   |  pod's   | holds the keys of+--->| its database, owned by |
 +----------------------------+  netns   | its node's pods' |cert| the superuser role;    |
 the update's sql.apply step or a        | roles alone      |    | its schema, by         |
 user's migration Job (migrator) ------->|                  |    | <app>_owner; roles     |
 CronJob: maintain (runtime) ----------->| public listener, |    | owner, migrator,       |
 CronJob: partitions (migrator) -------->| only if declared |    | runtime                |
                                         +--------^---------+    | pg_hba: the poolers'   |
 an outside system, or a person:                  |              | certificates, then     |
 TLS 1.3 and a client certificate; SCRAM-SHA-256- |              | reject                 |
 PLUS inside TLS only acknowledged; never plain --+              +------------------------+
```

Every connection to an application's database, of any application, goes
through atomos's pooler (Q-606, decision 0158): the application speaks
PostgreSQL's protocol to a socket in its own pod, which the pooler of its
node owns, and the pooler opens TLS 1.3 to the cluster with the role's
certificate. So no application holds a database credential, a planned
switchover holds a query rather than ending it, and the database servers
see the poolers alone. Every service of atomos's own reaches its own
database alone, through `atomos-db` alone: one crate holds the client, its
small pool to the pod's socket, the transaction runner, the retries, the
error mapping, the migrations the update's planner runs, the maintenance
library each service runs itself, and the checked layer, so that each is
written once (CONTRIBUTING §5a).

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-001 | MUST | A service reaches PostgreSQL through `atomos-db` alone; no service opens a connection, builds a pool or runs a migration by itself. | Q-362; M5.29; CONTRIBUTING §5a | review |
| DAS-002 | MUST | A service reaches its own database alone; no query names another service's database or schema, and no service reads another's tables -- what another service owns it asks through that service's API. | Q-362 (a database per service); API-002; GitLab "Multiple databases" (no cross-database joins or transactions) | catalogue, review |
| DAS-003 | MUST | An application's database is named by its stable endpoint, Kubernetes Services of atomos's own named for the application -- `<application>-database-rw`, selecting the primary of the cluster that currently holds its database (`cnpg.io/cluster`, `cnpg.io/instanceRole: primary`), and `<application>-database-ro`, selecting its replicas -- which a restore into a new cluster points at the new one ([DAS-1303](#upgrades-backups-and-restores)); never by a cluster's own Services, which the restore renames, or by an instance's name. The pooler alone resolves it: it follows the cluster the endpoint selects, finds that cluster's primary itself by probing its instances -- not in recovery, the cluster's system identifier, the highest timeline seen -- rather than waiting for the `-rw` Service to be relabelled, and verifies every server's certificate against the stable name ([DAS-202](#connection-security)). | CloudNativePG "Service management" ("avoiding connecting directly to a specific PostgreSQL instance"), "Labels and annotations" (`cnpg.io/instanceRole`); research `per-service-restore.md` §6.3.3 (a restore "switches the service's endpoint"); research `atomos-pooler.md` §2.3 (step 6: detect the new primary directly, the `-rw` Service lags by a relabel) | review, system |
| DAS-004 | MUST | Every connection to an application's database goes through atomos's pooler, and nothing reaches a database server around it: an application -- a service of atomos's own, a user's workload, a migration, a maintenance job -- connects to the socket in its pod, `127.0.0.1:5432`, and to nothing else; an outside system and a person to the pooler's public listener ([Outside systems and people](#outside-systems-and-people)). The servers admit the poolers alone -- a NetworkPolicy the poolers' addresses, `pg_hba` the poolers' certificates ([DAS-201](#connection-security)) -- and an application's direct connection is refused and tested as refused ([DAS-1104](#tests)). The exceptions are the cluster's own: replication between its instances, the WAL archive and the backup, and CloudNativePG's instance manager ([DAS-010](#every-applications-database)). | The owner, Q-606 and the pooler's Q3 and Q7 (2026-12-20: "everything must always go through the pooler"); decision 0158; research `atomos-pooler.md` §2.4 (condition 1: all ingress through the poolers), §3; roadmap M5.149 | system |

## Every application's database

The [design standard](design.md#every-applications-database) fixes one
application, one ORM, one database. What follows from it for access binds
every application's database on a PostgreSQL atomos runs, a user's included,
and holds atomos's own databases apart from users': each in a cluster of
its own service or consistency group
([DDS-006](design.md#every-applications-database)), so that the roles
below, which CloudNativePG and the backup need in every cluster, reach
only that cluster's own applications.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-010 | MUST | No role spans applications: every role of a cluster belongs to exactly one application's database, no role of one application is a member of another's, and no login exists that reaches the databases of several applications -- no administrator's role, no do-everything user, no shared reporting login. The exceptions are the cluster's own, one each, and nothing else: CloudNativePG's superuser `postgres` ([DAS-011](#every-applications-database)); its `streaming_replica`, for replication alone; its `cnpg_metrics_exporter`, a member of `pg_monitor`, which CloudNativePG grants `CONNECT` on every database it makes and whose queries read statistics only ([DAS-1200](#observability)); and atomos's `atomos_backup`, which holds `CONNECT` on the `postgres` database and `EXECUTE` on `pg_create_restore_point` alone, for the cut of a consistency group (L30: everything else refused, an application's database included). In a cluster of one application, or of one consistency group ([DDS-006](design.md#every-applications-database)), these reach that application or group alone. The node's pooler is no role of a cluster: it logs in as each application's own login roles, with their certificates, and holds those of the pods of its node alone ([DAS-205](#connection-security)). | Owner, Q-581 (2026-12-17); Q-362 (least privilege); PG §21 (roles, membership), §9.28.3 (`pg_create_restore_point` "restricted to superusers by default, but other users can be granted EXECUTE"); CloudNativePG "Declarative database management" (1.31: `CONNECT` granted "to the `cnpg_metrics_exporter` role, so that monitoring keeps working"), "Monitoring" ("a member of `pg_monitor`"); research `per-service-restore.md` §4.4 ("The backup's database role gets `EXECUTE` on `pg_create_restore_point` alone"); L30 | catalogue, system |
| DAS-011 | MUST | The cluster's superuser is used by nobody at run time: no person, no application and no service of atomos logs in as it, and `enableSuperuserAccess` stays off, so that no secret for it exists. Its one use is CloudNativePG's own instance manager, inside each instance's pod over the local socket, applying what the manifests declare -- databases, roles, permissions, extensions -- and the backup facility's physical backup and recovery through CloudNativePG; none of these evaluates an application's code ([DAS-014](#every-applications-database)). | Owner, Q-581 (2026-12-17); CloudNativePG "Security" (`enableSuperuserAccess` false by default; turning it off sets "the password of the `postgres` user to `NULL`") | system |
| DAS-012 | MUST | An application reaches its own database alone: `pg_hba` admits each of its login roles to its own database alone, from the poolers alone ([DAS-004](#the-shape)), `CONNECT` on a database is held by that database's application's login roles and CloudNativePG's metrics exporter alone ([DAS-010](#every-applications-database)), and nothing reaches another application's data but through that application's interface. | Owner, Q-581 (2026-12-17); PG §20.1 (`pg_hba.conf` lines by database and user); CloudNativePG "Declarative database management" (`spec.permissions`, 1.31; "Do not revoke `CONNECT` from `cnpg_metrics_exporter` on the application database, otherwise the default metrics stop"); L23 (another application's database refused: "User does not have CONNECT privilege") | catalogue, system |
| DAS-013 | MUST | Every application's database, a user's included, is backed up and restored through atomos's one backup facility, automatically and on the schedule its continuity objectives need (Q-442); no person runs a backup or restore tool against it, and it can be restored on its own as the design standard's [DDS-005](design.md#every-applications-database) says. | Owner, voice 2026-12-17; Q-442; M10.5 | system |
| DAS-014 | MUST | No step of atomos runs an application's code with rights the application does not have: a statement that evaluates what an application made -- a `CHECK`'s or an index's expression, a view, a trigger, a function, an operator, a policy -- runs as that application's owner, through its migrator ([DAS-101](#roles-and-privileges)), or as its runtime, never as the superuser, another application's role or one of the cluster's own (DAS-010). So every step of atomos inside an application's database -- the preparation ([DAS-1403](#a-users-application-gets-its-database)), the steps after a major upgrade ([DAS-1300](#upgrades-backups-and-restores)), a restore's checks ([DAS-1301](#upgrades-backups-and-restores)) -- runs as the owner, even where PostgreSQL would run the code as the table's owner on its own: a superuser's `VALIDATE CONSTRAINT` and a superuser's read of a view ran the application's function as the superuser, while `ANALYZE`, `REINDEX` and `REFRESH MATERIALIZED VIEW` ran it as the owner (L29), and no step relies on which commands PostgreSQL confines. CloudNativePG's own reconciliation, which runs as the superuser, makes and drops databases, roles, permissions and extensions in `public`, and evaluates no application's code while `public` admits no `CREATE` ([DAS-104](#roles-and-privileges)). | Independent review (privilege escalation by a superuser's maintenance); PG §5.10.6 (the secure schema usage pattern), `ALTER TABLE` (`VALIDATE CONSTRAINT`), CVE-2022-1552 ("Autovacuum, REINDEX, CREATE INDEX, REFRESH MATERIALIZED VIEW, CLUSTER, and pg_amcheck made incomplete efforts to operate safely when a privileged user is maintaining another user's objects"); L29 | test, system |

## Roles and privileges

Every application has three roles in its database, the minimum that
separates who owns the schema, who changes it and who uses it -- least
privilege, and the separation of duties between changing a schema and
using it:

| Role | Logs in | Holds | Used by |
| --- | --- | --- | --- |
| `<application>_owner` | Never | The application's schema and every object in it | Nobody directly; the migrator acts as it |
| `<application>_migrator` | By certificate, which the pooler holds and presents for it ([DAS-205](#connection-security)) | Membership of the owner, without inheritance, with `SET` | The preparation and the migrations ([DAS-901](#migrations)); for a service of atomos's own, also its partitions ([DDS-603](design.md#data-that-ends-retention-partitions-compaction)) and its steps after a major upgrade ([DAS-1300](#upgrades-backups-and-restores)) |
| `<application>_runtime` | Likewise; also for an outside system or a person, whom the pooler admits for it ([DAS-1500](#outside-systems-and-people)) | The rows' privileges: for atomos's services by each table's class, for a user's application by default privileges ([DAS-103](#roles-and-privileges)) | The running application, and for a service of atomos's own its maintenance of rows ([DDS-603](design.md#data-that-ends-retention-partitions-compaction)) |

The database itself belongs to neither: it is owned by the cluster's
superuser role, which nobody uses ([DAS-011](#every-applications-database)).
A database's owner holds `CREATE` on it, and with it the power to make
schemas and to install any extension PostgreSQL marks trusted (L24:
`citext` installed by an application's owner role that owned its
database, refused when it did not); an application needs neither, since
atomos makes its schema and installs its extensions.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-100 | MUST | Every application has exactly the three roles of the table, named for the application, of which two log in, by certificate alone ([DAS-201](#connection-security)) -- no role of any application has a password, not even one an outside system reaches by password, whose password the pooler checks ([DAS-206](#connection-security)) -- and one schema named for it and owned by `<application>_owner`; its database is owned by the cluster's superuser role, and no role of the application holds `CREATE` on it. No application role is a superuser or has `CREATEDB`, `CREATEROLE`, `REPLICATION` or `BYPASSRLS`, and none is a member of a predefined role (`pg_read_all_data`, `pg_write_all_data`, `pg_execute_server_program`, `pg_read_server_files`, `pg_write_server_files`, `pg_signal_backend`). | Owner, Q-581 (2026-12-17); Q-362; PG §5.8 (only the owner may alter or drop: "inherent in being the object's owner"), §21.5 (predefined roles; server-file roles "could be used to gain superuser-level access"), `CREATE EXTENSION` (a trusted extension "can be installed by any user who has CREATE privilege on the current database"); L24 | catalogue, system |
| DAS-101 | MUST | `<application>_migrator` is a member of the owner `WITH INHERIT FALSE, SET TRUE`, and every session of it acts as the owner from its start: the role's own default in its database, `ALTER ROLE <application>_migrator IN DATABASE <database> SET role = '<application>_owner'`, which a role may set for itself, set once when the database is prepared ([DAS-1403](#a-users-application-gets-its-database)). So an ORM that knows nothing of roles makes every object the owner's, and a session that somehow lacks the default fails at its first `CREATE` rather than making an object the migrator owns (L22). | PG `GRANT` (`INHERIT` and `SET` options, 16), `ALTER ROLE` ("Ordinary roles can only set defaults for themselves"); L22, L25; builder | catalogue, test |
| DAS-102 | MUST | A service of atomos's own: `<service>_runtime` holds `USAGE` on the service's schema and, per table, at most the privileges of its class: entity and ephemeral `SELECT, INSERT, UPDATE, DELETE`; relation `SELECT, INSERT, DELETE`, and `UPDATE` on the columns the data dictionary names as the fact's attributes (a membership's `expires`); record `SELECT, INSERT`; reference `SELECT`; a column it must never write is excluded by column privileges, and a table whose rows are never updated gets no `UPDATE`. It holds `EXECUTE` on the schema's functions its `CHECK`s call, no `TRUNCATE`, `REFERENCES` or `TRIGGER`, and owns nothing. | Q-362 (least privilege); PG §5.8; DDS-101 | catalogue |
| DAS-103 | MUST | A service of atomos's own writes each grant in the migration that creates the object, in the same transaction, and uses no `ALTER DEFAULT PRIVILEGES`, so that every privilege is read where its table is made. A user's application, whose ORM grants nothing, gets its runtime's privileges from default privileges the owner sets once when the database is prepared: `SELECT, INSERT, UPDATE, DELETE` on the tables and `USAGE, SELECT` on the sequences the owner makes in its schema, `EXECUTE` on its functions, and nothing else -- no `TRUNCATE`, no `REFERENCES`, no `TRIGGER`, no object of its own (L23). | PG §5.8 ("issue the REVOKE in the same transaction that creates the object"), `ALTER DEFAULT PRIVILEGES`; CONTRIBUTING §6a; L23; builder | lint, catalogue |
| DAS-104 | MUST | Nothing is granted to `PUBLIC` but what PostgreSQL 15 leaves it on the `public` schema: on every database `CONNECT` and `TEMPORARY` are revoked from `PUBLIC` (CloudNativePG's `Database` resource, `spec.permissions`), and every function's `EXECUTE` an application makes is revoked from it. `TEMPORARY` is granted to a user's application's login roles, whose maker may use temporary tables -- the pooler keeps a session that holds one on its server connection, and a planned switchover waits for it ([DAS-1000](#replicas-failover-leadership-and-notifications)) -- and to no service of atomos's own ([DAS-305](#the-pooler-connections-and-pools)). The `public` schema stays, for the extensions CloudNativePG installs there, with PostgreSQL 15's default: `USAGE` for `PUBLIC`, so that an extension's functions are reachable (L24: refused without it), and `CREATE` for nobody; no object of an application is in it ([DDS-206](design.md#names)). That no role may create in `public` is also what keeps an extension's installation and update, which CloudNativePG runs as the superuser, from reaching an application's objects ([DAS-014](#every-applications-database)). | PG §5.8 (`PUBLIC` holds `CONNECT`, `TEMPORARY` and `EXECUTE` by default), §5.10.6 (the secure schema usage pattern; "In PostgreSQL 15 and later, the default configuration supports this usage pattern"); CloudNativePG "Declarative database management" (`spec.permissions`, 1.31), "PostgreSQL configuration" (managed extensions created "on each database"); L24; independent review (`CREATE EXTENSION` fails without `public`) | catalogue |
| DAS-105 | MUST | Every login role's `search_path` is `<application>, public`, set as the role's own default in its database when the database is prepared (L25: a role may set its own defaults, though not another's): an ORM's unqualified names are made in its schema, an extension's unqualified functions and operator classes in `public` are found (L31: `gist_int4_ops` not found with `<application>, pg_catalog`), and `pg_catalog`, which PostgreSQL searches first when the path does not name it, cannot be shadowed (L31: with `pg_catalog` named last, the owner's `lower()` replaced the built-in one), while `public` admits nobody's objects ([DAS-104](#roles-and-privileges)). Every function a service of atomos's own creates sets its own `search_path` (`SET search_path = <schema>, pg_temp`), and a `SECURITY DEFINER` function is used only where no privilege can do the same, argued in the data dictionary. | PG §5.10.5 (`pg_catalog`: "If it is not named explicitly in the path then it is implicitly searched before searching the path's schemas"), §5.10.6, `ALTER ROLE` ("Ordinary roles can only set defaults for themselves"), `CREATE FUNCTION` "Writing SECURITY DEFINER Functions Safely" (`pg_temp` last; revoke `EXECUTE` from `PUBLIC`); L25, L31 | catalogue, review |
| DAS-106 | MUST | Each login role has a `CONNECTION LIMIT` of its database's share of the cluster ([DAS-301](#the-pooler-connections-and-pools)): where the database is alone in its cluster, the cluster's connections less those atomos reserves; where the cluster holds several, the database's written `connection_limit` ([DAS-1401](#a-users-application-gets-its-database)). Every poolers' server connection for the role counts against it, so that a leaking application exhausts its own share and never another's; a role cannot raise its own (L26), so the limit holds. | PG `CREATE ROLE` (`CONNECTION LIMIT`), `ALTER ROLE` (attributes need `CREATEROLE`); research `platform-services.md` §4.3, §5.1 (`connection_limit`); M5.91; L26; builder | catalogue, system |
| DAS-107 | MUST | The roles, the databases, their schemas, permissions and extensions are declared to CloudNativePG by the manifests atomos derives from the project (its `DatabaseRole` and `Database` resources), never made by hand or by an application at run time; a role or a database a manifest no longer names is removed, a database only after the backup facility holds its last state. The application database and owner CloudNativePG's `initdb` bootstrap makes, with a password, are the first application's: its owner made that application's `NOLOGIN` `<application>_owner`, its password secret removed, and the database given to the superuser role by its `Database` resource **[source check]** (whether that resource changes the owner of a database the bootstrap made), so that no other role and no password exists. | CloudNativePG "Declarative role management" (`DatabaseRole`, 1.31), "Declarative database management" (`Database`: "The owner role must already exist"), "Bootstrap" (a password generated "for both the superuser and the application user"); Q-396 (no manifest written by hand); Q-498 | system, review |
| DAS-108 | MUST | A database holds only the extensions of the reviewed list, each named for its database in the project (`databases.extensions`, [DAS-1401](#a-users-application-gets-its-database)) and created by CloudNativePG in `public` (the `Database` resource's `spec.extensions`); no user and no application installs one. The list is data under review: PostgreSQL's own trusted modules `pg_trgm`, `citext`, `hstore`, `unaccent` and `btree_gist` -- the last where a key `WITHOUT OVERLAPS` or an exclusion constraint needs it -- and `pg_stat_statements` ([DAS-1200](#observability)), which CloudNativePG creates in every database that accepts connections once its parameters are set, and whose view shows each statement's counts across the cluster, one application's or one consistency group's ([DDS-006](design.md#every-applications-database)); PostGIS and pgvector join it each after a review of its maintainers and its record of vulnerabilities, from a CloudNativePG image pinned by its digest. An extension of a third party is code in the server, and runs only in the cluster of the application that names it. A name off the list is refused by `validate`; a migration's `CREATE EXTENSION IF NOT EXISTS` of one installed passes as a no-op, and of one not installed is refused (L24). No extension reaches outside its database or runs code a session names at run time -- `dblink`, `postgres_fdw`, an untrusted language -- which would also make the database opaque to the pooler's classifier (decision 0158). | The owner, 2026-12-18 (M5.85); CloudNativePG "Declarative database management" (`spec.extensions`, `spec.schemas`), "PostgreSQL configuration" (managed extensions created "in all databases that accept a connection in the cluster"); L26 (another database's counts visible); PG `CREATE TABLE` (`btree_gist` "the expected way" for `WITHOUT OVERLAPS`), `CREATE EXTENSION`; pg_partman 5.5's CVE-2026-61821 (an extension is code in the server); research `atomos-pooler.md` §2.1 (an opaque database); L24 | catalogue, review |

## Connection security

Two legs carry a connection, and each is held to what it can be. The
application's leg is the socket in its own pod: it never leaves the pod's
network namespace, and every connection on it is that pod's, which the
pooler knows from the socket it was accepted on, so that it carries no
credential and needs no TLS ([DAS-207](#connection-security)). The
pooler's leg crosses the network to the cluster, and the rules below hold
it.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-200 | MUST | Every connection from a pooler to a cluster is TLS 1.3 alone, both ends: the server's `ssl_min_protocol_version` and `ssl_max_protocol_version` `TLSv1.3` (CloudNativePG's defaults), its `ssl_groups` the policy's group between atomos's machines, `SecP384r1MLKEM1024` (decision 0066 as amended on 2026-12-28), and the pooler's TLS made by `atomos-cryptography` from its `policy::TLS_OWN`, so that no OpenSSL type reaches the pooler (CONTRIBUTING §4, "The one cryptography crate"). | decision 0066; Q-429; M4.23; CloudNativePG "PostgreSQL configuration" (TLS 1.3 minimum and maximum by default); PG §19.3.4 (`ssl_groups`, 18); research `atomos-pooler.md` §6 | system, test |
| DAS-201 | MUST | Every login role authenticates by its client certificate alone, presented by a pooler: the cluster's client CA is atomos CA's (CloudNativePG's user-provided `clientCASecret`, with the `replicationTLSSecret` CloudNativePG then requires, since atomos CA's key never leaves the CA); `pg_hba` holds, after CloudNativePG's fixed rules, one `hostssl <database> <role> <the poolers' addresses> cert clientname=DN map=atomos` line per login role, and then `host all all all reject`, so that CloudNativePG's closing `host all all all scram-sha-256` never matches. The map (`pg_ident`) admits a role only for the whole distinguished name atomos CA's database profile issues for it -- the common name the role, the organisational unit naming the profile and the project -- so that no other certificate of atomos CA whose common name happens to be a role's logs in. No role has a password. | Q-362 ("client certificates from atomos CA, no passwords"); Q-606, decision 0158 (the poolers alone); PG §20.12 ("cert authentication is effectively trust authentication with clientcert=verify-full"), §20.1 ("There is no fall-through"; `clientname=DN` "best used in conjunction with a username map"), §20.2 (user name maps); CloudNativePG "Certificates" (user-provided client CA; "If not defined, ClientCASecret must provide also `ca.key`"), "PostgreSQL configuration" (the order of the `pg_hba` rules, `pg_ident`) | system |
| DAS-202 | MUST | The pooler verifies the server: its trust store for a cluster is the project's CA alone -- never the system's default paths -- and the server's name is verified against its certificate, which atomos CA issues for the application's stable endpoint ([DAS-003](#the-shape)) beside the cluster's own service names, so that the name survives a restore into a new cluster ([DAS-1303](#upgrades-backups-and-restores)) and `verify-full` holds through it. | PG §32.19.1 (`verify-full` "recommended in most security-sensitive environments"), §32.1.2 (`sslrootcert=system`: "trivial for anyone to obtain a certificate trusted by the system"); CloudNativePG "Certificates" (instances verify "against the CA only, disregarding the DNS name" -- inside the cluster alone) | test, system |
| DAS-203 | MUST NOT | No connection crosses the network without TLS: the only clear text is the application's leg inside its own pod ([DAS-207](#connection-security)); the pooler never falls back to clear text and never offers a server or a client the choice (`sslmode=prefer`'s silent fallback). | PG §32.19.1 (`prefer`: "I don't care about encryption, but I wish to pay the overhead of encryption if the server supports it"); research `atomos-pooler.md` §3 | test, system |
| DAS-204 | MUST | The pooler negotiates TLS directly (`sslnegotiation=direct`, PostgreSQL 17 and later), with ALPN `postgresql`, saving a round trip and the plaintext request before TLS. | PG §32.1.2 (`sslnegotiation`), §54.2.10 (ALPN "postgresql"); research `atomos-pooler.md` §3 | test |
| DAS-205 | MUST | The client certificates and keys of an application's login roles are held by the pooler of each node that runs one of the application's pods -- for those pods' roles alone, born on the node by its issuer (M5.93) -- and by nothing else: no application's container, no Secret mounted into a pod, no environment. The pooler presents the runtime's for the application's pods, the migrator's for the migration's step alone ([DAS-901](#migrations)), and both for the preparation's step, since each role sets its own defaults ([DAS-1403](#a-users-application-gets-its-database)), and reads them afresh for every new server connection, so that a renewal at two thirds of the lifetime restarts nothing ([DAS-1405](#a-users-application-gets-its-database)); a key never leaves the pooler's node and is never logged. Of the per-node proxies, the PostgreSQL pooler's process alone holds database keys. | The owner, Q-606, the pooler's Q2b and Q7 (2026-12-20: one shared core, a process per protocol family; apps never hold database credentials); decision 0158; research `atomos-pooler.md` §3 (identity), §7; M5.93; CONTRIBUTING §12f | system, review |
| DAS-206 | MUST NOT | No role authenticates to PostgreSQL by password, and no password of any role exists in a cluster. An outside system that can present no certificate authenticates to the pooler's public listener by SCRAM-SHA-256-PLUS inside TLS 1.3, against a verifier the pooler holds, as a deviation the project acknowledges ([DAS-1502](#outside-systems-and-people)); the pooler then connects as the role by its certificate. Never `md5` (deprecated in 18, warned of in 19), never `trust`, and never a password over a connection without TLS, for which no acknowledgement exists. | The owner, 2026-12-18 and 2026-12-21 ~02:25 (M5.106: "unencrypted never and with no acknowledgement path"); PG §20.5 ("Support for MD5-encrypted passwords is deprecated"), PG 19 release notes (a warning after MD5 authentication); PG wiki "Don't use trust authentication over TCP/IP"; research `atomos-pooler.md` §3, §4 | system |
| DAS-207 | MUST | The application's leg is a TCP socket on `127.0.0.1:5432` inside the pod's own network namespace, made by the node's pod setup when the pod starts and handed to the pooler by descriptor passing (`SCM_RIGHTS`); every connection accepted on it is that pod's, so the pooler knows the pod's application and its database from the socket alone, and admits on it the roles the pod acts as ([DAS-205](#connection-security)) -- the one the startup message names, any other refused. It carries no credential and no TLS (`PGSSLMODE=disable`), since it never leaves the pod. | The owner, Q-606 (placement, 2026-12-20); decision 0158; research `atomos-pooler.md` §3 ("How pods reach it"; Istio ambient mode's ztunnel as the prior art); roadmap M5.140 | system, test |

## A user's application gets its database

A user builds infrastructure from the project's blocks or with the
assistant and hosts what they like on top, containerised applications
among it (Q-396); they never manage a database by hand. What holds state is
written, and only wiring is derived (the owner, 2026-12-18): a database
cluster and its databases are entries of the project, and a workload that
needs one refers to it by name. atomos makes them from the project's
configuration and hands the access to the application alone, through the
pooler. The same derivation makes the databases of atomos's own services,
so that there is one way to get a database (CONTRIBUTING §5a).

What came before this form, and what carries over, is in
[decision 0230](../decisions/0230-the-database-standards.md#the-owners-corrections).

**The configuration.** Under decision 0100's classes, as research
`platform-services.md` §4.3 and §5.1 lay it out:

```yaml
database_clusters:
  - name: shop-db
    postgresql: 18
    machines: [srv1, srv2]     # an instance on each; either may be the primary
    memory: 2GiB
    size: 20GiB
    databases:
      - name: shop
        extensions: [pg_trgm]  # from DAS-108's list

workloads:
  - name: shop
    image: registry.example.org/shop@sha256:...
    database: shop
    migrations: { command: [bin/rails, db:migrate] }  # or: { at_start: true }
```

| What | Class | Absent | Written |
| --- | --- | --- | --- |
| `database_clusters` | List | No cluster | One CloudNativePG cluster each, holding one service's databases or one consistency group's ([DDS-006](design.md#every-applications-database)); a cluster restores as one |
| `name`, `postgresql`, `machines`, `memory`, `size` | Identity; choices | Refused, each with its recommended line | The cluster's name, its major version (raised only by a planned major upgrade, [DAS-1300](#upgrades-backups-and-restores)), its instances, and the memory and room from which its settings and `max_connections` are derived ([DAS-301](#the-pooler-connections-and-pools)) |
| `databases.name` | Identity | Refused: a cluster holds at least one | The database's name, unique in the project; the roles' and the schema's names follow from the name of the workload that refers to it |
| `databases.extensions` | Nothing | None | Each from [DAS-108](#roles-and-privileges)'s list; another is refused, naming the list |
| `databases.connection_limit` | Choice where the cluster holds several databases; a consequence elsewhere | Refused where it applies | The database's share of the cluster's connections, its login roles' `CONNECTION LIMIT` ([DAS-106](#roles-and-privileges)) |
| `databases.reachable_from`, `databases.password_authentication` | Opening; standard | Reached by the workload that refers to it alone; a client certificate | A database for an outside system ([Outside systems and people](#outside-systems-and-people)) |
| `workloads.database` | Reference | The workload has no database | The database it uses, by name: its three roles, its socket in every pod, its binding |
| `workloads.migrations` | Fact: how the application writes its schema, which atomos cannot know | Refused, with both forms to copy; a module states it for what it ships | `{command: [...]}`: a command of the image, run as the migrator in a step of the update before the new version rolls out ([DAS-901](#migrations)). `{at_start: true}`: the application migrates itself when it starts and cannot be stopped from it, so its pods act as the migrator, every version change is exclusive with a snapshot first, and the warning `database-migrates-at-start` is weighed by the risk analysis |

Derived and printed among the decisions, never written: the roles' and
the schema's names; the stable endpoint; the sockets in the workload's
pods and the certificates the poolers hold for them; TLS 1.3 and the
server's name verified; atomos CA as the trust anchor; the certificates'
lifetime and their renewal; the session defaults; the `pg_hba` lines; the
backup and its restore points, from the workload's continuity objectives
(Q-442).

**What the application sees.** Every driver speaks PostgreSQL's protocol,
and every driver can reach a server on `127.0.0.1:5432` without TLS and
without a password, so one form serves all of them, and no driver needs to
read a certificate, a key or a password file -- pgjdbc, Postgrex and
Prisma, whose certificate options differ, included (research
`platform-services.md` §2.3, §10.4). The variables are libpq's, read also by
most drivers not built on it; a driver that reads only a URL gets
`DATABASE_URL` where the workload maps it. lib/pq refuses to connect when a
`PG*` variable it does not know is set, `PGCHANNELBINDING` among them, so
atomos sets none beyond those of [DAS-1402](#a-users-application-gets-its-database).
A migration tool that makes its own schema with `CREATE SCHEMA IF NOT
EXISTS` is refused at its first migration, since PostgreSQL checks `CREATE`
on the database before it looks whether the schema exists (L32); such a
tool is run with its schema creation off -- Flyway's `createSchemas`, and
what Prisma Migrate does **[source check]** -- and the workload's page
names each. No ORM was run for these standards: the claims of
[M5.84](../planning/roadmap.md) run the first migration of each tool named
here (Rails, Django, Prisma, Flyway, Alembic) through the pooler on a
booted cluster.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-1400 | MUST | A database is made only by its entry of `database_clusters`: its database, its schema, its permissions and the extensions it names, and the three roles of the workload that refers to it, made by the manifests atomos derives ([DAS-107](#roles-and-privileges)), nothing written by hand. A reference creates nothing: a workload that names no written database is refused, removing a workload deletes no data, and removing an entry is a destructive act the plan names, done only after the backup facility holds its last state. | Owner, Q-581 (2026-12-17) and 2026-12-18 (what holds state is written); Q-396; M5.87, M5.91; research `platform-services.md` §3.1, §4.3; DDS-002 | test, system |
| DAS-1401 | MUST | The configuration is decision 0100's, as the table above says: the cluster's name, `postgresql`, `machines`, `memory` and `size` written, each refused where absent with its recommended line; a database's `extensions` from the list; `connection_limit` written where a cluster holds several databases and refused elsewhere; a workload's `database` a reference and its `migrations` a fact, `{command: [...]}` or `{at_start: true}`, exactly one; the pool size of an application never asked, since its share follows from the cluster ([DAS-106](#roles-and-privileges)). Databases of different trust classes in one cluster are refused ([DDS-006](design.md#every-applications-database)). Everything else is derived and printed, and written is refused. | Decision 0100; the rulebook "Acknowledging a deviation", "one type per field"; Q-338; research `platform-services.md` §4.3, §5.1 (`connections` removed); M5.91 | test |
| DAS-1402 | MUST | The access is handed to the application alone, and holds no secret: in each of the workload's pods a socket on `127.0.0.1:5432` for its runtime ([DAS-207](#connection-security)), and the Service Binding entries under `/bindings/database/` -- `type: postgresql`, `provider: atomos`, `host`, `port`, `database`, `username`, `uri` -- with libpq's `PGHOST=127.0.0.1`, `PGPORT=5432`, `PGDATABASE`, `PGUSER` and `PGSSLMODE=disable`, and `DATABASE_URL` (`postgresql://<role>@127.0.0.1:5432/<database>?sslmode=disable`) where the workload maps it; never `PGCHANNELBINDING` or another variable lib/pq does not know. No certificate, key or password is in an application's container ([DAS-205](#connection-security)). A service of the host reaches the pooler of its own machine the same way. | Owner, Q-581 (2026-12-17); the pooler's Q7 (2026-12-20: apps never hold database credentials); PG §32.1.2 (connection parameters), §32.15 (environment variables); the Kubernetes Service Binding specification (well-known entries); research `platform-services.md` §5.1 (lib/pq's refusal of unknown `PG*` variables), §6.3; M5.89 | system, test |
| DAS-1403 | MUST | Before an application's first migration, and again before each, a preparation step of `atomos-db` -- the same for a service of atomos's own and a user's workload, run by the update's planner as a step of its own before the migration ([DAS-901](#migrations)), from atomos's own image -- connects through the pooler as each login role and sets that role's own defaults in its database: the migrator's `role` (DAS-101), every login's `search_path` (DAS-105), and a user's application's logins' `idle_in_transaction_session_timeout` of 60 s; then, as the owner, it grants `USAGE` on the schema to the runtime and sets the default privileges of DAS-103. It is idempotent and writes nothing else ([DDS-003](design.md#every-applications-database)). The 60 s are a default the application may lift for itself, in a session and for good (L26: `ALTER ROLE` of its own role accepted, in its database and in all), so a courtesy and no protection: what bounds a user's application is its own cluster ([DDS-006](design.md#every-applications-database)), its `CONNECTION LIMIT`, which it cannot raise (L26), and the alarms of DAS-1406. | PG `ALTER ROLE` (a role's own defaults), `ALTER DEFAULT PRIVILEGES`; L22, L23, L25, L26; research `atomos-migrations.md` §2.3 (rule 6); builder | test, system |
| DAS-1404 | MUST NOT | A user's application is never given more than its three roles hold: no superuser and no role attribute; no other database and no other schema, and no `CREATE` on its database, so no schema and no extension of its own making (L24, L32); no untrusted language, no server file or program, no `ALTER SYSTEM` and no server setting a superuser sets (L23); no replication. Within its schema it may do what an owner does -- tables, indexes, views, sequences, types, functions in SQL and PL/pgSQL, triggers, row security -- and for its own roles set what PostgreSQL lets any role set, in a session or as the role's default: its timeouts, its `work_mem` and `hash_mem_multiplier`, and its own password, which no `pg_hba` line ever asks for ([DAS-201](#connection-security)) (L26). What it sees of its cluster is the catalogue's: every database's and role's name, every role's memberships and per-database settings (`pg_auth_members`, `pg_db_role_setting`), other databases' statistics (`pg_stat_database`, and `pg_stat_statements`' calls and rows), and of other sessions their database, role, application name, state and whether they hold a transaction, but not their query (L23, L26) -- under DDS-006 the application's own, or its consistency group's; so no such name or setting carries personal data ([DDS-905](design.md#personal-and-secret-data)). With `migrations: {at_start: true}` the application runs as its owner, and the separation of the migrator from the runtime is given up for it, which the warning `database-migrates-at-start` says. | Owner, Q-581 (2026-12-17); PG §5.8, §21.5, `CREATE EXTENSION`, `CREATE LANGUAGE`, `ALTER ROLE` ("Ordinary roles can only change their own password", and set their own defaults); L23, L24, L25, L26, L32 | system, test |
| DAS-1405 | MUST | The access is rotated automatically, and a rotation restarts nothing. A role's certificate is issued by atomos CA with its database profile's lifetime and renewed by the node's issuer at two thirds of it; old and new are valid together until the old expires; the pooler reads the newest for every new server connection, and PostgreSQL checks a certificate only when a connection opens, so that connections already open run on and new ones use the new certificate. The application holds nothing that expires. | Q-362; PG §20.12 (certificate authentication at connection); research `atomos-pooler.md` §3 (renewal per connection); research `platform-services.md` §6.4; M5.93; M5.140 | system, test |
| DAS-1406 | MUST | Each application's use of its cluster is watched as its own: its database's size, its connections against its limit, its longest open transaction, its temporary files and its WAL, each a metric of the dashboards with an alarm, so that a noisy neighbour is named rather than felt; and the pooler's own figures for it ([DAS-1203](#observability)). | PG §27.2 (`pg_stat_database`, `pg_stat_activity`), §9.28.7 (`pg_database_size`); DDS-704; builder | system |

## Outside systems and people

A database may serve what atomos does not manage: a system outside the
project -- a reporting tool, a partner's service, an application of the
customer's own hosted elsewhere -- and a person who must look into it. Both
come through the same pooler as every application ([DAS-004](#the-shape)),
on its public listener, which a node opens only where the project declares
outside access or a person's access is valid; both act as the database's runtime role, never as a role
of their own, so that no role spans applications ([DAS-010](#every-applications-database))
and no second set of privileges exists to drift. What differs is who
proves what. The owner decided the form (2026-12-18; confirmed
2026-12-21 ~02:20 and ~02:25): a client certificate by default,
SCRAM inside TLS only acknowledged, unencrypted never.

**A person's access, step by step.**

```text
 person (the CLI, or a client the       Management Server                 the node's pooler,
 customer builds on the API)            (decision 0096's rights)          public listener
   |  1. key pair made on the person's        |                                 |
   |     own device; the key stays there      |                                 |
   |  2. POST /databases/{d}/accesses ------->|  3. checks the right (full),    |
   |     signed (API-1104): the CSR,          |     the person named, the       |
   |     the reason, the lifetime asked       |     reason; records the act     |
   |<----------- 4. a certificate of ---------|     in the ledger               |
   |     atomos CA's person-database          |                                 |
   |     profile, for this database's         |                                 |
   |     runtime, valid a few hours           |                                 |
   |  5. psql, TLS 1.3 with the certificate ---------------------------------->| 6. maps it to the
   |                                          |                                 |    runtime; records
   |                                          |                                 |    each session with
   |                                          |                                 |    the person's name
   |  7. DELETE .../accesses/{a}, or expiry ->| 8. revoked: the pooler refuses  |
   |                                          |    it and ends its sessions --->|
```

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-1500 | MUST | An outside system or a person reaches a database through the pooler's public listener alone, and only a database whose entry says so: `databases.reachable_from` names the networks an outside system reaches it from, a database no workload refers to; a person's access needs no such line, since it is issued per person. The listener negotiates TLS 1.3 directly, routes by the server name (SNI) to the database, and maps every identity it admits to the database's runtime role, connecting upstream by that role's certificate ([DAS-201](#connection-security)); it records the client's identity in `application_name` ([DAS-404](#sessions-and-timeouts)) and in its log. A node opens the listener only where the project declares outside access, and for people only while a person's access is valid, reachable then from where the management API is reached alone. | The owner, 2026-12-18 (M5.106; Q-336: public services are ordinary); research `platform-services.md` §4.3 (`reachable_from`), §5.1; research `atomos-pooler.md` §3, §4, §5; M5.143 | system, test |
| DAS-1501 | MUST | An outside system authenticates by a client certificate by default: its certificate, issued by the system's own CA or by atomos CA, is registered for the database through the management API (`POST /databases/{d}/clients`, signed, the right `full`), held as runtime data and recorded in the ledger; the listener verifies it against the registration and the chain, and admits it for that database's runtime alone. | The owner, 2026-12-18 and 2026-12-21 ~02:25 ("certificates by default"); research `platform-services.md` §5.1, §5.15 (the method); Q-487 (runtime data); decision 0096; M5.106, M5.108 | system, test |
| DAS-1502 | MUST | An outside system that can present no certificate may authenticate by SCRAM-SHA-256-PLUS inside the listener's TLS 1.3, only where the database's entry says `password_authentication: scram-sha-256` and the project acknowledges the warning `database-password`, which the risk analysis weighs; the pooler holds the verifier alone, never the password, and a downgrade -- a client that offers no channel binding while the listener offers it -- is refused. The written line is refused for a database a workload refers to, whose applications hold no credential ([DAS-205](#connection-security)). The password is made by atomos, 256 random bits, handed once through the management API, and rotated as a pair of verifiers valid together for 30 days, so that the system's change of password never meets a refusal. | The owner, 2026-12-18 and 2026-12-21 ~02:25 ("SCRAM-in-TLS only with an acknowledgement"); RFC 5802, RFC 7677 (SCRAM-SHA-256), RFC 5929 (`tls-server-end-point`, the binding PostgreSQL uses); PG §54.3 (SASL authentication, SCRAM-SHA-256-PLUS); research `atomos-pooler.md` §4 (a downgrade refused, as the Neon proxy does); AWS Secrets Manager "Rotation strategies" (alternating credentials); research `platform-services.md` §4.3 | system, test |
| DAS-1503 | MUST NOT | No connection reaches a database unencrypted, from anywhere: the public listener speaks TLS 1.3 alone, refuses PostgreSQL's plaintext startup and a request for TLS it does not negotiate, and never accepts a password outside TLS; no line of the project and no acknowledgement can open it. | The owner, 2026-12-18 and 2026-12-21 ~02:25 ("plaintext never", "with no acknowledgement path", M5.106); decision 0066 | system, test |
| DAS-1504 | MUST | A person's access is a certificate of atomos CA's person-database profile, issued through the management API (`POST /databases/{d}/accesses`, signed, API-1104) to a named person who holds the right `full` over the database's workloads (decision 0096), with the reason they give; its key is made on the person's own device and never leaves it; it is valid a few hours -- four by default, at most eight -- and admits that person to that database's runtime role alone, never as the owner or the migrator, and never to another database. It can be withdrawn before it expires (`DELETE`), whereupon the pooler refuses it and ends its sessions. Issuing, every session -- its start, its end, its client address -- and the withdrawal are recorded with the person's identity in the ledger. | The owner, 2026-12-18 ("a person's certificate valid a few hours with the runtime role's rights, issued to a named, authorised person, every use recorded") and 2026-12-21 ~02:20 (the flow); research `platform-services.md` §5.1, §5.15; decision 0096; API-1104, API-1106; M5.106, M5.108; NIST SP 800-207 (per-session access, least privilege) | system, test |
| DAS-1505 | MUST | The public listener is hardened before authentication: a deadline for the handshake, a cap on unauthenticated connections per source, failed logins throttled per source and per identity, the key derivation of SCRAM on a bounded set of workers; per-identity limits on connections and rate; server connections shared among waiting identities by deficit round robin with a bounded wait; cancel requests routed by the instance inside 32-byte keys. | research `atomos-pooler.md` §1 (PgBouncer's pre-authentication defects), §5; M5.143; PG 18 release notes (protocol 3.2: cancel keys up to 256 bytes) | test, system |

## The pooler, connections and pools

**The decision: atomos's own pooler, one on every node, and no other.**
The first version of this page kept a pool in each service's process and no
pooler, against PgBouncer specifically: in transaction pooling, the mode
that saves connections, `SET`, `LISTEN`, SQL `PREPARE` and session-level
advisory locks "Never" work (PgBouncer's feature map), so Identity's cache
invalidation and its single writer's lock (Q-347, M6.9) would break; it
ends the identity Q-362 chose, reaching the server as its own user; and it
is another server holding every service's connections, of which 1.26.2
alone fixed ten vulnerabilities, one of them sending a partly forwarded
packet to another client's server connection (CVE-2026-145683). Those
reasons stand against PgBouncer and CloudNativePG's Pooler, neither of
which atomos uses. The owner decided on 2026-12-20 (Q-606) for a pooler of
atomos's own, in Rust, for every application, and its design answers each
reason (research `atomos-pooler.md`, decision 0158):

1. **Nothing breaks silently.** There is one mode, automatic: a session is
   lent a server connection a transaction at a time while it holds only
   state the pooler can make again -- settings, its role, prepared
   statements -- and is pinned to its connection while it holds state the
   pooler cannot carry -- session advisory locks, `LISTEN`, temporary
   objects, `WITH HOLD` cursors. Which state a session holds the pooler
   knows exactly, from its own lexer and from the catalogue
   ([DAS-307](#the-pooler-connections-and-pools)).
2. **The identity is kept.** Pools are keyed by (role, database), and
   every server connection logs in by its role's own certificate; the
   pooler never multiplexes roles by `SET ROLE`, which any client could
   `RESET`.
3. **Its parser is its own, total and fuzzed.** A server connection goes
   back to its pool only at a message boundary, idle; anything else is
   destroyed.
4. **A planned switchover holds queries rather than ending them,** and
   carries every session's settings, prepared statements, `LISTEN`s and
   advisory locks to the new primary
   ([DAS-1000](#replicas-failover-leadership-and-notifications)).

**Why per node.** The coordinator decided the placement under the owner's
delegation (2026-12-20): a pooler per node shares its node's fate, whose
pods are drained before it stops; it adds no network hop (a hop measured at
about 50 µs, a forwarder on the same host at about 25 µs); and it holds the
roles of its node's pods alone. A central pooler per cluster is a failure
domain of its own -- when its node restarts, 35 to 60 % of 17 common client
stacks show a failed request -- and under clusters per service it pools
little more; a sidecar per pod multiplies the server connections by the
pods. atomos's own services go through it too (the owner, Q3), at about
25 µs a query, so that their switchovers are invisible and their keys leave
their processes.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-300 | MUST | Each service process keeps one small pool of client connections to its pod's socket as its runtime role -- at most its own concurrency -- plus one connection outside the pool for each long-lived session it needs: a listener ([DAS-1010](#replicas-failover-leadership-and-notifications)) and a leader's lock ([DAS-1020](#replicas-failover-leadership-and-notifications)). The server connections are the node's pooler's, shared among the node's pods of the role. No other pooler -- no PgBouncer, no CloudNativePG Pooler -- stands anywhere. | The owner, Q-606 and the pooler's Q3 (2026-12-20); decision 0158; PgBouncer "Features" (the feature map for pooling modes); research `atomos-pooler.md` §1, §2.1, §3 | review, system |
| DAS-301 | MUST | Connections are derived, never written. The active connections that may run at once on one machine are at most twice its cores, over every primary it may hold -- after a failover, any cluster's. Each cluster's `max_connections` is derived from its written `memory` and its machines' cores; a database's share of it is DAS-106's, and the poolers' server connections for a database's roles, over all nodes, stay within that share, together with the outside-pool connections of its applications, its migrator's one and its maintenance run's one; CloudNativePG's own connections and 10 % are kept aside. | Q-362 ("a pool sized from the derived `max_connections`"); PG wiki "Number Of Database Connections" (`((core_count * 2) + effective_spindle_count)`, from 2014, its spindles meaningless on solid-state storage); PG §19.3.1 ("PostgreSQL sizes certain resources based directly on the value of max_connections"); Azure "Limits" (pool sizes from 2 to 5 times the vCores); research `platform-services.md` §4.3; builder (the derivation, measured by M0.44) | test, system |
| DAS-302 | MUST | The build counts, for every machine, every CloudNativePG instance it holds, with its fixed cost (measured: about 190 MB of resident memory an instance, research `per-service-restore.md` §6.3.2) beside its `shared_buffers` and its connections, and the pooler of every node, and refuses a project whose sum exceeds what its hardware allows, naming each cluster's share. | CONTRIBUTING §6a; Q-505 (hardware requirements); research `per-service-restore.md` §6.3.2; builder | test |
| DAS-303 | MUST | Waiting for a connection is bounded: a client that finds no server connection free waits at most its route's fraction of the request's time bound, in `atomos-db`'s pool and in the pooler's queue alike, and is then answered `503` with `Retry-After` (API-903); every wait and every timeout is counted. A planned switchover's hold is such a wait: a request whose route's bound is shorter than the measured hold is answered `503` and counts as failed, and the plan names every such route before the operation. | API-903, API-904; the owner, the pooler's Q5 (2026-12-20: such a `503` counts as failed); research `atomos-pooler.md` §2.6; Google Cloud SQL "Managing connections" ("Make sure your application handles broken or unsuccessful connections gracefully") | test |
| DAS-304 | MUST | A connection is checked before it is lent and retired after a bounded lifetime: `atomos-db` lends a client connection only open and with no transaction open; the pooler returns a server connection to its pool only at a message boundary with the server idle (`ReadyForQuery` `I`), destroys any other, and retires one after at most an hour, so that server connections follow a renewed certificate and spread over a restarted server. | Research `atomos-pooler.md` §1 (lessons adopted: a connection returns "only at a message boundary with ReadyForQuery"); Google Cloud SQL "Managing connections" ("Limiting a connection's lifetime"); PG §54.7 (`ReadyForQuery`'s transaction status) | test |
| DAS-305 | MUST NOT | A service of atomos's own leaves no session state on a client connection of its pool: no `SET` outside a transaction (`SET LOCAL` inside one), no temporary table, no session advisory lock, no `LISTEN`, no `WITH HOLD` cursor; what needs a session holds it on a connection outside the pool, which the pooler pins. So atomos's databases are transparent to the pooler by construction, and its sessions are lent server connections a transaction at a time. A user's application may hold any of these: the pooler carries what it can and pins the rest ([DAS-307](#the-pooler-connections-and-pools)). | Research `atomos-pooler.md` §2.1 ("atomos's own databases are transparent by construction"), §2.2; PG `SET` (`SET LOCAL` "only until the end of the current transaction") | review, test |
| DAS-306 | MUST | Every server connection detects a peer that vanished without closing -- a failed node, a cut network -- within seconds: TCP keepalives on (idle 10 s) and `TCP_USER_TIMEOUT` 10 s, set by the pooler, so that a failover is noticed before a statement's timeout. | PG §32.1.2 (`keepalives`, `tcp_user_timeout`); research `atomos-pooler.md` §7 (`TCP_USER_TIMEOUT` in `atomos-syscall`); CloudNativePG "Failover" | test, system |
| DAS-307 | MUST | Which session state the pooler must carry or pin it knows exactly: its lexer classifies every statement a client sends -- function calls, statement kinds, `SET` targets -- and it reads each database's catalogue, again after every change of the schema, for any function, trigger, default, policy or rule that takes an advisory lock, sets a setting, listens, makes a temporary object or runs dynamic SQL, which makes the database opaque. A service of atomos's own keeps its database transparent ([DAS-305](#the-pooler-connections-and-pools)); a user's database found opaque is named by `validate` and the plan with the function that makes it so, a session that calls such a function is pinned, and its outcome on an unplanned failover is the defined error ([DAS-1000](#replicas-failover-leadership-and-notifications)). | Research `atomos-pooler.md` §2.1 (a lexer-level classifier; catalogue analysis), §2.6; decision 0158; roadmap M5.138 | test, system |

## Sessions and timeouts

Every wait has a deadline (decision 0051). PostgreSQL's timeouts default
to none; the manual advises against setting them for the whole server
("it would affect all sessions"), so they are set per connection, by its
purpose.

| Connection | `statement_timeout` | `lock_timeout` | `idle_in_transaction_session_timeout` | `transaction_timeout` (17) |
| --- | --- | --- | --- | --- |
| runtime (the pool) | 5 s, or less where the route's bound is less | 1 s | 10 s | 15 s |
| migration | 5 s; a `CONCURRENTLY` build and a `VALIDATE CONSTRAINT` their migration's declared bound | 1 s, retried | 10 s | none; the run's deadline |
| maintenance (runtime role) | 5 s, each batch well below | 1 s, retried | 10 s | 30 s |
| partitions (owner): a detach | 60 s | 30 s, above every `transaction_timeout` of the runtime | 10 s | none; the run's deadline |
| partitions (owner): anything else | 5 s | 1 s, retried | 10 s | 30 s |
| listener, leader | none | 1 s | 10 s | none |
| sequencer | 5 s | 1 s | 10 s | 15 s |

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-400 | MUST | Every connection carries the timeouts of its purpose from the table, as startup parameters `atomos-db` sets when it connects, which the pooler makes again on every server connection it lends the session; none is set in the server's configuration, and a statement that needs longer sets `SET LOCAL` inside its transaction, argued in the data dictionary. | PG §19.11.1 ("Setting statement_timeout in postgresql.conf is not recommended because it would affect all sessions"; likewise `lock_timeout`, `transaction_timeout`); research `atomos-pooler.md` §2.2 (settings replayed); decision 0051; GitLab "Database review" (a transaction's queries "fit comfortably in 15 seconds"); Crunchy Data, "Control Runaway Postgres Queries With Statement Timeout" (2020) | test |
| DAS-401 | MUST | `lock_timeout` is below `statement_timeout`, so that a wait for a lock fails as one, and every statement that waits on a lock waits at most that. | PG §19.11.1 ("rather pointless to set lock_timeout to the same or larger value"); L14 (a queued `ACCESS EXCLUSIVE` holds every later reader) | test |
| DAS-402 | MUST | A request's deadline bounds its database work from the client's side too: when the deadline passes, `atomos-db` sends a cancel request for the running statement -- which the pooler routes, by its own key, to the server connection the session is on -- and discards the client connection, rather than waiting for the server's timeout. | PG §54.2.8 (canceling requests in progress: "The cancellation signal might or might not have any effect"); research `atomos-pooler.md` §2.2 (the pooler's own cancel keys), §5; decision 0051; API-904 | test |
| DAS-403 | MUST NOT | `idle_session_timeout` is not set for any login role: the pooler keeps idle server connections on purpose, and the manual warns against it with poolers. | PG §19.11.1 ("Be wary of enforcing this timeout on connections made through connection-pooling software") | system |
| DAS-404 | MUST | Every session names itself on the server: the pooler sets `application_name` on each server connection it lends to `<workload>/<pod>`, followed by the purpose the client names (`identity/identity-7c9f2/runtime`) -- for an outside system the name of its registration, for a person their name -- so that every server-side view and log line says whose it is. | PG §19.8.4 (`application_name`); research `atomos-pooler.md` §4 (`application_name` carries `<workload>/<pod>`); builder | test |

## Transactions, isolation and retries

**The decision: a write is `SERIALIZABLE`, and retried.** PostgreSQL's
manual says it plainly: if Serializable "is used for all writes and for
all reads which need a consistent view of the data, no other effort is
required to ensure consistency", and with "a framework which automatically
retries transactions" it is no burden; Read Committed makes business rules
"very difficult" to enforce. PostgreSQL's serializable snapshot isolation
costs "less than 7%" against snapshot isolation in its authors'
measurement (Ports and Grittner 2012), and L13 shows the anomaly it
prevents. `atomos-db` is that framework: a service writes through one
runner that begins `SERIALIZABLE`, runs the service's closure, commits,
and retries the whole closure on a serialization failure.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-500 | MUST | Every transaction that writes is `SERIALIZABLE`, run by `atomos-db`'s runner, which retries the whole closure -- every statement and the logic that chose them -- on SQLSTATE 40001 and 40P01, at most five attempts within the request's deadline, each after a pause growing from 10 ms with full jitter. Two kinds of transaction are `READ COMMITTED` instead, each named in the data dictionary: a queue's consumer that takes its work with `FOR UPDATE SKIP LOCKED` (DAS-503), and a log's sequencer ([DDS-806](design.md#history-audit-and-time)), one at a time under the leader's lock, whose reads are of ended transactions only. | PG §13.2.3, §13.4.1 ("no other effort is required"), §13.5 ("It is important to retry the complete transaction, including all logic that decides which SQL to issue"; 40P01 "advisable"); Ports and Grittner 2012 ("a safe retry rule"); L13; API-905 (full jitter) | test |
| DAS-501 | MUST | A read of one statement runs in its own implicit transaction; a read of several statements that must agree runs `REPEATABLE READ READ ONLY`; a long read for a report runs `SERIALIZABLE READ ONLY DEFERRABLE`, which waits for a safe snapshot and is never cancelled for serialization. | PG §13.2.2, §13.2.3 ("Declare transactions as READ ONLY when possible"; "SERIALIZABLE READ ONLY DEFERRABLE ... will block until it can establish"), §13.4.1 | review, test |
| DAS-502 | MUST | A transaction does nothing but database work: no network call, no call to another service, no wait for a person between its `BEGIN` and its `COMMIT`; it is as short as its rule allows. | PG §13.2.3 ("Don't put more into a single transaction than needed for integrity purposes"), §13.3.4 ("a bad idea for applications to hold transactions open for long periods of time"); Google Cloud SQL "Best practices" ("Keep transactions small and short") | review |
| DAS-503 | MUST | Explicit row locks are used only where the design calls for them -- a queue's consumer taking work with `FOR UPDATE SKIP LOCKED`, under DAS-500's exception -- never to serialise writers a `SERIALIZABLE` transaction already orders. | PG §13.2.3 ("Eliminate explicit locks, SELECT FOR UPDATE, and SELECT FOR SHARE where no longer needed"), `SELECT` (SKIP LOCKED "can be used to avoid lock contention with multiple consumers accessing a queue-like table") | review |
| DAS-504 | MUST | Locks on several objects are taken in one order, the same in every transaction of the service: tables in the order of the data dictionary, rows by key. | PG §13.3.4 ("acquire locks on multiple objects in a consistent order") | review |
| DAS-505 | MUST | A commit whose outcome is unknown is resolved, never guessed. At a failover the pooler resolves a commit it forwarded: it records the transaction's id before the `COMMIT` goes out (`pg_current_xact_id_if_assigned()`, in the same flight), and on the new primary takes it as committed only where `pg_xact_status` says committed and the commit's timestamp is not after the last replayed transaction's, since a promoted standby may give a lost transaction's id to another (`track_commit_timestamp` on, [DAS-1000](#replicas-failover-leadership-and-notifications)); `pg_xact_status` alone is never trusted. Where the pooler cannot resolve it, or the connection to the pooler itself was lost, the client sees 08007 or a lost connection, and the runner reads what the transaction wrote: every write carries its idempotency record or ledger entry in the same transaction (API-604, API-611), and the runner looks for it before it retries. | PG Appendix A (08007 `transaction_resolution_unknown`), "System Information Functions" (`pg_xact_status`, `pg_xact_commit_timestamp`), "System Administration Functions" (`pg_last_xact_replay_timestamp`); research `atomos-pooler.md` §2.4 (the reuse of a transaction id; the resolution rule; the capture measured at 4 % with synchronous commit); decision 0158; API-604, API-611 | test |
| DAS-506 | MUST NOT | A unique or exclusion violation is not retried by the runner: it is an answer ([Errors](#errors)), unless the service's own logic, run again, chooses differently -- which the closure, retried whole, does on 40001 alone. | PG §13.5 ("more care is needed when retrying these other error codes") | test |
| DAS-507 | MUST | The predicate locks serializable isolation takes are sized and watched: `max_pred_locks_per_transaction`, `max_pred_locks_per_relation` and `max_pred_locks_per_page` are derived with the cluster's settings (M5.9) from the services' declared transactions, and the rate of 40001 per named transaction is a metric with an alarm, since a lock promoted from rows to a page or a relation turns into false conflicts. | PG §13.2.3 ("When the system is forced to combine multiple page-level predicate locks into a single relation-level predicate lock because the predicate lock table is short of memory, an increase in the rate of serialization failures may occur"), §19.12 | system |

## Statements

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-600 | MUST | Every query Diesel's builder can express is written with it, against the `schema.rs` its migrations generate, its rows read by `Selectable` structs with `check_for_backend(diesel::pg::Pg)`, so that a column's name and type are checked when the service compiles, without a database. | Q-362; Diesel 2.4 (`Selectable`: "identify potential type mismatches"; `Queryable` alone positional, "Field name has no effect") | review, test |
| DAS-601 | MUST | A query Diesel cannot express -- a `WITH` query, a call of a server function such as an advisory lock -- is raw SQL (`sql_query`) in the service's database module, its values bound as parameters, its rows read by `QueryableByName` with `check_for_backend`, and every such query has an integration test and a plan test. | Diesel 2.4 (`sql_query`: "The compiler will be unable to verify"; "never contain values that come from outside your own code"); DDS-1201 | review, plan, test |
| DAS-602 | MUST NOT | No value is ever put into SQL text: every value is a bound parameter of the extended protocol; an identifier is never taken from input. | Winand, "Parameterized Queries" ("Bind variables are the best way to prevent SQL injection"); PG §54.2.3; Karwin 2022 ch. 21 | lint, review |
| DAS-603 | MUST NOT | No query selects `*` or inserts without naming its columns, so that a column added by an expanding migration changes nothing an older release reads, and no cached plan's result type changes under it. | PgBouncer "Configuration" (`max_prepared_statements`: "cached plan must not change result type" after a migration adds a column); squawk `ban-add-column` (the shape of `SELECT *`); Karwin 2022 ch. 19 "Implicit Columns" | lint, review |
| DAS-604 | MUST | Statements are prepared by the extended protocol and cached per client connection, and the pooler prepares them again on each server connection it lends the session; a query whose generic plan the plan test shows to be worse than its custom plans sets `plan_cache_mode` locally, argued in the data dictionary. | PG `PREPARE` (five custom plans, then a generic one "if its cost is not so much higher"), §19.7.4; Diesel 2.4 (a statement cache per connection); research `atomos-pooler.md` §2.2 (prepared statements, exact); PG 19 release notes (generic and custom plan counts in `pg_stat_statements`) | plan |
| DAS-605 | MUST | Every query has a name -- the function of the service's database module that runs it -- under which it appears in the data dictionary, the plan test, the traces and the metrics. | builder | review |
| DAS-606 | MUST NOT | A request does not issue one query per item of a list (N+1): items are read with `= ANY($1)` or a join, and the request's number of queries is bounded by its route's budget ([DDS-1202](design.md#testing-a-schema)). | GitLab "Database review" ("No N+1"); Diesel 2.4 (`IN` written as `= ANY($1)` and cached) | test |
| DAS-607 | SHOULD | Many rows are written by `COPY FROM STDIN` through `atomos-db`, or a multi-row `INSERT`, in batches of at most 10 000 rows. | PG `COPY`; Diesel 2.4 (`copy_from`); GitLab "Batching best practices" | review |

## The checked layer for jsonb

Roadmap M5.29 asks for "a checked layer for `jsonb`": a document is never
an untyped bag. `atomos-db` gives one type, `Document<T>`, for every
`jsonb` column, where `T` is the Rust type of the document.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-700 | MUST | Every `jsonb` column is read and written as `atomos_db::Document<T>`: writing serialises `T` and checks it against `T`'s rules and the column's size bound before the statement is sent; reading parses into `T` with unknown members refused, and a document that does not parse is an error naming the table, the column and the row, never a default. No service's row type holds `atomos_json::Value`. | M5.29; DDS-323, DDS-324; Rulebook "The files" (a field not known is refused); CONTRIBUTING §6a | test, review |
| DAS-701 | MUST | Each `T` has a fuzz target and a property test that every value it can hold round-trips through the column unchanged. | CONTRIBUTING §7 (a fuzz target for every parser) | test |
| DAS-702 | MUST NOT | A document's content is never logged, quoted in an error or put into a metric; it may hold personal data, and its column is marked as such where it can. | API-504, API-1201; DDS-901 | review |

## Errors

PostgreSQL's error codes are the interface; its messages are for a person
and may quote values ("Applications that need to know which error
condition has occurred should usually test the error code"). Diesel 2.4
gives every error its SQLSTATE (`DatabaseErrorInformation::sqlstate`), and
its constraint's name.

| SQLSTATE | Condition | The service answers, and its problem's `code` | Note |
| --- | --- | --- | --- |
| 40001, 40P01 | serialization failure, deadlock; 40001 also the pooler's answer for a transaction a failover rolled back and it could not replay verified | retried by the runner; after the last attempt `503` `database-contended` with `Retry-After` | DAS-500, DAS-1000 |
| 23505, 23P01 | unique, exclusion violation | `409` `already-exists`, naming the member the constraint stands for (`name`) | a race the service's own check lost |
| 23503, 23001 | foreign key, restrict violation | a reference in the request to nothing: `422` `reference-not-found` naming the member; a deletion of what is still referred to: `409` `still-referred-to` naming what refers to it (API-138) | 23001 for `RESTRICT` since 18 |
| 23514, 23502 | check, not-null violation | `500` `internal-error`, logged as a defect | the service validates first (DDS-402); one that reaches the database is a bug |
| 55P03 | lock not available (`lock_timeout`) | `503` `database-busy` with `Retry-After` | DAS-401; a wait that passes |
| 57014 | query cancelled (`statement_timeout`) | `500` `internal-error`, logged as a defect with the query's name; never retried | DAS-400; a named query has its plan test and budget (DDS-1201, DDS-1202), so one that runs past its bound is a defect or an overload the pool's waits (DAS-303) answer first, and a retry would run past it again |
| 25P03, 25P04 | idle-in-transaction, transaction timeout | `500` `internal-error`, a defect | the connection is gone |
| 08007 | transaction resolution unknown: a commit in flight at a failover the pooler could not resolve | DAS-505: resolved by reading what the transaction wrote; else `503` `database-unavailable` with `Retry-After` | DAS-505 |
| 57P01 | the pooler ended a session it could not carry: a listener on an unplanned failover, a session holding a temporary object past a planned switchover's window | the listener's connection made anew and its state read afresh (DAS-1010); a pooled connection discarded and the transaction retried if it had not committed | DAS-1000 |
| 08xxx, 57P02, 57P03 | the pooler's socket unreachable, a crash, no primary for longer than the pooler holds | retried on a new connection if the commit was not sent; else DAS-505; else `503` `database-unavailable` with `Retry-After` | DAS-1000 |
| 25006 | read-only transaction (a standby, or a primary being demoted) | `503` `database-unavailable` with `Retry-After` | DAS-1000 |
| 53300 | too many connections | `503` `database-unavailable`; an alarm, since DAS-301 should make it impossible | DAS-302 |
| 42501 | insufficient privilege | `500` `internal-error`; an alarm, since it means a missing grant, an attempt on the ledger or an attack | DAS-102, DDS-101 |
| anything else | | `500` `internal-error`, logged with its SQLSTATE and the query's name | |

Each `code` is an entry of atomos's catalogue of errors (API-502), added
with `atomos-db`.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-800 | MUST | A database error is classified by its SQLSTATE and, for a violation, its constraint's name, never by its message; the table above is `atomos-db`'s, and each service maps a constraint to the member it stands for in its data dictionary. | PG Appendix A ("test the error code, rather than looking at the textual error message"; class 23 carries the constraint's name); Diesel 2.4 (`sqlstate()`, `constraint_name()`) | test |
| DAS-801 | MUST NOT | A problem the API answers never quotes the server's message, `DETAIL`, `HINT`, a constraint's or a table's name, or a value: it is the API's problem (API-500) with the member and the code the mapping gives. | API-504 ("never ... a query or a library's message"); L18 (the `DETAIL` quotes the value) | test |
| DAS-802 | MUST | Every SQLSTATE of the table has a test that provokes it against a real PostgreSQL and checks the answer. | CONTRIBUTING §7; builder | test |

## Migrations

The design standard says what each step of a schema change may do
([Changing a schema without downtime](design.md#changing-a-schema-without-downtime));
this section says how the steps are run. A service's migrations are Diesel
migrations, embedded in its binary and marked expand or contract, and the
update's planner runs them as steps of their own (`sql.apply`, M16.2) --
the expanding ones before the new version rolls out, the contracting ones
after it is finalised -- never in the service's own start: a migration in
an init container runs in the first new pod while old pods still serve, and
something that just happens inside a service is what the owner ruled out
(research `atomos-migrations.md` §2.3, rule 6).

**Before 1.0** ([decision 0082](../decisions/0082-no-compatibility-before-1-0.md)),
a service's migrations may be rewritten and its database made anew; the
steps, the roles, the lint and the tests below work from the first
migration, and the release N working beside N-1 on one schema (Q-583) is
owed from 1.0 and designed in now.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-900 | MUST | A service's migrations are Diesel migrations in its crate's `migrations/` directory, one directory each with `up.sql` and `down.sql`, its name marking it `expand` or `contract`, embedded at compile time (`embed_migrations!`); the binary runs them when the planner asks, and nothing else changes the schema. A contracting migration that precedes an expanding one it depends on is refused by `validate`. | Q-362 ("migrations embedded and reversible"); M5.29 (amended 2026-12-20); research `atomos-migrations.md` §2.3 (rules 6, 7), §4; diesel_migrations 2.4.0 (`embed_migrations!`; reproducible since 2.4.0) | lint, review |
| DAS-901 | MUST | Migrations run as `<application>_migrator` in a step of the update of their own, the only place the migrator's socket exists ([DAS-205](#connection-security)): for a service of atomos's own, `sql.apply(expand)` before the roll and `sql.apply(contract)` after finalisation, each a Kubernetes Job of the new release's image at its digest running `<service> migrate expand` or `contract`, after the preparation ([DAS-1403](#a-users-application-gets-its-database)); for a user's application, `job.run` of its declared command ([DAS-1401](#a-users-application-gets-its-database)), with a time limit and a snapshot of its cluster first. Two runs never overlap: the planner's executor holds a lease for the database and fences a run that lost it, in place of an advisory lock. | M5.29, M5.91 (the migration a Job with its own credential); M16.2; research `atomos-migrations.md` §2.3 (rules 1, 5, 6: "Its advisory lock becomes the executor's lease and fencing"), §2.7; diesel_migrations 2.4.0 (its harness takes no lock: read from its source, two runners are told apart only by the version table's primary key) | test, system |
| DAS-902 | MUST | Each migration runs in its own transaction, but for one that holds exactly one statement PostgreSQL refuses in a transaction (`CREATE INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`, `REINDEX ... CONCURRENTLY`, `DETACH PARTITION ... CONCURRENTLY`), marked `run_in_transaction = false` in its `metadata.toml`. Before such a migration the runner sets the session's timeouts itself -- `SET LOCAL` would do nothing outside a transaction and a second statement would wrap the file in one -- and, before it retries a failed index build, drops the invalid index of the same name. | diesel_migrations 2.4.0 ("By default, each migration runs inside its own transaction"; a migration with several statements "which some databases automatically wrap in a transaction block"); PG `CREATE INDEX` ("cannot run inside a transaction block"; a failed build leaves an invalid index); independent review (`SET LOCAL` before `CREATE INDEX CONCURRENTLY` fails) | lint, test |
| DAS-903 | MUST | Every migration that runs in a transaction sets its timeouts first (`SET LOCAL lock_timeout`, `SET LOCAL statement_timeout`, from the table of [Sessions and timeouts](#sessions-and-timeouts)), the others by the runner (DAS-902); a migration that fails for a lock is retried by the runner, with a growing pause, at most 30 times within ten minutes, and then the run fails loudly -- it never makes a last attempt without a timeout. | squawk `require-lock-timeout`, `require-statement-timeout`; GitLab migration style guide (`with_lock_retries`: retries with "different lock_timeout settings"; its last attempt "without lock_timeout" not taken, see conflicts); L14 | lint, test |
| DAS-904 | MUST | A migration that changes data does so in batches through `atomos-db`'s maintenance library, run by the service's own maintenance, not in the migration ([DDS-1106](design.md#changing-a-schema-without-downtime)); a migration's own statements finish within its timeouts on the table sizes the data dictionary expects at five years, shown by the migration test. | GitLab migration style guide (regular migrations "<= 3 minutes"; a batched background migration's single query below one second); builder | test |
| DAS-905 | MUST | An expanding migration runs before the release that needs it starts, and a contracting one only after the update is finalised and in a later release than the code that stopped using what it removes, so that from 1.0 release N and N-1 run on one schema together; the planner carries the order, a contracting release requiring the one before it as its barrier. A major upgrade of the cluster is an exclusive step of its own, and no `sql.apply` for its databases runs beside it ([DAS-1300](#upgrades-backups-and-restores)). | GitLab "Avoiding downtime in migrations"; Q-506 (barriers); Q-583 (N and N-1 from 1.0); Q-605; research `atomos-migrations.md` §2.3 (rule 3), §3.3 (the in-place upgrade `collective { exclusive }`); M16.1, M16.2 | review, system |
| DAS-906 | MUST | After the migrations run, the generated `schema.rs` equals the one in the repository (`diesel print-schema` with `--locked-schema`), checked in stage 2. | diesel_cli 2.4.1 (`--locked-schema`: "error if any command would result in changes to that file") | catalogue |
| DAS-907 | MUST | Diesel's own table of applied migrations, `__diesel_schema_migrations`, is the tool's and exempt from the design standard's names and types (its `run_on` is a `timestamp` without zone); it lives in the service's schema, written by the migrator alone. | diesel 2.4.1 (`setup_migration_table.sql`); builder | catalogue |

## Replicas, failover, leadership and notifications

A planned switchover -- a drain, an update, a shutdown of the primary's
node -- is driven by the pooler and invisible: every cluster of two or more
instances runs CloudNativePG's `primaryUpdateStrategy: supervised`, so that
a rolling update of CloudNativePG's -- after its operator, its image or a
setting that needs a restart changed -- waits for the pooler rather than
switching over by itself, and the pooler pauses every session at a
transaction boundary, reads each pinned session's state on the old
primary, waits until the new one has replayed everything, promotes it,
makes the state again there -- settings, prepared statements, `LISTEN`s
behind a `NOTIFY` barrier, advisory locks behind a barrier of every
pooler -- and resumes; the hold measured 8.5 to 9.4 s with no error in the
laboratory. `supervised` binds that rolling update alone: CloudNativePG
still switches over by itself whenever the primary's node is cordoned or
carries one of its drain taints, and every failover is its own. So atomos
cordons a node only after the pooler has switched its primaries away
(M16.9), and the pooler follows a change of primary it did not drive
(M5.141). A cluster of one instance has no replica to switch over to and
no `supervised` mode (DAS-1000): its planned restart is a pause, shown in
the plan beforehand. An unplanned failover cannot be invisible: what the
pooler cannot carry ends with a defined error.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-1000 | MUST | An application survives a switchover or a failover without a restart. On a planned switchover the pooler holds its queries and carries its sessions as above, ending only a session that holds a temporary object or a `WITH HOLD` cursor past the plan's window (57P01), each named in the plan beforehand. On an unplanned failover the pooler resolves a commit in flight ([DAS-505](#transactions-isolation-and-retries)), replays an open transaction on the new primary and goes on only where every response the client already saw is the same byte for byte -- on by default -- and otherwise answers 40001, which the runner retries ([DAS-500](#transactions-isolation-and-retries)); it ends a listener and a session whose locks it cannot carry with 57P01, an unresolvable utility statement with 08007, never 40003. Every cluster runs `track_commit_timestamp` on. A cluster of two or more instances runs `primaryUpdateStrategy: supervised`, so that the pooler, never CloudNativePG alone, decides when its primary changes in a planned operation -- Q-606's intent, unchanged; a cluster of one instance runs `unsupervised` with `primaryUpdateMethod: restart`, since CloudNativePG refuses `supervised` there and no replica exists to switch over to, and the pause of its restart is shown by `plan` and `drain` beforehand (M5.119). `validate` derives both from the cluster's instances; neither is written. A switchover that CloudNativePG makes by itself on a cordon or a drain taint ([Replicas, failover, leadership and notifications](#replicas-failover-leadership-and-notifications)) is followed by the pooler as a change of primary it did not drive (M5.141). | The owner, Q-606 and the pooler's Q4, Q5 and Q7 (2026-12-20: replay on by default); decision 0158; CloudNativePG 1.31.0 `internal/webhook/v1/cluster_webhook.go:1782-1788` ("supervised update strategy is not allowed for clusters with a single instance"), `internal/controller/replicas.go:70-83, 267-275` (a switchover when the primary's node is unschedulable or carries a drain taint, whatever the strategy), `internal/controller/cluster_upgrade.go:146-156` (the strategy consulted in the rolling update alone); the study platformgaps (CNPG-1, CNPG-2; D-20261225-0911-3); research `atomos-pooler.md` §2.2 to §2.6 (the outcome per state and event; the hold measured on CloudNativePG 1.30.2); CloudNativePG "Failover" (its "Fast" shutdown mode: "All active transactions are rolled back and clients are forcibly disconnected"), "Installation and upgrades" (`primaryUpdateStrategy`); Oracle Application Continuity, MariaDB MaxScale `transaction_replay` (replay checked against what the client saw); API-903 | system |
| DAS-1001 | MUST | Reads go to a replica only where the application's database reference says it tolerates reads that lag (M5.144), never by atomos's guess; the pooler then routes its read-only transactions to a replica within a bound of lag, and a read after the session's own write to an instance that has replayed it. Such a read runs `REPEATABLE READ READ ONLY` -- `SERIALIZABLE` is not available on a standby -- and is cancelled and retried when it conflicts with replay. | The owner, the pooler's Q6 (2026-12-20: opt-in per application, written at its database reference; never automatic); PG §26.4.5 ("The Serializable transaction isolation level is not yet available in hot standby"), §26.4.2 ("Canceled queries may be retried immediately"), §13.4 (the warning on hot standby); research `atomos-pooler.md` §9 (P8) | system |
| DAS-1002 | MUST NOT | `hot_standby_feedback` is not switched on to protect replica reads: it bloats the primary; a replica serves short reads, and a long one runs on the primary as `READ ONLY DEFERRABLE`. | PG §19.6.3 ("can cause database bloat on the primary"), §26.4.2 | system |
| DAS-1010 | MUST | A service that follows changes by `LISTEN` holds one connection outside its pool for it, `LISTEN`s and commits before it reads the state it then keeps current, sends `NOTIFY` in the transaction that changes the state (delivered at commit), and carries only a key in the payload. A planned switchover loses no notification (the pooler's barrier); on an unplanned failover notifications of the gap may be lost, since `NOTIFY` is not replicated, so the pooler ends the listener by default (57P01) and the service reads its state afresh on a new connection. `atomos-db` asks instead for the pooler's resynchronisation (the startup option `_pq_.atomos.` of the pooler's protocol), which keeps the session and delivers a notification that says the state must be read again; the service reads it afresh either way. | PG `LISTEN` ("first execute (and commit!) that command, then in a new transaction inspect the database state"), `NOTIFY` (payload "shorter than 8000 bytes ... put it in a database table and send the key"; delivered at commit); the owner, the pooler's Q4 (2026-12-20); research `atomos-pooler.md` §2.3 (the `NOTIFY` barrier); PG §54.7 (`StartupMessage`: names beginning with `_pq_.` "are reserved for use as protocol extensions"); M6.9 | test, system |
| DAS-1011 | MUST | The notification queue's use is a metric (`pg_notification_queue_usage()`), alarmed at a quarter: a listener stuck in a transaction stops its cleanup for everyone. | PG `NOTIFY` ("no cleanup can take place if a session executes LISTEN and then enters a transaction for a very long time"; queue of 8 GB) | system |
| DAS-1020 | MUST | Where a service has one writer at a time (Identity, Q-347), the writer holds a session-level advisory lock on a connection of its own, outside its pool, checks that the server is not in recovery (`pg_is_in_recovery()` false), raises an epoch in a row of its own when it takes the lock, and every writing transaction checks that epoch as its first statement, so that a writer that lost its lock writes nothing. The pooler carries the lock across a planned switchover, taking it again on the new primary behind the barrier of every pooler, and across an unplanned failover where it tracked it exactly and every pooler's lease holds; else it ends the session, and the writer takes the lock again and raises the epoch. The epoch stays whatever the pooler does: it is what fences a writer paused past its loss. | Q-347; PG §13.3.5 (session-level advisory locks), §26.4.3 (advisory locks work on a standby and "relate only to the server on which they are acquired"); research `atomos-pooler.md` §2.3 (re-acquired behind the barrier), §2.4 (five conditions, leases; off in the relaxed window after a major upgrade); builder (a fencing epoch: a lock alone does not stop a writer paused past its loss) | test, system |
| DAS-1021 | MUST | A log's sequencer ([DDS-806](design.md#history-audit-and-time)) runs on the service's leader alone, on a connection of the pool, as often as its followers' latency asks and at least every second, and its lag -- the age of the oldest pending entry -- is a metric with an alarm at a minute, since a transaction held open anywhere in the cluster holds every entry behind it (L21) -- which DDS-006 confines to the service's own cluster. | PG §9.27.8 (`pg_snapshot_xmin`: the "lowest transaction ID that was still active", across the cluster); L19; builder | test, system |

## Tests

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-1100 | MUST | Every test that touches the database runs against a real PostgreSQL of the current major, its server configured as the cluster's; nothing is tested against a mock of SQL or another database engine. | CONTRIBUTING §7; builder | review |
| DAS-1101 | MUST | Each test has a database of its own, made from a template database the service's migrations were applied to once (`CREATE DATABASE ... TEMPLATE`), and dropped after it, so that tests run in parallel and leave nothing behind. | PG §22.3 (template databases); builder | test |
| DAS-1102 | MUST | The migration test applies every migration up, down and up again on a database holding rows of every table ([DDS-1107](design.md#changing-a-schema-without-downtime)), and from 1.0 applies the release's migrations to a database made by the last release's, checking that the last release's queries still run on it -- the expand step's contract. | GitLab "Database review" (migrations reversible, rollback tested); M16.4; builder | test |
| DAS-1103 | MUST | The runner's retries, the error table and the failover path are tested by provoking them: two transactions made to conflict (L13), a lock held past `lock_timeout`, a connection killed mid-transaction and at commit; in stage 3, through the pooler under sustained load, a planned switchover with no failed request, no broken exclusion of the leader's lock and no lost notification, and the primary killed with every commit in flight resolved as it happened and only the defined errors seen. | CONTRIBUTING §7 (fault injection); L13, L14; research `atomos-pooler.md` §8; M5.147 | test, system |
| DAS-1104 | MUST | The connection's security is claimed on a booted cluster, each claim with its breaker: TLS 1.3 alone, a connection without TLS refused, a password refused, a certificate of another CA refused, a certificate of another role refused for this role, a server certificate of another name refused by the pooler; an application's direct connection to a database server refused, by the network and by `pg_hba` each; no certificate, key or password in any application's container; on the public listener a plaintext startup refused, a SCRAM login without channel binding refused, a password login refused for a database without the acknowledged line, a person's expired or withdrawn certificate refused and its sessions ended; and the segregation, for a service of atomos's own and a user's application alike: a login refused at another application's database, the owner refused a schema and an extension of its own making, the runtime refused `TRUNCATE`, `DROP` and `ALTER`, and no login of the superuser possible; no role but the application's logins and CloudNativePG's exporter holding `CONNECT` on its database; a `CHECK` whose function records `current_user` never recording the superuser through any step of atomos (DAS-014); a ledger partition's `TRUNCATE` refused to the owner by its trigger (DDS-101); and, in a project of a user's workload and Identity, a session of the workload holding locks until the lock table is full leaving Identity's connections and leader lock untouched (L27, DDS-006). | CONTRIBUTING §7; DAS-004, DAS-200--DAS-207; DAS-010--DAS-014, DAS-100, DAS-1404; DAS-1500--DAS-1505; M5.106, M5.149; L27, L29, L33 | system |

## Observability

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-1200 | MUST | `pg_stat_statements` is loaded in every cluster (CloudNativePG loads it when one of its parameters is set: `pg_stat_statements.max` 10 000, `track` `top`), `compute_query_id` is on, and the statements' totals per query id -- calls, time, rows, buffers, temporary blocks, generic and custom plans (19) -- are exported to the dashboards by a custom query, which CloudNativePG's default set lacks. Every custom query names its `target_databases` explicitly -- the cluster's `postgres` database for what is the cluster's, and each application's database of the cluster for what is per table (DDS-704) -- never `"*"`; it reads statistics views alone, its names qualified by `pg_catalog`, and exports figures, never a statement's text, which its role, a member of `pg_monitor`, could read in full (L30). | PG F.32, §21.5 (`pg_read_all_stats`); CloudNativePG "PostgreSQL configuration" (managed extensions), "Monitoring" (no `pg_stat_statements` in the default queries; "Prefer an explicit list of trusted databases"; "Schema-qualify catalog references"); L30; Christensen 2023 ("the most valuable Postgres tool that's not part of the out of the box software"); PG 19 release notes | system |
| DAS-1201 | MUST | `auto_explain` is loaded and off (`log_min_duration` -1): a custom plan carries a statement's values as constants, which no setting keeps out of the log (L20). An investigation turns it on for a bounded time, recorded with who and why, at 1 s, as JSON, with `log_analyze` on, `log_timing` off (its per-node clock reads are the cost), `log_buffers` on and `log_parameter_max_length` 0, and the log of that time is personal data -- kept and reached as the service's personal data is. | PG F.3 ("This can have an extremely negative impact on performance. Turning off auto_explain.log_timing ameliorates the performance cost"); L20; CloudNativePG (auto_explain a managed extension) | system |
| DAS-1202 | MUST | The server's log holds no value of a row outside an investigation (DAS-1201): `log_error_verbosity` `terse`, `log_parameter_max_length` 0, `log_parameter_max_length_on_error` 0, `log_statement` `none`; it does hold every lock wait (`log_lock_waits`, on by default from 19), every temporary file above 10 MiB, and every autovacuum and autoanalyze above a minute. | L18, L20; PG §19.8.3 ("TERSE excludes the logging of DETAIL, HINT, QUERY, and CONTEXT"; `log_parameter_max_length` -1 logs bind parameters "in full"); Azure "Logging" ("logs might contain sensitive information"); PG wiki "Lock Monitoring" | system |
| DAS-1203 | MUST | `atomos-db` exports, per service, and the pooler per application and per outside identity: the pool's size, connections in use and waiting, waits and their timeouts, sessions pinned and why, holds and their length, replays by outcome, sessions ended by SQLSTATE; transactions by outcome and by attempt; retries by SQLSTATE; each named query's duration and rows; the migration run's outcome and duration; each maintenance run's outcome, duration, removals and partitions made and dropped. A trace span per query carries its name, never its parameters. | Q-461, Q-476; API-1201, API-1202; research `atomos-pooler.md` §2.6 (the residuals as metrics); builder | test, system |
| DAS-1204 | SHOULD | `track_io_timing` is on where the hardware's clock is cheap -- PostgreSQL's `pg_test_timing` showing nearly every call under a microsecond, measured by M5.9's derivation -- so that plans and statistics show time spent reading. | PG §19.9.2 ("may cause significant overhead on some platforms"; `pg_test_timing`), `pg_test_timing` | system |

## Upgrades, backups and restores

A cluster's major version is written in the project (`postgresql`), and an
atomos release never raises it; a change of it is a major upgrade, in place
(Q-605), which the plan shows with its outage before it runs. A restore is
the proof a backup works.

| ID | Level | Rule | Source | Check |
| --- | --- | --- | --- | --- |
| DAS-1300 | MUST | A major upgrade runs in place, through CloudNativePG's offline upgrade, as an exclusive step of the update with a snapshot of the primary's dataset [marked 2026-12-25, platformdatabaserows: Q-605's yes; M5.9's "no ZFS snapshots of CloudNativePG instance volumes" struck the same day (roadmap M5.9, M0.129); the snapshot and the clone are the CSI driver's, roadmap M19.29 (the coordinator, 2026-12-30)] and a backup first; synchronous commit is relaxed only while the replicas are cloned again, the window shown in the plan, the pooler's carrying of locks off for it ([DAS-1020](#replicas-failover-leadership-and-notifications)), and restored by itself when the first replica is back; a new base backup follows. `pg_upgrade` makes a new database system -- a new system identifier, its timeline 1 again -- whose WAL and timeline history files may take names the old system's archive holds, so the cluster's archive path carries its major (the Barman Cloud plugin's `serverName`, `<cluster>-pg<major>`), derived from the major and so changed in the same change of the cluster as its image, since the new system identifier exists only after the upgrade; the old major's archive stays whole, and the backup hub keeps WAL write-once: an object sent again with the same content is accepted, as PostgreSQL's archiving may resend a file, and one of a name it holds with other content is refused and the step stops, never written over. Then, before the application's pods are lent connections again, a step of the application's own -- `atomos-db`'s post-upgrade step, from atomos's image, through the pooler with the migrator's certificate for it alone -- runs in its database as its owner ([DAS-014](#every-applications-database)): `ANALYZE` of every table the upgrade left without statistics, and of every table with extended statistics (`pg_upgrade` carries table statistics from 18 on, extended statistics never); `REINDEX ... CONCURRENTLY` of every index over an expression whose result the new major's Unicode may change (`casefold`, `upper`, `lower`, `normalize`); and, for every `CHECK` that calls such a function or the schema's free-text function, a query that counts the rows breaking it, each found an alarm. The extensions are updated by CloudNativePG (`spec.extensions` with their versions). | PG `pg_upgrade` (statistics; extended statistics not transferred), `vacuumdb` (`--missing-stats-only`, 18), §23.2.2.1 (builtin collations "stable within a PostgreSQL major version"); CloudNativePG "PostgreSQL upgrades" (major upgrades; "Backup and WAL Archive Considerations": "New timeline 1 files may overwrite timeline 1 files from the original cluster", the plugin's `serverName` changed together with the image); PG "Continuous Archiving and Point-in-Time Recovery", "Setting Up WAL Archiving" (an archive command may be called again for a file it already archived, and should then succeed where the contents are identical), "Declarative database management" (`spec.extensions`, `version`); the study platformgaps (CNPG-10; D-20261225-0911-3); Q-429; Q-605 (in place; synchronous commit relaxed in the re-clone window alone); research `atomos-migrations.md` §3.3; research `platform-services.md` §5.1 (the major version written); L29 | system |
| DAS-1300 | MUST | A major upgrade runs in place, through CloudNativePG's offline upgrade, as an exclusive step of the update with a snapshot of the primary's dataset [marked 2026-12-25, platformdatabaserows: Q-605's yes; contradicts M5.9's "no ZFS snapshots of CloudNativePG instance volumes"; open: the owner's question B2 of the study platformgaps] and a backup first; synchronous commit is relaxed only while the replicas are cloned again, the window shown in the plan, the pooler's carrying of locks off for it ([DAS-1020](#replicas-failover-leadership-and-notifications)), and restored by itself when the first replica is back; a new base backup follows. `pg_upgrade` makes a new database system -- a new system identifier, its timeline 1 again -- whose WAL and timeline history files may take names the old system's archive holds, so the cluster's archive path carries its major (the Barman Cloud plugin's `serverName`, `<cluster>-pg<major>`), derived from the major and so changed in the same change of the cluster as its image, since the new system identifier exists only after the upgrade; the old major's archive stays whole, and the backup hub keeps WAL write-once: an object sent again with the same content is accepted, as PostgreSQL's archiving may resend a file, and one of a name it holds with other content is refused and the step stops, never written over. Then, before the application's pods are lent connections again, a step of the application's own -- `atomos-db`'s post-upgrade step, from atomos's image, through the pooler with the migrator's certificate for it alone -- runs in its database as its owner ([DAS-014](#every-applications-database)): `ANALYZE` of every table the upgrade left without statistics, and of every table with extended statistics (`pg_upgrade` carries table statistics from 18 on, extended statistics never); `REINDEX ... CONCURRENTLY` of every index over an expression whose result the new major's Unicode may change (`casefold`, `upper`, `lower`, `normalize`); and, for every `CHECK` that calls such a function or the schema's free-text function, a query that counts the rows breaking it, each found an alarm. The extensions are updated by CloudNativePG (`spec.extensions` with their versions). | PG `pg_upgrade` (statistics; extended statistics not transferred), `vacuumdb` (`--missing-stats-only`, 18), §23.2.2.1 (builtin collations "stable within a PostgreSQL major version"); CloudNativePG "PostgreSQL upgrades" (major upgrades; "Backup and WAL Archive Considerations": "New timeline 1 files may overwrite timeline 1 files from the original cluster", the plugin's `serverName` changed together with the image); PG "Continuous Archiving and Point-in-Time Recovery", "Setting Up WAL Archiving" (an archive command may be called again for a file it already archived, and should then succeed where the contents are identical), "Declarative database management" (`spec.extensions`, `version`); the study platformgaps (CNPG-10; D-20261225-0911-3); Q-429; Q-605 (in place; synchronous commit relaxed in the re-clone window alone); research `atomos-migrations.md` §3.3; research `platform-services.md` §5.1 (the major version written); L29 | system |
| DAS-1301 | MUST | Every project's backups are restored, on the schedule of its backup hub and at least monthly, into clusters of their own -- to the latest point and to a point in time -- and each restore is held, as each application's owner through its migrator ([DAS-014](#every-applications-database)), to the row count at that point of every table and partitioned table (`relkind` `r` and `p`, never a view) and, for a service of atomos's own, to the catalogue test, its time to restore a metric; every application's database is among them, a user's included ([DAS-013](#every-applications-database)). | CloudNativePG "Backup and recovery" (point-in-time recovery); M5.9; M10.5; L29; builder | system |
| DAS-1302 | MUST | After a point-in-time restore a service's ledger replica is checked as a prefix of its authoritative log, refilled forward and given a `restored` entry ([DDS-801](design.md#history-audit-and-time)), and the service begins a new epoch of each event stream it serves (API-821), since followers may hold positions the restored ledger never gave. | API-821; DDS-801; research `per-service-restore.md` §5.3 | test, system |
| DAS-1303 | MUST | An application's database is restored to a point by CloudNativePG's recovery of its cluster into a new one -- to a time, to a named restore point, or to a WAL position -- which the module's reconciler checks before anything is switched; then the application's stable endpoint ([DAS-003](#the-shape)) is pointed at the new cluster, and the old one is hibernated as what is kept aside until the restore is confirmed. The cut of a consistency group whose datasets are not in one snapshot with its database is a named restore point taken by `atomos_backup` just before the pool's snapshot ([DAS-010](#every-applications-database)). | Research `per-service-restore.md` §4.4, §6.3.3; CloudNativePG "Backup and recovery" (`targetTime`, `targetName`, `targetLSN`), "Declarative hibernation"; PG §19.5.6 (recovery target); L30 | system |

## The checks

The rules' checks are the design standard's
([The checks](design.md#the-checks)): the migration lint (M0.69), the
catalogue test (M0.70) and the plan test (M0.71), with `atomos-db`'s own
tests and the claims of stage 3. Until each exists, its rules bind review.
The docs stage holds the form of this page as it holds the design
standard's (the rule C-DATABASE-1 of `atomos-conformance`, the docs stage's
`docs/rules` job).

**A real PostgreSQL in stage 2.** The rules checked `test` ask a
PostgreSQL server as an oracle, laid out from a pinned package in a
namespace of the test's own and run by the mechanism stage (CONTRIBUTING
§3, decision 0077); the PostgreSQL project's archive beside Debian's,
since Debian 13 carries 17, is M0.70's
([design standard, The checks](design.md#the-checks)).

## Conflicts between the sources, and how the precedence resolves each

| # | Point | The sources | atomos | Decided by |
| --- | --- | --- | --- | --- |
| C-01 | A connection pooler | Azure, Amazon, Google: pool, PgBouncer in transaction mode; Crunchy: "we use pgBouncer and you should too"; PgBouncer's feature map: `LISTEN`, `SET`, session advisory locks "Never" in that mode; RDS Proxy: pins on nearly every session state | atomos's own pooler, one per node, through which everything goes; no PgBouncer and no CloudNativePG Pooler (DAS-004, DAS-300) | The owner (Q-606) on rank 1's facts: what PgBouncer breaks, by its own documentation, is what the pooler carries or pins, and the certificate identity is kept per role |
| C-02 | Where timeouts are set | PG: not in `postgresql.conf`; GitLab: 15 s for the whole production database; Crunchy: "a minute or a couple minutes" (Christensen 2023) | Per connection by purpose, at startup (DAS-400) | Rank 1 |
| C-03 | Isolation | PG's default Read Committed; PG §13.4.1: Serializable for all writes, with retries | `SERIALIZABLE` for writes, retried (DAS-500) | Rank 1's own recommendation, with CONTRIBUTING §11a (correctness first) |
| C-04 | The last attempt of a migration | GitLab: after 50 attempts, "executed without lock_timeout"; squawk: always a `lock_timeout` | Never without one; the run fails loudly (DAS-903) | Rank 1's lock queue (L14): an attempt without a timeout may stop every reader of the table for as long as it waits |
| C-05 | Who connects for migrations | GitLab: migrations directly to the primary, bypassing PgBouncer; Diesel: whoever runs the harness; the common practice: the application migrates at its start | The migrator role, in a step of the update of its own, through the pooler, under the executor's lease (DAS-901) | Q-362's least privilege; the owner's rule that nothing just happens inside a service (research `atomos-migrations.md` §2.3); Diesel takes no lock (rank 1, its source) |
| C-06 | Server certificate verification | CloudNativePG inside the cluster: the CA alone, not the name; libpq: `verify-full` recommended | Name and CA verified by the pooler (DAS-202) | Rank 1 (libpq's documentation) for a client; CloudNativePG's choice covers its instances alone |
| C-07 | Client certificates | Q-362: from atomos CA; CloudNativePG 1.31: `DatabaseRole` can issue them from the cluster's client CA | atomos CA as the cluster's client CA (DAS-201) | The owner's decision (Q-362) |
| C-08 | `auto_explain` | Crunchy Data, Azure: on, logging slow plans; PG F.3: costly with timing; L20: values in custom plans | Loaded and off; on for a bounded, recorded investigation (DAS-1201) | Rank 1's measurement (L20) with CONTRIBUTING §12 and GDPR Art. 5(1)(c): a log that may hold personal data is not on by default |
| C-09 | A statement timeout's answer | API-903: `503` for an overload; GitLab: a slow query is a defect | `500`, a defect, never retried (the error table) | Builder: a named query has a plan and a budget; a retry of one that ran past its bound runs past it again |
| C-10 | Who owns an application's database | CloudNativePG: "Applications should connect to the cluster with the user that owns the application database", "full powers inside the database through the database owner user"; Zalando: a `NOLOGIN` `<db>_owner` | The superuser role owns the database; the application's `NOLOGIN` owner owns its schema; the migrator acts as it (DAS-100, DAS-101) | Rank 1's facts (L24): a database's owner may make schemas and install any trusted extension, which the extension list and the owner's segregation exclude |
| C-11 | How the runtime gets its privileges | PG §5.8: a grant in the transaction that makes the object; GitLab: grants in migrations; an ORM grants nothing | atomos's services: explicit grants in each migration; a user's application: default privileges set once by the owner (DAS-103) | Builder: explicit where atomos writes the migrations; where an ORM it does not control writes them, default privileges are the one way that needs no change to the application (L23) |
| C-12 | Rotating a password | CloudNativePG 1.31 `DatabaseRole`: one password per role, renewed before expiry; AWS: single user (a window in which new connections fail) or alternating users | No password in PostgreSQL; an outside system's password checked by the pooler against two verifiers valid together for 30 days (DAS-1502) | AWS's own comparison: the window is the single user's alone; the pooler holds verifiers, not PostgreSQL, so two are held without a second role |
| C-13 | Which databases the metrics exporter reaches | CloudNativePG: `CONNECT` granted to it on every database it makes, explicit `target_databases` preferred to `"*"`; independent review: the one database the statements' query needs | The cluster's `postgres` and each of the cluster's own application databases, named (DAS-1200) | Rank 6 with DDS-704: the per-table figures are read in each database, and under DDS-006 the cluster holds one application or one group, so the exporter reaches nothing beyond them |
| C-14 | Who runs the steps after a major upgrade | The usual practice: the superuser runs `ANALYZE`, `REINDEX` and the checks over every database; PostgreSQL confines some of these commands to the table's owner | Each application's owner, through its migrator, in a job of its own (DAS-014, DAS-1300) | Rank 1's facts (L29): a superuser's `VALIDATE CONSTRAINT` and a read of a view run the application's code as the superuser; one rule for every step needs no list of confined commands |
| C-15 | Where a pooler stands | AWS RDS Proxy, CloudNativePG's Pooler: central, per database; Istio's sidecar mode: per pod; Istio's ambient mode (ztunnel): per node | Per node (DAS-207, DAS-300) | Rank 1's measurements (research `atomos-pooler.md` §3: a network hop about 50 µs; a central pooler's node restart failing a request for 35 to 60 % of 17 client stacks), decided by the coordinator under the owner's delegation |
| C-16 | A person's access to a database | The common practice: a shared administrator's login, or a long-lived personal role, often behind a bastion host; CloudNativePG: the superuser's or the owner's credentials | A certificate of a few hours for the runtime role, issued per person and reason through the management API, every session recorded (DAS-1504) | The owner (2026-12-18, 2026-12-21); DAS-010 (no role spans applications) and DAS-011 (no person as the superuser); NIST SP 800-207 (access granted per session) |

## Sources

- **PostgreSQL**: the 18 manual, <https://www.postgresql.org/docs/18/>
  (cited "PG §"), its Appendix A error codes, the 18 and 19 release
  notes; the wiki's "Number Of Database Connections" (last edited
  2014-03-14, its formula from the era of spinning disks, taken as its
  page takes it -- a starting point), "Lock Monitoring", "Don't Do This";
  [measurement 0165](../measurements/0165-postgresql-behaviour-the-database-standards-rest-on.md).
- D. R. K. Ports and K. Grittner, "Serializable Snapshot Isolation in
  PostgreSQL", PVLDB 5(12), 2012, pp. 1850--1861.
- **Diesel** 2.4.1, <https://docs.rs/diesel/2.4.1/>, and its guides,
  <https://diesel.rs/guides/>; **diesel_migrations** 2.4.0.
- **The atomos pooler**: research `atomos-pooler.md` (2026-12-20, six
  strands and two measurements on atomos-build2, PostgreSQL 18), decision
  0158 and roadmap M5.135 to M5.149 (in flight); research
  `platform-services.md` (§3, §4.3, §5.1, §5.15, §10.4) and
  `atomos-migrations.md` (§2.3, §3.3).
- **Authentication**: RFC 5802 (SCRAM), RFC 7677 (SCRAM-SHA-256),
  RFC 5929 (TLS channel bindings); NIST SP 800-207, *Zero Trust
  Architecture* (2020).
- **CloudNativePG** 1.31, <https://cloudnative-pg.io/docs/current/>:
  "Certificates", "Declarative role management", "Declarative database
  management", "Security", "Bootstrap", "PostgreSQL configuration",
  "Connection pooling", "Service management", "Failover", "Monitoring",
  "PostgreSQL upgrades", "Backup and recovery", and the API reference
  (`clientCASecret`, `replicationTLSSecret`), read from the documentation's
  source on branch `release-1.31`.
- **PgBouncer** 1.26.2 (its changelog: ten CVEs, CVE-2026-145678 to 145687), <https://www.pgbouncer.org/features.html>,
  <https://www.pgbouncer.org/config.html>,
  <https://www.pgbouncer.org/changelog.html>.
- **GitLab**, the migration style guide, "Avoiding downtime in
  migrations", "Database review guidelines", "Batching best practices",
  <https://docs.gitlab.com/development/database/>.
- **Squawk** 2.75.0, <https://squawkhq.com/docs/rules>.
- **Kubernetes**, the Service Binding specification,
  <https://servicebinding.io/spec/core/1.1.0/>.
- **AWS Secrets Manager**, "Rotation strategies",
  <https://docs.aws.amazon.com/secretsmanager/latest/userguide/rotation-strategy.html>.
- **Microsoft Azure Database for PostgreSQL**: "Connection pooling best
  practices", "PgBouncer", "Limits", "Logging"
  (<https://learn.microsoft.com/en-us/azure/postgresql/flexible-server/>).
- **Amazon RDS**: "RDS Proxy pinning", "Aurora fast failover",
  "Connection pooling" best practices.
- **Oracle** Application Continuity and **MariaDB MaxScale**
  `transaction_replay`, as research `atomos-pooler.md` §2.5 reads them.
- **Google Cloud SQL for PostgreSQL**: "Best practices", "Managing
  database connections" (<https://docs.cloud.google.com/sql/docs/postgres/>).
- **Crunchy Data**: C. Kerstiens, "Control Runaway Postgres Queries With
  Statement Timeout" (2020), "Your Guide to Connection Management in
  Postgres" (2021); E. Christensen, "Top 10 Postgres Management Tasks"
  (2023).
- M. Winand, *Use The Index, Luke*, "Parameterized Queries"; B. Karwin,
  *SQL Antipatterns, Volume 1* (2022).

## Open points

- **The owner's question** (reconciliation R-62, 2026-12-20), with the
  builder's recommendation; no rule of this page depends on the answer.
  1. **The client `atomos-db` is built on.** Q-362 named tokio-postgres
     with postgres-openssl, and diesel-async; both are asynchronous, which
     CONTRIBUTING §14 rules out of the engine tree ("No async, no tokio"),
     and no exception is recorded. Since every connection goes through the
     pooler ([DAS-004](#the-shape)), `atomos-db` speaks PostgreSQL's
     protocol in clear text over a socket in its own pod and needs neither
     TLS nor a certificate, and `atomos-pgwire` (M5.135), the pooler's
     codec of atomos's own, already reads and writes every message.
     Recommended: **a synchronous client on threads, its connection
     written over `atomos-pgwire` and offered to Diesel through Diesel's
     interface for a third-party connection** **[source check]** (the
     feature Diesel names `i-implement-a-third-party-backend-and-opt-into-breaking-changes`,
     which diesel-async itself builds on) -- so §14 stays whole, no C
     library and no second runtime enter, and the client can ask for the
     pooler's resynchronisation of a listener ([DAS-1010](#replicas-failover-leadership-and-notifications)).
     The alternatives: (a) Diesel's own synchronous `PgConnection` on
     libpq, which §3 permits to link, but which cannot send the pooler's
     `_pq_.atomos.` option, so a listener takes the default 57P01; (b) a
     §14 exception for the plane's services, with tokio-postgres and
     diesel-async as Q-362 named them -- a second runtime model in the
     engine tree for a client whose reasons for it (TLS, many connections)
     the pooler took away.
- **The figures** of [Sessions and timeouts](#sessions-and-timeouts),
  DAS-301, DAS-1403's 60 s, DAS-1502's 30 days, DAS-1504's four and eight
  hours and the partitions' detach
  bounds are the builder's from
  the sources; M0.44's performance runs measure them, and this page follows
  the measurement.
- **CloudNativePG's role resources.** Whether `atomos-db`'s manifests use
  the `DatabaseRole` resource (1.31, recommended by CloudNativePG, which
  does not reconcile manual drift until re-applied) or the cluster's
  inline managed roles (reconciled continuously) is M5.29's, measured
  against DAS-107's removal of roles no longer named.
