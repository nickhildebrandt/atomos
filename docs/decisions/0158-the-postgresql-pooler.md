# 0158 -- The PostgreSQL pooler

**Date:** 2026-12-21 · **Status:** accepted 2026-12-20/21: a pooler of
atomos's own, in Rust, for every application (the owner's voice, migrations
Q6, ~22:10); one per node, class S (the coordinator's placement, delegated
~22:42); atomos's own services through it (Q3, ~23:36); one shared core with
a process per protocol family (Q2b, ~23:40); a LISTEN session closed on an
unplanned failover, resync opt-in by `_pq_.atomos.` (Q4, ~23:44); a 503
counted as failed (Q5); reads from replicas only by a line of the app's
(Q6); verified transaction replay on by default (Q7); everything through the
pooler, enforced. The design is the research report `atomos-pooler`; the
mechanisms below the builder's. Built: the protocol, the lexer and the
classifier (`atomos-pgwire`), the engine -- sessions lent a connection a
transaction at a time, their state carried, the catalogue judged -- and the
commit-timestamp fence's decision (`atomos-pooler`), held to PostgreSQL 17
itself and fuzzed. Not built: the program that runs the engine, its sockets
and its identity, the switchover and the failover, which are roadmap
M5.136 to M5.149; in the owner's register D-20261220-2244 (the owner, 2026-12-20 22:44) · **Amends:** roadmap M5.29 (its `pg_xact_status`
resolution is unsafe as written and is not built), M5.86, M5.90 and
M16.9; M5.102 was amended to the same end by Q-606 · **Paragraphs:** §5, §7

## Context

atomos runs PostgreSQL with CloudNativePG. A connection to PostgreSQL is a
process; applications open many and hold them idle. A pooler lends a few
server connections to many clients. PgBouncer, the usual one, makes the
operator choose a mode -- a connection per session, per transaction or per
statement -- and every mode but the first breaks an application that
changes a setting, prepares a statement by SQL or holds an advisory lock,
silently: the next client on the connection inherits the state. Neither it
nor CloudNativePG's Pooler survives a primary's failover without failed
requests.

The owner decided that atomos builds its own pooler, offered to every
application and to atomos's own services, and that it makes switchovers and
failovers clean. The research (`atomos-pooler`, the coordination's
`research/`) compared PgBouncer, Odyssey, PgCat, PgDog, Supavisor and RDS
Proxy and placed one pooler on each node, reached by an in-pod socket whose
identity is the pod's.

## Decision

**One mode, automatic.** There are no modes to choose. A session is lent a
server connection when it sends a message and gives it back at the end of
every transaction -- `ReadyForQuery` with `I`, every answer it owed come,
nothing more sent, no extended-query cycle left open by a `Flush` -- unless
it holds state that cannot be carried, and then it keeps the connection (it
is *pinned*) until `DISCARD ALL` clears it. A library loaded, a seed set,
a `dblink` connection opened, a function of unknown effect called or a
setting named at run time (below, under the client encoding) are not
cleared by `DISCARD ALL`, and pin for the session's life.

**What is carried, and how.** A session's settings and its statements
prepared by SQL are *read back* from the server before its connection goes
-- `pg_settings` for those a client or a session set, `current_setting` for
the names its SQL named (placeholders like `app.tenant` and `role` are not
in `pg_settings`), `pg_prepared_statements` for its statements -- and
*made* on the next connection it is lent where that holds anything else:
`set_config` for each setting that differs (`session_authorization` and
`role` first), `RESET` for what the session never set, `DEALLOCATE` and the
session's own `PREPARE` statement, cut from the query string it came in so
that nothing else of the string runs twice; a string that cannot be cut for
certain pins its session. The state is what the server says, never a
reconstruction from the SQL, so a setting changed inside a function, or one
a rolled-back transaction undid, is carried as it is. When a connection
changes hands, `DISCARD SEQUENCES` runs first: otherwise `currval` would
answer another session's value.

**Statements prepared through the protocol** are the engine's. A session's
`Parse` of name `s` is kept under `s`; the connection prepares the text
under the pooler's name, `atomos/<n>`, once, for every session that
prepares the same text and parameter types, and the pooler answers a second
`Parse` itself. A statement the connection lacks is prepared before the
`Bind` or `Describe` that needs it; the least used are closed beyond 1,024 a
connection. A name under the pooler's prefix the session sends through
the protocol is sent as `atomos/-<name>`, which the server refuses as it
would a name it does not hold. SQL that names the pooler's statements -- a
quoted name beginning `atomos/` anywhere in a query or in the text of a
`Parse`, in `PREPARE`, `DEALLOCATE`, `EXECUTE`, `EXPLAIN EXECUTE` or any
other statement -- ends the session with `42939`: a session that dropped
one and prepared its own under the name would have other sessions run it,
and one that ran one would run a statement another session prepared.

**What pins.** Our own lexer reads the SQL -- written from PostgreSQL's
`scan.l`, never a regular expression -- and a classifier says what each
statement leaves behind: `LISTEN`, a session advisory lock, a temporary
object, a holdable cursor, `LOAD`, `setseed`, `DO`, `dblink`, a
`set_config` whose name is not a literal, an `UPDATE` of `pg_settings`
(whose rule sets the settings its rows name), a fast-path call, and SQL
that does not lex. SQL with a backslash is read both ways a plain string can be
read -- `standard_conforming_strings` on and off -- and its effects are
those of every reading that lexes: a session can change the setting where
the pooler cannot follow it (`SET LOCAL`, a function, the end of a
transaction), and a reading that does not lex is a syntax error at the
server, which then runs nothing of the string. A function can do all of it
unseen, so the pooler reads the database's catalogue -- every routine's
body, language and kind, the call graph of `pg_depend`, the defaults,
checks, rules, policies, views, triggers, operators and casts that call
functions implicitly -- before it lends a connection of the database, and
judges each session by it at the end of each transaction. A routine that
may take a lock or change a setting is *sensitive*, through every routine
that calls it; a session that calls one -- by its name and `(`, or by field
selection on a row, `t.f` -- is pinned; and a database whose implicit code
calls one, or a built-in that takes a lock or changes a setting, or that
has a view of `pg_settings` (updated, it sets what its rows name), is
*opaque*, all its sessions pinned. An aggregate is read as calls of its
support functions, since an aggregate whose transition function is
`set_config` sets a setting and has no dependency recorded on it. A
routine an extension compiled is trusted but where it changes a setting:
the symbols each listed extension's library imports (`SetConfigOption`,
`set_config_option`) name those, and of PostgreSQL 17's own modules on
M5.85's list only `pg_trgm` imports one -- its `set_limit`, which sets
`pg_trgm.similarity_threshold` for the session (`catalogue::
EXTENSION_SETTERS`). An extension added to the list is read the same way
before it is listed.

**One catalogue a database, always current.** The catalogue is the
database's, shared by the pools of every role that connects to it. It is
read again when a transaction of any of them that may have changed it ends
-- DDL, an anonymous block, SQL that does not lex, or a call of a routine
that may change the catalogue (DDL in its body, SQL it builds at run time,
a body the pooler does not read) -- or its session ends before the
transaction did, and whenever the database's event trigger tells of a
change made anywhere, a migration through another node's pooler included
(`catalogue::EVENT_TRIGGER` on `ddl_command_end`, notifying
`atomos_catalogue`; the engine takes it as `catalogue_changed`). A change
counts when its transaction ends, not when its statement is answered: a
migration's long transaction is not read again and again while it runs,
and nothing reads it before it commits. The changes are numbered by
generation and every read by the generation it was sent in, so that a read
sent before a change and answered after a later read is dropped, a read
lost with its connection is asked again, and one read is sent per
generation, however many sessions end their transactions meanwhile. The
pooler reads it under no timeout of the session's (`SET LOCAL
statement_timeout`, `lock_timeout` and `transaction_timeout` to 0 for that
query alone): at a statement timeout of 1 ms, which cut the bare query off
20 times of 20, it is read. While the catalogue is not
current, every session of the database keeps its connection unpinned and
is judged once it is -- never pinned for good by a read that failed; a
read that failed is asked again when the next transaction ends, not in a
loop.

**SQL read as UTF-8 alone.** The lexer reads SQL as UTF-8 does. In
another encoding the server reads the bytes otherwise: in SJIS `0x95 0x5C`
is one character, and in `SELECT E'\x95\'; LISTEN hidden; -- '` the
classifier reads one string to the last quote where PostgreSQL ends it at
the first and runs the `LISTEN` (an oracle test runs it). So the pooler
serves UTF-8 databases alone, as the database standards' databases are,
and a session's client encoding is one the database reads as UTF-8: UTF8,
or `SQL_ASCII`. `SQL_ASCII` converts nothing, and the server checks its
bytes as the database's encoding, UTF-8, refusing any that are not
(`22021`) before anything of the query runs -- so it reads exactly what the
classifier reads; it is what `psql` asks for in a C or POSIX locale, whose
user would otherwise have to set `PGCLIENTENCODING` (an oracle test serves
it, and has the hidden `LISTEN` above refused). Every other encoding:

- a startup or `options` that asks for one is refused before a
  connection is asked for (a setting the startup names goes over its
  options', as PostgreSQL takes them);
- SQL that may set one -- `SET [SESSION | LOCAL] client_encoding`, quoted
  in any case, `SET NAMES`, `set_config('client_encoding', …)` with any
  value but UTF-8's name, `SQL_ASCII`'s or `DEFAULT`, in a query, a `Parse`
  or a `PREPARE` -- is refused with `0A000` before it runs, nothing the
  session sent after it read;
- a connection to a database in another encoding is closed when it opens,
  the sessions waiting for it told why;
- the pooler's own connections open with `client_encoding` UTF8
  (`PoolKey::startup`), which goes over a default of the role's or the
  database's -- a role may `ALTER ROLE CURRENT_USER SET client_encoding`
  -- and is what `RESET` and `DEFAULT` return to: a `SQL_ASCII` session
  that resets its encoding is in UTF8 then, read the same, where a
  connection of its own would return to `SQL_ASCII`; a connection that
  reports another, opening or later, is closed, and the session lent it
  ended.

What may set it where the classifier cannot see pins: an anonymous block;
a function of the catalogue's that changes a setting, a `SET LOCAL
client_encoding` to an encoding not read as UTF-8 in its body among them; a setting named at run time; an
`UPDATE` of `pg_settings`, or of a view that reads it, which PostgreSQL
updates in its place (an oracle test sets SJIS so), and which makes the
database opaque; a library loaded; a function called by its number. A
function or a view made since the catalogue's last read is judged once it
is read, the session kept until then. In the simple protocol and a
fast-path call such SQL -- and any SQL while the catalogue is not current
-- also holds what the session sends next until the answer's
`ReadyForQuery`, before which the server reports a changed encoding, and
any but UTF8 or `SQL_ASCII` ends the session before the next message is
read. In an extended-query cycle the server reports only at the `Sync`,
and a change made and undone inside the cycle (`set_config(…, true)`) is
never reported: what the cycle runs after it is read as the server reads
it, not as the classifier does (an oracle
test takes an advisory lock so, hidden in a string). That is contained,
not prevented: every way to such a change pins for the session's life --
`DISCARD ALL` does not undo what may have run unread, a seed among it --
so its connection serves no other session and is closed with this one,
and DDL run so reaches the catalogue through the event trigger.

`standard_conforming_strings` changes how a backslash reads, and the lexer
reads SQL with a backslash both ways, taking the effects of every reading
that lexes; `backslash_quote = off` makes the server refuse `\'` the lexer
reads as a quote, and a refused query runs nothing.

**Pipelining stays exact.** Every message sent is answered in order, so the
engine keeps one expected answer per message, each the client's or its own.
After an error in an extended-query cycle the server skips to `Sync`, and
the engine drops what it expected of the skipped messages and undoes what
they made. Where an answer the pooler would give turns on a `Parse` not yet
answered in an earlier cycle, or on a query that may drop every statement
(`DEALLOCATE ALL`, `DISCARD ALL`, an anonymous block, a sensitive function),
the session's next messages wait for it -- all but a `COPY`'s data, which
the server waits for in turn: the property test that found the first two was
a differential one, every session told exactly what a connection of its own
tells it. Where it waits for an extended-query message's answer, the
pooler sends a `Flush` of its own after the message: the server keeps such
answers until a `Sync` or a `Flush`, and the client's `Sync` is among what
waits (an oracle test stalled on it; the tests' fake server keeps them as
PostgreSQL does). A `ParseComplete` or `CloseComplete` the pooler gives itself is
undone like the server's when an earlier error skips it, and so is the
session's unnamed statement. What a client sends with its startup is
answered after it is told it is logged in. A notification reaches the
session the connection is lent to whoever's answer it comes among, the
pooler's own too: the server delivers what is pending before every
`ReadyForQuery`. Each message a client sends is bounded by its type, as
PostgreSQL bounds it -- a query, a `Parse`, a `Bind`, a fast-path call and
copy data up to the engine's bound, every other message to 9,996 bytes
(`PQ_SMALL_MESSAGE_LIMIT`, its length's four bytes counted), measured
against PostgreSQL 17 by an oracle test. A session's
messages held while they wait are bounded -- 64 MiB by default, one message
always held however long -- and a session that sends more is ended with
`53400`. A `Terminate` ends the session once everything it sent before is
answered, as PostgreSQL runs every message it read before one.
*Amended 2026-12-24* (codecresidue, roadmap M3.240, [measurement
0332](../measurements/0332-the-pooler-s-memory-per-client-message.md)):
the engine's bound for a client's message is 64 MiB by default, the bound
of what a session holds while it waits, in place of PostgreSQL's
gibibyte, which every session of a pool could send at once; a message one
byte longer ends its session with `08P01` as soon as its header is read,
and the other sessions are served on. A server's message is held to
PostgreSQL's own gibibyte: it answers what a client asked. A message is
held while it arrives, in room that grows with the bytes that came --
never with the size its header claims, so a header alone is given 64 KiB
-- and again as it is forwarded, and no session keeps a buffer after it.
The bound has no setting yet, and that is owed: a key `message` per
database and per route comes with the pooler program's row, and the
engine already takes its value (`Limits::message`). Until then an
application that binds a value longer than 64 MiB -- a large `bytea` or
`text` -- finds its session ended with `08P01` where PostgreSQL behind the
pooler would take it, and no setting changes that; so the bound does not
reach a release without the key (roadmap M3.240 is not done before it,
the coordinator's ruling of 2026-12-24).

**One namespace of statements.** PostgreSQL keeps statements prepared by
SQL and through the protocol under one set of names, and drivers use both:
Rails and psycopg with a libpq older than 17 drop a statement they prepared
through the protocol with SQL's `DEALLOCATE`. The connection holds a
session's protocol statements under the pooler's names, so SQL's `EXECUTE`
and `DEALLOCATE` of one is rewritten -- `EXECUTE` to the pooler's name for
it, prepared first where the connection lacks it, `DEALLOCATE` to a
statement the pooler prepares to be dropped, since the connection keeps the
session's for every session that prepared it. The rewriting waits until
everything sent before it is answered, so that the transaction's state is
known; in a failed transaction it is forwarded as written and refused as
PostgreSQL refuses it. The protocol's `Bind`, `Describe` and `Close` of a
name the session did not prepare through it reach the statement its SQL
prepared, which the connection holds under its own name; the pooler's own
names are no session's.

**The commit-timestamp fence.** When a primary fails while a `COMMIT` is in
flight, the pooler asks the new primary about the transaction's id. Its
`pg_xact_status` alone is not to be trusted: a standby promoted before the
transaction's records reached it hands the id to a stranger and reports the
stranger's outcome. The fence reads the id's commit timestamp and the last
commit the new primary replayed, and decides in a band: at most 250 ms
after the last replay is the old primary's commit, more than 5 s after it a
stranger's, and between the two it does not guess (`08007`). The research's
rule compared against the last replay alone; commit timestamps are not
monotonic in the log's order -- a backend stamps its commit before it
inserts the record -- so that rule would call a replicated commit lost and
run it twice. An id the new primary has not finished -- running, or not yet
handed out -- is not a replicated commit; the probe asks `pg_xact_status`
only below its snapshot's `xmax`, since it refuses an id not yet handed
out. What the fence assumes is written in its module: the two primaries'
clocks differ by less than the failover's gap minus the lower bound, and no
backend is held longer than the upper bound between its stamp and its
record.

**Who connects.** The engine tells a client it is authenticated
(`AuthenticationOk`) as soon as its startup is read: the program that runs
it has verified the peer before -- the in-pod socket's peer credentials and
the pod's identity (M5.140) -- and names the pool by that identity, never
by the startup's `user`, which must match it. The engine holds no secret
and checks no password.

**Two crates.** `atomos-pgwire` is PostgreSQL's protocol 3.0 and 3.2 -- the
startup packets, every message read and written, cancel keys up to 256
bytes, counts read unsigned as PostgreSQL reads them (a statement takes up
to 65,535 parameters) -- and the lexer and classifier, with no input or
output: a leaf.
`atomos-pooler` is the engine -- bytes in, actions out, no socket, no clock
-- the carrying, the catalogue's judgement and the fence's decision. The
program that runs the engine, the shared core of the per-node proxies and
their in-pod sockets come with the rows that need them.

## Alternatives considered

- **PgBouncer, or CloudNativePG's Pooler.** Modes that break applications
  silently; no failover without failed requests; protocol 3.0 only; no
  channel binding.
- **Modes, as every pooler has them.** One automatic mode serves every
  application, and pins only the sessions whose state cannot move.
- **State reconstructed from the SQL.** A function, a trigger or a rolled
  back transaction changes settings the SQL does not show; reading the
  state back is exact.
- **libpg_query, PostgreSQL's own parser.** C, a full parser for what needs
  a lexer and statement boundaries, and a second language in the hottest
  path; the lexer is fuzzed and held to PostgreSQL by the oracle tests.
- **`pg_xact_status` alone, as roadmap M5.29 had it.** Wrong exactly when it
  matters, after a promotion that lost the transaction's records.
- **A shared core crate now.** Everything it holds -- the in-pod socket by
  descriptor passing, the peer identity, the leases, the telemetry -- is
  input and output or a later row's; a crate with no consumer would be dead
  code. It comes with the program (M5.139).

## Consequences

- SQL naming a statement prepared through the protocol is rewritten only
  where it is the query's one statement, `EXECUTE` or `DEALLOCATE`, and the
  client has ended its extended-query cycle: in a query of several
  statements, `EXPLAIN EXECUTE`, `CREATE TABLE ... AS EXECUTE`, or between
  a `Parse` and its `Sync`, it fails with `26000` where PostgreSQL runs it.
  A `Parse` under the name of a statement prepared by SQL succeeds where
  PostgreSQL refuses it (`42P05`). Where the pooler prepares the statement
  an `EXECUTE` names and the text no longer parses, the client is told the
  `Parse`'s error and then `26000`, where PostgreSQL tells one error.
- A `LISTEN` refused in a failed transaction pins the session all the same.
- The oracle tests hold the pooler to PostgreSQL 17, Debian's, pinned
  (decision 0077); atomos runs PostgreSQL 18 under CloudNativePG, and
  protocol 3.2 exists from 18 on. Debian 13 packages no PostgreSQL 18, and
  the oracles are Debian's: protocol 3.2, the catalogue query and the
  reading back meet PostgreSQL 18 first in M5.147's stage-3 claims, on the
  images CloudNativePG runs.

- An application connects to the pooler as it would to PostgreSQL and needs
  no mode, no driver setting and no knowledge of the pool. Sessions that
  hold locks, listen or use temporary objects keep a connection each.
- A placeholder setting once made on a connection cannot be forgotten by
  PostgreSQL: another session reads it reset, empty, where a connection of
  its own would not know the name. The oracle test states it.
- A sequence's session value (`currval`, `lastval`) is not carried: a
  session lent another connection is told `55000`, as after `DISCARD
  SEQUENCES`.
- Every query that may drop every prepared statement holds the session's
  pipeline until it is answered.
- A setting a client gave in its startup packet is made with `set_config`,
  so `RESET` returns it to the connection's default; on a connection of its
  own, `RESET` returns it to the client's value. Carrying it as the
  connection's own default needs a connection per set of startup values,
  which the pool does not open (roadmap M5.139).
- A change of the catalogue made outside every pool of the node is judged
  from the moment its notification arrives: a session that calls a new
  sensitive function between the change's commit and the notification is
  not pinned. The program listens on every database's channel and reads
  every catalogue again when its listening connection is made again
  (M5.139), since notifications sent meanwhile are lost.
- The session's state is read back under the session's own settings, its
  statement timeout among them: `SET LOCAL statement_timeout` before the
  reading would be read back as the session's own (an oracle test reads
  `statement_timeout` 0 back where the session set 5 s). The reading is a few
  hundred rows of memory; a statement timeout that cuts it off ends the
  session (`57P01`).
- The engine is driven whole by the tests and the fuzz target
  `drive_pooler_engine`; the lexer by `lex_sql`, the protocol by
  `read_pgwire_startup` and `read_pgwire_messages`.
