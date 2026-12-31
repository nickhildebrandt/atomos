// SPDX-License-Identifier: Apache-2.0

//! The pooler held to PostgreSQL 17 itself, as Debian packages it, pinned
//! and laid over the machine's (decision 0077): the engine's replay, its
//! reading back and its statements' names against a real server; the
//! catalogue query read and judged on a database with functions of its
//! own; and the fence's probe on every status a transaction id can have.

mod common;

use std::collections::BTreeSet;

use atomos_pgwire::classifier::Pin;
use atomos_pgwire::frontend;
use atomos_pooler::carry;
use atomos_pooler::catalogue::{self, Catalogue, Opaque, Row};
use atomos_pooler::engine::SessionId;
use atomos_pooler::fence::{self, Status};
use atomos_testkit_oracles::postgres::{Connection, Postgres, SUPERUSER, rows};

use common::oracle::{Pooled, prepared};
use common::{codes, logged_in, pool, values};

/// The catalogue as the pooler reads it on `owner`, judged.
fn judged(owner: &mut Connection) -> Catalogue {
    let said = owner.query(catalogue::QUERY);
    assert_eq!(
        codes(&said),
        Vec::<String>::new(),
        "the catalogue query runs"
    );
    let read: Vec<Row> = rows(&said)
        .iter()
        .map(|row| {
            let values: Vec<Option<&[u8]>> = row.iter().map(Option::as_deref).collect();
            Row::read(&values).unwrap_or_else(|| panic!("a row of the catalogue reads: {row:?}"))
        })
        .collect();
    Catalogue::of(&read)
}

/// A session's settings, role and statements, carried between sessions
/// that share one connection.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn postgresql_holds_what_each_session_carried_and_nothing_of_another_s() {
    let server = Postgres::start();
    prepared(&server);
    let mut pooled = Pooled::new(&server);
    assert!(logged_in(&pooled.start(1)), "{}", server.logs());
    assert!(logged_in(&pooled.start(2)));
    let show = |pooled: &mut Pooled<'_>, id: u64, name: &str| -> String {
        values(&pooled.query(id, &format!("SHOW {name}")))[0].clone()
    };

    pooled.query(
        1,
        "SET work_mem = '8MB'; SET app.tenant = 'acme'; SET ROLE reader",
    );
    assert_eq!(show(&mut pooled, 2, "work_mem"), "4MB");
    assert_eq!(
        values(&pooled.query(2, "SELECT current_user")),
        ["app_runtime"]
    );
    // PostgreSQL cannot forget a placeholder once a session on the
    // connection made it: another session reads it reset, empty, where a
    // connection of its own would not know the name.
    assert_eq!(show(&mut pooled, 2, "app.tenant"), "");
    assert_eq!(show(&mut pooled, 1, "work_mem"), "8MB");
    assert_eq!(show(&mut pooled, 1, "app.tenant"), "acme");
    assert_eq!(values(&pooled.query(1, "SELECT current_user")), ["reader"]);
    pooled.query(1, "RESET ROLE; RESET app.tenant");
    assert_eq!(show(&mut pooled, 2, "work_mem"), "4MB");
    assert_eq!(
        values(&pooled.query(1, "SELECT current_user")),
        ["app_runtime"]
    );
    assert_eq!(
        show(&mut pooled, 1, "app.tenant"),
        "",
        "a placeholder reset is empty"
    );

    // Statements prepared by SQL go with their session.
    pooled.query(1, "PREPARE answer AS SELECT 42");
    assert_eq!(codes(&pooled.query(2, "EXECUTE answer")), ["26000"]);
    assert_eq!(values(&pooled.query(1, "EXECUTE answer")), ["42"]);
    pooled.query(2, "PREPARE answer AS SELECT 7");
    assert_eq!(values(&pooled.query(1, "EXECUTE answer")), ["42"]);
    assert_eq!(values(&pooled.query(2, "EXECUTE answer")), ["7"]);

    // A statement prepared in a query string with others is prepared
    // again alone: what else the string did is not done twice.
    pooled.query(1, "CREATE TABLE marks (n int)");
    pooled.query(
        1,
        "INSERT INTO marks VALUES (1); PREPARE tally AS SELECT count(*) FROM marks",
    );
    assert_eq!(values(&pooled.query(2, "SELECT 1")), ["1"]);
    assert_eq!(values(&pooled.query(1, "EXECUTE tally")), ["1"]);
    assert_eq!(
        values(&pooled.query(2, "SELECT count(*) FROM marks")),
        ["1"]
    );

    // Statements prepared through the protocol, under the pooler's names.
    let cycle = |name: &str, sql: &str| {
        let mut bytes = frontend::write_parse(name.as_bytes(), sql.as_bytes(), &[]);
        bytes.extend(frontend::write_bind(b"", name.as_bytes(), b"\0\0\0\0\0\0"));
        bytes.extend(frontend::write_execute(b"", 0));
        bytes.extend(frontend::write_sync());
        bytes
    };
    assert_eq!(
        values(&pooled.ask(1, &cycle("s", "SELECT 'first'"))),
        ["first"]
    );
    assert_eq!(
        values(&pooled.ask(2, &cycle("s", "SELECT 'second'"))),
        ["second"]
    );
    assert_eq!(
        values(&pooled.ask(1, &cycle("t", "SELECT 'first'"))),
        ["first"]
    );
    assert_eq!(
        codes(&pooled.ask(1, &cycle("s", "SELECT 'again'"))),
        ["42P05"]
    );

    // A sequence's value for the session is not carried: it is discarded
    // where the connection changes hands.
    pooled.query(1, "CREATE SEQUENCE counted");
    assert_eq!(values(&pooled.query(1, "SELECT nextval('counted')")), ["1"]);
    assert_eq!(
        codes(&pooled.query(2, "SELECT currval('counted')")),
        ["55000"]
    );

    // The pooler's own statements are not the session's to name.
    assert_eq!(
        codes(&pooled.query(1, "DEALLOCATE \"atomos/1\"")),
        ["42939"]
    );
    assert!(pooled.closed.contains(&SessionId(1)));
    server.stop();
}

/// The catalogue query, read on a database whose functions take a lock,
/// call one that does, or do neither; an aggregate, an operator over a
/// built-in that takes a lock, and a default that takes one; read under a
/// statement timeout the session set; and the event trigger that tells of
/// every change.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn postgresql_s_catalogue_is_read_and_judged() {
    let server = Postgres::start();
    prepared(&server);
    let (mut owner, _) = server.connect(&pool().role, &pool().database);
    for sql in [
        "CREATE FUNCTION take_turn() RETURNS void LANGUAGE plpgsql AS \
         $$BEGIN PERFORM pg_advisory_lock(1); END$$",
        "CREATE FUNCTION in_turn() RETURNS void LANGUAGE sql AS $$SELECT take_turn()$$",
        "CREATE FUNCTION plus_one(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1 + 1'",
        "CREATE FUNCTION two() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT plus_one(1); END",
        "CREATE FUNCTION tenant(text) RETURNS text LANGUAGE plpgsql AS \
         $$BEGIN EXECUTE 'SET app.tenant = ' || quote_literal($1); RETURN $1; END$$",
        "CREATE FUNCTION add(int, int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1 + $2'",
        "CREATE AGGREGATE total(int) (sfunc = add, stype = int)",
    ] {
        assert_eq!(codes(&owner.query(sql)), Vec::<String>::new(), "{sql}");
    }
    let catalogue = judged(&mut owner);
    assert_eq!(
        catalogue
            .sensitive
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["in_turn", "take_turn", "tenant"]
    );
    assert_eq!(
        catalogue
            .changing
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["tenant"],
        "SQL built at run time may change the catalogue"
    );
    assert_eq!(catalogue.opaque, None);

    // The pooler's query runs under no timeout of the session's, and leaves
    // the session's own as it was.
    // The session's state, though, is read under its own settings: a
    // timeout set aside for the reading would be read back as the
    // session's own.
    owner.query("SET statement_timeout = '5s'");
    let snapshot = String::from_utf8(carry::snapshot(&BTreeSet::new())).unwrap();
    let read = owner.query(&format!("SET LOCAL statement_timeout = 0; {snapshot}"));
    assert!(
        rows(&read)
            .iter()
            .any(|row| row[1].as_deref() == Some(&b"statement_timeout"[..])
                && row[2].as_deref() == Some(&b"0"[..])),
        "{read:?}"
    );
    owner.query("SET statement_timeout = '1ms'");
    assert_eq!(judged(&mut owner).opaque, None);
    assert_eq!(values(&owner.query("SHOW statement_timeout")), ["1ms"]);
    owner.query("RESET statement_timeout");

    owner.query(
        "CREATE OPERATOR ### (function = pg_catalog.pg_advisory_lock, leftarg = int4, rightarg = int4)",
    );
    assert_eq!(
        judged(&mut owner).opaque,
        Some(Opaque::Implicit("advisory-lock".to_owned())),
        "an operator over a built-in that takes a lock"
    );
    owner.query("DROP OPERATOR ### (int4, int4)");

    // Every change of the catalogue, by any role, is told on the channel.
    let (mut superuser, _) = server.connect(SUPERUSER, &pool().database);
    assert_eq!(
        codes(&superuser.query(catalogue::EVENT_TRIGGER)),
        Vec::<String>::new()
    );
    superuser.query(&format!("LISTEN {}", catalogue::CHANNEL));
    owner.query("CREATE FUNCTION later() RETURNS int LANGUAGE sql AS 'SELECT 1'");
    let told = superuser.query("SELECT 1");
    assert!(
        told.iter()
            .any(|(tag, body)| *tag == b'A' && body.ends_with(b"atomos_catalogue\0app\0")),
        "{told:?}"
    );

    owner.query("CREATE TABLE turns (held boolean DEFAULT pg_try_advisory_lock(7))");
    assert!(
        matches!(judged(&mut owner).opaque, Some(Opaque::Implicit(_))),
        "a default that takes a lock makes the database opaque"
    );
    server.stop();
}

/// The catalogue read whole, a name beyond ASCII among it, an aggregate
/// read by its support functions, and the one routine of PostgreSQL's
/// listed modules that sets a setting named; and two forms that leave
/// state behind, as the classifier reads them.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn postgresql_s_catalogue_is_read_whole() {
    let server = Postgres::start();
    prepared(&server);
    let (mut superuser, _) = server.connect(SUPERUSER, &pool().database);
    let (mut owner, _) = server.connect(&pool().role, &pool().database);
    assert_eq!(
        codes(&superuser.query("CREATE EXTENSION pg_trgm")),
        Vec::<String>::new()
    );
    for sql in [
        "CREATE AGGREGATE tenant_agg(text, boolean) \
         (sfunc = pg_catalog.set_config, stype = text, initcond = 'app.tenant')",
        "CREATE FUNCTION \"gr\u{f6}\u{df}e\"() RETURNS int LANGUAGE sql AS 'SELECT 1'",
    ] {
        assert_eq!(codes(&owner.query(sql)), Vec::<String>::new(), "{sql}");
    }
    // What the aggregate does, as the catalogue says it.
    assert_eq!(
        values(&owner.query("SELECT tenant_agg('acme', false); SHOW app.tenant")),
        ["acme", "acme"]
    );
    assert_eq!(
        values(&owner.query("SELECT set_limit(0.1); SELECT source FROM pg_settings WHERE name = 'pg_trgm.similarity_threshold'")),
        ["0.1", "session"],
        "pg_trgm's set_limit sets a setting of the session"
    );

    // `SELECT ... INTO LOCAL TEMP` makes a temporary table, and `SET
    // local.name` sets a setting of the session.
    let left = "SELECT 1 AS a INTO LOCAL TEMP kept; SET local.tenant = 'acme'";
    assert_eq!(codes(&owner.query(left)), Vec::<String>::new());
    assert_eq!(
        values(&owner.query(
            "SELECT relpersistence::text FROM pg_class WHERE relname = 'kept'; SHOW local.tenant"
        )),
        ["t", "acme"]
    );
    let effects = atomos_pgwire::classifier::effects_of(left.as_bytes());
    assert!(
        effects
            .pins
            .contains(&atomos_pgwire::classifier::Pin::TemporaryObject)
            && effects.settings.contains("local.tenant"),
        "{effects:?}"
    );

    let said = owner.query(catalogue::QUERY);
    assert_eq!(codes(&said), Vec::<String>::new());
    let read: Vec<Row> = rows(&said)
        .iter()
        .map(|row| {
            let values: Vec<Option<&[u8]>> = row.iter().map(Option::as_deref).collect();
            Row::read(&values).unwrap_or_else(|| panic!("a row of the catalogue reads: {row:?}"))
        })
        .collect();
    assert!(
        read.iter()
            .any(|row| matches!(row, Row::Routine { name, .. } if name == "gr\u{f6}\u{df}e")),
        "a name beyond ASCII comes in UTF-8"
    );
    let catalogue = Catalogue::of(&read);
    assert!(
        catalogue.sensitive.contains("tenant_agg") && catalogue.sensitive.contains("set_limit"),
        "{catalogue:?}"
    );
    assert!(
        catalogue::EXTENSION_SETTERS
            .iter()
            .all(|name| catalogue.sensitive.contains(*name))
    );
    server.stop();
}

/// Why a session's SQL is read as UTF-8 alone: in SJIS the bytes 0x95
/// 0x5C are one character, and a string the classifier reads to its last
/// quote ends for the server at the first, the rest of it run as SQL. And
/// why `backslash_quote` needs nothing of the pooler: off, it refuses the
/// query the classifier reads otherwise.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn postgresql_reads_sql_in_another_encoding_otherwise() {
    let server = Postgres::start();
    prepared(&server);
    let (mut owner, _) = server.connect(&pool().role, &pool().database);
    let hidden: &[u8] = b"SELECT E'\x95\\'; LISTEN hidden; -- '";
    let effects = atomos_pgwire::classifier::effects_of(hidden);
    assert!(
        effects.pins.is_empty(),
        "read as UTF-8, one string and nothing that pins: {effects:?}"
    );
    assert_eq!(
        codes(&owner.query("SET client_encoding = 'SJIS'")),
        Vec::<String>::new()
    );
    owner.send(&frontend::write_query(hidden));
    assert_eq!(codes(&owner.until_ready()), Vec::<String>::new());
    assert_eq!(
        values(&owner.query("SELECT pg_listening_channels()")),
        ["hidden"],
        "read as SJIS, the LISTEN ran"
    );
    assert!(
        atomos_pgwire::classifier::effects_of(b"SET client_encoding = 'SJIS'").foreign_encoding,
        "and so the pooler refuses the encoding before it is set"
    );
    // A backslash before a quote reads one way or the other, never a
    // third: refused outright where `backslash_quote` is off, nothing of
    // the query run.
    owner.query("RESET client_encoding; SET backslash_quote = off");
    let quoted: &[u8] = b"SELECT E'a\\'; LISTEN quoted; -- '";
    owner.send(&frontend::write_query(quoted));
    assert_eq!(codes(&owner.until_ready()), ["22P06"]);
    assert_eq!(
        values(&owner.query("SELECT pg_listening_channels()")),
        ["hidden"]
    );
    server.stop();
}

/// The pooler reads no SQL in another encoding than UTF-8, against
/// PostgreSQL itself: a default of the role's does not reach the pooler's
/// connections, a change the classifier cannot see ends the session before
/// what follows it runs, and one inside an extended-query cycle -- which
/// the server never reports, undone at the `Sync` -- pins for the
/// session's life, `DISCARD ALL` or not.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn the_pooler_reads_no_sql_in_another_encoding() {
    let server = Postgres::start();
    prepared(&server);
    let (mut owner, _) = server.connect(&pool().role, &pool().database);
    // A role may set its own default, and a connection that does not ask
    // for an encoding starts in it.
    owner.query("ALTER ROLE CURRENT_USER SET client_encoding = 'SJIS'");
    let (_, reported) = server.connect(&pool().role, &pool().database);
    assert!(reported.contains(&(b"client_encoding".to_vec(), b"SJIS".to_vec())));
    let mut pooled = Pooled::new(&server);
    assert!(logged_in(&pooled.start(1)), "{}", server.logs());
    assert_eq!(
        values(&pooled.query(1, "RESET client_encoding; SHOW client_encoding")),
        ["UTF8"],
        "the pooler's startup goes over the role's default, RESET too"
    );
    // A setting named at run time, then SQL the classifier reads as one
    // string: the session ends before the second query is read.
    let mut bytes = frontend::write_query(
        b"SELECT set_config(pg_catalog.lower('CLIENT_ENCODING'), 'SJIS', false)",
    );
    bytes.extend(frontend::write_query(
        b"SELECT E'\x95\\'; CREATE TABLE hidden (); -- '",
    ));
    assert_eq!(codes(&pooled.ask(1, &bytes)), ["0A000"]);
    assert!(pooled.closed.contains(&SessionId(1)));
    assert_eq!(
        values(&owner.query("SELECT pg_catalog.to_regclass('hidden') IS NULL")),
        ["t"],
        "what followed never ran"
    );
    // The same, local, in one extended-query cycle: undone at its Sync and
    // never reported, so the next statement runs as SJIS reads it.
    assert!(logged_in(&pooled.start(2)));
    let mut bytes = Vec::new();
    for sql in [
        &b"SELECT set_config(pg_catalog.lower('CLIENT_ENCODING'), 'SJIS', true)"[..],
        b"SELECT E'\x95\\', pg_advisory_lock(42) -- '",
    ] {
        bytes.extend(frontend::write_parse(b"", sql, &[]));
        bytes.extend(frontend::write_bind(b"", b"", b"\0\0\0\0\0\0"));
        bytes.extend(frontend::write_execute(b"", 0));
    }
    bytes.extend(frontend::write_sync());
    assert_eq!(codes(&pooled.ask(2, &bytes)), Vec::<String>::new());
    assert_eq!(
        values(
            &owner.query("SELECT objid::text FROM pg_catalog.pg_locks WHERE locktype = 'advisory'")
        ),
        ["42"],
        "the lock the classifier read as a string was taken"
    );
    pooled.query(2, "DISCARD ALL");
    assert!(
        pooled
            .engine
            .pins(SessionId(2))
            .is_some_and(|pins| pins.contains(&Pin::DynamicSetting)),
        "what ran unread keeps the connection with its session"
    );
    // A function's own SET LOCAL of the client encoding, which keeps no
    // setting, and a view of pg_settings, which PostgreSQL updates in its
    // place and so sets the encoding no statement names.
    owner.query(
        "CREATE FUNCTION encoding() RETURNS void LANGUAGE sql AS \
         $$SET LOCAL client_encoding = 'SJIS'$$",
    );
    assert!(judged(&mut owner).sensitive.contains("encoding"));
    owner.query("CREATE VIEW settings AS SELECT name, setting FROM pg_settings");
    let updated = owner.query(
        "BEGIN; UPDATE settings SET setting = 'SJIS' WHERE name = 'client_encoding'; \
         SHOW client_encoding",
    );
    assert_eq!(codes(&updated), Vec::<String>::new(), "{updated:?}");
    assert_eq!(
        values(&updated).last().map(String::as_str),
        Some("SJIS"),
        "the view updated in pg_settings' place"
    );
    owner.query("ROLLBACK");
    assert_eq!(
        judged(&mut owner).opaque,
        Some(Opaque::Implicit("pg_settings".to_owned()))
    );
    owner.query("DROP VIEW settings");

    owner.query("ALTER ROLE CURRENT_USER RESET client_encoding");
    server.stop();
}

/// A client in a C or POSIX locale -- `psql`'s `auto` there asks for
/// `SQL_ASCII` -- served on a UTF-8 database: nothing converted, its bytes
/// checked as UTF-8, so what is not UTF-8 is refused and runs nothing.
/// Every other encoding stays refused.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn a_client_in_a_c_locale_is_served_as_utf_8() {
    let server = Postgres::start();
    prepared(&server);
    let mut pooled = Pooled::new(&server);
    let said = pooled.start_with(1, &[("client_encoding", "SQL_ASCII")]);
    assert!(logged_in(&said), "{}", server.logs());
    assert!(
        said.iter()
            .any(|(tag, body)| *tag == b'S' && body.as_slice() == b"client_encoding\0SQL_ASCII\0"),
        "{said:?}"
    );
    assert_eq!(
        values(&pooled.query(1, "SELECT 'gr\u{f6}\u{df}e'")),
        ["gr\u{f6}\u{df}e"],
        "UTF-8 in, UTF-8 out"
    );
    let hidden = frontend::write_query(b"SELECT E'\x95\\'; LISTEN hidden; -- '");
    assert_eq!(
        codes(&pooled.ask(1, &hidden)),
        ["22021"],
        "a byte that is not UTF-8 refused"
    );
    assert_eq!(
        values(&pooled.query(1, "SELECT count(*) FROM pg_listening_channels()")),
        ["0"],
        "nothing of it ran"
    );
    let said = pooled.start_with(2, &[("client_encoding", "LATIN1")]);
    assert_eq!(codes(&said), ["0A000"]);
    server.stop();
}

/// The fence's probe on a transaction that committed, one that rolled
/// back, one still running and an id not yet handed out.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn postgresql_answers_the_fence_s_probe_for_every_status() {
    let server = Postgres::start();
    let (mut asked, _) = server.connect(SUPERUSER, "postgres");
    let (mut running, _) = server.connect(SUPERUSER, "postgres");
    let xid = |said: &[common::Said]| String::from_utf8(rows(said)[0][0].clone().unwrap()).unwrap();
    // Running, and then passed by one that commits: its id is below the
    // snapshot's xmax, and pg_xact_status is asked about it.
    let open = xid(&running.query("BEGIN; SELECT pg_current_xact_id()"));
    let committed = xid(&asked.query("BEGIN; SELECT pg_current_xact_id(); COMMIT"));
    let aborted = xid(&asked.query("BEGIN; SELECT pg_current_xact_id(); ROLLBACK"));
    let unfinished = (aborted.parse::<u64>().unwrap() + 1_000).to_string();
    let probed = |asked: &mut Connection, id: &str| {
        let said = asked.query_with(fence::PROBE, id);
        assert_eq!(codes(&said), Vec::<String>::new(), "the probe of {id} runs");
        let row = rows(&said).remove(0);
        (
            Status::read(row[0].as_deref()).unwrap_or_else(|| panic!("a status reads: {row:?}")),
            row[1].is_some(),
            row[2].is_some(),
        )
    };
    assert_eq!(
        probed(&mut asked, &committed),
        (Status::Committed, true, false)
    );
    assert_eq!(
        probed(&mut asked, &aborted),
        (Status::Aborted, false, false)
    );
    assert_eq!(
        probed(&mut asked, &open),
        (Status::InProgress, false, false)
    );
    assert_eq!(
        probed(&mut asked, &unfinished),
        (Status::Unfinished, false, false)
    );
    running.query("ROLLBACK");
    server.stop();
}

/// PostgreSQL's bound on each message's length, as the pooler bounds it
/// ([`frontend::longest`]): a message that carries no data is refused one
/// byte past [`frontend::SHORT`] -- the connection closed unanswered, the
/// refusal in the server's log -- and one that carries data is not.
#[test]
#[ignore = "an oracle: needs the pinned PostgreSQL 17, and unshare, and the mechanism stage runs it"]
fn postgresql_bounds_each_message_as_the_pooler_does() {
    let server = Postgres::start();
    let refused = |tag: u8, length: usize| -> bool {
        let (mut connection, _) = server.connect(SUPERUSER, "postgres");
        let process = values(&connection.query("SELECT pg_backend_pid()"))[0].clone();
        if matches!(tag, b'd' | b'c' | b'f') {
            connection.query("CREATE TEMPORARY TABLE copied (line text)");
            connection.send(&frontend::write_query(b"COPY copied FROM STDIN"));
            let mut started = Vec::new();
            while !common::messages(&started)
                .iter()
                .any(|(said, _)| *said == b'G')
            {
                started.extend(connection.receive());
            }
        }
        connection.send(&atomos_pgwire::frame::write(tag, &vec![b'a'; length]));
        if tag == b'd' {
            // Copy data is answered by nothing until the copy ends.
            connection.send(&atomos_pgwire::frame::write(b'c', b""));
        }
        // Whatever the server answers, up to its end of the exchange or of
        // the connection.
        let mut said = Vec::new();
        while !common::messages(&said)
            .iter()
            .any(|(said, _)| matches!(*said, b'E' | b'Z'))
        {
            match connection.try_receive() {
                Some(more) => said.extend(more),
                None => break,
            }
        }
        drop(connection);
        // PostgreSQL logs the refusal (COMMERROR) and tells the client
        // nothing of it. Its log is read by a thread of the harness's, which
        // may not have read the line yet: a mark logged after the exchange
        // ended, once heard, has every line said before it read.
        let mark = format!("atomos bound mark {process} {}", char::from(tag));
        let (mut marking, _) = server.connect(SUPERUSER, "postgres");
        marking.query(&format!("DO $$BEGIN RAISE LOG '{mark}'; END$$"));
        server.hears(&mark);
        server
            .logs()
            .contains(&format!("[{process}] LOG:  invalid message length"))
    };
    for tag in *b"QPBFd" {
        assert!(
            !refused(tag, frontend::SHORT * 2),
            "{} is long",
            char::from(tag)
        );
        assert_eq!(frontend::longest(tag, usize::MAX), usize::MAX);
    }
    for tag in *b"CDEHScf" {
        assert!(
            refused(tag, frontend::SHORT + 1),
            "{} is short",
            char::from(tag)
        );
        assert!(
            !refused(tag, frontend::SHORT),
            "{} takes SHORT",
            char::from(tag)
        );
        assert_eq!(frontend::longest(tag, usize::MAX), frontend::SHORT);
    }
    server.stop();
}
