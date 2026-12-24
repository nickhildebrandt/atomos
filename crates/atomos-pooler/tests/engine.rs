// SPDX-License-Identifier: Apache-2.0

//! The engine between clients and connections that answer as PostgreSQL
//! does ([`common::fake`]): a session's state carried from connection to
//! connection, the state that cannot be carried pinned, the catalogue
//! judged, every way a client, a connection or the pooler's own query
//! fails -- and, over any sequence of requests from several sessions on
//! fewer connections, every session told exactly what a connection of its
//! own would have told it.

mod common;

use atomos_pgwire::backend::Status;
use atomos_pgwire::frontend::{self, Target};
use atomos_pgwire::startup::{CancelKey, Startup, Version};
use atomos_pooler::engine::Limits;
use proptest::prelude::{Just, Strategy, prop_oneof, proptest};

use common::{World, codes, logged_in, pool, tags, values};

/// A simple query.
fn query(sql: &str) -> Vec<u8> {
    frontend::write_query(sql.as_bytes())
}

/// An extended-query cycle: the statement `name` prepared with `sql`,
/// bound, run and synced.
fn cycle(name: &str, sql: &str) -> Vec<u8> {
    let mut bytes = frontend::write_parse(name.as_bytes(), sql.as_bytes(), &[]);
    bytes.extend(run(name));
    bytes
}

/// The statement `name` bound, described, run and synced.
fn run(name: &str) -> Vec<u8> {
    let mut bytes = frontend::write_bind(b"", name.as_bytes(), b"\0\0\0\0\0\0");
    bytes.extend(frontend::write_describe(Target::Portal, b""));
    bytes.extend(frontend::write_execute(b"", 0));
    bytes.extend(frontend::write_sync());
    bytes
}

/// What `SHOW name` tells the client `id`.
fn show(world: &mut World, id: u64, name: &str) -> String {
    values(&world.ask(id, &query(&format!("SHOW {name}"))))[0].clone()
}

mod login {
    use atomos_pgwire::{backend, frontend};
    use atomos_pooler::engine::{PoolKey, SessionId};

    use super::{CancelKey, Startup, Version, World, codes, logged_in, pool, tags};

    #[test]
    fn a_client_is_logged_in_with_its_settings_made() {
        let mut world = World::single();
        let said = world.start(
            1,
            &[
                ("user", "app_runtime"),
                ("database", "app"),
                ("application_name", "shop/web-1"),
            ],
        );
        assert!(logged_in(&said), "{}", tags(&said));
        assert_eq!(
            world
                .server()
                .settings
                .get("application_name")
                .map(String::as_str),
            Some("shop/web-1")
        );
        assert_eq!(world.opened, 1);
    }

    #[test]
    fn startup_options_are_settings() {
        let mut world = World::single();
        let said = world.start(
            1,
            &[(
                "options",
                "-c work_mem=8MB --search-path=app\\ data  -cstatement_timeout=5s ",
            )],
        );
        assert!(logged_in(&said));
        let settings = &world.server().settings;
        assert_eq!(settings.get("work_mem").map(String::as_str), Some("8MB"));
        assert_eq!(
            settings.get("search_path").map(String::as_str),
            Some("app data")
        );
        assert_eq!(
            settings.get("statement_timeout").map(String::as_str),
            Some("5s")
        );
    }

    #[test]
    fn what_the_pooler_does_not_serve_is_refused() {
        let refused = [
            (vec![("user", "other")], "28000"),
            (vec![("database", "other")], "3D000"),
            (vec![("replication", "database")], "0A000"),
            (vec![("options", "-d 5")], "0A000"),
            (vec![("options", "-c")], "0A000"),
            (vec![("options", "-c work_mem")], "0A000"),
        ];
        for (number, (parameters, code)) in refused.into_iter().enumerate() {
            let mut world = World::single();
            let id = number as u64 + 1;
            let said = world.start(id, &parameters);
            assert_eq!(codes(&said), [code], "{parameters:?}");
            assert!(world.closed.contains(&SessionId(id)));
        }
    }

    #[test]
    fn a_version_the_pooler_does_not_speak_is_refused_or_negotiated() {
        let mut world = World::single();
        let key = CancelKey::new(&[1; 32]).unwrap();
        let old = Startup {
            version: Version { major: 2, minor: 0 },
            parameters: Vec::new(),
        };
        world
            .engine
            .client_started(SessionId(1), pool(), &old, 1, &key);
        world.run();
        assert_eq!(codes(&world.read(1)), ["0A000"]);
        let newer = Startup {
            version: Version { major: 3, minor: 9 },
            parameters: vec![("_pq_.atomos.resync".to_owned(), "on".to_owned())],
        };
        world
            .engine
            .client_started(SessionId(2), pool(), &newer, 2, &key);
        world.run();
        let said = world.read(2);
        assert_eq!(said[0].0, b'v');
        assert!(logged_in(&said[1..]));
        let short = Startup {
            version: Version::V3_0,
            parameters: Vec::new(),
        };
        world.engine.client_started(
            SessionId(3),
            PoolKey {
                role: "app_runtime".to_owned(),
                database: "app".to_owned(),
            },
            &short,
            3,
            &key,
        );
        world.run();
        let said = world.read(3);
        let (_, key) = said.iter().find(|(tag, _)| *tag == b'K').unwrap();
        assert_eq!(key.len(), 8, "a 3.0 client is told a four-byte key");
    }

    #[test]
    fn a_setting_the_server_refuses_ends_the_login() {
        let mut world = World::single();
        let said = world.start(1, &[("work_mem", "bad")]);
        assert_eq!(codes(&said), ["57P01"]);
        assert!(world.closed.contains(&SessionId(1)));
        assert_eq!(world.dropped.len(), 1);
    }

    #[test]
    fn a_session_starts_in_an_encoding_read_as_utf_8_alone() {
        for parameters in [
            [("client_encoding", "SJIS")],
            [("client_encoding", "LATIN1")],
            [("options", "-c client_encoding=WIN1252")],
        ] {
            let mut world = World::single();
            let said = world.start(1, &parameters);
            assert_eq!(codes(&said), ["0A000"], "{parameters:?}");
            assert_eq!(world.opened, 0, "refused before a connection is asked for");
        }
        for encoding in ["UTF8", "utf-8", "Unicode"] {
            let mut world = World::single();
            assert!(logged_in(&world.start(1, &[("client_encoding", encoding)])));
        }
        // psql in a C locale: SQL_ASCII, which a UTF-8 database checks as
        // UTF-8. The session is given it, and told it.
        let mut world = World::single();
        let said = world.start(1, &[("client_encoding", "SQL_ASCII")]);
        assert!(logged_in(&said));
        assert!(
            said.iter()
                .any(|(tag, body)| *tag == b'S'
                    && body.as_slice() == b"client_encoding\0SQL_ASCII\0"),
            "{said:?}"
        );
        assert_eq!(
            codes(&world.ask(1, &super::query("SELECT 1"))),
            Vec::<String>::new()
        );
        // A setting the startup names goes over its options', as
        // PostgreSQL takes them, in either order.
        for parameters in [
            [
                ("client_encoding", "UTF8"),
                ("options", "-c client_encoding=SJIS"),
            ],
            [
                ("options", "-c client_encoding=SJIS"),
                ("client_encoding", "UTF8"),
            ],
        ] {
            let mut world = World::single();
            assert!(logged_in(&world.start(1, &parameters)), "{parameters:?}");
        }
        let mut world = World::single();
        let said = world.start(
            1,
            &[
                ("options", "-c client_encoding=SJIS"),
                ("application_name", "a"),
            ],
        );
        assert_eq!(codes(&said), ["0A000"]);
    }

    #[test]
    fn a_connection_in_another_encoding_is_never_used() {
        // Opened otherwise than its pool's startup says, in a default of
        // the role's or the database's: closed as one not opened.
        let mut world = World::single();
        world.reports = vec![("client_encoding", "SQL_ASCII")];
        let said = world.start(1, &[]);
        assert_eq!(codes(&said), ["08006"]);
        let (_, body) = said.iter().find(|(tag, _)| *tag == b'E').unwrap();
        assert!(
            body.windows(11).any(|window| window == b"\"SQL_ASCII\""),
            "{}",
            String::from_utf8_lossy(body)
        );
        assert!(world.closed.contains(&SessionId(1)));
        assert_eq!(world.dropped.len(), 1);
        // One at rest that reports another is closed too.
        let mut world = World::single();
        assert!(logged_in(&world.start(1, &[])));
        let server = *world.servers.keys().next().unwrap();
        world.engine.server_bytes(
            server,
            &backend::write_parameter_status(b"client_encoding", b"LATIN1"),
        );
        world.run();
        assert_eq!(world.dropped, [server]);
        // One to a database in another encoding: there SQL_ASCII would not
        // be read as UTF-8, nor would the catalogue's names.
        let mut world = World::single();
        world.reports = vec![("server_encoding", "LATIN1")];
        let said = world.start(1, &[]);
        assert_eq!(codes(&said), ["08006"]);
        let (_, body) = said.iter().find(|(tag, _)| *tag == b'E').unwrap();
        assert!(
            body.windows(8).any(|window| window == b"\"LATIN1\""),
            "{}",
            String::from_utf8_lossy(body)
        );
        // And the startup it is opened with asks for UTF-8.
        let startup = pool().startup();
        assert_eq!(startup.parameter("client_encoding"), Some("UTF8"));
        assert_eq!(startup.parameter("user"), Some("app_runtime"));
        assert_eq!(startup.parameter("database"), Some("app"));
    }

    #[test]
    fn a_refusal_quotes_what_the_client_asked_for() {
        // A zero byte the caller's startup holds cannot end the message
        // the refusal is written in: what the client asked for is quoted,
        // escaped.
        for (name, code) in [
            ("client_encoding", "0A000"),
            ("user", "28000"),
            ("database", "3D000"),
            ("options", "0A000"),
        ] {
            let mut world = World::single();
            let said = world.start(1, &[(name, "LATIN1\0x")]);
            assert_eq!(codes(&said), [code], "{name}");
            let backend::Message::ErrorResponse(fields) =
                backend::read(said[0].0, &said[0].1).unwrap()
            else {
                unreachable!("refused with an error");
            };
            let message = fields.get(b'M').unwrap_or_default();
            assert!(
                message.windows(4).any(|window| window == b"\\0x\""),
                "{name}: {}",
                String::from_utf8_lossy(message)
            );
        }
    }

    #[test]
    fn sql_that_may_set_another_encoding_is_refused_before_it_runs() {
        // In SJIS, what the classifier reads as one string hides a LISTEN.
        let hidden: &[u8] = b"SELECT E'\x95\\'; LISTEN hidden; -- '";
        for set in [
            "SET client_encoding = 'SJIS'",
            "SET NAMES 'LATIN1'",
            "SET LOCAL client_encoding TO 'BIG5'",
            "SET LOCAL \"CLIENT_ENCODING\" TO 'SJIS'",
            "SELECT set_config('client_encoding', 'GBK', false)",
        ] {
            let mut world = World::single();
            world.start(1, &[]);
            let mut bytes = super::query(set);
            bytes.extend(frontend::write_query(hidden));
            world.send(1, &bytes);
            assert_eq!(codes(&world.read(1)), ["0A000"], "{set}");
            assert!(world.closed.contains(&SessionId(1)));
            assert!(
                !world.sent.iter().any(|(tag, body)| *tag == b'Q'
                    && (body.starts_with(set.as_bytes()) || body.starts_with(hidden))),
                "{set}: neither it nor what follows reaches the server"
            );
        }
        let mut world = World::single();
        world.start(1, &[]);
        let said = world.ask(1, &super::cycle("s", "SET client_encoding = 'EUC_KR'"));
        assert_eq!(codes(&said), ["0A000"], "nor as the text of a Parse");
        for set in [
            "SET client_encoding = 'UTF8'",
            "SET client_encoding = 'SQL_ASCII'",
            "SET NAMES DEFAULT",
            "RESET client_encoding",
        ] {
            let mut world = World::single();
            world.start(1, &[]);
            assert_eq!(
                codes(&world.ask(1, &super::query(set))),
                Vec::<String>::new()
            );
        }
    }

    #[test]
    fn an_encoding_set_unseen_ends_the_session_before_what_follows_is_read() {
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        let mut bytes =
            super::query("SELECT set_config(current_setting('app.which'), 'LATIN1', false)");
        bytes.extend(super::query("SELECT 2"));
        world.send(1, &bytes);
        let sent = |world: &World| {
            world
                .sent
                .iter()
                .any(|(tag, body)| *tag == b'Q' && body.starts_with(b"SELECT 2"))
        };
        assert!(!sent(&world), "what follows waits for the answer");
        let server = *world.servers.keys().next().unwrap();
        world.engine.server_bytes(
            server,
            &backend::write_parameter_status(b"client_encoding", b"LATIN1"),
        );
        world.run();
        world.answer(usize::MAX);
        assert_eq!(codes(&world.read(1)), ["0A000"]);
        assert!(!sent(&world), "and is never read");
        // A function called by its number holds what follows too.
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        let mut bytes = atomos_pgwire::frame::write(b'F', b"\0\0\x03\xe8\0\0\0\0\0\0");
        bytes.extend(super::query("SELECT 2"));
        world.send(1, &bytes);
        assert!(!sent(&world));
        world.answer(usize::MAX);
        assert!(sent(&world));
    }

    #[test]
    fn a_database_that_cannot_be_reached_ends_the_waiting_sessions() {
        let mut world = World::single();
        world.unreachable = true;
        let said = world.start(1, &[]);
        assert_eq!(codes(&said), ["08006"]);
        world.engine.server_failed(&PoolKey {
            role: "nobody".to_owned(),
            database: "none".to_owned(),
        });
    }
}

mod carried {
    use std::collections::BTreeSet;

    use atomos_pgwire::classifier::Pin;
    use atomos_pgwire::frontend::{self, Target};
    use atomos_pooler::engine::SessionId;

    use super::{World, codes, cycle, query, run, show, tags, values};

    #[test]
    fn a_setting_goes_with_its_session_and_no_further() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        assert_eq!(
            tags(&world.ask(1, &query("SET work_mem = '8MB'; SET app.tenant = 'acme'"))),
            "C C Z"
        );
        assert_eq!(show(&mut world, 2, "work_mem"), "default");
        assert_eq!(show(&mut world, 2, "app.tenant"), "default");
        assert_eq!(show(&mut world, 1, "work_mem"), "8MB");
        assert_eq!(show(&mut world, 1, "app.tenant"), "acme");
        assert_eq!(world.opened, 1, "both sessions shared one connection");
    }

    #[test]
    fn a_session_in_sql_ascii_shares_a_connection_with_one_in_utf_8() {
        let mut world = World::single();
        world.start(1, &[("client_encoding", "SQL_ASCII")]);
        world.start(2, &[]);
        for _ in 0..2 {
            assert_eq!(show(&mut world, 1, "client_encoding"), "SQL_ASCII");
            assert_eq!(show(&mut world, 2, "client_encoding"), "default");
        }
        assert!(world.closed.is_empty());
        assert_eq!(world.opened, 1, "both sessions shared one connection");
    }

    #[test]
    fn a_reported_setting_is_told_only_where_it_changed_for_the_client() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        let said = world.ask(1, &query("SET timezone = 'Europe/Berlin'"));
        assert_eq!(tags(&said), "S C Z");
        let said = world.ask(2, &query("SELECT 1"));
        assert_eq!(
            tags(&said),
            "C Z",
            "the connection's own reset of the time zone is the client's value already"
        );
        let said = world.ask(1, &query("SELECT 1"));
        assert_eq!(tags(&said), "C Z");
    }

    #[test]
    fn a_statement_prepared_through_the_protocol_follows_its_session() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        assert_eq!(
            tags(&world.ask(1, &cycle("s1", "SHOW work_mem"))),
            "1 2 n D C Z"
        );
        assert_eq!(
            tags(&world.ask(2, &cycle("s1", "SHOW work_mem"))),
            "1 2 n D C Z",
            "the connection's cached statement answered"
        );
        assert_eq!(tags(&world.ask(1, &run("s1"))), "2 n D C Z");
        assert_eq!(codes(&world.ask(1, &cycle("s1", "SELECT 2"))), ["42P05"]);
        let mut closed = frontend::write_close(Target::Statement, b"s1");
        closed.extend(frontend::write_sync());
        assert_eq!(tags(&world.ask(1, &closed)), "3 Z");
        assert_eq!(codes(&world.ask(1, &run("s1"))), ["26000"]);
        assert_eq!(tags(&world.ask(2, &run("s1"))), "2 n D C Z");
        let names: Vec<_> = world.server().statements.keys().cloned().collect();
        assert_eq!(names, [b"atomos/1".to_vec()]);
    }

    #[test]
    fn a_statement_prepared_elsewhere_is_prepared_again_on_another_connection() {
        let mut world = World::new(atomos_pooler::engine::Limits {
            connections: 2,
            ..atomos_pooler::engine::Limits::DEFAULT
        });
        world.start(1, &[]);
        world.ask(1, &query("BEGIN"));
        world.start(2, &[]);
        assert_eq!(world.opened, 2);
        assert_eq!(
            tags(&world.ask(2, &cycle("mine", "SHOW work_mem"))),
            "1 2 n D C Z"
        );
        world.ask(2, &query("BEGIN"));
        world.ask(1, &query("COMMIT"));
        assert_eq!(
            tags(&world.ask(1, &cycle("mine", "SHOW work_mem"))),
            "1 2 n D C Z"
        );
        world.ask(2, &query("COMMIT"));
        world.ask(1, &query("BEGIN"));
        assert_eq!(
            tags(&world.ask(2, &run("mine"))),
            "2 n D C Z",
            "prepared again on the other connection, unseen"
        );
    }

    #[test]
    fn the_unnamed_statement_is_the_session_s_own() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        assert_eq!(
            tags(&world.ask(1, &cycle("", "SHOW work_mem"))),
            "1 2 n D C Z"
        );
        assert_eq!(
            codes(&world.ask(2, &run(""))),
            ["26000"],
            "another session's unnamed statement is not this one's"
        );
        assert_eq!(
            tags(&world.ask(1, &run(""))),
            "2 n D C Z",
            "prepared again where the connection lost it"
        );
        world.ask(1, &query("SELECT 1"));
        assert_eq!(
            codes(&world.ask(1, &run(""))),
            ["26000"],
            "a simple query drops the unnamed statement"
        );
        let mut closed = frontend::write_parse(b"", b"SHOW a", &[]);
        closed.extend(frontend::write_close(Target::Statement, b""));
        closed.extend(frontend::write_sync());
        assert_eq!(tags(&world.ask(1, &closed)), "1 3 Z");
        assert_eq!(codes(&world.ask(1, &run(""))), ["26000"]);
    }

    #[test]
    fn a_statement_described_before_it_is_bound_is_prepared_first() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        world.ask(1, &cycle("d", "SHOW x"));
        world.ask(2, &query("DISCARD ALL"));
        let mut described = frontend::write_describe(Target::Statement, b"d");
        described.extend(frontend::write_describe(Target::Statement, b"none"));
        described.extend(frontend::write_sync());
        let said = world.ask(1, &described);
        assert_eq!(tags(&said), "t n E Z");
    }

    #[test]
    fn statements_prepared_by_sql_follow_their_session() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        assert_eq!(tags(&world.ask(1, &query("PREPARE q AS SELECT 42"))), "C Z");
        assert_eq!(codes(&world.ask(2, &query("EXECUTE q"))), ["26000"]);
        assert_eq!(
            values(&world.ask(1, &query("EXECUTE q"))),
            ["PREPARE q AS SELECT 42"]
        );
        assert_eq!(tags(&world.ask(1, &query("DEALLOCATE q"))), "C Z");
        assert_eq!(codes(&world.ask(1, &query("EXECUTE q"))), ["26000"]);
        world.ask(2, &query("PREPARE q AS SELECT 7"));
        world.ask(1, &query("PREPARE q AS SELECT 8"));
        assert_eq!(
            values(&world.ask(2, &query("EXECUTE q"))),
            ["PREPARE q AS SELECT 7"]
        );
        assert_eq!(
            values(&world.ask(1, &query("EXECUTE q"))),
            ["PREPARE q AS SELECT 8"]
        );
    }

    #[test]
    fn a_statement_whose_query_string_cannot_be_divided_pins() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        world.ask(1, &query("SELECT '\\'; PREPARE q AS SELECT 2; --'"));
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.iter().copied().collect::<Vec<_>>()),
            Some(vec![Pin::UndividedStatement])
        );
        assert_eq!(
            values(&world.ask(1, &query("EXECUTE q"))),
            ["PREPARE q AS SELECT 2"]
        );
        world.ask(1, &query("DISCARD ALL"));
        assert_eq!(world.engine.pins(SessionId(1)).map(BTreeSet::len), Some(0));
        assert_eq!(tags(&world.ask(2, &query("SELECT 1"))), "C Z");
    }

    #[test]
    fn discarding_everything_clears_what_the_session_carried() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("SET work_mem = '8MB'"));
        world.ask(1, &cycle("s", "SHOW a"));
        world.ask(1, &query("DEALLOCATE ALL"));
        assert_eq!(codes(&world.ask(1, &run("s"))), ["26000"]);
        world.ask(1, &cycle("s", "SHOW a"));
        assert_eq!(tags(&world.ask(1, &query("DISCARD ALL"))), "C Z");
        assert_eq!(show(&mut world, 1, "work_mem"), "default");
        assert_eq!(codes(&world.ask(1, &run("s"))), ["26000"]);
    }
}

mod pinned {
    use std::collections::BTreeSet;

    use atomos_pgwire::classifier::Pin;
    use atomos_pooler::engine::{Limits, SessionId};

    use super::{World, codes, common, query, tags};

    #[test]
    fn a_listening_session_keeps_its_connection_until_it_discards_everything() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        assert_eq!(tags(&world.ask(1, &query("LISTEN jobs"))), "C Z");
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.iter().copied().collect::<Vec<_>>()),
            Some(vec![Pin::Listen])
        );
        assert_eq!(
            tags(&world.ask(2, &query("SELECT 1"))),
            "",
            "the other session waits for the one connection"
        );
        assert_eq!(tags(&world.ask(1, &query("DISCARD ALL"))), "C Z");
        assert_eq!(
            tags(&world.read(2)),
            "C Z",
            "and is served once it is given back"
        );
    }

    #[test]
    fn discarding_everything_keeps_what_it_does_not_undo() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("LOAD 'auto_explain'"));
        world.ask(1, &query("LISTEN jobs"));
        assert_eq!(tags(&world.ask(1, &query("DISCARD ALL"))), "C Z");
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.iter().copied().collect::<Vec<_>>()),
            Some(vec![Pin::Load]),
            "a library loaded stays loaded; the channel listened to is gone"
        );
    }

    #[test]
    fn discarding_everything_keeps_a_setting_named_at_run_time() {
        // It may have been the client encoding, under which what followed
        // in its extended-query cycle ran as the pooler did not read it.
        for sql in [
            "SELECT set_config(current_setting('app.which'), 'x', true)",
            "UPDATE pg_settings SET setting = 'x' WHERE name = current_setting('app.which')",
        ] {
            let mut world = World::single();
            world.start(1, &[]);
            world.ask(1, &query(sql));
            assert_eq!(tags(&world.ask(1, &query("DISCARD ALL"))), "C Z");
            assert_eq!(
                world
                    .engine
                    .pins(SessionId(1))
                    .map(|pins| pins.iter().copied().collect::<Vec<_>>()),
                Some(vec![Pin::DynamicSetting]),
                "{sql}"
            );
        }
    }

    #[test]
    fn a_notification_and_a_notice_reach_the_session_that_holds_the_connection() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("LISTEN jobs"));
        let server = *world.servers.keys().next().unwrap();
        world.engine.server_bytes(
            server,
            &atomos_pgwire::frame::write(b'A', b"\0\0\0\x07jobs\0new\0"),
        );
        world.run();
        assert_eq!(tags(&world.read(1)), "A");
        assert_eq!(tags(&world.ask(1, &query("NOTICE"))), "N C Z");
    }

    #[test]
    fn a_notification_among_the_pooler_s_own_answers_reaches_the_session() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("LISTEN jobs"));
        world.holding = true;
        world.send(1, &query("SET work_mem = '1MB'"));
        world.answer(1);
        assert_eq!(tags(&world.read(1)), "C Z");
        assert_eq!(world.held.len(), 1, "the pooler's reading back is owed");
        let server = *world.servers.keys().next().unwrap();
        world.engine.server_bytes(
            server,
            &atomos_pgwire::frame::write(b'A', b"\0\0\0\x07jobs\0new\0"),
        );
        world.engine.server_bytes(
            server,
            &atomos_pgwire::frame::write(b'N', b"SNOTICE\0Mmind\0\0"),
        );
        world.run();
        assert_eq!(
            tags(&world.read(1)),
            "A",
            "the notification is the session's; the notice is the pooler's"
        );
        world.answer(usize::MAX);
        assert_eq!(tags(&world.read(1)), "");
    }

    #[test]
    fn a_function_that_takes_a_lock_pins_by_the_catalogue() {
        let mut world = World::single();
        world.catalogue = Some(vec![row(
            &["routine", "16384", "take_turn", "plpgsql", "false"],
            Some("BEGIN PERFORM pg_advisory_lock(1); END"),
        )]);
        world.start(1, &[]);
        world.ask(1, &query("SELECT take_turn()"));
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.contains(&Pin::Opaque)),
            Some(true)
        );
        world.start(2, &[]);
        assert_eq!(tags(&world.read(2)), "");
    }

    #[test]
    fn every_session_of_an_opaque_database_keeps_its_connection() {
        let mut world = World::single();
        world.catalogue = Some(vec![row(&["implicit"], Some("pg_try_advisory_lock(42)"))]);
        world.start(1, &[]);
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.contains(&Pin::Opaque)),
            Some(true)
        );
        let catalogue = world.engine.catalogue(&super::pool().database).unwrap();
        assert!(catalogue.opaque.is_some());
    }

    #[test]
    fn a_catalogue_that_cannot_be_read_keeps_each_session_until_it_is() {
        for unreadable in [None, Some(vec![vec![Some(b"nonsense".to_vec())]])] {
            let mut world = World::single();
            world.catalogue = unreadable;
            world.start(1, &[]);
            world.start(2, &[]);
            assert_eq!(
                world.engine.pins(SessionId(1)).map(BTreeSet::len),
                Some(0),
                "not pinned for good"
            );
            assert_eq!(tags(&world.ask(2, &query("SELECT 1"))), "", "but kept");
            world.servers.values_mut().next().unwrap().catalogue = Some(Vec::new());
            assert_eq!(tags(&world.ask(1, &query("SELECT 1"))), "C Z");
            let said = world.read(2);
            assert!(
                common::logged_in(&said[..said.len() - 2]) && tags(&said).ends_with("C Z"),
                "judged once the catalogue is read, and given back: {}",
                tags(&said)
            );
        }
    }

    #[test]
    fn what_follows_sql_waits_while_the_catalogue_is_not_current() {
        // A function or a view made since the last read is not known: what
        // it does -- set the client encoding, say -- is reported before the
        // query's end, and the next query waits for it.
        let mut world = World::new(Limits {
            connections: 2,
            ..Limits::DEFAULT
        });
        world.start(1, &[]);
        world.ask(1, &query("BEGIN"));
        world.start(2, &[]);
        world.ask(
            1,
            &query("CREATE FUNCTION made_since() RETURNS int AS 'SELECT 1' LANGUAGE sql"),
        );
        world.holding = true;
        world.send(1, &query("COMMIT"));
        // The COMMIT answered; the read it asks for not yet.
        world.answer(1);
        let mut bytes = query("SELECT made_since()");
        bytes.extend(query("SELECT 2"));
        world.send(2, &bytes);
        let sent = |world: &World| {
            world
                .sent
                .iter()
                .any(|(tag, body)| *tag == b'Q' && body.starts_with(b"SELECT 2"))
        };
        assert!(!sent(&world), "the second query waits for the first");
        world.answer(usize::MAX);
        assert!(sent(&world));
    }

    #[test]
    fn a_catalogue_read_on_one_connection_judges_the_sessions_kept_on_others() {
        let mut world = World::new(Limits {
            connections: 2,
            ..Limits::DEFAULT
        });
        world.catalogue = None;
        world.start(1, &[]);
        world.start(2, &[]);
        assert_eq!(world.opened, 2);
        let second = *world.servers.keys().nth(1).unwrap();
        world.servers.get_mut(&second).unwrap().catalogue = Some(Vec::new());
        assert_eq!(tags(&world.ask(2, &query("SELECT 1"))), "C Z");
        world.start(3, &[]);
        world.ask(3, &query("BEGIN"));
        assert!(
            common::logged_in(&world.start(4, &[])),
            "the first connection was given back too"
        );
        assert_eq!(world.opened, 2);
    }

    #[test]
    fn a_change_of_the_catalogue_is_read_before_the_connection_goes() {
        let mut world = World::single();
        world.start(1, &[]);
        let reads = |world: &World| {
            world
                .server()
                .received
                .iter()
                .filter(|(tag, body)| {
                    *tag == b'Q' && body.starts_with(atomos_pooler::catalogue::QUERY.as_bytes())
                })
                .count()
        };
        assert_eq!(reads(&world), 1);
        world.ask(
            1,
            &query("CREATE FUNCTION f() RETURNS int AS 'SELECT 1' LANGUAGE sql"),
        );
        assert_eq!(reads(&world), 2);
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(std::collections::BTreeSet::len),
            Some(0)
        );
    }

    #[test]
    fn a_change_by_another_role_s_pool_is_read_for_every_pool_of_the_database() {
        let mut world = World::single();
        let migrator = atomos_pooler::engine::PoolKey {
            role: "app_migrator".to_owned(),
            database: super::pool().database,
        };
        world.start(1, &[]);
        world.start_in(2, migrator, &[]);
        let sensitive = vec![row(
            &["routine", "16385", "set_tenant", "sql", "false"],
            Some("SELECT set_config('app.tenant', $1, false)"),
        )];
        for server in world.servers.values_mut() {
            server.catalogue = Some(sensitive.clone());
        }
        world.ask(
            2,
            &query("CREATE FUNCTION set_tenant(text) RETURNS text AS '...' LANGUAGE sql"),
        );
        world.ask(1, &query("SELECT set_tenant('acme')"));
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.iter().copied().collect::<Vec<_>>()),
            Some(vec![Pin::Opaque]),
            "the app's session is judged by the catalogue the migrator changed"
        );
    }

    #[test]
    fn a_change_the_event_trigger_tells_of_is_read_before_the_next_judgement() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("SELECT set_tenant('acme')"));
        assert_eq!(world.engine.pins(SessionId(1)).map(BTreeSet::len), Some(0));
        world.servers.values_mut().next().unwrap().catalogue = Some(vec![row(
            &["routine", "16385", "set_tenant", "sql", "false"],
            Some("SELECT set_config('app.tenant', $1, false)"),
        )]);
        world.engine.catalogue_changed(&super::pool().database);
        world.engine.catalogue_changed("elsewhere");
        world.ask(1, &query("SELECT t.set_tenant FROM t"));
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.iter().copied().collect::<Vec<_>>()),
            Some(vec![Pin::Opaque]),
            "a call by field selection, judged by the catalogue read again"
        );
    }

    #[test]
    fn what_may_change_the_catalogue_unseen_has_it_read_again() {
        let reads = |world: &World| {
            world
                .server()
                .received
                .iter()
                .filter(|(tag, body)| {
                    *tag == b'Q' && body.starts_with(atomos_pooler::catalogue::QUERY.as_bytes())
                })
                .count()
        };
        for sql in ["DO 'BEGIN NULL; END'", "SELECT migrate()", "SELECT 'open"] {
            let mut world = World::single();
            world.catalogue = Some(vec![row(
                &["routine", "16386", "migrate", "plpgsql", "false"],
                Some("BEGIN EXECUTE 'CREATE TABLE t (a int)'; END"),
            )]);
            world.start(1, &[]);
            assert_eq!(reads(&world), 1);
            world.ask(1, &query(sql));
            assert_eq!(reads(&world), 2, "{sql}");
        }
    }

    /// The catalogue rows of a database with a function that sets
    /// `app.tenant`.
    fn tenant() -> Vec<Vec<Option<Vec<u8>>>> {
        vec![row(
            &["routine", "16385", "set_tenant", "sql", "false"],
            Some("SELECT set_config('app.tenant', $1, false)"),
        )]
    }

    #[test]
    fn a_change_is_read_once_when_its_transaction_ends_and_not_before() {
        for ends in ["COMMIT", "Terminate"] {
            let mut world = World::new(Limits {
                connections: 3,
                ..Limits::DEFAULT
            });
            world.start(1, &[]);
            world.ask(1, &query("LISTEN a"));
            world.start(2, &[]);
            world.ask(2, &query("LISTEN b"));
            world.start(3, &[]);
            world.ask(3, &query("BEGIN"));
            world.ask(3, &query("CREATE TABLE x (a int)"));
            let before = world.reads;
            world.holding = true;
            world.send(1, &query("SELECT 1"));
            world.answer(40);
            assert!(world.held.is_empty(), "{ends}: the sessions settled");
            assert_eq!(
                world.reads, before,
                "{ends}: nothing read while the change is not committed"
            );
            world.holding = false;
            match ends {
                "COMMIT" => drop(world.ask(3, &query("COMMIT"))),
                _ => world.send(3, &atomos_pgwire::frame::write(b'X', b"")),
            }
            world.ask(2, &query("SELECT 1"));
            assert_eq!(world.reads, before + 1, "{ends}: read once");
        }
    }

    #[test]
    fn a_change_whose_session_leaves_before_it_is_read_is_still_read() {
        let mut world = World::single();
        let migrator = atomos_pooler::engine::PoolKey {
            role: "app_migrator".to_owned(),
            database: super::pool().database,
        };
        world.start(1, &[]);
        world.start_in(2, migrator, &[]);
        world.catalogue = Some(tenant());
        for server in world.servers.values_mut() {
            server.catalogue = Some(tenant());
        }
        world.holding = true;
        world.send(
            2,
            &query("CREATE FUNCTION set_tenant(text) RETURNS text AS '...' LANGUAGE sql"),
        );
        world.answer(1);
        assert_eq!(tags(&world.read(2)), "C Z");
        world.send(2, &atomos_pgwire::frame::write(b'X', b""));
        world.holding = false;
        world.answer(usize::MAX);
        world.ask(1, &query("SELECT set_tenant('acme')"));
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.iter().copied().collect::<Vec<_>>()),
            Some(vec![Pin::Opaque]),
            "the migration's read, lost with its connection, is read again"
        );
    }

    #[test]
    fn an_earlier_read_ending_after_a_later_one_is_dropped() {
        let database = super::pool().database;
        let older_overwrites = |world: &mut World, first: atomos_pooler::engine::ServerId| {
            let second = atomos_pooler::engine::ServerId(2);
            world.servers.get_mut(&second).unwrap().catalogue = Some(tenant());
            world.send(
                2,
                &query("CREATE FUNCTION set_tenant(text) RETURNS text AS '...' LANGUAGE sql"),
            );
            world.answer_on(second);
            world.holding = false;
            world.answer_on(first);
            world.answer(usize::MAX);
        };
        // The earlier read sent by the session's transaction ending, and
        // by the event trigger's notification with the session at rest.
        for told in [false, true] {
            let mut world = World::new(Limits {
                connections: 2,
                ..Limits::DEFAULT
            });
            world.start(1, &[]);
            world.ask(1, &query("LISTEN a"));
            world.start(2, &[]);
            let first = atomos_pooler::engine::ServerId(1);
            world.holding = true;
            world.engine.catalogue_changed(&database);
            world.run();
            if !told {
                world.answer_on(first);
                world.send(1, &query("SELECT 1"));
                world.answer(1);
            }
            older_overwrites(&mut world, first);
            let catalogue = world.engine.catalogue(&database).unwrap();
            assert!(
                catalogue.sensitive.contains("set_tenant"),
                "told {told}: the later read is kept: {catalogue:?}"
            );
        }
    }

    #[test]
    fn a_read_lost_after_a_later_one_was_sent_is_not_asked_again() {
        let mut world = World::new(Limits {
            connections: 2,
            ..Limits::DEFAULT
        });
        world.start(1, &[]);
        world.ask(1, &query("LISTEN a"));
        world.start(2, &[]);
        world.ask(2, &query("LISTEN b"));
        let before = world.reads;
        world.holding = true;
        for _ in 0..2 {
            world.engine.catalogue_changed(&super::pool().database);
            world.run();
        }
        assert_eq!(world.reads, before + 2, "one read on each connection");
        world
            .engine
            .server_closed(atomos_pooler::engine::ServerId(1));
        world.run();
        world.answer(usize::MAX);
        assert_eq!(
            world.reads,
            before + 2,
            "the later read stands for the lost one"
        );
        assert!(world.held.is_empty());
        assert_eq!(tags(&world.ask(2, &query("SELECT 1"))), "");
        world.answer(usize::MAX);
        assert_eq!(tags(&world.read(2)), "C Z");
        assert_eq!(world.reads, before + 2);
    }

    #[test]
    fn a_change_told_while_the_catalogue_is_read_has_it_read_once_more() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("LISTEN a"));
        let before = world.reads;
        world.holding = true;
        world.engine.catalogue_changed(&super::pool().database);
        world.run();
        world.servers.values_mut().next().unwrap().catalogue = Some(tenant());
        world.engine.catalogue_changed(&super::pool().database);
        world.run();
        world.answer(usize::MAX);
        assert_eq!(world.reads, before + 2);
        world.holding = false;
        assert!(
            world
                .engine
                .catalogue(&super::pool().database)
                .unwrap()
                .sensitive
                .contains("set_tenant")
        );
    }

    #[test]
    fn a_fast_path_call_pins() {
        let mut world = World::single();
        world.start(1, &[]);
        let said = world.ask(
            1,
            &atomos_pgwire::frame::write(b'F', b"\0\0\x03\xe8\0\0\0\0\0\0"),
        );
        assert_eq!(tags(&said), "V Z");
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.contains(&Pin::FunctionCall)),
            Some(true)
        );
        assert_eq!(codes(&said), Vec::<String>::new());
    }

    /// A row of the catalogue query.
    fn row(texts: &[&str], body: Option<&str>) -> Vec<Option<Vec<u8>>> {
        let mut row: Vec<Option<Vec<u8>>> = texts
            .iter()
            .map(|text| Some(text.as_bytes().to_vec()))
            .collect();
        row.resize(5, None);
        row.push(body.map(|body| body.as_bytes().to_vec()));
        row
    }
}

mod failures {
    use atomos_pgwire::backend;
    use atomos_pgwire::frame;
    use atomos_pgwire::frontend::{self, Target};
    use atomos_pooler::engine::{HELD, Limits, SessionId};

    use super::{Status, World, codes, common, cycle, query, tags, values};

    #[test]
    fn an_error_in_a_cycle_skips_to_its_sync_and_keeps_nothing_of_it() {
        let mut world = World::single();
        world.start(1, &[]);
        let mut bytes = frontend::write_parse(b"bad", b"FAIL", &[]);
        bytes.extend(frontend::write_parse(b"after", b"SHOW a", &[]));
        bytes.extend(frontend::write_close(Target::Statement, b"x"));
        bytes.extend(frontend::write_sync());
        assert_eq!(tags(&world.ask(1, &bytes)), "E Z");
        let mut after = frontend::write_bind(b"", b"after", b"\0\0\0\0\0\0");
        after.extend(frontend::write_sync());
        assert_eq!(
            codes(&world.ask(1, &after)),
            ["26000"],
            "the statement after the error was never made"
        );
        assert_eq!(
            tags(&world.ask(1, &cycle("bad", "SHOW a"))),
            "1 2 n D C Z",
            "nor the one that failed"
        );
    }

    #[test]
    fn messages_sent_after_an_error_are_skipped_with_it() {
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        let mut bytes = frontend::write_parse(b"", b"FAIL", &[]);
        bytes.extend(atomos_pgwire::frame::write(b'H', b""));
        world.send(1, &bytes);
        world.answer(10);
        assert_eq!(codes(&world.read(1)), ["42601"]);
        let mut more = frontend::write_parse(b"skipped", b"SHOW a", &[]);
        more.extend(query("SELECT 1"));
        more.extend(frontend::write_sync());
        world.send(1, &more);
        world.answer(10);
        assert_eq!(tags(&world.read(1)), "Z");
        world.holding = false;
        assert_eq!(codes(&world.ask(1, &super::run("skipped"))), ["26000"]);
    }

    #[test]
    fn what_the_pooler_answered_after_an_error_is_undone_with_it() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &cycle("a", "SHOW a"));
        let mut bytes = frontend::write_parse(b"bad", b"FAIL", &[]);
        bytes.extend(frontend::write_parse(b"b", b"SHOW a", &[]));
        bytes.extend(frontend::write_close(Target::Statement, b"a"));
        bytes.extend(frontend::write_parse(b"a", b"SHOW a", &[]));
        bytes.extend(frontend::write_sync());
        assert_eq!(tags(&world.ask(1, &bytes)), "E Z");
        assert_eq!(
            codes(&world.ask(1, &super::run("b"))),
            ["26000"],
            "the statement whose Parse was skipped was never made"
        );
        assert_eq!(
            tags(&world.ask(1, &super::run("a"))),
            "2 n D C Z",
            "nor was the one whose Close was skipped closed"
        );
    }

    #[test]
    fn an_unnamed_statement_skipped_after_an_error_is_not_another_s() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        let mut bytes = frontend::write_parse(b"", b"SHOW a", &[]);
        bytes.extend(frontend::write_sync());
        assert_eq!(tags(&world.ask(1, &bytes)), "1 Z");
        let mut bytes = frontend::write_execute(b"zz", 0);
        bytes.extend(frontend::write_bind(b"", b"", b"\0\0\0\0\0\0"));
        bytes.extend(frontend::write_sync());
        assert_eq!(codes(&world.ask(2, &bytes)), ["34000"]);
        let mut bytes = frontend::write_bind(b"", b"", b"\0\0\0\0\0\0");
        bytes.extend(frontend::write_execute(b"", 0));
        bytes.extend(frontend::write_sync());
        assert_eq!(
            codes(&world.ask(2, &bytes)),
            ["26000"],
            "the session has no unnamed statement, and runs none"
        );
        let mut bytes = frontend::write_parse(b"", b"SHOW b", &[]);
        bytes.extend(frontend::write_execute(b"zz", 0));
        bytes.extend(frontend::write_parse(b"", b"SHOW c", &[]));
        bytes.extend(frontend::write_sync());
        bytes.extend(frontend::write_bind(b"", b"", b"\0\0\0\0\0\0"));
        bytes.extend(frontend::write_describe(Target::Portal, b""));
        bytes.extend(frontend::write_execute(b"", 0));
        bytes.extend(frontend::write_sync());
        let said = world.ask(2, &bytes);
        assert_eq!(
            tags(&said),
            "1 E Z 2 n D C Z",
            "the one before the error stands"
        );
        assert_eq!(common::values(&said), ["default"]);
    }

    #[test]
    fn a_failed_open_leaves_the_waiting_to_the_pool_s_other_connections() {
        let mut world = World::new(Limits {
            connections: 2,
            ..Limits::DEFAULT
        });
        world.start(1, &[]);
        world.ask(1, &query("BEGIN"));
        world.unreachable = true;
        assert_eq!(tags(&world.start(2, &[])), "");
        assert_eq!(
            world.opened, 2,
            "a second connection was asked for, and failed"
        );
        assert!(!world.closed.contains(&SessionId(2)));
        world.unreachable = false;
        world.ask(1, &query("COMMIT"));
        assert!(common::logged_in(&world.read(2)));
    }

    #[test]
    fn an_unnamed_statement_whose_parse_fails_later_in_the_pipeline_is_never_made_again() {
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        world.send(1, &super::run("a"));
        world.send(1, &cycle("", "FAIL"));
        world.answer(2);
        world.send(1, &super::run(""));
        world.answer(usize::MAX);
        assert_eq!(
            codes(&world.read(1)),
            ["26000", "42601", "26000"],
            "the unnamed statement that failed is none, as the server has it"
        );
    }

    #[test]
    fn a_change_of_the_unnamed_statement_kept_is_not_undone_by_an_earlier_failure() {
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        let mut bytes = cycle("", "FAIL");
        bytes.extend(query("SET work_mem = '1'"));
        bytes.extend(cycle("", "SHOW work_mem"));
        bytes.extend(super::run(""));
        world.send(1, &bytes);
        world.answer(usize::MAX);
        let said = world.read(1);
        assert_eq!(codes(&said), ["42601"]);
        assert_eq!(common::values(&said), ["1", "1"]);
    }

    #[test]
    fn a_lost_connection_s_place_goes_to_a_waiting_session() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("BEGIN"));
        assert_eq!(tags(&world.start(2, &[])), "", "waiting for the connection");
        let server = *world.servers.keys().next().unwrap();
        world.engine.server_closed(server);
        world.run();
        assert_eq!(codes(&world.read(1)), ["08006"]);
        assert_eq!(world.opened, 2);
        assert!(common::logged_in(&world.read(2)));
    }

    #[test]
    fn a_statement_prepared_again_that_fails_tells_the_client() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        world.ask(1, &cycle("s", "SHOW a"));
        world
            .servers
            .values_mut()
            .next()
            .unwrap()
            .statements
            .clear();
        world.ask(2, &query("DISCARD ALL"));
        world
            .servers
            .values_mut()
            .next()
            .unwrap()
            .statements
            .insert(b"atomos/2".to_vec(), b"x".to_vec());
        let said = world.ask(1, &super::run("s"));
        assert_eq!(codes(&said), ["42P05"]);
    }

    #[test]
    fn a_client_message_that_does_not_read_ends_the_session() {
        let mut world = World::single();
        world.start(1, &[]);
        assert_eq!(
            codes(&world.ask(
                1,
                &[frame::write(b'D', b"Xname\0"), query("SELECT 1")].concat()
            )),
            ["08P01"],
            "nothing after it is read"
        );
        let mut world = World::single();
        world.start(1, &[]);
        assert_eq!(codes(&world.ask(1, b"Q\0\0\0\x02")), ["08P01"]);
        let mut world = World::single();
        world.start(1, &[]);
        assert_eq!(
            codes(&world.ask(1, &frame::write(b'p', b"secret\0"))),
            ["08P01"]
        );
        let mut world = World::new(Limits {
            message: 100,
            ..Limits::DEFAULT
        });
        world.start(1, &[]);
        assert_eq!(
            codes(&world.ask(1, &query(&format!("SELECT '{}'", "x".repeat(100))))),
            ["08P01"]
        );
        assert!(world.closed.contains(&SessionId(1)));
    }

    #[test]
    fn a_client_message_is_bounded_by_its_type() {
        let mut world = World::single();
        world.start(1, &[]);
        let long = format!("SELECT '{}'", "x".repeat(frontend::SHORT * 2));
        assert_eq!(tags(&world.ask(1, &query(&long))), "C Z");
        let mut describe = vec![b'P'];
        describe.resize(frontend::SHORT + 1, b'p');
        assert_eq!(
            codes(&world.ask(1, &frame::write(b'D', &describe))),
            ["08P01"]
        );
        assert!(world.closed.contains(&SessionId(1)));
    }

    /// A simple query whose body is `length` bytes: `SELECT '...'` and its
    /// NUL.
    fn of_length(length: usize) -> Vec<u8> {
        let sql = format!("SELECT '{}'", "x".repeat(length - "SELECT ''".len() - 1));
        let bytes = query(&sql);
        assert_eq!(bytes.len(), frame::HEADER + length);
        bytes
    }

    /// Boundary values of a client's bound (brief codecresidue item 4;
    /// oracle: decision 0158, every client message held to the engine's
    /// bound, a message that does not read ending its session with
    /// `08P01`, `protocol_violation`): a query whose body is the bound is
    /// served, one a byte longer ends its session -- and the pooler goes
    /// on serving the session beside it, before and after, on the one
    /// connection they share.
    #[test]
    fn a_message_a_byte_past_the_bound_ends_its_session_alone() {
        const BOUND: usize = 256;
        let mut world = World::new(Limits {
            connections: 1,
            message: BOUND,
            ..Limits::DEFAULT
        });
        world.start(1, &[]);
        world.start(2, &[]);
        assert_eq!(tags(&world.ask(1, &of_length(BOUND))), "C Z");
        assert_eq!(tags(&world.ask(2, &of_length(BOUND))), "C Z");
        assert_eq!(codes(&world.ask(1, &of_length(BOUND + 1))), ["08P01"]);
        assert!(world.closed.contains(&SessionId(1)));
        assert!(!world.closed.contains(&SessionId(2)));
        assert_eq!(tags(&world.ask(2, &of_length(BOUND))), "C Z");
        assert_eq!(world.opened, 1, "the connection outlived the session");
    }

    /// The default bound, boundary values (oracle: measurement 0332's
    /// default, 64 MiB): a header that says a body of [`HELD`] bytes is
    /// waited on, one that says a byte more ends the session at once --
    /// before any of its body is sent, so before any of it is held.
    #[test]
    fn by_default_a_client_s_message_is_held_to_64_mib() {
        assert_eq!(HELD, 64 * 1024 * 1024);
        let header = |body: usize| {
            let mut header = vec![b'Q'];
            header.extend(u32::try_from(body + 4).unwrap().to_be_bytes());
            header
        };
        let mut world = World::single();
        world.start(1, &[]);
        assert_eq!(
            tags(&world.ask(1, &header(HELD))),
            "",
            "nothing told: waited on"
        );
        assert!(!world.closed.contains(&SessionId(1)));
        let mut world = World::single();
        world.start(1, &[]);
        assert_eq!(codes(&world.ask(1, &header(HELD + 1))), ["08P01"]);
        assert!(world.closed.contains(&SessionId(1)));
    }

    /// A server's answer that arrives in pieces, one cut inside a
    /// message's body (state transition: the message waited for, then
    /// whole), is read as the same answer (oracle: a stream keeps its
    /// bytes' order, never its messages' boundaries).
    #[test]
    fn a_server_s_answer_in_pieces_is_read_whole() {
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        world.send(1, &query("SHOW a"));
        let (server, answer) = world.held.pop_front().unwrap();
        world
            .engine
            .server_bytes(server, &answer[..frame::HEADER + 2]);
        world.run();
        assert_eq!(tags(&world.read(1)), "", "nothing of a message cut short");
        world.holding = false;
        world
            .engine
            .server_bytes(server, &answer[frame::HEADER + 2..]);
        world.run();
        world.answer_on(server);
        let said = world.read(1);
        assert_eq!(tags(&said), "T D C Z");
        assert_eq!(values(&said), ["default"]);
    }

    /// A server's message is held to PostgreSQL's own bound, never to a
    /// client's (oracle: the protocol's "Message Formats", a backend
    /// message as long as `MaxAllocSize` allows): the answer to what a
    /// client asked may be longer than anything the client may send --
    /// here the row that holds the whole text of a statement prepared at
    /// the client's bound, five bytes of its framing longer.
    #[test]
    fn a_server_s_row_longer_than_a_client_s_bound_reaches_the_client() {
        const BOUND: usize = 256;
        let mut world = World::new(Limits {
            connections: 1,
            message: BOUND,
            ..Limits::DEFAULT
        });
        world.start(1, &[]);
        let text = format!(
            "PREPARE s AS SELECT '{}'",
            "x".repeat(BOUND - "PREPARE s AS SELECT ''".len() - 1)
        );
        assert_eq!(query(&text).len(), frame::HEADER + BOUND);
        assert_eq!(tags(&world.ask(1, &query(&text))), "C Z");
        let said = world.ask(1, &query("EXECUTE s"));
        assert_eq!(tags(&said), "T D C Z");
        assert_eq!(values(&said), [text]);
        assert!(world.dropped.is_empty(), "the connection kept");
    }

    #[test]
    fn a_server_message_out_of_order_or_unreadable_breaks_its_connection() {
        for broken in [
            frame::write(b'1', b""),
            frame::write(b'Z', b"Q"),
            b"Z\0\0\0\x01".to_vec(),
            frame::write(b'2', b""),
        ] {
            let mut world = World::single();
            world.start(1, &[]);
            world.holding = true;
            world.send(1, &query("SELECT 1"));
            let server = *world.servers.keys().next().unwrap();
            world.engine.server_bytes(server, &broken);
            world.run();
            assert_eq!(codes(&world.read(1)), ["08006"], "{broken:?}");
        }
        let mut world = World::single();
        world.start(1, &[]);
        let server = *world.servers.keys().next().unwrap();
        world
            .engine
            .server_bytes(server, &frame::write(b'C', b"x\0"));
        world.run();
        assert_eq!(world.dropped, [server], "a message nobody asked for");
    }

    #[test]
    fn a_connection_that_refuses_to_let_a_statement_go_is_closed() {
        let mut world = World::new(Limits {
            connections: 1,
            statements: 1,
            ..Limits::DEFAULT
        });
        world.start(1, &[]);
        world.ask(1, &cycle("a", "SHOW a"));
        world.holding = true;
        world.send(1, &cycle("b", "SHOW b"));
        // The cycle answered, at its Sync; the eviction's Close and Sync
        // not.
        world.answer(1);
        assert_eq!(tags(&world.read(1)), "1 2 n D C Z");
        assert_eq!(world.held.len(), 1);
        world.held.clear();
        let server = *world.servers.keys().next().unwrap();
        let mut refused = backend::write_error(backend::Severity::Error, "XX000", "kept");
        refused.extend(backend::write_ready_for_query(Status::Idle));
        world.engine.server_bytes(server, &refused);
        world.run();
        assert_eq!(world.dropped, [server]);
        assert_eq!(codes(&world.read(1)), ["08006"]);
    }

    #[test]
    fn a_lost_connection_ends_the_session_it_was_lent() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("BEGIN"));
        let server = *world.servers.keys().next().unwrap();
        world.engine.server_closed(server);
        world.run();
        assert_eq!(codes(&world.read(1)), ["08006"]);
        world.engine.server_bytes(server, b"x");
        world.engine.server_closed(server);
        world.engine.client_bytes(SessionId(9), b"x");
        world.engine.client_closed(SessionId(9));
    }

    #[test]
    fn a_state_that_cannot_be_read_back_ends_the_session() {
        let mut world = World::single();
        world.start(1, &[]);
        world.servers.values_mut().next().unwrap().refusing = true;
        assert_eq!(
            codes(&world.ask(1, &query("SET work_mem = '1MB'"))),
            ["57P01"]
        );
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        world.send(1, &query("SET work_mem = '1MB'"));
        world.answer(1);
        assert_eq!(tags(&world.read(1)), "C Z");
        world.held.clear();
        let mut unreadable = Vec::new();
        common::fake::table(&[vec![Some(b"x".to_vec())]], &mut unreadable);
        unreadable.extend(backend::write_ready_for_query(Status::Idle));
        let server = *world.servers.keys().next().unwrap();
        world.engine.server_bytes(server, &unreadable);
        world.run();
        assert_eq!(codes(&world.read(1)), ["57P01"]);
    }

    #[test]
    fn a_session_that_leaves_mid_transaction_takes_its_connection_with_it() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("BEGIN"));
        world.send(1, &frontend::write_terminate());
        assert_eq!(world.dropped.len(), 1);
        let mut world = World::single();
        world.start(1, &[]);
        world.send(1, &frontend::write_terminate());
        assert_eq!(
            world.dropped.len(),
            0,
            "an idle connection goes back to its pool"
        );
        world.start(2, &[]);
        assert_eq!(world.opened, 1);
    }
}

mod protocol {
    use atomos_pgwire::classifier::Pin;
    use atomos_pgwire::frame;
    use atomos_pgwire::frontend::{self, Target};
    use atomos_pooler::engine::{Limits, SessionId};

    use super::{World, codes, query, tags};

    #[test]
    fn copy_both_ways_passes_through() {
        let mut world = World::single();
        world.start(1, &[]);
        assert_eq!(tags(&world.ask(1, &query("COPY OUT"))), "H d c C Z");
        assert_eq!(tags(&world.ask(1, &query("COPY IN"))), "G");
        let mut data = frame::write(b'd', b"1\n");
        data.extend(frame::write(b'c', b""));
        assert_eq!(tags(&world.ask(1, &data)), "C Z");
        world.ask(1, &query("COPY IN"));
        assert_eq!(
            tags(&world.ask(1, &frame::write(b'f', b"gave up\0"))),
            "C Z"
        );
    }

    #[test]
    fn a_portal_suspended_and_an_empty_query_end_their_answers() {
        let mut world = World::single();
        world.start(1, &[]);
        let mut bytes = frontend::write_parse(b"", b"SUSPEND", &[]);
        bytes.extend(frontend::write_bind(b"p", b"", b"\0\0\0\0\0\0"));
        bytes.extend(frontend::write_execute(b"p", 1));
        bytes.extend(frontend::write_close(Target::Portal, b"p"));
        bytes.extend(atomos_pgwire::frame::write(b'H', b""));
        bytes.extend(frontend::write_sync());
        assert_eq!(tags(&world.ask(1, &bytes)), "1 2 s 3 Z");
        assert_eq!(tags(&world.ask(1, &query(""))), "I Z");
    }

    #[test]
    fn sql_names_a_statement_prepared_through_the_protocol() {
        let mut world = World::single();
        world.start(1, &[]);
        let mut parse = frontend::write_parse(b"a", b"SHOW work_mem", &[]);
        parse.extend(frontend::write_sync());
        assert_eq!(tags(&world.ask(1, &parse)), "1 Z");
        assert_eq!(
            super::values(&world.ask(1, &query("EXECUTE a"))),
            ["SHOW work_mem"],
            "executed by SQL, under the pooler's name for it"
        );
        // A failed transaction refuses the DEALLOCATE before it looks for
        // the name, and the statement stays.
        world.ask(1, &query("BEGIN"));
        world.ask(1, &query("FAIL"));
        assert_eq!(codes(&world.ask(1, &query("DEALLOCATE a"))), ["25P02"]);
        world.ask(1, &query("ROLLBACK"));
        assert_eq!(
            super::values(&world.ask(1, &query("EXECUTE a;"))),
            ["SHOW work_mem"]
        );
        let said = world.ask(1, &query("DEALLOCATE PREPARE a"));
        assert_eq!(tags(&said), "C Z");
        assert_eq!(said[0].1, b"DEALLOCATE\0");
        assert_eq!(codes(&world.ask(1, &super::run("a"))), ["26000"]);
        assert_eq!(codes(&world.ask(1, &query("EXECUTE a"))), ["26000"]);
        assert_eq!(
            codes(&world.ask(1, &query("DEALLOCATE a"))),
            ["26000"],
            "as PostgreSQL refuses a name it does not hold"
        );
        assert_eq!(tags(&world.ask(1, &query("DEALLOCATE ALL"))), "C Z");
    }

    #[test]
    fn sql_naming_a_statement_prepared_through_the_protocol_waits_for_what_is_before_it() {
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        let mut bytes = frontend::write_parse(b"a", b"SHOW work_mem", &[]);
        bytes.extend(frontend::write_sync());
        bytes.extend(query("EXECUTE a"));
        world.send(1, &bytes);
        world.answer(usize::MAX);
        let said = world.read(1);
        assert_eq!(tags(&said), "1 Z T D C Z");
        assert_eq!(super::values(&said), ["SHOW work_mem"]);
    }

    #[test]
    fn the_protocol_names_a_statement_prepared_by_sql() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("PREPARE q AS SELECT 1"));
        let said = world.ask(1, &super::run("q"));
        assert_eq!(codes(&said), Vec::<String>::new(), "{}", tags(&said));
        let mut close = frontend::write_close(Target::Statement, b"q");
        close.extend(frontend::write_sync());
        assert_eq!(tags(&world.ask(1, &close)), "3 Z");
        assert_eq!(
            codes(&world.ask(1, &query("EXECUTE q"))),
            ["26000"],
            "closed on the connection, as PostgreSQL closes it"
        );
        // The pooler's own names are no session's.
        world.ask(1, &super::cycle("s", "SHOW work_mem"));
        assert_eq!(codes(&world.ask(1, &super::run("atomos/1"))), ["26000"]);
        let mut close = frontend::write_close(Target::Statement, b"atomos/1");
        close.extend(frontend::write_sync());
        assert_eq!(tags(&world.ask(1, &close)), "3 Z");
        assert_eq!(
            codes(&world.ask(1, &super::run("s"))),
            Vec::<String>::new(),
            "the pooler's statement is still there"
        );
    }

    #[test]
    fn a_terminate_ends_the_session_after_what_it_sent_before() {
        // Waiting for a connection.
        let mut world = World::single();
        world.start(2, &[]);
        world.start(1, &[]);
        world.ask(1, &query("BEGIN"));
        world.send(2, &query("INSERT INTO t VALUES (1)"));
        world.send(2, &frame::write(b'X', b""));
        assert!(world.engine.pins(SessionId(2)).is_some(), "not yet ended");
        world.ask(1, &query("COMMIT"));
        assert!(
            world
                .sent
                .iter()
                .any(|(tag, body)| *tag == b'Q' && body.starts_with(b"INSERT INTO t")),
            "the INSERT sent before the Terminate runs"
        );
        assert_eq!(tags(&world.read(2)), "C Z");
        assert!(world.engine.pins(SessionId(2)).is_none(), "ended");
        // Waiting for its answer.
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        world.send(1, &query("INSERT INTO t VALUES (2)"));
        world.send(1, &frame::write(b'X', b""));
        assert!(world.engine.pins(SessionId(1)).is_some(), "not yet ended");
        world.answer(usize::MAX);
        assert_eq!(tags(&world.read(1)), "C Z");
        assert!(world.engine.pins(SessionId(1)).is_none(), "ended");
    }

    #[test]
    fn pipelined_requests_are_answered_in_order_on_one_lending() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        world.holding = true;
        let mut bytes = query("SET work_mem = '2MB'");
        bytes.extend(query("SHOW work_mem"));
        world.send(1, &bytes);
        world.send(2, &query("SHOW work_mem"));
        world.answer(100);
        assert_eq!(super::values(&world.read(1)), ["2MB"]);
        assert_eq!(super::values(&world.read(2)), ["default"]);
    }

    #[test]
    fn messages_sent_while_the_state_is_read_back_wait_for_it() {
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        world.send(1, &query("SET work_mem = '3MB'"));
        world.answer(1);
        world.send(1, &query("SHOW work_mem"));
        world.answer(100);
        assert_eq!(super::values(&world.read(1)), ["3MB"]);
    }

    #[test]
    fn the_least_used_statements_are_let_go_beyond_the_bound() {
        let mut world = World::new(Limits {
            connections: 1,
            statements: 2,
            ..Limits::DEFAULT
        });
        world.start(1, &[]);
        for name in ["a", "b", "c"] {
            world.ask(1, &super::cycle(name, &format!("SHOW {name}")));
        }
        assert_eq!(world.server().statements.len(), 2);
        assert_eq!(
            tags(&world.ask(1, &super::run("a"))),
            "2 n D C Z",
            "prepared again when it is used again"
        );
    }

    #[test]
    fn a_cycle_ended_by_flush_keeps_its_connection_to_its_sync() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        let mut bytes = frontend::write_parse(b"", b"SHOW a", &[]);
        bytes.extend(frontend::write_bind(b"", b"", b"\0\0\0\0\0\0"));
        bytes.extend(frontend::write_execute(b"", 0));
        bytes.extend(frame::write(b'H', b""));
        assert_eq!(tags(&world.ask(1, &bytes)), "1 2 D C");
        assert_eq!(
            tags(&world.ask(2, &query("SELECT 1"))),
            "",
            "the cycle is open, its portal with it"
        );
        assert_eq!(tags(&world.ask(1, &frontend::write_sync())), "Z");
        assert_eq!(tags(&world.read(2)), "C Z");
    }

    #[test]
    fn what_a_backslash_may_hide_is_seen_however_strings_are_read() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &query("SELECT 'a\\'; LISTEN jobs; --'"));
        assert_eq!(
            world
                .engine
                .pins(SessionId(1))
                .map(|pins| pins.iter().copied().collect::<Vec<_>>()),
            Some(vec![Pin::Listen])
        );
        let mut world = World::single();
        world.start(2, &[]);
        assert_eq!(
            super::codes(&world.ask(2, &query("SELECT 'a\\'; DEALLOCATE \"atomos/1\"; --'"))),
            ["42939"]
        );
    }

    #[test]
    fn messages_sent_with_the_startup_are_answered_after_the_login() {
        let mut world = World::single();
        world.holding = true;
        world.start(1, &[]);
        world.send(1, &query("SELECT 1"));
        world.answer(usize::MAX);
        let said = world.read(1);
        let told = tags(&said);
        assert!(told.ends_with("K Z C Z"), "{told}");
        assert!(super::logged_in(&said[..said.len() - 2]), "{told}");
    }

    #[test]
    fn a_connection_left_at_rest_by_the_pooler_s_own_answers_goes_back() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        world.ask(1, &super::cycle("a", "SHOW a"));
        let mut bytes = frontend::write_parse(b"b", b"SHOW a", &[]);
        bytes.extend(frame::write(b'H', b""));
        assert_eq!(tags(&world.ask(2, &bytes)), "1");
        assert_eq!(tags(&world.ask(1, &query("SELECT 1"))), "C Z");
    }

    #[test]
    fn copy_data_passes_what_holds_the_session_s_messages() {
        let mut world = World::single();
        world.catalogue = None;
        world.start(1, &[]);
        assert_eq!(tags(&world.ask(1, &query("COPY IN"))), "G");
        let mut data = frame::write(b'd', b"1\n");
        data.extend(frame::write(b'c', b""));
        data.extend(query("SELECT 1"));
        assert_eq!(tags(&world.ask(1, &data)), "C Z C Z");
    }

    #[test]
    fn a_session_that_sends_more_than_is_held_while_it_waits_is_ended() {
        let mut world = World::new(Limits {
            connections: 1,
            pending: 64,
            ..Limits::DEFAULT
        });
        world.start(1, &[]);
        world.start(2, &[]);
        world.ask(1, &query("BEGIN"));
        world.send(2, &query(&format!("SELECT '{}'", "x".repeat(100))));
        assert!(
            !world.closed.contains(&SessionId(2)),
            "one message is held however long"
        );
        world.send(2, &query("SELECT 1"));
        assert_eq!(super::codes(&world.read(2)), ["53400"]);
        assert!(world.closed.contains(&SessionId(2)));
        world.ask(1, &query("COMMIT"));
        assert_eq!(tags(&world.read(2)), "");
    }

    #[test]
    fn a_client_waiting_for_a_connection_keeps_its_messages_in_order() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        world.ask(1, &query("BEGIN"));
        world.send(2, &query("SET work_mem = '5MB'"));
        world.send(2, &query("SHOW work_mem"));
        assert_eq!(tags(&world.read(2)), "");
        world.ask(1, &query("COMMIT"));
        assert_eq!(super::values(&world.read(2)), ["5MB"]);
    }

    #[test]
    fn a_failed_transaction_keeps_its_connection_until_it_ends() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        world.ask(1, &query("BEGIN"));
        assert_eq!(super::codes(&world.ask(1, &query("FAIL"))), ["XX000"]);
        assert_eq!(tags(&world.ask(2, &query("SELECT 1"))), "");
        world.ask(1, &query("ROLLBACK"));
        assert_eq!(tags(&world.read(2)), "C Z");
    }
}

/// What a connection holds of the pooler's statements, known only once
/// what may change it is answered.
mod cache {
    use atomos_pgwire::frontend::{self, Target};
    use atomos_pooler::engine::SessionId;

    use super::{World, codes, cycle, query, tags};

    #[test]
    fn a_second_parse_of_one_text_waits_for_the_first_to_be_answered() {
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        let mut bytes = cycle("a", "FAIL");
        bytes.extend(cycle("b", "FAIL"));
        world.send(1, &bytes);
        world.answer(usize::MAX);
        assert_eq!(
            codes(&world.read(1)),
            ["42601", "42601"],
            "the second is not answered from a cache the first never filled"
        );
    }

    #[test]
    fn a_name_closed_and_prepared_again_is_not_undone_by_the_first_failure() {
        let mut world = World::single();
        world.start(1, &[]);
        world.holding = true;
        let mut bytes = cycle("b", "FAIL");
        bytes.extend(frontend::write_close(Target::Statement, b"b"));
        bytes.extend(frontend::write_sync());
        bytes.extend(cycle("b", "SHOW a"));
        bytes.extend(cycle("b", "SHOW a"));
        world.send(1, &bytes);
        world.answer(usize::MAX);
        let said = world.read(1);
        assert_eq!(tags(&said), "E Z 3 Z 1 2 n D C Z E Z");
        assert_eq!(codes(&said), ["42601", "42P05"]);
    }

    #[test]
    fn what_follows_a_query_that_drops_every_statement_waits_for_it() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &cycle("a", "SHOW a"));
        world.holding = true;
        let mut bytes = query("DEALLOCATE ALL");
        bytes.extend(cycle("b", "SHOW a"));
        world.send(1, &bytes);
        world.answer(usize::MAX);
        assert_eq!(tags(&world.read(1)), "C Z 1 2 n D C Z");
    }

    #[test]
    fn what_waited_for_a_connection_behind_such_a_query_waits_for_it_again() {
        let mut world = World::single();
        world.start(1, &[]);
        world.start(2, &[]);
        world.ask(1, &cycle("a", "SHOW a"));
        world.ask(1, &query("BEGIN"));
        let mut bytes = query("DEALLOCATE ALL");
        bytes.extend(cycle("b", "SHOW a"));
        assert_eq!(tags(&world.ask(2, &bytes)), "");
        world.ask(1, &query("COMMIT"));
        assert_eq!(tags(&world.read(2)), "C Z 1 2 n D C Z");
    }

    #[test]
    fn what_follows_a_portal_that_drops_every_statement_waits_for_it() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &cycle("a", "SHOW a"));
        world.holding = true;
        let mut bytes = cycle("d", "DEALLOCATE ALL");
        bytes.extend(cycle("b", "SHOW a"));
        bytes.extend(cycle("c", "SHOW c"));
        world.send(1, &bytes);
        world.answer(usize::MAX);
        assert_eq!(tags(&world.read(1)), "1 2 n C Z 1 2 n D C Z 1 2 n D C Z");
    }

    #[test]
    fn sql_naming_a_statement_in_a_cycle_not_ended_waits_and_is_answered() {
        // EXECUTE of a statement prepared through the protocol waits for
        // what was sent before it; the server sends the open cycle's
        // answers at a Flush, which the pooler sends itself.
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &cycle("s", "SHOW a"));
        let mut bytes = frontend::write_parse(b"", b"SHOW b", &[]);
        bytes.extend(frontend::write_bind(b"", b"", b"\0\0\0\0\0\0"));
        bytes.extend(frontend::write_execute(b"", 0));
        bytes.extend(query("EXECUTE s"));
        bytes.extend(frontend::write_sync());
        world.send(1, &bytes);
        assert_eq!(tags(&world.read(1)), "1 2 D C E Z Z");
    }

    #[test]
    fn sql_that_names_the_pooler_s_statements_ends_the_session() {
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &cycle("a", "SHOW a"));
        let said = world.ask(
            1,
            &query("DEALLOCATE \"atomos/1\"; PREPARE \"atomos/1\" AS SELECT 'other'"),
        );
        assert_eq!(codes(&said), ["42939"]);
        assert!(world.closed.contains(&SessionId(1)));
        let mut world = World::single();
        world.start(1, &[]);
        let said = world.ask(1, &cycle("", "DEALLOCATE U&\"atomos\\002f1\""));
        assert_eq!(codes(&said), ["42939"]);
        // Run, it would answer what another session prepared: refused
        // however it is named.
        for sql in [
            "EXECUTE \"atomos/1\"",
            "EXPLAIN EXECUTE \"atomos/1\"",
            "SELECT 1; EXECUTE \"atomos/1\"",
            "CREATE TABLE t AS EXECUTE \"atomos/1\"",
        ] {
            let mut world = World::single();
            world.start(1, &[]);
            world.ask(1, &cycle("a", "SHOW a"));
            assert_eq!(codes(&world.ask(1, &query(sql))), ["42939"], "{sql}");
            assert!(
                !world
                    .sent
                    .iter()
                    .any(|(tag, body)| *tag == b'Q' && body.starts_with(sql.as_bytes())),
                "{sql}"
            );
        }
        let mut world = World::single();
        world.start(1, &[]);
        world.ask(1, &cycle("a", "SHOW a"));
        let said = world.ask(1, &cycle("", "EXECUTE \"atomos/1\""));
        assert_eq!(codes(&said), ["42939"], "nor as the text of a Parse");
        let mut world = World::single();
        world.start(1, &[]);
        assert_eq!(
            tags(&world.ask(1, &query("PREPARE \"Atomos/1\" AS SELECT 1"))),
            "C Z",
            "a name is reserved as it is spelt"
        );
    }
}

/// One request a session sends in the differential test.
#[derive(Debug, Clone)]
enum Request {
    Set(&'static str, &'static str),
    Reset(&'static str),
    Show(&'static str),
    Prepare(&'static str),
    Execute(&'static str),
    Deallocate(&'static str),
    Parse(&'static str, &'static str),
    Run(&'static str),
    Close(&'static str),
    Fail,
    Begin,
    Commit,
    DiscardAll,
    Listen,
}

impl Request {
    /// The request's bytes.
    fn bytes(&self) -> Vec<u8> {
        match self {
            Request::Set(name, value) => query(&format!("SET {name} = '{value}'")),
            Request::Reset(name) => query(&format!("RESET {name}")),
            Request::Show(name) => query(&format!("SHOW {name}")),
            Request::Prepare(name) => query(&format!("PREPARE {name} AS SELECT {name}")),
            Request::Execute(name) => query(&format!("EXECUTE {name}")),
            Request::Deallocate(name) => query(&format!("DEALLOCATE {name}")),
            Request::Parse(name, sql) => cycle(name, sql),
            Request::Run(name) => run(name),
            Request::Close(name) => {
                let mut bytes = frontend::write_close(Target::Statement, name.as_bytes());
                bytes.extend(frontend::write_sync());
                bytes
            }
            Request::Fail => query("FAIL"),
            Request::Begin => query("BEGIN"),
            Request::Commit => query("COMMIT"),
            Request::DiscardAll => query("DISCARD ALL"),
            Request::Listen => query("LISTEN jobs"),
        }
    }
}

fn requests() -> impl Strategy<Value = Request> {
    let name = prop_oneof![Just("a"), Just("b"), Just("")];
    let setting = prop_oneof![Just("work_mem"), Just("app.tenant"), Just("timezone")];
    let value = prop_oneof![Just("1"), Just("2")];
    prop_oneof![
        (setting.clone(), value).prop_map(|(name, value)| Request::Set(name, value)),
        setting.clone().prop_map(Request::Reset),
        setting.prop_map(Request::Show),
        prop_oneof![Just("p"), Just("q")].prop_map(Request::Prepare),
        // SQL names statements prepared either way: PostgreSQL keeps both
        // in one namespace.
        prop_oneof![Just("p"), Just("q"), Just("a"), Just("b")].prop_map(Request::Execute),
        prop_oneof![Just("p"), Just("q"), Just("a"), Just("b")].prop_map(Request::Deallocate),
        (
            name.clone(),
            prop_oneof![Just("SHOW work_mem"), Just("SHOW app.tenant"), Just("FAIL")]
        )
            .prop_map(|(name, sql)| Request::Parse(name, sql)),
        name.clone().prop_map(Request::Run),
        name.prop_map(Request::Close),
        Just(Request::Fail),
        Just(Request::Begin),
        Just(Request::Commit),
        Just(Request::DiscardAll),
        Just(Request::Listen),
    ]
}

/// The messages a session is told, its statements' names as the server
/// cannot know them, and its errors by their code.
fn transcript(said: &[common::Said]) -> Vec<common::Said> {
    said.iter()
        .map(|(tag, body)| match tag {
            b'E' => (*tag, codes(&[(*tag, body.clone())])[0].clone().into_bytes()),
            _ => (*tag, body.clone()),
        })
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_session_is_told_what_a_connection_of_its_own_would_tell_it(
        program in proptest::collection::vec((0_u64..3, requests()), 1..40),
        connections in 1_usize..3,
    ) {
        let mut world = World::new(Limits { connections, ..Limits::DEFAULT });
        let mut own: Vec<common::fake::Server> = (0..3).map(|_| common::fake::Server::new(Some(Vec::new()))).collect();
        // Whether each session holds its connection: in a transaction, or
        // listening.
        let mut open = [false; 3];
        let mut listening = [false; 3];
        let mut in_transaction = [false; 3];
        for session in 0..3 {
            proptest::prop_assert!(logged_in(&world.start(session + 1, &[])));
        }
        for (session, request) in program {
            let index = usize::try_from(session).unwrap();
            let others_open = open.iter().enumerate().filter(|(other, open)| *other != index && **open).count();
            if !open[index] && others_open >= connections {
                // Every connection is held by another session: this one
                // would wait, as it should, and the differential test does
                // not wait for ever.
                continue;
            }
            let bytes = request.bytes();
            let expected = common::messages(&own[index].receive(&bytes));
            let completed = |tag: &[u8]| expected.iter().any(|(said, body)| *said == b'C' && body.starts_with(tag));
            // The pooler pins a session by its LISTEN, refused or not: one
            // refused in a failed transaction keeps the connection too.
            if matches!(request, Request::Listen) {
                listening[index] = true;
            }
            if completed(b"DISCARD ALL") {
                listening[index] = false;
            }
            if let Some((_, status)) = expected.iter().rev().find(|(tag, _)| *tag == b'Z') {
                in_transaction[index] = status.as_slice() != [Status::Idle.byte()];
            }
            open[index] = listening[index] || in_transaction[index];
            let said = world.ask(session + 1, &bytes);
            proptest::prop_assert_eq!(transcript(&said), transcript(&expected), "session {} sent {:?}", session + 1, request);
        }
    }

    #[test]
    fn every_pipelining_session_is_told_what_a_connection_of_its_own_would_tell_it(
        program in proptest::collection::vec(
            (0_u64..3, requests().prop_map(|request| match request {
                // No transaction is held open, or a session waiting behind
                // it would wait for ever.
                Request::Begin | Request::Commit | Request::Listen => Request::Show("work_mem"),
                other => other,
            }), 0_usize..4),
            1..40,
        ),
        connections in 1_usize..3,
    ) {
        let mut world = World::new(Limits { connections, ..Limits::DEFAULT });
        let mut own: Vec<common::fake::Server> = (0..3).map(|_| common::fake::Server::new(Some(Vec::new()))).collect();
        for session in 0..3 {
            proptest::prop_assert!(logged_in(&world.start(session + 1, &[])));
        }
        world.holding = true;
        let mut expected: Vec<Vec<common::Said>> = vec![Vec::new(); 3];
        let mut said: Vec<Vec<common::Said>> = vec![Vec::new(); 3];
        for (session, request, answered) in program {
            let index = usize::try_from(session).unwrap();
            let bytes = request.bytes();
            expected[index].extend(common::messages(&own[index].receive(&bytes)));
            world.send(session + 1, &bytes);
            world.answer(answered);
            for (index, told) in said.iter_mut().enumerate() {
                told.extend(world.read(index as u64 + 1));
            }
        }
        world.answer(usize::MAX);
        for (index, told) in said.iter_mut().enumerate() {
            told.extend(world.read(index as u64 + 1));
            proptest::prop_assert_eq!(transcript(told), transcript(&expected[index]), "session {}", index + 1);
        }
    }
}
