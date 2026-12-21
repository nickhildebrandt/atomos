// SPDX-License-Identifier: Apache-2.0

//! The state a session carries from one server connection to the next
//! (decision 0158): its settings and the statements it prepared by SQL,
//! read back from the connection it leaves ([`snapshot`]) and made again on
//! the connection it is lent next ([`replay`]).
//!
//! **Read back, never reconstructed.** A `SET` inside a transaction that
//! rolls back is undone, a `SET LOCAL` ends with its transaction, and a
//! `RESET ALL` returns to what the connection started with -- so the pooler
//! does not work a session's settings out from its SQL. At the end of every
//! transaction in which the classifier saw a setting named, it asks the
//! server what the session has now:
//!
//! - every setting whose source is the session or the client
//!   (`pg_settings`), which covers whatever changed it -- a function, a
//!   `SET SESSION CHARACTERISTICS`, an option of the startup message;
//! - by name, every setting `pg_settings` does not show -- a placeholder
//!   such as `app.tenant`, `role` -- that the session's SQL named;
//! - every statement prepared by SQL (`pg_prepared_statements`, which
//!   PostgreSQL keeps whole: `PREPARE` is not transactional), its own
//!   `PREPARE` cut out of the query string it came in -- the view keeps the
//!   whole string, every other statement of it with it, which made again
//!   would run them all again. A string whose `PREPARE` cannot be cut out
//!   for certain -- none the lexer finds, or two readings of a backslash
//!   that cut it differently -- leaves its session *undivided*, pinned to
//!   the connection that holds the statement.
//!
//! **Made again exactly.** A setting is set with `set_config`, which takes
//! the value as `pg_settings` and `current_setting` write it, not through
//! `SET`, whose grammar would quote a list such as `search_path` again; a
//! setting the next connection has and the session has not is `RESET`; a
//! prepared statement is made by its own `PREPARE` text, after the
//! settings, so that its names resolve on the session's `search_path`. The
//! sequences' values (`currval`, `lastval`) cannot be carried -- only
//! `setval` sets them -- so a connection another session used is cleared
//! of them first (`DISCARD SEQUENCES`): the session's next `currval` fails
//! with `55000` rather than answering another session's value.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use atomos_pgwire::lexer::{self, Token};

/// What a session carries: its settings and its prepared statements made
/// by SQL.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    /// The settings, by lowercase name, each as the server writes its value.
    pub settings: BTreeMap<String, Vec<u8>>,
    /// The statements prepared by SQL: each name and its `PREPARE` text.
    pub prepared: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// A session's state read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readback {
    /// The state.
    pub state: State,
    /// Whether a statement's `PREPARE` could not be cut out of its query
    /// string for certain: its text is then the whole string, which must
    /// never be made again.
    pub undivided: bool,
}

/// The query that reads a session's state back: rows of a kind, a name and
/// a value -- `1` a setting from `pg_settings`, `2` one asked for by one
/// of `names`, `3` a prepared statement and its text.
#[must_use]
pub fn snapshot(names: &BTreeSet<String>) -> Vec<u8> {
    let mut query = b"SELECT '1', name, setting FROM pg_catalog.pg_settings \
        WHERE source IN ('client', 'session') \
        UNION ALL SELECT '2', n, pg_catalog.current_setting(n, true) \
        FROM pg_catalog.unnest(ARRAY["
        .to_vec();
    for (at, name) in names.iter().enumerate() {
        if at > 0 {
            query.push(b',');
        }
        query.extend(literal(name.as_bytes()));
    }
    query.extend_from_slice(
        b"]::pg_catalog.text[]) AS n \
        UNION ALL SELECT '3', name, statement FROM pg_catalog.pg_prepared_statements WHERE from_sql",
    );
    query
}

/// The state the rows of a [`snapshot`] say, each row its three values;
/// `None` for a row that is no row of the snapshot's. A setting both
/// `pg_settings` and a name gave is taken as `pg_settings` writes it.
#[must_use]
pub fn read(rows: &[Vec<Option<Vec<u8>>>]) -> Option<Readback> {
    let mut state = State::default();
    let mut undivided = false;
    let mut named = BTreeMap::new();
    for row in rows {
        let [Some(kind), Some(name), value] = row.as_slice() else {
            return None;
        };
        match (kind.as_slice(), value) {
            (b"1", Some(value)) => {
                state.settings.insert(lowercase(name)?, value.clone());
            }
            (b"2", Some(value)) => {
                named.insert(lowercase(name)?, value.clone());
            }
            (b"2", None) => {}
            (b"3", Some(text)) => {
                let made = prepared_by(name, text).unwrap_or_else(|| {
                    undivided = true;
                    text.clone()
                });
                state.prepared.insert(name.clone(), made);
            }
            _ => return None,
        }
    }
    for (name, value) in named {
        state.settings.entry(name).or_insert(value);
    }
    Some(Readback { state, undivided })
}

/// The last `PREPARE` of `name` in `text`, the query string a statement
/// was prepared by, read every way the server may have read it: with
/// `standard_conforming_strings` on, and -- where it holds a backslash --
/// off. `None` where no reading that lexes finds one, or two find
/// different ones.
fn prepared_by(name: &[u8], text: &[u8]) -> Option<Vec<u8>> {
    let readings: &[bool] = if text.contains(&b'\\') {
        &[true, false]
    } else {
        &[true]
    };
    let mut cuts = readings
        .iter()
        .filter_map(|&standard| lexer::lex(text, standard).ok())
        .map(|tokens| cut(name, text, &tokens));
    let first = cuts.next()??;
    cuts.all(|other| other == Some(first.clone()))
        .then(|| text[first].to_vec())
}

/// Where the last `PREPARE` of `name` in `text` is, by its tokens.
fn cut(name: &[u8], text: &[u8], tokens: &[Token]) -> Option<std::ops::Range<usize>> {
    let prepares = |statement: &&[Token]| {
        statement
            .first()
            .is_some_and(|first| first.is(text, "prepare"))
            && statement
                .get(1)
                .and_then(|named| lexer::name(text, named))
                .is_some_and(|named| named == name)
    };
    let statement = tokens
        .split(|token| token.is_operator(text, ";"))
        .rfind(prepares)?;
    Some(statement[0].start..statement[statement.len() - 1].end)
}

/// A setting's name, lowercase; `None` for one that is no UTF-8.
fn lowercase(name: &[u8]) -> Option<String> {
    String::from_utf8(name.to_ascii_lowercase()).ok()
}

/// The queries that make a connection whose state is `from` hold `to`:
/// the settings first -- the sequences' values cleared before them where
/// `clear_sequences` -- then the prepared statements, each a simple query
/// of its own, so that the second is read with the settings the first
/// made. Empty where nothing is to be done.
#[must_use]
pub fn replay(from: &State, to: &State, clear_sequences: bool) -> Vec<Vec<u8>> {
    let mut settings = Vec::new();
    if clear_sequences {
        settings.extend_from_slice(b"DISCARD SEQUENCES;");
    }
    // The session's identity first: setting the session authorization
    // resets the role, and the role decides what the rest may set.
    let order = ["session_authorization", "role"];
    let mut names: Vec<&String> = to.settings.keys().chain(from.settings.keys()).collect();
    names.sort_by_key(|name| {
        (
            !order.contains(&name.as_str()),
            order.iter().position(|first| first == name),
            *name,
        )
    });
    names.dedup();
    for name in names {
        match (from.settings.get(name), to.settings.get(name)) {
            (_, Some(value)) if from.settings.get(name) != Some(value) => {
                let _ = write!(settings, "SELECT pg_catalog.set_config(");
                settings.extend(literal(name.as_bytes()));
                settings.push(b',');
                settings.extend(literal(value));
                settings.extend_from_slice(b", false);");
            }
            (Some(_), None) => {
                settings.extend_from_slice(b"RESET ");
                settings.extend(identifier(name.as_bytes()));
                settings.push(b';');
            }
            _ => {}
        }
    }
    let mut prepared = Vec::new();
    for (name, text) in &from.prepared {
        if to.prepared.get(name) != Some(text) {
            prepared.extend_from_slice(b"DEALLOCATE ");
            prepared.extend(identifier(name));
            prepared.push(b';');
        }
    }
    for (name, text) in &to.prepared {
        if from.prepared.get(name) != Some(text) {
            prepared.extend_from_slice(text);
            prepared.push(b';');
        }
    }
    [settings, prepared]
        .into_iter()
        .filter(|query| !query.is_empty())
        .collect()
}

/// `text` as an escape string constant, which reads the same whatever
/// `standard_conforming_strings` is: `E'…'`, a quote and a backslash
/// doubled.
#[must_use]
pub fn literal(text: &[u8]) -> Vec<u8> {
    let mut literal = Vec::with_capacity(text.len() + 3);
    literal.extend_from_slice(b"E'");
    for &byte in text {
        if byte == b'\'' || byte == b'\\' {
            literal.push(byte);
        }
        literal.push(byte);
    }
    literal.push(b'\'');
    literal
}

/// `name` as a quoted identifier: `"…"`, a double quote doubled.
fn identifier(name: &[u8]) -> Vec<u8> {
    let mut quoted = Vec::with_capacity(name.len() + 2);
    quoted.push(b'"');
    for &byte in name {
        if byte == b'"' {
            quoted.push(byte);
        }
        quoted.push(byte);
    }
    quoted.push(b'"');
    quoted
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{State, literal, read, replay, snapshot};

    fn state(settings: &[(&str, &str)], prepared: &[(&str, &str)]) -> State {
        State {
            settings: settings
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
                .collect(),
            prepared: prepared
                .iter()
                .map(|(name, text)| (name.as_bytes().to_vec(), text.as_bytes().to_vec()))
                .collect(),
        }
    }

    fn texts(queries: &[Vec<u8>]) -> Vec<String> {
        queries
            .iter()
            .map(|query| String::from_utf8(query.clone()).unwrap())
            .collect()
    }

    #[test]
    fn a_literal_reads_the_same_under_every_string_setting() {
        assert_eq!(literal(b"it's a \\ path"), b"E'it''s a \\\\ path'");
    }

    #[test]
    fn the_snapshot_asks_for_each_name_it_is_given() {
        let names = BTreeSet::from(["app.tenant".to_owned(), "role".to_owned()]);
        let query = String::from_utf8(snapshot(&names)).unwrap();
        assert!(
            query.contains("ARRAY[E'app.tenant',E'role']::pg_catalog.text[]"),
            "{query}"
        );
        let none = String::from_utf8(snapshot(&BTreeSet::new())).unwrap();
        assert!(none.contains("ARRAY[]::pg_catalog.text[]"), "{none}");
    }

    #[test]
    fn a_snapshot_s_rows_are_read_into_the_state() {
        let row = |kind: &str, name: &str, value: Option<&str>| {
            vec![
                Some(kind.as_bytes().to_vec()),
                Some(name.as_bytes().to_vec()),
                value.map(|value| value.as_bytes().to_vec()),
            ]
        };
        let rows = [
            row("2", "timezone", Some("UTC")),
            row("1", "TimeZone", Some("Etc/UTC")),
            row("2", "app.tenant", Some("acme")),
            row("2", "app.unset", None),
            row("3", "q1", Some("PREPARE q1 AS SELECT 1;")),
        ];
        assert_eq!(
            read(&rows).map(|read| read.state),
            Some(state(
                &[("app.tenant", "acme"), ("timezone", "Etc/UTC")],
                &[("q1", "PREPARE q1 AS SELECT 1")]
            ))
        );
        assert_eq!(read(&[row("4", "x", Some("y"))]), None);
        assert_eq!(read(&[row("1", "x", None)]), None);
        assert_eq!(read(&[vec![None]]), None);
        assert_eq!(
            read(&[row("1", "\u{fffd}", Some("y"))]).map(|read| read.state.settings.len()),
            Some(1)
        );
        for kind in [b"1", b"2"] {
            let unreadable = vec![Some(kind.to_vec()), Some(vec![0xff]), Some(b"y".to_vec())];
            assert_eq!(read(&[unreadable]), None);
        }
    }

    #[test]
    fn a_statement_s_own_prepare_is_cut_out_of_its_query_string() {
        let prepared = |name: &str, text: &str| {
            let rows = [vec![
                Some(b"3".to_vec()),
                Some(name.as_bytes().to_vec()),
                Some(text.as_bytes().to_vec()),
            ]];
            let read = read(&rows).unwrap();
            let made = String::from_utf8(read.state.prepared[name.as_bytes()].clone()).unwrap();
            (made, read.undivided)
        };
        let cut = |made: &str| (made.to_owned(), false);
        let string = "PREPARE a AS SELECT 1; PREPARE \"B\" AS SELECT 2; UPDATE counters SET n = n + 1 -- done";
        assert_eq!(prepared("a", string), cut("PREPARE a AS SELECT 1"));
        assert_eq!(prepared("B", string), cut("PREPARE \"B\" AS SELECT 2"));
        assert_eq!(
            prepared(
                "a",
                "PREPARE a AS SELECT 1; DEALLOCATE a; prepare A as select 3"
            ),
            cut("prepare A as select 3"),
            "the last of the name's is the one that stands"
        );
        assert_eq!(
            prepared("q", "PREPARE q AS SELECT 'it\\'' ; SELECT 1"),
            cut("PREPARE q AS SELECT 'it\\''"),
            "the one reading of a backslash that lexes"
        );
        assert_eq!(
            prepared("q", "PREPARE q AS SELECT E'\\\\'; SELECT 1"),
            cut("PREPARE q AS SELECT E'\\\\'"),
            "two readings that agree"
        );
        for whole in [
            "SELECT 'open",
            "EXECUTE 'PREPARE q AS SELECT 1'",
            "PREPARE q AS SELECT '\\'; PREPARE q AS SELECT 2; --'",
        ] {
            assert_eq!(
                prepared("q", whole),
                (whole.to_owned(), true),
                "none found, or two that differ: the whole text, undivided"
            );
        }
    }

    #[test]
    fn the_replay_sets_what_differs_and_resets_what_the_session_has_not() {
        let from = state(
            &[
                ("work_mem", "4MB"),
                ("app.tenant", "other"),
                ("datestyle", "ISO, MDY"),
            ],
            &[],
        );
        let to = state(
            &[
                ("work_mem", "8MB"),
                ("role", "reader"),
                ("datestyle", "ISO, MDY"),
            ],
            &[],
        );
        assert_eq!(
            texts(&replay(&from, &to, false)),
            [
                "SELECT pg_catalog.set_config(E'role',E'reader', false);RESET \"app.tenant\";\
              SELECT pg_catalog.set_config(E'work_mem',E'8MB', false);"
            ]
        );
    }

    #[test]
    fn the_session_s_identity_is_set_before_the_rest() {
        let to = state(
            &[("a", "1"), ("role", "r"), ("session_authorization", "s")],
            &[],
        );
        let replayed = texts(&replay(&State::default(), &to, true));
        assert_eq!(
            replayed,
            [
                "DISCARD SEQUENCES;SELECT pg_catalog.set_config(E'session_authorization',E's', false);\
              SELECT pg_catalog.set_config(E'role',E'r', false);SELECT pg_catalog.set_config(E'a',E'1', false);"
            ]
        );
    }

    #[test]
    fn prepared_statements_are_made_after_the_settings_in_a_query_of_their_own() {
        let from = state(
            &[],
            &[
                ("old\"", "PREPARE \"old\"\"\" AS SELECT 1"),
                ("same", "PREPARE same AS SELECT 2"),
                ("changed", "PREPARE changed AS SELECT 3"),
            ],
        );
        let to = state(
            &[("search_path", "app")],
            &[
                ("same", "PREPARE same AS SELECT 2"),
                ("changed", "PREPARE changed AS SELECT 4"),
                ("new\"", "PREPARE \"new\"\"\" AS SELECT 5"),
            ],
        );
        assert_eq!(
            texts(&replay(&from, &to, false)),
            [
                "SELECT pg_catalog.set_config(E'search_path',E'app', false);".to_owned(),
                "DEALLOCATE \"changed\";DEALLOCATE \"old\"\"\";PREPARE changed AS SELECT 4;PREPARE \"new\"\"\" AS SELECT 5;".to_owned(),
            ]
        );
    }

    #[test]
    fn nothing_differs_nothing_is_replayed() {
        let same = state(&[("a", "1")], &[("q", "PREPARE q AS SELECT 1")]);
        assert_eq!(replay(&same, &same, false), Vec::<Vec<u8>>::new());
        assert_eq!(texts(&replay(&same, &same, true)), ["DISCARD SEQUENCES;"]);
        assert_eq!(State::default().settings, BTreeMap::new());
    }
}
