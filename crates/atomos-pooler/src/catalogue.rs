// SPDX-License-Identifier: Apache-2.0

//! Which of a database's own functions leave state behind in a session,
//! read from its catalogue (decision 0158).
//!
//! The classifier sees what a statement calls by name, not what the called
//! function does. A function of the database's own that takes a session
//! advisory lock, changes a setting, listens, makes a temporary object or
//! runs SQL it builds at run time leaves state the pooler cannot carry --
//! so a session that calls one keeps its connection. The pooler reads the
//! catalogue with [`QUERY`] and decides here:
//!
//! - **sensitive** routines: a body in SQL or PL/pgSQL that, read by the
//!   pooler's own lexer, does any of that; a routine in another language
//!   that no extension installed; and, to a fixed point, every routine
//!   that calls a sensitive one by name or depends on one (a `BEGIN
//!   ATOMIC` body on what it calls); an aggregate is read as calls of its
//!   support functions, built-in ones among them. A routine of an
//!   extension in a compiled language is trusted, but for those
//!   [`EXTENSION_SETTERS`] names: the extensions a database may have are
//!   the Access Standard's list (DAS-108, roadmap M5.85), which excludes
//!   `dblink`, PL/Python and loaded globals -- and `dblink`'s functions pin
//!   by their name anyway;
//! - an **opaque** database: one where a sensitive routine, or a built-in
//!   one that takes a lock or changes a setting, runs without being called
//!   by name -- from a view, a default, a check, a rule, a policy, a
//!   trigger, a type's default, or as an operator, a cast, a type's input
//!   or an event trigger. No statement's tokens show such a call, so every
//!   session of an opaque database keeps its connection from its first
//!   statement.
//!
//! The pooler reads the catalogue again when a transaction that may have
//! changed it ends (`CREATE`, `ALTER`, `DROP`, an anonymous block, a call of
//! a routine [`Catalogue::changing`] names), and whenever the event trigger
//! tells of a change; until it has, every session of the database keeps
//! its connection, unpinned, to be judged by the catalogue read.

use std::collections::{BTreeMap, BTreeSet};

use atomos_pgwire::classifier::{self, Effects, Pin};
use atomos_pgwire::lexer::{self, Token};

/// The query that reads what the verdict needs: each row its kind, then up
/// to five text columns. It runs under no timeout of the session's: the
/// pooler reads it at the end of a session's transaction, on the session's
/// connection, where a statement timeout the session set would cut it off;
/// each is set for the query's transaction alone. It comes in UTF-8, the
/// one client encoding the pooler lets a session have.
///
/// - `routine`: a function, procedure or aggregate outside `pg_catalog`
///   and `information_schema` -- its object identifier, name, language,
///   whether an extension installed it, and its body where it is SQL or
///   PL/pgSQL (a `BEGIN ATOMIC` body as `pg_get_function_sqlbody` writes
///   it), or an aggregate's support functions written as calls: `SELECT
///   f(), g()`, a built-in one behind it having no dependency recorded;
/// - `edge`: a routine that depends on another, by their identifiers;
/// - `depended`: a routine something other than a routine depends on;
/// - `implicit`: the text of an expression that runs without being named
///   in a statement -- for an operator or a cast of the database's own, a
///   call of its function by name, since a built-in function behind it has
///   no dependency recorded (PostgreSQL 15 and later record none on pinned
///   objects).
pub const QUERY: &str = "\
SET LOCAL statement_timeout = 0; SET LOCAL lock_timeout = 0; SET LOCAL transaction_timeout = 0; \
SELECT 'routine', p.oid::pg_catalog.text, p.proname::pg_catalog.text, l.lanname::pg_catalog.text, \
(EXISTS (SELECT FROM pg_catalog.pg_depend e WHERE e.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass \
AND e.objid = p.oid AND e.deptype = 'e'))::pg_catalog.text, \
CASE WHEN p.prosqlbody IS NOT NULL THEN pg_catalog.pg_get_function_sqlbody(p.oid) \
WHEN l.lanname IN ('sql', 'plpgsql') THEN p.prosrc \
WHEN p.prokind = 'a' THEN (SELECT 'SELECT ' || pg_catalog.string_agg(pg_catalog.quote_ident(f.proname) || '()', ', ') \
FROM pg_catalog.pg_aggregate a JOIN pg_catalog.pg_proc f ON f.oid IN (a.aggtransfn, a.aggfinalfn, \
a.aggcombinefn, a.aggserialfn, a.aggdeserialfn, a.aggmtransfn, a.aggminvtransfn, a.aggmfinalfn) \
WHERE a.aggfnoid = p.oid) END \
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
JOIN pg_catalog.pg_language l ON l.oid = p.prolang \
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') \
UNION ALL SELECT 'edge', d.objid::pg_catalog.text, d.refobjid::pg_catalog.text, NULL, NULL, NULL \
FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass \
AND d.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND d.deptype = 'n' \
UNION ALL SELECT 'depended', d.refobjid::pg_catalog.text, NULL, NULL, NULL, NULL \
FROM pg_catalog.pg_depend d WHERE d.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass \
AND d.classid <> 'pg_catalog.pg_proc'::pg_catalog.regclass AND d.deptype = 'n' \
UNION ALL SELECT 'implicit', NULL, NULL, NULL, NULL, pg_catalog.pg_get_viewdef(c.oid) \
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
WHERE c.relkind IN ('v', 'm') AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
UNION ALL SELECT 'implicit', NULL, NULL, NULL, NULL, pg_catalog.pg_get_expr(d.adbin, d.adrelid) \
FROM pg_catalog.pg_attrdef d \
UNION ALL SELECT 'implicit', NULL, NULL, NULL, NULL, pg_catalog.pg_get_constraintdef(c.oid) \
FROM pg_catalog.pg_constraint c WHERE c.contype = 'c' \
UNION ALL SELECT 'implicit', NULL, NULL, NULL, NULL, pg_catalog.pg_get_ruledef(r.oid) \
FROM pg_catalog.pg_rewrite r JOIN pg_catalog.pg_class c ON c.oid = r.ev_class \
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
WHERE r.rulename <> '_RETURN' AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
UNION ALL SELECT 'implicit', NULL, NULL, NULL, NULL, pg_catalog.concat_ws(' ', \
pg_catalog.pg_get_expr(p.polqual, p.polrelid), pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid)) \
FROM pg_catalog.pg_policy p \
UNION ALL SELECT 'implicit', NULL, NULL, NULL, NULL, pg_catalog.pg_get_triggerdef(t.oid) \
FROM pg_catalog.pg_trigger t WHERE NOT t.tgisinternal \
UNION ALL SELECT 'implicit', NULL, NULL, NULL, NULL, pg_catalog.pg_get_expr(t.typdefaultbin, 0) \
FROM pg_catalog.pg_type t WHERE t.typdefaultbin IS NOT NULL \
UNION ALL SELECT 'implicit', NULL, NULL, NULL, NULL, pg_catalog.quote_ident(f.proname) || '()' \
FROM pg_catalog.pg_operator o JOIN pg_catalog.pg_namespace n ON n.oid = o.oprnamespace \
JOIN pg_catalog.pg_proc f ON f.oid = o.oprcode \
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') \
UNION ALL SELECT 'implicit', NULL, NULL, NULL, NULL, pg_catalog.quote_ident(f.proname) || '()' \
FROM pg_catalog.pg_cast c JOIN pg_catalog.pg_proc f ON f.oid = c.castfunc \
WHERE c.oid >= 16384";

/// The channel a database's event trigger notifies of every change of its
/// catalogue, the database's name the payload.
pub const CHANNEL: &str = "atomos_catalogue";

/// The event trigger that tells the pooler of every change of a database's
/// catalogue, whoever makes it -- a migration under another role, through
/// another node's pooler: after each DDL command it notifies [`CHANNEL`],
/// delivered when the change commits. An event trigger only a superuser
/// makes, so no database's owner can: the cluster's instance manager makes
/// it once in `template1`, which every database made later is a copy of
/// (`atomos_db::preparation::template`, roadmap M5.29); the pooler listens
/// and reads the catalogue again (`Engine::catalogue_changed`).
pub const EVENT_TRIGGER: &str = "\
CREATE FUNCTION public.atomos_catalogue_changed() RETURNS event_trigger LANGUAGE plpgsql AS \
$$BEGIN PERFORM pg_catalog.pg_notify('atomos_catalogue', pg_catalog.current_database()); END$$; \
CREATE EVENT TRIGGER atomos_catalogue_changed ON ddl_command_end \
EXECUTE FUNCTION public.atomos_catalogue_changed()";

/// The routines of the extensions a database may have (roadmap M5.85) that
/// change a setting of the session. Compiled, they are read by no lexer:
/// they are found by the symbols their libraries import (`SetConfigOption`,
/// `set_config_option`), which of PostgreSQL 17's own modules on the list
/// only `pg_trgm` does -- its `set_limit`, which sets
/// `pg_trgm.similarity_threshold`. An extension added to the list is read
/// the same way, and its routines that change a setting are named here.
pub const EXTENSION_SETTERS: [&str; 1] = ["set_limit"];

/// The words that, starting a PL/pgSQL statement, leave state behind --
/// `do` a block nobody reads, `prepare` and `deallocate` the session's
/// statements.
const STATEFUL: [&str; 9] = [
    "set",
    "reset",
    "listen",
    "load",
    "discard",
    "unlisten",
    "do",
    "prepare",
    "deallocate",
];

/// The words after which a PL/pgSQL statement starts.
const STATEMENT_STARTS: [&str; 5] = ["begin", "then", "else", "loop", "exception"];

/// One row of [`QUERY`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    /// A routine of the database's own.
    Routine {
        /// Its object identifier.
        oid: u32,
        /// Its name.
        name: String,
        /// Its language.
        language: String,
        /// Whether an extension installed it.
        extension: bool,
        /// Its body, where it is SQL or PL/pgSQL; an aggregate's support
        /// functions, as calls.
        body: Option<Vec<u8>>,
    },
    /// A routine that depends on another.
    Edge {
        /// The dependent routine.
        from: u32,
        /// The routine it depends on.
        to: u32,
    },
    /// A routine that something other than a routine depends on.
    Depended {
        /// The routine.
        oid: u32,
    },
    /// An expression that runs without being named in a statement.
    Implicit {
        /// Its text.
        text: Vec<u8>,
    },
}

impl Row {
    /// A row as [`QUERY`] returns it, its six columns as the server sent
    /// them -- NULL where its `SELECT` writes NULL, an object identifier as
    /// the decimal text `oid` is written in, whether an extension
    /// installed a routine as `boolean` is cast to text; `None` for a row
    /// that is no row of the query's.
    #[must_use]
    pub fn read(values: &[Option<&[u8]>]) -> Option<Row> {
        let words = |bytes: &[u8]| std::str::from_utf8(bytes).ok().map(str::to_owned);
        Some(match *values {
            [
                Some(b"routine"),
                Some(oid),
                Some(name),
                Some(language),
                Some(extension),
                body,
            ] => Row::Routine {
                oid: object(oid)?,
                name: words(name)?,
                language: words(language)?,
                extension: match extension {
                    b"true" => true,
                    b"false" => false,
                    _ => return None,
                },
                body: body.map(<[u8]>::to_vec),
            },
            [Some(b"edge"), Some(from), Some(to), None, None, None] => Row::Edge {
                from: object(from)?,
                to: object(to)?,
            },
            [Some(b"depended"), Some(oid), None, None, None, None] => {
                Row::Depended { oid: object(oid)? }
            }
            [Some(b"implicit"), None, None, None, None, text] => Row::Implicit {
                text: text.map_or_default(<[u8]>::to_vec),
            },
            _ => return None,
        })
    }
}

/// An object identifier as PostgreSQL writes `oid` as text: its decimal
/// digits, no sign and no leading zero -- `+5` and `05` are no text it
/// writes, though Rust's reading of a number would take them.
fn object(text: &[u8]) -> Option<u32> {
    let word = std::str::from_utf8(text).ok()?;
    word.parse::<u32>()
        .ok()
        .filter(|oid| oid.to_string() == word)
}

/// What the catalogue says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Catalogue {
    /// The names of the sensitive routines, lowercase: a session that
    /// calls one keeps its connection.
    pub sensitive: BTreeSet<String>,
    /// The names of the routines that may change the catalogue, lowercase:
    /// DDL in their body, SQL they build at run time, or a body the pooler
    /// does not read. The catalogue is read again after a call of one.
    pub changing: BTreeSet<String>,
    /// Why every session keeps its connection, where one does: a
    /// sensitive routine or effect runs without being named.
    pub opaque: Option<Opaque>,
}

/// Why a database is opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opaque {
    /// The catalogue has not been read yet, or was changed since.
    Unread,
    /// An expression that runs without being named calls this sensitive
    /// function or takes a lock or changes a setting itself.
    Implicit(String),
    /// Something other than a routine depends on this sensitive routine:
    /// an operator, a cast, a type, a trigger or an event trigger.
    Depended(String),
}

impl Catalogue {
    /// The catalogue of a database not read yet: opaque.
    #[must_use]
    pub fn unread() -> Catalogue {
        Catalogue {
            sensitive: BTreeSet::new(),
            changing: BTreeSet::new(),
            opaque: Some(Opaque::Unread),
        }
    }

    /// The verdict on these rows of [`QUERY`].
    #[must_use]
    pub fn of(rows: &[Row]) -> Catalogue {
        let mut names: BTreeMap<u32, &str> = BTreeMap::new();
        let mut calls: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
        let mut sensitive: BTreeSet<u32> = BTreeSet::new();
        let mut changing: BTreeSet<u32> = BTreeSet::new();
        for row in rows {
            if let Row::Routine {
                oid,
                name,
                language,
                extension,
                body,
            } = row
            {
                names.insert(*oid, name);
                match body {
                    Some(body) => {
                        let read = routine(language, body);
                        if read.stateful {
                            sensitive.insert(*oid);
                        }
                        if read.changes {
                            changing.insert(*oid);
                        }
                        calls.insert(*oid, read.calls);
                    }
                    None if *extension => {
                        if EXTENSION_SETTERS.contains(&name.to_ascii_lowercase().as_str()) {
                            sensitive.insert(*oid);
                        }
                    }
                    None => {
                        sensitive.insert(*oid);
                        changing.insert(*oid);
                    }
                }
            }
        }
        reach(&mut sensitive, &names, &calls, rows);
        reach(&mut changing, &names, &calls, rows);
        let sensitive_names = named(&sensitive, &names);
        let opaque = rows.iter().find_map(|row| match row {
            Row::Implicit { text } => implicit(text, &sensitive_names),
            Row::Depended { oid } if sensitive.contains(oid) => Some(Opaque::Depended(
                names.get(oid).copied().unwrap_or_default().to_owned(),
            )),
            _ => None,
        });
        Catalogue {
            sensitive: sensitive_names,
            changing: named(&changing, &names),
            opaque,
        }
    }
}

/// `set` grown to a fixed point by every routine that calls one of it by
/// name or depends on one of it.
fn reach(
    set: &mut BTreeSet<u32>,
    names: &BTreeMap<u32, &str>,
    calls: &BTreeMap<u32, BTreeSet<String>>,
    rows: &[Row],
) {
    loop {
        let reached = named(set, names);
        let before = set.len();
        for (oid, called) in calls {
            if called.iter().any(|name| reached.contains(name)) {
                set.insert(*oid);
            }
        }
        for row in rows {
            if let Row::Edge { from, to } = row
                && set.contains(to)
                && names.contains_key(from)
            {
                set.insert(*from);
            }
        }
        if set.len() == before {
            return;
        }
    }
}

/// The lowercase names of the routines `set`.
fn named(set: &BTreeSet<u32>, names: &BTreeMap<u32, &str>) -> BTreeSet<String> {
    set.iter()
        .filter_map(|oid| names.get(oid))
        .map(|name| name.to_ascii_lowercase())
        .collect()
}

/// What a routine's body says of it.
struct Read {
    /// Whether it leaves state behind.
    stateful: bool,
    /// Whether it may change the catalogue.
    changes: bool,
    /// The names it may call.
    calls: BTreeSet<String>,
}

/// What a routine's body says: whether it leaves state behind, whether it
/// may change the catalogue, and the names it calls.
fn routine(language: &str, body: &[u8]) -> Read {
    let effects = classifier::effects_of(body);
    let mut stateful = leaves_state(&effects);
    let mut changes = effects.catalogue
        || effects.pins.contains(&Pin::AnonymousBlock)
        || effects.pins.contains(&Pin::Unclassified);
    if language == "plpgsql" {
        if let Ok(tokens) = lexer::lex(body, true) {
            stateful |= plpgsql(body, &tokens);
            changes |= tokens.iter().any(|token| token.is(body, "execute"));
        } else {
            stateful = true;
            changes = true;
        }
    }
    Read {
        stateful,
        changes,
        calls: effects.calls,
    }
}

/// Whether effects leave state behind in the session -- or may set a
/// client encoding, under which what the session sends next in its
/// transaction is read otherwise than the classifier reads it (`SET LOCAL
/// client_encoding` in a function's body names no setting it keeps).
fn leaves_state(effects: &Effects) -> bool {
    !effects.pins.is_empty()
        || !effects.settings.is_empty()
        || effects.prepared
        || !effects.clears.is_empty()
        || effects.foreign_encoding
}

/// Whether a PL/pgSQL body runs SQL it builds (`EXECUTE`), makes a
/// temporary object, names the temporary schema or `pg_settings`, or
/// starts a statement that leaves state behind.
fn plpgsql(body: &[u8], tokens: &[Token]) -> bool {
    tokens.iter().enumerate().any(|(at, token)| {
        let starts = at == 0
            || tokens[at - 1].is_operator(body, ";")
            || tokens[at - 1].is_operator(body, ">>")
            || STATEMENT_STARTS
                .iter()
                .any(|word| tokens[at - 1].is(body, word));
        let temporary = token.is(body, "create")
            && tokens[at + 1..]
                .iter()
                .find(|next| !next.is(body, "global") && !next.is(body, "local"))
                .is_some_and(|next| next.is(body, "temp") || next.is(body, "temporary"));
        token.is(body, "execute")
            || names(body, token, b"pg_temp")
            || names(body, token, b"pg_settings")
            || temporary
            || (starts && STATEFUL.iter().any(|word| token.is(body, word)))
    })
}

/// Whether a token names `name` or one beginning with it, in any case,
/// quoted or not, or is a string that holds it: the temporary schema in a
/// `search_path`.
fn names(body: &[u8], token: &Token, name: &[u8]) -> bool {
    let holds = |text: Vec<u8>| {
        text.to_ascii_lowercase()
            .windows(name.len())
            .any(|window| window == name)
    };
    lexer::name(body, token)
        .or_else(|| lexer::string(body, token, true))
        .is_some_and(holds)
}

/// Why an expression that runs without being named makes the database
/// opaque, where it does. A view that reads `pg_settings` is one: updated
/// in its place, it updates `pg_settings`, whose rule sets the settings
/// its rows name -- the client encoding among them -- under a name no
/// statement shows.
fn implicit(text: &[u8], sensitive: &BTreeSet<String>) -> Option<Opaque> {
    let settings = lexer::lex(text, true).is_ok_and(|tokens| {
        tokens.iter().any(|token| {
            lexer::name(text, token).is_some_and(|name| name.eq_ignore_ascii_case(b"pg_settings"))
        })
    });
    if settings {
        return Some(Opaque::Implicit("pg_settings".to_owned()));
    }
    let effects = classifier::effects_of(text);
    if let Some(pin) = effects.pins.iter().next() {
        return Some(Opaque::Implicit(pin.word().to_owned()));
    }
    if let Some(setting) = effects.settings.iter().next() {
        return Some(Opaque::Implicit(format!("set_config({setting})")));
    }
    effects
        .calls
        .iter()
        .find(|name| sensitive.contains(*name))
        .map(|name| Opaque::Implicit(name.clone()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Catalogue, Opaque, Row};

    fn routine(oid: u32, name: &str, language: &str, body: Option<&str>) -> Row {
        Row::Routine {
            oid,
            name: name.to_owned(),
            language: language.to_owned(),
            extension: false,
            body: body.map(|body| body.as_bytes().to_vec()),
        }
    }

    /// An aggregate, its support functions as the query writes them.
    fn aggregate(oid: u32, name: &str, support: &str) -> Row {
        routine(oid, name, "internal", Some(support))
    }

    /// A compiled routine an extension installed.
    fn extension_s(oid: u32, name: &str) -> Row {
        Row::Routine {
            oid,
            name: name.to_owned(),
            language: "c".to_owned(),
            extension: true,
            body: None,
        }
    }

    fn sensitive(rows: &[Row]) -> Vec<String> {
        Catalogue::of(rows).sensitive.into_iter().collect()
    }

    #[test]
    fn a_row_is_read_as_the_query_writes_it() {
        let read = Row::read(&[
            Some(b"routine"),
            Some(b"16384"),
            Some(b"take_turn"),
            Some(b"plpgsql"),
            Some(b"false"),
            Some(b"BEGIN END"),
        ]);
        assert_eq!(
            read,
            Some(routine(16_384, "take_turn", "plpgsql", Some("BEGIN END")))
        );
        assert_eq!(
            Row::read(&[
                Some(b"routine"),
                Some(b"16385"),
                Some(b"total"),
                Some(b"internal"),
            ]),
            None,
            "a routine row says whether an extension installed it"
        );
        assert_eq!(
            Row::read(&[Some(b"edge"), Some(b"1"), Some(b"2"), None, None, None]),
            Some(Row::Edge { from: 1, to: 2 })
        );
        assert_eq!(
            Row::read(&[Some(b"depended"), Some(b"7"), None, None, None, None]),
            Some(Row::Depended { oid: 7 })
        );
        assert_eq!(
            Row::read(&[Some(b"implicit"), None, None, None, None, None]),
            Some(Row::Implicit { text: Vec::new() })
        );
        assert_eq!(Row::read(&[Some(b"other")]), None);
        assert_eq!(Row::read(&[Some(b"edge"), Some(b"x"), Some(b"2")]), None);
        assert_eq!(Row::read(&[]), None);
    }

    /// Partition of what is no row of [`QUERY`] (oracle: its `SELECT`s --
    /// six columns, NULL where a `SELECT` writes NULL, `oid` and `boolean`
    /// cast to text as PostgreSQL writes them): each is refused, and the
    /// same row as the query writes it is read.
    #[test]
    fn a_row_the_query_never_writes_is_refused() {
        let edge = |from: &'static [u8], to: &'static [u8]| {
            Row::read(&[Some(b"edge"), Some(from), Some(to), None, None, None])
        };
        assert_eq!(
            edge(b"5", b"4294967295"),
            Some(Row::Edge {
                from: 5,
                to: u32::MAX
            })
        );
        assert_eq!(edge(b"0", b"6"), Some(Row::Edge { from: 0, to: 6 }));
        for oid in [&b"+5"[..], b"05", b"-1", b"4294967296", b" 5", b""] {
            assert_eq!(edge(oid, b"6"), None, "{oid:?}");
        }
        assert_eq!(
            Row::read(&[
                Some(b"edge"),
                Some(b"1"),
                Some(b"2"),
                Some(b"x"),
                None,
                None
            ]),
            None,
            "a value where the query writes NULL"
        );
        assert_eq!(
            Row::read(&[Some(b"depended"), Some(b"7"), None, None, None]),
            None,
            "five columns"
        );
        assert_eq!(
            Row::read(&[Some(b"implicit"), None, None, None, None, None, None]),
            None,
            "seven columns"
        );
        let routine = |extension: &'static [u8]| {
            Row::read(&[
                Some(b"routine"),
                Some(b"16384"),
                Some(b"f"),
                Some(b"c"),
                Some(extension),
                None,
            ])
        };
        assert!(matches!(
            routine(b"true"),
            Some(Row::Routine {
                extension: true,
                ..
            })
        ));
        assert!(matches!(
            routine(b"false"),
            Some(Row::Routine {
                extension: false,
                ..
            })
        ));
        assert_eq!(routine(b"t"), None, "boolean's text output, not its cast");
    }

    #[test]
    fn a_routine_that_leaves_state_is_sensitive() {
        let rows = [
            routine(1, "lock_it", "sql", Some("SELECT pg_advisory_lock(1)")),
            routine(
                2,
                "tenant",
                "plpgsql",
                Some("BEGIN IF true THEN SET app.tenant = 'a'; END IF; END"),
            ),
            routine(
                3,
                "dynamic",
                "plpgsql",
                Some("BEGIN EXECUTE 'SELECT 1'; END"),
            ),
            routine(
                4,
                "scratch",
                "plpgsql",
                Some("BEGIN CREATE GLOBAL TEMP TABLE t (a int); END"),
            ),
            routine(
                5,
                "listens",
                "plpgsql",
                Some("<<l>> BEGIN LISTEN jobs; END"),
            ),
            routine(
                6,
                "temp_schema",
                "plpgsql",
                Some("BEGIN INSERT INTO pg_temp.t VALUES (1); END"),
            ),
            routine(
                7,
                "update",
                "plpgsql",
                Some("BEGIN UPDATE t SET a = 1; END"),
            ),
            routine(8, "pure", "sql", Some("SELECT 1")),
            routine(9, "broken", "plpgsql", Some("BEGIN 'open")),
            routine(10, "native", "c", None),
            routine(11, "rows", "sql", Some("BEGIN ATOMIC SELECT 1; END")),
            routine(
                12,
                "block",
                "plpgsql",
                Some("BEGIN DO $d$BEGIN PERFORM pg_advisory_lock(7); END$d$; END"),
            ),
            routine(
                13,
                "takeover",
                "plpgsql",
                Some("BEGIN IF true THEN DEALLOCATE \"atomos/1\"; END IF; END"),
            ),
            routine(
                14,
                "quoted_temp",
                "plpgsql",
                Some("BEGIN PERFORM set_config('search_path', 'PG_TEMP', false); END"),
            ),
            routine(
                15,
                "settings_table",
                "plpgsql",
                Some("BEGIN UPDATE \"pg_settings\" SET setting = '1s'; END"),
            ),
            routine(
                16,
                "atomic_reader",
                "sql",
                Some("BEGIN ATOMIC UPDATE pg_settings SET setting = 'x'; END"),
            ),
        ];
        assert_eq!(
            sensitive(&rows),
            [
                "atomic_reader",
                "block",
                "broken",
                "dynamic",
                "listens",
                "lock_it",
                "native",
                "quoted_temp",
                "scratch",
                "settings_table",
                "takeover",
                "temp_schema",
                "tenant"
            ]
        );
        assert_eq!(Catalogue::of(&rows).opaque, None);
    }

    #[test]
    fn a_routine_that_may_set_the_client_encoding_is_sensitive() {
        // Under it, what the session sends next in its transaction is read
        // otherwise; a SET LOCAL keeps no setting, but is told all the same.
        let rows = [
            routine(
                1,
                "encoding",
                "sql",
                Some("SET LOCAL client_encoding = 'SJIS'"),
            ),
            routine(2, "names", "sql", Some("SET LOCAL NAMES 'SJIS'")),
            routine(
                3,
                "unicode",
                "sql",
                Some("SET LOCAL client_encoding = 'UTF8'"),
            ),
            routine(
                4,
                "c_locale",
                "sql",
                Some("SET LOCAL client_encoding = 'SQL_ASCII'"),
            ),
        ];
        assert_eq!(sensitive(&rows), ["encoding", "names"]);
    }

    #[test]
    fn a_routine_that_calls_a_sensitive_one_is_sensitive_to_a_fixed_point() {
        let rows = [
            routine(
                1,
                "inner",
                "sql",
                Some("SELECT set_config('app.x', '1', false)"),
            ),
            routine(2, "middle", "plpgsql", Some("BEGIN PERFORM inner(); END")),
            routine(3, "outer", "sql", Some("SELECT middle()")),
            aggregate(4, "aggregate", "SELECT outer(), int4smaller()"),
            Row::Edge { from: 4, to: 3 },
            Row::Edge { from: 99, to: 3 },
            routine(5, "apart", "sql", Some("SELECT 1")),
            aggregate(6, "summed", "SELECT apart()"),
            Row::Edge { from: 6, to: 5 },
            routine(7, "depends", "sql", Some("SELECT 2")),
            Row::Edge { from: 7, to: 3 },
        ];
        assert_eq!(
            sensitive(&rows),
            ["aggregate", "depends", "inner", "middle", "outer"]
        );
    }

    #[test]
    fn an_aggregate_over_a_built_in_that_leaves_state_is_sensitive() {
        let rows = [
            aggregate(1, "tenant_agg", "SELECT set_config()"),
            aggregate(2, "lock_agg", "SELECT int4pl(), pg_advisory_lock()"),
            aggregate(3, "total", "SELECT int4pl()"),
        ];
        assert_eq!(sensitive(&rows), ["lock_agg", "tenant_agg"]);
    }

    #[test]
    fn a_routine_without_a_body_is_trusted_only_as_an_extension_s() {
        // An alias of pg_advisory_lock in LANGUAGE internal, with a default
        // argument that depends on another routine.
        let rows = [
            routine(1, "lock_alias", "internal", None),
            routine(2, "one", "sql", Some("SELECT 1")),
            Row::Edge { from: 1, to: 2 },
        ];
        assert_eq!(sensitive(&rows), ["lock_alias"]);
    }

    #[test]
    fn an_extension_s_compiled_routine_is_trusted_but_where_it_sets_a_setting() {
        let rows = [
            extension_s(1, "crypt"),
            extension_s(2, "set_limit"),
            extension_s(3, "show_limit"),
        ];
        let catalogue = Catalogue::of(&rows);
        assert_eq!(
            catalogue.sensitive.into_iter().collect::<Vec<_>>(),
            ["set_limit"]
        );
        assert_eq!(catalogue.changing, BTreeSet::new());
    }

    #[test]
    fn a_sensitive_call_that_nobody_names_makes_the_database_opaque() {
        let lock = routine(1, "lock_it", "sql", Some("SELECT pg_advisory_lock(1)"));
        let implicit = |text: &str| Row::Implicit {
            text: text.as_bytes().to_vec(),
        };
        assert_eq!(
            Catalogue::of(&[
                lock.clone(),
                implicit("CREATE TRIGGER t BEFORE INSERT ON a EXECUTE FUNCTION lock_it()")
            ])
            .opaque,
            Some(Opaque::Implicit("lock_it".to_owned()))
        );
        assert_eq!(
            Catalogue::of(&[implicit("pg_try_advisory_lock(42)")]).opaque,
            Some(Opaque::Implicit("advisory-lock".to_owned()))
        );
        assert_eq!(
            Catalogue::of(&[implicit("set_config('app.x', 'y', false)")]).opaque,
            Some(Opaque::Implicit("set_config(app.x)".to_owned()))
        );
        assert_eq!(
            Catalogue::of(&[lock.clone(), Row::Depended { oid: 1 }]).opaque,
            Some(Opaque::Depended("lock_it".to_owned()))
        );
        assert_eq!(
            Catalogue::of(&[lock, Row::Depended { oid: 2 }, implicit("nextval('s')")]).opaque,
            None
        );
        // An operator or a cast over a built-in function, as the query
        // writes its call.
        assert_eq!(
            Catalogue::of(&[implicit("pg_advisory_lock()")]).opaque,
            Some(Opaque::Implicit("advisory-lock".to_owned()))
        );
        assert_eq!(
            Catalogue::of(&[implicit("set_config()")]).opaque,
            Some(Opaque::Implicit("dynamic-setting".to_owned()))
        );
        assert_eq!(Catalogue::of(&[implicit("int4()")]).opaque, None);
        for view in [
            "SELECT name, setting FROM pg_settings;",
            "SELECT s.name FROM pg_catalog.\"pg_settings\" s;",
        ] {
            assert_eq!(
                Catalogue::of(&[implicit(view)]).opaque,
                Some(Opaque::Implicit("pg_settings".to_owned())),
                "{view}"
            );
        }
        assert_eq!(
            Catalogue::of(&[implicit("SELECT 'pg_settings';")]).opaque,
            None
        );
    }

    #[test]
    fn a_routine_that_may_change_the_catalogue_is_named_to_a_fixed_point() {
        let rows = [
            routine(1, "migrate", "sql", Some("CREATE TABLE t (a int)")),
            routine(
                2,
                "dynamic",
                "plpgsql",
                Some("BEGIN EXECUTE 'SELECT 1'; END"),
            ),
            routine(3, "block", "sql", Some("DO 'BEGIN NULL; END'")),
            routine(4, "calls_it", "sql", Some("SELECT migrate()")),
            routine(5, "compiled", "c", None),
            routine(6, "plain", "sql", Some("SELECT 1")),
            routine(7, "broken", "plpgsql", Some("BEGIN 'open")),
        ];
        assert_eq!(
            Catalogue::of(&rows)
                .changing
                .into_iter()
                .collect::<Vec<_>>(),
            [
                "block", "broken", "calls_it", "compiled", "dynamic", "migrate"
            ]
        );
    }

    #[test]
    fn an_unread_catalogue_is_opaque() {
        let unread = Catalogue::unread();
        assert_eq!(unread.opaque, Some(Opaque::Unread));
        assert_eq!(unread.sensitive, BTreeSet::new());
        assert_eq!(Catalogue::default().opaque, None);
    }
}
