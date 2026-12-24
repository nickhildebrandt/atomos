// SPDX-License-Identifier: Apache-2.0

//! What SQL leaves behind in a session, read from its tokens.
//!
//! The pooler lends a session a server connection one transaction at a
//! time, and needs to know, of every statement a client sends, what state
//! it leaves on that connection beyond the transaction (decision 0158):
//!
//! - **settings** it may change, by name -- `SET`, `RESET`, `set_config`,
//!   `SET ROLE`, `SET SESSION CHARACTERISTICS` -- which the pooler reads
//!   back at the end of the transaction and carries to the next connection
//!   the session is lent;
//! - **prepared statements** made or dropped by SQL -- `PREPARE`,
//!   `DEALLOCATE` -- read back and carried the same way;
//! - **state that cannot be carried** ([`Pin`]): a channel listened on, a
//!   session advisory lock, a temporary object, a holdable cursor, a loaded
//!   library, the random generator's seed, an anonymous code block whose
//!   effect nobody can read, a connection of `dblink`'s, or a setting whose
//!   name is not written out. The session keeps its connection from then on;
//! - what clears state -- `DISCARD`, `DEALLOCATE ALL`, `UNLISTEN *`;
//! - every **function called**, which the pooler holds to what it found in
//!   the database's catalogue: a function of the database's own that may
//!   take a lock or change a setting pins the session too;
//! - whether the statement may change the **catalogue** -- `CREATE`,
//!   `ALTER`, `DROP` -- after which the pooler reads it again;
//! - whether it may set a **client encoding** a UTF-8 database reads
//!   otherwise than UTF-8 -- `SET client_encoding`, `SET NAMES`,
//!   `set_config('client_encoding', …)`, `LOCAL` or not, with any value but
//!   UTF-8's name, `SQL_ASCII`'s or `DEFAULT`. The classifier reads SQL as
//!   UTF-8 does; in another encoding a byte below 0x80 may be part of a
//!   character, and what it reads as a string the server may read as SQL.
//!   The pooler refuses such a statement before it runs.
//!
//! The classifier is conservative by construction: a function call is any
//! name followed by `(`, and any name after a `.` -- PostgreSQL calls a
//! function of one row argument by field selection, `t.f` or `(t).f` -- so
//! a table or a column named like a function is counted as a call, and a
//! statement it does not know leaves nothing but its calls.
//! Statements are cut at every semicolon outside a string, a quoted name
//! or a comment: only a `BEGIN ATOMIC` body holds one besides, and it is cut
//! too. Where a statement ends is the server's grammar's to say, and a
//! guess at it like psql's -- which a parameter named `begin` misleads --
//! could join a statement to the one before and miss what it does; a cut
//! too many may pin a session that defines a function, and misses nothing.

use std::collections::BTreeSet;
use std::fmt;

use crate::lexer::{self, Kind, Token};

/// State a statement leaves on its connection that the pooler cannot carry
/// to another, so the session keeps its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Pin {
    /// `LISTEN`: notifications arrive on this connection alone.
    Listen,
    /// A session advisory lock, held by this connection's backend.
    AdvisoryLock,
    /// A temporary table, view, sequence or function.
    TemporaryObject,
    /// A cursor declared `WITH HOLD`, which outlives its transaction.
    HoldableCursor,
    /// `LOAD`: a library loaded into this backend.
    Load,
    /// `SET SEED` or `setseed()`: the random generator's state.
    RandomSeed,
    /// `DO`: an anonymous code block, which may do anything.
    AnonymousBlock,
    /// A `dblink` connection, held by this backend.
    ExternalConnection,
    /// A setting whose name is not written out: `set_config` with a name
    /// that is not a string, or an `UPDATE` of `pg_settings`. It may be
    /// the client encoding, under which what follows in the transaction is
    /// read otherwise than the classifier reads it -- so, like an anonymous
    /// block, it pins for the session's life.
    DynamicSetting,
    /// A function of the database's own that may take a lock or change a
    /// setting (the catalogue's verdict).
    Opaque,
    /// SQL the lexer refused, or a statement held deeper than PostgreSQL's
    /// grammar lets one hold another ([`DEEPEST`]), whose effects are
    /// therefore not known.
    Unclassified,
    /// A fast-path function call, which names its function by number.
    FunctionCall,
    /// A statement prepared by SQL whose own `PREPARE` cannot be cut out of
    /// the query string it came in for certain: made again, the string's
    /// other statements would run again.
    UndividedStatement,
}

impl Pin {
    /// The word a metric and the pooler's log name the pin with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Pin::Listen => "listen",
            Pin::AdvisoryLock => "advisory-lock",
            Pin::TemporaryObject => "temporary-object",
            Pin::HoldableCursor => "holdable-cursor",
            Pin::Load => "load",
            Pin::RandomSeed => "random-seed",
            Pin::AnonymousBlock => "anonymous-block",
            Pin::ExternalConnection => "external-connection",
            Pin::DynamicSetting => "dynamic-setting",
            Pin::Opaque => "opaque-function",
            Pin::Unclassified => "unclassified",
            Pin::FunctionCall => "function-call",
            Pin::UndividedStatement => "undivided-statement",
        }
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Pin::Listen => "the session listens on a channel",
            Pin::AdvisoryLock => "the session may hold an advisory lock",
            Pin::TemporaryObject => "the session made a temporary object",
            Pin::HoldableCursor => "the session declared a cursor WITH HOLD",
            Pin::Load => "the session loaded a library",
            Pin::RandomSeed => "the session seeded the random generator",
            Pin::AnonymousBlock => "the session ran an anonymous code block",
            Pin::ExternalConnection => "the session opened a dblink connection",
            Pin::DynamicSetting => "the session changed a setting not named in its SQL",
            Pin::Opaque => "the session called a function that may hold a lock or change a setting",
            Pin::Unclassified => "the session sent SQL whose tokens could not be read",
            Pin::FunctionCall => "the session called a function by its number",
            Pin::UndividedStatement => {
                "the session prepared a statement by a query string that cannot be divided for certain"
            }
        })
    }
}

/// A kind of state a statement clears whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Clear {
    /// Every setting: `RESET ALL`.
    Settings,
    /// Every prepared statement, those of the protocol among them:
    /// `DEALLOCATE ALL`.
    PreparedStatements,
    /// The temporary objects: `DISCARD TEMP`.
    TemporaryObjects,
    /// Every channel listened on: `UNLISTEN *`.
    Channels,
    /// All of it, the advisory locks, cursors and sequences' values too:
    /// `DISCARD ALL`, which clears every other kind as well.
    Everything,
}

/// What one statement, or several together, leave behind.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Effects {
    /// State that cannot be carried.
    pub pins: BTreeSet<Pin>,
    /// The settings that may have changed, by name, lowercase.
    pub settings: BTreeSet<String>,
    /// Whether a prepared statement was made or dropped by SQL.
    pub prepared: bool,
    /// The kinds of state cleared whole.
    pub clears: BTreeSet<Clear>,
    /// The functions that may be called, by their name without a schema,
    /// lowercase: each name followed by `(`, and each after a `.`.
    pub calls: BTreeSet<String>,
    /// Whether the statement may change what a function, view, default or
    /// trigger does: `CREATE`, `ALTER`, `DROP`.
    pub catalogue: bool,
    /// Whether the statement may set a client encoding other than UTF-8,
    /// in which the SQL that follows is no longer read as it is written.
    pub foreign_encoding: bool,
}

impl Effects {
    /// These effects and `other`'s together.
    pub fn merge(&mut self, other: Effects) {
        self.pins.extend(other.pins);
        self.settings.extend(other.settings);
        self.prepared |= other.prepared;
        self.clears.extend(other.clears);
        self.calls.extend(other.calls);
        self.catalogue |= other.catalogue;
        self.foreign_encoding |= other.foreign_encoding;
    }

    /// Whether the statements clear `kind` whole.
    #[must_use]
    pub fn clears(&self, kind: Clear) -> bool {
        self.clears.contains(&kind)
    }
}

/// One statement: where it stands in the SQL and what it leaves behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// Its first byte.
    pub start: usize,
    /// The byte after its last, its semicolon not counted.
    pub end: usize,
    /// What it leaves behind.
    pub effects: Effects,
}

/// The functions that take a session advisory lock.
const ADVISORY_LOCKS: [&str; 4] = [
    "pg_advisory_lock",
    "pg_advisory_lock_shared",
    "pg_try_advisory_lock",
    "pg_try_advisory_lock_shared",
];

/// The settings `SET SESSION CHARACTERISTICS AS TRANSACTION` changes.
const CHARACTERISTICS: [&str; 3] = [
    "default_transaction_deferrable",
    "default_transaction_isolation",
    "default_transaction_read_only",
];

/// `sql`'s statements, each with what it leaves behind. Plain strings take
/// backslash escapes where `standard_conforming_strings` is off.
///
/// # Errors
///
/// [`lexer::Error`] where the SQL's tokens do not read; its effects are
/// then not known, and the pooler pins the session ([`Pin::Unclassified`]).
pub fn classify(
    sql: &[u8],
    standard_conforming_strings: bool,
) -> Result<Vec<Statement>, lexer::Error> {
    let tokens = lexer::lex(sql, standard_conforming_strings)?;
    Ok(split(sql, &tokens)
        .into_iter()
        .map(|tokens| Statement {
            start: tokens.first().map_or(0, |token| token.start),
            end: tokens.last().map_or(0, |token| token.end),
            effects: effects(sql, tokens, standard_conforming_strings, 0),
        })
        .collect())
}

/// The effects of all of `sql`'s statements together, read as the server
/// may read them: SQL with a backslash lexes one way where
/// `standard_conforming_strings` is on and another where it is off, and a
/// session can change the setting where the pooler cannot follow -- in a
/// function, by `SET LOCAL` and the transaction's end. So the effects are
/// those of every reading that lexes: a reading that does not is a syntax
/// error at the server, which then runs none of the string. A pin of
/// [`Pin::Unclassified`] alone where no reading lexes.
#[must_use]
pub fn effects_of(sql: &[u8]) -> Effects {
    let readings: &[bool] = if sql.contains(&b'\\') {
        &[true, false]
    } else {
        &[true]
    };
    let mut all = Effects::default();
    let mut read = false;
    for &standard in readings {
        if let Ok(statements) = classify(sql, standard) {
            read = true;
            for statement in statements {
                all.merge(statement.effects);
            }
        }
    }
    if !read {
        all.pins.insert(Pin::Unclassified);
    }
    all
}

/// The tokens cut into statements at each semicolon; empty statements
/// dropped.
fn split<'t>(sql: &[u8], tokens: &'t [Token]) -> Vec<&'t [Token]> {
    tokens
        .split(|token| token.is_operator(sql, ";"))
        .filter(|statement| !statement.is_empty())
        .collect()
}

/// How deep a statement the classifier reads may be held in another by
/// `PREPARE ... AS`: the classifier's one depth bound (CONTRIBUTING.md
/// §7, C-DEPTH-1). PostgreSQL's grammar lets a prepared statement be a
/// query alone (`PreparableStmt`), never a `PREPARE`, so one level is
/// every statement the server runs; a statement held deeper is a syntax
/// error there, whose effects the pooler does not know, and pins the
/// session ([`Pin::Unclassified`]). The `EXPLAIN` in front of a statement
/// is taken off in a loop, and counts nothing.
pub const DEEPEST: usize = 1;

/// What the statement a `PREPARE ... AS` holds leaves behind, the
/// `PREPARE` held in `depth` others: past [`DEEPEST`], effects not known.
fn held(sql: &[u8], tokens: &[Token], standard: bool, depth: usize) -> Effects {
    if depth == DEEPEST {
        Effects {
            pins: BTreeSet::from([Pin::Unclassified]),
            ..Effects::default()
        }
    } else {
        effects(sql, tokens, standard, depth + 1)
    }
}

/// What one statement leaves behind, held in `depth` others.
fn effects(sql: &[u8], mut tokens: &[Token], standard: bool, depth: usize) -> Effects {
    while let Some(explained) = explained(sql, tokens) {
        tokens = explained;
    }
    let mut effects = Effects::default();
    calls(sql, tokens, standard, &mut effects);
    let word = |at: usize| {
        tokens
            .get(at)
            .filter(|token| token.kind == Kind::Name)
            .and_then(|token| lexer::name(sql, token))
    };
    let is = |at: usize, text: &str| tokens.get(at).is_some_and(|token| token.is(sql, text));
    let first = word(0).unwrap_or_default();
    match first.as_slice() {
        b"set" => set(sql, tokens, standard, &mut effects),
        b"reset" => {
            if is(1, "all") {
                effects.clears.insert(Clear::Settings);
            } else if is(1, "session") && is(2, "authorization") {
                effects
                    .settings
                    .extend(["session_authorization".to_owned(), "role".to_owned()]);
            } else if is(1, "time") && is(2, "zone") {
                effects.settings.insert("timezone".to_owned());
            } else {
                setting(sql, &tokens[1..], &mut effects);
            }
        }
        b"discard" => {
            if is(1, "all") {
                effects.prepared = true;
                effects.clears.extend([
                    Clear::Settings,
                    Clear::PreparedStatements,
                    Clear::TemporaryObjects,
                    Clear::Channels,
                    Clear::Everything,
                ]);
            } else if is(1, "temp") || is(1, "temporary") {
                effects.clears.insert(Clear::TemporaryObjects);
            }
        }
        b"prepare" if !is(1, "transaction") => {
            effects.prepared = true;
            if let Some(body) = tokens.iter().position(|token| token.is(sql, "as")) {
                effects.merge(held(sql, &tokens[body + 1..], standard, depth));
            }
        }
        b"deallocate" => {
            effects.prepared = true;
            let all = if is(1, "prepare") { 2 } else { 1 };
            if is(all, "all") {
                effects.clears.insert(Clear::PreparedStatements);
            }
        }
        b"listen" => {
            effects.pins.insert(Pin::Listen);
        }
        b"unlisten" => {
            if tokens
                .get(1)
                .is_some_and(|token| token.is_operator(sql, "*"))
            {
                effects.clears.insert(Clear::Channels);
            }
        }
        b"declare" => {
            let hold = tokens
                .windows(2)
                .any(|pair| pair[0].is(sql, "with") && pair[1].is(sql, "hold"));
            if hold {
                effects.pins.insert(Pin::HoldableCursor);
            }
        }
        b"create" | b"alter" | b"drop" => {
            effects.catalogue = true;
            let object = tokens.iter().skip(1).find(|token| {
                !["or", "replace", "global", "local"]
                    .iter()
                    .any(|word| token.is(sql, word))
            });
            let temporary =
                object.is_some_and(|token| token.is(sql, "temp") || token.is(sql, "temporary"));
            if first == b"create" && temporary {
                effects.pins.insert(Pin::TemporaryObject);
            }
        }
        b"load" => {
            effects.pins.insert(Pin::Load);
        }
        b"do" => {
            effects.pins.insert(Pin::AnonymousBlock);
        }
        _ => {}
    }
    mentions(sql, tokens, standard, &mut effects);
    effects
}

/// What a statement does by what it names, wherever it names it: a
/// temporary table made by `SELECT … INTO` (`TEMP`, `TEMPORARY`, either
/// after `LOCAL` or `GLOBAL`), the temporary schema, or an `UPDATE` of
/// `pg_settings` -- in a `WITH` too -- whose rule sets the settings its
/// rows name, which no token names.
fn mentions(sql: &[u8], tokens: &[Token], standard: bool, effects: &mut Effects) {
    let temporary = |token: Option<&Token>| {
        token.is_some_and(|token| token.is(sql, "temp") || token.is(sql, "temporary"))
    };
    let into_temporary = tokens.iter().enumerate().any(|(at, token)| {
        let scoped = tokens
            .get(at + 1)
            .is_some_and(|next| next.is(sql, "local") || next.is(sql, "global"));
        token.is(sql, "into") && temporary(tokens.get(at + 1 + usize::from(scoped)))
    });
    if into_temporary
        || tokens
            .iter()
            .any(|token| names_temporary(sql, token, standard))
    {
        effects.pins.insert(Pin::TemporaryObject);
    }
    let updates_settings = tokens.iter().enumerate().any(|(at, token)| {
        let mut target = tokens.get(at + 1..).unwrap_or_default();
        if target.first().is_some_and(|word| word.is(sql, "only")) {
            target = &target[1..];
        }
        if target.get(1).is_some_and(|dot| dot.is_operator(sql, ".")) {
            target = &target[2..];
        }
        token.is(sql, "update")
            && target
                .first()
                .and_then(|name| lexer::name(sql, name))
                .is_some_and(|name| name.eq_ignore_ascii_case(b"pg_settings"))
    });
    if updates_settings {
        effects.pins.insert(Pin::DynamicSetting);
    }
}

/// The statement `EXPLAIN` runs, where `tokens` are one: `EXPLAIN ANALYZE`
/// runs it, `CREATE TEMP TABLE … AS` among them.
fn explained<'t>(sql: &[u8], tokens: &'t [Token]) -> Option<&'t [Token]> {
    let (first, mut rest) = tokens.split_first()?;
    if !first.is(sql, "explain") {
        return None;
    }
    if rest
        .first()
        .is_some_and(|token| token.is_operator(sql, "("))
    {
        let close = rest.iter().position(|token| token.is_operator(sql, ")"))?;
        rest = &rest[close + 1..];
    }
    while rest.first().is_some_and(|token| {
        ["analyze", "analyse", "verbose"]
            .iter()
            .any(|word| token.is(sql, word))
    }) {
        rest = &rest[1..];
    }
    Some(rest)
}

/// Whether a token names the session's temporary schema: `pg_temp`, quoted
/// or not, or a string that does -- a `search_path` set to it, where an
/// unqualified `CREATE TABLE` makes a temporary table.
fn names_temporary(sql: &[u8], token: &Token, standard: bool) -> bool {
    let temporary = |name: &[u8]| name.to_ascii_lowercase().starts_with(b"pg_temp");
    match token.kind {
        Kind::Name | Kind::QuotedName => {
            lexer::name(sql, token).is_some_and(|name| temporary(&name))
        }
        Kind::String => lexer::string(sql, token, standard).is_some_and(|text| {
            text.to_ascii_lowercase()
                .windows(7)
                .any(|window| window == b"pg_temp")
        }),
        _ => false,
    }
}

/// An encoding's name as PostgreSQL compares it: its letters and digits
/// alone, lowercase -- `UTF8`, `utf-8` and `Utf_8` are one.
fn cleaned(name: &[u8]) -> Vec<u8> {
    name.iter()
        .filter(|byte| byte.is_ascii_alphanumeric())
        .map(u8::to_ascii_lowercase)
        .collect()
}

/// Whether `name` is UTF-8's, as PostgreSQL reads an encoding's name:
/// `UTF8`, `utf-8`, `Unicode`, in any case.
#[must_use]
pub fn names_utf8(name: &[u8]) -> bool {
    let cleaned = cleaned(name);
    cleaned == b"utf8" || cleaned == b"unicode"
}

/// Whether a client encoding has a UTF-8 database read SQL as the
/// classifier does: UTF-8's own, or `SQL_ASCII` -- which converts nothing,
/// the server checking its bytes as the database's encoding, UTF-8, and
/// refusing any that are not. `psql` in a C or POSIX locale asks for it.
/// The pooler serves UTF-8 databases alone.
#[must_use]
pub fn reads_as_utf8(name: &[u8]) -> bool {
    names_utf8(name) || cleaned(name) == b"sqlascii"
}

/// Whether the value a client encoding is set to may be read otherwise
/// than UTF-8: anything but `DEFAULT` -- the encoding the connection
/// started with, which the pooler's open in UTF8 -- or one name or string
/// that [`reads_as_utf8`].
fn foreign(sql: &[u8], value: &[Token], standard: bool) -> bool {
    let [token] = value else {
        return true;
    };
    if token.is(sql, "default") {
        return false;
    }
    !lexer::name(sql, token)
        .or_else(|| lexer::string(sql, token, standard))
        .is_some_and(|name| reads_as_utf8(&name))
}

/// The forms of `SET`: `SET LOCAL` changes nothing beyond its
/// transaction, but `SET local.name` sets a setting whose prefix is the
/// word `local`. Either may set the client encoding, which the SQL after
/// it is read in.
fn set(sql: &[u8], tokens: &[Token], standard: bool, effects: &mut Effects) {
    let is = |at: usize, text: &str| tokens.get(at).is_some_and(|token| token.is(sql, text));
    let qualifies = tokens
        .get(2)
        .is_some_and(|token| token.is_operator(sql, "."));
    let local = is(1, "local") && !qualifies;
    let named = if local || is(1, "session") { 2 } else { 1 };
    if is(named, "names") {
        effects.foreign_encoding |=
            !tokens[named + 1..].is_empty() && foreign(sql, &tokens[named + 1..], standard);
    } else if tokens
        .get(named)
        .and_then(|token| lexer::name(sql, token))
        .is_some_and(|name| name.eq_ignore_ascii_case(b"client_encoding"))
        && tokens
            .get(named + 1)
            .is_some_and(|token| token.is(sql, "to") || token.is_operator(sql, "="))
    {
        effects.foreign_encoding |= foreign(sql, &tokens[named + 2..], standard);
    }
    if local {
        return;
    }
    if is(1, "session") && is(2, "characteristics") {
        effects.settings.extend(CHARACTERISTICS.map(str::to_owned));
        return;
    }
    if is(1, "session") && is(2, "authorization") {
        effects
            .settings
            .extend(["session_authorization".to_owned(), "role".to_owned()]);
        return;
    }
    let at = if is(1, "session") { 2 } else { 1 };
    let named = |name: &str| Some(name.to_owned());
    let fixed = if is(at, "transaction") || is(at, "constraints") {
        return;
    } else if is(at, "seed") {
        effects.pins.insert(Pin::RandomSeed);
        return;
    } else if is(at, "role") {
        named("role")
    } else if is(at, "time") && is(at + 1, "zone") {
        named("timezone")
    } else if is(at, "schema") {
        named("search_path")
    } else if is(at, "names") {
        named("client_encoding")
    } else if is(at, "xml") && is(at + 1, "option") {
        named("xmloption")
    } else {
        None
    };
    match fixed {
        Some(name) => {
            effects.settings.insert(name);
        }
        None => setting(sql, &tokens[at..], effects),
    }
}

/// A setting's name as `SET` and `RESET` write it, its parts joined by
/// dots, lowercase: the server compares names without their case.
fn setting(sql: &[u8], tokens: &[Token], effects: &mut Effects) {
    let mut name = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        let part = at % 2 == 0;
        match lexer::name(sql, token) {
            Some(text) if part => name.extend(text.to_ascii_lowercase()),
            None if !part && token.is_operator(sql, ".") => name.push(b'.'),
            _ => break,
        }
    }
    match String::from_utf8(name) {
        Ok(name) if !name.is_empty() && !name.ends_with('.') => {
            effects.settings.insert(name);
        }
        _ => {
            effects.pins.insert(Pin::DynamicSetting);
        }
    }
}

/// Every function call of a statement: a name followed by `(`. The ones
/// atomos knows the effect of are read: an advisory lock, `set_config`,
/// `setseed`, `dblink`'s. And every name after a `.`, which may call a
/// function of the row before it by field selection.
fn calls(sql: &[u8], tokens: &[Token], standard: bool, effects: &mut Effects) {
    for pair in tokens.windows(2) {
        if pair[0].is_operator(sql, ".")
            && let Some(name) = lexer::name(sql, &pair[1])
        {
            effects
                .calls
                .insert(String::from_utf8_lossy(&name.to_ascii_lowercase()).into_owned());
        }
    }
    for (at, pair) in tokens.windows(2).enumerate() {
        if !pair[1].is_operator(sql, "(") {
            continue;
        }
        let Some(name) = lexer::name(sql, &pair[0]) else {
            continue;
        };
        // A name that is not UTF-8 is held to the catalogue's names as
        // near as it reads: the server, reading the session's UTF-8,
        // refuses it.
        let name = String::from_utf8_lossy(&name.to_ascii_lowercase()).into_owned();
        if ADVISORY_LOCKS.contains(&name.as_str()) {
            effects.pins.insert(Pin::AdvisoryLock);
        } else if name == "setseed" {
            effects.pins.insert(Pin::RandomSeed);
        } else if name.starts_with("dblink") {
            effects.pins.insert(Pin::ExternalConnection);
        } else if name == "set_config" {
            let argument = (tokens.get(at + 2), tokens.get(at + 3));
            let literal = match argument {
                (Some(first), Some(comma)) if comma.is_operator(sql, ",") => {
                    lexer::string(sql, first, standard)
                        .and_then(|name| String::from_utf8(name).ok())
                        .filter(|name| !name.is_empty())
                }
                _ => None,
            };
            match literal {
                Some(setting) => {
                    let setting = setting.to_ascii_lowercase();
                    if setting == "client_encoding" {
                        // UTF-8 only where the value is a string that
                        // names it, the second argument alone.
                        let value = tokens
                            .get(at + 4..)
                            .unwrap_or_default()
                            .split(|token| {
                                token.is_operator(sql, ",") || token.is_operator(sql, ")")
                            })
                            .next()
                            .unwrap_or_default();
                        let utf8 = matches!(value, [token]
                            if lexer::string(sql, token, standard).is_some_and(|name| reads_as_utf8(&name)));
                        effects.foreign_encoding |= !utf8;
                    }
                    effects.settings.insert(setting);
                }
                None => {
                    effects.pins.insert(Pin::DynamicSetting);
                }
            }
        }
        effects.calls.insert(name);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::{any, proptest};

    use super::{Clear, DEEPEST, Effects, Pin, classify, effects_of, names_utf8, reads_as_utf8};

    fn of(sql: &str) -> Effects {
        effects_of(sql.as_bytes())
    }

    fn settings(sql: &str) -> Vec<String> {
        of(sql).settings.into_iter().collect()
    }

    fn pins(sql: &str) -> Vec<Pin> {
        of(sql).pins.into_iter().collect()
    }

    #[test]
    fn statements_are_split_at_every_semicolon() {
        let sql = b"SELECT ';'; ; CREATE FUNCTION f() RETURNS int BEGIN ATOMIC SELECT 1; SELECT CASE WHEN true THEN 2 END; END; SELECT 3";
        let statements = classify(sql, true).unwrap();
        let texts: Vec<_> = statements
            .iter()
            .map(|statement| {
                String::from_utf8_lossy(&sql[statement.start..statement.end]).into_owned()
            })
            .collect();
        assert_eq!(
            texts,
            [
                "SELECT ';'",
                "CREATE FUNCTION f() RETURNS int BEGIN ATOMIC SELECT 1",
                "SELECT CASE WHEN true THEN 2 END",
                "END",
                "SELECT 3"
            ]
        );
        // psql's guess would take the parameter for a body and join the
        // statements after it to the function's.
        let parameter =
            b"CREATE FUNCTION f(begin int) RETURNS int AS 'SELECT 1' LANGUAGE sql; LISTEN jobs";
        assert_eq!(classify(parameter, true).unwrap().len(), 2);
        assert_eq!(effects_of(parameter).pins, BTreeSet::from([Pin::Listen]));
        assert_eq!(classify(b"", true).unwrap(), []);
        assert_eq!(classify(b"END; END", true).unwrap().len(), 2);
    }

    #[test]
    fn every_form_of_set_names_what_it_changes() {
        assert_eq!(
            settings("SET statement_timeout = '5s'"),
            ["statement_timeout"]
        );
        assert_eq!(
            settings("set Session \"App\".Tenant TO 'acme'"),
            ["app.tenant"]
        );
        assert_eq!(
            settings("SET ROLE reader; SET TIME ZONE 'UTC'"),
            ["role", "timezone"]
        );
        assert_eq!(
            settings("SET SCHEMA 'a'; SET NAMES 'UTF8'; SET XML OPTION DOCUMENT"),
            ["client_encoding", "search_path", "xmloption"]
        );
        assert_eq!(
            settings("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"),
            [
                "default_transaction_deferrable",
                "default_transaction_isolation",
                "default_transaction_read_only"
            ]
        );
        assert_eq!(
            settings("SET SESSION AUTHORIZATION DEFAULT"),
            ["role", "session_authorization"]
        );
        assert_eq!(
            of(
                "SET LOCAL work_mem = '1MB'; SET TRANSACTION READ ONLY; SET CONSTRAINTS ALL DEFERRED"
            ),
            Effects::default()
        );
        assert_eq!(
            settings("SET local.tenant = 'a'; SET LOCAL local.region = 'b'"),
            ["local.tenant"],
            "a setting whose prefix is the word local"
        );
        assert_eq!(pins("SET SEED TO 0.5"), [Pin::RandomSeed]);
        assert_eq!(pins("SET 1 = 2"), [Pin::DynamicSetting]);
        assert_eq!(pins("SET a. = 2"), [Pin::DynamicSetting]);
    }

    #[test]
    fn every_form_of_reset_names_what_it_changes() {
        assert!(of("RESET ALL").clears(Clear::Settings));
        assert_eq!(
            settings("RESET work_mem; RESET TIME ZONE"),
            ["timezone", "work_mem"]
        );
        assert_eq!(
            settings("RESET SESSION AUTHORIZATION"),
            ["role", "session_authorization"]
        );
        assert_eq!(settings("RESET ROLE"), ["role"]);
    }

    #[test]
    fn a_client_encoding_other_than_utf_8_is_told() {
        for sql in [
            "SET client_encoding = 'SJIS'",
            "SET client_encoding TO latin1",
            "SET SESSION client_encoding TO 'BIG5'",
            "SET LOCAL client_encoding = 'GBK'",
            "SET \"client_encoding\" = 'UHC'",
            "SET \"Client_Encoding\" = 'SJIS'",
            "SET LOCAL \"CLIENT_ENCODING\" TO 'SJIS'",
            "SET client_encoding = 'UTF8', 'x'",
            "SET client_encoding = 'ASCII'",
            "SET client_encoding = 'SQL_ASCII2'",
            "SET NAMES 'LATIN1'",
            "set local names sjis",
            "SELECT set_config('client_encoding', 'SJIS', false)",
            "SELECT set_config('Client_Encoding', $1, false)",
            "SELECT set_config('client_encoding', utf8, false)",
            "SELECT set_config('client_encoding', 'utf8' || 'x', true)",
            "SET client_encoding TO utf8; SET NAMES 'EUC_JP'",
            "PREPARE p AS SELECT set_config('client_encoding', 'SJIS', false)",
        ] {
            assert!(of(sql).foreign_encoding, "{sql}");
        }
        for sql in [
            "SET client_encoding = 'UTF8'",
            "SET client_encoding TO 'utf-8'",
            "SET client_encoding TO 'SQL_ASCII'",
            "SET NAMES sql_ascii",
            "SELECT set_config('client_encoding', 'SQL_ASCII', false)",
            "SET SESSION client_encoding = Unicode",
            "SET LOCAL client_encoding TO DEFAULT",
            "SET NAMES 'Unicode'",
            "SET NAMES DEFAULT",
            "SET NAMES",
            "RESET client_encoding",
            "SET client_encoding.x = 'SJIS'",
            "SELECT set_config('client_encoding', 'UTF8', false)",
            "SELECT set_config('application_name', 'SJIS', false)",
            "SELECT 'SET NAMES sjis'",
        ] {
            assert!(!of(sql).foreign_encoding, "{sql}");
        }
        assert_eq!(settings("SET NAMES 'UTF8'"), ["client_encoding"]);
    }

    #[test]
    fn sql_ascii_reads_as_utf_8_and_is_not_utf_8() {
        for name in ["SQL_ASCII", "sql-ascii", "SqlAscii"] {
            assert!(reads_as_utf8(name.as_bytes()), "{name}");
            assert!(!names_utf8(name.as_bytes()), "{name}");
        }
        for name in ["UTF8", "utf-8", "Unicode"] {
            assert!(reads_as_utf8(name.as_bytes()) && names_utf8(name.as_bytes()));
        }
        for name in ["LATIN1", "ASCII", "SJIS", ""] {
            assert!(!reads_as_utf8(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn set_config_with_a_written_name_is_a_setting() {
        assert_eq!(
            settings("SELECT pg_catalog.set_config('App.Tenant', $1, false)"),
            ["app.tenant"]
        );
        assert_eq!(
            settings("SELECT set_config(E'search\\x5fpath', 'a', false)"),
            ["search_path"]
        );
        assert_eq!(
            pins("SELECT set_config($1, 'a', false)"),
            [Pin::DynamicSetting]
        );
        assert_eq!(
            pins("SELECT set_config('', 'a', false)"),
            [Pin::DynamicSetting]
        );
        assert_eq!(
            pins("SELECT set_config('a' || 'b', 'c', false)"),
            [Pin::DynamicSetting]
        );
        assert_eq!(pins("SELECT set_config("), [Pin::DynamicSetting]);
    }

    #[test]
    fn state_that_cannot_be_carried_pins() {
        let cases: &[(&str, Pin)] = &[
            ("LISTEN jobs", Pin::Listen),
            ("SELECT pg_try_advisory_lock(42)", Pin::AdvisoryLock),
            ("select PG_ADVISORY_LOCK_SHARED(1, 2)", Pin::AdvisoryLock),
            ("CREATE TEMP TABLE t (a int)", Pin::TemporaryObject),
            (
                "CREATE GLOBAL TEMPORARY TABLE t (a int)",
                Pin::TemporaryObject,
            ),
            (
                "CREATE OR REPLACE TEMP VIEW v AS SELECT 1",
                Pin::TemporaryObject,
            ),
            ("CREATE TABLE pg_temp.t (a int)", Pin::TemporaryObject),
            ("SELECT 1 INTO TEMPORARY t", Pin::TemporaryObject),
            ("SELECT 1 INTO LOCAL TEMP t", Pin::TemporaryObject),
            ("SELECT 1 INTO GLOBAL TEMPORARY t", Pin::TemporaryObject),
            (
                "DECLARE c CURSOR WITH HOLD FOR SELECT 1",
                Pin::HoldableCursor,
            ),
            ("LOAD 'auto_explain'", Pin::Load),
            ("SELECT setseed(0.5)", Pin::RandomSeed),
            ("DO $$BEGIN PERFORM 1; END$$", Pin::AnonymousBlock),
            (
                "SELECT dblink_connect('c', 'dbname=x')",
                Pin::ExternalConnection,
            ),
        ];
        for (sql, pin) in cases {
            assert!(of(sql).pins.contains(pin), "{sql}");
        }
        assert_eq!(pins("DECLARE c CURSOR WITHOUT HOLD FOR SELECT 1"), []);
        assert_eq!(
            pins("SELECT pg_advisory_xact_lock(1); SELECT pg_advisory_unlock(1)"),
            []
        );
        assert_eq!(
            pins("SELECT 'pg_advisory_lock(1)', \"pg_advisory_lock\""),
            []
        );
        assert_eq!(pins("CREATE TABLE t (temp int)"), []);
        assert_eq!(pins("SELECT a INTO local FROM t"), []);
        assert_eq!(pins("SELECT a INTO global"), []);
    }

    #[test]
    fn what_clears_state_is_named() {
        let all = of("DISCARD ALL");
        assert!(all.prepared && all.clears.len() == 5);
        assert!(of("DISCARD TEMP").clears(Clear::TemporaryObjects));
        assert!(of("DISCARD TEMPORARY").clears(Clear::TemporaryObjects));
        assert_eq!(of("DISCARD PLANS"), Effects::default());
        assert!(of("UNLISTEN *").clears(Clear::Channels));
        assert!(!of("UNLISTEN jobs").clears(Clear::Channels));
    }

    #[test]
    fn prepared_statements_made_by_sql_are_named() {
        let prepared = of("PREPARE q(int) AS SELECT pg_advisory_lock($1)");
        assert!(prepared.prepared && prepared.clears.is_empty());
        assert_eq!(prepared.pins, BTreeSet::from([Pin::AdvisoryLock]));
        assert!(of("PREPARE q").prepared);
        assert!(of("DEALLOCATE q").prepared);
        assert!(of("DEALLOCATE ALL").clears(Clear::PreparedStatements));
        assert!(of("DEALLOCATE PREPARE ALL").clears(Clear::PreparedStatements));
        assert_eq!(of("PREPARE TRANSACTION 'x'"), Effects::default());
    }

    /// Verifies: C-DEPTH-1. Technique: boundary value analysis of the
    /// nesting, and a chain far past it. Oracle: PostgreSQL's grammar -- a
    /// prepared statement holds a query, never a `PREPARE`: the query at
    /// the bound is read as itself, one held deeper pins the session, and
    /// a chain of `EXPLAIN` in front of a statement, taken off in a loop,
    /// is read without a recursion however long it is.
    #[test]
    fn a_statement_is_held_as_deep_as_the_bound_and_no_deeper() {
        let held = |depth: usize, query: &str| format!("{}{query}", "PREPARE p AS ".repeat(depth));
        assert_eq!(
            pins(&held(DEEPEST, "SELECT pg_advisory_lock(1)")),
            [Pin::AdvisoryLock]
        );
        let deeper = of(&held(DEEPEST + 1, "SELECT 1"));
        assert!(deeper.prepared);
        assert_eq!(deeper.pins, BTreeSet::from([Pin::Unclassified]));
        assert_eq!(
            pins(&held(100_000, "SELECT 1")),
            [Pin::Unclassified],
            "a chain of any length is refused at the bound"
        );
        assert_eq!(
            pins(&format!(
                "{}SELECT pg_advisory_lock(1)",
                "EXPLAIN ".repeat(100_000)
            )),
            [Pin::AdvisoryLock]
        );
    }

    #[test]
    fn calls_and_catalogue_changes_are_named() {
        let effects = of("SELECT app.take_turn(1), \"Mixed\"(2), coalesce(3)");
        assert_eq!(
            effects.calls.into_iter().collect::<Vec<_>>(),
            ["coalesce", "mixed", "take_turn"]
        );
        assert_eq!(
            of("SELECT t.take_lock, (t).\"Hold\" FROM t")
                .calls
                .into_iter()
                .collect::<Vec<_>>(),
            ["hold", "take_lock"],
            "a function of a row is called by field selection"
        );
        assert!(of("CREATE FUNCTION f() RETURNS int AS 'SELECT 1' LANGUAGE sql").catalogue);
        assert!(of("alter table t alter a set default 1").catalogue);
        assert!(of("DROP VIEW v").catalogue);
        assert!(!of("SELECT 1").catalogue);
        assert!(of("(SELECT 1)").calls.is_empty());
        assert_eq!(
            effects_of(b"SELECT caf\xe9(1)").calls,
            BTreeSet::from(["caf\u{fffd}".to_owned()]),
            "a name that is not UTF-8, which the server refuses, is called as near as it reads"
        );
    }

    #[test]
    fn a_statement_explain_runs_is_classified_as_itself() {
        assert_eq!(
            pins("EXPLAIN ANALYZE CREATE TEMP TABLE t AS SELECT 1"),
            [Pin::TemporaryObject]
        );
        assert_eq!(
            pins("explain (analyze, buffers) verbose select pg_advisory_lock(1)"),
            [Pin::AdvisoryLock]
        );
        assert!(of("EXPLAIN SELECT 1").pins.is_empty());
        assert!(
            of("EXPLAIN (ANALYZE").pins.is_empty(),
            "an option list never closed runs nothing"
        );
        assert!(of("EXPLAIN").pins.is_empty());
    }

    #[test]
    fn the_temporary_schema_named_any_way_pins() {
        for sql in [
            "CREATE TABLE \"pg_temp\".t (a int)",
            "SET search_path = 'PG_TEMP, public'",
            "SELECT * FROM pg_temp_3.t",
        ] {
            assert_eq!(pins(sql), [Pin::TemporaryObject], "{sql}");
        }
        assert!(of("SET search_path = 'app'").pins.is_empty());
        assert!(of("SELECT 1 + 2").pins.is_empty());
    }

    #[test]
    fn an_update_of_pg_settings_pins_as_a_setting_named_at_run_time() {
        for sql in [
            "UPDATE pg_settings SET setting = '5min' WHERE name = 'statement_timeout'",
            "update ONLY pg_catalog.\"pg_settings\" s SET setting = 'SJIS'",
            "WITH c AS (UPDATE pg_settings SET setting = 'on' RETURNING 1) SELECT * FROM c",
            "SELECT 1; UPDATE \"PG_SETTINGS\" SET setting = 'on'",
        ] {
            assert_eq!(pins(sql), [Pin::DynamicSetting], "{sql}");
        }
        for sql in [
            "SELECT name, setting FROM pg_settings",
            "UPDATE t SET a = s.setting FROM pg_settings s",
            "SELECT * FROM pg_settings FOR UPDATE",
        ] {
            assert!(of(sql).pins.is_empty(), "{sql}");
        }
    }

    #[test]
    fn sql_that_does_not_lex_is_unclassified() {
        assert_eq!(pins("SELECT 'open"), [Pin::Unclassified]);
        assert_eq!(pins("SELECT E'a\\'"), [Pin::Unclassified]);
    }

    #[test]
    fn sql_is_read_both_ways_a_backslash_can_be_read() {
        // With standard_conforming_strings on, the string ends at the quote
        // after the backslash, and the server runs a LISTEN; with it off,
        // the backslash escapes that quote, and it does not. The second
        // is the other way round.
        let sql = "SELECT 'a\\'; LISTEN jobs; --'";
        assert_eq!(pins(sql), [Pin::Listen]);
        assert_eq!(pins("SELECT 'a\\'' ; LISTEN jobs; --'"), [Pin::Listen]);
        assert_eq!(
            pins("SELECT 'a\\'"),
            Vec::<Pin>::new(),
            "a reading that does not lex runs nothing"
        );
        assert!(of("SELECT 'x\\'; DEALLOCATE ALL; --'").clears(Clear::PreparedStatements));
    }

    #[test]
    fn effects_merge_into_their_union() {
        let mut effects = of("SET a = 1");
        effects.merge(of(
            "LISTEN b; DEALLOCATE ALL; RESET ALL; DISCARD ALL; CREATE TABLE t ()",
        ));
        assert!(effects.settings.contains("a") && effects.pins.contains(&Pin::Listen));
        assert!(effects.clears(Clear::Everything) && effects.catalogue);
    }

    #[test]
    fn every_pin_has_its_word_and_its_sentence() {
        let all = [
            Pin::Listen,
            Pin::AdvisoryLock,
            Pin::TemporaryObject,
            Pin::HoldableCursor,
            Pin::Load,
            Pin::RandomSeed,
            Pin::AnonymousBlock,
            Pin::ExternalConnection,
            Pin::DynamicSetting,
            Pin::Opaque,
            Pin::Unclassified,
            Pin::FunctionCall,
            Pin::UndividedStatement,
        ];
        let words: BTreeSet<_> = all.iter().map(|pin| pin.word()).collect();
        let sentences: BTreeSet<_> = all.iter().map(ToString::to_string).collect();
        assert_eq!(words.len(), all.len());
        assert_eq!(sentences.len(), all.len());
        assert!(
            sentences
                .iter()
                .all(|sentence| sentence.starts_with("the session "))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_sql_is_classified_or_pinned(sql in proptest::collection::vec(any::<u8>(), 0..96)) {
            let effects = effects_of(&sql);
            if classify(&sql, true).is_err() && classify(&sql, false).is_err() {
                proptest::prop_assert!(effects.pins.contains(&Pin::Unclassified));
            }
            for standard in [true, false] {
                if let Ok(statements) = classify(&sql, standard) {
                    for statement in statements {
                        proptest::prop_assert!(statement.effects.pins.is_subset(&effects.pins));
                    }
                }
            }
        }

        #[test]
        fn a_listen_is_never_missed_among_other_statements(before in "[a-z ]{0,12}", after in "[a-z ]{0,12}") {
            let sql = format!("SELECT '{before}'; LISTEN jobs; SELECT '{after}'");
            proptest::prop_assert!(of(&sql).pins.contains(&Pin::Listen));
        }
    }
}
