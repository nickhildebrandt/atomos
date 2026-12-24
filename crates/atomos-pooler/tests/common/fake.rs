// SPDX-License-Identifier: Apache-2.0

//! A server connection that answers as PostgreSQL answers the statements
//! the tests send it: each connection with its own settings, prepared
//! statements and unnamed statement, the extended-query cycle's skipping
//! after an error, and the pooler's own queries -- its replay, its snapshot
//! and its reading of the catalogue -- answered from the connection's state.
//!
//! It knows only the statements below, written as the tests write them;
//! anything else is a statement that returns no rows.

use std::collections::BTreeMap;

use atomos_pgwire::backend::{self, Severity, Status};
use atomos_pgwire::classifier;
use atomos_pgwire::frame;
use atomos_pgwire::frontend::{self, Message, Target};
use atomos_pooler::catalogue;

/// The settings a connection reports, and the name each is reported by.
const REPORTED: [(&str, &str); 3] = [
    ("timezone", "TimeZone"),
    ("client_encoding", "client_encoding"),
    ("standard_conforming_strings", "standard_conforming_strings"),
];

/// One connection's state.
#[derive(Debug, Default)]
pub(crate) struct Server {
    /// The settings a session changed.
    pub(crate) settings: BTreeMap<String, String>,
    /// Statements prepared through the protocol and by SQL, by name.
    pub(crate) statements: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The query strings of those prepared by SQL, whole, as
    /// `pg_prepared_statements` keeps them.
    pub(crate) prepared: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The query string being run.
    whole: Vec<u8>,
    /// The unnamed statement.
    pub(crate) unnamed: Option<Vec<u8>>,
    /// The portals bound, each the text it runs.
    pub(crate) portals: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Whether it skips to the next `Sync` after an error.
    pub(crate) skipping: bool,
    /// The transaction's status.
    pub(crate) status: Option<Status>,
    /// Whether a `COPY FROM STDIN` takes data.
    pub(crate) copying: bool,
    /// The catalogue's rows it answers the pooler with; `None` to fail.
    pub(crate) catalogue: Option<Vec<Vec<Option<Vec<u8>>>>>,
    /// Every message it was sent, its type byte and body.
    pub(crate) received: Vec<(u8, Vec<u8>)>,
    /// Whether it fails the pooler's reading back of a session's state.
    pub(crate) refusing: bool,
    /// The value it last reported of each reported setting: PostgreSQL
    /// reports one again only where it changed.
    told: BTreeMap<String, Vec<u8>>,
    /// What it wrote and has not sent: PostgreSQL sends an extended-query
    /// message's answer only at a `Sync`, a `Flush` or an error.
    unsent: Answer,
}

/// An answer: its messages, written.
type Answer = Vec<u8>;

impl Server {
    /// A connection whose catalogue reads as `catalogue`.
    pub(crate) fn new(catalogue: Option<Vec<Vec<Option<Vec<u8>>>>>) -> Server {
        let told = REPORTED
            .iter()
            .filter_map(|(name, reported)| {
                let value = Server::opening()
                    .into_iter()
                    .find(|(said, _)| said == reported.as_bytes())?
                    .1;
                Some(((*name).to_owned(), value))
            })
            .collect();
        Server {
            catalogue,
            told,
            ..Server::default()
        }
    }

    /// What it reports when it opens.
    pub(crate) fn opening() -> Vec<(Vec<u8>, Vec<u8>)> {
        vec![
            (b"TimeZone".to_vec(), b"UTC".to_vec()),
            (b"client_encoding".to_vec(), b"UTF8".to_vec()),
            (b"server_encoding".to_vec(), b"UTF8".to_vec()),
            (b"server_version".to_vec(), b"17.12".to_vec()),
            (b"standard_conforming_strings".to_vec(), b"on".to_vec()),
        ]
    }

    /// The messages in `bytes`, received; what it sends back for them --
    /// as PostgreSQL does, the answers to `Parse`, `Bind`, `Describe`,
    /// `Execute` and `Close` kept until a message that sends them: a
    /// `Sync`, a `Flush`, a query or a function call, which end with
    /// `ReadyForQuery`, the end of a copy, or an error or a copy begun.
    pub(crate) fn receive(&mut self, bytes: &[u8]) -> Answer {
        let mut answer = Vec::new();
        let mut rest = bytes;
        while let frame::Next::Whole(frame) = frame::next(rest, frame::LONGEST).unwrap() {
            rest = &rest[frame.size()..];
            self.received.push((frame.tag, frame.body.to_vec()));
            let message = frontend::read(frame.tag, frame.body).unwrap();
            let mut unsent = std::mem::take(&mut self.unsent);
            let (skipping, copying) = (self.skipping, self.copying);
            self.message(&message, &mut unsent);
            let kept = matches!(
                message,
                Message::Parse { .. }
                    | Message::Bind { .. }
                    | Message::Describe { .. }
                    | Message::Execute { .. }
                    | Message::Close { .. }
            ) && self.skipping == skipping
                && self.copying == copying;
            if kept {
                self.unsent = unsent;
            } else {
                answer.extend(unsent);
            }
        }
        assert!(rest.is_empty(), "the pooler writes whole messages");
        answer
    }

    /// One message answered.
    fn message(&mut self, message: &Message<'_>, answer: &mut Answer) {
        if self.skipping && *message != Message::Sync {
            return;
        }
        match message {
            Message::Query { sql } => {
                let sql = String::from_utf8(sql.to_vec()).unwrap();
                self.query(&sql, answer);
            }
            Message::Parse { statement, sql, .. } => self.parse(statement, sql, answer),
            Message::Bind {
                portal, statement, ..
            } => {
                let text = if statement.is_empty() {
                    self.unnamed.clone()
                } else {
                    self.statements.get(*statement).cloned()
                };
                let Some(mut text) = text else {
                    self.error("26000", answer);
                    return;
                };
                // A statement prepared by SQL runs what follows its AS.
                if text.starts_with(b"PREPARE ")
                    && let Some(at) = text.windows(4).position(|window| window == b" AS ")
                {
                    text.drain(..at + 4);
                }
                self.portals.insert(portal.to_vec(), text);
                answer.extend(frame::write(b'2', b""));
            }
            Message::Describe { target, name } => {
                let known = match target {
                    Target::Statement if name.is_empty() => self.unnamed.is_some(),
                    Target::Statement => self.statements.contains_key(*name),
                    Target::Portal => self.portals.contains_key(*name),
                };
                if !known {
                    self.error("26000", answer);
                    return;
                }
                if *target == Target::Statement {
                    answer.extend(frame::write(b't', b"\0\0"));
                }
                answer.extend(frame::write(b'n', b""));
            }
            Message::Execute { portal, .. } => self.execute(portal, answer),
            Message::Close { target, name } => {
                match target {
                    Target::Statement if name.is_empty() => self.unnamed = None,
                    Target::Statement => {
                        self.statements.remove(*name);
                        self.prepared.remove(*name);
                    }
                    Target::Portal => {
                        self.portals.remove(*name);
                    }
                }
                answer.extend(frame::write(b'3', b""));
            }
            Message::Sync => {
                self.skipping = false;
                self.portals.clear();
                answer.extend(backend::write_ready_for_query(self.status()));
            }
            Message::CopyDone | Message::CopyFail { .. } => {
                self.copying = false;
                answer.extend(command(b"COPY 1"));
                answer.extend(backend::write_ready_for_query(self.status()));
            }
            Message::FunctionCall { .. } => {
                answer.extend(frame::write(b'V', b"\xff\xff\xff\xff"));
                answer.extend(backend::write_ready_for_query(self.status()));
            }
            Message::CopyData
            | Message::Flush
            | Message::Terminate
            | Message::Authentication { .. } => {}
        }
    }

    /// A `Parse`.
    fn parse(&mut self, statement: &[u8], sql: &[u8], answer: &mut Answer) {
        // PostgreSQL drops the unnamed statement before it parses the
        // next, whether that parses or not.
        if statement.is_empty() {
            self.unnamed = None;
        }
        if sql == b"FAIL" {
            self.error("42601", answer);
            return;
        }
        if !statement.is_empty() && self.statements.contains_key(statement) {
            self.error("42P05", answer);
            return;
        }
        if statement.is_empty() {
            self.unnamed = Some(sql.to_vec());
        } else {
            self.statements.insert(statement.to_vec(), sql.to_vec());
        }
        answer.extend(frame::write(b'1', b""));
    }

    /// An `Execute`: a portal's rows come without their description,
    /// which `Describe` gave.
    fn execute(&mut self, portal: &[u8], answer: &mut Answer) {
        let Some(text) = self.portals.get(portal).cloned() else {
            self.error("34000", answer);
            return;
        };
        self.whole.clone_from(&text);
        let text = String::from_utf8(text).unwrap();
        if text == "SUSPEND" {
            answer.extend(frame::write(b's', b""));
            return;
        }
        let mut said = Vec::new();
        let refused = self.statement(&text, &mut said).is_err();
        let mut rest = said.as_slice();
        while let frame::Next::Whole(frame) = frame::next(rest, frame::LONGEST).unwrap() {
            if frame.tag != b'T' {
                answer.extend_from_slice(&rest[..frame.size()]);
            }
            rest = &rest[frame.size()..];
        }
        self.skipping = refused;
    }

    /// The transaction's status.
    fn status(&self) -> Status {
        self.status.unwrap_or(Status::Idle)
    }

    /// An error, the extended-query cycle's skipping begun.
    fn error(&mut self, code: &str, answer: &mut Answer) {
        answer.extend(backend::write_error(
            Severity::Error,
            code,
            &format!("refused with {code}"),
        ));
        self.skipping = true;
    }

    /// A simple query: each statement, then `ReadyForQuery`.
    fn query(&mut self, sql: &str, answer: &mut Answer) {
        self.unnamed = None;
        self.whole = sql.as_bytes().to_vec();
        // SQL that does not lex is a syntax error, and nothing of it runs.
        let Ok(statements) = classifier::classify(sql.as_bytes(), true) else {
            let _ = failed(answer, "42601");
            answer.extend(backend::write_ready_for_query(self.status()));
            return;
        };
        if statements.is_empty() {
            answer.extend(frame::write(b'I', b""));
        }
        for statement in statements {
            let text = &sql[statement.start..statement.end];
            if self.statement(text, answer).is_err() {
                if self.status.is_some() {
                    self.status = Some(Status::Failed);
                }
                break;
            }
        }
        self.skipping = false;
        if !self.copying {
            answer.extend(backend::write_ready_for_query(self.status()));
        }
    }

    /// The pooler's own queries answered, where `text` is one of them.
    fn pooler(&mut self, text: &str, answer: &mut Answer) -> Option<Result<(), ()>> {
        if text.starts_with("SELECT '1', name, setting FROM pg_catalog.pg_settings") {
            if self.refusing {
                return Some(failed(answer, "XX000"));
            }
            let names = asked_names(text);
            let mut rows: Vec<Vec<Option<Vec<u8>>>> = Vec::new();
            for (name, value) in &self.settings {
                rows.push(row(&["1", name, value]));
            }
            for name in names {
                let value = self
                    .settings
                    .get(&name)
                    .map(|value| value.as_bytes().to_vec());
                rows.push(vec![Some(b"2".to_vec()), Some(name.into_bytes()), value]);
            }
            for (name, text) in &self.prepared {
                rows.push(vec![
                    Some(b"3".to_vec()),
                    Some(name.clone()),
                    Some(text.clone()),
                ]);
            }
            table(&rows, answer);
            return Some(Ok(()));
        }
        if catalogue::QUERY.ends_with(text) && text.starts_with("SELECT 'routine'") {
            let Some(rows) = self.catalogue.clone() else {
                return Some(failed(answer, "42501"));
            };
            table(&rows, answer);
            return Some(Ok(()));
        }
        let call = text.strip_prefix("SELECT pg_catalog.set_config(")?;
        let literals = literals(call);
        if literals[1] == "bad" {
            return Some(failed(answer, "22023"));
        }
        self.set(&literals[0], &literals[1], answer);
        table(&[row(&[&literals[1]])], answer);
        Some(Ok(()))
    }

    /// One statement answered; `Err` where it failed.
    fn statement(&mut self, text: &str, answer: &mut Answer) -> Result<(), ()> {
        if let Some(answered) = self.pooler(text, answer) {
            return answered;
        }
        let word = |at: usize| {
            text.split_whitespace()
                .nth(at)
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned()
        };
        match word(0).as_str() {
            // A failed transaction takes nothing but its end.
            "COMMIT" | "ROLLBACK" => {
                self.status = None;
                answer.extend(command(word(0).as_bytes()));
            }
            _ if self.status == Some(Status::Failed) => return failed(answer, "25P02"),
            // A setting for the transaction alone: the pooler's own, for
            // its catalogue query, which the fake runs under no timeout.
            "SET" if word(1) == "LOCAL" => answer.extend(command(b"SET")),
            "SET" => {
                let value = text.split('\'').nth(1).unwrap_or_default().to_owned();
                if value == "bad" {
                    return failed(answer, "22023");
                }
                self.set(&word(1).to_ascii_lowercase(), &value, answer);
                answer.extend(command(b"SET"));
            }
            "RESET" => {
                let name = word(1).to_ascii_lowercase();
                self.settings.remove(&name);
                self.report(&name, answer);
                answer.extend(command(b"RESET"));
            }
            "SHOW" => {
                let value = self
                    .settings
                    .get(&word(1).to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| "default".to_owned());
                table(&[row(&[&value])], answer);
            }
            "PREPARE" => {
                let name = word(1).into_bytes();
                if self.statements.contains_key(&name) {
                    return failed(answer, "42P05");
                }
                self.statements
                    .insert(name.clone(), text.as_bytes().to_vec());
                self.prepared.insert(name, self.whole.clone());
                answer.extend(command(b"PREPARE"));
            }
            "EXECUTE" => {
                let name = word(1).into_bytes();
                // A statement prepared either way: PostgreSQL keeps both in
                // one namespace.
                let Some(prepared) = self.statements.get(&name).cloned() else {
                    return failed(answer, "26000");
                };
                table(&[vec![Some(prepared)]], answer);
            }
            "DEALLOCATE" if word(1) == "ALL" => {
                self.statements.clear();
                self.prepared.clear();
                answer.extend(command(b"DEALLOCATE ALL"));
            }
            "DEALLOCATE" => {
                let name = if word(1) == "PREPARE" {
                    word(2)
                } else {
                    word(1)
                }
                .into_bytes();
                if self.statements.remove(&name).is_none() {
                    return failed(answer, "26000");
                }
                self.prepared.remove(&name);
                answer.extend(command(b"DEALLOCATE"));
            }
            "DISCARD" if word(1) == "ALL" => self.discard_all(answer),
            "BEGIN" => {
                self.status = Some(Status::Transaction);
                answer.extend(command(b"BEGIN"));
            }
            "FAIL" => return failed(answer, "XX000"),
            "NOTICE" => {
                answer.extend(frame::write(b'N', b"SNOTICE\0Mmind\0\0"));
                answer.extend(command(b"SELECT 0"));
            }
            "COPY" if word(1) == "IN" => {
                answer.extend(frame::write(b'G', b"\0\0\0"));
                self.copying = true;
            }
            "COPY" => {
                answer.extend(frame::write(b'H', b"\0\0\0"));
                answer.extend(frame::write(b'd', b"row\n"));
                answer.extend(frame::write(b'c', b""));
                answer.extend(command(b"COPY 1"));
            }
            other => answer.extend(command(
                format!("{} 0", other.to_ascii_uppercase()).as_bytes(),
            )),
        }
        Ok(())
    }

    /// `DISCARD ALL`: every setting, statement and the unnamed one gone.
    fn discard_all(&mut self, answer: &mut Answer) {
        let names: Vec<String> = self.settings.keys().cloned().collect();
        self.settings.clear();
        for name in names {
            self.report(&name, answer);
        }
        self.statements.clear();
        self.prepared.clear();
        self.unnamed = None;
        answer.extend(command(b"DISCARD ALL"));
    }

    /// A setting set, and reported where it is one of the reported.
    fn set(&mut self, name: &str, value: &str, answer: &mut Answer) {
        self.settings.insert(name.to_owned(), value.to_owned());
        self.report(name, answer);
    }

    /// A reported setting's value as it stands now, reported.
    fn report(&mut self, name: &str, answer: &mut Answer) {
        let Some((_, reported)) = REPORTED.iter().find(|(setting, _)| *setting == name) else {
            return;
        };
        let initial = Server::opening()
            .into_iter()
            .find(|(said, _)| said == reported.as_bytes())
            .map_or_default(|(_, value)| value);
        let value = self
            .settings
            .get(name)
            .map_or(initial, |value| value.as_bytes().to_vec());
        if self.told.get(name) == Some(&value) {
            return;
        }
        self.told.insert(name.to_owned(), value.clone());
        answer.extend(backend::write_parameter_status(reported.as_bytes(), &value));
    }
}

/// An error answered.
fn failed(answer: &mut Answer, code: &str) -> Result<(), ()> {
    answer.extend(backend::write_error(
        Severity::Error,
        code,
        &format!("refused with {code}"),
    ));
    Err(())
}

/// A row of text values.
fn row(values: &[&str]) -> Vec<Option<Vec<u8>>> {
    values
        .iter()
        .map(|value| Some(value.as_bytes().to_vec()))
        .collect()
}

/// A command's completion.
fn command(tag: &[u8]) -> Vec<u8> {
    let mut body = tag.to_vec();
    body.push(0);
    frame::write(b'C', &body)
}

/// Rows answered: their description, each row, and the completion.
pub(crate) fn table(rows: &[Vec<Option<Vec<u8>>>], answer: &mut Answer) {
    let columns = rows.first().map_or(1, Vec::len);
    let mut description = u16::try_from(columns).unwrap().to_be_bytes().to_vec();
    for _ in 0..columns {
        description.extend_from_slice(b"c\0");
        description.extend_from_slice(&[0; 18]);
    }
    answer.extend(frame::write(b'T', &description));
    for row in rows {
        let mut body = u16::try_from(row.len()).unwrap().to_be_bytes().to_vec();
        for value in row {
            match value {
                Some(value) => {
                    body.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
                    body.extend_from_slice(value);
                }
                None => body.extend_from_slice(&[0xff; 4]),
            }
        }
        answer.extend(frame::write(b'D', &body));
    }
    answer.extend(command(format!("SELECT {}", rows.len()).as_bytes()));
}

/// The `E'…'` literals of a call, decoded.
fn literals(call: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = call;
    while let Some(start) = rest.find("E'") {
        let mut value = String::new();
        let mut characters = rest[start + 2..].char_indices();
        let mut end = 0;
        while let Some((at, character)) = characters.next() {
            match character {
                '\'' if rest[start + 2 + at + 1..].starts_with('\'') => {
                    value.push('\'');
                    characters.next();
                }
                '\'' => {
                    end = start + 2 + at + 1;
                    break;
                }
                '\\' => value.extend(characters.next().map(|(_, next)| next)),
                other => value.push(other),
            }
        }
        found.push(value);
        rest = &rest[end..];
    }
    found
}

/// The names in a snapshot's `ARRAY[…]`.
fn asked_names(text: &str) -> Vec<String> {
    let start = text.find("ARRAY[").unwrap() + 6;
    let end = start + text[start..].find(']').unwrap();
    literals(&text[start..end])
}
