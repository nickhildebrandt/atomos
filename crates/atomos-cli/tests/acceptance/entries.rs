// SPDX-License-Identifier: Apache-2.0

//! A booted machine's journal entries as a test finds them by the
//! catalogue's message each is an instance of (decision 0256): through the
//! one function that finds an entry's identity, `atomos_journal::identity`
//! -- by its `MESSAGE_ID` where it was said natively, or by the name at the
//! head of its text where a program of atomos's said it on its stream, a
//! unit whose processes end by themselves withholding `JOURNAL_STREAM`
//! (decision 0256 as amended 2026-12-26 and 2026-12-27). journalctl cannot
//! match a stream's entry by a `MESSAGE_ID` it does not carry, so a test
//! asks it for the entries its other matches select, as JSON with the
//! fields that tell their message ([`command`]), and keeps those of the
//! messages it asks ([`instances`]).

use std::collections::BTreeMap;

use atomos_journal::identity::{self, Read};
use atomos_json::Value;
use serde::Deserialize;

/// The fields an entry's message is found by.
const IDENTITY: &str = "MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER";

/// One entry, as `journalctl --output=json` writes it with the fields
/// [`command`] asks for, its message found.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Said {
    /// Its `MESSAGE_ID`, where it was said natively.
    #[serde(rename = "MESSAGE_ID", default)]
    id: Option<String>,
    /// The program that said it, `SYSLOG_IDENTIFIER`.
    #[serde(rename = "SYSLOG_IDENTIFIER", default)]
    identifier: Option<String>,
    /// Its text as journald keeps it.
    #[serde(rename = "MESSAGE")]
    message: String,
    /// When its sender said it, in microseconds since the epoch, where
    /// journald took it from a datagram.
    #[serde(rename = "_SOURCE_REALTIME_TIMESTAMP", default)]
    source: Option<String>,
    /// When journald took it, in microseconds since the epoch.
    #[serde(rename = "__REALTIME_TIMESTAMP", default)]
    received: Option<String>,
    /// Every other field journalctl wrote: a string, or an array of the
    /// values of a field said more than once.
    #[serde(flatten)]
    fields: BTreeMap<String, Value>,
}

impl Said {
    /// The entry of one line journalctl wrote as JSON; none for a line of
    /// another's -- SSH's warning -- and for an entry whose text is not
    /// UTF-8, which journalctl writes as its bytes.
    #[must_use]
    pub(crate) fn of_line(line: &str) -> Option<Self> {
        if !line.starts_with('{') {
            return None;
        }
        atomos_json::from_str(line).ok()
    }

    /// What `atomos_journal::identity` reads it by.
    fn read(&self) -> Read<'_> {
        Read {
            id: self.id.as_deref(),
            identifier: self.identifier.as_deref(),
            text: &self.message,
        }
    }

    /// Whether it is an instance of `message`.
    #[must_use]
    pub(crate) fn is(&self, message: &atomos_catalogue::Entry) -> bool {
        identity::is(&self.read(), message)
    }

    /// What it says beside its identity: its text without the name a
    /// stream's entry says at its head.
    #[must_use]
    pub(crate) fn text(&self) -> &str {
        identity::identity(&self.read()).map_or(self.message.as_str(), |found| found.text)
    }

    /// The value of its field `name` said first, where it has one.
    #[must_use]
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        match self.fields.get(name) {
            Some(Value::String(value)) => Some(value),
            Some(Value::Array(values)) => values.first().and_then(Value::as_str),
            _ => None,
        }
    }

    /// When it was said, in microseconds since the epoch, as `journalctl
    /// -o short-unix` shows it: its sender's time where journald has one,
    /// else journald's.
    #[must_use]
    pub(crate) fn micros(&self) -> Option<u64> {
        self.source
            .as_deref()
            .or(self.received.as_deref())?
            .parse()
            .ok()
    }

    /// [`Said::micros`], in seconds.
    #[must_use]
    pub(crate) fn at(&self) -> Option<f64> {
        Some(std::time::Duration::from_micros(self.micros()?).as_secs_f64())
    }

    /// Its line as `journalctl -o short-unix` writes it: the time, its
    /// program and process, and its text ([`Said::text`]).
    #[must_use]
    pub(crate) fn short_unix(&self) -> String {
        let micros = self.micros().unwrap_or_default();
        format!(
            "{}.{:06} {}[{}]: {}",
            micros / 1_000_000,
            micros % 1_000_000,
            self.identifier.as_deref().unwrap_or("-"),
            self.field("_PID").unwrap_or("-"),
            self.text()
        )
    }
}

/// The journalctl command that writes the entries `selection` -- its
/// options and matches, never a `MESSAGE_ID` -- selects, one JSON object a
/// line with the fields that tell their message and `fields` beside them.
#[must_use]
pub(crate) fn command(selection: &str, fields: &[&str]) -> String {
    format!("journalctl {}", arguments(selection, fields))
}

/// [`command`]'s arguments, for a reader that runs journalctl by the test
/// daemon (`atomos_config::expectations::reading::read`).
#[must_use]
pub(crate) fn arguments(selection: &str, fields: &[&str]) -> String {
    format!("-q --no-pager --all {} {selection}", json_options(fields))
}

/// journalctl's options that write each entry as one JSON object a line,
/// with the fields that tell its message and `fields` beside them: what
/// [`command`] asks, for a reader that runs journalctl its own way.
#[must_use]
pub(crate) fn json_options(fields: &[&str]) -> String {
    let more: String = fields.iter().flat_map(|field| [",", field]).collect();
    format!("-o json --output-fields={IDENTITY},_SOURCE_REALTIME_TIMESTAMP{more}")
}

/// The entries of `written`, what [`command`] wrote, that are instances of
/// any of `messages`, in order.
#[must_use]
pub(crate) fn instances(written: &str, messages: &[&atomos_catalogue::Entry]) -> Vec<Said> {
    written
        .lines()
        .filter_map(Said::of_line)
        .filter(|said| messages.iter().any(|message| said.is(message)))
        .collect()
}

/// The texts ([`Said::text`]) of the entries of `written` of any of
/// `messages`.
#[must_use]
pub(crate) fn texts(written: &str, messages: &[&atomos_catalogue::Entry]) -> Vec<String> {
    instances(written, messages)
        .iter()
        .map(|said| said.text().to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::keyring::{KEYRING_PERIODS, KEYRING_STOPPED};

    use super::{Said, command, instances, texts};

    /// Requirement: an entry of a message found whether it was said
    /// natively or on its stream, and a foreign program's bracketed text
    /// never (decision 0256 as amended 2026-12-27). Technique: example --
    /// the same message in both forms, a foreign program's text naming it,
    /// another message, SSH's warning and a text journalctl wrote as bytes.
    /// Oracle: journalctl(1)'s JSON form and the catalogue.
    #[test]
    fn an_entry_is_found_by_its_field_or_by_its_program_s_text() {
        let id = atomos_journal::message::id(&KEYRING_PERIODS);
        let written = format!(
            "Warning: Permanently added '[127.0.0.1]:2222' (ED25519)\n\
             {{\"MESSAGE_ID\":\"{id}\",\"MESSAGE\":\"by its field\",\
             \"_SOURCE_REALTIME_TIMESTAMP\":\"1500000\",\"__REALTIME_TIMESTAMP\":\"2000000\"}}\n\
             {{\"SYSLOG_IDENTIFIER\":\"atomos-keyring\",\
             \"MESSAGE\":\"[keyring-periods] by its text\",\"__REALTIME_TIMESTAMP\":\"3000000\",\
             \"ATOMOS_THING\":[\"a\",\"b\"]}}\n\
             {{\"SYSLOG_IDENTIFIER\":\"sshd-session\",\"MESSAGE\":\"[keyring-periods] foreign\"}}\n\
             {{\"SYSLOG_IDENTIFIER\":\"atomos-keyring\",\"MESSAGE\":\"[keyring-stopped] other\"}}\n\
             {{\"MESSAGE_ID\":\"{id}\",\"MESSAGE\":[255]}}\n"
        );
        let found = instances(&written, &[&KEYRING_PERIODS]);
        assert_eq!(
            found.iter().map(Said::text).collect::<Vec<_>>(),
            ["by its field", "by its text"]
        );
        assert_eq!(
            found.iter().map(Said::at).collect::<Vec<_>>(),
            [Some(1.5), Some(3.0)]
        );
        assert_eq!(found[1].field("ATOMOS_THING"), Some("a"));
        assert_eq!(found[0].short_unix(), "1.500000 -[-]: by its field");
        assert_eq!(
            found[1].short_unix(),
            "3.000000 atomos-keyring[-]: by its text"
        );
        assert_eq!(found[0].field("ATOMOS_THING"), None);
        assert_eq!(texts(&written, &[&KEYRING_STOPPED]), ["other"]);
        let asked = command("-b -u atomos-keyring.service", &["_PID"]);
        assert!(!asked.contains("MESSAGE_ID="), "{asked}");
        assert!(
            asked.contains(
                "--output-fields=MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER,\
                 _SOURCE_REALTIME_TIMESTAMP,_PID -b -u atomos-keyring.service"
            ),
            "{asked}"
        );
    }
}
