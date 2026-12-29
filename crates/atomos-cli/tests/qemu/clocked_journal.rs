// SPDX-License-Identifier: Apache-2.0

//! The time service's entries in a machine's journal, read as
//! `journalctl --output=json` writes them and found by their message's
//! identity (`atomos_journal::identity`), never by their words; and, of a
//! machine root cannot log in to, its every entry as the machine handed its
//! journal out, kept beside what a step's wait is judged by.

use std::path::Path;
use std::time::Duration;

use atomos_journal::identity::{self, Read};
use atomos_journal::message::Message;
use atomos_testkit::evidence::journal_entries;
use atomos_testkit::held_journald::field;

use super::{KEYS_AGREED, SET_AFTER_THE_KEYS, monotonic_microseconds, stepped_once_on_the_console};
use crate::acceptance::entries;
use crate::acceptance::pooled::as_root;

/// One entry of the journal as `journalctl --output=json` writes it, found
/// by its message's identity: when it was said by the machine's monotonic
/// clock, the unit that said it, its words, and the step it records where
/// it is the steerer's of one (`atomos_time::record`).
#[derive(serde::Deserialize)]
pub(super) struct JournalEntry {
    #[serde(rename = "__MONOTONIC_TIMESTAMP")]
    monotonic: String,
    #[serde(rename = "MESSAGE_ID")]
    id: Option<String>,
    #[serde(rename = "SYSLOG_IDENTIFIER")]
    identifier: Option<String>,
    #[serde(rename = "_SYSTEMD_UNIT")]
    pub(super) unit: Option<String>,
    #[serde(rename = "MESSAGE", default)]
    message: atomos_json::Value,
    #[serde(rename = "ATOMOS_STEP_NANOSECONDS")]
    step: Option<String>,
}

impl JournalEntry {
    /// What `atomos_journal::identity` reads it by.
    fn read(&self) -> Read<'_> {
        Read {
            id: self.id.as_deref(),
            identifier: self.identifier.as_deref(),
            text: self.message.as_str().unwrap_or_default(),
        }
    }

    /// Its words, without the name a stream's entry says at its head.
    pub(super) fn said(&self) -> &str {
        let read = self.read();
        identity::identity(&read).map_or(read.text, |found| found.text)
    }

    /// The monotonic time it was said at, in microseconds.
    pub(super) fn at(&self) -> u64 {
        self.monotonic
            .parse()
            .unwrap_or_else(|_| panic!("no monotonic time in {:?}", self.monotonic))
    }

    /// The step it records, in nanoseconds.
    pub(super) fn step(&self) -> i128 {
        self.step
            .as_deref()
            .and_then(|step| step.parse().ok())
            .unwrap_or_else(|| panic!("no step recorded in {:?}", self.said()))
    }
}

/// The entries of `message` in the journal of the machine behind `port`,
/// read as root by `root` from the entries `selected` names (`--boot`, or
/// files and a unit), found by the message's identity
/// (`atomos_journal::identity`: its `MESSAGE_ID`, or the name a stream's
/// entry says at its head) -- never by their words -- in the journal's
/// order.
pub(super) fn entries_read_by_root(
    port: u16,
    root: &Path,
    selected: &str,
    message: &Message,
) -> Vec<JournalEntry> {
    let read = as_root(
        port,
        root,
        &format!(
            "journalctl --no-pager --quiet --output=json \
             --output-fields=_SYSTEMD_UNIT,MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER,\
             ATOMOS_STEP_NANOSECONDS {selected}"
        ),
    );
    read.lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| {
            atomos_json::from_str::<JournalEntry>(line)
                .unwrap_or_else(|why| panic!("{why}: {line}"))
        })
        .filter(|entry| identity::is(&entry.read(), message))
        .collect()
}

/// The words of each entry of `message` in `said`, the entries of a unit's
/// run as [`entries::command`] writes them -- a unit that withholds
/// `JOURNAL_STREAM`, as one whose program ends by itself does
/// (`atomos_journal::STREAM`), says them on its stream, which carries no
/// `MESSAGE_ID` and names the message at the head of the words --, found
/// by their identity (`atomos_journal::identity`).
pub(super) fn kept_on_the_stream(said: &str, message: &Message) -> Vec<String> {
    entries::texts(said, &[message])
}

/// The time service's every entry in the journal the machine whose
/// workspace is `at` handed out as it wrote it, `journal.export` there
/// (docs/boot/testd.md, "Its journal, as it is written"), those
/// below `info` among them -- each request, each answer measured, and what
/// measured nothing, by why (REQ-TIME-262) -- which the console does not
/// carry: a line each, its monotonic time in microseconds, its priority and
/// its words; why, where the journal could not be read.
pub(super) fn the_time_service_s_every_entry(at: &Path) -> String {
    let written = at.join(atomos_testkit::qemu::JOURNAL);
    let export = match std::fs::read(&written) {
        Ok(export) => export,
        Err(why) => return format!("{} was not read: {why}", written.display()),
    };
    journal_entries(&export)
        .iter()
        .filter(|entry| field(entry, "SYSLOG_IDENTIFIER") == Some("atomos-time"))
        .map(|entry| {
            format!(
                "{} <{}> {}",
                field(entry, "__MONOTONIC_TIMESTAMP").unwrap_or("-"),
                field(entry, "PRIORITY").unwrap_or("-"),
                field(entry, "MESSAGE").unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// That the one step in `told` came within [`SET_AFTER_THE_KEYS`] of the
/// last keys agreed before it, by the console's monotonic times: a second
/// operator's key exchange asked again is its own wait, not this one. Where
/// it did not, the time service's `every` entry is said with it, which
/// tells the answer it waited for.
pub(super) fn stepped_soon_after_the_keys(told: &str, every: &str) {
    let (_, stepped_at) = stepped_once_on_the_console(told);
    let keys: Vec<u64> = told
        .lines()
        .filter(|line| line.contains(KEYS_AGREED))
        .filter_map(monotonic_microseconds)
        .collect();
    assert!(!keys.is_empty(), "no keys agreed:\n{told}");
    // Lines of two processes reach the console in the order journald
    // forwards them: keys said after the step that followed them count as
    // no wait at all.
    let keys_at = keys
        .iter()
        .copied()
        .filter(|at| *at <= stepped_at)
        .max()
        .unwrap_or(stepped_at);
    let after = Duration::from_micros(stepped_at - keys_at);
    assert!(
        after <= SET_AFTER_THE_KEYS,
        "stepped {after:?} after the last keys agreed, past {SET_AFTER_THE_KEYS:?}:\n{told}\n\
         the time service's every entry in the journal:\n{every}"
    );
}
