// SPDX-License-Identifier: Apache-2.0

//! The time service's entries in a machine's journal, read as
//! `journalctl --output=json` writes them and found by their message's
//! identity (`atomos_journal::identity`), never by their words; and the
//! boot's whole journal, held across the clock's step ([`journal_whole`]).

use std::path::Path;

use atomos_journal::identity::{self, Read};
use atomos_journal::message::Message;
use atomos_journal::message::time::CLOCK_STEPPED;

use super::{READ_IN_SECONDS, SET_WITHIN};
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

/// One entry of the journal as `journalctl --output=json` writes it: where
/// it is in the journal's sequence, its two times, what it says, the
/// catalogue's message it is an instance of where it is one, and the step
/// it records where it is the steerer's of one.
#[derive(serde::Deserialize)]
struct Entry {
    #[serde(rename = "__SEQNUM")]
    sequence: String,
    #[serde(rename = "__SEQNUM_ID")]
    sequence_of: String,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    realtime: String,
    #[serde(rename = "__MONOTONIC_TIMESTAMP")]
    monotonic: String,
    #[serde(rename = "MESSAGE", default)]
    message: atomos_json::Value,
    #[serde(rename = "MESSAGE_ID")]
    identity: Option<String>,
    #[serde(rename = "SYSLOG_IDENTIFIER")]
    identifier: Option<String>,
    #[serde(rename = "ATOMOS_STEP_NANOSECONDS")]
    step: Option<String>,
}

/// That the boot's whole journal on the machine behind `port` -- the
/// system's file and the file of each account it keeps apart
/// (`SplitMode=uid`, Q-557), which number their entries in one sequence --
/// read as root by `root`, is there across the clock's one step and its raise,
/// `moved` -- the step's nanoseconds, and the raise's where there was one:
/// from the kernel's first line on, in the order of the machine's monotonic
/// clock, every entry the journal numbered in its sequence without one
/// missing, and the step itself among them. The wall clock jumps between
/// two entries only by the step, the raise, or to PID 1's start at the
/// image's date, `epoch`: the lines written on the clock before the step
/// are kept, as are those after. Printed whole first, the wall clock as
/// `--output=short-unix` writes it, the evidence of what was kept.
pub(super) fn journal_whole(
    port: u16,
    root: &Path,
    (step, raised): (i128, Option<i128>),
    epoch: i128,
) {
    eprintln!(
        "the boot's journal:\n{}",
        as_root(
            port,
            root,
            "journalctl --boot --no-pager --output=short-unix"
        )
    );
    let read = as_root(
        port,
        root,
        "journalctl --boot --no-pager --output=json \
         --output-fields=MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER,ATOMOS_STEP_NANOSECONDS",
    );
    let entries: Vec<Entry> = read
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| atomos_json::from_str(line).unwrap_or_else(|why| panic!("{why}: {line}")))
        .collect();
    let number = |field: &str| -> i128 {
        field
            .parse()
            .unwrap_or_else(|_| panic!("no number in {field:?}"))
    };
    let said = |entry: &Entry| entry.message.as_str().unwrap_or_default().to_owned();
    let first = entries.first().expect("the boot's journal holds entries");
    assert!(
        said(first).starts_with("Linux version "),
        "the boot's journal begins with {:?}, not the kernel's first line",
        said(first)
    );
    let realtime = |entry: &Entry| number(&entry.realtime) * 1000;
    let monotonic = |entry: &Entry| number(&entry.monotonic) * 1000;
    let mut jumps = Vec::new();
    for pair in entries.windows(2) {
        let (before, after) = (&pair[0], &pair[1]);
        assert!(
            monotonic(before) <= monotonic(after),
            "{:?} after {:?}: out of the machine's order",
            said(after),
            said(before)
        );
        assert!(
            before.sequence_of != after.sequence_of
                || number(&after.sequence) == number(&before.sequence) + 1,
            "entries missing between {} {:?} and {} {:?}",
            before.sequence,
            said(before),
            after.sequence,
            said(after)
        );
        let jump = (realtime(after) - realtime(before)) - (monotonic(after) - monotonic(before));
        if jump.abs() > i128::try_from(SET_WITHIN.as_nanos()).expect("a second fits") {
            jumps.push((jump, realtime(after), monotonic(after), said(after)));
        }
    }
    let recorded = step.to_string();
    assert!(
        entries.iter().any(|entry| {
            let read = Read {
                id: entry.identity.as_deref(),
                identifier: entry.identifier.as_deref(),
                text: entry.message.as_str().unwrap_or_default(),
            };
            identity::is(&read, &CLOCK_STEPPED) && entry.step.as_ref() == Some(&recorded)
        }),
        "the journal holds no step of {step} ns"
    );
    let near = |jump: i128, by: i128| (jump - by).abs() <= READ_IN_SECONDS;
    assert!(
        jumps.iter().any(|(jump, ..)| near(*jump, step)),
        "the wall clock never jumped by the step of {step} ns: {jumps:?}"
    );
    for (jump, wall, since_start, said) in &jumps {
        let to_the_image_s_date = (epoch..=epoch + since_start + READ_IN_SECONDS).contains(wall);
        assert!(
            near(*jump, step) || raised.is_some_and(|by| near(*jump, by)) || to_the_image_s_date,
            "the wall clock jumped by {jump} ns at {said:?}: neither the step of {step} ns, the \
             raise {raised:?} nor PID 1's start at the image's date"
        );
    }
}
