// SPDX-License-Identifier: Apache-2.0

//! The time service's entries in a machine's journal, read as
//! `journalctl --output=json` writes them and found by their message's
//! identity (`atomos_journal::identity`), never by their words.

use std::path::Path;

use atomos_config::schema::journal::RETENTION;
use atomos_journal::identity::{self, Read};
use atomos_journal::message::Message;
use atomos_journal::message::time::{JOURNAL_KEPT, JOURNAL_UNREAD};
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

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

/// Where the machine's journal ends now: the cursor a read of what comes
/// after starts from.
pub(super) fn journal_ends(port: u16, root: &Path) -> String {
    as_root(port, root, &atomos_config::expectations::reading::cursor())
        .trim()
        .to_owned()
}

/// The retention unit's last run, started after `cursor`: its result and
/// its journal lines -- the unit's after `cursor`, never those of the run's
/// invocation, whose ID a line said after systemd counted the run done does
/// not carry (seen 2026-12-30 with `PrivatePIDs=yes`).
pub(super) fn its_last_run(port: u16, root: &Path, cursor: &str) -> (String, String) {
    let unit = format!("{RETENTION}.service");
    let result = as_root(port, root, &format!("systemctl show -P Result {unit}"));
    let lines = as_root(
        port,
        root,
        &format!(
            "journalctl --sync; {}",
            entries::command(
                &format!("_SYSTEMD_UNIT={unit} --after-cursor='{cursor}'"),
                &[]
            )
        ),
    );
    (result.trim().to_owned(), lines)
}

/// That a run of the retention, its journal lines `said`, said its verdict
/// once ([`JOURNAL_KEPT`]).
pub(super) fn said_its_verdict(said: &str) {
    assert_eq!(
        kept_on_the_stream(said, &JOURNAL_KEPT).len(),
        1,
        "the run said no verdict, or more than one:\n{said}"
    );
}

/// That `journal:keep` holds a run of the retention by its verdict, never
/// by systemd's `Result=` (the earlydone study, row S4; REQ-TIME-255):
/// systemd 257 may count a run with `PrivatePIDs=yes` done while it still
/// runs, kill it and record a success, and a run so cut short never says
/// its verdict. Asked by the machine's daemon as a round asks it, the
/// claim holds; then, the retention's unit given a drop-in of `/run` that
/// keeps its command line whole and hides the journal's directory from it
/// (`InaccessiblePaths=/var/log/journal`) -- a run that judges nothing,
/// says the directory is not there, says no verdict and ends well, as a
/// run cut short is recorded --, the claim fails though systemd records
/// the run a success; the drop-in taken away, it holds again. Oracles:
/// the daemon's answer, and the run's own lines and result.
pub(super) fn a_run_without_its_verdict_keeps_nothing(
    machine: &mut Machine,
    port: u16,
    root: &Path,
) {
    const CLAIM: &str = "journal:keep";
    let patience = Timeout::Scenario.duration();
    let held = |answer: &str| answer.starts_with(&format!("TESTD ok {CLAIM} "));
    let answer = machine.asked_once(CLAIM, patience);
    assert!(held(&answer), "{CLAIM} does not hold as built: {answer}");
    let hidden = format!("/run/systemd/system/{RETENTION}.service.d/hidden.conf");
    as_root(
        port,
        root,
        &format!(
            "mkdir -p $(dirname {hidden}) && printf \
             '[Service]\\nInaccessiblePaths=/var/log/journal\\n' > {hidden} && \
             systemctl daemon-reload"
        ),
    );
    let cursor = journal_ends(port, root);
    let answer = machine.asked_once(CLAIM, patience);
    let (result, said) = its_last_run(port, root, &cursor);
    eprintln!("a run that ended well without its verdict:\n{said}");
    assert!(
        result == "success"
            && !kept_on_the_stream(&said, &JOURNAL_UNREAD).is_empty()
            && kept_on_the_stream(&said, &JOURNAL_KEPT).is_empty(),
        "the hidden directory did not leave a run that ends well without its verdict \
         ({result}): the breaker broke nothing:\n{said}"
    );
    assert!(
        answer.starts_with(&format!("TESTD failed {CLAIM} ")),
        "{CLAIM} held a run that said no verdict, by its result alone: {answer}"
    );
    as_root(
        port,
        root,
        &format!("rm {hidden} && systemctl daemon-reload"),
    );
    let answer = machine.asked_once(CLAIM, patience);
    assert!(held(&answer), "{CLAIM} does not hold once mended: {answer}");
}
