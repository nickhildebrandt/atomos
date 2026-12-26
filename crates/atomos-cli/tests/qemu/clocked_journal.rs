// SPDX-License-Identifier: Apache-2.0

//! The time service's entries in a machine's journal, read as
//! `journalctl --output=json` writes them and found by their message's
//! identity (`atomos_journal::identity`), never by their words; of a
//! machine root cannot log in to, its every entry as the machine handed its
//! journal out, kept beside what a step's wait is judged by; and the boot's
//! whole journal, held across the clock's step ([`journal_whole`]).

use std::path::Path;
use std::time::Duration;

use atomos_config::schema::journal::RETENTION;
use atomos_journal::identity::{self, Read};
use atomos_journal::message::Message;
use atomos_journal::message::time::{
    CLOCK_STEPPED, JOURNAL_FILE_REMOVED, JOURNAL_KEPT, JOURNAL_UNREAD, RUNNING_BOOT_CLOCK_SET,
    RUNNING_BOOT_UNDATED,
};
use atomos_testkit::evidence::journal_entries;
use atomos_testkit::held_journald::field;
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::{
    KEYS_AGREED, READ_IN_SECONDS, SET_AFTER_THE_KEYS, SET_WITHIN, monotonic_microseconds,
    stepped_once_on_the_console,
};
use crate::acceptance::entries;
use crate::acceptance::pooled::as_root;

/// One entry of the journal as `journalctl --output=json` writes it, found
/// by its message's identity: when journald took it in, by the machine's
/// monotonic clock, and when its sender's datagram reached journald's
/// socket, by the clock of the day -- journald can take an entry in
/// seconds after it was said, as it forwards a backlog --, the unit that
/// said it, its words, and the step it records where it is the steerer's
/// of one (`atomos_time::record`).
#[derive(serde::Deserialize)]
pub(super) struct JournalEntry {
    #[serde(rename = "__MONOTONIC_TIMESTAMP")]
    monotonic: String,
    #[serde(rename = "_SOURCE_REALTIME_TIMESTAMP")]
    sent: Option<String>,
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

    /// When its sender's datagram reached journald's socket, in
    /// microseconds since 1970 by the clock of the day as it stood then:
    /// the moment it was said, which journald's own stamps can trail.
    pub(super) fn sent(&self) -> u64 {
        self.sent
            .as_deref()
            .and_then(|sent| sent.parse().ok())
            .unwrap_or_else(|| panic!("no moment its sender said it at in {:?}", self.said()))
    }

    /// The monotonic time journald took it in at, in microseconds.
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
             ATOMOS_STEP_NANOSECONDS,_SOURCE_REALTIME_TIMESTAMP {selected}"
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

/// What one run of the journal's retention said of the files it removed,
/// read from its run's entries as [`entries::command`] wrote them: which it
/// was, so that a verdict names the one it saw.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Removal {
    /// No entry of the run's at all in what was read.
    NothingSaid,
    /// Entries of the run's, the words of each, none of them judging the
    /// running boot nor naming a file removed.
    Unjudged(Vec<String>),
    /// It judged the running boot -- its clock recorded set, or not yet
    /// ([`RUNNING_BOOT_CLOCK_SET`], [`RUNNING_BOOT_UNDATED`]) -- and named
    /// no file removed.
    NoneRemoved,
    /// The words of each file it said it removed, in the journal's order.
    Removed(Vec<String>),
}

impl Removal {
    /// The removal `said` -- the entries of one run -- tells of.
    pub(super) fn of(said: &str) -> Self {
        let removed = kept_on_the_stream(said, &JOURNAL_FILE_REMOVED);
        if !removed.is_empty() {
            return Self::Removed(removed);
        }
        if !entries::instances(said, &[&RUNNING_BOOT_CLOCK_SET, &RUNNING_BOOT_UNDATED]).is_empty() {
            return Self::NoneRemoved;
        }
        let words: Vec<String> = said
            .lines()
            .filter_map(entries::Said::of_line)
            .map(|entry| entry.text().to_owned())
            .collect();
        if words.is_empty() {
            Self::NothingSaid
        } else {
            Self::Unjudged(words)
        }
    }

    /// Whether it removed one file alone, the one whose words hold `file`.
    pub(super) fn is_of_one(&self, file: &str) -> bool {
        match self {
            Self::Removed(removed) => matches!(removed.as_slice(), [one] if one.contains(file)),
            Self::NothingSaid | Self::Unjudged(_) | Self::NoneRemoved => false,
        }
    }

    /// What the run did, as a verdict says it after "the run".
    pub(super) fn told(&self) -> String {
        match self {
            Self::NothingSaid => "said nothing in the journal".to_owned(),
            Self::Unjudged(words) => format!(
                "judged no running boot and named no file removed; it said: {}",
                words.join("; ")
            ),
            Self::NoneRemoved => {
                "said how it judged the running boot and removed no file".to_owned()
            }
            Self::Removed(removed) => format!("said: {}", removed.join("; ")),
        }
    }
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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
    // Keys said only after the step that followed them count as no wait
    // at all.
    let keys_at = keys_agreed_before(told, stepped_at)
        .last()
        .copied()
        .unwrap_or(stepped_at);
    let after = Duration::from_micros(stepped_at - keys_at);
    assert!(
        after <= SET_AFTER_THE_KEYS,
        "stepped {after:?} after the last keys agreed, past {SET_AFTER_THE_KEYS:?}:\n{told}\n\
         the time service's every entry in the journal:\n{every}"
    );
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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

/// The monotonic times, in microseconds and in order, at which `told` --
/// a console's lines or a journal's -- says keys were agreed at or before
/// the step at `stepped_at`. Lines of two processes reach the console and
/// the journal in the order journald takes them, so the time service's
/// keys may be stamped after the step they led to (QEMU run of
/// 2026-12-26: 0.7 s after it): such keys have no moment of their own
/// before the step, and are not among these.
pub(super) fn keys_agreed_before(told: &str, stepped_at: u64) -> Vec<u64> {
    let mut keys: Vec<u64> = told
        .lines()
        .filter(|line| line.contains(KEYS_AGREED))
        .filter_map(monotonic_microseconds)
        .collect();
    assert!(!keys.is_empty(), "no keys agreed:\n{told}");
    keys.retain(|at| *at <= stepped_at);
    keys.sort_unstable();
    keys
}

#[cfg(test)]
mod tests {
    //! What a run of the retention said, told apart: nothing, no
    //! judgement of the running boot, no file removed, or the files it
    //! removed; and the keys a console says were agreed before a step.

    use super::{Removal, keys_agreed_before};

    /// The old file's name, as the run names it.
    const OLD: &str = "system@7bf4b1dfda9d408dad184f6c3d759721-";

    /// An entry of the retention's run on its stream, as `journalctl
    /// --output=json` writes it: its program and its words.
    fn entry(words: &str) -> String {
        format!("{{\"SYSLOG_IDENTIFIER\":\"atomos-time\",\"MESSAGE\":\"{words}\"}}\n")
    }

    /// The line every run says of the running boot.
    fn judged() -> String {
        entry(
            "[running-boot-clock-set] the running boot 2c5a44cf794d490fbf6c75b3fc28a076's clock \
             was set by the time service: stepped by -259152905401727 nanoseconds, recorded at \
             1798562867 s since 1970",
        )
    }

    /// The line of one file removed.
    fn removed(file: &str) -> String {
        entry(&format!(
            "[journal-file-removed] removed /var/log/journal/246a553b98a8408bafdab42e00cb57d3/\
             {file}0000000000000001-0006618735272120.journal: its newest entry was written \
             1796083260 s since 1970 (as stamped), more than the security evidence's 1 days ago"
        ))
    }

    /// The command line the run's read prints after its entries, on its
    /// standard error, and SSH's warning: neither is an entry.
    const BESIDE: &str = "Warning: Permanently added '[127.0.0.1]:2222' (ED25519)\n\
                          ExecStart=/usr/lib/atomos/atomos-time retain-journal 1 steered \
                          /var/log/journal -/run/log/journal\n";

    /// An entry of another message of the run's, a file it kept: no
    /// judgement of the running boot.
    fn kept() -> String {
        entry(
            "[journal-file-not-removed] kept /var/log/journal/246a553b98a8408bafdab42e00cb57d3/\
             system.journal: it is active",
        )
    }

    /// The other judgement a run says of the running boot: its clock not
    /// recorded set yet.
    fn undated() -> String {
        entry(
            "[running-boot-undated] the running boot 2c5a44cf794d490fbf6c75b3fc28a076's clock is \
             not recorded set by the time service yet: its files wait for its record",
        )
    }

    #[test]
    fn a_run_that_said_nothing_is_told_from_one_that_removed_nothing() {
        // Requirement: a keep's verdict names what the run said (the red
        // of round 10, 2026-12-29): nothing, no judgement, a judgement and
        // no removal, or its removals. Technique: partition -- no entry,
        // entries without a judgement of the running boot, each of the two
        // judgements without a removal. Oracle: the run's lines of that
        // red, its capture's journal, and the retention's two judgements
        // (`atomos-time`'s `said_of_the_running_boot`).
        for nothing in [String::new(), BESIDE.to_owned()] {
            let removal = Removal::of(&nothing);
            assert_eq!(removal, Removal::NothingSaid, "{nothing}");
            assert_eq!(removal.told(), "said nothing in the journal");
            assert!(!removal.is_of_one(OLD));
        }
        let unjudged = Removal::of(&format!("{}{BESIDE}", kept()));
        assert_eq!(
            unjudged,
            Removal::Unjudged(vec![
                "kept /var/log/journal/246a553b98a8408bafdab42e00cb57d3/system.journal: it is \
                 active"
                    .to_owned()
            ])
        );
        assert_eq!(
            unjudged.told(),
            "judged no running boot and named no file removed; it said: kept \
             /var/log/journal/246a553b98a8408bafdab42e00cb57d3/system.journal: it is active"
        );
        assert!(!unjudged.is_of_one(OLD));
        for judgement in [judged(), undated()] {
            let removal = Removal::of(&format!("{judgement}{}{BESIDE}", kept()));
            assert_eq!(removal, Removal::NoneRemoved, "{judgement}");
            assert_eq!(
                removal.told(),
                "said how it judged the running boot and removed no file"
            );
            assert!(!removal.is_of_one(OLD));
        }
    }

    #[test]
    fn a_run_that_removed_the_old_file_alone_is_told_from_one_that_removed_another() {
        // Requirement and oracle as above. Technique: partition -- the old
        // file alone, another in its place, the two together.
        let alone = Removal::of(&format!("{}{}{BESIDE}", judged(), removed(OLD)));
        assert!(alone.is_of_one(OLD), "{alone:?}");
        assert!(
            alone.told().starts_with("said: removed /var/log/journal/"),
            "{}",
            alone.told()
        );
        // Another file in its place, or beside it.
        let other = "system@32d7671cb69d42c0b759c985a8735d44-";
        let instead = Removal::of(&format!("{}{}", judged(), removed(other)));
        assert!(!instead.is_of_one(OLD), "{instead:?}");
        assert!(instead.told().contains(other), "{}", instead.told());
        let beside = Removal::of(&format!("{}{}", removed(OLD), removed(other)));
        assert!(!beside.is_of_one(OLD), "{beside:?}");
        assert_eq!(
            beside.told().matches("; removed /var/log/journal/").count(),
            1
        );
        assert!(
            beside.told().contains(OLD) && beside.told().contains(other),
            "{}",
            beside.told()
        );
    }

    /// Verifies: M5.239. Technique: boundary. Oracle: specification.
    ///
    /// Keys said before the step are read in order; keys a journal stamped
    /// after the step are none of them, as run 12 of measurement 0414's
    /// second round stamped them, where the record then printed a time to
    /// the first setting the stamps could not give.
    #[test]
    fn keys_stamped_after_the_step_they_led_to_are_not_read_as_before_it() {
        // The lines as a console shows them, the program's name and its
        // process's number before the words (a QEMU run's of 2027-01-01).
        let told = "[  427.094360] atomos-time[681]: keeping the clock from 2 server(s), 2 known \
                    operator(s) and 0 of none known to agree, and the hypervisor's clock\n\
                    [  428.428391] atomos-time[681]: the clock stepped by 1154544935 \
                    nanoseconds\n\
                    [  429.168038] atomos-time[681]: keys agreed with ptbtime1.ptb.de, \
                    8 cookie(s); asking the time at 192.53.103.108:123\n";
        assert_eq!(keys_agreed_before(told, 428_428_391), [0_u64; 0]);
        let told = "[  426.500000] atomos-time[681]: keys agreed with sth1.nts.netnod.se, \
                    8 cookie(s); asking the time at 194.58.207.69:123\n\
                    [  426.250000] atomos-time[681]: keys agreed with ptbtime1.ptb.de, \
                    8 cookie(s); asking the time at 192.53.103.108:123\n\
                    [  428.428391] atomos-time[681]: the clock stepped by 1154544935 \
                    nanoseconds\n\
                    [  429.168038] atomos-time[681]: keys agreed with ptbtime1.ptb.de, \
                    8 cookie(s); asking the time at 192.53.103.108:123\n";
        assert_eq!(
            keys_agreed_before(told, 428_428_391),
            [426_250_000, 426_500_000]
        );
    }
}
