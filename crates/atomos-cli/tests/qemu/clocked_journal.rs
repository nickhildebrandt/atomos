// SPDX-License-Identifier: Apache-2.0

//! The time service's entries in a machine's journal, read as
//! `journalctl --output=json` writes them and found by their message's
//! identity (`atomos_journal::identity`), never by their words.

use std::path::Path;

use atomos_config::expectations::fresh_run;
use atomos_config::schema::journal::RETENTION;
use atomos_journal::identity::{self, Read};
use atomos_journal::message::Message;
use atomos_journal::message::time::{
    JOURNAL_FILE_REMOVED, RUNNING_BOOT_CLOCK_SET, RUNNING_BOOT_UNDATED,
};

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

/// The seconds within which the retention's unit comes to rest and runs
/// once to its end, the one deadline of `service-manager run`: a run
/// under way waited out, and the test's own -- each a reading of a
/// journal of some megabytes, in under a second -- with a loaded host's
/// minute, as testd gives a claim's script.
const RUN_WITHIN: u32 = 60;

/// The drop-in, in `/run` as `systemctl edit --runtime` writes one, that
/// has the retention's unit keep the journal for other days.
fn kept_for_by_its_unit() -> String {
    format!("/run/systemd/system/{RETENTION}.service.d/days.conf")
}

/// The retention's unit, as the build wrote it, run once to its end with
/// its days changed to `days` -- everything else of its command line, and
/// its whole sandbox, as written -- or as written, where none: its result
/// and its run's journal lines.
///
/// The run's lines are the unit's (`_SYSTEMD_UNIT=`) after a cursor taken
/// before its start, its timer stopped so that no other run is among them,
/// read once `systemctl start` has seen the run end and `journalctl --sync`
/// has had journald write what it was sent before. Never by the run's
/// invocation: journald learns `_SYSTEMD_INVOCATION_ID` from the writer's
/// control group in its `/proc` as it reads the stream's first line, which
/// a program that ended before journald came to it no longer has, while
/// the stream's unit is in its header, which systemd writes and journald
/// takes from a root peer (decision 0256 §1; measurement 0431). Seen on
/// 2026-12-29 (develop 0812144e646, round 10, under load): the second run's
/// two lines kept with their unit and process, read by journald 4 ms after
/// systemd said the unit had ended, with no invocation and no control
/// group -- and the read by its invocation found nothing. Each line is
/// written with its process and the invocation journald gave it, where it
/// gave one, so that a run journald read late shows as such.
pub(super) fn retained_by_its_unit(port: u16, root: &Path, days: Option<u64>) -> (String, String) {
    let unit = format!("{RETENTION}.service");
    let dropped = kept_for_by_its_unit();
    // The drop-in of a run before taken away first, so that the command
    // read is the build's alone.
    let changed = days.map_or_else(String::new, |days| {
        format!(
            " && set -- $(systemctl cat {unit} | sed -n 's/^ExecStart=//p') && program=$1 \
             role=$2 && shift 3 && mkdir -p $(dirname {dropped}) && printf \
             '[Service]\\nExecStart=\\nExecStart=%s %s %s %s\\n' \"$program\" \"$role\" {days} \
             \"$*\" > {dropped} && systemctl daemon-reload"
        )
    });
    // Started for a run of its own, begun after the drop-in -- a run its
    // timer began before the timer was stopped is waited out, never
    // joined (`service-manager run`, [`fresh_run`]) -- and that run's
    // invocation said on a line of its own among the script's errors,
    // whether or not the run ended well: a run that failed is named as
    // well.
    let started = fresh_run::started(&unit, RUN_WITHIN);
    let lines = as_root(
        port,
        root,
        &format!(
            "rm -f {dropped} && systemctl daemon-reload{changed} && systemctl cat {unit} | grep \
             '^ExecStart=' >&2; journalctl --sync && cursor=$(journalctl --quiet --lines=0 \
             --show-cursor | sed -n 's/^-- cursor: //p') && [ -n \"$cursor\" ] || {{ echo 'no \
             cursor of the journal before the run' >&2; exit 1; }}; {started}; \
             run=${{run##*InvocationID=}}; printf 'run=%s\\n' \"$run\" >&2; journalctl --sync \
             && {}",
            entries::command(
                &format!("--after-cursor=\"$cursor\" _SYSTEMD_UNIT={unit}"),
                &["_PID", "_SYSTEMD_INVOCATION_ID"]
            )
        ),
    );
    let run = lines
        .lines()
        .find_map(|line| line.strip_prefix("run="))
        .unwrap_or_default();
    assert_eq!(
        run.len(),
        32,
        "the retention's unit was not started for a run of its own:\n{lines}"
    );
    let result = as_root(port, root, &format!("systemctl show -P Result {unit}"));
    (result.trim().to_owned(), lines)
}

#[cfg(test)]
mod tests {
    //! What a run of the retention said, told apart: nothing, no
    //! judgement of the running boot, no file removed, or the files it
    //! removed.

    use super::Removal;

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
}
