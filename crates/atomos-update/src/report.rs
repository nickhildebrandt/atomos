// SPDX-License-Identifier: Apache-2.0

//! What a machine says of its version to an administrator who asks
//! (decision 0098): the report `atomos publish` reads before it pushes
//! anything, and again after each hop until the version it pushed runs,
//! marked good.
//!
//! Text, a line each, in this order and nothing else:
//!
//! ```text
//! atomos-report
//! project office
//! machine gw
//! version 20261213t1200z
//! root-hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
//! boot good
//! minimum 2026-12-13
//! admission none
//! rejoin none
//! published 5e9a1c0d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2e3 nick 20261213t1200z 1765627500000
//! pending 20261220t1200z deadline none waited
//! held "loader/loader.conf on the ESP tells the boot loader to start ..."
//! ```
//!
//! The project and the machine the image was built for, which the
//! administrator's command holds to the machine it means before a byte is
//! pushed -- the first of the two checks of the right machine, the
//! machine's own refusal of a manifest for another being the second; the
//! version that runs, as its own verified root says it (decision 0078,
//! amended 2026-12-23); the root hash the system was verified
//! against, as the kernel shows the verified root's identifier; whether
//! that version is on trial -- its system entry's name on the ESP still
//! counting its boots, while no update is written -- or good; the day of the minimum
//! version the TPM holds, `unread` where the floor's unit left none; and on
//! a server of a site's cluster, how the admission of its restart into a
//! version written stands, and its look once it started again (roadmap
//! M5.244, [`Admission`], [`Rejoin`]) -- `none` on a machine of no cluster,
//! and what the cluster said after a word such as `held` one quoted value
//! (`Foreign::quoted`), which reads back whole; the publication the
//! machine took last, which a publication signed now follows
//! ([`crate::published`]) -- the SHA-256 of its manifest, who signed it,
//! its version and when the machine took it, by its wall clock in
//! milliseconds since 1970 -- or `published none` where its ledger holds
//! none; and the version written and not yet run (M9.63) -- `pending none`
//! where there is none -- with the deadline its manifest signs
//! ([`Pending`]): `none` for a version not marked security-critical, whose
//! restart waits for a person in front of the machine or an inhibitor as
//! long as they hold it ([`crate::restart`]); whether the unit that
//! waits for that restart runs ([`Waited`]): `waited` where it marked that
//! it waits, and where it does not -- refused its start, killed, failed and
//! not yet started again -- `unwaited` with the last words of it the
//! machine's journal holds of this boot, one quoted value, so that no
//! version stands written as waiting for a restart nothing waits for; and
//! a `held` line for each state that holds the machine back from its
//! updates, as the machine says it, one quoted value too
//! (`crate::held_back`, decision 0067 as amended 2026-12-30): none where
//! nothing does. Where nothing ships the machine's journal, this is where
//! an administrator reads the states, and `atomos publish` says each.
//!
//! What vouches for it is the connection it is read over: mutual TLS with
//! the machine's receiver, whose key the administrator's command pins
//! (decision 0098). A quote of the TPM over
//! it, which would vouch for the running system itself, needs the machine's
//! attestation key enrolled (roadmap M18.9), and is not made yet.

use std::fmt::Write as _;

use atomos_terminal_text::{Foreign, unquoted};
use atomos_vault::administrator::Day;

use crate::deadline::Deadline;
use crate::published::Published;

/// The report's first line: what it is, by its name alone -- no number of
/// a form, as none is written before 1.0 (Q-535).
pub const FIRST_LINE: &str = "atomos-report";

/// The longest report a reader takes: a few hundred bytes are one, and
/// each state that holds the machine back a few hundred more -- the
/// refused list's said at most as many lines as the writer keeps.
pub const LARGEST: u64 = 16384;

/// Where the version that runs is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    /// On trial: its UKI still counts its boots, and nothing is written
    /// into the free slot until a boot of it completes.
    OnTrial,
    /// Marked good, or never on trial: the next version may be written.
    Good,
}

impl Boot {
    /// Its word in the report.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::OnTrial => "on-trial",
            Self::Good => "good",
        }
    }
}

/// The most bytes of what a line of the cluster's says, as it is written
/// and read -- one quoted value (`Foreign::quoted`): a refusal names each
/// voter of up to seven it did not count, and why.
pub const LONGEST_SAID: usize = 1024;

/// What a server of a cluster says of the admission of its restart into a
/// version written (roadmap M5.244): what `atomos publish` waits on once
/// the writer wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// A machine of no cluster: its restarts are admitted by nobody.
    None,
    /// None asked in this boot.
    Unasked,
    /// Under way: what it waits for.
    Admitting(String),
    /// Admitted, and why: the machine starts again.
    Admitted(String),
    /// Not admitted within its bound, and why: the version stays laid.
    Held(String),
}

/// What a server of a cluster says of its look once it started again
/// (roadmap M5.244): what `atomos publish` waits on before the next member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejoin {
    /// A machine of no cluster.
    None,
    /// Not looked yet in this boot: k3s still starting.
    Unasked,
    /// Under way: what it waits for.
    Rejoining(String),
    /// Back, the other voters keeping the quorum without it: the next
    /// member may go.
    Whole,
    /// Not whole within its bound, and why.
    Short(String),
}

/// `said` as one quoted value (`Foreign::quoted`) of at most
/// [`LONGEST_SAID`] bytes: every control, line's end and bidirectional
/// override escaped, so that what etcd or a holder of the turn wrote is one
/// line, reaches no terminal but as text, and reads back whole
/// ([`unquoted`]).
///
/// A longer text is cut before it is quoted, at a character's boundary, to
/// a beginning of it whose quoted form fits: the quoted form cut instead
/// could end inside an escape or without its closing quote, and would read
/// back as nothing at all.
fn quoted_said(said: &str) -> String {
    // Two bytes for the quotes; each byte of the text is at most four
    // bytes quoted (`\x07`), so a cut by a quarter of the excess, a byte at
    // least, keeps the beginning near the longest that fits and ends at
    // the empty text, `""`, at the latest.
    let mut end = said.floor_char_boundary(LONGEST_SAID - 2);
    loop {
        let quoted = Foreign::from(said.get(..end).unwrap_or_default()).quoted();
        let over = quoted.len().saturating_sub(LONGEST_SAID);
        if over == 0 {
            return quoted;
        }
        end = said.floor_char_boundary(end.saturating_sub(over.div_ceil(4)));
    }
}

/// A word and what it says after a space, where `value` is so written:
/// what it says, one quoted value of at most [`LONGEST_SAID`] bytes, none.
fn worded(value: &str) -> (&str, Option<&str>) {
    match value.split_once(' ') {
        Some((word, said)) => (word, Some(said)),
        None => (value, None),
    }
}

/// The text `said` was written of, where it is a quoted value
/// [`quoted_said`] writes -- of a text not empty, whole within the bound,
/// and in its one quoted form -- so that a value reads back only as it is
/// written again.
fn kept_said(said: Option<&str>) -> Option<String> {
    let said = said?;
    let text = String::from_utf8(unquoted(said)?).ok()?;
    (!text.is_empty() && quoted_said(&text) == said).then_some(text)
}

impl Admission {
    /// Its value, as its line and its unit's file say it.
    #[must_use]
    pub fn value(&self) -> String {
        match self {
            Self::None => "none".to_owned(),
            Self::Unasked => "unasked".to_owned(),
            Self::Admitting(said) => format!("admitting {}", quoted_said(said)),
            Self::Admitted(said) => format!("admitted {}", quoted_said(said)),
            Self::Held(said) => format!("held {}", quoted_said(said)),
        }
    }

    /// The admission `value` says, where it is one [`Admission::value`]
    /// writes.
    #[must_use]
    pub fn read(value: &str) -> Option<Self> {
        match worded(value) {
            ("none", None) => Some(Self::None),
            ("unasked", None) => Some(Self::Unasked),
            ("admitting", said) => kept_said(said).map(Self::Admitting),
            ("admitted", said) => kept_said(said).map(Self::Admitted),
            ("held", said) => kept_said(said).map(Self::Held),
            _ => None,
        }
    }
}

impl Rejoin {
    /// Its value, as its line and its unit's file say it.
    #[must_use]
    pub fn value(&self) -> String {
        match self {
            Self::None => "none".to_owned(),
            Self::Unasked => "unasked".to_owned(),
            Self::Rejoining(said) => format!("rejoining {}", quoted_said(said)),
            Self::Whole => "whole".to_owned(),
            Self::Short(said) => format!("short {}", quoted_said(said)),
        }
    }

    /// The rejoin `value` says, where it is one [`Rejoin::value`] writes.
    #[must_use]
    pub fn read(value: &str) -> Option<Self> {
        match worded(value) {
            ("none", None) => Some(Self::None),
            ("unasked", None) => Some(Self::Unasked),
            ("rejoining", said) => kept_said(said).map(Self::Rejoining),
            ("whole", None) => Some(Self::Whole),
            ("short", said) => kept_said(said).map(Self::Short),
            _ => None,
        }
    }
}

/// What a report says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The project the image was built for.
    pub project: String,
    /// The machine, as the project names it.
    pub machine: String,
    /// The version that runs, as its image says it.
    pub version: String,
    /// The root hash the running system was verified against.
    pub root_hash: [u8; 32],
    /// Where the version is in its life.
    pub boot: Boot,
    /// The day of the minimum version the TPM holds: none where the floor's
    /// unit left none to read.
    pub minimum: Option<Day>,
    /// How the admission of its restart stands, on a server of a cluster.
    pub admission: Admission,
    /// How its look once it started again stands, on a server of a
    /// cluster.
    pub rejoin: Rejoin,
    /// The publication it took last, where its ledger holds one.
    pub published: Option<Published>,
    /// The version written and not yet run: none where there is none.
    pub pending: Option<Pending>,
    /// Each state that holds the machine back from its updates, as the
    /// machine says it, on one line.
    pub held: Vec<String>,
}

/// A version written and not yet run (M9.63).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// The version.
    pub version: String,
    /// When it must be running, as its manifest signs it: none for a
    /// version not marked security-critical.
    pub deadline: Option<Deadline>,
    /// Whether the unit that waits for its restart runs.
    pub waited: Waited,
}

/// Whether the unit that waits for the moment the machine starts again
/// into a version written (`atomos-update-restart.service`, M9.63) runs:
/// what it marks in its own runtime directory as it begins to wait, which
/// systemd removes at each of its ends -- a failure, a kill, a start
/// refused before its program ran ([`crate::machine::WAITING`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waited {
    /// It waits: the mark is there.
    For,
    /// Nothing waits: the mark is not there. What the machine's journal
    /// holds last of the unit in this boot -- systemd's words of it and its
    /// own -- a line each, or what says that it holds none.
    Not(String),
}

impl Waited {
    /// Its value, the end of its line.
    fn value(&self) -> String {
        match self {
            Self::For => "waited".to_owned(),
            Self::Not(said) => format!("unwaited {}", quoted_said(said)),
        }
    }

    /// The value `value` says, where it is one [`Waited::value`] writes.
    fn read(value: &str) -> Option<Self> {
        match worded(value) {
            ("waited", None) => Some(Self::For),
            ("unwaited", said) => kept_said(said).map(Self::Not),
            _ => None,
        }
    }
}

impl Pending {
    /// Its line's value: `<version> deadline <moment>|none waited`, or
    /// `... unwaited <what its journal says last>`.
    fn text(&self) -> String {
        format!(
            "{} deadline {} {}",
            self.version,
            crate::deadline::said(self.deadline),
            self.waited.value()
        )
    }

    /// The value `text` says, written as [`Pending::text`] writes it.
    fn read(text: &str) -> Option<Self> {
        let words: Vec<&str> = text.splitn(4, ' ').collect();
        let [version, "deadline", deadline, waited] = words.as_slice() else {
            return None;
        };
        if !atomos_update_interface::is_version(version) {
            return None;
        }
        Some(Self {
            version: (*version).to_owned(),
            deadline: crate::deadline::read(deadline)?,
            waited: Waited::read(waited)?,
        })
    }

    /// Whether nothing waits for its restart.
    #[must_use]
    pub fn unwaited(&self) -> Option<&str> {
        match &self.waited {
            Waited::For => None,
            Waited::Not(said) => Some(said),
        }
    }
}

impl Report {
    /// Its lines, in their one way of being written.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!(
            "{FIRST_LINE}\nproject {}\nmachine {}\nversion {}\nroot-hash {}\nboot {}\n",
            self.project,
            self.machine,
            self.version,
            atomos_hexadecimal::encode(self.root_hash),
            self.boot.word(),
        );
        let _ = writeln!(
            text,
            "minimum {}",
            self.minimum
                .map_or_else(|| "unread".to_owned(), |day| day.to_string())
        );
        let _ = writeln!(text, "admission {}", self.admission.value());
        let _ = writeln!(text, "rejoin {}", self.rejoin.value());
        let _ = writeln!(
            text,
            "published {}",
            crate::published::said(self.published.as_ref(), Published::value)
        );
        let _ = writeln!(
            text,
            "pending {}",
            self.pending
                .as_ref()
                .map_or_else(|| "none".to_owned(), Pending::text)
        );
        for held in &self.held {
            let _ = writeln!(text, "held {}", Foreign::new(held.as_bytes()).quoted());
        }
        text
    }

    /// Whether it shows `version` running and marked good: the moment the
    /// next hop of a chain may be pushed.
    #[must_use]
    pub fn settled_on(&self, version: &str) -> bool {
        self.version == version && self.boot == Boot::Good
    }
}

/// Why a report does not read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not text.
    #[error("the machine's report is not text")]
    Text,
    /// A first line that is not the format's name.
    #[error("line 1 of the machine's report is not {FIRST_LINE:?}")]
    Name,
    /// A line that is not the one expected there.
    #[error("line {line} of the machine's report is not {expected}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What was expected there.
        expected: &'static str,
    },
}

/// The report `bytes` hold.
///
/// # Errors
///
/// [`Error`] for anything that is not every line in its one way of being
/// written, in order, and nothing after them but `held` lines.
pub fn read(bytes: &[u8]) -> Result<Report, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let line =
        |number: usize, key: &str, expected: &'static str| line_of(&lines, number, (key, expected));
    if lines.first() != Some(&format!("{FIRST_LINE}\n").as_str()) {
        return Err(Error::Name);
    }
    let project =
        crate::manifest::named(line(2, "project", "the project's name, `project <name>`")?)?;
    let machine =
        crate::manifest::named(line(3, "machine", "the machine's name, `machine <name>`")?)?;
    let (version, refused) = line(4, "version", "the version that runs, `version <moment>`")?;
    if !atomos_update_interface::is_version(version) {
        return Err(refused);
    }
    let (root_hash, refused) = line(
        5,
        "root-hash",
        "the root hash, `root-hash <64 hexadecimal digits>`",
    )?;
    let root_hash = atomos_update_interface::sha256(root_hash).ok_or(refused)?;
    let (boot, refused) = line(
        6,
        "boot",
        "where the version is, `boot on-trial` or `boot good`",
    )?;
    let boot = match boot {
        "on-trial" => Boot::OnTrial,
        "good" => Boot::Good,
        _ => return Err(refused),
    };
    let (minimum, refused) = line(
        7,
        "minimum",
        "the minimum version's day, `minimum <yyyy-mm-dd>` or `minimum unread`",
    )?;
    let minimum = match minimum {
        "unread" => None,
        day => Some(
            day.parse::<Day>()
                .ok()
                .filter(|parsed| parsed.to_string() == day)
                .ok_or(refused)?,
        ),
    };
    let (admission, refused) = line(
        8,
        "admission",
        "how a restart's admission stands, `admission <none, unasked, admitting, admitted or \
         held>`",
    )?;
    let admission = Admission::read(admission).ok_or(refused)?;
    let (rejoin, refused) = line(
        9,
        "rejoin",
        "how the look once it started again stands, `rejoin <none, unasked, rejoining, whole or \
         short>`",
    )?;
    let rejoin = Rejoin::read(rejoin).ok_or(refused)?;
    let (published, refused) = line(
        10,
        "published",
        "the publication it took last, `published <SHA-256> <signer> <version> <moment>` or \
         `published none`",
    )?;
    let published = crate::published::none_or(published, Published::read, refused)?;
    let (pending, refused) = line(
        11,
        "pending",
        "the version written and not yet run, `pending none` or `pending <version> deadline \
         <moment>|none waited|unwaited <what the wait said last>`",
    )?;
    let pending = crate::published::none_or(pending, Pending::read, refused)?;
    let held = held_from(&lines, 12)?;
    Ok(Report {
        project,
        machine,
        version: version.to_owned(),
        root_hash,
        boot,
        minimum,
        admission,
        rejoin,
        published,
        pending,
        held,
    })
}

/// Line `number` of `lines`, from one, whole and beginning with `key` and a
/// space: what follows, and the refusal of it as not `expected`.
fn line_of<'a>(
    lines: &[&'a str],
    number: usize,
    (key, expected): (&str, &'static str),
) -> Result<(&'a str, Error), Error> {
    let refused = || Error::Line {
        line: number,
        expected,
    };
    lines
        .get(number - 1)
        .and_then(|line| line.strip_suffix('\n'))
        .and_then(|whole| whole.strip_prefix(key))
        .and_then(|rest| rest.strip_prefix(' '))
        .map(|value| (value, refused()))
        .ok_or_else(refused)
}

/// The `held` lines of `lines` from line `first`, from one, to the end:
/// each one quoted value, in its one quoted form, of a text not empty -- a
/// line reads back only as it is written again.
///
/// # Errors
///
/// [`Error::Line`] for the first line that is no such `held` line.
fn held_from(lines: &[&str], first: usize) -> Result<Vec<String>, Error> {
    (first..=lines.len())
        .map(|number| {
            let (held, refused) = line_of(
                lines,
                number,
                (
                    "held",
                    "a state that holds the machine back, `held <what>`, or the report's end",
                ),
            )?;
            unquoted(held)
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .filter(|text| !text.is_empty() && Foreign::new(text.as_bytes()).quoted() == held)
                .ok_or(refused)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        Admission, Boot, Error, FIRST_LINE, Pending, Published, Rejoin, Report, Waited, read,
    };
    use crate::deadline::Deadline;

    fn report() -> Report {
        Report {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: "20261213t1200z".to_owned(),
            root_hash: [0xab; 32],
            boot: Boot::Good,
            minimum: Some("2026-12-13".parse().expect("a day")),
            admission: Admission::None,
            rejoin: Rejoin::None,
            published: None,
            pending: None,
            held: Vec::new(),
        }
    }

    /// A version written, marked security-critical.
    fn pending() -> Pending {
        Pending {
            version: "20261220t1200z".to_owned(),
            deadline: Some(Deadline {
                at: jiff::Timestamp::constant(1_798_372_800, 0),
            }),
            waited: Waited::For,
        }
    }

    #[test]
    fn each_state_that_holds_the_machine_back_is_a_held_line_of_its_own() {
        // The review of 2026-12-30, finding 2: the states read where the
        // machine's journal is shipped nowhere -- a line each, after the
        // rest, in the order said, and one line whatever a state says: one
        // quoted value (§6b), read back whole.
        let held = Report {
            held: vec![
                "LoaderEntryDefault tells the boot loader to start atomos_x.efi".to_owned(),
                "a planted line\n\u{1b}[31m".to_owned(),
            ],
            ..report()
        };
        let text = held.text();
        assert!(
            text.ends_with(
                "rejoin none\npublished none\npending none\nheld \"LoaderEntryDefault tells \
                 the boot loader to start atomos_x.efi\"\nheld \"a planted line\\n\\x1b[31m\"\n"
            ),
            "{text}"
        );
        assert_eq!(read(text.as_bytes()), Ok(held));
        // Not quoted, quoted empty, and not in its one quoted form.
        let written = report().text();
        for line in ["held a pin\n", "held \"\"\n", "held \"\\x41\"\n"] {
            assert!(
                matches!(
                    read(format!("{written}{line}").as_bytes()),
                    Err(Error::Line { line: 12, .. })
                ),
                "{line:?}"
            );
        }
    }

    #[test]
    fn a_report_reads_back_as_it_was_written() {
        let written = report().text();
        assert_eq!(
            written,
            format!(
                "atomos-report\nproject office\nmachine gw\nversion 20261213t1200z\n\
                 root-hash {}\nboot good\nminimum 2026-12-13\nadmission none\nrejoin none\n\
                 published none\n\
                 pending none\n",
                "ab".repeat(32)
            )
        );
        assert_eq!(read(written.as_bytes()), Ok(report()));
        let unsettled = Report {
            boot: Boot::OnTrial,
            minimum: None,
            ..report()
        };
        let text = unsettled.text();
        assert!(
            text.ends_with(
                "boot on-trial\nminimum unread\nadmission none\nrejoin none\npublished none\n\
                 pending none\n"
            ),
            "{text}"
        );
        assert_eq!(read(text.as_bytes()), Ok(unsettled));
    }

    #[test]
    fn a_server_of_a_cluster_says_how_its_restart_and_its_return_stand() {
        // Requirement: roadmap M5.244 -- `atomos publish` reads the
        // admission's and the rejoin's standing in the report. Technique:
        // every word, written and read back; and what is no such value.
        // Oracle: the one way each is written.
        for admission in [
            Admission::None,
            Admission::Unasked,
            Admission::Admitting("member 2a holds the cluster's turn".to_owned()),
            Admission::Admitted("the cluster's turn taken".to_owned()),
            Admission::Held("not within 240 s: 1 of the 2 other voters reached".to_owned()),
        ] {
            for rejoin in [
                Rejoin::None,
                Rejoin::Unasked,
                Rejoin::Rejoining("this server's etcd takes no connection yet".to_owned()),
                Rejoin::Whole,
                Rejoin::Short("not within 240 s: 0 of the 2".to_owned()),
            ] {
                let written = Report {
                    admission: admission.clone(),
                    rejoin: rejoin.clone(),
                    ..report()
                };
                assert_eq!(read(written.text().as_bytes()), Ok(written));
            }
        }
        // What is said is one quoted value (§6b): a line's end, an escape
        // and a bidirectional override escaped, a letter beyond ASCII as it
        // is -- and read back whole, in the report too.
        let held = Admission::Held("Z\u{e4}hler\nok\u{1b}[2J\u{202e}".to_owned());
        assert_eq!(held.value(), "held \"Z\u{e4}hler\\nok\\x1b[2J\\u{202e}\"");
        assert_eq!(Admission::read(&held.value()), Some(held.clone()));
        let written = Report {
            admission: held,
            ..report()
        };
        assert!(
            written
                .text()
                .contains("\nadmission held \"Z\u{e4}hler\\nok\\x1b[2J\\u{202e}\"\n"),
            "{}",
            written.text()
        );
        assert_eq!(read(written.text().as_bytes()), Ok(written));
        for value in [
            "none ",
            "unasked yet",
            "admitting",
            "admitting ",
            "held \u{1b}",
            "whole again",
            "short",
            "rejoined",
            // Not quoted, quoted empty, not in its one quoted form (`A`
            // written `\x41`), and not UTF-8.
            "held not within 240 s",
            "held \"\"",
            "held \"\\x41\"",
            "short \"\\xff\"",
        ] {
            assert_eq!(Admission::read(value), None, "{value:?}");
            assert_eq!(Rejoin::read(value), None, "{value:?}");
        }
    }

    #[test]
    fn what_is_said_is_cut_before_it_is_quoted_at_a_character_s_boundary() {
        // Requirement: the bound of what the cluster says (LONGEST_SAID,
        // bytes of the quoted value), held at a character's boundary, the
        // value still one that reads back. Technique: boundary values --
        // one-byte, three-byte and escaped characters past the bound, and
        // a value one byte over it. Oracle: the arithmetic of the bound --
        // 1022 bytes between the quotes, a euro sign three bytes, an escape
        // `\x07` four.
        for (said, kept) in [
            ("x".repeat(2000), "x".repeat(1022)),
            ("\u{20ac}".repeat(400), "\u{20ac}".repeat(340)),
            ("\u{7}".repeat(2000), "\u{7}".repeat(255)),
        ] {
            let value = Rejoin::Short(said).value();
            let quoted = value.strip_prefix("short ").expect("its word");
            assert!(quoted.len() <= super::LONGEST_SAID, "{}", quoted.len());
            assert_eq!(Rejoin::read(&value), Some(Rejoin::Short(kept)));
        }
        assert_eq!(
            Rejoin::Short("x".repeat(2000)).value().len(),
            "short ".len() + super::LONGEST_SAID
        );
        let over = format!("short \"{}\"", "x".repeat(super::LONGEST_SAID - 1));
        assert_eq!(Rejoin::read(&over), None);
    }

    #[test]
    fn the_publication_taken_last_reads_back_as_it_was_written() {
        // The coordinator's R10-1: the report says what the machine took
        // last, which `atomos publish` signs following.
        let written = Report {
            published: Some(Published {
                statement: [0x5e; 32],
                by: "nick".to_owned(),
                version: "20261213t1200z".to_owned(),
                at: 1_765_627_500_000,
            }),
            ..report()
        };
        let text = written.text();
        assert!(
            text.ends_with(&format!(
                "\nrejoin none\npublished {} nick 20261213t1200z 1765627500000\npending none\n",
                "5e".repeat(32)
            )),
            "{text}"
        );
        assert_eq!(read(text.as_bytes()), Ok(written));
    }

    #[test]
    fn a_version_written_and_not_yet_run_is_said_with_its_deadline_or_none() {
        // Requirement: M9.63 reading 5 -- the pending version and its
        // deadline in the machine's report. Technique: equivalence
        // partitioning over the class -- a deadline, none -- read back;
        // oracle: the line's one way of being written.
        let critical = Report {
            pending: Some(pending()),
            ..report()
        };
        let text = critical.text();
        assert!(
            text.ends_with("pending 20261220t1200z deadline 20261227t1200z waited\n"),
            "{text}"
        );
        assert_eq!(read(text.as_bytes()), Ok(critical));
        let unhurried = Report {
            pending: Some(Pending {
                deadline: None,
                ..pending()
            }),
            ..report()
        };
        let text = unhurried.text();
        assert!(
            text.ends_with("pending 20261220t1200z deadline none waited\n"),
            "{text}"
        );
        assert_eq!(read(text.as_bytes()), Ok(unhurried));
    }

    #[test]
    fn a_version_nothing_waits_to_restart_into_is_said_with_the_wait_s_last_words() {
        // Requirement: the coordinator's choice A of 2027-01-01 -- a
        // version written whose restart nothing waits for is its own state
        // of the report, with the wait's last words. Technique: equivalence
        // partitioning over the three states -- nothing pending, pending
        // and waited for, pending and not -- each written and read back;
        // oracle: the line's one way of being written.
        let words = "atomos-update-restart.service: Main process exited, code=exited, \
                     status=231/APPARMOR\natomos-update-restart.service: Failed with result \
                     'exit-code'.";
        let unwaited = Report {
            pending: Some(Pending {
                waited: Waited::Not(words.to_owned()),
                ..pending()
            }),
            ..report()
        };
        let text = unwaited.text();
        assert!(
            text.ends_with(
                "pending 20261220t1200z deadline 20261227t1200z unwaited \"atomos-update-restart.\
                 service: Main process exited, code=exited, status=231/APPARMOR\\natomos-update-\
                 restart.service: Failed with result 'exit-code'.\"\n"
            ),
            "{text}"
        );
        assert_eq!(read(text.as_bytes()), Ok(unwaited.clone()));
        assert_eq!(
            unwaited.pending.as_ref().and_then(Pending::unwaited),
            Some(words)
        );
        let waited = Report {
            pending: Some(pending()),
            ..report()
        };
        assert_eq!(waited.pending.as_ref().and_then(Pending::unwaited), None);
        assert_eq!(read(waited.text().as_bytes()), Ok(waited));
        assert_eq!(read(report().text().as_bytes()), Ok(report()));
    }

    #[test]
    fn a_pending_version_is_read_only_in_its_one_way_of_being_written() {
        // Technique: equivalence partitioning over the ways a value of the
        // line is not the one spelling; oracle: the line's grammar.
        let written = Report {
            pending: Some(pending()),
            ..report()
        }
        .text();
        let refused = |from: &str, to: &str| {
            let changed = written.replacen(from, to, 1);
            assert_ne!(changed, written, "{from:?} is in the report");
            read(changed.as_bytes()).expect_err("refused")
        };
        for (from, to) in [
            ("pending 20261220t1200z", "pending yesterday"),
            ("deadline 20261227t1200z", "deadline 2026-12-27"),
            ("20261227t1200z", "20261227t1200z ordinary"),
            ("20261227t1200z", "None"),
            ("20261227t1200z", "20261227t1200z restarts session"),
            (" deadline", " deadlines"),
            (" waited", ""),
            (" waited", " waiting"),
            (" waited", " unwaited"),
            (" waited", " unwaited \"\""),
            (" waited", " unwaited refused"),
            (" waited", " waited \"by whom\""),
        ] {
            assert_eq!(
                refused(from, to),
                Error::Line {
                    line: 11,
                    expected: "the version written and not yet run, `pending none` or `pending \
                               <version> deadline <moment>|none waited|unwaited <what the wait \
                               said last>`"
                },
                "{to}"
            );
        }
    }

    #[test]
    fn the_next_hop_waits_for_its_version_marked_good() {
        assert!(report().settled_on("20261213t1200z"));
        assert!(!report().settled_on("20261214t1200z"));
        let on_trial = Report {
            boot: Boot::OnTrial,
            ..report()
        };
        assert!(!on_trial.settled_on("20261213t1200z"));
    }

    #[test]
    fn every_line_is_read_only_in_its_one_way_of_being_written() {
        let written = report().text();
        let refused = |from: &str, to: &str| {
            let changed = written.replacen(from, to, 1);
            assert_ne!(changed, written, "{from:?} is in the report");
            match read(changed.as_bytes()) {
                Err(Error::Line { line, .. }) => line,
                Err(Error::Name) => 1,
                other => panic!("{from:?} to {to:?}: {other:?}"),
            }
        };
        assert_eq!(refused("atomos-report\n", "atomos-reports\n"), 1);
        assert_eq!(refused("project office", "project Office"), 2);
        assert_eq!(refused("machine gw", "machine g w"), 3);
        assert_eq!(refused("machine gw", "machines gw"), 3);
        assert_eq!(refused("version 20261213t1200z", "version yesterday"), 4);
        assert_eq!(refused("root-hash abab", "root-hash ABAB"), 5);
        assert_eq!(refused("boot good", "boot fine"), 6);
        assert_eq!(refused("minimum 2026-12-13", "minimum 2026-12-32"), 7);
        assert_eq!(refused("minimum 2026-12-13", "minimum 2026-12-3"), 7);
        assert_eq!(refused("2026-12-13\n", "2026-12-13"), 7);
        assert_eq!(refused("admission none", "admission no"), 8);
        assert_eq!(refused("rejoin none", "rejoin whole again"), 9);
        assert_eq!(refused("published none", "published None"), 10);
        assert_eq!(refused("published none", "published"), 10);
        assert_eq!(refused("published none", "publishing none"), 10);
        assert_eq!(
            refused(
                "published none",
                &format!("published {} nick", "ab".repeat(32))
            ),
            10
        );
        assert_eq!(refused("pending none", "pending nothing"), 11);
        assert_eq!(refused("pending none\n", "pending none"), 11);
        let said = read(format!("{written}more\n").as_bytes()).expect_err("longer");
        assert!(matches!(said, Error::Line { line: 12, .. }), "{said:?}");
        assert_eq!(
            said.to_string(),
            "line 12 of the machine's report is not a state that holds the machine back, \
             `held <what>`, or the report's end"
        );
        // A held line whose end is not a line's.
        assert!(matches!(
            read(format!("{written}held a pin").as_bytes()),
            Err(Error::Line { line: 12, .. })
        ));
        assert_eq!(read(&[0xff]), Err(Error::Text));
        assert_eq!(
            read(b"").expect_err("empty").to_string(),
            "line 1 of the machine's report is not \"atomos-report\""
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_read_as_a_report_or_are_refused(bytes: Vec<u8>) {
            // §7: a reader of what the network hands it panics on nothing.
            let _ = read(&bytes);
        }

        #[test]
        fn what_reads_is_what_was_written(
            machine in "[a-z][a-z0-9-]{0,20}[a-z0-9]",
            version in "[0-9]{8}t[0-9]{4}z",
            on_trial: bool,
        ) {
            let report = Report {
                machine,
                version,
                boot: if on_trial { Boot::OnTrial } else { Boot::Good },
                ..report()
            };
            proptest::prop_assert_eq!(read(report.text().as_bytes()), Ok(report));
        }

        #[test]
        fn a_report_begins_with_its_name_alone_and_no_other_first_line_reads(
            first in proptest::prop_oneof![proptest::strategy::Just("atomos-report".to_owned()), "[ -~]{0,20}"],
        ) {
            // Q-535: the report's first line names it, with no number of a
            // form, and the reader takes that line alone.
            let text = report().text();
            let (head, rest) = text.split_once('\n').expect("a first line");
            proptest::prop_assert_eq!(head, "atomos-report");
            let read = read(format!("{first}\n{rest}").as_bytes());
            if first == FIRST_LINE {
                proptest::prop_assert_eq!(read, Ok(report()));
            } else {
                proptest::prop_assert_eq!(
                    read,
                    Err(Error::Name)
                );
            }
        }
    }
}
