// SPDX-License-Identifier: Apache-2.0

//! The time service's status record (decision 0207): what the service
//! knows, in a file of its own, [`FILE`] -- whether the clock is
//! synchronised, how far off it is thought and how surely, and each
//! source's part in it. Written whole after every poll by
//! `atomos-time synchronise` -- into a file beside it, then renamed over it,
//! so that a reader never sees half of one -- and read by `atomos-time
//! status`, which the claims and `atomos-node` ask, and by `atomos-time
//! serve`, which answers the network's clients with what it says of the
//! clock (RFC 5905 section 7.3: the stratum, the reference, the root delay
//! and dispersion, when it was last updated, the leap second ahead). No
//! listener: nothing answers on a socket for it (the observation socket of
//! ntpd-rs, mode 0666, was audit finding NTP-041).
//!
//! ```text
//! # atomos-time status (decision 0207)
//! synchronised yes
//! offset -123456
//! uncertainty 456789
//! quorum 2
//! stratum 2
//! reference c0000201
//! root-delay 12000000
//! root-dispersion 3000000
//! updated 1766400000123456789
//! leap none
//! trusted 1766400000123456789 42000000000
//! jumped no
//! source ptbtime1.ptb.de ptb.de agreeing 12000 300000
//! source sth1.nts.netnod.se netnod.se unreached - - no answer to the key exchange
//! source 192.0.2.1 - agreeing 15000 310000
//! source hypervisor kvm agreeing 1000 2000
//! ```
//!
//! Times are whole nanoseconds; `-` is none known -- of a source's
//! operator, a server of no known operator (decision 0207). `stratum` is
//! sixteen while the clock is not synchronised; `reference` RFC 5905's
//! identifier of the source followed, eight hexadecimal digits; `updated`
//! the moment the record of a synchronised clock was written, nanoseconds
//! since 1970, at which `root-dispersion` held. `trusted` is this boot's
//! last trusted moment, the wall clock (nanoseconds since 1970) and
//! `CLOCK_BOOTTIME` (nanoseconds since the boot) read together as the
//! record of a clock that kept time was written, `-` before the first;
//! `jumped` whether, since then, the wall clock ran ahead of the time since
//! the boot by more than the time service's own steering moves it -- kept
//! for the whole boot, since the record lies in the runtime directory, which
//! the next boot begins without. A line ends at its line feed alone and
//! holds no control character; a reason, the rest of its line, is said
//! last.
//!
//! ## Why it is a crate of its own
//!
//! The record is a format two programs write -- the time service's
//! synchroniser, and atomos-testd's keeper of the world's clock, whose
//! record the world's time servers, `atomos-time serve` itself, answer from
//! (decision 0132) -- and a program's library is no other program's
//! dependency (CONTRIBUTING.md §5d rule 4). So its one definition is a leaf
//! that depends on nothing of this project but the kernel's calls, as the
//! network plan's is: who reads or writes the record inherits nothing
//! through it. So is the wait for the clock the time service says of beside
//! it ([`waiting`]), which the time service's `wait` and the updater's
//! check of the minimum version both wait by.
//!
//! - [`waiting`]: whether the kernel says the clock is synchronised, and
//!   the one wait for it.

#![forbid(unsafe_code)]

pub mod waiting;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// Where the record is.
pub const FILE: &str = "/run/atomos-time/status";

/// How old a record may be and still say the clock: twice the longest
/// `atomos-time synchronise` waits between two records (its `LAST_RETRY`,
/// 1024 s), so that a live synchroniser is never taken for a dead one,
/// while one that died is found within 35 minutes. The one bound of every
/// reader of the record -- `atomos-time serve`, which answers the
/// network's clients with the alarm past it, and the status agent, which
/// says the clock unknown past it -- so that two readers of one record
/// never disagree.
pub const STALE_AFTER: Duration = Duration::from_secs(2048);

/// What the time service knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Whether the clock was set from sources that met the quorum, and has
    /// been kept since.
    pub synchronised: bool,
    /// How far the clock is thought off, in nanoseconds: positive where it
    /// is behind.
    pub offset: Option<i64>,
    /// How surely, one standard deviation, in nanoseconds.
    pub uncertainty: Option<i64>,
    /// How many known operators must agree (decision 0207).
    pub quorum: usize,
    /// The stratum a server of this clock answers with (RFC 5905 section
    /// 7.3): one more than the source followed's, sixteen while the clock
    /// is not synchronised.
    pub stratum: u8,
    /// RFC 5905's reference identifier of the source followed.
    pub reference: u32,
    /// The round trip to the primary reference, in nanoseconds, where
    /// synchronised.
    pub root_delay: Option<i64>,
    /// The uncertainty against it at `updated`, in nanoseconds, where
    /// synchronised.
    pub root_dispersion: Option<i64>,
    /// When the record was written, in nanoseconds since 1970, where
    /// synchronised: the moment `root_dispersion` held at.
    pub updated: Option<i64>,
    /// The leap second the sources agree is ahead.
    pub leap: LeapSecond,
    /// This boot's last trusted moment: the clocks as they were read when
    /// the record of a clock that kept time was last written, before its
    /// clock jumped -- none before the first.
    pub trusted: Option<BootMoment>,
    /// Whether the wall clock jumped ahead in this boot, after it was
    /// trusted: ran ahead of the time since the boot by more than the time
    /// service's own steering moves it. Never taken back within the boot.
    pub jumped: bool,
    /// Each source, in the order the configuration names them.
    pub sources: Vec<Source>,
}

impl Default for Status {
    /// A clock nothing is known of: unsynchronised, of stratum sixteen.
    fn default() -> Self {
        Self {
            synchronised: false,
            offset: None,
            uncertainty: None,
            quorum: 0,
            stratum: 16,
            reference: 0,
            root_delay: None,
            root_dispersion: None,
            updated: None,
            leap: LeapSecond::None,
            trusted: None,
            jumped: false,
            sources: Vec::new(),
        }
    }
}

/// The wall clock and the boot's clock, read one right after the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootMoment {
    /// `CLOCK_REALTIME`, in nanoseconds since 1970.
    pub realtime: i64,
    /// `CLOCK_BOOTTIME`, in nanoseconds since the boot, the time suspended
    /// counted: what the wall clock moves by while nothing sets it, but
    /// for its steering.
    pub boottime: i64,
}

/// The leap second announced for the end of the day (RFC 5905 section
/// 7.3's leap indicator, of a clock that keeps time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeapSecond {
    /// None.
    None,
    /// A second inserted: the last minute has 61.
    Insert,
    /// A second deleted: the last minute has 59.
    Delete,
}

impl LeapSecond {
    /// The word the record writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Insert => "insert",
            Self::Delete => "delete",
        }
    }
}

impl std::str::FromStr for LeapSecond {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        Ok(match word {
            "none" => Self::None,
            "insert" => Self::Insert,
            "delete" => Self::Delete,
            _ => return Err(Malformed::Word(word.to_owned())),
        })
    }
}

/// A source's part in the clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// A server's name, or `hypervisor`.
    pub name: String,
    /// Its operator (decision 0207), or the hypervisor's kind; none where
    /// it is not known, `-` in the record.
    pub operator: Option<String>,
    /// Where it stands.
    pub state: State,
    /// Its offset, in nanoseconds, where measured.
    pub offset: Option<i64>,
    /// Its uncertainty, in nanoseconds, where measured.
    pub uncertainty: Option<i64>,
    /// Why it stands where it does, where something went wrong: the
    /// refusal of its key exchange, a packet it sent that was not proven.
    pub reason: Option<String>,
}

/// Where a source stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Among those that agree, and so keeping the clock.
    Agreeing,
    /// Answering, but outside the interval the majority agrees on.
    Outvoted,
    /// Answering, but not synchronised itself.
    Unsynchronised,
    /// Not answering, or not with anything proven.
    Unreached,
}

impl State {
    /// The word the record writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Agreeing => "agreeing",
            Self::Outvoted => "outvoted",
            Self::Unsynchronised => "unsynchronised",
            Self::Unreached => "unreached",
        }
    }
}

impl std::str::FromStr for State {
    type Err = Malformed;

    fn from_str(word: &str) -> Result<Self, Malformed> {
        Ok(match word {
            "agreeing" => Self::Agreeing,
            "outvoted" => Self::Outvoted,
            "unsynchronised" => Self::Unsynchronised,
            "unreached" => Self::Unreached,
            _ => return Err(Malformed::Word(word.to_owned())),
        })
    }
}

atomos_error::error! {
    /// Why a record is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A line that holds a control character.
        #[error("line {0}: a control character, which no record has")]
        Control(usize),
        /// A line that is none of the record's.
        #[error("line {0}: no line of the record's")]
        Unknown(usize),
        /// A line said twice that is said once.
        #[error("line {0}: said twice")]
        Twice(usize),
        /// A value that is not what its place takes.
        #[error("{0:?} is not what its place in the record takes")]
        Word(String),
        /// A line the record must have, missing.
        #[error("{0} is not said")]
        Missing(&'static str),
    }
}

impl Status {
    /// The record as the service writes it, which [`Status::read`] reads
    /// back as this value. A reason's control characters are written as
    /// spaces.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = String::from("# atomos-time status (decision 0207)\n");
        let _ = writeln!(
            out,
            "synchronised {}",
            if self.synchronised { "yes" } else { "no" }
        );
        let _ = writeln!(out, "offset {}", known(self.offset));
        let _ = writeln!(out, "uncertainty {}", known(self.uncertainty));
        let _ = writeln!(out, "quorum {}", self.quorum);
        let _ = writeln!(out, "stratum {}", self.stratum);
        let _ = writeln!(out, "reference {:08x}", self.reference);
        let _ = writeln!(out, "root-delay {}", known(self.root_delay));
        let _ = writeln!(out, "root-dispersion {}", known(self.root_dispersion));
        let _ = writeln!(out, "updated {}", known(self.updated));
        let _ = writeln!(out, "leap {}", self.leap.word());
        match self.trusted {
            Some(reading) => {
                let _ = writeln!(out, "trusted {} {}", reading.realtime, reading.boottime);
            }
            None => out.push_str("trusted -\n"),
        }
        let _ = writeln!(out, "jumped {}", if self.jumped { "yes" } else { "no" });
        for source in &self.sources {
            let _ = write!(
                out,
                "source {} {} {} {} {}",
                source.name,
                source.operator.as_deref().unwrap_or("-"),
                source.state.word(),
                known(source.offset),
                known(source.uncertainty)
            );
            if let Some(reason) = &source.reason {
                let reason: String = reason
                    .chars()
                    .map(|character| {
                        if character.is_control() {
                            ' '
                        } else {
                            character
                        }
                    })
                    .collect();
                let _ = write!(out, " {reason}");
            }
            out.push('\n');
        }
        out
    }

    /// The record `text` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`], at the first line that is not one of the record's,
    /// or naming a line it must have and does not.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut status = Self::default();
        let mut said = [false; KEYS.len()];
        for (index, line) in text.split_terminator('\n').enumerate() {
            let number = index + 1;
            if line.chars().any(char::is_control) {
                return Err(Malformed::Control(number));
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once(' ').ok_or(Malformed::Unknown(number))?;
            let once = |said: &mut [bool; KEYS.len()], place: usize| {
                if said[place] {
                    Err(Malformed::Twice(number))
                } else {
                    said[place] = true;
                    Ok(())
                }
            };
            match key {
                "synchronised" => {
                    once(&mut said, 0)?;
                    status.synchronised = yes(value)?;
                }
                "offset" => {
                    once(&mut said, 1)?;
                    status.offset = nanoseconds(value)?;
                }
                "uncertainty" => {
                    once(&mut said, 2)?;
                    status.uncertainty = nanoseconds(value)?;
                }
                "quorum" => {
                    once(&mut said, 3)?;
                    status.quorum = value
                        .parse()
                        .map_err(|_| Malformed::Word(value.to_owned()))?;
                }
                "stratum" => {
                    once(&mut said, 4)?;
                    status.stratum = value
                        .parse()
                        .map_err(|_| Malformed::Word(value.to_owned()))?;
                }
                "reference" => {
                    once(&mut said, 5)?;
                    status.reference = Some(value)
                        .filter(|value| {
                            value.len() == 8 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
                        })
                        .and_then(|value| u32::from_str_radix(value, 16).ok())
                        .ok_or_else(|| Malformed::Word(value.to_owned()))?;
                }
                "root-delay" => {
                    once(&mut said, 6)?;
                    status.root_delay = nanoseconds(value)?;
                }
                "root-dispersion" => {
                    once(&mut said, 7)?;
                    status.root_dispersion = nanoseconds(value)?;
                }
                "updated" => {
                    once(&mut said, 8)?;
                    status.updated = nanoseconds(value)?;
                }
                "leap" => {
                    once(&mut said, 9)?;
                    status.leap = value.parse()?;
                }
                "trusted" => {
                    once(&mut said, 10)?;
                    status.trusted = reading(value)?;
                }
                "jumped" => {
                    once(&mut said, 11)?;
                    status.jumped = yes(value)?;
                }
                "source" => status.sources.push(source(value, number)?),
                _ => return Err(Malformed::Unknown(number)),
            }
        }
        for (place, key) in KEYS.into_iter().enumerate() {
            if !said[place] {
                return Err(Malformed::Missing(key));
            }
        }
        Ok(status)
    }
}

/// The lines the record says once each, in the order it writes them.
const KEYS: [&str; 12] = [
    "synchronised",
    "offset",
    "uncertainty",
    "quorum",
    "stratum",
    "reference",
    "root-delay",
    "root-dispersion",
    "updated",
    "leap",
    "trusted",
    "jumped",
];

/// `status` written to `path` as a reader is never to see half of it -- its
/// content replaced whole, the one way
/// ([`atomos_syscall_process::replacement::replace`]) -- and everyone's to
/// read (0644) whatever the writer's `UMask=`: `atomos-time status` is asked
/// by the claims and by `atomos-node`, and `atomos-time serve` reads it,
/// each under an account of its own, and it holds nothing secret. The time
/// service's synchroniser writes it so, and so does the test world's keeper
/// of the true clock for its servers.
///
/// # Errors
///
/// What the system said of the replacement.
pub fn write(path: &Path, status: &Status) -> Result<(), std::io::Error> {
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(status.written().as_bytes()),
    )
}

/// A time as the record writes it: its nanoseconds, or `-`.
fn known(value: Option<i64>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

/// A time as the record writes it, read.
fn nanoseconds(word: &str) -> Result<Option<i64>, Malformed> {
    if word == "-" {
        return Ok(None);
    }
    word.parse()
        .map(Some)
        .map_err(|_| Malformed::Word(word.to_owned()))
}

/// `yes` or `no`, read.
fn yes(word: &str) -> Result<bool, Malformed> {
    match word {
        "yes" => Ok(true),
        "no" => Ok(false),
        other => Err(Malformed::Word(other.to_owned())),
    }
}

/// The last trusted moment as the record writes it, after its key: the
/// wall clock's nanoseconds and the boot's, or `-`.
fn reading(value: &str) -> Result<Option<BootMoment>, Malformed> {
    if value == "-" {
        return Ok(None);
    }
    let refused = || Malformed::Word(value.to_owned());
    let (realtime, boottime) = value.split_once(' ').ok_or_else(refused)?;
    Ok(Some(BootMoment {
        realtime: realtime.parse().map_err(|_| refused())?,
        boottime: boottime.parse().map_err(|_| refused())?,
    }))
}

/// A source's line, after its key.
fn source(value: &str, number: usize) -> Result<Source, Malformed> {
    let mut words = value.splitn(6, ' ');
    let mut next = || words.next().ok_or(Malformed::Unknown(number));
    let name = next()?.to_owned();
    let operator = Some(next()?).filter(|word| *word != "-").map(str::to_owned);
    let state = next()?.parse()?;
    let offset = nanoseconds(next()?)?;
    let uncertainty = nanoseconds(next()?)?;
    let reason = words.next().map(str::to_owned);
    if name.is_empty() || operator.as_deref() == Some("") {
        return Err(Malformed::Unknown(number));
    }
    Ok(Source {
        name,
        operator,
        state,
        offset,
        uncertainty,
        reason,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{BootMoment, LeapSecond, Malformed, Source, State, Status, write};

    fn status() -> Status {
        Status {
            synchronised: true,
            offset: Some(-123_456),
            uncertainty: Some(456_789),
            quorum: 2,
            stratum: 2,
            reference: 0xc000_0201,
            root_delay: Some(12_000_000),
            root_dispersion: Some(3_000_000),
            updated: Some(1_766_400_000_123_456_789),
            leap: LeapSecond::Insert,
            trusted: Some(BootMoment {
                realtime: 1_766_399_000_000_000_007,
                boottime: 42_000_000_000,
            }),
            jumped: true,
            sources: vec![
                Source {
                    name: "ptbtime1.ptb.de".to_owned(),
                    operator: Some("ptb.de".to_owned()),
                    state: State::Agreeing,
                    offset: Some(12_000),
                    uncertainty: Some(300_000),
                    reason: None,
                },
                Source {
                    name: "sth1.nts.netnod.se".to_owned(),
                    operator: Some("netnod.se".to_owned()),
                    state: State::Unreached,
                    offset: None,
                    uncertainty: None,
                    reason: Some("no answer to the key exchange".to_owned()),
                },
                Source {
                    name: "192.0.2.1".to_owned(),
                    operator: None,
                    state: State::Agreeing,
                    offset: Some(15_000),
                    uncertainty: Some(310_000),
                    reason: None,
                },
                Source {
                    name: "hypervisor".to_owned(),
                    operator: Some("kvm".to_owned()),
                    state: State::Outvoted,
                    offset: Some(-1),
                    uncertainty: Some(2),
                    reason: None,
                },
                Source {
                    name: "gw.example".to_owned(),
                    operator: Some("gw.example".to_owned()),
                    state: State::Unsynchronised,
                    offset: None,
                    uncertainty: None,
                    reason: None,
                },
            ],
        }
    }

    #[test]
    fn a_written_record_reads_back_as_itself() {
        let status = status();
        let written = status.written();
        assert_eq!(Status::read(&written), Ok(status));
        let empty = Status::default();
        assert_eq!(Status::read(&empty.written()), Ok(empty));
        // The server's lines, as the module's example writes them.
        assert!(
            written.contains(
                "stratum 2\nreference c0000201\nroot-delay 12000000\nroot-dispersion 3000000\n\
                 updated 1766400000123456789\nleap insert\n\
                 trusted 1766399000000000007 42000000000\njumped yes\n"
            ),
            "{written}"
        );
        // Nothing trusted yet in this boot, and no jump: what a record of a
        // clock never kept writes.
        assert!(
            Status::default()
                .written()
                .ends_with("leap none\ntrusted -\njumped no\n"),
            "{}",
            Status::default().written()
        );
        for leap in [LeapSecond::None, LeapSecond::Insert, LeapSecond::Delete] {
            assert_eq!(leap.word().parse(), Ok(leap));
        }
        assert_eq!(Status::default().stratum, 16);
    }

    #[test]
    fn a_record_is_written_whole_beside_itself_and_renamed_for_everyone_to_read() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("status");
        write(&path, &status()).expect("written");
        let text = std::fs::read_to_string(&path).expect("read");
        assert_eq!(Status::read(&text), Ok(status()));
        let mode = std::fs::metadata(&path)
            .expect("its mode")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
        assert!(!directory.path().join("status.new").exists());
        // A place that cannot be written is said.
        let error =
            write(&directory.path().join("absent/status"), &status()).expect_err("no directory");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn a_reason_s_control_characters_are_written_as_spaces() {
        let mut status = status();
        status.sources[1].reason = Some("line\none\ttwo".to_owned());
        let read = Status::read(&status.written()).expect("reads");
        assert_eq!(read.sources[1].reason.as_deref(), Some("line one two"));
    }

    #[test]
    fn what_is_no_record_is_refused_where_it_is_wrong() {
        let whole = "synchronised no\noffset -\nuncertainty -\nquorum 1\nstratum 16\n\
                     reference 00000000\nroot-delay -\nroot-dispersion -\nupdated -\nleap none\n\
                     trusted -\njumped no\n";
        for (text, refusal) in [
            ("synchronised no\r\n", Malformed::Control(1)),
            ("synchronised\n", Malformed::Unknown(1)),
            ("port 123\n", Malformed::Unknown(1)),
            ("synchronised maybe\n", Malformed::Word("maybe".to_owned())),
            ("offset 1.5\n", Malformed::Word("1.5".to_owned())),
            ("quorum two\n", Malformed::Word("two".to_owned())),
            ("quorum 1\nquorum 1\n", Malformed::Twice(2)),
            ("synchronised no\nsynchronised no\n", Malformed::Twice(2)),
            ("offset 1\noffset 1\n", Malformed::Twice(2)),
            ("uncertainty 1\nuncertainty 1\n", Malformed::Twice(2)),
            ("stratum 1\nstratum 1\n", Malformed::Twice(2)),
            (
                "reference 00000000\nreference 00000000\n",
                Malformed::Twice(2),
            ),
            ("root-delay 1\nroot-delay 1\n", Malformed::Twice(2)),
            (
                "root-dispersion 1\nroot-dispersion 1\n",
                Malformed::Twice(2),
            ),
            ("updated 1\nupdated 1\n", Malformed::Twice(2)),
            ("leap none\nleap none\n", Malformed::Twice(2)),
            ("stratum 256\n", Malformed::Word("256".to_owned())),
            ("reference c00002\n", Malformed::Word("c00002".to_owned())),
            (
                "reference +c000020\n",
                Malformed::Word("+c000020".to_owned()),
            ),
            (
                "reference c000020g\n",
                Malformed::Word("c000020g".to_owned()),
            ),
            ("root-delay x\n", Malformed::Word("x".to_owned())),
            ("leap maybe\n", Malformed::Word("maybe".to_owned())),
            ("trusted -\ntrusted -\n", Malformed::Twice(2)),
            ("jumped no\njumped no\n", Malformed::Twice(2)),
            ("trusted 12\n", Malformed::Word("12".to_owned())),
            ("trusted - -\n", Malformed::Word("- -".to_owned())),
            ("trusted x 12\n", Malformed::Word("x 12".to_owned())),
            ("trusted 12 x\n", Malformed::Word("12 x".to_owned())),
            ("trusted 1 2 3\n", Malformed::Word("1 2 3".to_owned())),
            ("jumped maybe\n", Malformed::Word("maybe".to_owned())),
            ("source a b agreeing 1\n", Malformed::Unknown(1)),
            ("source a b lost 1 2\n", Malformed::Word("lost".to_owned())),
            ("source  b agreeing 1 2\n", Malformed::Unknown(1)),
            (
                "offset -\nuncertainty -\nquorum 1\n",
                Malformed::Missing("synchronised"),
            ),
            (
                "synchronised no\nuncertainty -\nquorum 1\n",
                Malformed::Missing("offset"),
            ),
            (
                "synchronised no\noffset -\nquorum 1\n",
                Malformed::Missing("uncertainty"),
            ),
            (
                "synchronised no\noffset -\nuncertainty -\n",
                Malformed::Missing("quorum"),
            ),
        ] {
            assert_eq!(Status::read(text), Err(refusal), "{text:?}");
        }
        assert!(Status::read(whole).is_ok());
        // Each line the record says once, missing, is said by its name.
        for (index, line) in whole.lines().enumerate() {
            let without: String = whole
                .lines()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .flat_map(|(_, kept)| [kept, "\n"])
                .collect();
            let key = line.split_once(' ').expect("a key").0;
            assert_eq!(
                Status::read(&without),
                Err(Malformed::Missing(super::KEYS[index])),
                "{key}"
            );
        }
        assert!(Malformed::Missing("quorum").to_string().contains("quorum"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_and_a_read_one_writes_back(text in "\\PC{0,200}") {
            if let Ok(status) = Status::read(&text) {
                prop_assert_eq!(Status::read(&status.written()), Ok(status));
            }
        }
    }
}
