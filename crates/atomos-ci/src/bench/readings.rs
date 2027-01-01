// SPDX-License-Identifier: Apache-2.0

//! What the machine under test said coming up took it, read from its
//! daemon's own line: the readings its daemon says just before its first
//! summary (docs/boot/testd.md "What coming up took", roadmap M0.44), which
//! the bench's image scenarios compare.
//!
//! ```text
//! TESTD measured started 9104882051 4180000000
//! TESTD measured ready 14203117530 9870000000
//! TESTD measured units 2
//! TESTD measured memory atomos-network.service 6815744
//! TESTD measured memory user@1000.service 214958080
//! ```
//!
//! A reading is a line that begins with [`MARK`], whole as the daemon said
//! it: its transcript has one writer, the daemon, and carries each line in
//! a record of its own ([`atomos_test_world::transcript`]), so no other
//! writer's words stand in one (roadmap M0.648). Any text after a value, a
//! value that is no whole number, a reading twice, fewer or more `memory`
//! lines than `units` says, a moment whose processor time is none, or
//! readiness whose clock comes before the start's, and that reading is
//! refused: a measurement partly there, or one no machine could have
//! taken, is none.
//!
//! The start is the one reading a gate judges: where it is refused, so are
//! the readings, and the run is the bench's to fail. Readiness and the
//! memory are said alone, and each is refused on its own -- a line whose
//! reading cannot be told spoils both -- so that one `memory` line of forty
//! that does not read costs the memory, not the run. Readiness's
//! processor time is not held to the start's: the machine's busy time is
//! counted in ticks and the daemon's own exactly, so that where the daemon
//! did nearly all the work between the two, their difference may fall
//! below nothing by a tick.

/// What begins every line of the readings.
pub const MARK: &str = "TESTD measured ";

/// One moment of coming up, in nanoseconds since the kernel's start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// The kernel's monotonic clock: a wall clock's, said and never judged.
    pub clock: u64,
    /// The processor time the machine had spent, its daemon's own taken
    /// out.
    pub processor: u64,
}

/// What coming up took the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readings {
    /// As its daemon started, before any claim was read: the boot to
    /// `multi-user.target`.
    pub started: Moment,
    /// As every claim had been answered, or why it was refused.
    pub ready: Result<Moment, Unread>,
    /// Each unit's proportional set size, in bytes, by its name, or why it
    /// was refused.
    pub memory: Result<Vec<(String, u64)>, Unread>,
}

impl Readings {
    /// Every unit's proportional set size together, in bytes, where the
    /// memory was read.
    #[must_use]
    pub fn memory_total(&self) -> Option<u64> {
        self.memory.as_ref().ok().map(|memory| {
            memory
                .iter()
                .fold(0_u64, |total, (_, bytes)| total.saturating_add(*bytes))
        })
    }

    /// Why each reading said alone was refused, readiness first.
    pub fn unread(&self) -> impl Iterator<Item = &Unread> {
        [self.ready.as_ref().err(), self.memory.as_ref().err()]
            .into_iter()
            .flatten()
    }
}

atomos_error::error! {
    /// Why a daemon's readings were not taken.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// The machine said why it measured nothing.
        #[error("the machine measured nothing: {0}")]
        Nothing(String),
        /// A reading it did not say.
        #[error("the machine said no `{0}` reading")]
        Missing(&'static str),
        /// A reading it said twice.
        #[error("the machine said its `{0}` reading twice")]
        Twice(&'static str),
        /// Fewer or more units than it counted.
        #[error("the machine counted {counted} unit(s) and said {said}")]
        Uncounted {
            /// What `units` said.
            counted: u64,
            /// How many `memory` lines it said.
            said: usize,
        },
        /// A moment at which the machine had spent no processor time.
        #[error("the machine said it had spent no processor time at `{0}`")]
        Nought(&'static str),
        /// Readiness said to come before the start by the clock.
        #[error("the machine said it was ready before its daemon started")]
        Disordered,
        /// A line of the readings that does not read.
        #[error("a line of the readings does not read: {0:?}")]
        Malformed(String),
    }
}

/// `text` as a whole number, where it is digits alone.
fn whole(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

/// A moment, `<clock> <processor>`.
fn moment(text: &str) -> Option<Moment> {
    let (clock, processor) = text.split_once(' ')?;
    Some(Moment {
        clock: whole(clock)?,
        processor: whole(processor)?,
    })
}

/// A unit's name as systemd writes one: no space and no control character.
fn unit(text: &str) -> Option<&str> {
    let named = !text.is_empty()
        && text
            .chars()
            .all(|character| !character.is_control() && character != ' ');
    named.then_some(text)
}

/// One reading, or the reason the machine gave for none.
enum Line<'a> {
    /// `started <clock> <processor>`.
    Started(Moment),
    /// `ready <clock> <processor>`.
    Ready(Moment),
    /// `units <count>`.
    Units(u64),
    /// `memory <unit> <bytes>`.
    Memory(&'a str, u64),
    /// `nothing<TAB><why>`.
    Nothing(&'a str),
}

/// The reading `rest` says, the line after its [`MARK`].
fn line(rest: &str) -> Option<Line<'_>> {
    if let Some(why) = rest.strip_prefix("nothing\t") {
        return Some(Line::Nothing(why));
    }
    let (word, rest) = rest.split_once(' ')?;
    match word {
        "started" => Some(Line::Started(moment(rest)?)),
        "ready" => Some(Line::Ready(moment(rest)?)),
        "units" => Some(Line::Units(whole(rest)?)),
        "memory" => {
            let (name, bytes) = rest.split_once(' ')?;
            Some(Line::Memory(unit(name)?, whole(bytes)?))
        }
        _ => None,
    }
}

/// Which reading a line of the readings is part of, by its first word.
#[derive(Clone, Copy)]
enum Part {
    /// `started`.
    Started,
    /// `ready`.
    Ready,
    /// `units` and `memory`.
    Memory,
}

/// The reading the line after a [`MARK`], `rest`, is part of, where its
/// first word says one.
fn part(rest: &str) -> Option<Part> {
    match rest.split(' ').next() {
        Some("started") => Some(Part::Started),
        Some("ready") => Some(Part::Ready),
        Some("units" | "memory") => Some(Part::Memory),
        _ => None,
    }
}

/// `slot` filled with `value`, where it held nothing yet.
fn once<T>(slot: &mut Option<T>, value: T, word: &'static str) -> Result<(), Unread> {
    if slot.is_some() {
        return Err(Unread::Twice(word));
    }
    *slot = Some(value);
    Ok(())
}

/// `spoilt` holding `why`, where it held no earlier reason.
fn spoil(spoilt: &mut Option<Unread>, why: Unread) {
    spoilt.get_or_insert(why);
}

/// The moment `slot` holds, where the machine had spent processor time by
/// then.
fn spent(slot: Option<Moment>, word: &'static str) -> Result<Moment, Unread> {
    let moment = slot.ok_or(Unread::Missing(word))?;
    if moment.processor == 0 {
        return Err(Unread::Nought(word));
    }
    Ok(moment)
}

/// What the lines of the readings said, line by line, and why a reading
/// said alone was spoilt on the way.
#[derive(Default)]
struct Gathered {
    /// `started`.
    started: Option<Moment>,
    /// `ready`.
    ready: Option<Moment>,
    /// `units`.
    units: Option<u64>,
    /// Every `memory` line's.
    memory: Vec<(String, u64)>,
    /// Why readiness is refused, where a line spoilt it.
    ready_spoilt: Option<Unread>,
    /// Why the memory is refused, where a line spoilt it.
    memory_spoilt: Option<Unread>,
}

impl Gathered {
    /// `rest`, the line after its [`MARK`], taken in.
    ///
    /// # Errors
    ///
    /// The readings' refusal: the machine's own reason, or a start twice or
    /// that does not read.
    fn taken(&mut self, rest: &str) -> Result<(), Unread> {
        let Some(said) = line(rest) else {
            let malformed = Unread::Malformed(rest.to_owned());
            match part(rest) {
                Some(Part::Started) => return Err(malformed),
                Some(Part::Ready) => spoil(&mut self.ready_spoilt, malformed),
                Some(Part::Memory) => spoil(&mut self.memory_spoilt, malformed),
                None => {
                    spoil(&mut self.ready_spoilt, malformed.clone());
                    spoil(&mut self.memory_spoilt, malformed);
                }
            }
            return Ok(());
        };
        match said {
            Line::Nothing(why) => return Err(Unread::Nothing(why.to_owned())),
            Line::Started(moment) => once(&mut self.started, moment, "started")?,
            Line::Ready(moment) => {
                if let Err(twice) = once(&mut self.ready, moment, "ready") {
                    spoil(&mut self.ready_spoilt, twice);
                }
            }
            Line::Units(count) => {
                if let Err(twice) = once(&mut self.units, count, "units") {
                    spoil(&mut self.memory_spoilt, twice);
                }
            }
            Line::Memory(name, bytes) => self.memory.push((name.to_owned(), bytes)),
        }
        Ok(())
    }
}

/// The readings the daemon `said` on its line -- its records' lines
/// ([`atomos_test_world::transcript::Transcript::said`]).
///
/// # Errors
///
/// Why the start, and so the readings, were not taken: the machine's own
/// reason, the start missing, twice or not read, or without processor time.
pub fn read(said: &str) -> Result<Readings, Unread> {
    let mut gathered = Gathered::default();
    // Each line as the daemon said it, ended by a line feed alone: a
    // carriage return before it is part of the line.
    for rest in said
        .split_terminator('\n')
        .filter_map(|line| line.strip_prefix(MARK))
    {
        gathered.taken(rest)?;
    }
    let started = spent(gathered.started, "started")?;
    let ready = match gathered.ready_spoilt {
        Some(why) => Err(why),
        None => spent(gathered.ready, "ready").and_then(|ready| {
            if ready.clock < started.clock {
                return Err(Unread::Disordered);
            }
            Ok(ready)
        }),
    };
    let memory = match (gathered.memory_spoilt, gathered.units) {
        (Some(why), _) => Err(why),
        (None, None) => Err(Unread::Missing("units")),
        (None, Some(counted)) if u64::try_from(gathered.memory.len()).ok() != Some(counted) => {
            Err(Unread::Uncounted {
                counted,
                said: gathered.memory.len(),
            })
        }
        (None, Some(_)) => Ok(gathered.memory),
    };
    Ok(Readings {
        started,
        ready,
        memory,
    })
}

#[cfg(test)]
mod tests {
    //! The daemon's readings held to docs/boot/testd.md's grammar.

    use proptest::prelude::*;

    use super::{MARK, Moment, Readings, Unread, read};

    /// The specification's example, as `docs/boot/testd.md` shows it.
    fn specified() -> String {
        let page = include_str!("../../../../docs/boot/testd.md");
        page.lines()
            .filter(|line| line.starts_with(MARK))
            .flat_map(|line| [line, "\n"])
            .collect()
    }

    /// Readings written a line each, as the specification's example is.
    fn written(started: Moment, ready: Moment, memory: &[(String, u64)]) -> String {
        let mut lines = vec![
            format!("{MARK}started {} {}", started.clock, started.processor),
            format!("{MARK}ready {} {}", ready.clock, ready.processor),
            format!("{MARK}units {}", memory.len()),
        ];
        lines.extend(
            memory
                .iter()
                .map(|(unit, bytes)| format!("{MARK}memory {unit} {bytes}")),
        );
        lines
            .iter()
            .flat_map(|line| [line.as_str(), "\n"])
            .collect()
    }

    /// A moment.
    const fn at(clock: u64, processor: u64) -> Moment {
        Moment { clock, processor }
    }

    /// Verifies: REQ-CI-802. Technique: syntax. Oracle: specification.
    #[test]
    fn the_specification_s_example_reads_as_it_says() {
        // Technique: syntax, over the page's own example -- the one the
        // daemon's own test writes too. Oracle: docs/boot/testd.md's
        // table: two moments, a count, and a unit's bytes a line.
        let readings = read(&specified()).expect("the page's readings");
        let memory = vec![
            ("atomos-network.service".to_owned(), 6_815_744),
            ("init.scope".to_owned(), 9_437_184),
            ("user@1000.service".to_owned(), 214_958_080),
        ];
        assert_eq!(
            readings,
            Readings {
                started: at(9_104_882_051, 4_180_000_000),
                ready: Ok(at(14_203_117_530, 9_870_000_000)),
                memory: Ok(memory.clone()),
            }
        );
        assert_eq!(readings.memory_total(), Some(231_211_008));
        assert_eq!(readings.unread().count(), 0);
        assert_eq!(
            written(
                at(9_104_882_051, 4_180_000_000),
                at(14_203_117_530, 9_870_000_000),
                &memory
            ),
            specified()
        );
    }

    /// Verifies: REQ-CI-802. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_reading_is_a_line_the_daemon_said_whole_and_nothing_else() {
        // Technique: decision table, lines with what is no reading of the
        // daemon's around and in them -- another of its lines, one that
        // only holds the mark, a value with another writer's words after
        // it as a serial console glued them (the kernel's line in the
        // middle of the daemon's, foldtrainf's mem runs of 2026-12-27) --
        // against what is read. Oracle: the module's rules -- a reading
        // is a line that begins with the mark, its values whole numbers;
        // a value with anything after it is none, never the digits
        // before it (roadmap M0.648).
        let said = "TESTD round 1\n\
                    TESTD ok system:hostname/live [hostname:4]\n\
                    TESTD measured started 1000000000 500000000\n\
                    login: TESTD measured started 1 1\n\
                    TESTD measured ready 2000000000 1000000000\n\
                    TESTD measured units 1\n\
                    TESTD measured memory a.service 4096\n";
        let readings = read(said).expect("read");
        assert_eq!(readings.started, at(1_000_000_000, 500_000_000));
        assert_eq!(readings.ready, Ok(at(2_000_000_000, 1_000_000_000)));
        assert_eq!(readings.memory, Ok(vec![("a.service".to_owned(), 4096)]));
        // The breaker: the kernel's line after the start's last value, as
        // a console carried it, is no processor time of 41 nanoseconds.
        assert_eq!(
            read(
                "TESTD measured started 9104882051 41[  12.3] 32-bit emulation disabled\n\
                 TESTD measured ready 14203117530 9870000000\n\
                 TESTD measured units 0\n"
            ),
            Err(Unread::Malformed(
                "started 9104882051 41[  12.3] 32-bit emulation disabled".to_owned()
            ))
        );
        // And after a unit's bytes or readiness's: refused, not read.
        let glued = read(
            "TESTD measured started 1 1\n\
             TESTD measured ready 2 2[ 4.2] loop0: detected\n\
             TESTD measured units 1\n\
             TESTD measured memory a.service 4096\r\n",
        )
        .expect("the start");
        assert_eq!(
            glued.ready,
            Err(Unread::Malformed(
                "ready 2 2[ 4.2] loop0: detected".to_owned()
            ))
        );
        assert_eq!(
            glued.memory,
            Err(Unread::Malformed("memory a.service 4096\r".to_owned()))
        );
    }

    /// What a daemon says: the readings' refusal, or why readiness and
    /// the memory, each, were refused.
    type Said = Result<(Result<Moment, Unread>, Result<Vec<(String, u64)>, Unread>), Unread>;

    /// `said` as [`Said`].
    fn said(said: &str) -> Said {
        read(said).map(|readings| (readings.ready, readings.memory))
    }

    /// Verifies: REQ-CI-802. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_broken_start_refuses_the_readings() {
        // Technique: decision table, each way a machine misreports its
        // start or says it so that it does not read. Oracle: the module's
        // rules -- the start, the gated reading, read whole or the readings
        // are none.
        let rest = "TESTD measured ready 2 2\nTESTD measured units 0\n";
        for (lines, refused) in [
            (
                format!("{rest}TESTD measured nothing\t/proc/stat could not be read\n"),
                Unread::Nothing("/proc/stat could not be read".to_owned()),
            ),
            (String::new(), Unread::Missing("started")),
            (rest.to_owned(), Unread::Missing("started")),
            (
                format!("TESTD measured started 1 1\nTESTD measured started 1 1\n{rest}"),
                Unread::Twice("started"),
            ),
            (
                format!("TESTD measured started 1 0\n{rest}"),
                Unread::Nought("started"),
            ),
            (
                format!("TESTD measured started 1 1 s\n{rest}"),
                Unread::Malformed("started 1 1 s".to_owned()),
            ),
            (
                format!("TESTD measured started 1 1[  116.5] loop0: detected\n{rest}"),
                Unread::Malformed("started 1 1[  116.5] loop0: detected".to_owned()),
            ),
        ] {
            assert_eq!(said(&lines), Err(refused), "{lines:?}");
        }
    }

    /// Verifies: REQ-CI-802. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_broken_readiness_is_refused_alone() {
        // Technique: decision table, each way a machine misreports its
        // readiness or says it so that it does not read, against why it is
        // refused. Oracle: the module's rules -- readiness, said alone,
        // refused on its own, its clock held to the start's and its
        // processor time not.
        let started = "TESTD measured started 1 1\n";
        let ready = "TESTD measured ready 2 2\n";
        let none = "TESTD measured units 0\n";
        let malformed = |line: &str| Unread::Malformed(line.to_owned());
        for (lines, expected) in [
            (
                format!("{started}{none}"),
                (Err(Unread::Missing("ready")), Ok(Vec::new())),
            ),
            (
                format!("{started}{ready}{ready}{none}"),
                (Err(Unread::Twice("ready")), Ok(Vec::new())),
            ),
            (
                format!("{started}TESTD measured ready 2 0\n{none}"),
                (Err(Unread::Nought("ready")), Ok(Vec::new())),
            ),
            (
                format!("TESTD measured started 3 1\n{ready}{none}"),
                (Err(Unread::Disordered), Ok(Vec::new())),
            ),
            (
                format!("TESTD measured started 1 3\n{ready}{none}"),
                (Ok(at(2, 2)), Ok(Vec::new())),
            ),
            (
                format!("{started}TESTD measured ready 1\n{none}"),
                (Err(malformed("ready 1")), Ok(Vec::new())),
            ),
            (
                format!("{started}TESTD measured ready +1 1\n{none}"),
                (Err(malformed("ready +1 1")), Ok(Vec::new())),
            ),
            (
                format!("{started}TESTD measured ready 1 1 s\n{none}"),
                (Err(malformed("ready 1 1 s")), Ok(Vec::new())),
            ),
        ] {
            assert_eq!(said(&lines), Ok(expected), "{lines:?}");
        }
    }

    /// Verifies: REQ-CI-802. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_broken_memory_is_refused_alone_and_an_untold_line_spoils_both() {
        // Technique: decision table, each way a machine misreports its
        // memory or says it so that it does not read, against which reading
        // is refused and why. Oracle: the module's rules -- the memory,
        // said alone, refused on its own, a line whose reading cannot be
        // told spoiling readiness too.
        let started = "TESTD measured started 1 1\n";
        let ready = "TESTD measured ready 2 2\n";
        let none = "TESTD measured units 0\n";
        let malformed = |line: &str| Unread::Malformed(line.to_owned());
        for (lines, expected) in [
            (
                format!("{started}{ready}"),
                (Ok(at(2, 2)), Err(Unread::Missing("units"))),
            ),
            (
                format!("{started}{ready}{none}{none}"),
                (Ok(at(2, 2)), Err(Unread::Twice("units"))),
            ),
            (
                format!(
                    "{started}{ready}TESTD measured units 2\nTESTD measured memory a.service 1\n"
                ),
                (
                    Ok(at(2, 2)),
                    Err(Unread::Uncounted {
                        counted: 2,
                        said: 1,
                    }),
                ),
            ),
            (
                format!("{started}{ready}TESTD measured units -1\n"),
                (Ok(at(2, 2)), Err(malformed("units -1"))),
            ),
            (
                format!("{started}{ready}TESTD measured units 99999999999999999999\n"),
                (Ok(at(2, 2)), Err(malformed("units 99999999999999999999"))),
            ),
            (
                format!(
                    "{started}{ready}TESTD measured units 1\n\
                     TESTD measured memory a.service[  116.5] loop0: detected\n"
                ),
                (
                    Ok(at(2, 2)),
                    Err(malformed("memory a.service[  116.5] loop0: detected")),
                ),
            ),
            (
                format!(
                    "{started}{ready}TESTD measured units 1\n\
                     TESTD measured memory a.ser[ 1.0] vice 1\n"
                ),
                (Ok(at(2, 2)), Err(malformed("memory a.ser[ 1.0] vice 1"))),
            ),
            (
                format!("{started}{ready}{none}TESTD measured speed 1\n"),
                (Err(malformed("speed 1")), Err(malformed("speed 1"))),
            ),
            (
                format!("{started}{ready}{none}TESTD measured [  116.5] loop0: detected\n"),
                (
                    Err(malformed("[  116.5] loop0: detected")),
                    Err(malformed("[  116.5] loop0: detected")),
                ),
            ),
        ] {
            assert_eq!(said(&lines), Ok(expected), "{lines:?}");
        }
        let both =
            read(&format!("{started}{ready}{none}TESTD measured speed 1\n")).expect("the start");
        assert_eq!(both.unread().count(), 2);
        assert_eq!(both.memory_total(), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-802. Technique: property. Oracle: relation.
        #[test]
        fn readings_written_as_the_daemon_writes_them_read_back(
            started in (any::<u64>(), 1..=u64::MAX),
            later in any::<u64>(),
            processor in 1..=u64::MAX,
            memory in proptest::collection::vec(
                ("[a-z@0-9-]{1,12}\\.(service|scope)", any::<u64>()),
                0..6,
            ),
        ) {
            // Technique: property, a round trip. Oracle: the relation
            // between writing and reading -- what the daemon's form says
            // reads as the same readings, in its order.
            let started = at(started.0, started.1);
            let ready = at(started.clock.saturating_add(later), processor);
            prop_assert_eq!(
                read(&written(started, ready, &memory)),
                Ok(Readings { started, ready: Ok(ready), memory: Ok(memory) })
            );
        }

        /// Verifies: REQ-CI-802. Technique: property. Oracle: specification.
        #[test]
        fn a_line_without_the_mark_holds_no_readings(said in ".{0,400}") {
            // Technique: property over arbitrary text (the fuzz target
            // read_bench_readings goes further). Oracle: the module's rule
            // -- a reading is a line with the mark -- so that text without
            // it says none, the start first.
            // Taken out until none is left: one taken out of the middle of
            // another leaves a mark of the two halves.
            let mut said = said;
            while said.contains(MARK) {
                said = said.replace(MARK, "");
            }
            prop_assert_eq!(read(&said), Err(Unread::Missing("started")));
        }
    }
}
