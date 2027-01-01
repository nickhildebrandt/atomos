// SPDX-License-Identifier: Apache-2.0

//! A QEMU test's claims as its record keeps them, each placed where it
//! was said -- into the start of its machine, or the program that kept its
//! console -- and the one reader of them with the record's starts:
//! [`Kept`].
//!
//! `claims` ([`super::CLAIMS`]) holds a [`Claim`] a line: the number of the
//! transcript it was read from, a tab, its [`Place`] -- `start <n>`, its
//! start by its number in the record's `starts`; `program <n>`, the
//! program of the test's that kept the console it was said on, whose
//! starts the harness did not begin, by its number among the test's
//! programs; `workspace`, a console in the test's workspace of neither --
//! a tab, and the answer line as its writer writes it
//! (`atomos_test_world::answer`, which reads it):
//!
//! ```text
//! 1<TAB>start 2<TAB>TESTD ok system:hostname/live [hostname:4]<TAB><TAB>took=1<TAB>...
//! 3<TAB>program 1<TAB>TESTD probed ok ssh:reachable/lan [ssh:2]<TAB><TAB>from=lan<TAB>...
//! ```

use std::path::PathBuf;

use super::{Evidence, Start, VERSION, version_kept};

/// Where an answer a record keeps was said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// In a start the harness began, by its number in the record's starts
    /// ([`Start::number`]).
    Start(u32),
    /// On a console a program of the test's kept, by the program's number
    /// among the test's programs (the record's `programs/<n>.json`): its
    /// machines are the program's, their starts not the harness's.
    Program(u32),
    /// In no start and no program's: on a console in the test's workspace
    /// that is neither a machine's of the harness's nor a program's; in a
    /// machine's transcript before the first start the harness began; or
    /// anywhere in the transcript of a machine whose starts could not be
    /// placed in it, its length unread as one began (the record's
    /// `left-out` says so).
    Workspace,
}

impl Place {
    /// The word for it on a claim's line.
    #[must_use]
    pub fn word(self) -> String {
        match self {
            Self::Start(number) => format!("start {number}"),
            Self::Program(number) => format!("program {number}"),
            Self::Workspace => "workspace".to_owned(),
        }
    }

    /// The place `word` says: none where it is no place's word.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        if word == "workspace" {
            return Some(Self::Workspace);
        }
        let (kind, number) = word.split_once(' ')?;
        let number = counted(number)?;
        match kind {
            "start" => Some(Self::Start(number)),
            "program" => Some(Self::Program(number)),
            _ => None,
        }
    }
}

/// An answer a record keeps, placed where it was said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// The transcript it was read from, by its number in the record's
    /// transcripts: the number of the console it was written beside.
    pub transcript: u32,
    /// Where it was said.
    pub place: Place,
    /// The answer line, as its writer writes it.
    pub answer: String,
}

impl Claim {
    /// Its line, without its line end.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}",
            self.transcript,
            self.place.word(),
            self.answer
        )
    }

    /// The claim a line says: none where it is not a transcript's number,
    /// a tab, a place's word, a tab and an answer -- each number decimal
    /// digits, never 0 and without a leading zero, and the answer not
    /// empty.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (transcript, rest) = line.split_once('\t')?;
        let (place, answer) = rest.split_once('\t')?;
        let transcript = counted(transcript)?;
        let place = Place::read(place)?;
        (!answer.is_empty()).then(|| Self {
            transcript,
            place,
            answer: answer.to_owned(),
        })
    }
}

/// The number `text` says, counted from 1: decimal digits, no leading
/// zero, never 0.
fn counted(text: &str) -> Option<u32> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits || text.starts_with('0') {
        return None;
    }
    text.parse().ok()
}

/// Why a record's starts and claims could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// A file of it could not be read.
    #[error("{} could not be read", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// It says no version: the first form, which no reader reads.
    #[error(
        "{} is not there: the record is of the first form, which said no version and placed no \
         claim into its start, and which no reader reads (decision 0082)",
        path.display()
    )]
    Unversioned {
        /// Where its version is to be.
        path: PathBuf,
    },
    /// It is of another version than this reader's.
    #[error(
        "{} says {found:?}, where this reader reads version {VERSION} alone (decision 0082)",
        path.display()
    )]
    Version {
        /// Its version's file.
        path: PathBuf,
        /// What it says.
        found: String,
    },
    /// A line of its starts is no start.
    #[error("line {line} of {} is no start", path.display())]
    Start {
        /// The starts.
        path: PathBuf,
        /// The line, counted from 1.
        line: usize,
        /// Why.
        #[source]
        source: atomos_json::Error,
    },
    /// A start out of its order: the starts are numbered from 1, a line
    /// each.
    #[error(
        "line {line} of {} is start {number}: the starts are numbered from 1, a line each",
        path.display()
    )]
    Unnumbered {
        /// The starts.
        path: PathBuf,
        /// The line, counted from 1.
        line: usize,
        /// The number it says.
        number: u32,
    },
    /// A line of its claims is no claim.
    #[error(
        "line {line} of {} is no claim: a transcript's number, a tab, `start <n>`, `program \
         <n>` or `workspace`, a tab and an answer",
        path.display()
    )]
    Claim {
        /// The claims.
        path: PathBuf,
        /// The line, counted from 1.
        line: usize,
    },
    /// A claim placed into a start the record's starts do not hold.
    #[error(
        "line {line} of {} places its answer into start {start}, which the record's starts do \
         not hold",
        path.display()
    )]
    Unstarted {
        /// The claims.
        path: PathBuf,
        /// The line, counted from 1.
        line: usize,
        /// The start it names.
        start: u32,
    },
    /// A claim placed into a start whose machine's transcript is another
    /// than the one it was read from: another machine's answer.
    #[error(
        "line {line} of {} places an answer of transcript {transcript} into start {start}, whose \
         transcript is {}",
        path.display(),
        its.map_or_else(|| "none".to_owned(), |its| its.to_string())
    )]
    Elsewhere {
        /// The claims.
        path: PathBuf,
        /// The line, counted from 1.
        line: usize,
        /// The start it names.
        start: u32,
        /// The transcript the claim was read from.
        transcript: u32,
        /// The start's own transcript, where it has one.
        its: Option<u32>,
    },
}

/// A record's starts and its claims, read: what hands each start the
/// claims said in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Its starts, in their order.
    starts: Vec<Start>,
    /// Its claims, in their order.
    claims: Vec<Claim>,
}

impl Kept {
    /// The starts and claims of the record `evidence`, its version first:
    /// what is kept of another version is refused, never read.
    ///
    /// # Errors
    ///
    /// [`Unread`]: a file not there or not read, a version not this
    /// reader's, a line that is no start or no claim, a start out of its
    /// order, or a claim placed into a start that is not there or whose
    /// transcript is another.
    pub fn read(evidence: &Evidence) -> Result<Self, Unread> {
        let file = |path: PathBuf| {
            std::fs::read_to_string(&path).map_err(|source| Unread::File { path, source })
        };
        let path = evidence.version();
        let version = match std::fs::read_to_string(&path) {
            Ok(version) => version,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Unread::Unversioned { path });
            }
            Err(source) => return Err(Unread::File { path, source }),
        };
        if version != version_kept() {
            return Err(Unread::Version {
                path,
                found: version,
            });
        }
        let starts = file(evidence.starts())?;
        let claims = file(evidence.claims())?;
        Self::of(&starts, &claims, evidence)
    }

    /// The starts the text `starts` says and the claims `claims` says, as
    /// the record `evidence` keeps them, which names their files in what is
    /// refused: [`Self::read`] once the version is read.
    ///
    /// # Errors
    ///
    /// [`Unread`]: a line that is no start or no claim, a start out of its
    /// order, or a claim placed into a start that is not there or whose
    /// transcript is another.
    pub fn of(starts: &str, claims: &str, evidence: &Evidence) -> Result<Self, Unread> {
        let (starts_at, claims_at) = (evidence.starts(), evidence.claims());
        let mut read = Vec::new();
        for (index, line) in starts.split_terminator('\n').enumerate() {
            let start = Start::read(line).map_err(|source| Unread::Start {
                path: starts_at.clone(),
                line: index + 1,
                source,
            })?;
            if usize::try_from(start.number).ok() != Some(index + 1) {
                return Err(Unread::Unnumbered {
                    path: starts_at,
                    line: index + 1,
                    number: start.number,
                });
            }
            read.push(start);
        }
        let mut placed = Vec::new();
        for (index, line) in claims.split_terminator('\n').enumerate() {
            let claim = Claim::read(line).ok_or_else(|| Unread::Claim {
                path: claims_at.clone(),
                line: index + 1,
            })?;
            if let Place::Start(start) = claim.place {
                let Some(into) = usize::try_from(start)
                    .ok()
                    .and_then(|start| start.checked_sub(1))
                    .and_then(|index| read.get(index))
                else {
                    return Err(Unread::Unstarted {
                        path: claims_at,
                        line: index + 1,
                        start,
                    });
                };
                if into.transcript != Some(claim.transcript) {
                    return Err(Unread::Elsewhere {
                        path: claims_at,
                        line: index + 1,
                        start,
                        transcript: claim.transcript,
                        its: into.transcript,
                    });
                }
            }
            placed.push(claim);
        }
        Ok(Self {
            starts: read,
            claims: placed,
        })
    }

    /// Its starts, in the order the harness began them.
    #[must_use]
    pub fn starts(&self) -> &[Start] {
        &self.starts
    }

    /// Its claims, in the order kept: each transcript's in the order its
    /// daemon said them, the transcripts in the order of their numbers.
    #[must_use]
    pub fn claims(&self) -> &[Claim] {
        &self.claims
    }

    /// Each start, in its order, with the claims said in it, in theirs.
    #[must_use]
    pub fn by_start(&self) -> Vec<(&Start, Vec<&Claim>)> {
        self.starts
            .iter()
            .map(|start| {
                let said = self
                    .claims
                    .iter()
                    .filter(|claim| claim.place == Place::Start(start.number))
                    .collect();
                (start, said)
            })
            .collect()
    }

    /// The start the claim `claim` was said in, where it was said in one.
    #[must_use]
    pub fn start_of(&self, claim: &Claim) -> Option<&Start> {
        let Place::Start(number) = claim.place else {
            return None;
        };
        let index = usize::try_from(number).ok()?.checked_sub(1)?;
        self.starts.get(index)
    }

    /// The claims said at `place` -- a program's consoles, or the
    /// workspace's -- in their order.
    pub fn at(&self, place: Place) -> impl Iterator<Item = &Claim> {
        self.claims.iter().filter(move |claim| claim.place == place)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::super::{Began, Evidence, KEPT_VERSION, Start};
    use super::{Claim, Kept, Place, Unread};

    /// A start of `machine`'s, numbered `number` in the record.
    fn start(number: u32, machine: &str, of_machine: u32, began: Began) -> Start {
        Start {
            number,
            machine: machine.to_owned(),
            start: of_machine,
            began,
            at: 1_798_134_590_000 + u64::from(number),
            console: number,
            transcript: Some(1),
        }
    }

    /// A record in `directory` of the version `version`, where one is,
    /// the starts `starts` and the claims `claims`, each a line.
    fn written(directory: &Path, version: Option<&str>, starts: &[String], claims: &[String]) {
        if let Some(version) = version {
            std::fs::write(directory.join("version"), version).expect("written");
        }
        let lines = |lines: &[String]| {
            lines.iter().fold(String::new(), |mut all, line| {
                all.push_str(line);
                all.push('\n');
                all
            })
        };
        std::fs::write(directory.join("starts"), lines(starts)).expect("written");
        std::fs::write(directory.join("claims"), lines(claims)).expect("written");
    }

    #[test]
    fn a_start_is_said_on_a_line_of_its_own_and_read_back_as_it_was() {
        // Technique: example of each way a start begins, and refusals.
        // Oracle: the record's form as the module says it: a JSON object a
        // line, every field written, nothing else read.
        let reset = start(2, "router", 2, Began::Reset);
        assert_eq!(
            reset.line().expect("written"),
            "{\"number\":2,\"machine\":\"router\",\"start\":2,\"began\":\"reset\",\
             \"at\":1798134590002,\"console\":2,\"transcript\":1}"
        );
        for began in [Began::Launched, Began::Reset, Began::Restarted] {
            let said = Start {
                transcript: None,
                ..start(1, "the machine", 1, began)
            };
            assert_eq!(
                Start::read(&said.line().expect("written")).expect("read"),
                said
            );
        }
        let unknown = reset
            .line()
            .expect("written")
            .replace("\"start\":2,", "\"start\":2,\"boot\":1,");
        assert!(Start::read(&unknown).is_err(), "a field the form has not");
        let word = reset.line().expect("written").replace("reset", "rebooted");
        assert!(Start::read(&word).is_err(), "a way no start begins");
        let missing = reset.line().expect("written").replace("\"console\":2,", "");
        assert!(Start::read(&missing).is_err(), "a field left out");
    }

    #[test]
    fn a_claim_is_its_transcript_its_place_and_its_answer_and_nothing_else() {
        // Technique: decision table of a line's three fields, each place
        // once. Oracle: the module's form: a transcript's number counted
        // from 1, a place's word, and an answer that is not empty.
        let answer = "TESTD ok a:b [x:1]\t\ttook=1";
        for (place, word) in [
            (Place::Start(12), "start 12"),
            (Place::Program(2), "program 2"),
            (Place::Workspace, "workspace"),
        ] {
            let claim = Claim {
                transcript: 3,
                place,
                answer: answer.to_owned(),
            };
            assert_eq!(claim.line(), format!("3\t{word}\t{answer}"));
            assert_eq!(Claim::read(&claim.line()), Some(claim));
        }
        for refused in [
            "",
            "1",
            "1\tstart 2",
            "1\tstart 2\t",
            "1\t\tTESTD ok",
            "0\tworkspace\tTESTD ok",
            "01\tworkspace\tTESTD ok",
            "+1\tworkspace\tTESTD ok",
            "x\tworkspace\tTESTD ok",
            "\tstart 1\tTESTD ok",
            "4294967296\tworkspace\tTESTD ok",
            "1\tstart 0\tTESTD ok",
            "1\tstart 02\tTESTD ok",
            "1\tstart -2\tTESTD ok",
            "1\tstart\tTESTD ok",
            "1\tstart  2\tTESTD ok",
            "1\tprogram\tTESTD ok",
            "1\tboot 2\tTESTD ok",
            "1\tWorkspace\tTESTD ok",
            "1\t2\tTESTD ok",
        ] {
            assert_eq!(Claim::read(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_record_hands_each_start_the_claims_said_in_it() {
        // Technique: example of a machine started, reset and restarted, a
        // second machine, and a console a program kept. Oracle: the
        // claims' own places, read back start by start in their order.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let starts = [
            start(1, "gw", 1, Began::Launched),
            Start {
                transcript: Some(2),
                ..start(2, "lan", 1, Began::Launched)
            },
            start(3, "gw", 2, Began::Reset),
            start(4, "gw", 3, Began::Restarted),
        ];
        let claim = |transcript, place, id: &str| Claim {
            transcript,
            place,
            answer: format!("TESTD ok {id} [x:1]"),
        };
        let claims = [
            claim(1, Place::Start(1), "a:first"),
            claim(1, Place::Start(3), "a:second"),
            claim(1, Place::Start(1), "a:third"),
            claim(2, Place::Start(2), "b:first"),
            claim(5, Place::Program(2), "c:kept"),
            claim(6, Place::Workspace, "d:found"),
        ];
        written(
            directory.path(),
            Some("2\n"),
            &starts
                .iter()
                .map(|start| start.line().expect("written"))
                .collect::<Vec<_>>(),
            &claims.iter().map(Claim::line).collect::<Vec<_>>(),
        );
        let kept = Kept::read(&Evidence::in_directory(directory.path())).expect("read");
        assert_eq!(kept.starts(), starts);
        assert_eq!(kept.claims(), claims);
        let by_start: Vec<(u32, Vec<&str>)> = kept
            .by_start()
            .into_iter()
            .map(|(start, said)| {
                (
                    start.number,
                    said.iter().map(|claim| claim.answer.as_str()).collect(),
                )
            })
            .collect();
        assert_eq!(
            by_start,
            [
                (1, vec!["TESTD ok a:first [x:1]", "TESTD ok a:third [x:1]"]),
                (2, vec!["TESTD ok b:first [x:1]"]),
                (3, vec!["TESTD ok a:second [x:1]"]),
                (4, vec![]),
            ]
        );
        assert_eq!(kept.start_of(&claims[1]), Some(&starts[2]));
        assert_eq!(kept.start_of(&claims[4]), None);
        assert_eq!(kept.at(Place::Program(2)).collect::<Vec<_>>(), [&claims[4]]);
        assert_eq!(kept.at(Place::Program(1)).count(), 0);
        assert_eq!(kept.at(Place::Workspace).collect::<Vec<_>>(), [&claims[5]]);
    }

    #[test]
    fn a_record_of_another_version_or_form_is_refused_never_read() {
        // Technique: fault injection, one fault a record. Oracle: decision
        // 0082 -- no old form is read -- and the module's form: each fault
        // refused by its file and line.
        let one = start(1, "gw", 1, Began::Launched).line().expect("written");
        let two = start(2, "gw", 2, Began::Reset).line().expect("written");
        let claim = "1\tstart 1\tTESTD ok a:b [x:1]".to_owned();
        let refused = |version: Option<&str>, starts: &[String], claims: &[String]| {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            written(directory.path(), version, starts, claims);
            let read = Kept::read(&Evidence::in_directory(directory.path()));
            read.expect_err("refused")
        };
        let unversioned = refused(
            None,
            std::slice::from_ref(&one),
            std::slice::from_ref(&claim),
        );
        assert!(
            matches!(unversioned, Unread::Unversioned { .. }),
            "{}",
            atomos_error::said(&unversioned)
        );
        assert!(
            atomos_error::said(&unversioned).contains("decision 0082"),
            "{}",
            atomos_error::said(&unversioned)
        );
        // A version that is there and cannot be read: a directory.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir(directory.path().join(KEPT_VERSION)).expect("made");
        let unreadable =
            Kept::read(&Evidence::in_directory(directory.path())).expect_err("refused");
        assert!(
            matches!(&unreadable, Unread::File { path, .. } if path.ends_with(KEPT_VERSION)),
            "{}",
            atomos_error::said(&unreadable)
        );
        let first = refused(Some("1\n"), std::slice::from_ref(&one), &[]);
        assert!(
            matches!(&first, Unread::Version { found, .. } if found == "1\n"),
            "{}",
            atomos_error::said(&first)
        );
        let unended = refused(Some("2"), std::slice::from_ref(&one), &[]);
        assert!(
            matches!(unended, Unread::Version { .. }),
            "{}",
            atomos_error::said(&unended)
        );
        let unread = refused(Some("2\n"), &["{}".to_owned()], &[]);
        assert!(
            matches!(unread, Unread::Start { line: 1, .. }),
            "{}",
            atomos_error::said(&unread)
        );
        let unordered = refused(Some("2\n"), std::slice::from_ref(&two), &[]);
        assert!(
            matches!(
                unordered,
                Unread::Unnumbered {
                    line: 1,
                    number: 2,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&unordered)
        );
        let no_claim = refused(
            Some("2\n"),
            std::slice::from_ref(&one),
            &[claim.clone(), "1\tTESTD ok a:b [x:1]".to_owned()],
        );
        assert!(
            matches!(no_claim, Unread::Claim { line: 2, .. }),
            "{}",
            atomos_error::said(&no_claim)
        );
        let unstarted = refused(
            Some("2\n"),
            std::slice::from_ref(&one),
            &["1\tstart 2\tTESTD ok a:b [x:1]".to_owned()],
        );
        assert!(
            matches!(
                unstarted,
                Unread::Unstarted {
                    line: 1,
                    start: 2,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&unstarted)
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(directory.path().join("version"), "2\n").expect("written");
        let no_starts = Kept::read(&Evidence::in_directory(directory.path())).expect_err("refused");
        assert!(
            matches!(&no_starts, Unread::File { path, .. } if path.ends_with("starts")),
            "{}",
            atomos_error::said(&no_starts)
        );
    }

    #[test]
    fn a_claim_placed_into_another_transcript_s_start_is_refused() {
        // Technique: fault injection, an answer of one transcript placed
        // into the start of a machine that wrote another, or none. Oracle:
        // the one reader holds each claim to its start's transcript.
        let one = start(1, "gw", 1, Began::Launched).line().expect("written");
        let claim = "1\tstart 1\tTESTD ok a:b [x:1]".to_owned();
        let refused = |starts: &[String], claims: &[String]| {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            written(directory.path(), Some("2\n"), starts, claims);
            let read = Kept::read(&Evidence::in_directory(directory.path()));
            read.expect_err("refused")
        };
        // Another machine's answer: read from transcript 2, placed into a
        // start whose transcript is 1, or into one that has none.
        let elsewhere = refused(
            std::slice::from_ref(&one),
            &["2\tstart 1\tTESTD ok a:b [x:1]".to_owned()],
        );
        assert!(
            matches!(
                elsewhere,
                Unread::Elsewhere {
                    line: 1,
                    start: 1,
                    transcript: 2,
                    its: Some(1),
                    ..
                }
            ),
            "{}",
            atomos_error::said(&elsewhere)
        );
        assert!(
            atomos_error::said(&elsewhere)
                .ends_with("places an answer of transcript 2 into start 1, whose transcript is 1"),
            "{}",
            atomos_error::said(&elsewhere)
        );
        let untranscribed = Start {
            transcript: None,
            ..start(1, "gw", 1, Began::Launched)
        };
        let nowhere = refused(
            &[untranscribed.line().expect("written")],
            std::slice::from_ref(&claim),
        );
        assert!(
            atomos_error::said(&nowhere).ends_with("into start 1, whose transcript is none"),
            "{}",
            atomos_error::said(&nowhere)
        );
    }

    fn a_start() -> impl Strategy<Value = (String, u32, Began, u64, u32, Option<u32>)> {
        (
            ".{0,24}",
            1..u32::MAX,
            prop_oneof![
                Just(Began::Launched),
                Just(Began::Reset),
                Just(Began::Restarted)
            ],
            any::<u64>(),
            1..u32::MAX,
            proptest::option::of(1..u32::MAX),
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property over generated starts and claims. Oracle:
        /// what was written is what is read, field for field.
        #[test]
        fn every_start_and_claim_reads_back_as_it_was_written(
            (machine, of_machine, began, at, console, transcript) in a_start(),
            claimed in (
                1..u32::MAX,
                prop_oneof![
                    (1..u32::MAX).prop_map(Place::Start),
                    (1..u32::MAX).prop_map(Place::Program),
                    Just(Place::Workspace)
                ],
                "[^\n]{1,48}",
            ),
        ) {
            let said = Start {
                number: 1,
                machine,
                start: of_machine,
                began,
                at,
                console,
                transcript,
            };
            prop_assert_eq!(Start::read(&said.line().expect("written")).expect("read"), said);
            let (transcript, place, answer) = claimed;
            let claim = Claim { transcript, place, answer };
            prop_assert_eq!(Claim::read(&claim.line()), Some(claim));
        }
    }
}
