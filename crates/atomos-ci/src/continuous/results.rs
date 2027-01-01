// SPDX-License-Identifier: Apache-2.0

//! The results directory the router's two jobs keep (decision 0059), and
//! what [`super::import`] reads of it -- the one place its layout is
//! written down:
//!
//! - `corpus/<target>/<input>`: each fuzz target's corpus, as the last
//!   campaign left it, minimised;
//! - `crashes/<target>/<input>`: every input a campaign saved as a crash,
//!   once, named by its contents;
//! - `fuzzing.tsv`: a line a campaign that ended ([`super::campaigns`]);
//! - `mutation.tsv`: a line a part of a crate's mutants the continuous job
//!   ran, with the crate's key and what it tested ([`super::mutate`]);
//! - `mutants/<run>/`: a mutation run, its directory named as
//!   [`super::runs`] says, holding cargo-mutants' `outcomes.json` and its
//!   four lists, `caught.txt`, `missed.txt`, `timeout.txt` and
//!   `unviable.txt` ([`super::mutants`]);
//! - `sanitizers.tsv`: a line a sanitizer's run that ended
//!   ([`super::sanitizer_record`]);
//! - `sanitizers/<run>/`: a sanitizer's run, its units' reports in
//!   directories of their own, what each crate's tests said beside its
//!   directory (`<crate>.log`) and, once it judged them, its `finds.tsv`
//!   ([`super::tables::sanitizers`]), the one file of it the import reads,
//!   and its `verdict.txt` ([`crate::sanitizers::VERDICT`]), how it ended.
//!
//! What is not of this layout -- a file beside the targets' directories, a
//! directory whose name is no run's or no target's -- is passed over and
//! said, never read as a find.

use std::path::{Path, PathBuf};

use super::campaigns::{self, Campaign};
use super::mutants::{self, Mutant};
use super::mutate::{self, Ran};
use super::outcomes::{self, Baseline};
use super::runs::{self, Name};
use super::sanitizer_record::{self, Recorded};
use super::tables::sanitizers::{self, Find};
use super::{is_input_name, is_name};

/// The lists of a run that name the mutants it tested, by outcome; the
/// survivors' is the first.
pub const LISTS: [&str; 4] = ["missed.txt", "caught.txt", "timeout.txt", "unviable.txt"];

/// An input a job kept: a corpus's or a crash's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Input {
    /// Where it is kept: `corpus` or `crashes`.
    pub kept: &'static str,
    /// Its target.
    pub target: String,
    /// Its name.
    pub name: String,
    /// How many bytes it holds.
    pub size: u64,
    /// Its file.
    pub path: PathBuf,
}

impl Input {
    /// Its file among the results: `<kept>/<target>/<name>`.
    #[must_use]
    pub fn file(&self) -> String {
        format!("{}/{}/{}", self.kept, self.target, self.name)
    }

    /// Its bytes, never read through a link ([`plain`]).
    ///
    /// # Errors
    ///
    /// It is no plain file now, or what the file system answered.
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        plain(&self.path)
    }
}

/// How a mutation run came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It tested mutants: every one it tested, and those that survived.
    Tested {
        /// When it ended.
        ended: jiff::Timestamp,
        /// Every mutant it tested, of each outcome.
        tested: Vec<Mutant>,
        /// Those no test told from the code.
        missed: Vec<Mutant>,
        /// Those that did not compile: no mutant, outside every score.
        unviable: Vec<Mutant>,
        /// Those whose tests ran past their time: tested, and never counted
        /// as caught (roadmap M0.133).
        timeout: Vec<Mutant>,
    },
    /// Its baseline failed: it tested none.
    BaselineFailed {
        /// How, as cargo-mutants summarises it (`Failure`).
        summary: String,
        /// When the run ended, where its outcomes say.
        ended: Option<jiff::Timestamp>,
    },
    /// It left no outcomes to read, or outcomes out of their form.
    Unfinished(String),
}

/// A mutation run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// Its directory's name, read.
    pub name: Name,
    /// How it came out.
    pub outcome: Outcome,
}

/// A sanitizer's run: its record's line, and its finds -- or why there
/// are none to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizerRun {
    /// Its line of `sanitizers.tsv`.
    pub record: Recorded,
    /// Its `finds.tsv`, read; or why it is not read: the run did not run
    /// every unit, or left no such file, or one out of its form.
    pub finds: Result<Vec<Find>, Unjudged>,
}

atomos_error::error! {
    /// Why a sanitizer's run left no finds to read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unjudged {
        /// It ran not every unit: its record says `failed`.
        #[error("it did not run every unit")]
        Stopped,
        /// The results hold no directory of it.
        #[error("the results hold no directory of it")]
        Absent,
        /// Its directory holds no `finds.tsv`.
        #[error("it left no {}", sanitizers::FINDS)]
        Unwritten,
        /// Its `finds.tsv` is out of its form.
        #[error("its {}", sanitizers::FINDS)]
        Misread(#[source] super::tables::Misread),
    }
}

/// What a results directory holds, read.
#[derive(Debug, Default)]
pub struct Snapshot {
    /// The corpora's inputs, in order of target and name.
    pub corpus: Vec<Input>,
    /// The crashes' inputs, in order of target and name.
    pub crashes: Vec<Input>,
    /// The campaigns, in the record's order.
    pub campaigns: Vec<Campaign>,
    /// The parts of crates' mutants run, in the record's order.
    pub parts: Vec<Ran>,
    /// The mutation runs, in order of their start.
    pub runs: Vec<Run>,
    /// The sanitizers' runs, in the record's order.
    pub sanitizer_runs: Vec<SanitizerRun>,
    /// What was passed over, and why.
    pub passed_over: Vec<String>,
}

atomos_error::error! {
    /// Why the directory could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// A file or a directory that could not be read.
        #[error("{} could not be read", path.display())]
        Read {
            /// It.
            path: PathBuf,
            /// What the file system answered.
            #[source]
            source: std::io::Error,
        },
        /// A link, or no plain file: a copy of a VM's results may hold a link
        /// planted to read a file of the machine an import runs on into a table
        /// mirrored in public, so the results are read through none -- nor
        /// through a file put in a plain file's place as it is read.
        #[error("{} is a link or no plain file, which an import reads none of", path.display())]
        Link {
            /// It.
            path: PathBuf,
        },
        /// The campaigns' record out of its form.
        #[error("{} is no record of campaigns", path.display())]
        Campaigns {
            /// It.
            path: PathBuf,
            /// Its first line out of form.
            #[source]
            source: campaigns::Misread,
        },
        /// The sanitizers' record out of its form.
        #[error("{} is no record of the sanitizers' runs", path.display())]
        Recorded {
            /// It.
            path: PathBuf,
            /// Its first line out of form.
            #[source]
            source: sanitizer_record::Misread,
        },
        /// The mutation job's record out of its form.
        #[error("{} is no record of the mutation job's parts", path.display())]
        Parts {
            /// It.
            path: PathBuf,
            /// Its first line out of form.
            #[source]
            source: mutate::Misread,
        },
    }
}

/// The bytes of the file at `path`, never read through a link: what it is
/// looked at first, a link not followed, then it is opened, and the file
/// opened held to be the plain file looked at -- so that a link, or a file
/// of another kind, put in its place between the two is refused, and
/// nothing but a plain file is ever opened.
///
/// # Errors
///
/// It is a link, or no plain file, or changed as it was opened; or what
/// the file system answered.
pub fn plain(path: &Path) -> Result<Vec<u8>, Error> {
    use std::io::Read as _;
    let read = |source| Error::Read {
        path: path.to_owned(),
        source,
    };
    let looked = std::fs::symlink_metadata(path).map_err(read)?;
    held(path, &looked, &looked)?;
    let mut file = std::fs::File::open(path).map_err(read)?;
    held(path, &looked, &file.metadata().map_err(read)?)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(read)?;
    Ok(bytes)
}

/// Whether `opened` is the plain file `looked` was, a link not followed:
/// the same device and inode.
///
/// # Errors
///
/// It is not.
fn held(path: &Path, looked: &std::fs::Metadata, opened: &std::fs::Metadata) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt as _;
    if looked.is_file() && (looked.dev(), looked.ino()) == (opened.dev(), opened.ino()) {
        Ok(())
    } else {
        Err(Error::Link {
            path: path.to_owned(),
        })
    }
}

/// What `path` is, a link not followed: none where it is not there.
///
/// # Errors
///
/// It is a link, or could not be looked at.
fn kind(path: &Path) -> Result<Option<std::fs::FileType>, Error> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(Error::Link {
            path: path.to_owned(),
        }),
        Ok(metadata) => Ok(Some(metadata.file_type())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Error::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// The entries of `directory`, each its name, its path and what it is, in
/// order of name; none where it is not there.
///
/// # Errors
///
/// It, or an entry, is a link, or could not be read.
fn entries(directory: &Path) -> Result<Vec<(String, PathBuf, std::fs::FileType)>, Error> {
    let read = |source| Error::Read {
        path: directory.to_owned(),
        source,
    };
    if kind(directory)?.is_none() {
        return Ok(Vec::new());
    }
    let listing = std::fs::read_dir(directory).map_err(read)?;
    let mut found = Vec::new();
    for entry in listing {
        let entry = entry.map_err(read)?;
        let kind = entry.file_type().map_err(read)?;
        if kind.is_symlink() {
            return Err(Error::Link { path: entry.path() });
        }
        found.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
            kind,
        ));
    }
    found.sort_by(|one, other| one.0.cmp(&other.0));
    Ok(found)
}

/// Every input under `kept` of `root`, a directory a target; what is not
/// a target's directory or an input's file said in `passed_over`. A
/// crash's input is named by its contents, a file's name of the tables'
/// ([`super::is_name`]), a corpus's input as AFL names it
/// ([`super::is_input_name`]); one named otherwise is passed over too.
fn inputs(
    root: &Path,
    kept: &'static str,
    passed_over: &mut Vec<String>,
) -> Result<Vec<Input>, Error> {
    let mut found = Vec::new();
    for (target, path, kind) in entries(&root.join(kept))? {
        if !kind.is_dir() || !is_name(&target) {
            passed_over.push(format!("{}: no target's directory", path.display()));
            continue;
        }
        for (name, file, kind) in entries(&path)? {
            let named = if kept == "crashes" {
                is_name(&name)
            } else {
                is_input_name(&name)
            };
            if !kind.is_file() || !named {
                passed_over.push(format!("{}: no input's file", file.display()));
                continue;
            }
            let size = file.metadata().map_or(0, |metadata| metadata.len());
            found.push(Input {
                kept,
                target: target.clone(),
                name,
                size,
                path: file,
            });
        }
    }
    Ok(found)
}

/// The text of `path`, never read through a link ([`plain`]).
fn text(path: &Path) -> Result<String, Error> {
    String::from_utf8(plain(path)?).map_err(|error| Error::Read {
        path: path.to_owned(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
    })
}

/// How the run in `directory` came out.
fn outcome(directory: &Path) -> Result<Outcome, Error> {
    let summary = directory.join("outcomes.json");
    match kind(&summary)? {
        None => return Ok(Outcome::Unfinished("it left no outcomes.json".to_owned())),
        Some(kind) if !kind.is_file() => {
            return Ok(Outcome::Unfinished(
                "its outcomes.json is no file".to_owned(),
            ));
        }
        Some(_) => {}
    }
    let summary = match outcomes::read(&text(&summary)?) {
        Ok(summary) => summary,
        Err(misread) => {
            return Ok(Outcome::Unfinished(format!(
                "its outcomes.json: {}",
                atomos_error::said(&misread)
            )));
        }
    };
    if let Baseline::Failed(said) = summary.baseline {
        return Ok(Outcome::BaselineFailed {
            summary: said,
            ended: summary.ended,
        });
    }
    let Some(ended) = summary.ended else {
        return Ok(Outcome::Unfinished(
            "its outcomes.json says no end".to_owned(),
        ));
    };
    let mut tested = Vec::new();
    let mut missed = Vec::new();
    let mut unviable = Vec::new();
    let mut timeout = Vec::new();
    for list in LISTS {
        let path = directory.join(list);
        let listed = match kind(&path)? {
            None => String::new(),
            Some(kind) if kind.is_file() => text(&path)?,
            Some(_) => return Ok(Outcome::Unfinished(format!("its {list} is no file"))),
        };
        match mutants::read(&listed) {
            Ok(read) if list == LISTS[0] => {
                tested.extend(read.iter().cloned());
                missed = read;
            }
            Ok(read) if list == LISTS[3] => {
                tested.extend(read.iter().cloned());
                unviable = read;
            }
            Ok(read) if list == LISTS[2] => {
                tested.extend(read.iter().cloned());
                timeout = read;
            }
            Ok(read) => tested.extend(read),
            Err(misread) => {
                return Ok(Outcome::Unfinished(format!(
                    "its {list}: {}",
                    atomos_error::said(&misread)
                )));
            }
        }
    }
    Ok(Outcome::Tested {
        ended,
        tested,
        missed,
        unviable,
        timeout,
    })
}

/// The finds of the sanitizer's run `record` names, read from its
/// directory under `root`'s `sanitizers/`; or why there are none to read.
///
/// # Errors
///
/// Its directory or its file is a link, or could not be read.
fn finds(root: &Path, record: &Recorded) -> Result<Result<Vec<Find>, Unjudged>, Error> {
    if record.ended == campaigns::Ended::Failed {
        return Ok(Err(Unjudged::Stopped));
    }
    let runs = root.join("sanitizers");
    let directory = runs.join(&record.run);
    if !kind(&runs)?.is_some_and(|kind| kind.is_dir())
        || !kind(&directory)?.is_some_and(|kind| kind.is_dir())
    {
        return Ok(Err(Unjudged::Absent));
    }
    let file = directory.join(sanitizers::FINDS);
    if !kind(&file)?.is_some_and(|kind| kind.is_file()) {
        return Ok(Err(Unjudged::Unwritten));
    }
    Ok(sanitizers::read(&text(&file)?).map_err(Unjudged::Misread))
}

/// The results directory of the continuous jobs on the machine that runs
/// them, beneath the home of the person they run as: the record of each
/// run outlives the checkout it ran in, which its unit may make again
/// (the note assurance-r15-3: a record kept beneath the work tree went
/// with it).
pub const HOME: &str = "continuous/results";

/// The jobs' records alone, each in the record's order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Records {
    /// The campaigns, `fuzzing.tsv`'s.
    pub campaigns: Vec<Campaign>,
    /// The parts of crates' mutants run, `mutation.tsv`'s.
    pub parts: Vec<Ran>,
    /// The sanitizers' runs, `sanitizers.tsv`'s.
    pub sanitizers: Vec<Recorded>,
}

/// The jobs' records the results directory `root` holds -- the campaigns',
/// the parts of crates' mutants and the sanitizers' runs --, each none
/// where it is not there: what the liveness of the jobs reads of them on
/// the machine that runs them ([`crate::liveness::results`]).
///
/// # Errors
///
/// A record that is a link or no plain file, could not be read, or is out
/// of its form.
pub fn records(root: &Path) -> Result<Records, Error> {
    let mut records = Records::default();
    let record = root.join(campaigns::RECORD);
    if kind(&record)?.is_some_and(|kind| kind.is_file()) {
        records.campaigns =
            campaigns::read(&text(&record)?).map_err(|source| Error::Campaigns {
                path: record.clone(),
                source,
            })?;
    }
    let record = root.join(mutate::RECORD);
    if kind(&record)?.is_some_and(|kind| kind.is_file()) {
        records.parts = mutate::read(&text(&record)?).map_err(|source| Error::Parts {
            path: record.clone(),
            source,
        })?;
    }
    let record = root.join(crate::sanitizers::RECORD);
    if kind(&record)?.is_some_and(|kind| kind.is_file()) {
        records.sanitizers =
            sanitizer_record::read(&text(&record)?).map_err(|source| Error::Recorded {
                path: record.clone(),
                source,
            })?;
    }
    Ok(records)
}

/// What the results directory `root` holds.
///
/// # Errors
///
/// The results directory that is not there -- a path mistyped, a copy that
/// never came: read as empty, it would say both jobs ran nothing -- a
/// directory or a file that could not be read, a link among them, or a
/// record of the campaigns or of the sanitizers' runs out of its form.
pub fn read(root: &Path) -> Result<Snapshot, Error> {
    std::fs::read_dir(root).map_err(|source| Error::Read {
        path: root.to_owned(),
        source,
    })?;
    let Records {
        campaigns,
        parts,
        sanitizers: recorded,
    } = records(root)?;
    let mut snapshot = Snapshot {
        campaigns,
        parts,
        ..Snapshot::default()
    };
    snapshot.corpus = inputs(root, "corpus", &mut snapshot.passed_over)?;
    snapshot.crashes = inputs(root, "crashes", &mut snapshot.passed_over)?;
    for (name, directory, kind) in entries(&root.join("mutants"))? {
        match runs::read(&name) {
            Ok(name) if kind.is_dir() => snapshot.runs.push(Run {
                outcome: outcome(&directory)?,
                name,
            }),
            Ok(_) => snapshot
                .passed_over
                .push(format!("{}: no run's directory", directory.display())),
            Err(misread) => snapshot.passed_over.push(format!(
                "{}: {}",
                directory.display(),
                atomos_error::said(&misread)
            )),
        }
    }
    snapshot.runs.sort_by_key(|run| run.name.began);
    for record in recorded {
        snapshot.sanitizer_runs.push(SanitizerRun {
            finds: finds(root, &record)?,
            record,
        });
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Outcome, read};
    use crate::continuous::mutants;

    fn put(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    const PASSED: &str = r#"{"outcomes":[{"scenario":"Baseline","summary":"Success"}],"end_time":"2026-12-09T06:06:29Z"}"#;

    /// Specification (the module's layout), on a fixture laid out as the
    /// router's VM lays it out: every part read, what is out of the layout
    /// passed over and said.
    #[test]
    fn a_results_directory_reads_as_its_layout() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put(root, "corpus/read_tar/id-1", "seed");
        put(root, "corpus/read_tar/id-0", "another");
        put(root, "crashes/edit/171632ed0d035c99", "crash");
        put(root, "crashes/open.tsv", "the old loop's list");
        put(root, "crashes/Edit/x", "no target's name");
        put(
            root,
            "crashes/edit/id:000000,sig:06",
            "no name of the tables'",
        );
        put(
            root,
            "corpus/read_tar/id:000001,src:000000",
            "an AFL name, in a corpus",
        );
        std::fs::create_dir_all(root.join("corpus/read_tar/sub")).expect("made");
        put(
            root,
            "fuzzing.tsv",
            "2026-12-22T11:03:59Z\t73472ece\tread_tar\tcompleted\n",
        );
        put(
            root,
            "mutants/00-d3e45266-20261209T0606/outcomes.json",
            PASSED,
        );
        put(
            root,
            "mutants/00-d3e45266-20261209T0606/missed.txt",
            "crates/a/src/x.rs:1:2: replace + with -\n",
        );
        put(
            root,
            "mutants/00-d3e45266-20261209T0606/caught.txt",
            "crates/a/src/x.rs:3:2: replace - with +\n",
        );
        put(
            root,
            "mutants/01-0349a0d1-20261222T0646/outcomes.json",
            r#"{"outcomes":[{"scenario":"Baseline","summary":"Failure"}]}"#,
        );
        std::fs::create_dir_all(root.join("mutants/02-0349a0d1-20261222T0900")).expect("made");
        put(root, "mutants/notes", "a file");
        put(
            root,
            "mutants/03-0349a0d1-20261222T1000",
            "a file named as a run",
        );

        let snapshot = read(root).expect("read");
        let names: Vec<&str> = snapshot
            .corpus
            .iter()
            .map(|input| input.name.as_str())
            .collect();
        assert_eq!(names, ["id-0", "id-1", "id:000001,src:000000"]);
        assert_eq!(
            snapshot.corpus[2].file(),
            "corpus/read_tar/id:000001,src:000000"
        );
        assert_eq!(snapshot.corpus[0].size, 7);
        assert_eq!(snapshot.crashes.len(), 1);
        assert_eq!(snapshot.crashes[0].bytes().expect("its bytes"), b"crash");
        assert_eq!(snapshot.campaigns.len(), 1);
        assert_eq!(snapshot.runs.len(), 3);
        let missed = mutants::read("crates/a/src/x.rs:1:2: replace + with -\n").expect("read");
        let caught = mutants::read("crates/a/src/x.rs:3:2: replace - with +\n").expect("read");
        assert_eq!(
            snapshot.runs[0].outcome,
            Outcome::Tested {
                ended: "2026-12-09T06:06:29Z".parse().expect("a time"),
                tested: [missed.clone(), caught].concat(),
                missed,
                unviable: Vec::new(),
                timeout: Vec::new(),
            }
        );
        assert_eq!(
            snapshot.runs[1].outcome,
            Outcome::BaselineFailed {
                summary: "Failure".to_owned(),
                ended: None,
            }
        );
        assert_eq!(
            snapshot.runs[2].outcome,
            Outcome::Unfinished("it left no outcomes.json".to_owned())
        );
        let passed_over = snapshot.passed_over.join("\n");
        for said in [
            "open.tsv: no target's directory",
            "Edit: no target's directory",
            "sub: no input's file",
            "id:000000,sig:06: no input's file",
            "notes: \"notes\" is none of",
            "03-0349a0d1-20261222T1000: no run's directory",
        ] {
            assert!(passed_over.contains(said), "{said} in {passed_over}");
        }
    }

    /// Partition of the runs that tested nothing readable: outcomes out of
    /// form, without an end, or a list out of form.
    #[test]
    fn a_run_whose_outcomes_do_not_read_is_unfinished() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        put(root, "mutants/00-d3e45266-20261209T0606/outcomes.json", "{");
        put(
            root,
            "mutants/01-d3e45266-20261209T0706/outcomes.json",
            r#"{"outcomes":[{"scenario":"Baseline","summary":"Success"}]}"#,
        );
        put(
            root,
            "mutants/02-d3e45266-20261209T0806/outcomes.json",
            PASSED,
        );
        put(
            root,
            "mutants/02-d3e45266-20261209T0806/timeout.txt",
            "no mutant\n",
        );
        let snapshot = read(root).expect("read");
        let said: Vec<String> = snapshot
            .runs
            .iter()
            .map(|run| format!("{:?}", run.outcome))
            .collect();
        assert!(
            said[0].starts_with("Unfinished(\"its outcomes.json: the text is no outcomes"),
            "{said:?}"
        );
        assert_eq!(said[1], "Unfinished(\"its outcomes.json says no end\")");
        assert!(
            said[2].starts_with("Unfinished(\"its timeout.txt: line 1"),
            "{said:?}"
        );
    }

    /// A line of the sanitizers' record, a run that completed.
    const RECORDED: &str = "2026-12-25T03:10:00Z\t46b25c9926\taddress\taddress-46b25c9926ab-20261225T0100\tcompleted\n";

    /// Verifies: REQ-CI-792. Technique: equivalence partitioning of a
    /// sanitizer's run as the results hold it -- completed with its finds,
    /// with none left, with no directory, with finds out of form; failed --
    /// and a record out of form. Oracle: the layout of the module's
    /// documentation; a run's finds read only where it completed, and why
    /// not said otherwise.
    #[test]
    fn a_sanitizer_s_run_reads_as_its_record_and_finds() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let line = |run: &str, ended: &str| {
            format!("2026-12-25T03:10:00Z\t46b25c9926\taddress\t{run}\t{ended}\n")
        };
        put(
            root,
            "sanitizers.tsv",
            &[
                line("judged", "completed"),
                line("unjudged", "completed"),
                line("gone", "completed"),
                line("misjudged", "completed"),
                line("stopped", "failed"),
            ]
            .concat(),
        );
        put(
            root,
            "sanitizers/judged/finds.tsv",
            "address\tstack-overflow\tcrates/a/src/lib.rs:3\trust\ta\t2026-12-25\t46b25c9926\tstack-overflow\n",
        );
        put(root, "sanitizers/unjudged/atomos-syscall/report.1", "");
        put(root, "sanitizers/misjudged/finds.tsv", "address\n");
        put(root, "sanitizers/stopped/finds.tsv", "x\n");
        let snapshot = read(root).expect("read");
        let said: Vec<(&str, Result<usize, String>)> = snapshot
            .sanitizer_runs
            .iter()
            .map(|run| {
                (
                    run.record.run.as_str(),
                    run.finds
                        .as_ref()
                        .map(Vec::len)
                        .map_err(|why| atomos_error::said(why)),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                ("judged", Ok(1)),
                ("unjudged", Err("it left no finds.tsv".to_owned())),
                (
                    "gone",
                    Err("the results hold no directory of it".to_owned())
                ),
                (
                    "misjudged",
                    Err(
                        "its finds.tsv: line 1: has no column `kind`: write it, a tab before it"
                            .to_owned()
                    )
                ),
                ("stopped", Err("it did not run every unit".to_owned())),
            ]
        );
        put(root, "sanitizers.tsv", "x\n");
        let error = read(root).expect_err("refused");
        assert!(
            atomos_error::said(&error)
                .contains("sanitizers.tsv is no record of the sanitizers' runs")
        );
    }

    /// Boundary: an empty directory holds nothing; none at all is an
    /// error, not an empty result; a campaigns' record out of form is an
    /// error naming it.
    #[test]
    fn nothing_reads_as_nothing_and_a_bad_record_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let snapshot = read(directory.path()).expect("read");
        assert_eq!(snapshot.corpus, []);
        assert_eq!(snapshot.runs, []);
        let error = read(&directory.path().join("absent")).expect_err("no results");
        assert!(atomos_error::said(&error).contains("absent could not be read"));
        put(directory.path(), "fuzzing.tsv", "x\n");
        let error = read(directory.path()).expect_err("refused");
        assert!(atomos_error::said(&error).contains("fuzzing.tsv is no record of campaigns"));
    }

    /// Partition of what cannot be read: a part of the layout that is a
    /// file where a directory belongs, a list that is no text, an input
    /// gone since it was listed -- each an error naming its path.
    #[test]
    fn what_cannot_be_read_is_an_error_naming_its_path() {
        let directory = tempfile::tempdir().expect("a directory");
        put(directory.path(), "corpus", "a file");
        let error = read(directory.path()).expect_err("refused");
        assert!(atomos_error::said(&error).contains("corpus could not be read"));

        let directory = tempfile::tempdir().expect("a directory");
        put(
            directory.path(),
            "mutants/00-d3e45266-20261209T0606/outcomes.json",
            PASSED,
        );
        let missed = directory
            .path()
            .join("mutants/00-d3e45266-20261209T0606/missed.txt");
        std::fs::write(&missed, b"\xff\xfe").expect("written");
        let error = read(directory.path()).expect_err("refused");
        assert!(atomos_error::said(&error).contains("missed.txt could not be read"));

        let gone = super::Input {
            kept: "corpus",
            target: "read_tar".to_owned(),
            name: "gone".to_owned(),
            size: 1,
            path: directory.path().join("gone"),
        };
        assert!(
            atomos_error::said(&gone.bytes().expect_err("gone")).contains("gone could not be read")
        );
        let error = super::kind(&missed.join("x")).expect_err("no directory");
        assert!(atomos_error::said(&error).contains("missed.txt/x could not be read"));
    }

    /// Security (review of 2026-12-22, finding 8: the tables are mirrored
    /// publicly, and a link planted among the results would read a file of
    /// the host into them): partition of where a link can stand -- an
    /// input, a target's directory, a part of the layout, the campaigns'
    /// record, a run's outcomes and each of its lists, a run's directory.
    /// Each is refused, an error naming the link; the file it points at is
    /// read by no part. Oracle: the secret's text, said nowhere.
    #[test]
    fn a_link_among_the_results_is_refused_and_never_followed() {
        let outside = tempfile::tempdir().expect("a directory");
        let secret = outside.path().join("secret");
        std::fs::write(&secret, "a host's secret\n").expect("written");
        let away = outside.path().to_owned();
        let run = "mutants/00-d3e45266-20261209T0606";
        for (planted, to) in [
            ("corpus/read_tar/id-0", &secret),
            ("crashes/edit/171632ed0d035c99", &secret),
            ("crashes/edit", &away),
            ("corpus", &away),
            ("mutants", &away),
            ("fuzzing.tsv", &secret),
            (&format!("{run}/outcomes.json"), &secret),
            (&format!("{run}/missed.txt"), &secret),
            (&format!("{run}/caught.txt"), &secret),
            (&format!("{run}/timeout.txt"), &secret),
            (&format!("{run}/unviable.txt"), &secret),
            ("mutants/01-d3e45266-20261209T0706", &away),
            ("sanitizers.tsv", &secret),
            ("sanitizers", &away),
            ("sanitizers/address-46b25c9926ab-20261225T0100", &away),
            (
                "sanitizers/address-46b25c9926ab-20261225T0100/finds.tsv",
                &secret,
            ),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let root = directory.path();
            put(root, &format!("{run}/outcomes.json"), PASSED);
            put(root, "sanitizers.tsv", RECORDED);
            put(
                root,
                "sanitizers/address-46b25c9926ab-20261225T0100/finds.tsv",
                "",
            );
            let link = root.join(planted);
            std::fs::create_dir_all(link.parent().expect("a parent")).expect("made");
            if link.is_dir() {
                std::fs::remove_dir_all(&link).expect("removed");
            } else if link.exists() {
                std::fs::remove_file(&link).expect("removed");
            }
            std::os::unix::fs::symlink(to, &link).expect("linked");
            let error = read(root).expect_err(planted);
            let said = atomos_error::said(&error);
            assert!(
                said.ends_with(&format!(
                    "{} is a link or no plain file, which an import reads none of",
                    link.display()
                )),
                "{planted}: {said}"
            );
            assert!(!said.contains("a host's secret"), "{said}");
        }
    }

    /// Security (review of 2026-12-22, finding 8): a file put in the place
    /// of the plain file looked at, between the look and the opening, is
    /// refused as a link is -- by its device and inode, the oracle; the
    /// file looked at itself is held.
    #[test]
    fn a_file_put_in_another_s_place_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        put(directory.path(), "looked", "a");
        put(directory.path(), "opened", "b");
        let metadata =
            |name: &str| std::fs::symlink_metadata(directory.path().join(name)).expect("looked at");
        let path = directory.path().join("looked");
        assert!(super::held(&path, &metadata("looked"), &metadata("looked")).is_ok());
        let error =
            super::held(&path, &metadata("looked"), &metadata("opened")).expect_err("swapped");
        assert!(
            atomos_error::said(&error)
                .ends_with("looked is a link or no plain file, which an import reads none of")
        );
        assert!(
            super::held(
                &path,
                &std::fs::symlink_metadata(directory.path()).expect("looked at"),
                &metadata("looked")
            )
            .is_err(),
            "a directory is no plain file"
        );
    }

    /// Boundary: a run's outcomes or a list that is a directory, not a
    /// file, leaves the run unfinished, said.
    #[test]
    fn a_run_whose_outcomes_or_list_is_no_file_is_unfinished() {
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        std::fs::create_dir_all(root.join("mutants/00-d3e45266-20261209T0606/outcomes.json"))
            .expect("made");
        put(
            root,
            "mutants/01-d3e45266-20261209T0706/outcomes.json",
            PASSED,
        );
        std::fs::create_dir_all(root.join("mutants/01-d3e45266-20261209T0706/missed.txt"))
            .expect("made");
        std::fs::create_dir_all(root.join("fuzzing.tsv")).expect("made");
        let snapshot = read(root).expect("read");
        assert_eq!(snapshot.campaigns, []);
        assert_eq!(
            snapshot
                .runs
                .iter()
                .map(|run| run.outcome.clone())
                .collect::<Vec<_>>(),
            [
                Outcome::Unfinished("its outcomes.json is no file".to_owned()),
                Outcome::Unfinished("its missed.txt is no file".to_owned()),
            ]
        );
    }
    /// Verifies: REQ-CI-328. Technique: error guessing. Oracle: the
    /// results' layout -- a mutation record out of its form is refused,
    /// named by its path, never read as no parts.
    #[test]
    fn a_mutation_record_out_of_its_form_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::write(directory.path().join("mutation.tsv"), "no run\n").expect("written");
        assert!(matches!(
            super::read(directory.path()),
            Err(super::Error::Parts { .. })
        ));
    }
}
