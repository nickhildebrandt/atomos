// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask unicode regenerate --files <DIRECTORY>`: the files of the
//! Unicode Character Database the width table is made from (archreview
//! R26-9, REQ-OUT-4), taken into the tree from where they were fetched by
//! hand from www.unicode.org.
//!
//! `sources.tsv`, beside the files in
//! `atomos_conformance::character_database::DIRECTORY`, names each file,
//! where Unicode publishes it, its SHA-256 as published, and its SHA-256 as
//! the tree holds it. The step reads each file from the directory it is
//! given and checks it against its published digest before a line of it is
//! used; only when every one agrees does it write each file as the tree
//! holds it (`atomos_conformance::character_database::held`: as published,
//! or without the comments after its data), record each held digest, and
//! write the width table again from them. A new version of Unicode is its
//! rows' places and published digests changed by hand, then this step.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::{Argument, Command, Example, Flag, Invocation, Kind, Relation};
use atomos_conformance::character_database::{DIRECTORY, held};

use crate::process::Program;
use crate::task::grammar::TASK_EXITS;
use crate::task::{Misread, required};

/// `--files`: the directory the database's files were fetched into.
pub static FILES: Flag = Flag::long(
    "files",
    "the directory the database's files were fetched into, as sources.tsv names them",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `unicode regenerate`: the database's files taken in, and the width table
/// written from them.
pub static REGENERATE: Command = Command {
    description: "Checks each file sources.tsv names, fetched by hand from www.unicode.org into \
                  the directory named, against its SHA-256 as published; only where every one \
                  agrees writes each as the tree holds it, records each held SHA-256, and \
                  writes the width table again from them.",
    flags: &[&FILES],
    relations: &[Relation::AtLeastOne(&[&FILES])],
    examples: &[Example {
        line: "cargo xtask unicode regenerate --files ~/ucd-18.0.0",
        says: "Unicode 18.0.0's files taken in from where they were fetched",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "regenerate",
        "Take in the database's files, checked, and write the width table",
    )
};

/// The noun `unicode`.
pub static UNICODE: Command = Command {
    commands: &[&REGENERATE],
    ..Command::named(
        "unicode",
        "The Unicode Character Database the width table is made from",
    )
};

/// The record of the files, in [`DIRECTORY`].
pub const SOURCES: &str = "sources.tsv";

/// How long `sha256sum` may take over the files.
const SUMMING: Duration = Duration::from_mins(2);

/// The program that says the files' SHA-256: coreutils', as the secrets
/// stage's digest (ci/tools.tsv); the driver chooses no cryptography of its
/// own (CONTRIBUTING §4).
const SUMMER: &str = "sha256sum";

/// Why the files could not be taken in.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory the task was started in could not be read.
    #[error("the working directory could not be read")]
    Unplaced(#[source] std::io::Error),
    /// The repository could not be found.
    #[error(transparent)]
    Repository(#[from] crate::repository::Error),
    /// A file could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file could not be written.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A line of the record is not a file, its place and its two SHA-256.
    #[error("{SOURCES} holds a line that is not a file, its place, and its two SHA-256")]
    Malformed(#[source] atomos_tsv::Refused),
    /// A row of the record could not be written again.
    #[error("{SOURCES} could not be written again with the digests as held")]
    Unrecorded(#[source] atomos_tsv::Unwritable),
    /// A file fetched is not the one Unicode published.
    #[error(
        "{file} is not the file Unicode published: its SHA-256 is {found}, and {SOURCES} records \
         {recorded}; fetch it again from {place}"
    )]
    Digest {
        /// The file.
        file: String,
        /// Where Unicode publishes it.
        place: String,
        /// The published digest the record holds.
        recorded: String,
        /// The fetched file's.
        found: String,
    },
    /// A file fetched is not text.
    #[error("{file} is not UTF-8")]
    Unreadable {
        /// The file.
        file: String,
    },
    /// `sha256sum` failed, or said no digest of a file.
    #[error("sha256sum gave no digest of the files: {said}")]
    Unsummed {
        /// What it said.
        said: String,
    },
    /// `sha256sum` could not be started or waited for.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
    /// The width table could not be written again.
    #[error(transparent)]
    Table(#[from] crate::task::Error),
}

/// A row of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    /// The file's name.
    file: String,
    /// Where Unicode publishes it.
    place: String,
    /// Its SHA-256 as published.
    published: String,
    /// Its SHA-256 as held.
    held: String,
}

/// `cargo xtask unicode regenerate --files <DIRECTORY>`, run in the
/// repository the working directory is in: 0 where every file was taken
/// in, 1 otherwise.
pub(crate) fn run(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = crate::task::output(invocation);
    let fetched: PathBuf = required(invocation, &FILES)?;
    let root = std::env::current_dir()
        .map_err(Error::Unplaced)
        .and_then(|here| Ok(crate::repository::root(&here)?));
    Ok(match root.and_then(|root| taken(&root, &fetched)) {
        Ok(written) => {
            for path in &written {
                output.relayed(format!("written {path}\n"));
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    })
}

/// The files fetched into `fetched` taken into the repository at `root`:
/// each checked against its published SHA-256, then written as the tree
/// holds it, its held SHA-256 recorded, and the width table written again.
/// The paths written, from the root.
///
/// # Errors
///
/// The record does not read, a file fetched is missing, not UTF-8 or not
/// the one published -- in which case nothing is written -- or a file
/// cannot be written.
pub fn taken(root: &Path, fetched: &Path) -> Result<Vec<String>, Error> {
    let directory = root.join(DIRECTORY);
    let record_path = directory.join(SOURCES);
    let record = read_text(&record_path)?;
    let rows = rows(&record)?;
    let names: Vec<String> = rows.iter().map(|row| row.file.clone()).collect();
    let mut texts = Vec::with_capacity(rows.len());
    for (row, found) in rows.iter().zip(digests(fetched, &names)?) {
        if found != row.published {
            return Err(Error::Digest {
                file: row.file.clone(),
                place: row.place.clone(),
                recorded: row.published.clone(),
                found,
            });
        }
        let bytes = read_bytes(&fetched.join(&row.file))?;
        let text = String::from_utf8(bytes).map_err(|_| Error::Unreadable {
            file: row.file.clone(),
        })?;
        texts.push(held(&row.file, &text));
    }
    let mut written = Vec::new();
    for (row, text) in rows.iter().zip(&texts) {
        let path = directory.join(&row.file);
        if read_bytes(&path).ok().as_deref() != Some(text.as_bytes()) {
            write(&path, text.as_bytes())?;
            written.push(format!("{DIRECTORY}{}", row.file));
        }
    }
    let held_digests = digests(&directory, &names)?;
    let recorded = recorded(&record, &rows, &held_digests)?;
    if recorded != record {
        write(&record_path, recorded.as_bytes())?;
        written.push(format!("{DIRECTORY}{SOURCES}"));
    }
    written.extend(crate::task::tabled(root)?);
    Ok(written)
}

/// The columns of a row of the record.
const SOURCES_FORM: atomos_tsv::Form<4> =
    atomos_tsv::Form::new(["file", "place", "published", "held"]);

/// The rows of the record `text`: its lines but the comments and blank
/// ones.
fn rows(text: &str) -> Result<Vec<Row>, Error> {
    SOURCES_FORM
        .rows(text)
        .map(|row| {
            let [file, place, published, held] = row.map_err(Error::Malformed)?.values;
            Ok(Row {
                file: file.to_owned(),
                place: place.to_owned(),
                published: published.to_owned(),
                held: held.to_owned(),
            })
        })
        .collect()
}

/// The record `text`, whose rows are `rows` ([`rows`]), with each row's
/// held digest the one of `held`, in the rows' order; its comments as they
/// are.
///
/// # Errors
///
/// [`Error::Unrecorded`]: a digest that is no column of a row.
fn recorded(text: &str, rows: &[Row], held: &[String]) -> Result<String, Error> {
    let mut rows = rows.iter().zip(held).peekable();
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        // A table's prose, as [`atomos_tsv::Form::rows`] passes it over.
        let prose = line.trim().is_empty() || line.starts_with('#');
        match rows.next_if(|_| !prose) {
            Some((row, held)) => out.push_str(
                &SOURCES_FORM
                    .write([&row.file, &row.place, &row.published, held])
                    .map_err(Error::Unrecorded)?,
            ),
            None => out.push_str(line),
        }
        out.push('\n');
    }
    Ok(out)
}

/// The SHA-256 of each of `names` in `directory`, in their order, as
/// [`SUMMER`] says them.
fn digests(directory: &Path, names: &[String]) -> Result<Vec<String>, Error> {
    digests_by(SUMMER, directory, names)
}

/// The SHA-256 of each of `names` in `directory`, in their order, as
/// `summer` says them, a line each in `sha256sum`'s form -- a name it
/// escapes begins its line with a backslash.
fn digests_by(summer: &str, directory: &Path, names: &[String]) -> Result<Vec<String>, Error> {
    for name in names {
        read_bytes(&directory.join(name))?;
    }
    let said = Program::new(summer)
        .arg("--")
        .args(names)
        .current_dir(directory)
        .output(SUMMING)?;
    let text = String::from_utf8_lossy(&said.output);
    let digests: Vec<String> = text
        .lines()
        .filter_map(|line| line.strip_prefix('\\').unwrap_or(line).get(..64))
        .map(str::to_owned)
        .collect();
    if !said.exit.success() || digests.len() != names.len() {
        return Err(Error::Unsummed {
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    Ok(digests)
}

/// The bytes of `path`.
fn read_bytes(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::Unread {
        path: path.to_owned(),
        source,
    })
}

/// The text of `path`.
fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Unread {
        path: path.to_owned(),
        source,
    })
}

/// `bytes` written to `path`.
fn write(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    std::fs::write(path, bytes).map_err(|source| Error::Unwritten {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};

    use atomos_arguments::{Asked as Read, Environment, Refusal};
    use atomos_conformance::character_database::{DIRECTORY, FILES, TABLE, generated};

    use super::{Error, SOURCES, digests_by, recorded, rows, taken};

    /// Verifies: REQ-CI-6087. Technique: partition (a record's prose, a
    /// blank line, rows; a held digest written and an empty one). Oracle:
    /// invariant (the record written again reads back as its rows with
    /// their held digests, its prose where it stood; a digest no column may
    /// hold is refused, never written).
    #[test]
    fn the_record_is_written_again_with_its_held_digests_and_its_prose_kept() {
        let text = "# The record.\na.txt\tp\t11\t11\n\n# more\nb.txt\tq\t22\t00\n";
        let read = rows(text).expect("read");
        let held = ["11".to_owned(), "33".to_owned()];
        let again = recorded(text, &read, &held).expect("written");
        assert_eq!(
            again,
            "# The record.\na.txt\tp\t11\t11\n\n# more\nb.txt\tq\t22\t33\n"
        );
        assert_eq!(rows(&again).expect("read again")[1].held, "33");
        assert!(matches!(
            recorded(text, &read, &["11".to_owned(), String::new()]),
            Err(Error::Unrecorded(atomos_tsv::Unwritable::Empty("held")))
        ));
    }

    /// What `line`, read by the driver's tree, names as the directory of
    /// the files fetched, or the reader's refusal.
    fn fetched(line: &str) -> Result<PathBuf, atomos_arguments::Error> {
        let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        )? {
            Read::Run(invocation) => Ok(crate::task::required(&invocation, &super::FILES)
                .expect("the tree and the reading agree")),
            other => panic!("{line}: {other:?}"),
        }
    }

    /// Verifies: REQ-OUT-4, CLI-020, CLI-024. Technique: partition (the
    /// directory in the flag's word or the next) and a refusal per kind
    /// (no directory, an empty one, an operand, a former spelling).
    /// Oracle: specification (the grammar of `unicode` as the module
    /// declares it, decision 0285).
    #[test]
    fn a_command_line_of_unicode_names_the_directory_fetched_into() {
        for line in [
            "unicode regenerate --files /tmp/ucd",
            "unicode regenerate --files=/tmp/ucd",
            "unicode regenerate --fi /tmp/ucd",
        ] {
            assert_eq!(fetched(line).expect(line), PathBuf::from("/tmp/ucd"));
        }
        let refusal = |line: &str| {
            let error = fetched(line).expect_err(line);
            assert_eq!(error.status, crate::task::USAGE, "{line}");
            error.refusal
        };
        assert_eq!(
            refusal("unicode regenerate"),
            Refusal::Missing(vec!["--files".to_owned()])
        );
        assert!(matches!(
            refusal("unicode regenerate --files="),
            Refusal::InvalidArgument { of, .. } if of == "--files"
        ));
        assert_eq!(
            refusal("unicode regenerate --files /a /b"),
            Refusal::ExtraOperand(OsString::from("/b"))
        );
        assert!(matches!(
            refusal("unicode /tmp/ucd"),
            Refusal::UnknownCommand { .. }
        ));
    }

    /// The five files as a fixture publishes them, in the order of
    /// `FILES`, each with its SHA-256 as published.
    const PUBLISHED: [(&str, &str); 5] = [
        (
            "# DerivedGeneralCategory-18.0.0.txt\n0000..001F ; Cc # controls\n",
            "c6298a4cc8e34a3a87cb59fa0a27c8828d448b63a1d12f67de8fcbb84aaa4197",
        ),
        (
            "# EastAsianWidth-18.0.0.txt\n4E00..4E01 ; W # CJK\n",
            "8051306ffeef08c6b24da67c92f121c97d1f14d968c7567977240166adaa39d1",
        ),
        (
            "# emoji-data.txt\n# Version: 18.0\n0023 ; Emoji # E0.0 [1] (#\u{fe0f}) hash sign\n\
             1F600 ; Emoji_Presentation  # E1.0 grinning\n",
            "5c910fedad820cc4d9d18f28d3465ac32c9ba8dd66965683f67293fe5b1ce73d",
        ),
        (
            "# HangulSyllableType-18.0.0.txt\n1160 ; V # jungseong\n",
            "de27c3b13f3a9461424bf2b10de97a063b40159a6ca882dd0f455807475a2bf0",
        ),
        (
            "# DerivedCoreProperties-18.0.0.txt\n200B ; Default_Ignorable_Code_Point # ZWSP\n",
            "8713a62d1061472da0c85e737c5f5e23b14a373a000ce181892b394ae186daf2",
        ),
    ];

    /// emoji-data.txt as the tree holds it, and its SHA-256.
    const EMOJI_HELD: (&str, &str) = (
        "# emoji-data.txt\n# Version: 18.0\n0023 ; Emoji\n1F600 ; Emoji_Presentation\n",
        "6550dba055d918040fe41763eddeada69ee733caa20c2655898d611440a01ba6",
    );

    /// A repository at `root` whose record names the five files, each held
    /// digest `stale`; and the files fetched into `fetched`.
    fn laid(root: &Path, fetched: &Path, stale: &str) {
        let directory = root.join(DIRECTORY);
        std::fs::create_dir_all(&directory).expect("made");
        std::fs::create_dir_all(fetched).expect("made");
        let mut record = "# The record.\n".to_owned();
        for (file, (text, digest)) in FILES.iter().zip(PUBLISHED) {
            let _ = writeln!(
                record,
                "{file}\thttps://www.unicode.org/Public/18.0.0/ucd/{file}\t{digest}\t{stale}"
            );
            std::fs::write(fetched.join(file), text).expect("written");
        }
        std::fs::write(directory.join(SOURCES), record).expect("written");
        std::fs::create_dir_all(root.join(TABLE).parent().expect("a directory")).expect("made");
    }

    /// Verifies: REQ-OUT-4. Technique: scenario (the five files fetched as
    /// published, emoji-data.txt among them with a variation selector in a
    /// comment). Oracle: reference (the digests sha256sum is checked
    /// against were computed apart, and the table is the generator's).
    #[test]
    fn the_files_fetched_are_taken_in_as_held_their_digests_recorded() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, fetched) = (
            directory.path().join("tree"),
            directory.path().join("fetched"),
        );
        laid(&root, &fetched, "stale");
        let written = taken(&root, &fetched).expect("taken in");
        assert_eq!(
            written.len(),
            7,
            "five files, the record and the table: {written:?}"
        );
        let held =
            |file: &str| std::fs::read_to_string(root.join(DIRECTORY).join(file)).expect("held");
        for (file, (text, _)) in FILES.iter().zip(PUBLISHED) {
            let expected = if *file == "emoji-data.txt" {
                EMOJI_HELD.0
            } else {
                text
            };
            assert_eq!(held(file), expected, "{file}");
        }
        let record = held(SOURCES);
        for (file, (_, digest)) in FILES.iter().zip(PUBLISHED) {
            let as_held = if *file == "emoji-data.txt" {
                EMOJI_HELD.1
            } else {
                digest
            };
            let row = format!(
                "{file}\thttps://www.unicode.org/Public/18.0.0/ucd/{file}\t{digest}\t{as_held}\n"
            );
            assert!(record.contains(&row), "{row} in {record}");
        }
        assert!(record.starts_with("# The record.\n"), "{record}");
        let texts = FILES.map(held);
        assert_eq!(
            std::fs::read_to_string(root.join(TABLE)).expect("the table"),
            generated(texts.each_ref().map(String::as_str)).expect("a table")
        );
        assert_eq!(
            taken(&root, &fetched).expect("again"),
            Vec::<String>::new(),
            "nothing new"
        );
    }

    /// Verifies: REQ-OUT-4. Technique: fault injection (a fetched file one
    /// byte off, one missing, a record line of three fields). Oracle:
    /// specification (refused before anything is written).
    #[test]
    fn a_file_that_is_not_the_published_one_is_refused_and_nothing_written() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, fetched) = (
            directory.path().join("tree"),
            directory.path().join("fetched"),
        );
        laid(&root, &fetched, "stale");
        std::fs::write(
            fetched.join("EastAsianWidth.txt"),
            "# EastAsianWidth-18.0.0.txt\n",
        )
        .expect("written");
        let refused = taken(&root, &fetched).expect_err("refused");
        assert!(
            matches!(&refused, Error::Digest { file, .. } if file == "EastAsianWidth.txt"),
            "{refused:?}"
        );
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("fetch it again from https://www.unicode.org/"),
            "{said}"
        );
        assert!(!root.join(DIRECTORY).join("EastAsianWidth.txt").exists());
        assert!(!root.join(TABLE).exists());
        std::fs::remove_file(fetched.join("EastAsianWidth.txt")).expect("removed");
        assert!(matches!(taken(&root, &fetched), Err(Error::Unread { .. })));
        let record = root.join(DIRECTORY).join(SOURCES);
        std::fs::write(&record, "emoji-data.txt\tplace\tdigest\n").expect("written");
        assert!(matches!(
            taken(&root, &fetched),
            Err(Error::Malformed(atomos_tsv::Refused { line: 1, .. }))
        ));
        std::fs::write(fetched.join("emoji-data.txt"), b"\xff").expect("written");
        std::fs::write(
            &record,
            "emoji-data.txt\tplace\t\
             a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89\tstale\n",
        )
        .expect("written");
        assert!(matches!(
            taken(&root, &fetched),
            Err(Error::Unreadable { .. })
        ));
    }
    /// Verifies: REQ-OUT-4. Technique: fault injection (a digest program
    /// that fails, one that says nothing, a repository without the record,
    /// and a held file's place taken by a directory). Oracle:
    /// specification (each refused, named).
    #[test]
    fn a_step_that_cannot_sum_read_or_write_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, fetched) = (
            directory.path().join("tree"),
            directory.path().join("fetched"),
        );
        laid(&root, &fetched, "stale");
        let names = vec!["EastAsianWidth.txt".to_owned()];
        for summer in ["false", "true"] {
            assert!(
                matches!(
                    digests_by(summer, &fetched, &names),
                    Err(Error::Unsummed { .. })
                ),
                "{summer}"
            );
        }
        let held = root.join(DIRECTORY).join("EastAsianWidth.txt");
        std::fs::create_dir_all(&held).expect("made");
        assert!(matches!(
            taken(&root, &fetched),
            Err(Error::Unwritten { path, .. }) if path == held
        ));
        std::fs::remove_file(root.join(DIRECTORY).join(SOURCES)).expect("removed");
        assert!(matches!(
            taken(&root, &fetched),
            Err(Error::Unread { path, .. }) if path.ends_with(SOURCES)
        ));
    }
}
