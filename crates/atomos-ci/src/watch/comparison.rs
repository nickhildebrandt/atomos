// SPDX-License-Identifier: Apache-2.0

//! The records of an adopted upstream held to the upstream once, and again
//! only when what they were held to changed (A54-1, its third point): each
//! comparison that passed is kept by its fingerprint in the job's state,
//! [`COMPARED`], and the next run that would make the same comparison takes
//! it as passed. A fingerprint is the SHA-256 of everything the comparison
//! reads -- the records `ci/adopted/` and the crates' attributions keep,
//! what is followed, and every file of the upstream's at that version by
//! its path and digest, which a `.crate` held to its checksum fixes -- and
//! of the comparison's own edition, [`EDITION`]; so a record written anew,
//! a release followed anew, a tag that moved, or a stricter comparison is
//! compared again. A comparison that found something is kept by none: it
//! is made again, and its item found again, each run until it passes.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::survey::Watched;
use super::upstreams::Files;

/// The file of the comparisons that passed, in the job's state.
pub const COMPARED: &str = "compared.tsv";

/// The comparison's edition: raised by each change of what the survey's
/// comparison judges, so that no comparison an older edition passed stands
/// for one of the new.
pub const EDITION: &str = "1";

/// The head of the file of comparisons that passed.
const HEAD: &str =
    "# The comparisons of adopted upstreams' records that passed, one fingerprint a line.\n";

/// The comparisons a run holds as passed and those it found passed.
#[derive(Debug, Default)]
pub struct Comparisons {
    held: BTreeSet<String>,
    passed: RefCell<BTreeSet<String>>,
}

impl Comparisons {
    /// The comparisons the file `text` keeps: one SHA-256 a line, beside
    /// blank lines and comments. A file that holds a line of another form
    /// holds none: every upstream is compared again, and no line it holds
    /// skips a comparison.
    #[must_use]
    pub fn read(text: &str) -> Self {
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        let held = if lines.iter().all(|line| is_fingerprint(line)) {
            lines.into_iter().map(str::to_owned).collect()
        } else {
            BTreeSet::new()
        };
        Self {
            held,
            passed: RefCell::new(BTreeSet::new()),
        }
    }

    /// The file of the comparisons this run found passed, those it took as
    /// passed among them: the next run's.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = HEAD.to_owned();
        for fingerprint in self.passed.borrow().iter() {
            let _ = writeln!(text, "{fingerprint}");
        }
        text
    }
}

/// Whether `text` is a fingerprint: 64 lower-case hexadecimal digits.
fn is_fingerprint(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The fingerprint of the comparison of `watched`'s records with `files`,
/// the upstream's at the version followed: every value it reads written
/// with its length before it, so that no two inputs write one text.
#[must_use]
pub fn fingerprint(watched: &Watched, files: &Files) -> String {
    let mut text = String::new();
    let mut field = |value: &str| {
        let _ = write!(text, "{}:{value};", value.len());
    };
    let source = watched.source_name();
    for value in [
        EDITION,
        watched.directory.as_str(),
        watched.name.as_str(),
        source.as_str(),
        watched.follows.as_str(),
        watched.checksum.as_deref().unwrap_or_default(),
    ] {
        field(value);
    }
    field("kept");
    for (path, digest) in &watched.kept {
        field(path);
        field(digest);
    }
    field("units");
    for unit in &watched.units {
        field(unit);
    }
    field("names");
    for (path, item, _) in &watched.mapped.names {
        field(path);
        field(item);
    }
    field("files");
    for (path, file) in files {
        field(path);
        field(&file.digest);
    }
    crate::digest::of_bytes(text.as_bytes())
}

/// What `compare` -- the comparison of `watched`'s records with `files` --
/// finds wrong, made only where `comparisons` holds no pass of the same
/// fingerprint, and remembered there where it finds nothing; made always
/// where no comparisons are kept.
pub fn compared(
    watched: &Watched,
    files: &Files,
    comparisons: Option<&Comparisons>,
    compare: impl FnOnce() -> Vec<String>,
) -> Vec<String> {
    let Some(comparisons) = comparisons else {
        return compare();
    };
    let print = fingerprint(watched, files);
    if comparisons.held.contains(&print) {
        comparisons.passed.borrow_mut().insert(print);
        return Vec::new();
    }
    let problems = compare();
    if problems.is_empty() {
        comparisons.passed.borrow_mut().insert(print);
    }
    problems
}

#[cfg(test)]
mod tests {
    //! The comparison made once and taken as passed by the next run while
    //! nothing it reads changed; the oracle is A54-1's third point.

    use std::cell::Cell;
    use std::collections::BTreeMap;

    use atomos_cargo_workspace::origin::{Kind, Source};
    use atomos_conformance::origin::Mapped;

    use super::{Comparisons, compared, fingerprint};
    use crate::watch::survey::Watched;
    use crate::watch::upstreams::{File, Files};

    fn watched() -> Watched {
        Watched {
            directory: "crates/atomos-a".to_owned(),
            kind: Kind::Adopted,
            name: "lib".to_owned(),
            source: Source::CratesIo,
            follows: "1.0.0".to_owned(),
            checksum: Some("c".repeat(64)),
            kept: [("src/a.rs".to_owned(), "1".repeat(64))].into(),
            units: vec!["src/a.rs".to_owned()],
            generators: Vec::new(),
            mapped: Mapped::default(),
        }
    }

    fn files(digest: &str) -> Files {
        [(
            "src/a.rs".to_owned(),
            File {
                digest: digest.to_owned(),
                bytes: Vec::new(),
            },
        )]
        .into()
    }

    /// Verifies: REQ-DEP-294.
    /// Technique: state-transition -- a first run compares and keeps the
    /// pass; a second, reading what the first wrote, makes no comparison and
    /// keeps the pass again; a record written anew is compared again; a
    /// comparison that finds something is kept by none; a run that keeps
    /// no comparisons compares each time.
    #[test]
    fn a_comparison_that_passed_is_not_made_again_until_what_it_reads_changes() {
        let made = Cell::new(0);
        let passes = || {
            made.set(made.get() + 1);
            Vec::new()
        };
        let (watched, files) = (watched(), files(&"1".repeat(64)));
        let first = Comparisons::default();
        assert_eq!(
            compared(&watched, &files, Some(&first), passes),
            Vec::<String>::new()
        );
        assert_eq!(made.get(), 1);
        let kept = first.written();
        assert!(kept.contains(&fingerprint(&watched, &files)), "{kept}");
        let second = Comparisons::read(&kept);
        assert_eq!(
            compared(&watched, &files, Some(&second), passes),
            Vec::<String>::new()
        );
        assert_eq!(made.get(), 1);
        assert_eq!(second.written(), kept);
        // A record written anew: compared again.
        let mut anew = watched.clone();
        anew.units.push("src/b.rs".to_owned());
        let third = Comparisons::read(&kept);
        compared(&anew, &files, Some(&third), passes);
        assert_eq!(made.get(), 2);
        // A comparison that finds something: made, and kept by none.
        let fourth = Comparisons::read(&Comparisons::default().written());
        let fails = || vec!["src/a.rs is not as 1.0.0 has it".to_owned()];
        assert_eq!(compared(&watched, &files, Some(&fourth), fails).len(), 1);
        assert_eq!(fourth.written(), Comparisons::default().written());
        compared(&watched, &files, None, passes);
        compared(&watched, &files, None, passes);
        assert_eq!(made.get(), 4);
    }

    /// Verifies: REQ-DEP-294.
    /// Technique: partition -- each value the comparison reads moves the
    /// fingerprint; two paths that would write one text unseparated do
    /// not share one; a file of another form holds no comparison.
    #[test]
    fn every_value_the_comparison_reads_moves_its_fingerprint() {
        let base = (watched(), files(&"1".repeat(64)));
        let print = |(watched, files): &(Watched, Files)| fingerprint(watched, files);
        let mut variants: Vec<(Watched, Files)> = Vec::new();
        let each: [fn(&mut Watched); 8] = [
            |watched: &mut Watched| watched.directory.push('x'),
            |watched: &mut Watched| watched.name.push('x'),
            |watched: &mut Watched| watched.source = Source::Git("https://x".to_owned()),
            |watched: &mut Watched| watched.follows.push('x'),
            |watched: &mut Watched| watched.checksum = None,
            |watched: &mut Watched| {
                watched.kept.insert("src/b.rs".to_owned(), "2".repeat(64));
            },
            |watched: &mut Watched| watched.units.clear(),
            |watched: &mut Watched| {
                watched
                    .mapped
                    .names
                    .push(("src/a.rs".to_owned(), "a".to_owned(), None));
            },
        ];
        for change in each {
            let mut changed = base.clone();
            change(&mut changed.0);
            variants.push(changed);
        }
        variants.push((base.0.clone(), files(&"2".repeat(64))));
        let mut prints: BTreeMap<String, usize> = BTreeMap::new();
        for (number, variant) in variants.iter().enumerate() {
            prints.insert(print(variant), number);
        }
        assert_eq!(prints.len(), variants.len());
        assert!(!prints.contains_key(&print(&base)));
        // One file whose path holds another's line, against the two.
        let mut two = base.clone();
        two.1.insert(
            "src/b.rs".to_owned(),
            File {
                digest: "2".repeat(64),
                bytes: Vec::new(),
            },
        );
        let mut one = base.clone();
        one.1 = [(
            format!("src/a.rs:64:{};8:src/b.rs", "1".repeat(64)),
            File {
                digest: "2".repeat(64),
                bytes: Vec::new(),
            },
        )]
        .into();
        assert_ne!(print(&two), print(&one));
        // A file with a line of another form holds nothing.
        let kept = format!("{}\n", print(&base));
        assert!(Comparisons::read(&kept).held.contains(&print(&base)));
        assert!(
            Comparisons::read(&format!("{kept}not a fingerprint\n"))
                .held
                .is_empty()
        );
    }
}
