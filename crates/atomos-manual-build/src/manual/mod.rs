// SPDX-License-Identifier: Apache-2.0

//! The atomos Manual (decision 0070): `manual/`, built by mdBook as a
//! library into HTML, with the command reference and the manual pages
//! rendered from the command line's own grammar.
//!
//! What is written by hand is in `manual/src/`; what can be generated is
//! generated when the book is built and never committed -- the command
//! reference, the glossary's entries, the configuration reference once its
//! generator has the configuration's types to read -- so that no copy of
//! generated text can be edited by hand and drift. The checks are the
//! manual's rules in CONTRIBUTING §8a, each with what it holds.

mod book;
mod commands;
mod configuration;
pub(crate) mod contrast;
mod diagrams;
mod directives;
pub(crate) mod links;
mod notices;
mod pages;
mod pictures;
mod structure;
pub(crate) mod terminology;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use atomos_output::{Output, Summary};

#[cfg(test)]
pub(crate) use diagrams::tests::{RECIPED, rendered_for};
#[cfg(test)]
pub(crate) use pictures::tests::{LISTED, workspace as pictured};

/// The manual's sources: `book.toml`, `src/`, the theme, the listings.
pub(crate) const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual");

/// The file a build of the manual leaves in the directory it built into:
/// what the website, which is built with the manual (CONTRIBUTING §8b),
/// takes as the sign that a directory holds one.
pub(crate) const BUILT: &str = book::MARK;

/// What the manual's tasks fail with.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// A file of the manual that could not be read or written.
    #[error("{doing} {}", path.display())]
    File {
        /// What was being done: `reading`, `writing`.
        doing: &'static str,
        /// The file.
        path: PathBuf,
        /// Why it could not be.
        #[source]
        source: std::io::Error,
    },
    /// What the checks found, a line each, with the page and the rule.
    #[error("the manual breaks {} of its rules (CONTRIBUTING §8a):\n  {}", .0.len(), .0.join("\n  "))]
    Faults(Vec<String>),
    /// mdBook refused to load or to build the book, with what it said.
    #[error("mdBook: {0}")]
    Book(String),
    /// This program is in no target directory cargo built it into, or not
    /// in the one `CARGO_TARGET_DIR` names.
    #[error(
        "{} is in no target directory cargo built it into: {why}; run the tasks as `cargo xtask`",
        program.display()
    )]
    Target {
        /// This program, as the system names it.
        program: PathBuf,
        /// Why it is in none.
        why: String,
    },
    /// A destination the build would empty that is not its own to empty.
    #[error("the manual is not built into {}: {why}", path.display())]
    Destination {
        /// The destination, as it was named.
        path: PathBuf,
        /// Why not.
        why: &'static str,
    },
}

/// A file read, or the error that names it.
fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::File {
        doing: "reading",
        path: path.to_owned(),
        source,
    })
}

/// A file written, its directory made first, or the error that names it.
fn write(path: &Path, contents: &[u8]) -> Result<(), Error> {
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory).map_err(|source| Error::File {
            doing: "making",
            path: directory.to_owned(),
            source,
        })?;
    }
    std::fs::write(path, contents).map_err(|source| Error::File {
        doing: "writing",
        path: path.to_owned(),
        source,
    })
}

/// `cargo xtask manual build`: the HTML of the manual in `source`, into
/// `into`, emptied first where it is the build's own or within `target`,
/// cargo's target directory.
pub(crate) fn build(
    source: &Path,
    into: &Path,
    target: &Path,
    output: &Output,
) -> Result<(), Error> {
    let route = output.route("Build the manual");
    let step = route.add(format!("Build the pages into {}", into.display()));
    route.plan();
    let built = route.run(step, || {
        book::build(source, &source.join(".."), into, target)
    })?;
    let mut summary = Summary::new("Manual built");
    summary.row(["Pages", &built.to_string()]);
    summary.row(["Into", &into.display().to_string()]);
    summary.row(["Open", &into.join("index.html").display().to_string()]);
    output.summary(&summary);
    Ok(())
}

/// `cargo xtask manual vocabulary`: what Vale reads of the terminology of
/// the manual in `source`, written where its `.vale.ini` looks for it.
pub(crate) fn vocabulary(source: &Path, output: &Output) -> Result<(), Error> {
    let route = output.route("Write Vale's vocabulary");
    let step = route.add("Write the vocabulary and the substitutions from the terminology");
    route.plan();
    let written = route.run(step, || {
        let terms = terms(source)?;
        let files = terminology::vale(&terms);
        for (path, contents) in &files {
            write(&source.join(path), contents.as_bytes())?;
        }
        Ok::<_, Error>(files.len())
    })?;
    let mut summary = Summary::new("Vocabulary written");
    summary.row(["Files", &written.to_string()]);
    output.summary(&summary);
    Ok(())
}

/// `cargo xtask manual pin`: the pixels of every picture of the manual in
/// `source` recorded in `pictures.lock` with its id, once its alt text and
/// caption are read against it -- what the build then holds each picture's
/// words to.
pub(crate) fn pin(source: &Path, output: &Output) -> Result<(), Error> {
    let route = output.route("Pin the pictures' words");
    let step = route.add(format!(
        "Record the pixels each picture of {} shows in {}",
        pictures::LIST,
        pictures::LOCK
    ));
    route.plan();
    let pinned = route.run(step, || {
        let (pictures, found) = pictures::made(source, &source.join(".."), true);
        faults(found)?;
        write(
            &source.join(pictures::LOCK),
            pictures::lock(&pictures).as_bytes(),
        )?;
        Ok::<_, Error>(pictures.len())
    })?;
    let mut summary = Summary::new("Pictures pinned");
    summary.row(["Pictures", &pinned.to_string()]);
    output.summary(&summary);
    Ok(())
}

/// `cargo xtask manual check`: every rule of the manual in `source` that
/// a build can hold, as stage 2 runs it, its two builds made in `scratch`:
/// the second from a copy of the sources at another path, so that nothing
/// of where they are reaches what is built. `scratch` is within `target`,
/// cargo's target directory, where a build may empty what it finds.
pub(crate) fn check(
    source: &Path,
    scratch: &Path,
    target: &Path,
    output: &Output,
) -> Result<(), Error> {
    let (first, second) = (scratch.join("first"), scratch.join("second"));
    let copy = scratch.join("sources");
    let generated = scratch.join(GENERATED);
    let grammar = atomos_cli::command();
    // The manual is the workspace's, and the tests' pictures are there: the
    // copy is built with the same workspace.
    let workspace = source.join("..");

    let route = output.route("Check the manual");
    let vocabulary = route.add("Check that Vale's vocabulary is the terminology's");
    let reference = route.add("Check that every command and option has its page and manual page");
    let built = route.add(
        "Build the pages, checking the sidebar book.toml asks for and every page's front matter \
         and shape",
    );
    let again = route.add(
        "Build them again from a copy of the sources elsewhere, and compare the two to the byte \
         and the mode",
    );
    let written = route.add(format!(
        "Write what the build generates into {}, for Vale to read",
        generated.display()
    ));
    let linked = route.add("Check every link and anchor of the built pages");
    let noticed = route.add(format!(
        "Check that {} names every file built that is not atomos's",
        notices::PAGE
    ));
    let coloured = route.add(
        "Check mdBook's five themes with the manual's corrections against WCAG 2.2 AA, and that \
         the theme overrides only what it names",
    );
    route.plan();

    route.run(vocabulary, || {
        let terms = terms(source)?;
        let mut stale = Vec::new();
        for (path, wanted) in terminology::vale(&terms) {
            let at = source.join(&path);
            if std::fs::read_to_string(&at).ok().as_deref() != Some(wanted.as_str()) {
                stale.push(format!(
                    "manual/{path} is not what manual/{} says: run `cargo xtask manual vocabulary`",
                    terminology::FILE
                ));
            }
        }
        faults(stale)
    })?;
    route.run(reference, || {
        faults(commands::missing(
            &grammar,
            &commands::pages(&grammar),
            &atomos_cli::man::pages(&grammar, env!("CARGO_PKG_VERSION"), "1970-01-01"),
        ))
    })?;
    let (pages, additional) = route.run(built, || {
        let config = book::config(source)?;
        faults(book::sidebar(&config))?;
        let pages = book::build(source, &workspace, &first, target)?;
        let additional = config
            .html_config()
            .map_or_else(Vec::new, |html| html.additional_css);
        Ok::<_, Error>((pages, additional))
    })?;
    route.run(again, || {
        copied(source, &copy)?;
        book::build(&copy, &workspace, &second, target)?;
        faults(differences(&tree(&first)?, &tree(&second)?))
    })?;
    route.run(written, || {
        copied_generated(source, &grammar, target, &generated)
    })?;
    let (files, links) = route.run(linked, || {
        let files = contents(tree(&first)?);
        let (found, counted) = links::broken(&files, "/");
        faults(found).map(|()| (files, counted))
    })?;
    route.run(noticed, || {
        faults(notices::unnamed(
            &files,
            |path| notices::atomos_s(source, &additional, path),
            &read(&source.join(notices::PAGE))?,
        ))
    })?;
    route.run(coloured, || {
        let stylesheet = read(&source.join(contrast::STYLESHEET))?;
        let mut found = contrast::faults(&contrast::stock(&files), &stylesheet);
        found.extend(contrast::overrides(&stylesheet));
        for figures in contrast::FIGURES {
            found.extend(contrast::confined(figures, &read(&source.join(figures.0))?));
        }
        faults(found)
    })?;

    let mut summary = Summary::new("Manual checked");
    summary.row(["Pages built", &pages.to_string()]);
    summary.row(["Links followed", &links.internal.to_string()]);
    summary.row([
        "Links outside",
        &format!("{}, counted and never fetched (§8)", links.external),
    ]);
    output.summary(&summary);
    Ok(())
}

/// `cargo xtask manual links`: every link and anchor of a manual built
/// elsewhere, in `directory`, followed as [`check`] follows its own build's
/// -- every file a page loads or links to there, every fragment to an id on
/// its page, and nothing loaded from another site: what a copy of the manual
/// holds resolves offline, the Debian package's unpacked among them (M14.22).
pub(crate) fn links(directory: &Path, output: &Output) -> Result<(), Error> {
    let route = output.route("Follow the links of a built manual");
    let step = route.add(format!(
        "Check every link and anchor of the pages in {}",
        directory.display()
    ));
    route.plan();
    let counted = route.run(step, || {
        let (found, counted) = links::broken(&contents(tree(directory)?), "/");
        faults(found).map(|()| counted)
    })?;
    let mut summary = Summary::new("Links followed");
    summary.row(["Links followed", &counted.internal.to_string()]);
    summary.row([
        "Links outside",
        &format!("{}, counted and never fetched (§8)", counted.external),
    ]);
    output.summary(&summary);
    Ok(())
}

/// Where `check` writes, under its scratch directory, the text the build
/// generates -- the command reference, the glossary's entries -- for the
/// stage that runs Vale on the manual to read it as it reads `src/`: the
/// help of every command is the manual's prose too (§8a).
pub(crate) const GENERATED: &str = "generated";

/// The pages the build generates for the manual in `source`, from
/// `grammar`, the diagrams rendered beneath `target` and the pictures'
/// list, written as Markdown under `into`, which is emptied first: each
/// diagram's words and each picture's alt text and caption are prose of
/// the manual's as its pages are.
fn copied_generated(
    source: &Path,
    grammar: &clap::Command,
    target: &Path,
    into: &Path,
) -> Result<(), Error> {
    emptied(into)?;
    for (path, page) in commands::pages(grammar) {
        write(&into.join(path), page.content.as_bytes())?;
    }
    let rendered = target.join(diagrams::RENDERED);
    for name in diagrams::sources(source)? {
        let drawing = diagrams::diagram(source, &rendered, &name).map_err(Error::Faults)?;
        write(
            &into.join(format!("{}/{name}.md", diagrams::SOURCES)),
            diagrams::worded(&drawing).as_bytes(),
        )?;
    }
    // The builds before this step refused a list that does not read.
    let entries = pictures::listed(source).unwrap_or_default();
    write(
        &into.join(format!("{}.md", pictures::BUILT)),
        pictures::worded(&entries).as_bytes(),
    )?;
    let glossary = format!("# Glossary\n{}", terminology::glossary(&terms(source)?));
    write(&into.join("reference/glossary.md"), glossary.as_bytes())
}

/// Nothing found, or every fault found.
fn faults(found: Vec<String>) -> Result<(), Error> {
    if found.is_empty() {
        Ok(())
    } else {
        Err(Error::Faults(found))
    }
}

/// The terminology of the manual in `source`, read, or what is wrong with
/// it.
fn terms(source: &Path) -> Result<Vec<terminology::Entry>, Error> {
    terminology::read(&read(&source.join(terminology::FILE))?)
        .map_err(|why| Error::Faults(vec![format!("{}: {why}", terminology::FILE)]))
}

/// One file of a tree: its permissions and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct File {
    /// The permission bits, `0o644`.
    mode: u32,
    /// What it holds.
    bytes: Vec<u8>,
}

/// Every file under `root`, by its path from there, with its mode and its
/// bytes.
fn tree(root: &Path) -> Result<BTreeMap<String, File>, Error> {
    let mut found = BTreeMap::new();
    let mut waiting = vec![root.to_owned()];
    while let Some(directory) = waiting.pop() {
        let listing = |source| Error::File {
            doing: "listing",
            path: directory.clone(),
            source,
        };
        for entry in std::fs::read_dir(&directory).map_err(listing)? {
            let path = entry.map_err(listing)?.path();
            if path.is_dir() {
                waiting.push(path);
                continue;
            }
            let failed = |source| Error::File {
                doing: "reading",
                path: path.clone(),
                source,
            };
            let mode = std::fs::metadata(&path)
                .map_err(failed)?
                .permissions()
                .mode()
                & 0o7777;
            let bytes = std::fs::read(&path).map_err(failed)?;
            let relative = path.strip_prefix(root).unwrap_or(&path);
            found.insert(
                relative.to_string_lossy().into_owned(),
                File { mode, bytes },
            );
        }
    }
    Ok(found)
}

/// What each file of a tree holds, by its path.
fn contents(tree: BTreeMap<String, File>) -> BTreeMap<String, Vec<u8>> {
    tree.into_iter()
        .map(|(path, file)| (path, file.bytes))
        .collect()
}

/// The tree under `from` copied to `to`, which is emptied first: what the
/// second build is made from.
fn copied(from: &Path, to: &Path) -> Result<(), Error> {
    emptied(to)?;
    for (path, file) in tree(from)? {
        write(&to.join(path), &file.bytes)?;
    }
    Ok(())
}

/// `directory` and everything in it removed, where it is there: a
/// directory of the task's own, in its scratch directory.
fn emptied(directory: &Path) -> Result<(), Error> {
    if directory.exists() {
        std::fs::remove_dir_all(directory).map_err(|source| Error::File {
            doing: "removing",
            path: directory.to_owned(),
            source,
        })?;
    }
    Ok(())
}

/// Where two builds differ: a file only one has, or a file both have with
/// other bytes or another mode -- named, with the first byte they differ at.
fn differences(first: &BTreeMap<String, File>, second: &BTreeMap<String, File>) -> Vec<String> {
    let mut found = Vec::new();
    for (path, one) in first {
        match second.get(path) {
            None => found.push(format!(
                "{path}: the first build made it, the second did not"
            )),
            Some(two) if two.bytes != one.bytes => {
                let at = one
                    .bytes
                    .iter()
                    .zip(&two.bytes)
                    .position(|(one, two)| one != two)
                    .unwrap_or_else(|| one.bytes.len().min(two.bytes.len()));
                found.push(format!(
                    "{path}: the two builds differ from byte {at} on -- the manual is to build \
                     the same bytes from the same sources (§13)"
                ));
            }
            Some(two) if two.mode != one.mode => found.push(format!(
                "{path}: the first build made it {:o}, the second {:o} -- the manual is to build \
                 the same files from the same sources (§13)",
                one.mode, two.mode
            )),
            Some(_) => {}
        }
    }
    for path in second.keys().filter(|path| !first.contains_key(*path)) {
        found.push(format!(
            "{path}: the second build made it, the first did not"
        ));
    }
    found
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_output::Output;

    use super::{
        Error, File, check, contents, copied, differences, faults, terms, tree, vocabulary, write,
    };

    fn files(entries: &[(&str, &[u8])]) -> BTreeMap<String, File> {
        entries
            .iter()
            .map(|(path, bytes)| {
                (
                    (*path).to_owned(),
                    File {
                        mode: 0o644,
                        bytes: bytes.to_vec(),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn a_file_with_another_mode_is_named_with_both() {
        let one = files(&[("index.html", b"same")]);
        let mut two = one.clone();
        two.get_mut("index.html").expect("a file").mode = 0o600;
        assert_eq!(
            differences(&one, &two),
            [
                "index.html: the first build made it 644, the second 600 -- the manual is to \
                 build the same files from the same sources (§13)"
            ]
        );
    }

    #[test]
    fn a_tree_is_copied_whole_over_what_was_there() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (from, to) = (directory.path().join("from"), directory.path().join("to"));
        write(&from.join("src/index.md"), b"page").expect("written");
        write(&to.join("stale.md"), b"old").expect("written");
        copied(&from, &to).expect("copied");
        assert_eq!(
            contents(tree(&to).expect("read")),
            contents(files(&[("src/index.md", b"page")]))
        );
        copied(&from, &directory.path().join("fresh")).expect("copied where nothing was");
        let Err(Error::File { doing, .. }) = copied(&from, &from.join("src/index.md")) else {
            panic!("a file in the way that cannot be removed as a directory");
        };
        assert_eq!(doing, "removing");
    }

    #[test]
    fn two_trees_alike_have_no_difference() {
        let one = files(&[("index.html", b"same"), ("a/b.css", b"also")]);
        assert_eq!(differences(&one, &one.clone()), Vec::<String>::new());
    }

    #[test]
    fn a_file_with_other_bytes_is_named_with_where_it_starts_to_differ() {
        let one = files(&[("index.html", b"abcdef")]);
        let two = files(&[("index.html", b"abcXef")]);
        assert_eq!(
            differences(&one, &two),
            [
                "index.html: the two builds differ from byte 3 on -- the manual is to build the \
              same bytes from the same sources (§13)"
            ]
        );
        let shorter = files(&[("index.html", b"abc")]);
        assert!(differences(&one, &shorter)[0].contains("from byte 3 on"));
    }

    #[test]
    fn a_file_only_one_build_made_is_named_with_which() {
        let one = files(&[("a.html", b"x"), ("b.html", b"y")]);
        let two = files(&[("b.html", b"y"), ("c.html", b"z")]);
        assert_eq!(
            differences(&one, &two),
            [
                "a.html: the first build made it, the second did not",
                "c.html: the second build made it, the first did not"
            ]
        );
    }

    #[test]
    fn faults_found_are_an_error_that_lists_each() {
        assert!(faults(Vec::new()).is_ok());
        let said = faults(vec!["one".into(), "two".into()])
            .expect_err("two faults")
            .to_string();
        assert_eq!(
            said,
            "the manual breaks 2 of its rules (CONTRIBUTING §8a):\n  one\n  two"
        );
    }

    #[test]
    fn a_tree_is_every_file_by_its_path_with_its_bytes() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(directory.path().join("css")).expect("made");
        std::fs::write(directory.path().join("index.html"), b"page").expect("written");
        std::fs::write(directory.path().join("css/a.css"), b"style").expect("written");
        std::fs::set_permissions(
            directory.path().join("css/a.css"),
            std::os::unix::fs::PermissionsExt::from_mode(0o640),
        )
        .expect("set");
        let read = tree(directory.path()).expect("read");
        assert_eq!(
            contents(read.clone()),
            contents(files(&[("css/a.css", b"style"), ("index.html", b"page")]))
        );
        assert_eq!(read["css/a.css"].mode, 0o640);
        let missing = tree(&directory.path().join("absent")).expect_err("no such directory");
        assert!(matches!(
            missing,
            Error::File {
                doing: "listing",
                ..
            }
        ));
    }

    #[test]
    fn a_terminology_that_does_not_read_is_named_by_every_task_that_reads_it() {
        let source = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(source.path().join("terminology.yaml"), "- term: machine\n")
            .expect("written");
        let Err(Error::Faults(found)) = terms(source.path()) else {
            panic!("refused");
        };
        assert!(found[0].starts_with("terminology.yaml: "), "{found:?}");
        let output = Output::new(false);
        assert!(matches!(
            vocabulary(source.path(), &output),
            Err(Error::Faults(_))
        ));
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(
            check(source.path(), scratch.path(), scratch.path(), &output),
            Err(Error::Faults(_))
        ));
    }

    #[test]
    fn a_vocabulary_that_is_not_the_terminologys_is_named_before_anything_is_built() {
        let source = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(
            source.path().join("terminology.yaml"),
            "- term: machine\n  definition: One computer atomos builds an image for.\n",
        )
        .expect("written");
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let Err(Error::Faults(stale)) = check(
            source.path(),
            scratch.path(),
            scratch.path(),
            &Output::new(false),
        ) else {
            panic!("refused");
        };
        assert_eq!(stale.len(), 2, "{stale:?}");
        assert!(
            stale
                .iter()
                .all(|line| line.ends_with("run `cargo xtask manual vocabulary`")),
            "{stale:?}"
        );
        assert!(!scratch.path().join("first").exists(), "nothing built");
    }

    #[test]
    fn a_file_that_cannot_be_written_or_read_is_named_with_what_was_done() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("file");
        std::fs::write(&file, "a file").expect("written");
        let Err(Error::File { doing, .. }) = write(&file.join("under"), b"x") else {
            panic!("refused");
        };
        assert_eq!(doing, "making");
        let Err(Error::File { doing, .. }) = write(directory.path(), b"x") else {
            panic!("refused");
        };
        assert_eq!(doing, "writing");
        let Err(Error::File { doing, .. }) = write(Path::new("/"), b"x") else {
            panic!("refused");
        };
        assert_eq!(doing, "writing", "a path with no directory above it");
        let Err(Error::File { doing, .. }) = tree(&directory.path().join("gone")) else {
            panic!("refused");
        };
        assert_eq!(doing, "listing");
        let unreadable = directory.path().join("unreadable");
        std::fs::write(&unreadable, "secret").expect("written");
        std::fs::set_permissions(
            &unreadable,
            std::os::unix::fs::PermissionsExt::from_mode(0o000),
        )
        .expect("made unreadable");
        let Err(Error::File { doing, .. }) = tree(directory.path()) else {
            panic!("refused");
        };
        assert_eq!(doing, "reading");
    }
}
