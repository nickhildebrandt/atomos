// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build tablets`: a release's archive taken in only as published,
//! laid whole, and each fault refused by name.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{Asked as Read, Environment, Refusal};

use super::{ARCHIVE, DIRECTORY, Error, RELEASE, release, taken, task};

/// A program run in `directory` for the test, which must succeed; what it
/// said.
fn run(directory: &Path, program: &str, arguments: &[&str]) -> String {
    let said = atomos_testkit::run::Run::new(program)
        .args(arguments)
        .current_dir(directory)
        .env_remove("GIT_DIR")
        .env_remove("GIT_INDEX_FILE")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("run");
    assert!(
        said.status.success(),
        "{program} {arguments:?}: {}",
        String::from_utf8_lossy(&said.stderr)
    );
    String::from_utf8_lossy(&said.stdout).into_owned()
}

/// The SHA-256 of `path`, as `sha256sum` says it apart from the step.
fn digest(path: &Path) -> String {
    let directory = path.parent().expect("a directory");
    let name = path.file_name().expect("a name").to_str().expect("UTF-8");
    run(directory, "sha256sum", &[name])[..64].to_owned()
}

/// A release 9.9's archive in `at`, of `bytes`, and its path: the step
/// reads no member of it, so any bytes are one.
fn archive(at: &Path, bytes: &[u8]) -> PathBuf {
    let path = at.join("libwacom-9.9.tar.xz");
    std::fs::write(&path, bytes).expect("written");
    path
}

/// A tree in `root` whose record names release 9.9 with `published`.
fn tree(root: &Path, published: &str) {
    let directory = root.join(DIRECTORY);
    std::fs::create_dir_all(&directory).expect("made");
    std::fs::write(
        directory.join(RELEASE),
        format!(
            "# The release.\n# columns:\trelease\tplace\tpublished\n\
             9.9\thttps://example.org/libwacom-9.9.tar.xz\t{published}\n"
        ),
    )
    .expect("written");
}

/// Verifies: REQ-COMPOSITOR-17. Technique: scenario (an archive as
/// published taken into a tree that holds none, then taken in again).
/// Oracle: reference (the digest `sha256sum` says of the archive apart
/// from the step, and the archive's bytes).
#[test]
fn the_release_s_archive_is_laid_whole_as_published() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let archive = archive(directory.path(), b"the release\n");
    let root = directory.path().join("tree");
    tree(&root, &digest(&archive));
    assert_eq!(
        taken(&root, &archive).expect("taken in"),
        Some(format!("{DIRECTORY}{ARCHIVE}"))
    );
    assert_eq!(
        std::fs::read(root.join(DIRECTORY).join(ARCHIVE)).expect("the archive laid"),
        b"the release\n"
    );
    assert_eq!(taken(&root, &archive).expect("again"), None, "nothing new");
}

/// Verifies: REQ-COMPOSITOR-17. Technique: fault injection (an archive
/// whose digest is not the one recorded; a record of no release, of two
/// and of a row of two columns). Oracle: specification (each refused by
/// name, nothing written).
#[test]
fn an_archive_that_is_not_the_published_one_is_refused_and_nothing_written() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let archive = archive(directory.path(), b"another\n");
    let root = directory.path().join("tree");
    tree(&root, &"0".repeat(64));
    let refused = taken(&root, &archive).expect_err("refused");
    assert!(
        matches!(&refused, Error::Digest { recorded, .. } if *recorded == "0".repeat(64)),
        "{refused:?}"
    );
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("fetch it again from https://example.org/libwacom-9.9.tar.xz"),
        "{said}"
    );
    assert!(!root.join(DIRECTORY).join(ARCHIVE).exists());
    assert!(matches!(release("# none\n"), Err(Error::Releases(0))));
    assert!(matches!(
        release("1\ta\tb\n2\tc\td\n"),
        Err(Error::Releases(2))
    ));
    assert!(matches!(
        release("1\ta\n"),
        Err(Error::Malformed(atomos_tsv::Refused { line: 1, .. }))
    ));
}

/// Verifies: REQ-COMPOSITOR-17. Technique: fault injection (no record; no
/// archive; the archive's place taken by a directory). Oracle:
/// specification (each refused, named).
#[test]
fn a_step_that_cannot_read_or_write_is_refused() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let archive = archive(directory.path(), b"the release\n");
    let root = directory.path().join("tree");
    assert!(
        matches!(taken(&root, &archive), Err(Error::Unread { path, .. }) if path.ends_with(RELEASE))
    );
    tree(&root, &digest(&archive));
    assert!(matches!(
        taken(&root, &directory.path().join("none.tar.xz")),
        Err(Error::Unread { path, .. }) if path.ends_with("none.tar.xz")
    ));
    let kept = root.join(DIRECTORY).join(ARCHIVE);
    std::fs::create_dir(&kept).expect("made");
    assert!(matches!(taken(&root, &archive), Err(Error::Unwritten { path, .. }) if path == kept));
}

/// What `line`, read by the driver's tree, names as the archive, or the
/// reader's refusal.
fn named(line: &str) -> Result<PathBuf, atomos_arguments::Error> {
    let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
    match atomos_arguments::read(
        &crate::task::grammar::PROGRAM,
        &words,
        &Environment::default(),
    )? {
        Read::Run(invocation) => Ok(crate::task::required(
            &invocation,
            &atomos_task_grammar::tablets::ARCHIVE,
        )
        .expect("the tree and the reading agree")),
        other => panic!("{line}: {other:?}"),
    }
}

/// Verifies: REQ-COMPOSITOR-17, CLI-020, CLI-024. Technique: partition (the
/// archive in the flag's word or the next) and a refusal per kind (no
/// archive, an operand, the spelling before the command-line standard).
/// Oracle: specification (the grammar of `build tablets` as the module
/// declares it, decision 0285).
#[test]
fn a_command_line_of_tablets_names_the_archive_fetched() {
    for line in [
        "build tablets --release-archive /tmp/libwacom.tar.xz",
        "build tablets --release-archive=/tmp/libwacom.tar.xz",
    ] {
        assert_eq!(
            named(line).expect(line),
            PathBuf::from("/tmp/libwacom.tar.xz")
        );
    }
    let refusal = |line: &str| {
        let error = named(line).expect_err(line);
        assert_eq!(error.status, crate::task::USAGE, "{line}");
        error.refusal
    };
    assert_eq!(
        refusal("build tablets"),
        Refusal::Missing(vec!["--release-archive".to_owned()])
    );
    assert_eq!(
        refusal("build tablets --release-archive /a /b"),
        Refusal::ExtraOperand(OsString::from("/b"))
    );
    assert!(matches!(
        refusal("tablets /tmp/libwacom.tar.xz"),
        Refusal::UnknownCommand { .. }
    ));
}

/// Verifies: REQ-COMPOSITOR-17. Technique: scenario (in a repository, its
/// archive laid and laid again; outside one; started where no directory
/// could be read). Oracle: specification (success; failure).
#[test]
fn the_task_takes_an_archive_in_the_repository_it_is_started_in() {
    let output = atomos_output::Output::kept(false).0;
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let archive = archive(directory.path(), b"the release\n");
    let root = directory.path().join("tree");
    tree(&root, &digest(&archive));
    assert_eq!(
        task(Ok(root.clone()), &archive, &output),
        ExitCode::FAILURE,
        "no repository"
    );
    run(&root, "git", &["init", "-q"]);
    for round in ["laid", "laid already"] {
        assert_eq!(
            task(Ok(root.clone()), &archive, &output),
            ExitCode::SUCCESS,
            "{round}"
        );
    }
    let unplaced = Error::Unplaced(std::io::Error::from(std::io::ErrorKind::NotFound));
    assert_eq!(task(Err(unplaced), &archive, &output), ExitCode::FAILURE);
    assert!(root.join(DIRECTORY).join(ARCHIVE).exists());
}
