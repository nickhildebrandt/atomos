// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask tablets`: a release's archive taken in only as published,
//! its files alone laid and recorded, and each fault refused by name.

use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::{
    ARCHIVE, DIGESTS, DIRECTORY, Error, HELD, RELEASE, Taken, digests_by, release, taken, task,
};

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

/// A release 9.9's archive in `at`, its directory `libwacom-9.9` holding
/// `files` -- each a path in it and a text -- and the archive's path.
fn archive(at: &Path, files: &[(&str, &str)]) -> PathBuf {
    let top = at.join("unpacked/libwacom-9.9");
    for (path, text) in files {
        let path = top.join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    run(
        &at.join("unpacked"),
        "tar",
        &["--create", "--file", "../libwacom-9.9.tar", "libwacom-9.9"],
    );
    at.join("libwacom-9.9.tar")
}

/// The release's files of a fixture: a tablet, a stylus, a file of a kind
/// not carried, a layout, the licence and the udev rules.
const FILES: [(&str, &str); 6] = [
    ("data/a.tablet", "[Device]\nName=A\n"),
    ("data/b.stylus", "[0x1]\nName=B\n"),
    ("data/wacom.example", "an example\n"),
    ("data/layouts/a.svg", "<svg/>\n"),
    ("COPYING", "the licence\n"),
    ("tools/65-libwacom.rules.in", "# the rules\n"),
];

/// The udev rules in a release.
const RULES: (&str, &str) = ("tools/65-libwacom.rules.in", "");

/// A tree in `root` whose record names release 9.9 with `published`, its
/// held directory holding `held`.
fn tree(root: &Path, published: &str, held: &[(&str, &str)]) {
    let directory = root.join(DIRECTORY).join(HELD);
    std::fs::create_dir_all(&directory).expect("made");
    std::fs::write(
        root.join(DIRECTORY).join(RELEASE),
        format!("# The release.\n# columns:\trelease\tplace\tpublished\n9.9\thttps://example.org/libwacom-9.9.tar\t{published}\n"),
    )
    .expect("written");
    for (name, text) in held {
        std::fs::write(directory.join(name), text).expect("written");
    }
}

/// Verifies: REQ-COMPOSITOR-17. Technique: scenario (an archive as
/// published, of a tablet, a stylus, a file of another kind, a layout, the
/// licence and the udev rules, taken into a tree holding the tablet
/// already and a file the release no longer has; then taken in again).
/// Oracle: reference (the digests `sha256sum` says of each file apart from
/// the step, and the archive's bytes).
#[test]
fn the_release_s_files_are_taken_in_alone_and_their_digests_recorded() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let archive = archive(directory.path(), &FILES);
    let root = directory.path().join("tree");
    tree(
        &root,
        &digest(&archive),
        &[("a.tablet", "[Device]\nName=A\n"), ("old.tablet", "gone\n")],
    );
    let taken = taken(&root, &archive).expect("taken in");
    let held = root.join(DIRECTORY).join(HELD);
    assert_eq!(
        taken,
        Taken {
            written: vec![
                format!("{DIRECTORY}{HELD}65-libwacom.rules.in"),
                format!("{DIRECTORY}{HELD}COPYING"),
                format!("{DIRECTORY}{HELD}b.stylus"),
                format!("{DIRECTORY}{DIGESTS}"),
                format!("{DIRECTORY}{ARCHIVE}"),
            ],
            removed: vec![format!("{DIRECTORY}{HELD}old.tablet")],
        }
    );
    let mut present: Vec<String> = std::fs::read_dir(&held)
        .expect("held")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    present.sort();
    assert_eq!(
        present,
        ["65-libwacom.rules.in", "COPYING", "a.tablet", "b.stylus"]
    );
    assert_eq!(
        std::fs::read_to_string(held.join("b.stylus")).expect("held"),
        "[0x1]\nName=B\n"
    );
    let mut recorded = String::new();
    for name in ["65-libwacom.rules.in", "COPYING", "a.tablet", "b.stylus"] {
        let _ = writeln!(recorded, "{}  {name}", digest(&held.join(name)));
    }
    assert_eq!(
        std::fs::read_to_string(root.join(DIRECTORY).join(DIGESTS)).expect("the record"),
        recorded
    );
    assert_eq!(
        std::fs::read(root.join(DIRECTORY).join(ARCHIVE)).expect("the archive laid"),
        std::fs::read(&archive).expect("the archive")
    );
    assert_eq!(
        super::taken(&root, &archive).expect("again"),
        Taken::default(),
        "nothing new"
    );
}

/// Verifies: REQ-COMPOSITOR-17. Technique: fault injection (an archive one
/// byte off; a record of no release, of two and of a row of two columns;
/// an archive that is no archive; one without a stylus file and one
/// without its data; one whose tablet file and one whose licence is a
/// symbolic link; one without its udev rules). Oracle: specification
/// (each refused by name, nothing written).
#[test]
fn an_archive_that_is_not_the_published_one_is_refused_and_nothing_written() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let archive = archive(directory.path(), &FILES);
    let root = directory.path().join("tree");
    tree(&root, &"0".repeat(64), &[]);
    let refused = taken(&root, &archive).expect_err("refused");
    assert!(
        matches!(&refused, Error::Digest { recorded, .. } if *recorded == "0".repeat(64)),
        "{refused:?}"
    );
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("fetch it again from https://example.org/libwacom-9.9.tar"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_dir(root.join(DIRECTORY).join(HELD))
            .expect("held")
            .count(),
        0
    );
    assert!(!root.join(DIRECTORY).join(DIGESTS).exists());
    assert!(matches!(release("# none\n"), Err(Error::Releases(0))));
    assert!(matches!(
        release("1\ta\tb\n2\tc\td\n"),
        Err(Error::Releases(2))
    ));
    assert!(matches!(
        release("1\ta\n"),
        Err(Error::Malformed(atomos_tsv::Refused { line: 1, .. }))
    ));
    let fake = directory.path().join("fake.tar");
    std::fs::write(&fake, "no archive\n").expect("written");
    tree(&root, &digest(&fake), &[]);
    assert!(matches!(taken(&root, &fake), Err(Error::Unpacked { .. })));
    let other = tempfile::tempdir().expect("a directory of the test's own");
    let stylus_less = self::archive(
        other.path(),
        &[("data/a.tablet", ""), ("COPYING", ""), RULES],
    );
    tree(&root, &digest(&stylus_less), &[]);
    assert!(matches!(
        taken(&root, &stylus_less),
        Err(Error::Empty(".stylus"))
    ));
    let bare = tempfile::tempdir().expect("a directory of the test's own");
    let data_less = self::archive(bare.path(), &[("COPYING", ""), RULES]);
    tree(&root, &digest(&data_less), &[]);
    assert!(matches!(
        taken(&root, &data_less),
        Err(Error::Unread { path, .. }) if path.ends_with("libwacom-9.9/data")
    ));
    let linked = tempfile::tempdir().expect("a directory of the test's own");
    let data = linked.path().join("unpacked/libwacom-9.9/data");
    std::fs::create_dir_all(&data).expect("made");
    std::os::unix::fs::symlink("/etc/hostname", data.join("a.tablet")).expect("linked");
    let linking = self::archive(
        linked.path(),
        &[("data/b.stylus", ""), ("COPYING", ""), RULES],
    );
    tree(&root, &digest(&linking), &[]);
    assert!(matches!(
        taken(&root, &linking),
        Err(Error::Unfiled { path }) if path.ends_with("data/a.tablet")
    ));
    let licence = tempfile::tempdir().expect("a directory of the test's own");
    let top = licence.path().join("unpacked/libwacom-9.9");
    std::fs::create_dir_all(&top).expect("made");
    std::os::unix::fs::symlink("/etc/hostname", top.join("COPYING")).expect("linked");
    let licensing = self::archive(
        licence.path(),
        &[("data/a.tablet", ""), ("data/b.stylus", ""), RULES],
    );
    tree(&root, &digest(&licensing), &[]);
    assert!(matches!(
        taken(&root, &licensing),
        Err(Error::Unfiled { path }) if path.ends_with("COPYING")
    ));
    let ruleless = tempfile::tempdir().expect("a directory of the test's own");
    let unruled = self::archive(
        ruleless.path(),
        &[
            ("data/a.tablet", ""),
            ("data/b.stylus", ""),
            ("COPYING", ""),
        ],
    );
    tree(&root, &digest(&unruled), &[]);
    assert!(matches!(
        taken(&root, &unruled),
        Err(Error::Unfiled { path }) if path.ends_with("tools/65-libwacom.rules.in")
    ));
    assert_eq!(
        std::fs::read_dir(root.join(DIRECTORY).join(HELD))
            .expect("held")
            .count(),
        0
    );
}

/// Verifies: REQ-COMPOSITOR-17. Technique: fault injection (a digest
/// program that fails and one that says nothing; no record; no archive; a
/// held file's, a file's to be taken out, the digests' and the archive's
/// place each taken by a directory; a held name of no UTF-8; no held directory). Oracle:
/// specification (each refused, named).
#[test]
fn a_step_that_cannot_sum_read_or_write_is_refused() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let archive = archive(directory.path(), &FILES);
    let root = directory.path().join("tree");
    let paths = [archive.clone()];
    for summer in ["false", "true"] {
        assert!(
            matches!(digests_by(summer, &paths), Err(Error::Unsummed { .. })),
            "{summer}"
        );
    }
    assert!(
        matches!(taken(&root, &archive), Err(Error::Unread { path, .. }) if path.ends_with(RELEASE))
    );
    tree(&root, &digest(&archive), &[]);
    assert!(matches!(
        taken(&root, &directory.path().join("none.tar")),
        Err(Error::Unread { path, .. }) if path.ends_with("none.tar")
    ));
    let held = root.join(DIRECTORY).join(HELD);
    for place in [held.join("b.stylus"), held.join("old")] {
        std::fs::create_dir(&place).expect("made");
        let refused = taken(&root, &archive).expect_err("refused");
        assert!(
            matches!(&refused, Error::Unwritten { path, .. } if *path == place),
            "{refused:?}"
        );
        std::fs::remove_dir(&place).expect("removed");
    }
    let record = root.join(DIRECTORY).join(DIGESTS);
    std::fs::create_dir(&record).expect("made");
    assert!(matches!(taken(&root, &archive), Err(Error::Unwritten { path, .. }) if path == record));
    std::fs::remove_dir(&record).expect("removed");
    let kept = root.join(DIRECTORY).join(ARCHIVE);
    std::fs::create_dir(&kept).expect("made");
    assert!(matches!(taken(&root, &archive), Err(Error::Unwritten { path, .. }) if path == kept));
    std::fs::remove_dir(&kept).expect("removed");
    let foreign = held.join(std::ffi::OsStr::from_bytes(b"\xff.tablet"));
    std::fs::write(&foreign, "").expect("written");
    assert!(matches!(taken(&root, &archive), Err(Error::Unfiled { .. })));
    std::fs::remove_file(&foreign).expect("removed");
    for name in ["65-libwacom.rules.in", "COPYING", "a.tablet", "b.stylus"] {
        std::fs::remove_file(held.join(name)).expect("removed");
    }
    std::fs::remove_dir(&held).expect("removed");
    assert!(matches!(
        taken(&root, &archive),
        Err(Error::Unwritten { .. })
    ));
}

/// Verifies: REQ-COMPOSITOR-17. Technique: scenario (the task without an
/// archive; in a repository, a file the release has not taken out; outside
/// one; started where no directory could be read). Oracle: specification (the usage's code; success; failure).
#[test]
fn the_task_takes_an_archive_in_the_repository_it_is_started_in() {
    let (output, _kept) = atomos_output::Output::kept(false);
    assert_eq!(
        super::main(&[], &output),
        ExitCode::from(crate::task::USAGE)
    );
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let archive = archive(directory.path(), &FILES);
    let root = directory.path().join("tree");
    tree(&root, &digest(&archive), &[("old.tablet", "gone\n")]);
    let argument = [archive.to_string_lossy().into_owned()];
    assert_eq!(
        task(Ok(root.clone()), &argument, &output),
        ExitCode::FAILURE,
        "no repository"
    );
    run(&root, "git", &["init", "-q"]);
    assert_eq!(
        task(Ok(root.clone()), &argument, &output),
        ExitCode::SUCCESS
    );
    let unplaced = Error::Unplaced(std::io::Error::from(std::io::ErrorKind::NotFound));
    assert_eq!(task(Err(unplaced), &argument, &output), ExitCode::FAILURE);
    assert!(root.join(DIRECTORY).join(HELD).join("b.stylus").exists());
    assert!(!root.join(DIRECTORY).join(HELD).join("old.tablet").exists());
}
