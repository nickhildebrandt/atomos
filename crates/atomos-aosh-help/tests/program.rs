// SPDX-License-Identifier: GPL-2.0-only
//! The converter's program, as its `main` runs it: [`run`] given a
//! directory of pages and a file, in a directory of the test's own made by
//! atomos's one maker of temporary files (atomos-syscall-process's
//! `temporary`).

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use atomos_aosh_help::{Error, USAGE, convert, file, run};
use atomos_syscall_process::temporary::TemporaryDirectory;

/// The program's arguments, each a text.
fn arguments(texts: &[&str]) -> Vec<OsString> {
    texts.iter().map(OsString::from).collect()
}

/// Verifies: REQ-SHELL-507. Technique: scenario, with breakers. Oracle:
/// the program's contract -- a directory of pages and a file alone, the
/// file written as `generated` writes it and status 0; other
/// arguments, a directory that is none, a page it cannot convert and a
/// page whose title names another command refused, each with status 1,
/// its reason said on standard error and no file written; a page that
/// only others include, a file of another ending and one whose name is
/// no UTF-8 left out.
#[test]
fn the_program_writes_the_file_or_says_why_not() {
    let directory =
        TemporaryDirectory::new_in(Path::new(env!("CARGO_TARGET_TMPDIR")), "aosh-help-")
            .expect("a test's directory is made");
    let pages = directory.path().join("cmds");
    std::fs::create_dir(&pages).expect("the pages' directory is made");
    std::fs::write(pages.join("a.rst"), "a - b\n=====\n\nText.\n").expect("a page");
    std::fs::write(pages.join("part.inc.rst"), "Not a page.\n").expect("a part");
    std::fs::write(pages.join("notes.txt"), "Not a page.\n").expect("a note");
    let unnamed = std::ffi::OsStr::from_bytes(b"\xff.rst");
    std::fs::write(pages.join(unnamed), "Not read.\n").expect("a file no UTF-8 names");
    let output = directory.path().join("pages.rs");
    let to = |pages: &Path| {
        let mut errors = String::new();
        let paths = [pages.as_os_str().to_owned(), output.as_os_str().to_owned()];
        let status = run(paths, &mut |line| {
            errors.push_str(line);
            errors.push('\n');
        });
        (status, errors)
    };
    assert_eq!(to(&pages), (0, String::new()));
    let written = std::fs::read_to_string(&output).expect("the file is written");
    assert_eq!(
        written,
        file(&[("a".to_owned(), "a - b\n\n    Text.\n".to_owned())])
    );
    std::fs::remove_file(&output).expect("the file is removed");

    for wrong in [&[][..], &["one"][..], &["one", "two", "three"][..]] {
        let mut errors = Vec::new();
        assert_eq!(
            run(arguments(wrong), &mut |line| errors.push(line.to_owned())),
            1
        );
        assert_eq!(errors, [format!("atomos-aosh-help: {USAGE}")]);
    }
    let (status, said_why) = to(&directory.path().join("none"));
    assert_eq!(status, 1);
    assert!(said_why.contains("none could not be read: "), "{said_why}");
    std::fs::write(pages.join("c.rst"), "c - d\n=====\n\n.. table:: t\n").expect("a page");
    let (status, said_why) = to(&pages);
    assert_eq!(status, 1);
    assert!(
        said_why.ends_with("c.rst could not be converted: line 4: the directive `table` is none the Shell's pages are written in\n"),
        "{said_why}"
    );
    std::fs::write(pages.join("c.rst"), "d - e\n=====\n").expect("a page");
    let (status, said_why) = to(&pages);
    assert_eq!(status, 1);
    assert!(
        said_why.ends_with("c.rst's title `d - e` does not begin with its name and ` - `\n"),
        "{said_why}"
    );
    assert!(!output.exists(), "a file written though a page failed");

    std::fs::remove_file(pages.join("c.rst")).expect("the page is removed");
    let into = pages.join("a.rst").join("pages.rs");
    let failed = convert([pages.into_os_string(), into.into_os_string()]);
    assert!(matches!(failed, Err(Error::Unwritten { .. })), "{failed:?}");
}
