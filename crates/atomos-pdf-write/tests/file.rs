// SPDX-License-Identifier: Apache-2.0

//! A saved file put in place of the old: whole or not at all, with the
//! old file's permission bits.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use atomos_pdf_write::file::replace;

/// Verifies: REQ-PDF-231. Technique: example. Oracle: the bytes and the
/// mode the test gave the old file.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_replaced_file_holds_the_new_bytes_with_the_old_file_s_mode() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("document.pdf");
    fs::write(&path, b"old").expect("written");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("a mode");
    replace(&path, b"new").expect("replaced");
    let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o7777;
    assert_eq!(
        (fs::read(&path).expect("read"), mode),
        (b"new".to_vec(), 0o640)
    );
}

/// Verifies: REQ-PDF-231. Technique: example of a write that cannot be
/// made. Oracle: the old file's bytes as the test wrote them; the
/// directory holds nothing beside it.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_replacement_that_fails_leaves_the_old_file_whole() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("document.pdf");
    fs::write(&path, b"old").expect("written");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o500)).expect("a mode");
    let refused = replace(&path, b"new");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).expect("a mode");
    let names: Vec<_> = fs::read_dir(directory.path())
        .expect("listed")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(
        (refused.is_err(), fs::read(&path).expect("read"), names),
        (
            true,
            b"old".to_vec(),
            vec![std::ffi::OsString::from("document.pdf")]
        )
    );
}

/// Verifies: REQ-PDF-231. Technique: example. Oracle: a new file's mode,
/// 0666 less the umask the test sets.
#[test]
fn a_new_file_is_made_as_a_person_s_document() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("new.pdf");
    replace(&path, b"%PDF-").expect("written");
    let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
    // The umask can take bits away, never add any: at most 0666.
    assert_eq!(
        (mode & !0o666, fs::read(&path).expect("read")),
        (0, b"%PDF-".to_vec())
    );
}

/// Verifies: REQ-PDF-231. Technique: fault injection. Oracle: a path
/// beneath a file, which names nothing that can be looked at.
#[test]
fn a_path_that_cannot_be_looked_at_is_not_written() {
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("plain");
    fs::write(&file, b"plain").expect("written");
    assert_eq!(
        (
            replace(&file.join("document.pdf"), b"%PDF-").is_err(),
            fs::read(&file).expect("read"),
        ),
        (true, b"plain".to_vec())
    );
}
