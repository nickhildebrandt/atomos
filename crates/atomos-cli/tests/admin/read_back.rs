// SPDX-License-Identifier: Apache-2.0

//! The recovery key's flags from the outside: `--recovery-key-file` read
//! and `--recovery-key-output` written only where a command uses them, and
//! a new key's words read back from the file named -- the words shown, or
//! the key is void and the one before stays.

use std::path::Path;

use super::common::{PHRASE, atomos, run, says_whole};
use super::{files_of, founded, listed_recovery, project_with};

#[test]
fn a_recovery_key_flag_given_where_nothing_reads_it_is_a_usage_error_naming_what_does() {
    // Verifies: CLI-025, CLI-012 -- --recovery-key-file is read only to act
    // with the recovery key, --recovery-key-output written only where one
    // is made: either given elsewhere is a usage error, exit 2, naming the
    // flag it needs, before anything is read. Technique: one case for each
    // command that takes the flag only beside another. Oracle: the status,
    // the flag named, and the project and the file named as they were.
    let at = project_with("recovery-flags-unread", "");
    founded(&at);
    let before = files_of(&at);
    let paper = at.join("paper.txt");
    let paper_text = paper.display().to_string();
    for (arguments, needed) in [
        (
            vec![
                "admin",
                "add",
                "anna",
                "--right",
                "full",
                "--recovery-key-file",
                &paper_text,
            ],
            "--recovery",
        ),
        (
            vec![
                "admin",
                "remove",
                "ada",
                "--recovery-key-output",
                &paper_text,
            ],
            "--rotate-recovery",
        ),
        (
            vec!["admin", "remove", "ada", "--recovery-key-file", &paper_text],
            "--rotate-recovery",
        ),
        (
            vec!["approve", "00", "--recovery-key-file", &paper_text],
            "--recovery",
        ),
    ] {
        let produced = atomos()
            .args(&arguments)
            .current_dir(&*at)
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = super::common::said(&produced);
        assert_eq!(produced.status.code(), Some(2), "{arguments:?}: {said}");
        assert!(
            said.lines().any(|line| line.trim() == needed),
            "{arguments:?} names {needed}: {said}"
        );
    }
    assert_eq!(files_of(&at), before, "the project as it was");
    assert!(!paper.exists(), "nothing written");
}

#[test]
fn a_new_key_read_back_from_a_file_not_there_or_of_other_words_is_void() {
    // Verifies: CLI-025, CLI-035 -- a new recovery key's words read back
    // from the file --recovery-key-file names must be the words shown: a
    // file that cannot be read, or one of another key's words, voids the
    // key and leaves the one before. Technique: equivalence partition of
    // the file read back -- the same as written (made), another key's, none.
    // Oracle: the refusal's words, and the key the project lists.
    let at = project_with("recovery-read-back", "");
    founded(&at);
    let [first, second, third, missing] =
        ["first.txt", "second.txt", "third.txt", "missing.txt"].map(|name| at.join(name));
    let text = |path: &Path| path.display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "admin",
            "recovery-key",
            "--recovery-key-output",
            &text(&first),
        ],
        &[PHRASE],
    );
    assert!(ok && said.contains("Recovery key made"), "{said}");
    let listed = listed_recovery(&at);
    // Another key's words: the first's, read back for a second.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "admin",
            "recovery-key",
            "--rotate",
            "--recovery-key-output",
            &text(&second),
            "--recovery-key-file",
            &text(&first),
        ],
        &[PHRASE],
    );
    assert!(
        !ok && says_whole(
            &said,
            &format!(
                "the words read from {} are not the ones shown, and the key is void",
                first.display()
            )
        ),
        "{said}"
    );
    assert_eq!(listed_recovery(&at), listed, "the key before stays");
    // None to read.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "admin",
            "recovery-key",
            "--rotate",
            "--recovery-key-output",
            &text(&third),
            "--recovery-key-file",
            &text(&missing),
        ],
        &[PHRASE],
    );
    assert!(
        !ok && says_whole(
            &said,
            &format!(
                "reading the recovery key's 27 words, typed back from your paper from {}",
                missing.display()
            )
        ),
        "{said}"
    );
    assert_eq!(listed_recovery(&at), listed, "the key before stays");
}

#[test]
fn a_person_s_new_key_is_never_read_back_from_the_file_it_was_written_to() {
    // Verifies: CLI-035, decision 0060 amended 2026-12-26 -- a person's
    // run types a new key back from the paper, or reads it from a file of
    // their own, never from the file its words were just written to: that
    // file is refused by what it is, under its own name or through a link,
    // and the key is void. Technique: equivalence partition of the file
    // read back in a person's run -- the same name, a link to it. Oracle:
    // the refusal's words, the file taken away again, the project as it was.
    let at = project_with("recovery-read-itself", "");
    founded(&at);
    let written = at.join("written.txt");
    let link = at.join("link.txt");
    std::os::unix::fs::symlink(&written, &link).expect("a link to where the words go");
    let before = files_of(&at);
    for read in [&written, &link] {
        let (ok, said) = run(
            &at,
            &[
                "admin",
                "recovery-key",
                "--recovery-key-output",
                &written.display().to_string(),
                "--recovery-key-file",
                &read.display().to_string(),
            ],
            &[PHRASE],
        );
        assert!(
            !ok && says_whole(
                &said,
                &format!(
                    "--recovery-key-file {} is the file the words were just written to, which \
                     matches itself and proves no paper",
                    read.display()
                )
            ),
            "{said}"
        );
        assert!(!written.exists(), "taken away again: {said}");
        assert_eq!(files_of(&at), before, "the project as it was");
    }
}

#[test]
fn a_word_the_reader_corrected_down_a_pipe_is_said_by_its_place_alone() {
    // Verifies: CLI-044 -- a word of the recovery key's paper the reader
    // corrected is shown on a terminal alone (`admin.rs`'s recovery test);
    // down a pipe, `admin add --recovery` says its place, never the word.
    // Technique: equivalence partition of where standard output goes -- a
    // pipe. Oracle: the place said, the word nowhere, the person admitted.
    let at = project_with("recovery-corrected-piped", "");
    founded(&at);
    let paper = at.join("paper.txt");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "admin",
            "recovery-key",
            "--recovery-key-output",
            &paper.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    let written = std::fs::read_to_string(&paper).expect("the words");
    let mut words: Vec<&str> = written
        .split_whitespace()
        .filter(|token| !token.bytes().all(|byte| byte.is_ascii_digit()))
        .collect();
    let right = words[13].to_owned();
    words[13] = if right == "zoo" { "zone" } else { "zoo" };
    let miscopied = at.join("miscopied.txt");
    std::fs::write(&miscopied, words.join(" ")).expect("miscopied");
    let carl = at.join("carl/id_atomos");
    super::common::asks(&at, &carl, "carl", PHRASE);
    let fingerprint = super::opened(&carl).public().expect("public").fingerprint();
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "admin",
            "add",
            "carl",
            "--right=full",
            "--recovery",
            "--fingerprint",
            &fingerprint,
            "--recovery-key-file",
            &miscopied.display().to_string(),
        ],
        &[],
    );
    assert!(
        ok && said.contains("Administrator admitted by the recovery key")
            && says_whole(&said, "word 14 is miscopied"),
        "{said}"
    );
    assert!(!said.contains(&format!("'{right}'")), "{said}");
    assert!(!said.contains("is probably"), "{said}");
}
