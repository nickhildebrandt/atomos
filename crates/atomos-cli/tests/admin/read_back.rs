// SPDX-License-Identifier: Apache-2.0

//! The recovery key's flags from the outside: `--recovery-key-file` read
//! and `--recovery-key-output` written only where a command uses them, and
//! a new key's words read back from the file named -- the words shown, or
//! the key is void and the one before stays.

use std::path::Path;

use super::common::{PHRASE, Workspace, atomos, run, says_whole};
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
fn a_secret_s_flag_beside_what_reads_no_such_secret_is_a_usage_error() {
    // Verifies: CLI-025, CLI-012 -- --passphrase-file is read only where a
    // key it opens signs: the recovery key opens no administrator's key, so
    // the flag beside it is a usage error, exit 2, naming the flag it cannot
    // stand beside, before anything is read. Technique: one case for each
    // command that takes the flag beside --recovery. Oracle: the status, the
    // flag named, and the project as it was.
    let at = project_with("secret-flags-unread", "");
    founded(&at);
    let before = files_of(&at);
    let paper = at.join("paper.txt");
    let paper_text = paper.display().to_string();
    for (line, beside) in [
        (
            "admin add anna --right full --recovery --passphrase-file",
            "--recovery",
        ),
        ("approve 00 --recovery --passphrase-file", "--recovery"),
    ] {
        let mut arguments: Vec<&str> = line.split(' ').collect();
        arguments.push(&paper_text);
        let produced = atomos()
            .args(&arguments)
            .current_dir(&*at)
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = super::common::said(&produced);
        assert_eq!(produced.status.code(), Some(2), "{arguments:?}: {said}");
        assert!(
            said.contains("cannot be used with") && said.contains(beside),
            "{arguments:?} beside {beside}: {said}"
        );
    }
    assert_eq!(files_of(&at), before, "the project as it was");
    assert!(!paper.exists(), "nothing written");
}

#[test]
fn a_rehearsal_takes_a_secret_s_file_and_ends_as_its_run_without_reading_it() {
    // Verifies: CLI-060, CLI-030 -- a rehearsal takes --passphrase-file and
    // --recovery-key-file as its run does, checks the file without reading
    // it, and ends with the run's exit and refusal. Technique: each command
    // that rehearses an act signed with the key, its file not there, run
    // and rehearsed. Oracle: the two runs' status and last line alike,
    // neither a usage error, the file refused as unreadable, and the
    // project as it was.
    let at = project_with("secret-flags-rehearsed", "");
    founded(&at);
    let anna = at.join("anna/id_atomos");
    super::common::asks(&at, &anna, "anna", PHRASE);
    super::admits(&at, &anna, "anna");
    let (_held, passphrase) = super::common::passphrase_file(PHRASE);
    let passphrase = passphrase.display().to_string();
    let before = files_of(&at);
    let missing = at.join("missing.txt").display().to_string();
    let words = at.join("words.txt").display().to_string();
    // Each line with the file it lacks: the passphrase's, and -- the
    // passphrase's file there -- the one the words are read back from.
    for (line, phrase_from, lacking) in [
        (
            "admin set anna --right=diagnostics",
            missing.as_str(),
            "the passphrase of your administrator key",
        ),
        (
            "key create recovery --recovery-key-file",
            missing.as_str(),
            "the passphrase of your administrator key",
        ),
        (
            "key create recovery --recovery-key-file",
            passphrase.as_str(),
            "the recovery key's 27 words, typed back from your paper",
        ),
    ] {
        let mut arguments: Vec<&str> = line.split(' ').collect();
        if line.ends_with("-file") {
            arguments.extend([missing.as_str(), "--recovery-key-output", &words]);
        }
        arguments.extend(["--passphrase-file", phrase_from]);
        let ended = |arguments: &[&str]| {
            let produced = atomos()
                .args(arguments)
                .current_dir(&*at)
                .env("ATOMOS_ADMIN_KEY", super::common::administrator_key(&at))
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let said = super::common::said(&produced);
            let last = said
                .trim_end()
                .lines()
                .last()
                .unwrap_or_default()
                .to_owned();
            (produced.status.code(), last, said)
        };
        let (run_status, run_last, run_said) = ended(&arguments);
        arguments.push("-n");
        let (status, last, said) = ended(&arguments);
        assert_ne!(status, Some(2), "{arguments:?}: {said}");
        assert_eq!(
            (status, &last),
            (run_status, &run_last),
            "{said}\n{run_said}"
        );
        assert!(
            said.contains(&format!("reading {lacking} from")) && said.contains("missing.txt"),
            "{arguments:?}: {said}"
        );
    }
    assert_eq!(files_of(&at), before, "the project as it was");
}

#[test]
fn a_person_s_words_read_back_from_the_file_they_go_to_are_refused_before_the_first_step() {
    // Verifies: decision 0060 amended 2026-12-26, CLI-060 -- a person's
    // new key read back from the file its words are written to would match
    // itself and prove no paper: refused before anything is made, run and
    // rehearsed alike, however the file is spelt. Technique: the
    // partition's class a person's run naming one file twice, spelt as
    // given, with `./`, and through `..` of a directory beside it. Oracle:
    // the refusal's words, both runs alike, and the project and the file
    // as they were.
    let at = project_with("recovery-read-back-itself", "");
    founded(&at);
    let (_held, passphrase) = super::common::passphrase_file(PHRASE);
    let passphrase = passphrase.display().to_string();
    std::fs::create_dir(at.join("sub")).expect("a directory beside");
    let before = files_of(&at);
    for spelt in ["./words.txt", "sub/../words.txt"] {
        let line = [
            "key",
            "create",
            "recovery",
            "--recovery-key-output",
            "words.txt",
            "--recovery-key-file",
            spelt,
            "--passphrase-file",
            &passphrase,
        ];
        for arguments in [&line[..], &[&line[..], &["-n"]].concat()] {
            let produced = atomos()
                .args(arguments)
                .current_dir(&*at)
                .env("ATOMOS_ADMIN_KEY", super::common::administrator_key(&at))
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let said = super::common::said(&produced);
            assert!(
                produced.status.code() == Some(1)
                    && said.contains(&format!(
                        "--recovery-key-file {spelt} names the file the words are written to"
                    )),
                "{arguments:?}: {said}"
            );
            assert_eq!(files_of(&at), before, "the project as it was");
            assert!(!at.join("words.txt").exists(), "nothing written");
        }
    }
}

#[test]
fn a_new_key_read_back_from_a_file_not_there_or_of_other_words_is_void() {
    // Verifies: CLI-025, CLI-035 -- a new recovery key's words read back
    // from the file --recovery-key-file names must be the words shown: a
    // file that cannot be read, or one of another key's words, voids the
    // key and leaves the one before, the file its words went to taken
    // away again. Technique: equivalence partition of the file read back --
    // the same as written (made), another key's, none, and the same spelt
    // through `..` of a directory beside it (made). Oracle: the refusal's
    // words, the files, and the key the project lists.
    let at = project_with("recovery-read-back", "");
    founded(&at);
    let [first, second, third, missing] =
        ["first.txt", "second.txt", "third.txt", "missing.txt"].map(|name| at.join(name));
    let text = |path: &Path| path.display().to_string();
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "key",
            "create",
            "recovery",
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
            "key",
            "rotate",
            "recovery",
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
    assert!(!second.exists(), "taken away again: {said}");
    assert_eq!(listed_recovery(&at), listed, "the key before stays");
    // None to read.
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "key",
            "rotate",
            "recovery",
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
    assert!(!third.exists(), "nothing written: {said}");
    assert_eq!(listed_recovery(&at), listed, "the key before stays");
    // Its own file, spelt through a directory beside it: one file, read
    // back, and the key replaced.
    std::fs::create_dir(at.join("sub")).expect("a directory beside");
    let (ok, said) = run(
        &at,
        &[
            "--yes",
            "key",
            "rotate",
            "recovery",
            "--recovery-key-output",
            "fourth.txt",
            "--recovery-key-file",
            "sub/../fourth.txt",
        ],
        &[PHRASE],
    );
    assert!(ok, "{said}");
    assert_ne!(listed_recovery(&at), listed, "the key replaced");
}

#[test]
fn a_person_s_new_key_is_never_read_back_from_the_file_it_was_written_to() {
    // Verifies: CLI-035, decision 0060 amended 2026-12-26 -- a person's
    // run types a new key back from the paper, or reads it from a file of
    // their own, never from the file its words are written to: that file
    // is refused before the first step, under its own name as itself, and
    // through a link as no file there to read. Technique: equivalence
    // partition of the file read back in a person's run -- the same name,
    // a link to it. Oracle: the refusal's words, nothing written, the
    // project as it was.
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
                "key",
                "create",
                "recovery",
                "--recovery-key-output",
                &written.display().to_string(),
                "--recovery-key-file",
                &read.display().to_string(),
            ],
            &[PHRASE],
        );
        // Before the first step: by its name, and through a link as no file
        // there to read, the words not written yet.
        let refused = if read == &written {
            format!(
                "--recovery-key-file {} names the file the words are written to, which would \
                 match itself and prove no paper",
                read.display()
            )
        } else {
            format!(
                "reading the recovery key's 27 words, typed back from your paper from {}: No \
                 such file or directory",
                read.display()
            )
        };
        assert!(!ok && says_whole(&said, &refused), "{said}");
        assert!(!written.exists(), "never written: {said}");
        assert_eq!(files_of(&at), before, "the project as it was");
    }
}

#[test]
fn a_person_s_words_read_back_from_a_file_that_holds_no_text_void_the_key() {
    // Verifies: CLI-035, decision 0060 amended 2026-12-26 -- a person's
    // own file, there and readable before the first step, that holds no
    // text once it is read: the key is void, the file its words went to
    // taken away again, and nothing made. Technique: equivalence partition
    // of the file read back in a person's run -- one that is no UTF-8.
    // Oracle: the refusal's words, the file of the words gone, the project
    // as it was.
    let at = project_with("recovery-read-no-text", "");
    founded(&at);
    let written = at.join("written.txt");
    let paper = at.join("paper.txt");
    std::fs::write(&paper, [0xff, 0xfe, 0x0a]).expect("no text");
    let before = files_of(&at);
    let (ok, said) = run(
        &at,
        &[
            "key",
            "create",
            "recovery",
            "--recovery-key-output",
            &written.display().to_string(),
            "--recovery-key-file",
            &paper.display().to_string(),
        ],
        &[PHRASE],
    );
    assert!(
        !ok && says_whole(
            &said,
            "asking for the recovery key's 27 words, typed back from your paper"
        ) && says_whole(&said, "is not UTF-8 text")
            && says_whole(
                &said,
                &format!("{} was taken away again", written.display())
            ),
        "{said}"
    );
    assert!(!written.exists(), "taken away again: {said}");
    assert_eq!(files_of(&at), before, "the project as it was");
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
            "key",
            "create",
            "recovery",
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

/// Verifies: REQ-CLI-207, REQ-VAULT-209, CLI-044. Technique: scenario. Oracle: specification.
/// Secret material is written only to a terminal or to the file named for
/// it, and a command that would write it anywhere else refuses before its
/// first step, naming the flag. The table of its conditions -- standard
/// output a terminal or not, `--recovery-key-output` none, a free file, `-`
/// or a file there, `--yes` or not -- is judged whole in
/// `src/admin/recovery.rs`
/// (`a_new_key_s_words_go_where_the_table_of_its_conditions_says`); these
/// scenarios hold its rules end to end: no file on a terminal, shown, in
/// `admin.rs`
/// (`init_prints_one_recovery_key_that_reads_back_opens_the_vault_and_is_kept_nowhere`);
/// no file down a pipe, refused (this test); no file at a terminal whose
/// standard output a shell redirected to a file, refused
/// (`a_person_s_new_key_never_goes_to_the_file_a_shell_redirected_standard_output_to`);
/// no file under `--yes` on a terminal, refused
/// (`a_script_s_new_key_goes_to_a_file_and_never_to_the_terminal`);
/// a free file, written for its owner alone, and a file there, refused, in
/// `admin.rs` (`a_recovery_key_file_is_written_for_its_owner_alone_and_never_over_another`).
/// Decided by the refusal and its status, and the directory as it was: no
/// project, no key.
#[test]
fn a_new_recovery_key_goes_to_a_terminal_or_a_named_file_and_never_down_a_pipe() {
    let at = Workspace::new("recovery-piped");
    let produced = atomos()
        .args([
            "init",
            "--people=4",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
            "--passphrase-file",
            "-",
        ])
        .current_dir(&*at)
        .env("ATOMOS_ADMIN_KEY", super::common::administrator_key(&at))
        .stdin(format!("{PHRASE}\n"))
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = super::common::said(&produced);
    // 1, as every refusal of a run is today: the exit codes of CLI-012 are
    // M3.42's.
    assert_eq!(produced.status.code(), Some(1), "{said}");
    assert!(
        says_whole(
            &said,
            "the recovery key's words are shown only on a terminal, and standard output is none: \
             name a file for them with --recovery-key-output <PATH>. Nothing was made"
        ),
        "{said}"
    );
    assert!(!said.contains("PROJECT RECOVERY KEY"), "{said}");
    assert!(
        files_of(&at).iter().all(Option::is_none),
        "no project, no vault, no key: {said}"
    );
}

/// The case a person meets, beside the pipe's: `atomos init > init.log`
/// typed at a terminal, so that the passphrase's questions are asked and
/// answered there -- standard input and standard error the terminal --
/// while standard output is the file the shell opened for it. The words
/// would go into that file while the terminal asked them back, words it
/// never showed (clarity round 82, SI82-1): standard output is no terminal,
/// so the run is refused before its first step, as down a pipe. Decided by
/// the refusal, the file holding no word, and the directory as it was: no
/// project, no key.
#[test]
fn a_person_s_new_key_never_goes_to_the_file_a_shell_redirected_standard_output_to() {
    // Verifies: CLI-044, REQ-VAULT-209 -- the words go to a terminal or to
    // the file --recovery-key-output names, standard output's terminal
    // deciding, never standard input's. Technique: partition, the class a
    // person's run at a terminal whose standard output is a file. Oracle:
    // the refusal's words, the redirected file and the directory as they
    // were.
    let at = Workspace::new("recovery-redirected");
    let (_held, passphrase) = super::common::passphrase_file(PHRASE);
    let atomos = super::common::released::alone().display().to_string();
    let passphrase = passphrase.display().to_string();
    let produced = atomos_testkit::run::Run::new("sh")
        .args([
            "-c",
            "exec \"$0\" \"$@\" > init.log",
            &atomos,
            "init",
            "--people=4",
            "--mail=ada@example.org",
            "--administrator",
            "ada",
            "--passphrase-file",
            &passphrase,
        ])
        .current_dir(&*at)
        .env(atomos_testkit::run::STATE_HOME, super::common::state())
        .env("ATOMOS_ADMIN_KEY", super::common::administrator_key(&at))
        .on_a_terminal()
        .env("TERM", "dumb")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = super::common::said(&produced);
    assert_eq!(produced.status.code(), Some(1), "{said}");
    assert!(
        says_whole(
            &said,
            "the recovery key's words are shown only on a terminal, and standard output is none: \
             name a file for them with --recovery-key-output <PATH>. Nothing was made"
        ),
        "{said}"
    );
    let written = std::fs::read_to_string(at.join("init.log")).unwrap_or_else(|error| {
        panic!("the file the shell opened: {}", atomos_error::said(&error))
    });
    assert!(
        !written.contains("PROJECT RECOVERY KEY") && !said.contains("PROJECT RECOVERY KEY"),
        "no word in the file, none on the terminal: {written:?} {said}"
    );
    assert!(
        files_of(&at).iter().all(Option::is_none),
        "no project, no vault, no key: {said}"
    );
}

#[test]
fn a_script_s_new_key_goes_to_a_file_and_never_to_the_terminal() {
    // Verifies: CLI-044, decision 0060 amended 2026-12-26 -- under --yes
    // nobody writes the words down from the terminal, and the file a
    // script reads them back from could hold no words made a moment
    // before: a script's new key goes to the file --recovery-key-output
    // names, and one for the terminal is refused before the first step --
    // rehearsed as run (CLI-060). Technique: the partition's class a
    // script's run on a terminal with no file for the words, run and
    // rehearsed. Oracle: the refusal's words, nothing shown, the project as
    // it was.
    let at = project_with("recovery-script-terminal", "");
    founded(&at);
    let (_held, passphrase) = super::common::passphrase_file(PHRASE);
    let before = files_of(&at);
    let passphrase = passphrase.display().to_string();
    let paper = at.join("paper.txt").display().to_string();
    let line = [
        "--yes",
        "key",
        "create",
        "recovery",
        "--passphrase-file",
        &passphrase,
        "--recovery-key-file",
        &paper,
    ];
    for arguments in [&line[..], &[&line[..], &["-n"]].concat()] {
        let produced = atomos()
            .args(arguments)
            .current_dir(&*at)
            .env("ATOMOS_ADMIN_KEY", super::common::administrator_key(&at))
            .on_a_terminal()
            .env("TERM", "dumb")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let said = super::common::said(&produced);
        assert!(
            !produced.status.success()
                && says_whole(
                    &said,
                    "under --yes nobody writes the recovery key's words down from the terminal: \
                     a script writes them to a file with --recovery-key-output <PATH> and reads \
                     them back from it with --recovery-key-file <PATH>."
                ),
            "{arguments:?}: {said}"
        );
        assert!(!said.contains("PROJECT RECOVERY KEY"), "{said}");
        assert_eq!(files_of(&at), before, "the project as it was");
    }
}

#[test]
fn a_person_with_no_terminal_is_steered_to_one_and_never_to_a_file() {
    // Verifies: decision 0060 amended 2026-12-26 -- a person types a new
    // key's words back from the paper; with no terminal to type on, the
    // refusal asks for one and names no file to read them from. Technique:
    // the partition's class a person's run with no terminal, the words to a
    // file. Oracle: the refusal's words, no flag of a file named, the
    // project as it was and no words written.
    let at = project_with("recovery-person-untyped", "");
    founded(&at);
    let (_held, passphrase) = super::common::passphrase_file(PHRASE);
    let words = at.join("words.txt");
    let before = files_of(&at);
    // Started as the harness never starts a person's run: with nothing to
    // type on.
    let produced = atomos()
        .args([
            "key",
            "create",
            "recovery",
            "--passphrase-file",
            &passphrase.display().to_string(),
            "--recovery-key-output",
            &words.display().to_string(),
        ])
        .current_dir(&*at)
        .env("ATOMOS_ADMIN_KEY", super::common::administrator_key(&at))
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = super::common::said(&produced);
    assert!(
        !produced.status.success()
            && says_whole(
                &said,
                "the new recovery key's words are typed back from the paper, on a terminal, and \
             there is none here to type them on: run it on a terminal."
            ),
        "{said}"
    );
    assert!(!said.contains("--recovery-key-file"), "{said}");
    assert!(!words.exists(), "nothing written: {said}");
    assert_eq!(files_of(&at), before, "the project as it was");
}
