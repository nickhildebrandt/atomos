// SPDX-License-Identifier: Apache-2.0

//! The tests of the daemon's answers: each kind of claim asked of a
//! machine's state, the line an answer is said on, its evidence -- what was
//! asked, the raw answer and when -- and the programs the daemon talks to; a
//! module of its own beside `answer` so that neither file is longer than the
//! rule's bound (C-LENGTH-1).

#![cfg(test)]

#[test]
fn a_program_talked_to_hears_and_answers_a_line_at_a_time_and_says_how_it_ended() {
    use std::io::{BufRead, Read, Write};
    let mut cat = super::talk_to(&["cat"]).expect("cat started");
    assert!(cat.id() > 0);
    assert_eq!(cat.ended(), None);
    let mut input = cat.input().expect("its standard input");
    let mut output = std::io::BufReader::new(cat.output().expect("its standard output"));
    // Each pipe taken once.
    assert!(cat.input().is_none() && cat.output().is_none());
    let mut errors = cat.errors().expect("its standard error");
    assert!(cat.errors().is_none());
    writeln!(input, "many").expect("told");
    input.flush().expect("told at once");
    let mut line = String::new();
    output.read_line(&mut line).expect("answered");
    assert_eq!(line, "many\n");
    // Its input ended, it ends, and says how.
    drop(input);
    line.clear();
    assert_eq!(output.read_line(&mut line).expect("its end"), 0);
    let until = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
    let ended = loop {
        if let Some(ended) = cat.ended() {
            break ended;
        }
        assert!(std::time::Instant::now() < until, "cat did not end");
        std::thread::yield_now();
    };
    assert_eq!(ended, "exit status: 0");
    let mut complained = String::new();
    errors.read_to_string(&mut complained).expect("read");
    assert_eq!(complained, "");
    // What a program that failed complained of, read once it ended.
    let mut cat = super::talk_to(&["cat", "/nonexistent"]).expect("cat started");
    let mut output = cat.output().expect("its standard output");
    let mut printed = String::new();
    output.read_to_string(&mut printed).expect("its end");
    let mut complained = String::new();
    cat.errors()
        .expect("its standard error")
        .read_to_string(&mut complained)
        .expect("read");
    // Its words are its locale's.
    assert_eq!(printed, "");
    assert!(
        complained.starts_with("cat: /nonexistent: ") && complained.ends_with('\n'),
        "{complained}"
    );
}

#[test]
fn a_program_that_is_not_there_says_why_it_was_not_started() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-answer-unstarted-")
        .tempdir()
        .expect("a directory of the test's own");
    let nowhere = temporary.path().join("nowhere");
    let program = nowhere.to_str().expect("UTF-8");
    let Err(why) = super::start(&[program]) else {
        panic!("a program that is not there was started");
    };
    assert!(
        why.starts_with(&format!("{program} could not be started: "))
            && why.ends_with("(os error 2)"),
        "{why}"
    );
    let Err(why) = super::talk_to(&[program]) else {
        panic!("a program that is not there was started");
    };
    assert!(
        why.starts_with(&format!("{program} could not be started: "))
            && why.ends_with("(os error 2)"),
        "{why}"
    );
}

/// Verifies: REQ-SEC-3. Technique: example. Oracle: specification --
/// the daemon asks the machine's own shadow file.
#[test]
fn a_locked_password_is_asked_of_the_machine_s_own_shadow_file() {
    // Read by root, it holds no entry of the name: another answer; by
    // anybody else the system refuses the read: a refusal
    // (M3.226).
    let denied = std::fs::read("/etc/shadow")
        .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied);
    let answer = about(&claim("password-locked", &["atomos-no-such-account"]));
    let ((false, Answer::Failed(why)) | (true, Answer::Refused(why))) = (denied, &answer) else {
        panic!("no account of that name is on this machine: {answer:?}");
    };
    assert!(why.starts_with("/etc/shadow "), "{why}");
}

#[test]
fn a_path_without_an_access_control_list_holds_no_entry() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-testd-acl-")
        .tempdir()
        .expect("a directory of the test's own");
    let path = temporary.path().join("file");
    std::fs::write(&path, "x").expect("written");
    let path_said = path.display().to_string();
    let Answer::Failed(why) = about(&claim("file-acl", &[&path_said, "group:adm:r-x"])) else {
        panic!("a file without an access control list holds no entry of one");
    };
    assert!(why.ends_with("has no access control list"), "{why}");
    let _ = std::fs::remove_file(&path);
    let Answer::Failed(why) = about(&claim("file-acl", &[&path_said, "group:adm:r-x"])) else {
        panic!("a path that is not there holds nothing");
    };
    assert!(why.ends_with("is not there"), "{why}");
}

use proptest::prelude::{Just, Strategy as _, prop_assert_eq, proptest};

use super::{
    Answer, Failing, Listed, Outcome, Said, about, content, in_walking_order, shorten, value,
};
use crate::claim::Claim;

#[test]
fn a_kernel_setting_s_claim_is_answered_from_the_kernel_s_own_proc_sys() {
    // Requirement: a claim of the kind is asked of the running kernel,
    // under /proc/sys. Technique: a setting every Linux kernel shows the
    // same, read by the claim's own dispatch. Oracle: uname(2)'s system
    // name, which `kernel.ostype` is.
    assert!(matches!(
        about(&claim("kernel-setting", &["kernel.ostype", "Linux"])),
        Answer::Ok(_)
    ));
    assert!(matches!(
        about(&claim("kernel-setting-not", &["kernel/ostype", "Linux"])),
        Answer::Failed(_)
    ));
}

/// A claim of this kind, with these fields.
fn claim(kind: &str, fields: &[&str]) -> Claim {
    Claim {
        id: "area:facet".to_owned(),
        live: false,
        origin: "field:1".to_owned(),
        kind: kind.to_owned(),
        fields: fields.iter().map(|field| (*field).to_owned()).collect(),
    }
}

/// A directory of one test's own, or a file in one, gone when the test
/// is.
struct Scratch {
    directory: tempfile::TempDir,
    path: String,
}

impl std::ops::Deref for Scratch {
    type Target = str;

    fn deref(&self) -> &str {
        &self.path
    }
}

fn directory(name: &str) -> Scratch {
    let directory = tempfile::Builder::new()
        .prefix(&format!("atomos-testd-{name}-"))
        .tempdir()
        .expect("a directory of the test's own");
    Scratch {
        path: directory.path().to_string_lossy().into_owned(),
        directory,
    }
}

/// A file called `name`, with these contents, in a directory of its own.
fn file(name: &str, contents: &str) -> Scratch {
    let mut scratch = directory(name);
    let path = scratch.directory.path().join(name);
    std::fs::write(&path, contents).expect("a writable temporary directory");
    scratch.path = path.to_string_lossy().into_owned();
    scratch
}

/// Each kind a module of its own answers is reached through the one
/// dispatch, and its answer is the module's: a claim of each that
/// cannot hold here, failed with the module's reason.
#[test]
fn the_kinds_of_the_daemon_s_own_modules_are_answered_through_the_dispatch() {
    for (kind, fields, why) in [
        (
            "memory-share",
            &["/nonexistent/size", "0", "1"][..],
            "/nonexistent/size cannot be read",
        ),
        (
            "capabilities",
            &["x.service", "zz"],
            "\"zz\" is no capability set",
        ),
        (
            "fully-named",
            &["guest", "x", "y"],
            "\"guest\" is no machine's name",
        ),
        (
            "sshd-reads",
            &["hostkey"],
            "[\"hostkey\"] are no keywords each with a value",
        ),
        (
            "time-source-answers",
            &["atomos-nowhere.invalid"],
            "no status of the time service",
        ),
        (
            "link-held",
            &["atomos-none0", "carrier", "none"],
            "the kernel has no interface atomos-none0",
        ),
        (
            "route-taken",
            &["nowhere", "lo", "-"],
            "\"nowhere\" is no address",
        ),
        (
            "kea-serves-not",
            &["atomos-none0"],
            "atomos-none0 is not there",
        ),
    ] {
        let Answer::Failed(said) = about(&claim(kind, fields)) else {
            panic!("{kind} cannot hold here");
        };
        assert!(said.starts_with(why), "{kind}: {said}");
    }
}

#[test]
fn a_path_is_asked_of_the_filesystem_and_can_fail() {
    // What `test -e` could not do: the claim fails when the path is not
    // there, and when it is there as the wrong kind of thing.
    let path = file("path-is", "x");
    let folder = directory("path-is-a-directory");
    assert_eq!(
        about(&claim("path-is", &[&path, "anything"])),
        Answer::Ok(value("file"))
    );
    assert_eq!(
        about(&claim("path-is", &[&path, "file"])),
        Answer::Ok(value("file"))
    );
    assert_eq!(
        about(&claim("path-is", &[&folder, "directory"])),
        Answer::Ok(value("directory"))
    );

    let Answer::Failed(why) = about(&claim("path-is", &[&path, "directory"])) else {
        panic!("a file is not a directory");
    };
    assert!(why.contains("is not a directory"), "{why}");
    let Answer::Failed(why) = about(&claim("path-is", &["/nonexistent/x", "anything"])) else {
        panic!("nothing is not something");
    };
    assert!(why.contains("is not there"), "{why}");
    assert!(
        !matches!(about(&claim("path-is", &[&path, "socket"])), Answer::Ok(_)),
        "a kind this daemon does not know is not a pass"
    );
}

/// Verifies: M0.268 (a passing claim keeps its evidence), `path-is`.
/// Technique: equivalence partitions of what is at a path beside a file and
/// a directory -- a symbolic link, asked of itself and not of what it points
/// at, and a character device. Oracle: lstat(2)'s file types, said as
/// `path-is` names them: the raw answer of a claim that held.
#[test]
fn anything_at_a_path_is_said_as_the_kind_of_file_it_is() {
    let target = file("path-is-a-link-target", "x");
    let folder = directory("path-is-a-link");
    let link = format!("{}/link", &*folder);
    std::os::unix::fs::symlink(&*target, &link).expect("a symbolic link");
    assert_eq!(
        about(&claim("path-is", &[&link, "anything"])),
        Answer::Ok(value("symbolic link"))
    );
    assert_eq!(
        about(&claim("path-is", &["/dev/null", "anything"])),
        Answer::Ok(value("another kind of file"))
    );
}

/// Verifies: `file-equals` (docs/boot/testd.md, its row). Technique: fault
/// injection -- a path that is not there. Oracle: the claim said the file
/// would be there: a failed claim, said as not there, as `file-contains`
/// says it, and no error.
#[test]
fn a_file_that_is_not_there_equals_nothing() {
    assert_eq!(
        about(&claim(
            "file-equals",
            &["/nonexistent/atomos/hostname", "gw01"]
        )),
        Answer::Failed("/nonexistent/atomos/hostname is not there".to_owned())
    );
}

#[test]
fn a_desktop_session_s_claim_is_answered_by_what_the_desktop_reads() {
    // Asked here as every claim is: a page of the manual that is not
    // there fails, said as the desktop's own answer says it.
    assert_eq!(
        about(&claim(
            "manual-page",
            &["/nonexistent/atomos/html/desktop/calculator.html"]
        )),
        Answer::Failed("/nonexistent/atomos/html/desktop/calculator.html is not there".into())
    );
}

#[test]
fn a_disc_claim_is_answered_by_the_disc_s_mount() {
    // Asked here as every claim is: the disc's own answer, never a kind
    // this daemon does not know -- under a directory nothing can be
    // written to, so that nothing is mounted, whoever runs the test.
    let Answer::Failed(why) = about(&claim(crate::disc::KIND, &["/proc/nowhere"])) else {
        panic!("written nowhere");
    };
    assert!(why.contains("disc.iso could not be written"), "{why}");
}

/// Requirement: STD-STRUCT-27 -- what a start wrote is asked as every
/// claim is, by its own answer, never a kind this daemon does not know.
/// Technique: one representative, held to the kind's own answer of the
/// same host. Oracle: docs/boot/testd.md (`writes-declared`).
#[test]
fn what_a_start_wrote_is_answered_by_its_own_kind() {
    // Whatever this host holds at the record's place: the same answer.
    assert_eq!(
        about(&claim(crate::written::KIND, &["/etc/machine-id"])),
        crate::written::about(crate::written::KIND, &["/etc/machine-id"]).expect("its kind")
    );
}

/// Requirement M3.150 (`journal`): a journal's claim is asked as every
/// claim is, by the journal's own answer -- here to fields the line
/// format does not have (docs/boot/testd.md), so that no journal is
/// read, whoever runs the test.
#[test]
fn a_journal_claim_is_answered_by_the_journal_s_reader() {
    for kind in ["journal", "journal-not"] {
        assert_eq!(
            about(&claim(kind, &["u.service"])),
            Answer::Failed(
                "a journal claim with 1 field(s): a unit, a severity, an identifier and a \
                     text are asked"
                    .to_owned()
            ),
            "{kind}"
        );
    }
}

/// Requirement M4.97 (`nothing-denied`): asked as every claim is, by
/// the daemon's own reader of the kernel's records -- on the host the
/// test runs on, whatever its journal holds: an answer of the kind's
/// own, never one of a kind this daemon does not understand.
#[test]
fn a_claim_that_apparmor_refused_nothing_is_answered_by_the_daemon_s_own_reader() {
    let answer = about(&claim("nothing-denied", &[]));
    assert!(
        !answer.detail().contains("this daemon does not understand"),
        "{answer:?}"
    );
    assert_eq!(
        about(&claim("nothing-denied", &["x"])),
        Answer::Failed(
            "this daemon does not understand a \"nothing-denied\" claim with 1 field(s)".to_owned()
        )
    );
}

#[test]
fn a_file_that_says_what_the_claim_said_it_would() {
    let path = file("contains", "one\ntwo\nthree\n");
    // A file's contents by their length and digest alone; a value it
    // equals whole.
    assert_eq!(
        about(&claim("file-contains", &[&path, "two"])),
        Answer::Ok(content("one\ntwo\nthree\n"))
    );
    assert_eq!(
        about(&claim("file-equals", &[&path, "one\ntwo\nthree"])),
        Answer::Ok(value("one\ntwo\nthree"))
    );
}

#[test]
fn a_file_that_says_something_else_says_what() {
    let path = file("other", "nothing like it\n");
    let Answer::Failed(why) = about(&claim("file-contains", &["/nonexistent", "x"])) else {
        panic!("a file that is not there is a failed claim, not an error");
    };
    assert!(why.contains("is not there"), "{why}");

    // Technique: partition (a file that holds another value). Oracle:
    // the specification's value table -- the contents expected and the
    // contents found, trimmed, apart from why.
    let answer = about(&claim("file-equals", &[&path, "something"]));
    assert_eq!(
        answer,
        Answer::compared(
            false,
            format!("{} holds \"nothing like it\"", &*path),
            "something".to_owned(),
            "nothing like it".to_owned()
        ),
        "and says what it does hold"
    );
    assert_eq!(answer.word(), "failed");
    assert!(answer.fails() && !answer.holds());
    assert_eq!(answer.values(), Some(("something", "nothing like it")));
}

#[test]
fn room_is_compared_with_its_bound_and_said_with_both_values_where_it_fails() {
    // Technique: boundary -- nought and the most bytes there are, on
    // each side of the bound -- and partition of the fields that are no
    // claim. Oracle: the specification: `MemAvailable` in kibibytes,
    // `statvfs(3)`'s available fragments, `at-least` holding at the bytes
    // or more and `less-than` below them; a failure says both values.
    let scratch = directory("room");
    let directory: &str = &scratch;
    let most = u64::MAX.to_string();
    for (kind, fields) in [
        ("memory-available", vec!["0", "at-least"]),
        ("space-available", vec![directory, "0", "at-least"]),
        ("memory-available", vec![most.as_str(), "less-than"]),
    ] {
        // Its raw answer is the bytes found, in decimal digits alone:
        // the number varies, its form does not.
        let answer = about(&claim(kind, &fields));
        let Answer::Ok(Said::Whole(ref bytes)) = answer else {
            panic!("{kind} {fields:?}: {answer:?}");
        };
        assert!(
            !bytes.is_empty()
                && bytes.bytes().all(|byte| byte.is_ascii_digit())
                && (bytes == "0" || !bytes.starts_with('0')),
            "{kind} {fields:?}: {bytes:?}"
        );
    }
    for (kind, fields, expected) in [
        (
            "memory-available",
            vec![most.as_str(), "at-least"],
            format!("at least {most}"),
        ),
        (
            "space-available",
            vec![directory, most.as_str(), "at-least"],
            format!("at least {most}"),
        ),
        (
            "memory-available",
            vec!["0", "less-than"],
            "less than 0".to_owned(),
        ),
    ] {
        let answer = about(&claim(kind, &fields));
        let (said, found) = answer.values().expect("compared");
        assert_eq!(said, expected);
        assert!(found.parse::<u64>().is_ok(), "{found}");
        assert!(answer.fails(), "{answer:?}");
        assert!(answer.detail().ends_with(&format!("bytes, not {expected}")));
    }
    assert_eq!(
        about(&claim("memory-available", &["many", "at-least"])),
        Answer::Failed("\"many\" \"at-least\" are no bytes and bound".to_owned())
    );
    assert_eq!(
        about(&claim("memory-available", &["1", "at-most"])),
        Answer::Failed("\"1\" \"at-most\" are no bytes and bound".to_owned())
    );
    let Answer::Failed(why) = about(&claim(
        "space-available",
        &["/nonexistent/x", "1", "at-least"],
    )) else {
        panic!("a path that is not there is no room");
    };
    assert!(why.starts_with("/nonexistent/x: "), "{why}");
}

#[test]
fn a_claim_about_the_arc_is_answered_by_its_own_module() {
    // Oracle: docs/boot/testd.md's `arc-limits`, one share from 1 to 100.
    assert_eq!(
        about(&claim("arc-limits", &["0"])),
        Answer::Failed("\"0\" is no share from 1 to 100".to_owned())
    );
}

#[test]
fn the_memory_available_is_read_in_bytes_from_the_kernel_s_kibibytes() {
    // Technique: partition of what /proc/meminfo may say. Oracle: proc(5):
    // `MemAvailable:` and a number of kibibytes, `kB`.
    assert_eq!(
        super::memory_said(
            "MemTotal:  8 kB\nMemAvailable:    2048 kB\n",
            "MemAvailable"
        ),
        Ok(2_097_152)
    );
    for none in [
        "MemTotal: 8 kB\n",
        "MemAvailable: many kB\n",
        "MemAvailable: 2048\n",
    ] {
        assert_eq!(
            super::memory_said(none, "MemAvailable"),
            Err("/proc/meminfo says no MemAvailable in kB".to_owned()),
            "{none}"
        );
    }
}

#[test]
fn each_answer_is_said_on_the_line_the_specification_reads_with_its_values() {
    // Technique: partition -- each speaker, a bare answer and a compared
    // one. Oracle: the specification's answer line, read by its one
    // definition (atomos_test_world::answer).
    use atomos_test_world::answer::{Answer as Line, Speaker, Verdict};
    let claim = claim("file-equals", &["/etc/hostname", "gw01"]);
    let took = std::time::Duration::from_millis(7);
    let compared = Answer::compared(
        false,
        "it holds gw02".to_owned(),
        "gw01".to_owned(),
        "gw02".to_owned(),
    );
    let read =
        Line::read(&compared.lines(Speaker::Machine, &claim, (None, took, 1_798_134_594_000))[0])
            .expect("an answer line");
    assert_eq!(
        read,
        Line {
            reason: "it holds gw02".to_owned(),
            took: Some(7),
            expected: Some("gw01".to_owned()),
            found: Some("gw02".to_owned()),
            kind: Some("file-equals".to_owned()),
            asked: Some(Said::Whole("/etc/hostname\tgw01".to_owned())),
            at: Some(1_798_134_594_000),
            outcome: Some(Outcome::Otherwise),
            ..Line::new(Speaker::Machine, Verdict::Failed, "area:facet", "field:1")
        }
    );
    let bare = Line::read(
        &Answer::Ok(value("gw01")).lines(
            Speaker::Prober,
            &claim,
            (Some("lan"), took, 1_798_134_594_000),
        )[0],
    )
    .expect("an answer line");
    assert_eq!(
        (
            bare.verdict,
            bare.from.as_deref(),
            bare.reason.as_str(),
            bare.found
        ),
        (Verdict::Ok, Some("lan"), "", None)
    );
    // Each way of failing said on its line, and none where it held
    // (M3.226).
    assert_eq!(bare.outcome, None);
    for (failed, outcome) in [
        (Answer::Failed("why".to_owned()), Outcome::Otherwise),
        (Answer::Refused("why".to_owned()), Outcome::Refused),
        (Answer::Silent("why".to_owned()), Outcome::Silent),
        (Answer::Stopped("why".to_owned()), Outcome::Stopped),
    ] {
        let read = Line::read(&failed.lines(Speaker::Prober, &claim, (None, took, 1))[0])
            .expect("an answer line");
        assert_eq!(
            (read.verdict, read.outcome, read.reason.as_str()),
            (Verdict::Failed, Some(outcome), "why")
        );
    }
    for (answer, verdict) in [
        (Answer::Elsewhere("the prober"), Verdict::Elsewhere),
        (Answer::Unbuilt("later".to_owned()), Verdict::Unbuilt),
        (Answer::Unjudged("not made".to_owned()), Verdict::Unjudged),
        (Answer::Measured("3 ms".to_owned()), Verdict::Ok),
        (
            Answer::compared(
                true,
                "in 3 ms".to_owned(),
                "within 5 ms".to_owned(),
                "3 ms".to_owned(),
            ),
            Verdict::Ok,
        ),
    ] {
        let line =
            Line::read(&answer.lines(Speaker::Machine, &claim, (None, took, 1_798_134_594_000))[0])
                .expect("an answer line");
        assert_eq!(line.verdict, verdict, "{answer:?}");
        assert_eq!(line.reason, answer.detail());
    }
}

#[test]
fn a_very_long_value_is_cut_rather_than_printed_whole() {
    let path = file("long", &"x".repeat(500));
    let answer = about(&claim("file-equals", &[&path, "short"]));
    let (why, (_, found)) = (answer.detail(), answer.values().expect("compared"));
    assert!(why.len() < 200, "a report line is a line: {}", why.len());
    assert!(why.contains('…'), "{why}");
    assert_eq!(
        found,
        shorten(&"x".repeat(500)),
        "the value found is cut as well"
    );
    assert_eq!(shorten("short"), "short", "and a short one is untouched");
}

#[test]
fn what_a_command_says_and_what_it_does_not() {
    assert_eq!(
        about(&claim("command-contains", &["atomos", "echo", "atomos"])),
        Answer::Ok(content("atomos\n"))
    );
    assert_eq!(
        about(&claim("command-excludes", &["nowhere", "echo", "atomos"])),
        Answer::Ok(content("atomos\n"))
    );

    let Answer::Failed(why) = about(&claim("command-contains", &["missing", "echo", "x"])) else {
        panic!("the output does not contain it");
    };
    assert!(
        why.contains("echo x"),
        "the command is in the message: {why}"
    );
}

#[test]
fn a_command_that_failed_says_nothing_about_what_it_did_not_print() {
    // A command that fails prints its error, and the error has no
    // `secret` in it: excluded, it would have passed.
    let Answer::Failed(why) = about(&claim(
        "command-excludes",
        &["secret", "sh", "-c", "echo boom >&2; exit 3"],
    )) else {
        panic!("a command that failed answered nothing");
    };
    assert!(why.contains("exited with exit status: 3"), "{why}");
    assert_eq!(
        about(&claim(
            "command-excludes",
            &["secret", "echo", "nothing here"]
        )),
        Answer::Ok(content("nothing here\n"))
    );
}

#[test]
fn a_yes_or_no_is_asked_by_how_the_command_ends() {
    assert_eq!(
        about(&claim("command-succeeds", &["true"])),
        Answer::Ok(content(""))
    );
    assert_eq!(
        about(&claim("attack", &["workload", "true"])),
        Answer::Ok(content(""))
    );
    assert!(about(&claim("attack", &["workload", "false"])).fails());
    let Answer::Failed(why) = about(&claim("command-succeeds", &["sh", "-c", "echo no; exit 1"]))
    else {
        panic!("it did not succeed");
    };
    assert!(why.contains("exited with") && why.contains("no"), "{why}");
    // A long script said whole, to the test at its end that failed, and
    // its own words at length: what tells one failure from another.
    let script = format!(
        "{}; echo {} >&2; [ \"$(echo 1)\" -ge 2 ]",
        ": ".repeat(40),
        "why ".repeat(super::COMPLAINT / 4 + 10)
    );
    let Answer::Failed(why) = about(&claim("command-succeeds", &["sh", "-c", &script])) else {
        panic!("it did not succeed");
    };
    let (command, said) = why
        .split_once(" exited with exit status: 1: ")
        .expect("both");
    assert_eq!(command, format!("sh -c {script}"), "the command whole");
    assert!(command.ends_with("-ge 2 ]"), "{why}");
    assert!(
        said.starts_with(&"why ".repeat(super::COMPLAINT / 4 - 10)),
        "{why}"
    );
    assert_eq!(said.chars().count(), super::COMPLAINT + 1, "{why}");
    // What it said over several lines, said on the one line of the
    // daemon's answer.
    let Answer::Failed(why) = about(&claim(
        "command-succeeds",
        &[
            "sh",
            "-c",
            "printf 'Job failed.\\n\\n  the fetch was refused\\n' >&2; exit 1",
        ],
    )) else {
        panic!("it did not succeed");
    };
    assert!(
        why.ends_with("exited with exit status: 1: Job failed.; the fetch was refused"),
        "{why}"
    );
    assert!(matches!(
        about(&claim("command-succeeds", &["/nonexistent/program"])),
        Answer::Failed(_)
    ));
}

#[test]
fn a_command_that_cannot_be_run_is_a_failed_claim_and_says_so() {
    let Answer::Failed(why) = about(&claim("command-contains", &["x", "/nonexistent/program"]))
    else {
        panic!("a claim about a program that is not there is not a pass");
    };
    assert!(why.contains("could not be run"), "{why}");
}

#[test]
fn what_a_command_complained_of_is_no_answer() {
    // An error that names what was asked about -- a profile, an account --
    // is not the answer about it: a needle found there passed a claim
    // about something that was not there.
    let Answer::Failed(why) = about(&claim(
        "command-contains",
        &[
            "office",
            "sh",
            "-c",
            "echo 'no such profile office' >&2; exit 10",
        ],
    )) else {
        panic!("an error naming the needle is not an answer");
    };
    assert!(why.contains("matched"), "{why}");
    assert_eq!(
            about(&claim(
                "command-contains",
                &["system", "sh", "-c", "echo 'id: system-x: no such user' >&2"]
            )),
            Answer::Failed(
                "nothing in the output of sh -c echo 'id: system-x: no such user' >&2 matched \"system\": id: system-x: no such user"
                    .to_owned()
            ),
            "even where the command itself ends well"
        );
}

#[test]
fn a_refusal_is_answered_by_what_the_command_complained_of() {
    // The bus refuses a caller as `busctl` says it: on its standard
    // error, and with a status that is not 0.
    assert_eq!(
        about(&claim(
            "command-refused",
            &[
                "Access denied",
                "sh",
                "-c",
                "echo 'Call failed: Access denied' >&2; exit 1",
            ],
        )),
        Answer::Ok(content("Call failed: Access denied\n"))
    );
    // A command that worked was refused nothing, whatever it printed.
    assert_eq!(
        about(&claim(
            "command-refused",
            &["Access denied", "echo", "Access denied"]
        )),
        Answer::Failed("echo Access denied was not refused: Access denied".to_owned())
    );
    // And one that failed for another reason is no answer about the
    // refusal -- nor are the refusal's words on its output.
    assert_eq!(
        about(&claim(
            "command-refused",
            &[
                "Access denied",
                "sh",
                "-c",
                "echo Access denied; echo 'Unknown object' >&2; exit 1",
            ],
        )),
        Answer::Failed(
            "sh -c echo Access denied; echo 'Unknown object' >&2; exit 1 exited with exit \
                 status: 1, and its complaint does not say \"Access denied\": Access denied\n\
                 Unknown object"
                .to_owned()
        )
    );
    let Answer::Failed(why) = about(&claim(
        "command-refused",
        &["Access denied", "/nonexistent/program"],
    )) else {
        panic!("a program that is not there refused nothing");
    };
    assert!(why.contains("could not be run"), "{why}");
}

#[test]
fn a_failure_quotes_the_answer_it_did_get() {
    assert_eq!(
        about(&claim("command-contains", &["na", "echo", "s \"yes\""])),
        Answer::Failed(
            "nothing in the output of echo s \"yes\" matched \"na\": s \"yes\"".to_owned()
        ),
    );
    assert_eq!(
        about(&claim("command-contains", &["na", "true"])),
        Answer::Failed(
            "nothing in the output of true matched \"na\": it printed nothing".to_owned()
        ),
    );
}

#[test]
fn a_link_that_points_where_it_should() {
    let target = file("link-target", "x");
    let path = target.directory.path().join("link");
    std::os::unix::fs::symlink(&*target, &path).expect("a symbolic link");
    let path = path.to_string_lossy().into_owned();

    assert_eq!(
        about(&claim("symlink-ends-with", &[&path, "link-target"])),
        Answer::Ok(value(&*target))
    );
    let Answer::Failed(why) = about(&claim("symlink-ends-with", &[&path, "somewhere/else"])) else {
        panic!("it does not point there");
    };
    assert!(why.contains("points at"), "{why}");

    let plain = file("not-a-link", "x");
    assert!(matches!(
        about(&claim("symlink-ends-with", &[&plain, "x"])),
        Answer::Failed(_)
    ));
}

#[test]
fn a_mode_that_is_not_the_one_claimed_says_the_one_it_is() {
    let path = file("mode", "x");
    atomos_testkit::mode::set(&*path, 0o640).expect("a settable mode");

    assert_eq!(
        about(&claim("file-mode", &[&path, "640"])),
        Answer::Ok(value("640"))
    );
    let Answer::Failed(why) = about(&claim("file-mode", &[&path, "644"])) else {
        panic!("it is not 644");
    };
    // The path, what it is and what was wanted: a departure said whole.
    assert_eq!(why, format!("{} is 640, not 644", &*path), "{why}");
}

#[test]
fn an_owner_given_as_a_number_is_compared_as_one() {
    // The build takes a numeric owner as it is, so the claim has to as
    // well: looked up as a name, 33 would be "www-data" and never "33".
    use std::os::unix::fs::MetadataExt as _;
    let path = file("numeric", "x");
    let metadata = std::fs::metadata(&*path).expect("there");
    let (uid, gid) = (metadata.uid().to_string(), metadata.gid().to_string());

    assert_eq!(
        about(&claim("file-owner", &[&path, &uid])),
        Answer::Ok(value(&uid))
    );
    assert_eq!(
        about(&claim("file-group", &[&path, &gid])),
        Answer::Ok(value(&gid))
    );
    let other = (metadata.uid() + 1).to_string();
    let Answer::Failed(why) = about(&claim("file-owner", &[&path, &other])) else {
        panic!("it is not owned by {other}");
    };
    assert!(why.ends_with(&format!("{uid}, not {other}")), "{why}");
}

#[test]
fn a_private_key_under_the_directory_is_found_and_named() {
    let root = directory("keys");
    let deeper = root.directory.path().join("deeper");
    std::fs::create_dir_all(&deeper).expect("a writable temporary directory");
    let key = deeper.join("id_ed25519");
    std::fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nnot really\n")
        .expect("a writable file");

    let Answer::Failed(why) = about(&claim("no-private-keys", &[&root])) else {
        panic!("there is one, two directories down");
    };
    assert!(why.contains("id_ed25519"), "and it says which file: {why}");

    // Under a tree the claim names as a service's own, passed over --
    // that tree alone.
    let own = deeper.display().to_string();
    assert_eq!(
        about(&claim("no-private-keys", &[&root, &own])),
        Answer::Ok(value(format!(
            "0 files under {} looked at, none like a private key",
            root.path
        )))
    );
    let Answer::Failed(_) = about(&claim("no-private-keys", &[&root, &format!("{own}er")])) else {
        panic!("another tree passed over, and the key found");
    };

    std::fs::remove_file(&key).expect("it goes again");
    std::fs::write(deeper.join("notes"), "nothing secret\n").expect("a writable file");
    assert_eq!(
        about(&claim("no-private-keys", &[&root])),
        Answer::Ok(value(format!(
            "1 file under {} looked at, none like a private key",
            root.path
        )))
    );

    // Two: the first by name is said ([`in_walking_order`]).
    for name in ["id_b", "id_a"] {
        std::fs::write(deeper.join(name), "-----BEGIN PRIVATE KEY-----\n")
            .expect("a writable file");
    }
    let Answer::Failed(why) = about(&claim("no-private-keys", &[&root])) else {
        panic!("there are two");
    };
    assert!(why.contains("id_a") && !why.contains("id_b"), "{why}");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_directory_is_walked_the_same_in_every_order_listed(
        (listed, shuffled) in proptest::collection::btree_map(
            "[a-z_.]{1,6}",
            proptest::sample::select(vec![Listed::Directory, Listed::File, Listed::Other]),
            0..12,
        )
        .prop_flat_map(|listed| {
            let listed: Vec<(std::ffi::OsString, Listed)> =
                listed.into_iter().map(|(name, kind)| (name.into(), kind)).collect();
            (Just(listed.clone()), Just(listed).prop_shuffle())
        })
    ) {
        let walked = in_walking_order(shuffled);
        // The files by name, then the directories by name; nothing else.
        let of = |wanted: Listed| -> Vec<std::ffi::OsString> {
            listed
                .iter()
                .filter(|(_, kind)| *kind == wanted)
                .map(|(name, _)| name.clone())
                .collect()
        };
        prop_assert_eq!(walked, (of(Listed::File), of(Listed::Directory)));
    }
}

#[test]
fn a_log_file_of_its_own_is_found_and_named_and_the_journal_is_not_one() {
    // What a machine looks like that keeps to the rule: the journal's
    // files under its own directory, a link to the documentation, a log
    // that is a link to /dev/null, directories a package made and nothing
    // writes into.
    let root = directory("logs");
    let log = |path: &str| root.directory.path().join(path);
    for directory in ["journal/0123", "apt", "runit/ssh"] {
        std::fs::create_dir_all(log(directory)).expect("a writable temporary directory");
    }
    std::fs::write(log("journal/0123/system.journal"), "LPKSHHRH").expect("written");
    std::os::unix::fs::symlink("/dev/null", log("dpkg.log")).expect("linked");
    std::os::unix::fs::symlink("../doc/README.logs", log("README")).expect("linked");
    let journal = log("journal");
    let journal = journal.to_string_lossy();
    assert_eq!(
        about(&claim("no-log-files", &[&root, &journal])),
        Answer::Ok(value(format!(
            "4 directories under {} walked, no file in them beside the journal but those \
                 excused",
            root.path
        )))
    );

    // A file of anybody's own, at the top or two directories down, empty
    // or not, is found -- every one of them, in order, three by name.
    for path in ["syslog", "apt/history.log", "runit/ssh/current", "wtmp"] {
        std::fs::write(log(path), "").expect("written");
    }
    let Answer::Failed(why) = about(&claim("no-log-files", &[&root, &journal])) else {
        panic!("four files of their own are four too many");
    };
    assert!(
        why.starts_with(&format!(
            "{0}/apt/history.log, {0}/runit/ssh/current, {0}/syslog, and 1 more",
            root.path
        )),
        "{why}"
    );
    assert!(
        why.ends_with(": a file of its own beside the journal"),
        "{why}"
    );

    // And one excused by name is excused, without the rest going with it.
    let wtmp = log("wtmp");
    let wtmp = wtmp.to_string_lossy();
    let Answer::Failed(why) = about(&claim("no-log-files", &[&root, &journal, &wtmp])) else {
        panic!("three are still three too many");
    };
    assert!(!why.contains("wtmp") && !why.contains("more"), "{why}");
}

#[test]
fn a_log_directory_that_cannot_be_looked_at_is_not_a_pass() {
    let Answer::Failed(why) = about(&claim("no-log-files", &["/nowhere/at/all"])) else {
        panic!("what is not there was not seen to hold no log");
    };
    assert!(why.contains("could not be looked at"), "{why}");
}

/// The first private key the walk under `root` finds, if any.
fn key_under(root: &std::path::Path, own: &[&str]) -> Result<Option<String>, Answer> {
    super::private_key_under(root, own).map(|looked| looked.key)
}

#[test]
fn the_host_key_this_machine_made_for_itself_is_not_a_leak() {
    // The claim would otherwise fail on every machine that works: the image
    // ships no host key, `sshd` makes one the first time it starts, and by
    // the time anything asks, it is there (master prompt section 25).
    let scratch = directory("hostkey");
    let root = scratch.directory.path().to_path_buf();
    let ssh = root.join("etc/ssh");
    std::fs::create_dir_all(&ssh).expect("a writable temporary directory");
    let host = ssh.join("ssh_host_ed25519_key");
    std::fs::write(&host, "-----BEGIN OPENSSH PRIVATE KEY-----\nmade here\n")
        .expect("a writable file");

    assert_eq!(
        key_under(&root, &[]),
        Ok(None),
        "a host key in /etc/ssh is what a machine that works looks like"
    );

    // And the same file under another name is still found: what is excused
    // is the host key, not the directory.
    let other = ssh.join("service.key");
    std::fs::write(&other, "-----BEGIN PRIVATE KEY-----\nsomething else\n")
        .expect("a writable file");
    let found = key_under(&root, &[])
        .expect("readable")
        .expect("the other key is found");
    assert!(found.ends_with("service.key"), "{found}");
}

#[test]
fn a_snakeoil_key_is_a_leak_like_any_other() {
    // No machine makes one (the cryptography standard of 2026-12-13):
    // found where ssl-cert would have put it, it is found, and named.
    let scratch = directory("snakeoil");
    let root = scratch.directory.path().to_path_buf();
    let private = root.join("etc/ssl/private");
    std::fs::create_dir_all(&private).expect("a writable temporary directory");
    std::fs::write(
        private.join("ssl-cert-snakeoil.key"),
        "-----BEGIN PRIVATE KEY-----\nmade here\n",
    )
    .expect("a writable file");
    let found = key_under(&root, &[])
        .expect("readable")
        .expect("the snakeoil key is found");
    assert!(found.ends_with("ssl-cert-snakeoil.key"), "{found}");
}

#[test]
fn what_cannot_be_looked_at_is_not_a_pass() {
    // A root that is not there, or is a file rather than a directory, was
    // seen to hold no key by nobody.
    for root in ["/nonexistent/root", "/etc/hostname"] {
        let Answer::Failed(why) = about(&claim("no-private-keys", &[root])) else {
            panic!("{root} could not be looked in");
        };
        assert!(why.contains("could not be looked at"), "{why}");
    }
}

#[test]
fn a_host_key_in_a_root_filesystem_kept_inside_this_one_is_not_excused() {
    // The machine's own keys are the ones in its own /etc/ssh; a tree
    // kept inside it has an etc/ssh of its own, and a key there was put
    // there by something.
    let scratch = directory("nested-hostkey");
    let nested = scratch.directory.path().join("var/lib/machines/c/etc/ssh");
    std::fs::create_dir_all(&nested).expect("a writable temporary directory");
    std::fs::write(
        nested.join("ssh_host_ed25519_key"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nshipped\n",
    )
    .expect("a writable file");
    let found = key_under(scratch.directory.path(), &[])
        .expect("readable")
        .expect("a key that is not this machine's");
    assert!(found.contains("var/lib/machines"), "{found}");
}

#[test]
fn a_pipe_in_the_walk_is_passed_rather_than_waited_on() {
    // Opening a pipe waits for a writer; one under the root would have
    // held the daemon until it was killed, with no summary.
    let scratch = directory("pipe");
    let made = atomos_testkit::run::command("mkfifo")
        .arg(scratch.directory.path().join("a-pipe"))
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    assert_eq!(key_under(scratch.directory.path(), &[]), Ok(None));
}

/// Partition: a command past its patience of a second. Oracle: the
/// daemon's contract for every command it runs -- one that does not end
/// within its patience is stopped, and the failure names it and the
/// patience. Held by its cause, never by how soon it came (§5d rule 45):
/// only a command stopped at its patience is said not to have answered;
/// one left to its end, thirty seconds on, would have answered.
#[test]
fn a_command_that_does_not_answer_is_stopped_and_named() {
    let unran = super::output_within(&["sleep", "30"], std::time::Duration::from_secs(1))
        .expect_err("it does not finish in time");
    // No answer within its patience: the claim it answers met none
    // (M3.226).
    let super::Unran::Unanswered(why) = &unran else {
        panic!("an end that never came was taken for another: {unran:?}");
    };
    assert!(
        why.contains("sleep 30 did not answer within 1 seconds"),
        "{why}"
    );
    assert!(matches!(Answer::from(unran), Answer::Silent(_)));
}

#[test]
fn an_absence_is_not_shown_by_a_journal_read_that_left_a_file_out_every_time() {
    // Nothing printed, a file skipped each time: the claim that a line
    // is absent fails, saying why; the claim that one is present holds
    // where the reads found it all the same.
    let (_directory, journalctl) = crate::journal::tests::counting(
        "journalctl",
        "echo 'present'; echo 'An error was encountered while opening journal file or \
             directory /run/log/journal/x, ignoring file: Permission denied' >&2",
    );
    let absent = super::about_a_command("command-excludes", &["absent", &journalctl])
        .expect("a claim about a command");
    let super::Answer::Failed(why) = absent else {
        panic!("an absence held on an incomplete read: {absent:?}")
    };
    assert!(
        why.contains("left a journal file out in each of its 3 reads"),
        "{why}"
    );
    let present = super::about_a_command("command-contains", &["present", &journalctl])
        .expect("a claim about a command");
    assert!(matches!(present, super::Answer::Ok(_)), "{present:?}");
}

#[test]
fn a_key_after_its_certificates_is_found_and_the_words_alone_are_not() {
    // The build's rule, asked again on the machine: a bundle with the key
    // last is a key; a library carrying the words as a constant, and a
    // script that looks for them, are not.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-testd-bundle-")
        .tempdir()
        .expect("a directory of the test's own");
    let root = temporary.path();
    let mut library = b"\x7fELF\x02\x01\x01\x00".to_vec();
    library.extend_from_slice(&[0; 1024]);
    library.extend_from_slice(b"\x00-----BEGIN PRIVATE KEY-----\x00");
    std::fs::write(root.join("libcrypto.so.3"), library).expect("written");
    std::fs::write(
        root.join("check-keys"),
        "#!/bin/sh\ngrep -q -- '-----BEGIN PRIVATE KEY-----' \"$1\"\n",
    )
    .expect("written");
    assert_eq!(key_under(root, &[]), Ok(None));

    let certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(
        root.join("site.pem"),
        format!(
            "{}-----BEGIN PRIVATE KEY-----\nBBBB\n",
            certificate.repeat(8)
        ),
    )
    .expect("written");
    let found = key_under(root, &[])
        .expect("readable")
        .expect("the bundle's key is found");
    assert!(found.ends_with("site.pem"), "{found}");
}

#[test]
fn the_machine_s_zone_is_asked_without_the_caller_s() {
    let named = |zone| {
        super::running::dated(zone)
            .get_envs()
            .map(|(key, value)| (key.to_owned(), value.map(ToOwned::to_owned)))
            .collect::<Vec<_>>()
    };
    assert_eq!(named(None), [("TZ".into(), None)]);
    assert_eq!(
        named(Some("Pacific/Kiritimati")),
        [("TZ".into(), Some("Pacific/Kiritimati".into()))]
    );
}

#[test]
fn the_zone_this_machine_is_in_is_asked_of_the_c_library() {
    // Whatever zone the machine running this test is in, it is in *that*
    // one and not in another: the answer is a comparison rather than a
    // table, so the test needs no fixture and is right in every season.
    let here = std::fs::read_link("/etc/localtime")
        .map_or_default(|target| target.to_string_lossy().into_owned());
    let mine = here.split("zoneinfo/").nth(1).unwrap_or("UTC").to_owned();

    // Its raw answer: the offset and abbreviation `date` gave, the one
    // value the claim is judged by.
    let mut date = super::running::dated(None);
    date.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let offset = atomos_testkit::run::finished(
        date.spawn().expect("date starts"),
        atomos_testkit::timeout::Timeout::Answer,
    )
    .expect("date runs");
    assert_eq!(
        about(&claim("timezone", &[&mine])),
        Answer::Ok(value(String::from_utf8_lossy(&offset.stdout).trim())),
        "{mine}"
    );

    // And somewhere else is somewhere else. Kiritimati is fourteen hours
    // ahead of UTC, so no machine anywhere agrees with it and with its own
    // zone at once -- unless it is there, which is why the machine's own
    // zone is excluded rather than assumed.
    let elsewhere = if mine == "Pacific/Kiritimati" {
        "Pacific/Niue"
    } else {
        "Pacific/Kiritimati"
    };
    let Answer::Failed(why) = about(&claim("timezone", &[elsewhere])) else {
        panic!("this machine is not in {elsewhere}");
    };
    assert!(why.contains(elsewhere), "{why}");
}

#[test]
fn the_console_holds_the_layout_where_it_holds_the_compiled_keymap() {
    use super::keymap_held;

    let directory = directory("held");
    let at = std::path::Path::new(&*directory);
    let console = at.join("console");
    let console_said = console.to_string_lossy().into_owned();
    let held = |argv: &[&str]| keymap_held("de", at, argv);
    let Answer::Failed(why) = held(&["true"]) else {
        panic!("no compiled keymap to compare with");
    };
    assert!(
        why.ends_with("holds no one keymap the build compiled for de"),
        "{why}"
    );
    // Not a gzip file: zcat fails, and says so.
    let cache = at.join("cached_UTF-8_del.kmap.gz");
    std::fs::write(&cache, "keycode 16 = +U+0071\n").expect("written");
    let Answer::Failed(why) = held(&["true"]) else {
        panic!("a cache that cannot be read compares with nothing");
    };
    assert!(why.contains("could not be read"), "{why}");
    std::fs::write(at.join("cached_UTF-8_del.kmap"), "keycode 16 = +U+0071\n").expect("written");
    let gzipped = atomos_testkit::run::command("gzip")
        .args(["-f", "-n"])
        .arg(at.join("cached_UTF-8_del.kmap"))
        .status()
        .expect("gzip runs");
    assert!(gzipped.success());
    let Answer::Failed(why) = held(&["false"]) else {
        panic!("a console that cannot be read holds nothing");
    };
    assert!(why.starts_with("the console could not be read: "), "{why}");
    let Answer::Failed(why) = held(&["/nonexistent/dumpkeys"]) else {
        panic!("a console that cannot be read holds nothing");
    };
    assert!(why.starts_with("the console could not be read: "), "{why}");
    // The kernel's own encoding of a letter, as `dumpkeys` prints it.
    std::fs::write(&console, "keycode 16 = +0x0b71\n").expect("written");
    assert_eq!(
        held(&["cat", &console_said]),
        Answer::Ok(value("1 of 1 keys loaded as de compiled them"))
    );
    std::fs::write(&console, "keycode 16 = +0x0b61\n").expect("written");
    let Answer::Failed(why) = held(&["cat", &console_said]) else {
        panic!("another layout is not this one");
    };
    assert!(
        why.starts_with("the console is holding another layout"),
        "{why}"
    );
}

#[test]
fn the_compiled_keymap_is_the_one_cache_of_a_keymap_there() {
    use super::compiled_keymap;

    let directory = directory("keymap");
    let at = std::path::Path::new(&*directory);
    assert_eq!(compiled_keymap(&at.join("absent")), None, "no directory");
    std::fs::write(at.join("cached_setup_font.sh"), "").expect("written");
    std::fs::write(at.join("remap.kmap.gz"), "").expect("written");
    assert_eq!(compiled_keymap(at), None, "no cache of a keymap");
    std::fs::write(at.join("cached_UTF-8_del.kmap.gz"), "").expect("written");
    assert_eq!(
        compiled_keymap(at),
        Some(at.join("cached_UTF-8_del.kmap.gz"))
    );
    std::fs::write(at.join("cached_ISO-8859-15_del.kmap.gz"), "").expect("written");
    assert_eq!(compiled_keymap(at), None, "two to choose between");
}

#[test]
fn a_keymap_is_read_as_the_character_each_key_plainly_makes() {
    use super::characters;

    // Both dialects, and everything that is not a character.
    // Both dialects, as the two tools print them -- a letter with a `+`
    // in front -- and everything that is not a character.
    let printed = "keymaps 0-127\n\
                       keycode   1 = 0xf01b\n\
                       keycode  21 = +0x0b7a         +0x0b5a\n\
                       keycode  16 = +U+0071 +U+0051 Control_q\n\
                       keycode   2 = 0x0031          0x0021\n\
                       \tkeycode  12 = U+00DF          U+003F\n\
                       keycode  44 = y\n\
                       keycode  nonsense = 0x0078\n\
                       keycode 200 =\n\
                       something else entirely\n";
    let read = characters(printed);

    assert_eq!(read[&21], 0x7a, "a letter, the plain column");
    assert_eq!(read[&16], 0x71, "and a letter as ckbcomp writes it");
    assert_eq!(read[&2], 0x31, "a key that is not a letter");
    assert_eq!(read[&12], 0xdf, "and the other dialect, however indented");
    assert_eq!(
        read.len(),
        4,
        "a function key, a name, a keycode that is not a number and an empty \
             binding are none of them a layout's business: {read:?}"
    );
}

/// Requirement decision 0277 §3: partition of a test of steps' kinds,
/// each the one word `atomos_test_world::steps` defines for the build
/// and the daemon alike -- the run's to do and ask, never the machine's.
/// Oracle: docs/boot/testd.md's kinds.
#[test]
fn a_test_of_steps_and_its_acts_are_the_run_s_by_the_world_s_own_words() {
    use atomos_test_world::steps::{DISTURB, RESTART, STEPS, UPGRADE};

    for kind in [STEPS, RESTART, DISTURB, UPGRADE] {
        assert!(
            matches!(super::of_the_run(kind), Some(Answer::Elsewhere(_))),
            "{kind}"
        );
    }
    assert_eq!(super::of_the_run("file-exists"), None);
}

#[test]
fn what_this_machine_cannot_answer_is_named_rather_than_passed() {
    for kind in [
        "port-open",
        "port-closed",
        "echo-answered",
        "echo-unanswered",
        "routes",
        "no-route",
        "forwards-port",
        "echoed",
        "not-echoed",
        "resolves",
        "resolves-not",
        "http",
        "http-not",
        "http-node",
        "http-node-not",
        "tls",
        "tls-not",
        "clocked",
        "not-clocked",
        "nts-time",
        "leased",
        "not-leased",
        "apart",
        "name-refused",
        "name-held",
        "names-reloaded",
        "exposed",
        "exposed-not",
        "encrypted",
        "encrypted-not",
        "latency",
        "latency-not",
        "synproxied",
        "window-scaled",
        "unspoofed",
        "bogon-refused",
        "dhcp-flood-withstood",
        "reflected",
        "reflected-under-flood",
        "answered-afar",
        "audited",
        "audited-not",
        "ssh-audited",
        "tls-audited",
        "joined",
        "joined-out",
        "kept",
        "logs-in",
        "answers-for",
        "answers-not-for",
        "reached-apart",
        "file-matches-source",
        "mode-from-source",
        "tree-matches-source",
        "artefact",
        // A test's steps and its acts, which the run does and asks
        // (decision 0277 §3).
        "steps",
        "restart",
        "disturb",
        "upgrade",
    ] {
        let Answer::Elsewhere(who) = about(&claim(kind, &["a", "b"])) else {
            panic!("{kind} is not a question for the machine itself");
        };
        assert!(!who.is_empty(), "and it says whose question it is");
    }
}

#[test]
fn a_claim_about_a_link_s_neighbours_is_asked_of_the_machine_s_model() {
    // Oracle: docs/boot/testd.md -- the machine answers it; on a host
    // with no atomos Network Manager, its model is not there to ask.
    let answer = about(&claim("neighbour-untold", &["lan", "fibre"]));
    assert_eq!(
        answer.word(),
        "failed",
        "asked of a model that is not there"
    );
    assert!(
        answer.detail().contains("de.ts13.atomos.NetworkManager"),
        "{}",
        answer.detail()
    );
}

#[test]
fn a_claim_about_what_is_not_built_is_asked_and_is_never_a_failure() {
    // Where it holds, it holds; where it does not, the claim says why.
    let there = file("unbuilt-there", "x");
    let holding = claim("unbuilt", &["the reason", "path-is", &there, "anything"]);
    assert_eq!(about(&holding), Answer::Ok(value("file")));
    let missing = claim(
        "unbuilt",
        &[
            "the unit is Q-149's to decide",
            "path-is",
            "/nowhere/at/all",
            "file",
        ],
    );
    assert_eq!(
        about(&missing),
        Answer::Unbuilt("the unit is Q-149's to decide".to_owned())
    );
    // A kind that compares, by whether it holds: not built where it
    // does not, its values with it -- never failed.
    let room = claim("unbuilt", &["why", "memory-available", "0", "at-least"]);
    assert!(
        matches!(about(&room), Answer::Ok(Said::Whole(ref bytes)) if bytes.bytes().all(|byte| byte.is_ascii_digit())),
        "the inner answer, its bytes its raw answer: {:?}",
        about(&room)
    );
    let cramped = claim("unbuilt", &["why", "memory-available", "1", "less-than"]);
    assert_eq!(about(&cramped), Answer::Unbuilt("why".to_owned()));
    // And one with nothing inside it is a claim the two halves disagree
    // about.
    assert!(matches!(
        about(&claim("unbuilt", &["why"])),
        Answer::Failed(_)
    ));
}

#[test]
fn a_kind_this_daemon_has_never_heard_of_is_not_quietly_ignored() {
    // Which is what the two halves disagreeing about the format looks
    // like, and it is worth seeing.
    let Answer::Failed(why) = about(&claim("something-new", &["a"])) else {
        panic!("an unknown kind is not a pass");
    };
    assert!(why.contains("does not understand"), "{why}");

    // The right kind with the wrong number of fields is the same thing.
    assert!(matches!(
        about(&claim("file-contains", &["only-a-path"])),
        Answer::Failed(_)
    ));
}

/// What a clock makes of a request.
type Answering = fn(&[u8]) -> Vec<u8>;

/// A clock on this machine that answers one request the way `answer`
/// makes of it.
fn a_clock(answer: Answering) -> std::net::SocketAddrV4 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
    let std::net::SocketAddr::V4(at) = atomos_testkit::port::Port::of_datagrams(&socket)
        .expect("its port")
        .address()
    else {
        panic!("bound to an IPv4 address");
    };
    std::thread::spawn(move || {
        let mut request = [0_u8; 512];
        if let Ok((length, from)) = socket.recv_from(&mut request) {
            let _ = socket.send_to(&answer(&request[..length]), from);
        }
    });
    at
}

/// A server's answer: mode 4, the request's transmit time as its origin,
/// and a leap indicator that says it is not synchronised yet.
fn served(request: &[u8]) -> Vec<u8> {
    let mut answer = vec![0_u8; 48];
    answer[0] = 0xe4;
    answer[24..32].copy_from_slice(&request[40..48]);
    answer
}

#[test]
fn a_clock_answers_when_it_answers_this_request_synchronised_or_not() {
    // Its raw answer: the alarm (LI 3) and stratum 0 it said, in 48 bytes.
    assert_eq!(
        super::asked_for_the_time(a_clock(served)),
        Ok(value("LI 3 stratum 0 mode 4, 48 bytes"))
    );
}

#[test]
fn only_a_server_s_answer_to_this_request_is_an_answer() {
    let answers: [(Answering, &str); 3] = [
        (
            |request| {
                let mut answer = served(request);
                answer[0] = 0x23;
                answer
            },
            "in mode 3",
        ),
        (|request| served(request)[..47].to_vec(), "47 bytes"),
        (
            |request| {
                let mut answer = served(request);
                answer[31] ^= 1;
                answer
            },
            "not this request",
        ),
    ];
    // Another answer than a server's to this request (M3.226).
    for (answer, why) in answers {
        let Err(Failing {
            outcome: Outcome::Otherwise,
            why: refused,
        }) = super::asked_for_the_time(a_clock(answer))
        else {
            panic!("{why}: taken for a server's answer, or for no answer");
        };
        assert!(refused.contains(why), "{refused:?}");
    }
}

#[test]
fn a_clock_that_is_not_there_does_not_answer() {
    // A port held that refuses every datagram: nobody answers there,
    // and no other test's socket is given it meanwhile (§5d rule 37).
    let (_held, at) = atomos_testkit::listening::refusing_datagrams();
    let failed = super::asked_for_the_time(at).expect_err("nobody is there");
    // Its port said unreachable, a refusal -- where the kernel's ICMP
    // budget, which every test on the host shares, lets it be said; else
    // no answer (M3.226). Either way it says what it asked.
    assert!(
        matches!(failed.outcome, Outcome::Refused | Outcome::Silent)
            && failed.why.contains("for the time: its answer: "),
        "{failed:?}"
    );
}

#[test]
fn a_clock_that_hears_and_never_answers_is_no_answer() {
    // Requirement: M3.226 -- a question nothing answers within
    // its patience meets no answer. Technique: error guessing, a port
    // bound and never read. Oracle: the variant, and what it says it
    // asked.
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
    let held = atomos_testkit::port::Port::of_datagrams(&socket).expect("its port");
    let std::net::SocketAddr::V4(at) = held.address() else {
        panic!("bound to an IPv4 address");
    };
    let asked = super::asked_for_the_time(at);
    let Err(Failing {
        outcome: Outcome::Silent,
        why,
    }) = &asked
    else {
        panic!("a clock that never answers answered: {asked:?}");
    };
    assert!(why.contains("for the time: its answer: "), "{why}");
    drop(socket);
}

#[test]
fn a_clock_is_asked_at_an_address() {
    let Answer::Failed(why) = about(&claim("ntp-answers", &["clock.example"])) else {
        panic!("a name is not an address");
    };
    assert!(why.contains("not an address"), "{why}");
    // At one, it is asked: whatever this machine's port 123 says, the
    // claim is understood.
    let answer = about(&claim("ntp-answers", &["127.0.0.1"]));
    assert!(
        !answer.detail().contains("does not understand") && answer.word() != "elsewhere",
        "{answer:?}"
    );
}

#[test]
fn the_ingress_program_is_asked_of_the_kernel_through_its_own_module() {
    // On a machine with no image's object, which this is, a failure
    // that names it.
    let Answer::Failed(why) = about(&claim("xdp-verdicts", &[])) else {
        panic!("a failure");
    };
    assert!(why.contains("/usr/lib/atomos/xdp/ingress.o"), "{why}");
}

#[test]
fn a_value_and_content_are_said_by_sha_256_as_fips_180_4_gives_it() {
    // Technique: known-answer test. Oracle: FIPS 180-4's example "abc"
    // (NIST's SHA-256 example values) and the digest of nothing.
    let abc: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(
        content("abc"),
        Said::Digest {
            length: 3,
            sha256: abc
        }
    );
    assert_eq!(value("abc"), Said::Whole("abc".to_owned()));
    let long = "abc".repeat(100);
    assert!(matches!(value(&long), Said::Digest { length: 300, .. }));
    assert_eq!(
        content("").written(),
        "0 sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn a_page_claim_s_request_content_is_asked_by_its_digest_alone_whatever_its_length() {
    // Technique: breaker -- a login's JSON body, a password in it, in
    // base64 as `atomos test` fills it in, short enough that the line would
    // say it whole; the same claim unbuilt; and a page without content.
    // Oracle: the specification's rule that content is said by its length
    // and SHA-256 alone, however short (docs/boot/testd.md, "What it
    // says"): neither the base64 nor the password is on the line, the
    // digest of the base64 is, and every other field stands as written.
    use std::time::Duration;

    use atomos_test_world::answer::{Answer as Line, Speaker};

    let password = "dummy-correct-horse-2";
    let body = format!("{{\"user\":\"admin\",\"password\":\"{password}\"}}");
    let base64 = atomos_cryptography::base64::encode(body.as_bytes());
    let fields = |content: &str| -> Vec<String> {
        [
            "lan",
            "lan",
            "https://gw/login",
            "200",
            "5",
            "POST",
            "application/json",
            "login.json",
            content,
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let digest = Said::content(base64.as_bytes(), atomos_cryptography::digest::content).written();
    let line = |kind: &str, fields: Vec<String>| {
        let claim = Claim {
            id: "web:login".to_owned(),
            origin: "pages:3".to_owned(),
            live: true,
            kind: kind.to_owned(),
            fields,
        };
        Answer::Ok(value("200"))
            .lines(Speaker::Prober, &claim, (None, Duration::ZERO, 1))
            .swap_remove(0)
    };
    for kind in ["http", "http-not", "http-node", "http-node-not"] {
        let said = line(kind, fields(&base64));
        assert!(
            !said.contains(&base64) && !said.contains(password),
            "{said}"
        );
        assert_eq!(
            Line::read(&said).and_then(|line| line.asked),
            Some(Said::Whole(fields(&digest).join("\t"))),
            "{kind}"
        );
    }
    let mut unbuilt = vec!["the pages module".to_owned(), "http".to_owned()];
    unbuilt.extend(fields(&base64));
    let said = line("unbuilt", unbuilt);
    assert!(!said.contains(&base64), "{said}");
    assert!(said.contains(&digest), "{said}");
    // No content: `-` stands as written.
    let said = line("http", fields("-"));
    assert_eq!(
        Line::read(&said).and_then(|line| line.asked),
        Some(Said::Whole(fields("-").join("\t")))
    );
}

#[test]
fn every_answer_line_says_its_kind_what_was_asked_its_raw_answer_and_when() {
    // Technique: partition by verdict -- held, measured, compared and
    // holding, failed, elsewhere -- of one claim's line. Oracle: the
    // specification (docs/boot/testd.md, "What it says"): a held answer
    // carries its raw answer, one that did not hold none; every answer
    // its kind, its fields as what was asked, and its time.
    use std::time::Duration;

    use atomos_test_world::answer::{Answer as Line, Speaker};

    let claim = Claim {
        id: "system:hostname/live".to_owned(),
        origin: "hostname:4".to_owned(),
        live: true,
        kind: "file-equals".to_owned(),
        fields: vec!["/etc/hostname".to_owned(), "gw".to_owned()],
    };
    let (took, at) = (Duration::from_millis(2), 1_798_134_594_000);
    let line = |answer: &Answer| {
        Line::read(&answer.lines(Speaker::Machine, &claim, (None, took, at))[0])
            .expect("an answer line")
    };
    for (answer, raw) in [
        (Answer::Ok(value("gw")), Some(value("gw"))),
        (
            Answer::Measured("LI 0, stratum 1".to_owned()),
            Some(value("LI 0, stratum 1")),
        ),
        (
            Answer::compared(true, "gw".to_owned(), "gw".to_owned(), "gw".to_owned()),
            Some(value("gw")),
        ),
        (
            Answer::compared(false, "gx".to_owned(), "gw".to_owned(), "gx".to_owned()),
            None,
        ),
        (Answer::Failed("gx".to_owned()), None),
        (Answer::Elsewhere("the prober"), None),
        (Answer::Unbuilt("later".to_owned()), None),
        (Answer::Unjudged("not made".to_owned()), None),
    ] {
        let read = line(&answer);
        assert_eq!(read.kind.as_deref(), Some("file-equals"), "{answer:?}");
        assert_eq!(
            read.asked,
            Some(Said::Whole("/etc/hostname\tgw".to_owned())),
            "{answer:?}"
        );
        assert_eq!(read.raw, raw, "{answer:?}");
        assert_eq!(read.at, Some(at), "{answer:?}");
        assert_eq!(answer.raw(), raw, "{answer:?}");
    }
    // A question longer than a value said whole is said by its digest.
    let long = Claim {
        fields: vec!["x".repeat(300)],
        ..claim.clone()
    };
    let read = Line::read(
        &Answer::Ok(content("1")).lines(Speaker::Machine, &long, (None, Duration::ZERO, at))[0],
    )
    .expect("an answer line");
    assert!(
        matches!(read.asked, Some(Said::Digest { length: 300, .. })),
        "{read:?}"
    );
    assert_eq!(read.raw, Some(content("1")));
    // The machine's clock, by which a verdict is dated, is after the day
    // this was written.
    assert!(super::now() > at, "{}", super::now());
}

#[test]
fn the_word_and_the_detail_are_what_the_report_prints() {
    let held = Answer::Ok(value("gw01"));
    assert_eq!(held.word(), "ok");
    assert_eq!(held.detail(), "");
    let measured = Answer::Measured("38 ns".to_owned());
    assert_eq!((measured.word(), measured.detail()), ("ok", "38 ns"));
    assert!(measured.holds() && held.holds());
    assert!(!Answer::Failed(String::new()).holds());
    assert_eq!(Answer::Failed("why".to_owned()).word(), "failed");
    assert_eq!(Answer::Failed("why".to_owned()).detail(), "why");
    assert_eq!(Answer::Elsewhere("who").word(), "elsewhere");
    assert_eq!(Answer::Elsewhere("who").detail(), "who");
}

/// Requirement: M3.226 -- an error of the system is the failure
/// it says: a refusal where the system or the one asked turned the
/// asker away, no answer where nothing came in time, another answer
/// else. Technique: equivalence partitioning over the kinds of
/// `std::io::ErrorKind` the daemon meets. Oracle: the outcome rules
/// of the breaking run.
#[test]
fn an_error_of_the_system_fails_a_claim_as_it_turned_the_asker_away() {
    use std::io::ErrorKind;
    let failed = |kind| Answer::failed_by(kind, "why".to_owned());
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::ConnectionRefused,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::HostUnreachable,
        ErrorKind::NetworkUnreachable,
    ] {
        assert_eq!(failed(kind), Answer::Refused("why".to_owned()), "{kind:?}");
    }
    for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
        assert_eq!(failed(kind), Answer::Silent("why".to_owned()), "{kind:?}");
    }
    for kind in [
        ErrorKind::NotFound,
        ErrorKind::InvalidInput,
        ErrorKind::IsADirectory,
    ] {
        assert_eq!(failed(kind), Answer::Failed("why".to_owned()), "{kind:?}");
    }
}

/// Requirement: M3.226 -- a path a claim could not read is not
/// there where it is not, refused where the system denied it.
/// Technique: equivalence partitioning over the errors a read meets.
/// Oracle: the outcome rules, and the words of a missing file.
#[test]
fn a_path_that_cannot_be_read_is_missing_or_refused_as_the_system_says() {
    let unread = |kind: std::io::ErrorKind| super::unread("/srv/x", &kind.into());
    assert_eq!(
        unread(std::io::ErrorKind::NotFound),
        Answer::Failed("/srv/x is not there".to_owned())
    );
    assert_eq!(
        unread(std::io::ErrorKind::NotADirectory),
        Answer::Failed("/srv/x is not there".to_owned())
    );
    let Answer::Refused(why) = unread(std::io::ErrorKind::PermissionDenied) else {
        panic!("a read the system denied was not refused");
    };
    assert!(why.starts_with("/srv/x could not be read: "), "{why}");
    let Answer::Failed(why) = unread(std::io::ErrorKind::IsADirectory) else {
        panic!("a directory read as a file is another answer");
    };
    assert!(why.starts_with("/srv/x could not be read: "), "{why}");
    let Answer::Refused(why) = super::unlooked(
        std::path::Path::new("/srv"),
        &std::io::ErrorKind::PermissionDenied.into(),
    ) else {
        panic!("a walk the system denied was not refused");
    };
    assert!(why.starts_with("/srv could not be looked at: "), "{why}");
}

/// A command with no program in it is not started: nothing ran, and it
/// says so.
#[test]
fn a_command_with_no_program_is_not_started() {
    let unran = super::ran_once(&[], atomos_testkit::timeout::Timeout::Answer.duration());
    assert!(
        matches!(&unran, Err(super::Unran::Unstarted(why)) if why.contains("no program")),
        "{unran:?}"
    );
}

/// Requirement: M3.226 -- a path that is not there fails every kind
/// that reads one, as another answer that names it; a clock nobody keeps
/// fails its claim. Technique: equivalence partitioning over the kinds
/// that read a path. Oracle: docs/boot/testd.md's kinds.
#[test]
fn a_path_that_is_not_there_fails_every_kind_that_reads_one() {
    let missing = "/nonexistent/file";
    for (kind, value) in [
        ("file-equals", "x"),
        ("file-mode", "644"),
        ("file-owner", "root"),
        ("file-group", "root"),
    ] {
        let answer = about(&claim(kind, &[missing, value]));
        assert_eq!(
            answer.outcome(),
            Some(Outcome::Otherwise),
            "{kind}: {answer:?}"
        );
        assert!(answer.detail().contains(missing), "{kind}: {answer:?}");
    }
    // TEST-NET-1 (RFC 5737): no clock is kept there.
    let unkept = about(&claim("ntp-answers", &["192.0.2.1"]));
    assert!(unkept.fails(), "{unkept:?}");
}

/// Requirement: M3.226 -- what a caller says of a failure keeps
/// how it failed. Technique: equivalence partitioning over the
/// answers. Oracle: the same variant, its words said again; an answer
/// with no words of its own left as it is.
#[test]
fn a_failure_said_again_keeps_how_it_failed() {
    let again = |answer: Answer| answer.reworded(|why| format!("asked: {why}"));
    for (before, after) in [
        (
            Answer::Failed("x".to_owned()),
            Answer::Failed("asked: x".to_owned()),
        ),
        (
            Answer::Refused("x".to_owned()),
            Answer::Refused("asked: x".to_owned()),
        ),
        (
            Answer::Silent("x".to_owned()),
            Answer::Silent("asked: x".to_owned()),
        ),
        (
            Answer::Stopped("x".to_owned()),
            Answer::Stopped("asked: x".to_owned()),
        ),
        (
            Answer::Measured("x".to_owned()),
            Answer::Measured("asked: x".to_owned()),
        ),
        (
            Answer::Unbuilt("x".to_owned()),
            Answer::Unbuilt("asked: x".to_owned()),
        ),
        (
            Answer::Unasked("x".to_owned()),
            Answer::Unasked("asked: x".to_owned()),
        ),
        (
            Answer::Unjudged("x".to_owned()),
            Answer::Unjudged("asked: x".to_owned()),
        ),
        (
            Answer::compared(false, "x".to_owned(), "1".to_owned(), "2".to_owned()),
            Answer::compared(false, "asked: x".to_owned(), "1".to_owned(), "2".to_owned()),
        ),
        (
            Answer::Skipped("x".to_owned()),
            Answer::Skipped("asked: x".to_owned()),
        ),
        (Answer::Ok(value("x")), Answer::Ok(value("x"))),
        (Answer::Elsewhere("who"), Answer::Elsewhere("who")),
    ] {
        assert_eq!(again(before.clone()), after, "{before:?}");
    }
}

#[test]
fn the_machine_id_is_kept_where_atomos_init_said_it_kept_it_and_nowhere_else() {
    use super::kept_as_said;
    let id = "4f1c2b8a9e7d4c3b8a1f2e3d4c5b6a79";
    // As journald shows it, its identifier taken off -- and as the
    // console shows it, with it.
    let kept = format!("the machine ID is {id}, kept on vda1\n");
    // Its raw answer says where the ID was kept, and never the ID,
    // which machine-id(5) calls confidential.
    let held = |how: &str| {
        Answer::Ok(value(format!(
            "the ID the machine runs with is the one atomos-init said {how}"
        )))
    };
    assert_eq!(kept_as_said(&kept, id), held("kept on vda1"));
    let console = format!(
        "atomos-init: the machine ID is {id}, kept on /dev/vda1, which is at /efi for the \
             machine\n"
    );
    let on_the_esp = "kept on /dev/vda1, which is at /efi for the machine";
    assert_eq!(kept_as_said(&console, id), held(on_the_esp));
    let made = format!(
        "atomos-init: the machine ID is {id}, made now and kept on /dev/vda1, which is at \
             /efi for the machine\n"
    );
    let made_now = "made now and kept on /dev/vda1, which is at /efi for the machine";
    assert_eq!(kept_as_said(&made, id), held(made_now));
    // A class's device says its name after the ID, which is no word of
    // the ID's keeping (Q-273).
    let named = format!(
        "{made}atomos-init: the host name is desk-4f1c2b8a: the class's, with the first \
             digits of its ID\n"
    );
    assert_eq!(kept_as_said(&named, id), held(made_now));

    // Its negative counterparts: another ID than the one kept, one made
    // for this boot alone, and nothing said at all.
    let Answer::Failed(why) = kept_as_said(&kept, "0123456789abcdef0123456789abcdef") else {
        panic!("another ID passed");
    };
    assert!(why.contains(id) && why.contains("runs with"), "{why}");
    let this_boot = "atomos-init: the machine ID is made for this boot, because it could not \
                         be kept on the ESP: no partition\n";
    let Answer::Failed(why) = kept_as_said(this_boot, id) else {
        panic!("an ID made for this boot passed");
    };
    assert!(why.contains("could not be kept"), "{why}");
    let no_disk = "atomos-init: booted from no disk, so the machine ID is made for this boot\n";
    assert!(matches!(kept_as_said(no_disk, id), Answer::Failed(_)));
    let Answer::Failed(why) = kept_as_said("", id) else {
        panic!("silence passed");
    };
    assert!(why.contains("said nothing"), "{why}");
}
