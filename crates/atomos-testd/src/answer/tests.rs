// SPDX-License-Identifier: Apache-2.0

//! The tests of answering a claim about the machine this is running on:
//! each reader's decision held against what the machine would say.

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
fn a_list_beneath_a_file_or_a_program_that_is_not_there_says_why() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-answer-unreadable-")
        .tempdir()
        .expect("a directory of the test's own");
    let file = temporary.path().join("file");
    std::fs::write(&file, "x").expect("written");
    let beneath = format!("{}/x", file.display());
    let why = super::acl_of(&beneath).expect_err("not a directory");
    assert!(
        why.starts_with(&format!("{beneath}'s access control list cannot be read: "))
            && why.ends_with("(os error 20)"),
        "{why}"
    );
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

#[test]
fn an_access_control_list_is_read_as_getfacl_writes_it() {
    let acl = |entries: &[(u16, u16, u32)]| {
        let mut value = 2u32.to_le_bytes().to_vec();
        for (tag, bits, id) in entries {
            value.extend(tag.to_le_bytes());
            value.extend(bits.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        value
    };
    let any = u32::MAX;
    assert_eq!(
        super::entries(&acl(&[
            (1, 7, any),
            (2, 6, 4243),
            (4, 5, any),
            (8, 5, 4242),
            (0x10, 5, any),
            (0x20, 0, any)
        ])),
        Some(
            [
                "user::rwx",
                "user:4243:rw-",
                "group::r-x",
                "group:4242:r-x",
                "mask::r-x",
                "other::---"
            ]
            .map(str::to_owned)
            .to_vec()
        )
    );
    assert_eq!(super::entries(b"\x01\0\0\0"), None, "another version");
    assert_eq!(super::entries(&[2, 0, 0, 0, 1]), None, "not whole entries");
    assert_eq!(super::entries(&acl(&[(0x40, 7, any)])), None, "no such tag");
}

/// Verifies: REQ-SEC-3. Technique: example. Oracle: specification --
/// the daemon asks the machine's own shadow file.
#[test]
fn a_locked_password_is_asked_of_the_machine_s_own_shadow_file() {
    let Answer::Failed(why) = about(&claim("password-locked", &["atomos-no-such-account"])) else {
        panic!("no account of that name is on this machine");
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

use atomos_accounts::Database;
use atomos_test_world::claim::Claim;
use proptest::prelude::{Just, Strategy as _, prop_assert_eq, proptest};

use super::{Answer, Listed, Owner, about, about_check, in_walking_order, name_among, shorten};

#[test]
fn an_id_is_named_by_the_first_entry_of_its_database_that_has_it() {
    let passwd = "root:x:0:0:root:/root:/bin/sh\n+::::::\nwww-data:x:33:33::/var/www:/bin/sh\nweb:x:33:33::/:/bin/sh\n";
    assert_eq!(
        name_among(Database::Passwd, passwd, 33).as_deref(),
        Some("www-data")
    );
    assert_eq!(name_among(Database::Passwd, passwd, 34), None);
    let group = "root:x:0:\nwww-data:x:33:\n";
    assert_eq!(
        name_among(Database::Group, group, 33).as_deref(),
        Some("www-data")
    );
    assert_eq!(
        name_among(Database::Group, passwd, 0),
        None,
        "a passwd line is no group"
    );
}

#[test]
fn an_owner_is_judged_by_its_number_or_the_name_the_database_gives_it() {
    let owner = Owner {
        id: 33,
        path: "/srv/www",
        relation: "owned by",
    };
    let passwd = "root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n";
    let judged = |contents, wanted| owner.judged(Database::Passwd, contents, wanted);
    assert_eq!(judged(None, "33"), Answer::Ok);
    assert_eq!(
        judged(None, "34"),
        Answer::Failed("/srv/www is owned by 33, not 34".to_owned())
    );
    assert_eq!(judged(Some(passwd), "www-data"), Answer::Ok);
    assert_eq!(
        judged(Some(passwd), "root"),
        Answer::Failed("/srv/www is owned by \"www-data\"".to_owned())
    );
    assert_eq!(
        judged(Some("root:x:0:0:root:/root:/bin/sh\n"), "www-data"),
        Answer::Failed("/srv/www is owned by 33, which /etc/passwd does not name".to_owned())
    );
    assert_eq!(
        judged(None, "www-data"),
        Answer::Failed("/etc/passwd is not readable, so \"www-data\" is a guess".to_owned())
    );
}

/// A claim of this kind, with these fields.
fn claim(kind: &str, fields: &[&str]) -> Claim {
    crate::tests::claimed("area:facet", kind, fields)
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

#[test]
fn a_path_is_asked_of_the_filesystem_and_can_fail() {
    // What `test -e` could not do: the claim fails when the path is not
    // there, and when it is there as the wrong kind of thing.
    let path = file("path-is", "x");
    let folder = directory("path-is-a-directory");
    assert_eq!(about(&claim("path-is", &[&path, "anything"])), Answer::Ok);
    assert_eq!(about(&claim("path-is", &[&path, "file"])), Answer::Ok);
    assert_eq!(
        about(&claim("path-is", &[&folder, "directory"])),
        Answer::Ok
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
        crate::tests::read("area:facet", "path-is", &[&path, "socket"]).is_err(),
        "a kind of path the reader does not know is no claim"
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
    let Answer::Failed(why) = about(&claim("udf-read-only", &["/proc/nowhere"])) else {
        panic!("written nowhere");
    };
    assert!(why.contains("disc.iso could not be written"), "{why}");
}

/// Requirement M3.150 (`journal`): a journal's claim with fields the
/// line format does not have (docs/boot/testd.md) is no claim -- refused
/// where the line is read, so that no journal is read, whoever runs the
/// test.
#[test]
fn a_journal_claim_with_fields_the_format_does_not_have_is_refused() {
    // A line with too few fields is no claim: refused by the reader,
    // never asked.
    for kind in ["journal", "journal-not"] {
        assert!(
            crate::tests::read("area:facet", kind, &["u.service"]).is_err(),
            "{kind}"
        );
    }
}

#[test]
fn a_file_that_says_what_the_claim_said_it_would() {
    let path = file("contains", "one\ntwo\nthree\n");
    assert_eq!(about(&claim("file-contains", &[&path, "two"])), Answer::Ok);
    assert_eq!(
        about(&claim("file-equals", &[&path, "one\ntwo\nthree"])),
        Answer::Ok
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
        assert_eq!(
            about(&claim(kind, &fields)),
            Answer::Ok,
            "{kind} {fields:?}"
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
    // Fields that are no bytes, or no bound, make no claim at all.
    for fields in [["many", "at-least"], ["1", "at-most"]] {
        assert!(
            crate::tests::read("area:facet", "memory-available", &fields).is_err(),
            "{fields:?}"
        );
    }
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
        Answer::Failed("0 is no share from 1 to 100".to_owned())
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
        Line::read(&compared.line(Speaker::Machine, &claim, (None, took))).expect("an answer line");
    assert_eq!(
        read,
        Line {
            reason: "it holds gw02".to_owned(),
            took: Some(7),
            expected: Some("gw01".to_owned()),
            found: Some("gw02".to_owned()),
            ..Line::new(Speaker::Machine, Verdict::Failed, "area:facet", "tests:1")
        }
    );
    let bare = Line::read(&Answer::Ok.line(Speaker::Prober, &claim, (Some("lan"), took)))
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
        let line = Line::read(&answer.line(Speaker::Machine, &claim, (None, took)))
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
        Answer::Ok
    );
    assert_eq!(
        about(&claim("command-excludes", &["nowhere", "echo", "atomos"])),
        Answer::Ok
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
        Answer::Ok
    );
}

#[test]
fn a_yes_or_no_is_asked_by_how_the_command_ends() {
    assert_eq!(about(&claim("command-succeeds", &["true"])), Answer::Ok);
    assert_eq!(about(&claim("attack", &["workload", "true"])), Answer::Ok);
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
        "why ".repeat(70)
    );
    let Answer::Failed(why) = about(&claim("command-succeeds", &["sh", "-c", &script])) else {
        panic!("it did not succeed");
    };
    let (command, said) = why
        .split_once(" exited with exit status: 1: ")
        .expect("both");
    assert_eq!(command, format!("sh -c {script}"), "the command whole");
    assert!(command.ends_with("-ge 2 ]"), "{why}");
    assert!(said.starts_with(&"why ".repeat(60)), "{why}");
    assert_eq!(said.chars().count(), 241, "{why}");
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
        Answer::Ok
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
        Answer::Ok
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
    use std::os::unix::fs::PermissionsExt as _;
    let path = file("mode", "x");
    std::fs::set_permissions(&*path, std::fs::Permissions::from_mode(0o640))
        .expect("a settable mode");

    assert_eq!(about(&claim("file-mode", &[&path, "640"])), Answer::Ok);
    let Answer::Failed(why) = about(&claim("file-mode", &[&path, "644"])) else {
        panic!("it is not 644");
    };
    assert!(why.ends_with("640"), "{why}");
}

#[test]
fn an_owner_is_looked_up_where_the_names_are() {
    // This test runs as whoever runs it, so what is asserted is the
    // lookup rather than a particular name: the file belongs to somebody,
    // and claiming it belongs to root is wrong unless it does.
    let path = file("owner", "x");
    let Answer::Failed(why) = about(&claim("file-owner", &[&path, "definitely_not_a_user"])) else {
        panic!("nobody is called that");
    };
    assert!(
        why.contains("owned by") || why.contains("does not name"),
        "{why}"
    );
}

#[test]
fn an_owner_given_as_a_number_is_compared_as_one() {
    // The build takes a numeric owner as it is, so the claim has to as
    // well: looked up as a name, 33 would be "www-data" and never "33".
    use std::os::unix::fs::MetadataExt as _;
    let path = file("numeric", "x");
    let metadata = std::fs::metadata(&*path).expect("there");
    let (uid, gid) = (metadata.uid().to_string(), metadata.gid().to_string());

    assert_eq!(about(&claim("file-owner", &[&path, &uid])), Answer::Ok);
    assert_eq!(about(&claim("file-group", &[&path, &gid])), Answer::Ok);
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
    assert_eq!(about(&claim("no-private-keys", &[&root, &own])), Answer::Ok);
    let Answer::Failed(_) = about(&claim("no-private-keys", &[&root, &format!("{own}er")])) else {
        panic!("another tree passed over, and the key found");
    };

    std::fs::remove_file(&key).expect("it goes again");
    assert_eq!(about(&claim("no-private-keys", &[&root])), Answer::Ok);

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
        Answer::Ok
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
        super::private_key_under(&root, &[]),
        Ok(None),
        "a host key in /etc/ssh is what a machine that works looks like"
    );

    // And the same file under another name is still found: what is excused
    // is the host key, not the directory.
    let other = ssh.join("service.key");
    std::fs::write(&other, "-----BEGIN PRIVATE KEY-----\nsomething else\n")
        .expect("a writable file");
    let found = super::private_key_under(&root, &[])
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
    let found = super::private_key_under(&root, &[])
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
    let found = super::private_key_under(scratch.directory.path(), &[])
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
    assert_eq!(
        super::private_key_under(scratch.directory.path(), &[]),
        Ok(None)
    );
}

#[test]
fn a_command_that_does_not_answer_is_stopped_and_named() {
    let started = std::time::Instant::now();
    let why = super::output_within(&["sleep", "30"], std::time::Duration::from_secs(1))
        .expect_err("it does not finish in time");
    assert!(
        why.contains("sleep 30 did not answer within 1 seconds"),
        "{why}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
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
    let absent = about(&claim("command-excludes", &["absent", &journalctl]));
    let super::Answer::Failed(why) = absent else {
        panic!("an absence held on an incomplete read: {absent:?}")
    };
    assert!(
        why.contains("left a journal file out in each of its 3 reads"),
        "{why}"
    );
    let present = about(&claim("command-contains", &["present", &journalctl]));
    assert!(matches!(present, super::Answer::Ok), "{present:?}");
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
    assert_eq!(super::private_key_under(root, &[]), Ok(None));

    let certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    std::fs::write(
        root.join("site.pem"),
        format!(
            "{}-----BEGIN PRIVATE KEY-----\nBBBB\n",
            certificate.repeat(8)
        ),
    )
    .expect("written");
    let found = super::private_key_under(root, &[])
        .expect("readable")
        .expect("the bundle's key is found");
    assert!(found.ends_with("site.pem"), "{found}");
}

#[test]
fn the_machine_s_zone_is_asked_without_the_caller_s() {
    let named = |zone| {
        super::dated(zone)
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

    assert_eq!(about(&claim("timezone", &[&mine])), Answer::Ok, "{mine}");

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
    assert_eq!(held(&["cat", &console_said]), Answer::Ok);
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

#[test]
fn a_claim_whose_reader_finds_nothing_fails_naming_what_is_missing() {
    // Partition over the readers of the machine's own state, each asked
    // for something no host has -- a file, a unit that is no service, a
    // media type, a directory of fonts -- so that nothing on the host
    // is changed or decides the answer. Oracle: docs/boot/testd.md, a
    // claim whose subject is not there fails and says so; never a pass.
    let gone = "/nonexistent/atomos-made-up";
    let fonts = "/nonexistent/atomos-made-up-fonts";
    for (kind, fields, said) in [
        (
            "file-mode",
            &[gone, "644"][..],
            format!("{gone} is not there"),
        ),
        (
            "file-owner",
            &[gone, "root"],
            format!("{gone} is not there"),
        ),
        (
            "file-group",
            &[gone, "root"],
            format!("{gone} is not there"),
        ),
        ("file-equals", &[gone, "x"], format!("{gone} is not there")),
        (
            "memory-peak",
            &["atomos-made-up", "1024"],
            "`atomos-made-up` is no service's unit".to_owned(),
        ),
        (
            "default-application",
            &["x-atomos/made-up", "org.atomos.MadeUp.desktop"],
            "x-atomos/made-up opens in nothing".to_owned(),
        ),
    ] {
        assert_eq!(
            about_check(&claim(kind, fields).check),
            Answer::Failed(said),
            "{kind}"
        );
    }
    let Answer::Failed(why) = about_check(&claim("font-scripts", &[fonts]).check) else {
        panic!("fonts that are not there draw a script");
    };
    assert!(
        why.starts_with(&format!("0 faces beneath {fonts}: ")),
        "{why}"
    );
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
        "wires-encrypted",
        "answers-for",
        "answers-not-for",
        "reached-apart",
        "file-matches-source",
        "mode-from-source",
        "tree-matches-source",
        "artefact",
    ] {
        let Answer::Elsewhere(who) = about_check(&crate::tests::sample(kind)) else {
            panic!("{kind} is not a question for the machine itself");
        };
        assert!(!who.is_empty(), "and it says whose question it is");
    }
}

#[test]
fn a_claim_about_what_is_not_built_is_asked_and_is_never_a_failure() {
    // Where it holds, it holds; where it does not, the claim says why.
    let there = file("unbuilt-there", "x");
    let holding = claim("unbuilt", &["the reason", "path-is", &there, "anything"]);
    assert_eq!(about(&holding), Answer::Ok);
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
    assert_eq!(about(&room), Answer::Ok);
    let cramped = claim("unbuilt", &["why", "memory-available", "1", "less-than"]);
    assert_eq!(about(&cramped), Answer::Unbuilt("why".to_owned()));
    // And one with nothing inside it is a line no claim is: refused by
    // the reader, never asked.
    assert!(crate::tests::read("area:facet", "unbuilt", &["why"]).is_err());
}

#[test]
fn a_kind_this_daemon_has_never_heard_of_is_not_quietly_ignored() {
    // Which is what the two halves disagreeing about the format looks
    // like, and it is worth seeing.
    // A kind there is none of is refused where the line is read, with
    // its field: no claim to pass.
    let why = crate::tests::read("area:facet", "something-new", &["a"])
        .expect_err("an unknown kind is no claim");
    assert!(why.contains("is no kind of claim"), "{why}");

    // The right kind with the wrong number of fields is the same thing.
    assert!(crate::tests::read("area:facet", "file-contains", &["only-a-path"]).is_err());
}

/// What a clock makes of a request.
type Answering = fn(&[u8]) -> Vec<u8>;

/// A clock on this machine that answers one request the way `answer`
/// makes of it.
fn a_clock(answer: Answering) -> std::net::SocketAddrV4 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
    let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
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
    assert_eq!(super::asked_for_the_time(a_clock(served)), Ok(()));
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
    for (answer, why) in answers {
        let refused = super::asked_for_the_time(a_clock(answer)).expect_err(why);
        assert!(refused.contains(why), "{refused:?}");
    }
}

#[test]
fn a_clock_that_is_not_there_does_not_answer() {
    // A port that was bound and given back: nobody listens there.
    let at = {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
        let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
            panic!("bound to an IPv4 address");
        };
        at
    };
    let why = super::asked_for_the_time(at).expect_err("nobody is there");
    assert!(why.contains("no answer"), "{why}");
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
fn the_word_and_the_detail_are_what_the_report_prints() {
    assert_eq!(Answer::Ok.word(), "ok");
    assert_eq!(Answer::Ok.detail(), "");
    let measured = Answer::Measured("38 ns".to_owned());
    assert_eq!((measured.word(), measured.detail()), ("ok", "38 ns"));
    assert!(measured.holds() && Answer::Ok.holds());
    assert!(!Answer::Failed(String::new()).holds());
    assert_eq!(Answer::Failed("why".to_owned()).word(), "failed");
    assert_eq!(Answer::Failed("why".to_owned()).detail(), "why");
    assert_eq!(Answer::Elsewhere("who").word(), "elsewhere");
    assert_eq!(Answer::Elsewhere("who").detail(), "who");
}

#[test]
fn the_machine_id_is_kept_where_atomos_init_said_it_kept_it_and_nowhere_else() {
    use super::kept_as_said;
    let id = "4f1c2b8a9e7d4c3b8a1f2e3d4c5b6a79";
    // As journald shows it, its identifier taken off -- and as the
    // console shows it, with it.
    let kept = format!("the machine ID is {id}, kept on vda1\n");
    assert_eq!(kept_as_said(&kept, id), Answer::Ok);
    let console = format!(
        "atomos-init: the machine ID is {id}, kept on /dev/vda1, which is at /efi for the \
             machine\n"
    );
    assert_eq!(kept_as_said(&console, id), Answer::Ok);
    let made = format!(
        "atomos-init: the machine ID is {id}, made now and kept on /dev/vda1, which is at \
             /efi for the machine\n"
    );
    assert_eq!(kept_as_said(&made, id), Answer::Ok);
    // A class's device says its name after the ID, which is no word of
    // the ID's keeping (Q-273).
    let named = format!(
        "{made}atomos-init: the host name is desk-4f1c2b8a: the class's, with the first \
             digits of its ID\n"
    );
    assert_eq!(kept_as_said(&named, id), Answer::Ok);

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

#[test]
fn the_machine_id_is_read_from_its_own_line_and_never_from_the_host_id_line() {
    use super::kept_as_said;
    let id = "4f1c2b8a9e7d4c3b8a1f2e3d4c5b6a79";
    let kept = format!("atomos-init: the machine ID is {id}, kept on vda1\n");
    // Both lines, in the order atomos-init says them: the host ID's
    // comes last, and names the machine ID as what it is taken from.
    let hostid = "atomos-init: the host ID is 4c5b6a79, of the machine ID\n";
    assert_eq!(kept_as_said(&format!("{kept}{hostid}"), id), Answer::Ok);
    let no_hostid = "atomos-init: no host ID, as the machine ID is made by systemd for this boot\n";
    assert_eq!(kept_as_said(&format!("{kept}{no_hostid}"), id), Answer::Ok);
    // Each line alone: the machine ID's is the answer, and the host ID's
    // says nothing of the machine ID's keeping.
    assert_eq!(kept_as_said(&kept, id), Answer::Ok);
    for alone in [hostid, no_hostid] {
        let Answer::Failed(why) = kept_as_said(alone, id) else {
            panic!("the host ID's line alone passed: {alone}");
        };
        assert_eq!(why, "atomos-init said nothing of the machine ID", "{alone}");
    }
}

/// Technique: state-transition. Oracle: specification.
///
/// The request is sent whatever signal comes meanwhile (`sent_through`).
///
/// The cases: interrupted, then sent; refused at once.
///
/// Decided by: signal(7), an interrupted call is made again; any other failure is the
/// call's answer.
#[test]
fn a_request_interrupted_by_a_signal_is_sent_again_and_a_refusal_is_not() {
    let mut answers = vec![
        Ok(48),
        Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
        Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
    ];
    let mut asked = 0;
    let sent = super::sent_through(|| {
        asked += 1;
        answers.pop().expect("asked no more than answered")
    });
    assert_eq!(sent.map_err(|error| error.kind()), Ok(48));
    assert_eq!(asked, 3);
    let mut asked = 0;
    let refused = super::sent_through(|| {
        asked += 1;
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    });
    assert_eq!(
        refused.map_err(|error| error.kind()),
        Err(std::io::ErrorKind::PermissionDenied)
    );
    assert_eq!(asked, 1);
}

/// Technique: partition. Oracle: specification.
///
/// docs/boot/testd.md, `file-acl`: a list that does not hold the entry is a failure that
/// says the list it is.
///
/// The cases: a list of entries without the one claimed.
///
/// Decided by: the list as `entries` writes it, `getfacl`'s form.
#[test]
fn an_access_control_list_without_the_entry_says_the_list_it_is() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-testd-acl-")
        .tempdir()
        .expect("a directory of the test's own");
    let path = temporary.path().join("journal");
    std::fs::create_dir(&path).expect("a directory");
    let mut value = 2u32.to_le_bytes().to_vec();
    for (tag, bits, id) in [
        (1u16, 7u16, u32::MAX),
        (4, 5, u32::MAX),
        (0x10, 5, u32::MAX),
        (0x20, 5, u32::MAX),
    ] {
        value.extend(tag.to_le_bytes());
        value.extend(bits.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    atomos_syscall::fs::setxattr(&path, super::ACL, &value)
        .expect("an access control list: a filesystem that keeps one");
    // Entries of no named account or group alone: a test runs in a user
    // namespace that maps its own ids and no other, where the kernel
    // refuses a list naming one (EINVAL); a named entry's form is
    // `entries`' own test's.
    let listed = "user::rwx,group::r-x,mask::r-x,other::r-x";
    let path = path.display().to_string();
    assert_eq!(
        about(&claim("file-acl", &[&path, "group:4243:r-x"])),
        Answer::Failed(format!("{path}'s access control list is {listed}"))
    );
    assert_eq!(about(&claim("file-acl", &[&path, "mask::r-x"])), Answer::Ok);
}

/// Technique: partition. Oracle: specification.
///
/// A list that is not the kernel's form is said, never read as empty.
///
/// The cases: a value of another version.
///
/// Decided by: acl(5)'s xattr form, version 2 -- the kernel stores no other, so the value
/// is handed in as read.
#[test]
fn a_list_not_in_the_kernel_s_form_is_said_to_be_none_it_writes() {
    assert_eq!(
        super::acl_read("/a", Ok(1u32.to_le_bytes().to_vec())),
        Err("/a's access control list is not one the kernel writes".to_owned())
    );
    assert_eq!(
        super::acl_read("/a", Err(atomos_syscall_process::Errno::NODATA)),
        Ok(Vec::new())
    );
}

/// Technique: partition. Oracle: specification.
///
/// docs/boot/testd.md, `timezone`: a zone that cannot be compared is a failure, never a
/// pass.
///
/// The cases: of what `date` gave: not run, nothing printed, the same, another.
///
/// Decided by: the claim's text -- the machine's time and the zone's agree.
#[test]
fn a_zone_is_held_only_where_date_said_the_same_time_twice() {
    use std::os::unix::process::ExitStatusExt as _;
    let printed = |said: &str| {
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: said.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    };
    let gone = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
    assert_eq!(
        super::zoned("UTC", gone(), printed("+0000 UTC\n")),
        Answer::Failed("date could not be run, so the zone is a guess".to_owned())
    );
    assert_eq!(
        super::zoned("UTC", printed("+0000 UTC\n"), gone()),
        Answer::Failed("date could not be run, so the zone is a guess".to_owned())
    );
    assert_eq!(
        super::zoned("UTC", printed("\n"), printed("")),
        Answer::Failed("date said nothing about the time".to_owned())
    );
    assert_eq!(
        super::zoned("UTC", printed("+0000 UTC\n"), printed("+0000 UTC")),
        Answer::Ok
    );
    assert_eq!(
        super::zoned("Asia/Tokyo", printed("+0000 UTC"), printed("+0900 JST")),
        Answer::Failed(
            "this machine says \"+0000 UTC\" and Asia/Tokyo is \"+0900 JST\"".to_owned()
        )
    );
}

/// Technique: partition. Oracle: specification.
///
/// docs/boot/testd.md, `machine-id-kept`: a journal that cannot be read, and a machine ID
/// that cannot, are failures that say which.
///
/// The cases: of the two reads.
///
/// Decided by: the claim's text -- nothing read is nothing kept.
#[test]
fn a_kept_id_that_cannot_be_read_is_said_to_be_unread() {
    use super::{Ran, id_kept_by};
    let id = "4f1c2b8a9e7d4c3b8a1f2e3d4c5b6a79";
    let journal = |worked: bool, said: &str| {
        Ok(Ran {
            worked,
            status: "exit status: 0".to_owned(),
            printed: said.to_owned(),
            said: said.to_owned(),
            whole: true,
        })
    };
    let kept = format!("the machine ID is {id}, kept on vda1\n");
    assert_eq!(
        id_kept_by(journal(true, &kept), Ok(format!("{id}\n"))),
        Answer::Ok
    );
    assert_eq!(
        id_kept_by(
            journal(false, "No journal files were found."),
            Ok(id.to_owned())
        ),
        Answer::Failed("journalctl failed: No journal files were found.".to_owned())
    );
    assert_eq!(
        id_kept_by(
            Err("journalctl could not be run".to_owned()),
            Ok(id.to_owned())
        ),
        Answer::Failed("journalctl could not be run".to_owned())
    );
    let Answer::Failed(why) = id_kept_by(
        journal(true, &kept),
        Err(std::io::Error::from_raw_os_error(2)),
    ) else {
        panic!("an ID that could not be read was kept");
    };
    assert!(
        why.starts_with("/etc/machine-id could not be read: ") && why.ends_with("(os error 2)"),
        "{why}"
    );
}

/// Technique: partition. Oracle: specification.
///
/// docs/boot/testd.md, the keymap's row: nothing to compare is not agreement, and keys only
/// one side binds are not compared.
///
/// The cases: a console with no character, a compiled map with none, a console without a
/// key the map binds.
///
/// Decided by: the specification's "false when either cannot be read".
#[test]
fn a_keymap_with_no_character_on_either_side_is_no_agreement() {
    use super::keymap_held;
    let directory = directory("empty-sides");
    let at = std::path::Path::new(&*directory);
    let console = at.join("console");
    let console_said = console.to_string_lossy().into_owned();
    let compiled = |text: &str| {
        std::fs::write(at.join("cached_UTF-8_del.kmap"), text).expect("written");
        let gzipped = atomos_testkit::run::command("gzip")
            .args(["-f", "-n"])
            .arg(at.join("cached_UTF-8_del.kmap"))
            .status()
            .expect("gzip runs");
        assert!(gzipped.success());
    };
    compiled("keycode 16 = +U+0071\nkeycode 17 = +U+0077\n");
    std::fs::write(&console, "keycode 1 = Escape\n").expect("written");
    assert_eq!(
        keymap_held("de", at, &["cat", &console_said]),
        Answer::Failed("the console has no keymap loaded at all".to_owned())
    );
    // A console that binds one of the two: the other is not compared.
    std::fs::write(&console, "keycode 16 = +0x0b71\n").expect("written");
    assert_eq!(keymap_held("de", at, &["cat", &console_said]), Answer::Ok);
    compiled("keycode 1 = Escape\n");
    assert_eq!(
        keymap_held("de", at, &["cat", &console_said]),
        Answer::Failed("de compiled to no characters at all".to_owned())
    );
}

/// Technique: boundary. Oracle: specification.
///
/// A keymap line is read only where it binds a keycode.
///
/// The cases: a keycode line without its `=`.
///
/// Decided by: the keymap's grammar, keymaps(5): `keycode N = ...`.
#[test]
fn a_keycode_without_its_binding_binds_nothing() {
    assert!(super::characters("keycode 30\nkeycode 30 0x0061\n").is_empty());
    assert_eq!(super::characters("keycode 30 = 0x0061\n").len(), 1);
}

/// Technique: boundary. Oracle: specification.
///
/// The walk for a private key excuses the machine's own host keys alone, and never walks
/// the kernel's trees.
///
/// The cases: a path that has no directory and name, the root of the kernel's tree.
///
/// Decided by: `THE_MACHINES_OWN` and `NOT_THE_IMAGE`.
#[test]
fn the_kernel_s_trees_are_not_walked_and_a_bare_root_is_no_host_key() {
    let root = std::path::Path::new("/");
    assert!(!super::the_machines_own(root, root));
    assert!(super::the_machines_own(
        root,
        std::path::Path::new("/etc/ssh/ssh_host_ed25519_key")
    ));
    for kernel in ["/proc", "/sys", "/dev", "/run"] {
        assert_eq!(
            super::private_key_under(std::path::Path::new(kernel), &[]),
            Ok(None),
            "{kernel}"
        );
    }
}

/// Technique: partition. Oracle: specification.
///
/// docs/boot/testd.md, `command-excludes`: a command that worked and printed the needle
/// fails the claim, and the failure says the command whole and the needle.
///
/// The cases: a command that worked, whose output holds the needle.
///
/// Decided by: the claim's text -- the command's output has to be without the needle.
#[test]
fn an_excluded_needle_the_command_printed_is_said_with_the_command() {
    assert_eq!(
        about(&claim("command-excludes", &["atomos", "echo", "atomos"])),
        Answer::Failed("the output of echo atomos contains \"atomos\"".to_owned())
    );
}
