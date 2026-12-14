// SPDX-License-Identifier: Apache-2.0

//! The files a configuration copies: sources, destinations, owners, modes
//! and recursive copies.

use atomos_config::error::Error;
use atomos_config::read;
use indoc::indoc;

use super::{expect_invalid_body, expect_unreadable, with_preamble};

#[test]
fn a_copy_where_the_hardening_lives_is_refused_naming_what_to_use_instead() {
    // Q-099: these are read in name order, so a file there undoes the
    // baseline -- sshd takes the first value, sysctl the last -- and the
    // hardening has no switch (§12). Refused for every copy, with the field
    // that says what is wanted there when one exists.
    for (to, instead) in [
        ("/etc/ssh/sshd_config.d/00-mine.conf", Some("`ssh`")),
        ("/etc/ssh/sshd_config.d/10-atomos.conf", Some("`ssh`")),
        ("/etc/ssh/sshd_config", Some("`ssh`")),
        ("/etc/sysctl.d/99-mine.conf", None),
        ("/usr/lib/sysctl.d/50-mine.conf", None),
        ("/etc/sysctl.conf", None),
        ("/etc/sysctl.d", None),
        ("/etc/modprobe.d/allow.conf", Some("`drivers`")),
        ("/lib/modprobe.d/allow.conf", Some("`drivers`")),
        ("/etc/systemd/system/door.service", None),
        ("/etc/systemd/system/ssh.service.d/lift.conf", None),
        ("/usr/lib/systemd/user/door.service", None),
        // Outranking /etc/systemd/system, beside it, or running before it.
        (
            "/etc/systemd/system.control/web.service.d/override.conf",
            None,
        ),
        ("/usr/local/lib/systemd/system/door.service", None),
        ("/etc/systemd/system-generators/door", None),
        ("/usr/local/lib/modprobe.d/allow.conf", Some("`drivers`")),
        ("/etc/shadow", Some("`users`")),
        ("/etc/passwd", Some("`users`")),
        ("/etc/systemd/journald.conf.d/keep.conf", None),
        ("/usr/lib/systemd/logind.conf.d/x.conf", None),
    ] {
        let invalid = expect_invalid_body(&format!("files:\n  - from: ./x\n    to: {to}\n"));
        assert_eq!(invalid.field, "files.to", "{to}");
        assert!(
            invalid.problem.contains("where the hardening lives"),
            "{to}: {}",
            invalid.problem
        );
        match instead {
            Some(field) => assert!(invalid.remedy.contains(field), "{to}: {}", invalid.remedy),
            None => assert!(
                invalid.remedy.contains("no field"),
                "{to}: {}",
                invalid.remedy
            ),
        }
    }

    // Beside them, and not in them.
    for to in [
        "/etc/ssh/ssh_config.d/mine.conf",
        "/etc/sysctl.d.old/x",
        "/etc/systemd/network/10-lan.network",
        "/etc/systemd/system-preset.txt",
        "/etc/motd",
    ] {
        read(
            "test.yaml",
            &with_preamble(&format!("files:\n  - from: ./x\n    to: {to}\n")),
        )
        .unwrap_or_else(|error| {
            panic!(
                "{to} is not where the hardening lives: {}",
                atomos_journal::said(&error)
            )
        });
    }
}

#[test]
fn a_tree_never_replaces_what_atomos_writes() {
    // Q-099: replacing one of atomos's files is said where the file is named;
    // a tree would replace however many it held, out of sight.
    let invalid = expect_invalid_body(
        "files:\n  - from: ./apt\n    to: /etc/apt\n    recursive: true\n    \
         dot_files: false\n    replaces_atomos: true\n",
    );
    assert_eq!(invalid.field, "files.replaces_atomos");
    assert_eq!(invalid.location.line, 7);
}

#[test]
fn an_unquoted_mode_is_refused_as_it_is_read() {
    // Q-337: YAML reads `0644` as octal, as decimal or -- as the reader here
    // does -- as the number 644.0, by its version; a mode is quoted text, and
    // a number is refused at its line rather than read as some other mode.
    for unquoted in ["0644", "644", "755"] {
        let said = expect_unreadable(&format!(
            "files:\n  - from: ./motd\n    to: /etc/motd\n    mode: {unquoted}\n"
        ));
        assert!(
            said.contains("write it quoted, as octal"),
            "{unquoted}: {said}"
        );
    }
    // A negative number is one too, and what is no scalar at all is no mode.
    for (written, says) in [("-644", "write it quoted"), ("[644]", "octal and quoted")] {
        let said = expect_unreadable(&format!(
            "files:\n  - from: ./motd\n    to: /etc/motd\n    mode: {written}\n"
        ));
        assert!(said.contains(says), "{written}: {said}");
    }
    let source = with_preamble("files:\n  - from: ./motd\n    to: /etc/motd\n    mode: \"0644\"\n");
    let config = read("test.yaml", &source).expect("quoted");
    assert_eq!(config.files[0].declared_mode(), Some(0o644));
}

#[test]
fn a_source_that_climbs_out_of_the_configuration_directory_is_rejected() {
    let invalid = expect_invalid_body("files:\n  - from: ../../etc/shadow\n    to: /etc/motd\n");
    assert_eq!(invalid.field, "files.from");
    assert!(
        invalid.remedy.contains("travel together"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn a_relative_destination_is_rejected() {
    let invalid = expect_invalid_body("files:\n  - from: ./motd\n    to: etc/motd\n");
    assert_eq!(invalid.field, "files.to");
}

#[test]
fn a_destination_with_a_name_no_filesystem_holds_is_rejected() {
    // 255 bytes is a name; one more is a name the image's filesystem could
    // not have read back.
    read(
        "test.yaml",
        &with_preamble(&format!(
            "files:\n  - from: ./m\n    to: /srv/{}\n",
            "n".repeat(255)
        )),
    )
    .expect("the longest name there is");
    let invalid = expect_invalid_body(&format!(
        "files:\n  - from: ./m\n    to: /srv/{}\n",
        "n".repeat(256)
    ));
    assert_eq!(invalid.field, "files.to");
    assert!(invalid.remedy.contains("255 bytes"), "{}", invalid.remedy);
}

#[test]
fn a_symbolic_mode_is_read_as_the_octal_it_means() {
    // Q-337: a mode is octal; `rw-r--r--` is its former spelling, read as
    // `"0644"` and said so -- quoted, as a mode has to be written.
    let source = with_preamble("files:\n  - from: ./m\n    to: /etc/motd\n    mode: rwSr--r--\n");
    let config = read("test.yaml", &source).expect("the former spelling");
    assert_eq!(config.files[0].declared_mode(), Some(0o4644));
    assert_eq!(
        config.files[0]
            .mode
            .as_ref()
            .map(|mode| mode.value.as_str()),
        Some("4644")
    );
    assert_eq!(
        config
            .translated
            .iter()
            .map(|translated| (
                translated.field,
                translated.line,
                translated.read_as.as_str()
            ))
            .collect::<Vec<_>>(),
        [("files.mode", 5, "mode: \"4644\"")]
    );
}

#[test]
fn an_owner_that_is_no_name_is_rejected() {
    let invalid =
        expect_invalid_body("files:\n  - from: ./m\n    to: /etc/motd\n    owner: \"Root User\"\n");
    assert_eq!(invalid.field, "files.owner");
    // A name as Debian's adduser takes one: a lower-case letter or an
    // underscore first, then letters, digits, `_` and `-`, 32 at most.
    for refused in [
        "1abc",
        "-abc",
        "abc def",
        "abcDef",
        "abc.def",
        &"a".repeat(33),
    ] {
        let invalid = expect_invalid_body(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    group: \"{refused}\"\n"
        ));
        assert_eq!(invalid.field, "files.group", "{refused}");
    }
    // Whether a group of that name is there is the next level's to say.
    for shaped in ["_apt", "systemd-network", "www-data", "u2", &"a".repeat(32)] {
        let source = with_preamble(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    group: \"{shaped}\"\n"
        ));
        if let Err(Error::Invalid(invalid)) = read("test.yaml", &source) {
            assert_ne!(
                invalid.field, "files.group",
                "{shaped}: {}",
                invalid.problem
            );
        }
    }
}

#[test]
fn a_file_with_no_owner_or_group_said_is_root_s() {
    let source = with_preamble("files:\n  - from: ./m\n    to: /etc/motd\n");
    let config = read("test.yaml", &source).expect("should parse");
    assert_eq!(
        (
            config.files[0].owner_or_default(),
            config.files[0].group_or_default()
        ),
        ("root", "root")
    );
}

#[test]
fn an_empty_source_path_is_rejected_as_such() {
    // Distinguished from a `..` escape, because they are different mistakes
    // and the message says which one was made.
    let invalid = expect_invalid_body("files:\n  - from: \"\"\n    to: /etc/motd\n");
    assert_eq!(invalid.field, "files.from");
    assert_eq!(invalid.problem, "no source path");
}

#[test]
fn modes_that_are_neither_octal_nor_symbolic_are_rejected() {
    // One bad character in each of the three positions of a triple, because
    // read, write and execute are parsed separately and a typo in any of them
    // has to be caught rather than read as something else.
    for bad in [
        "0888",
        "64",
        "06440",
        "",
        "rw-r--r",
        "qw-r--r--",
        "rq-r--r--",
        "rwqr--r--",
    ] {
        let invalid = expect_invalid_body(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    mode: {bad:?}\n"
        ));
        assert_eq!(invalid.field, "files.mode", "for {bad:?}");
        assert_eq!(invalid.problem, "not a mode", "for {bad:?}");
    }
}

#[test]
fn a_relative_mode_is_rejected_as_relative() {
    // It needs a starting value, and here that would be whatever the source
    // happens to have -- so the message says that rather than "not a mode".
    for bad in ["u+x", "go-w", "a=r"] {
        let invalid = expect_invalid_body(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    mode: {bad:?}\n"
        ));
        assert_eq!(invalid.problem, "a relative mode", "for {bad:?}");
        assert!(
            invalid.remedy.contains("starting value"),
            "{}",
            invalid.remedy
        );
    }
}

#[test]
fn symbolic_modes_are_read_the_way_ls_writes_them() {
    for (symbolic, bits) in [
        ("rw-r--r--", 0o644),
        ("rwxr-xr-x", 0o755),
        ("rwsr-xr-x", 0o4755),
        ("rwxr-sr-x", 0o2755),
        ("rwxrwxrwt", 0o1777),
        ("rwSr--r--", 0o4644),
        ("---------", 0o000),
    ] {
        let source = with_preamble(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd\n    mode: {symbolic:?}\n"
        ));
        let config = read("test.yaml", &source).unwrap_or_else(|error| {
            panic!("{symbolic} should parse: {}", atomos_journal::said(&error))
        });
        assert_eq!(
            config.files[0].declared_mode(),
            Some(bits),
            "for {symbolic}"
        );
    }
}

#[test]
fn an_absent_mode_stays_absent_rather_than_defaulting() {
    let source = with_preamble("files:\n  - from: ./m\n    to: /etc/motd\n");
    let config = read("test.yaml", &source).expect("should parse");
    assert_eq!(
        config.files[0].declared_mode(),
        None,
        "there is no default mode; the source's is kept"
    );
}

#[test]
fn a_recursive_copy_must_answer_the_dot_file_question() {
    // No default, because both answers are wrong often enough: leaving them
    // out drops an .htaccess silently, taking them along ships a .git.
    let source = indoc! {"
        name: gw
        files:
          - from: ./site
            to: /srv/site
            recursive: true
    "};
    let Error::Invalid(invalid) = read("gw.yaml", source).expect_err("no answer given") else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.field, "files.dot_files");
    assert!(invalid.remedy.contains(".htaccess"), "{}", invalid.remedy);
    assert!(invalid.remedy.contains(".git"), "{}", invalid.remedy);
}

#[test]
fn answering_the_dot_file_question_without_recursing_is_refused() {
    // One file is one file; there is nothing for the answer to decide, and a
    // field that does nothing reads as though it does.
    let source = indoc! {"
        name: gw
        files:
          - from: ./motd
            to: /etc/motd
            dot_files: true
    "};
    let Error::Invalid(invalid) = read("gw.yaml", source).expect_err("nothing to decide") else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.field, "files.dot_files");
    assert_eq!(
        invalid.location.line, 5,
        "it points at the field, not the block"
    );
}

#[test]
fn both_answers_are_accepted_and_carried() {
    for answer in [true, false] {
        let source = format!(
            "name: gw\nfiles:\n  - from: ./site\n    to: /srv/site\n    \
             recursive: true\n    dot_files: {answer}\n"
        );
        let config = read("gw.yaml", &source).expect("a complete answer");
        let file = &config.files[0];
        assert!(file.is_recursive());
        assert_eq!(
            file.dot_files.as_ref().expect("the answer is kept").value,
            answer
        );
    }
}
