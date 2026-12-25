// SPDX-License-Identifier: Apache-2.0

//! The files a configuration copies: sources, destinations, owners, modes
//! and recursive copies.

use atomos_config::error::Error;
use indoc::indoc;

use super::expect_unreadable;
use crate::common::projects::alone;
use crate::common::refusals::expect_invalid;

/// Verifies: REQ-LOGIN-92. Technique: partition. Oracle: specification.
#[test]
fn a_copy_to_a_file_of_keys_in_a_home_is_refused_naming_ssh_users() {
    // Decision 0229: sshd reads every account's keys from root's file for
    // it, written from `ssh.users`, and no key in a home -- a copy there
    // would look like access and grant none.
    for to in [
        "/home/ada/.ssh/authorized_keys",
        "/home/ada/.ssh/authorized_keys2",
        "/root/.ssh/authorized_keys",
        "/var/lib/git/.ssh/authorized_keys",
    ] {
        let invalid = expect_invalid(&format!("files:\n  - from: ./x\n    to: {to}\n"));
        assert_eq!(invalid.field, "files.to", "{to}");
        assert_eq!(
            invalid.problem, "a copy to a file of SSH keys in a home, which grants nothing",
            "{to}"
        );
        assert!(
            invalid.remedy.contains("`ssh.users`"),
            "{to}: {}",
            invalid.remedy
        );
        assert!(
            invalid.remedy.contains("/etc/atomos/ssh/<account>"),
            "{}",
            invalid.remedy
        );
    }
    // What else a person keeps in ~/.ssh is theirs to be given.
    for to in [
        "/home/ada/.ssh/config",
        "/home/ada/.ssh/known_hosts",
        "/home/ada/authorized_keys",
        "/home/ada/.ssh",
    ] {
        alone(&format!("files:\n  - from: ./x\n    to: {to}\n"))
            .unwrap_or_else(|error| panic!("{to}: {}", atomos_error::said(&error)));
    }
}

/// Verifies: REQ-SEC-247. Technique: partition -- each place the hardening
/// lives in, and paths beside them. Oracle: specification (Q-099; the
/// cryptography standard's section 5.2 for OpenSSL's configuration).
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
        ("/etc/modprobe.d/allow.conf", Some("`hardware`")),
        ("/lib/modprobe.d/allow.conf", Some("`hardware`")),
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
        // A preset enables a unit at the first boot; a program at shutdown
        // or around sleep runs as root outside every unit (review of
        // archreview-r16 R16-5, finding 3).
        (
            "/usr/lib/systemd/system-preset/10-door.preset",
            Some("`services`"),
        ),
        (
            "/etc/systemd/user-preset/10-door.preset",
            Some("`services`"),
        ),
        ("/usr/lib/systemd/system-shutdown/door", None),
        ("/etc/systemd/system-sleep/door", None),
        ("/lib/systemd/system-sleep/door", None),
        ("/usr/local/lib/modprobe.d/allow.conf", Some("`hardware`")),
        // UDF mounted read-only alone (Q-636).
        ("/etc/udisks2/mount_options.conf", None),
        // No graphics card the person's (decision 0293).
        ("/etc/udev/rules.d/99-card.rules", None),
        ("/usr/lib/udev/rules.d/73-seat-late.rules", None),
        ("/usr/local/lib/udev/rules.d/80-card.rules", None),
        ("/lib/udev/rules.d/80-card.rules", None),
        ("/etc/shadow", Some("`users`")),
        ("/etc/passwd", Some("`users`")),
        ("/etc/systemd/journald.conf.d/keep.conf", None),
        ("/usr/lib/systemd/logind.conf.d/x.conf", None),
        // The machine's one OpenSSL policy, and Debian's link to it
        // (REQ-SEC-247).
        ("/etc/ssl/openssl.cnf", None),
        ("/usr/lib/ssl/openssl.cnf", None),
    ] {
        let invalid = expect_invalid(&format!("files:\n  - from: ./x\n    to: {to}\n"));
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

    // What runs at shutdown or around sleep is said as a unit's `ExecStop=`.
    let invalid =
        expect_invalid("files:\n  - from: ./x\n    to: /usr/lib/systemd/system-sleep/x\n");
    assert!(invalid.remedy.contains("`ExecStop=`"), "{}", invalid.remedy);

    // A file or a link above systemd's directories decides what it finds
    // below: refused for a file, as in them (finding 3, "and above").
    for to in [
        "/usr/lib/systemd",
        "/etc/systemd",
        "/lib",
        "/usr/local/lib/systemd",
    ] {
        let invalid = expect_invalid(&format!("files:\n  - from: ./x\n    to: {to}\n"));
        assert_eq!(invalid.field, "files.to", "{to}");
        assert!(
            invalid
                .problem
                .contains("a place above a directory systemd reads")
                && invalid.remedy.contains("somewhere of its own"),
            "{to}: {} {}",
            invalid.problem,
            invalid.remedy
        );
    }

    // Beside them, and not in them.
    for to in [
        "/etc/ssh/ssh_config.d/mine.conf",
        "/etc/sysctl.d.old/x",
        "/etc/systemd/network/10-lan.network",
        "/etc/systemd/system-preset.txt",
        "/etc/motd.d/office",
        "/etc/udisks2/udisks2.conf",
        "/etc/udev/hwdb.d.old/x",
        "/etc/udev/rules.d.old/x",
        "/etc/ssl/openssl.cnf.old",
    ] {
        alone(&format!("files:\n  - from: ./x\n    to: {to}\n")).unwrap_or_else(|error| {
            panic!(
                "{to} is not where the hardening lives: {}",
                atomos_error::said(&error)
            )
        });
    }
}

/// Verifies: REQ-RESOURCE-52. Technique: partition -- a copy into each
/// directory the kernel is set by at boot, of the directory itself, and of
/// each file a package links into one, then a file above one. Oracle: the
/// image's tree's own answer (`KernelDirectory::holding` and `decides`,
/// which `Rootfs` refuses every writer but the kernel's realisers by):
/// one rule, asked when the configuration is read, at the copy's line.
#[test]
fn a_copy_where_the_kernel_is_set_by_is_refused_at_its_line_as_the_tree_refuses_it() {
    use atomos_objects::KernelDirectory;

    for directory in KernelDirectory::EVERY {
        let searched = directory.searched().iter();
        let places = searched
            .clone()
            .map(|searched| format!("{searched}/99-mine.conf"))
            .chain(searched.map(|searched| (*searched).to_owned()))
            .chain(
                directory
                    .linked_in()
                    .iter()
                    .map(|linked| (*linked).to_owned()),
            );
        for to in places {
            let invalid = expect_invalid(&format!("files:\n  - from: ./x\n    to: {to}\n"));
            assert_eq!(
                (invalid.field.as_str(), invalid.location.line),
                ("files.to", 3),
                "{to}"
            );
            assert!(
                invalid.problem.contains("where the hardening lives")
                    && invalid
                        .remedy
                        .contains("written by the kernel's realisers alone"),
                "{to}: {} {}",
                invalid.problem,
                invalid.remedy
            );
        }
    }
    // A module a file of modules-load.d names is the drivers' to load.
    let invalid = expect_invalid("files:\n  - from: ./x\n    to: /etc/modules-load.d/x.conf\n");
    assert!(invalid.remedy.contains("`hardware`"), "{}", invalid.remedy);
    // A file or a link above one would move it.
    for to in ["/etc", "/usr", "/usr/lib", "/usr/local/lib", "/lib"] {
        let invalid = expect_invalid(&format!("files:\n  - from: ./x\n    to: {to}\n"));
        assert_eq!(invalid.location.line, 3, "{to}");
        assert!(
            invalid.problem.contains("or one the kernel is set by"),
            "{to}: {}",
            invalid.problem
        );
    }
}

#[test]
fn a_tree_never_replaces_what_atomos_writes() {
    // Q-099: replacing one of atomos's files is said where the file is named;
    // a tree would replace however many it held, out of sight.
    let invalid = expect_invalid(
        "files:\n  - from: ./apt\n    to: /etc/apt\n    recursive: true\n    \
         dot_files: false\n    replaces_atomos: true\n",
    );
    assert_eq!(invalid.field, "files.replaces_atomos");
    assert_eq!(invalid.location.line, 6);
}

/// Verifies: REQ-PERM-36. Technique: syntax. Oracle: specification.
#[test]
fn an_unquoted_mode_is_refused_as_it_is_read() {
    // Q-337: a mode is text, octal. A number is refused at its line rather
    // than read as some other mode: `644` is decimal.
    for unquoted in ["644", "755"] {
        let said = expect_unreadable(&format!(
            "files:\n  - from: ./motd\n    to: /etc/motd.d/office\n    mode: {unquoted}\n"
        ));
        assert!(
            said.contains("which is decimal where a mode is octal: write it quoted, as octal"),
            "{unquoted}: {said}"
        );
    }
    // A negative number is one too, a number with a fraction as well, and
    // what is no scalar at all is no mode.
    for (written, says) in [
        ("-644", "write it quoted"),
        ("6.44", "write it quoted"),
        ("18446744073709551616", "past every mode: write it quoted"),
        ("-9223372036854775809", "past every mode: write it quoted"),
        ("[644]", "octal and quoted"),
    ] {
        let said = expect_unreadable(&format!(
            "files:\n  - from: ./motd\n    to: /etc/motd.d/office\n    mode: {written}\n"
        ));
        assert!(said.contains(says), "{written}: {said}");
    }
    let config =
        alone("files:\n  - from: ./motd\n    to: /etc/motd.d/office\n    mode: \"0644\"\n")
            .expect("quoted");
    assert_eq!(config.files[0].declared_mode(), Some(0o644));
}

/// Verifies: REQ-PERM-36. Technique: syntax. Oracle: specification.
#[test]
fn an_unquoted_octal_mode_is_refused_naming_its_quoted_form() {
    // The owner's F22 b (2026-12-10, Q-337): a mode is quoted octal text,
    // and an unquoted number is refused with a clear message. `0644`
    // unquoted is a number to YAML 1.1 and 1.2 alike -- 420 and 644 --
    // whatever atomos's own reading of it, so it is refused, with the
    // spelling that reads the same everywhere (Q-525).
    for (unquoted, quoted) in [
        ("0644", "\"0644\""),
        ("0755", "\"0755\""),
        ("0600", "\"0600\""),
    ] {
        let said = expect_unreadable(&format!(
            "files:\n  - from: ./motd\n    to: /etc/motd.d/office\n    mode: {unquoted}\n"
        ));
        assert!(
            said.contains(&format!(
                "`{unquoted}` is text to atomos, but YAML 1.1 and 1.2 read it as a number: \
                 where a value of any kind goes, write it in quotes -- {quoted}"
            )),
            "{unquoted}: {said}"
        );
    }
}

#[test]
fn a_source_that_climbs_out_of_the_configuration_directory_is_rejected() {
    let invalid =
        expect_invalid("files:\n  - from: ../../etc/shadow\n    to: /etc/motd.d/office\n");
    assert_eq!(invalid.field, "files.from");
    assert!(
        invalid.remedy.contains("travel together"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn a_relative_destination_is_rejected() {
    let invalid = expect_invalid("files:\n  - from: ./motd\n    to: etc/motd\n");
    assert_eq!(invalid.field, "files.to");
}

#[test]
fn a_destination_with_a_name_no_filesystem_holds_is_rejected() {
    // 255 bytes is a name; one more is a name the image's filesystem could
    // not have read back.
    alone(&format!(
        "files:\n  - from: ./m\n    to: /srv/{}\n",
        "n".repeat(255)
    ))
    .expect("the longest name there is");
    let invalid = expect_invalid(&format!(
        "files:\n  - from: ./m\n    to: /srv/{}\n",
        "n".repeat(256)
    ));
    assert_eq!(invalid.field, "files.to");
    assert!(invalid.remedy.contains("255 bytes"), "{}", invalid.remedy);
}

/// Verifies: REQ-PERM-36. Technique: partition, boundary. Oracle: specification.
#[test]
fn an_owner_that_is_no_name_is_rejected() {
    let invalid = expect_invalid(
        "files:\n  - from: ./m\n    to: /etc/motd.d/office\n    owner: \"Root User\"\n",
    );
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
        let invalid = expect_invalid(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd.d/office\n    group: \"{refused}\"\n"
        ));
        assert_eq!(invalid.field, "files.group", "{refused}");
    }
    // Whether a group of that name is there is the next level's to say.
    for shaped in ["_apt", "systemd-network", "www-data", "u2", &"a".repeat(32)] {
        let source =
            format!("files:\n  - from: ./m\n    to: /etc/motd.d/office\n    group: \"{shaped}\"\n");
        if let Err(Error::Invalid(invalid)) = alone(&source) {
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
    let config =
        alone("files:\n  - from: ./m\n    to: /etc/motd.d/office\n").expect("should parse");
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
    let invalid = expect_invalid("files:\n  - from: \"\"\n    to: /etc/motd.d/office\n");
    assert_eq!(invalid.field, "files.from");
    assert_eq!(invalid.problem, "no source path");
}

/// Verifies: REQ-PERM-36. Technique: syntax. Oracle: specification.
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
        let invalid = expect_invalid(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd.d/office\n    mode: {bad:?}\n"
        ));
        assert_eq!(invalid.field, "files.mode", "for {bad:?}");
        assert_eq!(invalid.problem, "not a mode", "for {bad:?}");
    }
}

/// Verifies: REQ-PERM-36. Technique: syntax. Oracle: specification.
#[test]
fn a_relative_mode_is_rejected_as_relative() {
    // It needs a starting value, and here that would be whatever the source
    // happens to have -- so the message says that rather than "not a mode".
    for bad in ["u+x", "go-w", "a=r"] {
        let invalid = expect_invalid(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd.d/office\n    mode: {bad:?}\n"
        ));
        assert_eq!(invalid.problem, "a relative mode", "for {bad:?}");
        assert!(
            invalid.remedy.contains("starting value"),
            "{}",
            invalid.remedy
        );
    }
}

/// Verifies: REQ-PERM-36. Technique: syntax, partition. Oracle: specification.
#[test]
fn a_mode_is_octal_and_never_symbolic() {
    // Q-337: one spelling, the octal digits; the way `ls` writes a mode is
    // refused, and told what to write.
    for (octal, bits) in [
        ("0644", 0o644),
        ("755", 0o755),
        ("0750", 0o750),
        ("1777", 0o1777),
    ] {
        let source =
            format!("files:\n  - from: ./m\n    to: /etc/motd.d/office\n    mode: {octal:?}\n");
        let config = alone(&source)
            .unwrap_or_else(|error| panic!("{octal}: {}", atomos_error::said(&error)));
        assert_eq!(config.files[0].declared_mode(), Some(bits), "for {octal}");
    }
    for symbolic in ["rw-r--r--", "rwsr-xr-x", "---------"] {
        let invalid = expect_invalid(&format!(
            "files:\n  - from: ./m\n    to: /etc/motd.d/office\n    mode: {symbolic:?}\n"
        ));
        assert_eq!(
            (invalid.field.as_str(), invalid.problem.as_str()),
            ("files.mode", "not a mode"),
            "{symbolic}"
        );
        assert!(invalid.remedy.contains("octal"), "{}", invalid.remedy);
    }
}

/// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
#[test]
fn a_mode_that_raises_a_privilege_is_refused_at_its_line() {
    // No file of an image is set-user-ID or set-group-ID (decision 0325):
    // a copy's mode and a test's file's mode alike.
    for bits in ["4755", "2755", "6755", "4711", "2700"] {
        let invalid = expect_invalid(&format!(
            "files:\n  - from: ./m\n    to: /usr/local/bin/m\n    mode: {bits:?}\n"
        ));
        assert_eq!(
            (
                invalid.field.as_str(),
                invalid.problem.as_str(),
                invalid.found.as_str(),
                invalid.location.line,
            ),
            (
                "files.mode",
                "a mode that makes the file set-user-ID or set-group-ID",
                format!("{bits:?}").as_str(),
                4,
            ),
            "for {bits}"
        );
        assert!(
            invalid.remedy.contains("(decision 0325)"),
            "{}",
            invalid.remedy
        );
    }
}

#[test]
fn an_absent_mode_stays_absent_rather_than_defaulting() {
    let config =
        alone("files:\n  - from: ./m\n    to: /etc/motd.d/office\n").expect("should parse");
    assert_eq!(
        config.files[0].declared_mode(),
        None,
        "nothing is filled in: the copy decides by the source's executable bit"
    );
}

/// Verifies: REQ-PERM-33. Technique: partition. Oracle: specification.
#[test]
fn an_absolute_source_without_a_mode_is_refused() {
    // Git's rule rests on Git holding the file, and Git holds nothing outside
    // the project: a token kept at 0600 on the build machine would reach the
    // image as 0644 without a word.
    for recursive in ["", "    recursive: true\n    dot_files: false\n"] {
        let invalid = expect_invalid(&format!(
            "files:\n  - to: /etc/app/token\n    from: /etc/app/token\n{recursive}"
        ));
        assert_eq!(invalid.field, "files.mode");
        assert_eq!(
            invalid.problem,
            "an absolute source without a declared mode"
        );
        assert_eq!(
            (invalid.location.line, invalid.location.column),
            (3, 11),
            "at the source, since the mode is not there to point at"
        );
        assert_eq!(invalid.found, "from: \"/etc/app/token\" and no `mode`");
        assert!(
            invalid.remedy.ends_with("Write the mode you mean"),
            "{}",
            invalid.remedy
        );
    }

    // Written, it is the configuration's, and accepted.
    let config =
        alone("files:\n  - from: /etc/app/token\n    to: /etc/app/token\n    mode: \"0600\"\n")
            .expect("a declared mode");
    assert_eq!(config.files[0].declared_mode(), Some(0o600));
}

#[test]
fn a_recursive_copy_must_answer_the_dot_file_question() {
    // No default, because both answers are wrong often enough: leaving them
    // out drops an .htaccess silently, taking them along ships a .git.
    let source = indoc! {"
        files:
          - from: ./site
            to: /srv/site
            recursive: true
    "};
    let Error::Invalid(invalid) = alone(source).expect_err("no answer given") else {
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
        files:
          - from: ./motd
            to: /etc/motd.d/office
            dot_files: true
    "};
    let Error::Invalid(invalid) = alone(source).expect_err("nothing to decide") else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.field, "files.dot_files");
    assert_eq!(
        invalid.location.line, 4,
        "it points at the field, not the block"
    );
}

#[test]
fn both_answers_are_accepted_and_carried() {
    for answer in [true, false] {
        let source = format!(
            "files:\n  - from: ./site\n    to: /srv/site\n    \
             recursive: true\n    dot_files: {answer}\n"
        );
        let config = alone(&source).expect("a complete answer");
        let file = &config.files[0];
        assert!(file.is_recursive());
        assert_eq!(
            file.dot_files.as_ref().expect("the answer is kept").value,
            answer
        );
    }
}

#[test]
fn a_copy_s_security_documents_are_sources_each_named_once() {
    // Requirement: each document of a copy is a path resolved as `from` is,
    // never climbing out of the configuration's directory, and named once
    // (decision 0281, R3; roadmap M4.105). Technique: partitions -- a
    // document named twice, as written and by paths written otherwise that
    // resolve to one file, one climbing out, one empty; and documents
    // relative, beside `./` and absolute, accepted. Oracle: the rules of a
    // copy's `from`, which `security_documents` shares.
    let copy = |documents: &str| {
        format!(
            "files:\n  - from: ./program\n    to: /usr/local/bin/program\n    \
             security_documents: {documents}\n"
        )
    };
    let twice = expect_invalid(&copy("[./a.cdx.json, ./b.openvex.json, ./a.cdx.json]"));
    assert_eq!(twice.field, "files.security_documents");
    assert_eq!(twice.problem, "a document named twice");
    assert!(
        twice.found.contains("named at line 4 already"),
        "{}",
        twice.found
    );
    // One file, however its path is written.
    for written in [
        "[./a.cdx.json, a.cdx.json]",
        "[vendor/a.cdx.json, ./vendor//a.cdx.json]",
        "[vendor/a.cdx.json, vendor/./a.cdx.json/]",
    ] {
        assert_eq!(
            expect_invalid(&copy(written)).problem,
            "a document named twice",
            "{written}"
        );
    }
    let out = expect_invalid(&copy("[../shared/a.cdx.json]"));
    assert_eq!(out.field, "files.security_documents");
    assert_eq!(
        out.problem,
        "the source climbs out of the configuration's directory"
    );
    let empty = expect_invalid(&copy("[\"\"]"));
    assert_eq!(empty.problem, "no source path");
    alone(&copy(
        "[./a.cdx.json, vendor/b.openvex.json, /srv/vendor/c.cdx.json]",
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}
