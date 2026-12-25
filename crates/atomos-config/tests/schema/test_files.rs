// SPDX-License-Identifier: Apache-2.0

//! A test's files (roadmap M3.151, decision 0277 §4): entries of the `files`
//! block's shape, `from`, `to`, `mode` and `owner` alone, each read by that
//! block's reader, beside a kind the machine asks of itself, placed once,
//! outside the system and where atomos writes nothing.
//!
//! Technique: equivalence partitioning, one partition per rule, each a
//! configuration that breaks that rule alone; the oracle is the rule as
//! decision 0277 §4 and `docs/schema/README.md` state it -- the field it is
//! refused at, and what the refusal says.

use super::expect_unreadable;
use crate::common::projects::{alone, on};
use crate::common::refusals::{expect_contradiction, expect_invalid};

/// A machine's file whose one test is `test`, written below `tests:`.
fn one_test(test: &str) -> String {
    format!("tests:\n  - name: imported\n{test}")
}

/// The test that imports a file, with `files` as written below it.
fn an_import(files: &str) -> String {
    one_test(&format!(
        "    command: [/usr/bin/cmp, /srv/import/readings.csv, /srv/import/expected.csv]\n    \
         files:\n{files}"
    ))
}

#[test]
fn a_test_places_files_of_the_files_block_s_four_fields_beside_a_kind_the_machine_asks() {
    // The partition that holds: every field written, and each left to its
    // default -- Git's mode, root's file.
    let read = alone(&an_import(
        "      - from: ./tests/readings.csv\n        to: /srv/import/readings.csv\n        \
         mode: \"0640\"\n        owner: www-data\n      - from: tests/expected.csv\n        \
         to: /srv/import/expected.csv\n",
    ))
    .expect("a test that places two files");
    let files = &read.tests[0].files;
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].declared_mode(), Some(0o640));
    assert_eq!(files[0].owner_or_default(), "www-data");
    assert_eq!(files[1].declared_mode(), None, "Git's, by the source");
    assert_eq!(files[1].owner_or_default(), "root");
    assert!(!read.tests[0].in_the_project);
    // And beside every kind the machine asks of itself: a unit that reads
    // its configuration.
    alone(&one_test(
        "    unit: readings.service\n    files:\n      - from: readings.toml\n        to: \
         /etc/readings/readings.toml\n",
    ))
    .expect("a unit's configuration placed");
}

#[test]
fn a_key_of_the_files_block_a_test_s_file_does_not_take_is_refused_with_why() {
    for (key, value, said) in [
        ("group", "staff", "root's group"),
        ("recursive", "true", "one file at a time"),
        ("dot_files", "false", "one file at a time"),
        (
            "replaces_atomos",
            "true",
            "never replaces what atomos writes",
        ),
    ] {
        let refused = expect_unreadable(&an_import(&format!(
            "      - from: readings.csv\n        to: /srv/import/readings.csv\n        \
             {key}: {value}\n"
        )));
        assert!(
            refused.starts_with(&format!(
                "unknown field `{key}`, expected one of from, to, mode, owner; "
            )),
            "{key}: {refused}"
        );
        assert!(refused.contains(said), "{key}: {refused}");
        assert!(refused.contains("decision 0277"), "{key}: {refused}");
    }
    // A key no `files` entry takes either is refused as any unknown key is,
    // with no rule of the files block's beside it.
    let refused = expect_unreadable(&an_import(
        "      - from: readings.csv\n        to: /srv/import/readings.csv\n        colour: red\n",
    ));
    assert_eq!(
        refused,
        "unknown field `colour`, expected one of from, to, mode, owner"
    );
}

/// Verifies: REQ-PERM-36, REQ-PERM-33. Technique: partition. Oracle: specification.
#[test]
fn each_field_is_read_by_the_reader_the_files_block_reads_it_with() {
    for (file, field, said) in [
        (
            "      - from: ../elsewhere.csv\n        to: /srv/import/readings.csv\n",
            "tests.files.from",
            "climbs out",
        ),
        (
            "      - from: readings.csv\n        to: srv/import/readings.csv\n",
            "tests.files.to",
            "not a usable absolute path",
        ),
        (
            "      - from: readings.csv\n        to: /etc/sysctl.d/90-readings.conf\n",
            "tests.files.to",
            "where the hardening lives",
        ),
        (
            "      - from: keys\n        to: /home/ada/.ssh/authorized_keys\n",
            "tests.files.to",
            "grants nothing",
        ),
        (
            "      - from: readings.csv\n        to: /srv/import/readings.csv\n        mode: \
             u+x\n",
            "tests.files.mode",
            "a relative mode",
        ),
        (
            "      - from: /home/ada/readings.csv\n        to: /srv/import/readings.csv\n",
            "tests.files.mode",
            "an absolute source without a declared mode",
        ),
        (
            "      - from: readings.csv\n        to: /srv/import/readings.csv\n        mode: \
             \"4755\"\n",
            "tests.files.mode",
            "set-user-ID or set-group-ID",
        ),
        (
            "      - from: readings.csv\n        to: /srv/import/readings.csv\n        owner: \
             \"33\"\n",
            "tests.files.owner",
            "numeric id",
        ),
    ] {
        let refused = expect_invalid(&an_import(file));
        assert_eq!(refused.field, field, "{file}");
        assert!(refused.problem.contains(said), "{file}: {refused:?}");
    }
    // An unquoted mode, as YAML reads a number, is refused as the files
    // block refuses it.
    let refused = expect_unreadable(&an_import(
        "      - from: readings.csv\n        to: /srv/import/readings.csv\n        mode: 0644\n",
    ));
    assert!(
        refused.contains(
            "`0644` is text to atomos, but YAML 1.1 and 1.2 read it as a number: \
             where a value of any kind goes, write it in quotes -- \"0644\""
        ),
        "{refused}"
    );
}

#[test]
fn a_file_inside_the_system_the_image_verifies_is_refused_with_where_to_place_it() {
    // Equivalence classes of the places no file is placed in -- the root,
    // the system the image verifies, the kernel's own file systems -- with
    // boundary values: each directory itself and a path below it; a name
    // that merely begins like one is outside it.
    let (system, kernel) = (
        "inside the system the image verifies",
        "where the kernel presents itself",
    );
    for (to, problem) in [
        ("/", "a place that names no file"),
        ("/usr/lib/readings/table", system),
        ("/usr/x", system),
        ("/usr", system),
        ("/bin/readings", system),
        ("/lib/x", system),
        ("/lib64/x", system),
        ("/boot/readings", system),
        ("/efi/x", system),
        ("/proc/sys/kernel/x", kernel),
        ("/sys", kernel),
        ("/dev/readings", kernel),
    ] {
        let refused = expect_invalid(&an_import(&format!(
            "      - from: readings.csv\n        to: {to}\n"
        )));
        assert_eq!(refused.field, "tests.files.to", "{to}");
        assert!(refused.problem.contains(problem), "{to}: {refused:?}");
        assert!(refused.remedy.contains("below /srv or /var/lib"), "{to}");
    }
    for to in [
        "/usrdata/readings.csv",
        "/srv/usr/readings.csv",
        "/bootstrap/x",
    ] {
        alone(&an_import(&format!(
            "      - from: readings.csv\n        to: {to}\n"
        )))
        .unwrap_or_else(|error| panic!("{to}: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_test_places_each_place_once_and_none_below_another() {
    // The same place twice, and one below the other in either order; two
    // places beside each other are each the test's own.
    for (first, second) in [
        ("/srv/import/readings.csv", "/srv/import/readings.csv"),
        ("/srv/import", "/srv/import/readings.csv"),
        ("/srv/import/readings.csv", "/srv/import"),
    ] {
        let refused = expect_invalid(&an_import(&format!(
            "      - from: a.csv\n        to: {first}\n      - from: b.csv\n        to: {second}\n"
        )));
        assert_eq!(refused.field, "tests.files.to");
        assert!(
            refused
                .problem
                .contains("a place a test places two files at, or one below another"),
            "{refused:?}"
        );
        assert_eq!(
            refused.found,
            format!("{second:?}, and {first:?} at line 6"),
            "{refused:?}"
        );
    }
    alone(&an_import(
        "      - from: a.csv\n        to: /srv/import/a.csv\n      - from: b.csv\n        to: \
         /srv/import/b.csv\n",
    ))
    .expect("two places beside each other");
}

#[test]
fn a_test_asked_from_elsewhere_places_no_file() {
    // From a network, by the prober: the machine's daemon places a file
    // just before it asks, and does not ask this one.
    let refused = expect_invalid(&one_test(
        "    port: tcp/443\n    from: lan\n    files:\n      - from: page.html\n        to: \
         /srv/www/index.html\n",
    ));
    assert_eq!(refused.field, "tests.files");
    assert!(
        refused.problem.contains("asked from outside"),
        "{refused:?}"
    );
    assert!(
        refused.remedy.contains("write the test as steps"),
        "{refused:?}"
    );
}

#[test]
fn a_test_whose_kind_asks_of_what_it_places_itself_is_refused() {
    // The placing alone would make each hold: the file placed, a directory
    // made above it, nothing of the machine's own.
    for (kind, field) in [
        ("    file: /srv/import/readings.csv\n", "tests.file"),
        ("    directory: /srv/import\n", "tests.directory"),
        (
            "    link: /srv/import/readings.csv\n    to: /srv/x\n",
            "tests.link",
        ),
    ] {
        let refused = expect_invalid(&one_test(&format!(
            "{kind}    files:\n      - from: readings.csv\n        to: \
             /srv/import/readings.csv\n"
        )));
        assert_eq!(refused.field, field, "{kind}");
        assert!(
            refused.problem.contains("asks of what it places itself"),
            "{kind}: {refused:?}"
        );
    }
    // What the machine makes of a placed file, at another path, is asked.
    alone(&one_test(
        "    file: /srv/import/readings.done\n    files:\n      - from: readings.csv\n        \
         to: /srv/import/readings.csv\n",
    ))
    .expect("a file the machine writes from the one placed");
}

#[test]
fn two_tests_placing_one_path_are_refused_naming_both() {
    // One place, and one below the other's.
    for (first, second) in [
        ("/srv/import/readings.csv", "/srv/import/readings.csv"),
        ("/srv/import", "/srv/import/readings.csv"),
    ] {
        let refused = expect_contradiction(&format!(
            "tests:\n  - name: first\n    command: [/bin/true]\n    files:\n      - from: a.csv\n        \
             to: {first}\n  - name: second\n    command: [/bin/true]\n    files:\n      - from: \
             b.csv\n        to: {second}\n"
        ));
        assert_eq!(refused.primary.field, "tests.files.to");
        assert_eq!(
            refused.problem,
            format!(
                "the tests \"first\" and \"second\" place {first} and {second}: one place, or one \
                 below the other"
            ),
            "{refused:?}"
        );
        assert_eq!(refused.related[0].location.line, 6);
    }
}

#[test]
fn a_file_placed_where_atomos_writes_is_refused_naming_its_writer() {
    // The one-writer rule, each partition of what atomos writes: a file it
    // generates of another block, one a block's claim describes, one
    // `files` copies in, and one below a tree `files` copies.
    for (machine, to, writer) in [
        ("", "/etc/hostname", "hostname"),
        ("", "/etc/atomos/time.yaml", "time"),
        (
            "files:\n  - from: motd\n    to: /etc/readings.conf\n",
            "/etc/readings.conf",
            "files.to",
        ),
        (
            "files:\n  - from: site\n    to: /srv/site\n    recursive: true\n    dot_files: false\n",
            "/srv/site/index.html",
            "files.to",
        ),
    ] {
        let refused = expect_contradiction(&format!(
            "{machine}tests:\n  - name: imported\n    command: [/bin/true]\n    files:\n      - \
             from: readings.csv\n        to: {to}\n"
        ));
        assert_eq!(refused.primary.field, "tests.files.to", "{to}");
        assert!(
            refused
                .problem
                .contains(&format!("places {to}, which atomos writes")),
            "{to}: {refused:?}"
        );
        assert!(refused.problem.contains(writer), "{to}: {refused:?}");
    }
    // Beside a copy elsewhere, a place of its own is the test's.
    alone(
        "files:\n  - from: site\n    to: /srv/site\n    recursive: true\n    dot_files: false\n\
         tests:\n  - name: imported\n    command: [/bin/true]\n    files:\n      - from: x\n        \
         to: /srv/sites/x\n",
    )
    .expect("a place beside the tree, not in it");
}

#[test]
fn a_file_placed_for_an_account_the_image_lacks_is_refused() {
    let refused = expect_contradiction(&an_import(
        "      - from: readings.csv\n        to: /srv/import/readings.csv\n        owner: \
         readingz\n",
    ));
    assert_eq!(refused.primary.field, "tests.files.owner");
    assert!(
        refused
            .problem
            .contains("neither this configuration nor Debian creates"),
        "{refused:?}"
    );
    // One the configuration declares is had.
    alone(&format!(
        "users:\n  - name: readings\n    service: true\n{}",
        an_import(
            "      - from: readings.csv\n        to: /srv/import/readings.csv\n        owner: \
             readings\n"
        )
    ))
    .expect("an account of the configuration's");
}

#[test]
fn a_project_s_test_of_a_machine_says_its_files_are_the_project_s() {
    let read = on(
        "tests:\n  - name: imported\n    on: gw\n    command: [/bin/true]\n    files:\n      - \
         from: tests/readings.csv\n        to: /srv/import/readings.csv\n",
        "",
    )
    .expect("a project's test handed to its machine");
    let test = read
        .tests
        .iter()
        .find(|test| test.name.value == "imported")
        .expect("handed");
    assert!(test.in_the_project, "its files are the project file's");
    assert_eq!(test.files[0].from.value, "tests/readings.csv");
}

/// Requirement: archreview-r16 R16-5 (review finding 3, "and above") -- a
/// test's file is placed nowhere a copy may not land: above systemd's
/// directories under `/etc`, which no place of the system's own covers, it
/// decides what systemd finds below. Technique: error guessing. Oracle:
/// the copy's refusal of the same place (`files.to`).
#[test]
fn a_test_s_file_above_systemd_s_directories_is_refused_as_a_copy_is() {
    let refused = expect_invalid(&an_import(
        "      - from: readings.csv\n        to: /etc/systemd\n",
    ));
    assert_eq!(refused.field, "tests.files.to");
    assert!(
        refused
            .problem
            .contains("a place above a directory systemd reads"),
        "{refused:?}"
    );
}
