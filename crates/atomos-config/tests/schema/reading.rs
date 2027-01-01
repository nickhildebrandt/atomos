// SPDX-License-Identifier: Apache-2.0

//! A file read as a whole: the examples that parse, missing, unknown and
//! mistyped fields, and how an error is said.

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::Target;
use indoc::indoc;

use super::{SERVED, SERVING};
use crate::common;
use crate::common::projects::{FILE, alone, on};
use crate::common::refusals::{expect_invalid, expect_invalid_on};

/// A machine of an example project, as `atomos validate` assembles it.
fn example(at: &str) -> atomos_config::schema::Config {
    common::configurations()
        .into_iter()
        .find_map(|(found, config)| (found == at).then_some(config))
        .unwrap_or_else(|| panic!("no example {at}"))
}

#[test]
fn a_machine_file_of_its_choices_alone_is_valid() {
    // Its name is its entry's, its clock its site's.
    let config = alone("").expect("should parse");
    assert_eq!(config.name.value, "gw");
    assert!(config.hostname.is_none());
    assert_eq!(config.timezone.value, "UTC");
}

#[test]
fn the_worked_example_parses() {
    // The example in the repository is documentation; if it stops parsing, the
    // documentation is wrong and CI should say so.
    let config = example("office/gw01.atomos.yaml");
    // Its name is its entry's, its clock its site's: both the project's.
    assert_eq!(config.name.value, "gw01");
    let system = config;
    assert_eq!(system.timezone.value.as_str(), "Europe/Berlin");
    assert_eq!(system.keyboard.value.as_str(), "de");
    assert_eq!(system.locale.value.as_str(), "de_DE.UTF-8");
}

#[test]
fn the_kiosk_example_parses_and_is_the_other_end_of_the_range() {
    // Two examples rather than one, because the interesting rules are the ones
    // that apply to only some machines. This one has no pools and runs no
    // network, so the storage and provider rules never fire for it: an
    // installed machine that keeps nothing, booted from its disk as every
    // machine is (Q-405).
    let config = example("lobby/kiosk01.atomos.yaml");
    assert_eq!(config.name.value, "kiosk01");
    // Installed, as the example writes it.
    assert_eq!(config.target.value, Target::Installation);
    assert!(config.pools.is_empty(), "a kiosk keeps nothing");
    assert!(config.ssh.is_none(), "nothing logs into a kiosk");
    let kiosk = config.kiosk.expect("and it is one").value;
    assert_eq!(kiosk.account(), "kiosk");
    assert!(
        kiosk
            .origin()
            .is_some_and(|origin| origin.starts_with("https://")),
        "{:?}",
        kiosk.origin()
    );
}

#[test]
fn a_target_is_one_of_two_and_network_boot_is_refused_naming_its_decision() {
    // One machine type (Q-405): installed, or a virtual machine's disk.
    for (written, read_as, disk) in [
        ("installation", Target::Installation, ""),
        ("vm", Target::Vm, ""),
    ] {
        let config = alone(&format!("target: {written}\n{disk}")).expect(written);
        assert_eq!(config.target.value, read_as);
        assert_eq!(read_as.word(), written);
    }
    // No machine boots over the network (Q-404): refused at its line, saying
    // why and what to write instead.
    let refused = alone("target: network_boot\n")
        .expect_err("no network boot")
        .to_string();
    for said in [
        "gw.atomos.yaml:1:",
        "Q-404",
        "decision 0063",
        "`installation`",
        "`vm`",
    ] {
        assert!(refused.contains(said), "{said}: {refused}");
    }
    let unknown = alone("target: pxe\n")
        .expect_err("no such target")
        .to_string();
    assert!(
        unknown.contains("gw.atomos.yaml:1:9:")
            && unknown.contains("installation")
            && unknown.contains("vm")
            && !unknown.contains("pxe"),
        "{unknown}"
    );
    assert!(!unknown.contains("network_boot"), "{unknown}");
}

#[test]
fn a_missing_required_field_is_a_parse_error() {
    // A kiosk's account, in a machine's file; the project's name, in its.
    let error = alone("kiosk:\n  url: https://intranet.example.com/lobby\n")
        .expect_err("a kiosk's user is required");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let error = project::read(
        project::FILE,
        "machines:\n  - name: gw\n    instances: one\n",
    )
    .expect_err("a project's name is required");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_unknown_top_level_field_is_rejected() {
    let error = alone("colour: blue\n").expect_err("unknown fields are rejected");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: C-CURATION-2.
#[test]
fn an_unknown_field_inside_a_block_is_rejected() {
    let source = indoc! {"
        keyboard: de
        ssh:
          kep: 30d
    "};
    let error = alone(source).expect_err("a typo must not be ignored");
    // The key nobody knows, and `users`, which no key written is near: two
    // mistakes, each said, the key first.
    let Error::Refusals(said) = &error else {
        panic!("{}", atomos_error::said(&error));
    };
    assert!(
        said.iter().all(|one| matches!(one, Error::Parse { .. })),
        "{said:?}"
    );
    // The file, the line and the column; and none of the lines around it in
    // its words, which a diagnostic shows masked.
    let first = said[0].to_string();
    assert!(first.starts_with("gw.atomos.yaml:3:3: "), "{first}");
    assert!(first.contains("unknown field `kep`"), "{first}");
    assert!(
        said[1].to_string().contains("missing field `users`"),
        "{said:?}"
    );
    assert!(
        !error.to_string().contains(" | "),
        "no quoted lines: {}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_wrong_type_is_a_parse_error() {
    let error =
        alone("pools:\n  - name: data\n    disks: two\n").expect_err("disks must be a number");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_validation_error_names_the_line_it_came_from() {
    // §6: the location is carried, not reconstructed. The bad value sits on
    // line 2, and that is what the reader must be pointed at.
    let source = indoc! {"
        keyboard: de
        locale: de_DE
    "};
    let Error::Invalid(invalid) = alone(source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.location.line, 2, "wrong line in: {invalid}");
    assert_eq!(invalid.path, FILE);
}

#[test]
fn a_validation_error_says_what_to_do() {
    let invalid = expect_invalid("locale: de_DE\n");
    let rendered = invalid.to_string();
    for part in ["expected:", "found:", "language_TERRITORY"] {
        assert!(rendered.contains(part), "{part} missing from:\n{rendered}");
    }
}

/// An unknown key is refused at its table's field and its name, as the
/// configuration's own sentence names it: atomos-yaml withholds the key
/// and keeps it for that sentence alone (CONTRIBUTING rule 48).
#[test]
fn an_unknown_key_is_refused_at_its_table_s_field_and_its_name() {
    let field = |source: &str| match alone(source).expect_err("rejected") {
        Error::Parse { field, .. } => field.into_string(),
        other => panic!("refused otherwise: {}", atomos_error::said(&other)),
    };
    assert_eq!(field("keyboard: de\nkeybord: de\n"), "keybord");
    assert_eq!(field("keyboard: de\ndns:\n  upstrem: []\n"), "dns.upstrem");
}

#[test]
fn a_parse_error_names_the_file() {
    let error = project::image("somewhere/gw.atomos.yaml", "colour: blue\n").expect_err("rejected");
    assert!(
        error.to_string().contains("somewhere/gw.atomos.yaml"),
        "{}",
        atomos_error::said(&error)
    );
    let error = project::read("somewhere/atomos.project.yaml", "").expect_err("rejected");
    assert!(
        error.to_string().contains("somewhere/atomos.project.yaml"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_parse_error_states_the_position_once() {
    // The library states the position in its own message and so do we, with the
    // file name it does not have. Printing both reads badly enough to be a bug.
    let source = "keyboard: de\nkeybord: de\n";
    let error = alone(source).expect_err("rejected");
    let rendered = error.to_string();
    let first = rendered.lines().next().unwrap_or_default();
    assert!(first.starts_with("gw.atomos.yaml:2:1:"), "{first}");
    assert!(
        !first.contains("line 2 column 1"),
        "the position is restated: {first}"
    );

    // And the same for the variables, which are read on their own first.
    let source = "variables:\n  - name: a\n    value: [one, two\n";
    let error =
        atomos_config::schema::variables::declared(FILE, source).expect_err("an unclosed list");
    let rendered = error.to_string();
    let first = rendered.lines().next().unwrap_or_default();
    assert!(first.starts_with("gw.atomos.yaml:3:12:"), "{first}");
    assert!(
        !first.contains("line 3"),
        "the position is restated: {first}"
    );
}

#[test]
fn a_key_written_twice_is_said_without_the_library_s_advice_to_itself() {
    // The parser suggests an option to the program that called it. The person
    // reading the error has no options to set: a key is written once.
    use atomos_config::schema::variables::declared;

    let twice = alone("keyboard: de\nkeyboard: us\n")
        .expect_err("a key twice")
        .to_string();
    let in_the_block = declared(
        FILE,
        "variables:\n  - name: a\n    name: b\n    value: one\n",
    )
    .expect_err("a name twice")
    .to_string();
    for said in [twice, in_the_block] {
        assert!(said.contains("is written twice in one table"), "{said}");
        assert!(!said.contains("Options"), "{said}");
    }
}

#[test]
fn yaml_s_grammar_is_said_in_the_terms_the_file_is_written_in() {
    // "expected mapping start" is accurate, and names nothing anybody typed;
    // "use Option<String>" and "use from_multiple" are advice to the program
    // that called the parser, which the person reading has no way to take.
    // A machine's file and a project's, each read as it is.
    let image_file: fn(&str) -> String = |source| alone(source).expect_err("refused").to_string();
    let project_file: fn(&str) -> String = |source| {
        project::read(project::FILE, source)
            .expect_err("refused")
            .to_string()
    };
    for (read, source, said) in [
        (
            image_file,
            "- - name: gw\n",
            "expected `key: value` lines here",
        ),
        (
            image_file,
            "ssh: [de]\n",
            "expected `key: value` lines here",
        ),
        (image_file, "packages: vim\n", "expected a list here"),
        (project_file, "name: [gw]\n", "expected a single value here"),
        (project_file, "name: [gw\n", "a `[` that is never closed"),
        (
            image_file,
            "pools:\n  - name: data\n    disks: two\n",
            "a whole number from 0 to 4294967295",
        ),
        (
            project_file,
            "name: gw\nnetworks:\n  - name: lan\n    vlan: 70000\n",
            "a whole number from 0 to 65535",
        ),
        (
            image_file,
            "pools:\n  - name: data\n    external: maybe\n",
            "expected true or false here",
        ),
        (
            project_file,
            "name:\n",
            "expected a value here, and found none",
        ),
        (image_file, "keyboard: de\n---\n", "a file is one document"),
    ] {
        let message = read(source);
        assert!(message.contains(said), "for {source:?}: {message}");
        for theirs in ["start", "scalar", "Option<", "from_multiple", "u16", "u32"] {
            assert!(!message.contains(theirs), "for {source:?}: {message}");
        }
    }
}

/// Verifies: S-CLASS-15.
#[test]
fn a_list_that_says_one_thing_twice_is_refused_at_the_second() {
    // Harmless as a rule -- the second adds nothing -- and almost always the
    // visible half of two lists merged where the other said something else.
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse a";
    for (blocks, body, field, line) in [
        ("", "packages: [vim, curl, vim]\n".to_owned(), "packages", 1),
        (
            "",
            "users:\n  - name: nick\n    service: false\n    groups: [sudo, adm, sudo]\n"
                .to_owned(),
            "users.groups",
            4,
        ),
        (
            "",
            format!(
                "users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {key}\n        - {key}\n"
            ),
            "ssh.users.keys",
            10,
        ),
        (
            SERVED,
            format!(
                "{SERVING}ssh:\n  reachable_from: [lan, lan]\n  users:\n    \
                 - user: nick\n      keys: [generate]\n"
            ),
            "ssh.reachable_from",
            8,
        ),
    ] {
        let invalid = expect_invalid_on(blocks, &body);
        assert_eq!(invalid.field, field, "for {body:?}");
        assert_eq!(invalid.location.line, line, "the second, for {field}");
        assert!(invalid.problem.contains("twice"), "{}", invalid.problem);
    }
}

/// Verifies: S-CLASS-1.
#[test]
fn a_field_written_with_nothing_in_it_is_refused_by_its_path() {
    // The absent field with more letters: a reader cannot tell whether
    // something was meant to be there.
    for (body, field, line) in [
        ("packages: []\n", "packages", 1),
        ("dns:\n", "dns", 1),
        ("dns: ~\n", "dns", 1),
        ("firewall:\n  routes: null\n", "firewall.routes", 2),
        (
            "users:\n  - name: nick\n    service: false\n    groups: []\n",
            "users.groups",
            4,
        ),
    ] {
        let invalid = expect_invalid(body);
        assert_eq!(invalid.field, field, "{body}");
        assert_eq!(invalid.location.line, line, "{body}");
        assert!(invalid.problem.contains("nothing in it"), "{body}");
    }
    // A list at its own depth is what a key holds, as YAML lets it be.
    alone("packages:\n- vim\n").expect("a list at the key's own depth");
}

/// Verifies: S-CLASS-1.
#[test]
fn an_empty_list_that_says_something_of_its_own_is_kept() {
    // `reachable: []`: no port answers -- not the same as no test.
    on(
        "networks:\n  - name: lan\n    internet: none\n",
        "networks:\n  - network: lan\ntests:\n  - name: nothing-open\n    reachable: []\n    \
         from: lan\n",
    )
    .expect("an empty list that means something");
}
