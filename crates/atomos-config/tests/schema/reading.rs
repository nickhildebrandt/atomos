// SPDX-License-Identifier: Apache-2.0

//! A file read as a whole: the examples that parse, missing, unknown and
//! mistyped fields, and how an error is said.

use atomos_config::error::Error;
use atomos_config::read;
use atomos_config::schema::Target;
use indoc::indoc;

use super::{expect_invalid_body, with_preamble};
use crate::common;

/// A machine of an example project, as `atomos validate` assembles it.
fn example(at: &str) -> atomos_config::schema::Config {
    common::configurations()
        .into_iter()
        .find_map(|(found, config)| (found == at).then_some(config))
        .unwrap_or_else(|| panic!("no example {at}"))
}

#[test]
fn minimal_file_is_valid() {
    let config = read("test.yaml", "name: minimal\n").expect("should parse");
    assert_eq!(config.name.value, "minimal");
    assert!(config.system.is_none());
}

#[test]
fn the_worked_example_parses() {
    // The example in the repository is documentation; if it stops parsing, the
    // documentation is wrong and CI should say so.
    let config = example("office/gateway.atomos.yaml");
    // Its name is its entry's, its clock its site's: both the project's.
    assert_eq!(config.name.value, "gw01");
    let system = config.system.expect("the example declares a system block");
    assert_eq!(system.timezone_or_default(), "Europe/Berlin");
    assert_eq!(system.keyboard_or_default(), "de");
    assert_eq!(system.locale_or_default(), "de_DE.UTF-8");
}

#[test]
fn the_kiosk_example_parses_and_is_the_other_end_of_the_range() {
    // Two examples rather than one, because the interesting rules are the ones
    // that apply to only some machines. This one has no pools and runs no
    // network, so the storage and provider rules never fire for it: an
    // installed machine that keeps nothing, booted from its disk as every
    // machine is (Q-405).
    let config = example("lobby/kiosk.atomos.yaml");
    assert_eq!(config.name.value, "kiosk01");
    assert_eq!(
        config.target.expect("the example declares a target").value,
        Target::Installation
    );
    assert!(config.storage.is_none(), "a kiosk keeps nothing");
    assert!(config.ssh.is_none(), "nothing logs into a kiosk");
    let kiosk = config.kiosk.expect("and it is one").value;
    assert_eq!(kiosk.account(), Some("kiosk"));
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
    for (written, read_as) in [("installation", Target::Installation), ("vm", Target::Vm)] {
        let config = read("t.yaml", &format!("name: gw\ntarget: {written}\n")).expect(written);
        assert_eq!(config.target.expect("written").value, read_as);
        assert_eq!(read_as.word(), written);
    }
    // No machine boots over the network (Q-404): refused at its line, saying
    // why and what to write instead -- nothing means the same, so nothing
    // is translated.
    let refused = read("t.yaml", "name: gw\ntarget: network_boot\n")
        .expect_err("no network boot")
        .to_string();
    for said in [
        "t.yaml:2:",
        "Q-404",
        "decision 0063",
        "`installation`",
        "`vm`",
    ] {
        assert!(refused.contains(said), "{said}: {refused}");
    }
    let unknown = read("t.yaml", "name: gw\ntarget: pxe\n")
        .expect_err("no such target")
        .to_string();
    assert!(
        unknown.contains("pxe") && unknown.contains("installation") && unknown.contains("vm"),
        "{unknown}"
    );
    assert!(!unknown.contains("network_boot"), "{unknown}");
}

#[test]
fn a_missing_required_field_is_a_parse_error() {
    let error = read("test.yaml", "packages: [vim]\n").expect_err("name is required");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn an_unknown_top_level_field_is_rejected() {
    let source = with_preamble("colour: blue\n");
    let error = read("test.yaml", &source).expect_err("unknown fields are rejected");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn an_unknown_field_inside_a_block_is_rejected() {
    let source = with_preamble(indoc! {"
        system:
          hostname: gw01
          timezon: Europe/Berlin
    "});
    let error = read("test.yaml", &source).expect_err("a typo must not be ignored");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_journal::said(&error)
    );
    // The file, the line and the column, once; and none of the lines around
    // it, which is where a secret would be.
    let said = error.to_string();
    assert!(said.starts_with("test.yaml:4:3: "), "{said}");
    assert!(said.contains("unknown field `timezon`"), "{said}");
    assert!(!said.contains(" | "), "no quoted lines: {said}");
}

#[test]
fn a_wrong_type_is_a_parse_error() {
    let error = read(
        "test.yaml",
        "name: x\nstorage:\n  pools:\n    - name: data\n      disks: two\n",
    )
    .expect_err("disks must be a number");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_validation_error_names_the_line_it_came_from() {
    // §6: the location is carried, not reconstructed. The bad value sits on
    // line 4, and that is what the reader must be pointed at.
    let source = indoc! {"
        name: test-build
        system:
          hostname: -nope
    "};
    let Error::Invalid(invalid) = read("gw.yaml", source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.location.line, 3, "wrong line in: {invalid}");
    assert_eq!(invalid.path, "gw.yaml");
}

#[test]
fn a_validation_error_says_what_to_do() {
    let invalid = expect_invalid_body("system:\n  locale: de_DE\n");
    let rendered = invalid.to_string();
    for part in ["expected:", "found:", "language_TERRITORY"] {
        assert!(rendered.contains(part), "{part} missing from:\n{rendered}");
    }
}

#[test]
fn a_parse_error_names_the_file() {
    let error = read("somewhere/gw.yaml", "").expect_err("rejected");
    assert!(
        error.to_string().contains("somewhere/gw.yaml"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_parse_error_states_the_position_once() {
    // The library states the position in its own message and so do we, with the
    // file name it does not have. Printing both reads badly enough to be a bug.
    let source = "name: gw\nsystem:\n  keybord: de\n";
    let error = read("gw.yaml", source).expect_err("rejected");
    let rendered = error.to_string();
    let first = rendered.lines().next().unwrap_or_default();
    assert!(first.starts_with("gw.yaml:3:3:"), "{first}");
    assert!(
        !first.contains("line 3 column 3"),
        "the position is restated: {first}"
    );

    // And the same for the variables block, which is read on its own first.
    let source = "name: gw\nvariables:\n  a:\n    value: [one, two\n";
    let error = atomos_config::schema::variables::block_of("gw.yaml", source)
        .expect_err("an unclosed list");
    let rendered = error.to_string();
    let first = rendered.lines().next().unwrap_or_default();
    assert!(first.starts_with("gw.yaml:4:12:"), "{first}");
    assert!(
        !first.contains("line 4"),
        "the position is restated: {first}"
    );
}

#[test]
fn a_key_written_twice_is_said_without_the_library_s_advice_to_itself() {
    // The parser suggests an option to the program that called it. The person
    // reading the error has no options to set: a key is written once.
    use atomos_config::schema::variables::block_of;

    let twice = read("gw.yaml", "name: gw\nname: gx\n")
        .expect_err("a key twice")
        .to_string();
    let in_the_block = block_of(
        "gw.yaml",
        "name: gw\nvariables:\n  a:\n    value: one\n  a:\n    value: two\n",
    )
    .expect_err("a variable twice")
    .to_string();
    for said in [twice, in_the_block] {
        assert!(said.contains("duplicate mapping key"), "{said}");
        assert!(!said.contains("Options"), "{said}");
    }
}

#[test]
fn yaml_s_grammar_is_said_in_the_terms_the_file_is_written_in() {
    // "expected mapping start" is accurate, and names nothing anybody typed;
    // "use Option<String>" and "use from_multiple" are advice to the program
    // that called the parser, which the person reading has no way to take.
    for (source, said) in [
        ("- - name: gw\n", "expected `key: value` lines here"),
        (
            "name: gw\nsystem: [de]\n",
            "expected `key: value` lines here",
        ),
        ("name: gw\npackages: vim\n", "expected a list here"),
        ("name: [gw\n", "expected a single value here"),
        (
            "name: gw\nstorage:\n  pools:\n    - name: data\n      disks: two\n",
            "a whole number from 0 to 4294967295",
        ),
        (
            "name: gw\nnetworks:\n  - name: lan\n    vlan: 70000\n",
            "a whole number from 0 to 65535",
        ),
        (
            "name: gw\nstorage:\n  pools:\n    - name: data\n      mirrored: maybe\n",
            "expected true or false here",
        ),
        ("name:\n", "expected a value here, and found none"),
        ("name: gw\n---\n", "multiple found"),
    ] {
        let message = read("gw.yaml", source).expect_err("refused").to_string();
        assert!(message.contains(said), "for {source:?}: {message}");
        for theirs in ["start", "scalar", "Option<", "from_multiple", "u16", "u32"] {
            assert!(!message.contains(theirs), "for {source:?}: {message}");
        }
    }
}

#[test]
fn a_list_that_says_one_thing_twice_is_refused_at_the_second() {
    // Harmless as a rule -- the second adds nothing -- and almost always the
    // visible half of two lists merged where the other said something else.
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse a";
    let network = "networks:\n  - name: private\n    role: provider\n    vlan: 10\n    \
                   address: 192.168.10.1/24\n";
    for (body, field, line) in [
        ("packages: [vim, curl, vim]\n".to_owned(), "packages", 2),
        (
            "users:\n  - name: nick\n    groups: [sudo, adm, sudo]\n".to_owned(),
            "users.groups",
            4,
        ),
        (
            format!(
                "users:\n  - name: nick\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys:\n        - {key}\n        - {key}\n"
            ),
            "ssh.users.keys",
            10,
        ),
        (
            format!(
                "{network}ssh:\n  reachable_from: [private, private]\n  users:\n    \
                 - user: nick\n      keys: [generate]\n"
            ),
            "ssh.reachable_from",
            8,
        ),
    ] {
        let invalid = expect_invalid_body(&body);
        assert_eq!(invalid.field, field, "for {body:?}");
        assert_eq!(invalid.location.line, line, "the second, for {field}");
        assert!(invalid.problem.contains("twice"), "{}", invalid.problem);
    }
}

#[test]
fn a_field_written_with_nothing_in_it_is_refused_by_its_path() {
    // The absent field with more letters: a reader cannot tell whether
    // something was meant to be there.
    for (body, field, line) in [
        ("packages: []\n", "packages", 2),
        ("dns:\n", "dns", 2),
        ("dns: ~\n", "dns", 2),
        ("system: {}\n", "system", 2),
        ("firewall:\n  routes: null\n", "firewall.routes", 3),
        (
            "users:\n  - name: nick\n    groups: []\n",
            "users.groups",
            4,
        ),
    ] {
        let invalid = expect_invalid_body(body);
        assert_eq!(invalid.field, field, "{body}");
        assert_eq!(invalid.location.line, line, "{body}");
        assert!(invalid.problem.contains("nothing in it"), "{body}");
    }
    // A list at its own depth is what a key holds, as YAML lets it be.
    read("t.yaml", "name: t\npackages:\n- vim\n").expect("a list at the key's own depth");
}

#[test]
fn an_empty_list_that_says_something_of_its_own_is_kept() {
    // `exposed: []`: no port answers -- not the same as no test.
    read(
        "t.yaml",
        "name: t\nnetworks:\n  - name: lan\n    role: consumer\n    address: dhcp\ntests:\n  - \
         name: nothing-open\n    exposed: []\n    from: lan\n",
    )
    .expect("an empty list that means something");
}
