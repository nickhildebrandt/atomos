// SPDX-License-Identifier: Apache-2.0

//! Parsing and validation, including every way a file can be wrong.
//!
//! §7 makes bad input mandatory rather than optional: missing fields, wrong
//! types, contradictory settings and boundary values. A validator is only as
//! good as the cases it rejects.

use atomos_config::{ConfigError, parse};
use indoc::indoc;

/// Every test file needs these two lines, and repeating them obscures the case
/// under test.
fn with_preamble(body: &str) -> String {
    format!("schema: 2\nname: test_build\n{body}")
}

fn expect_invalid(body: &str) -> atomos_config::error::Invalid {
    let source = with_preamble(body);
    match parse("test.yaml", &source) {
        Err(ConfigError::Invalid(invalid)) => *invalid,
        Err(other) => panic!("expected a validation error, got: {other}"),
        Ok(_) => panic!("expected {body:?} to be rejected, but it parsed"),
    }
}

#[test]
fn minimal_file_is_valid() {
    let config = parse("test.yaml", "schema: 2\nname: minimal\n").expect("should parse");
    assert_eq!(config.name.value, "minimal");
    assert!(config.system.is_none());
}

#[test]
fn the_worked_example_parses() {
    // The example in the repository is documentation; if it stops parsing, the
    // documentation is wrong and CI should say so.
    let source = include_str!("../../../examples/office-gateway.atomos.yaml");
    let config = parse("examples/office-gateway.atomos.yaml", source).expect("example must parse");
    assert_eq!(config.name.value, "office_gateway");
    let system = config.system.expect("the example declares a system block");
    assert_eq!(system.hostname.as_ref().expect("hostname").value, "gw01");
    assert_eq!(system.timezone_or_default(), "Europe/Berlin");
    assert_eq!(system.keyboard_or_default(), "de");
    assert_eq!(system.locale_or_default(), "de_DE.UTF-8");
}

// --- schema version ----------------------------------------------------

#[test]
fn schema_version_one_is_rejected_with_a_useful_message() {
    let source = "schema: 1\nname: old\n";
    let ConfigError::Invalid(invalid) = parse("test.yaml", source).expect_err("v1 is not accepted")
    else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.field, "schema");
    assert_eq!(invalid.found, "1");
    assert!(
        invalid.remedy.contains("clean break"),
        "a v1 file should be told plainly that there is no conversion: {}",
        invalid.remedy
    );
}

#[test]
fn a_future_schema_version_says_to_upgrade() {
    let source = "schema: 99\nname: future\n";
    let ConfigError::Invalid(invalid) = parse("test.yaml", source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert!(invalid.remedy.contains("upgrade"), "{}", invalid.remedy);
}

// --- missing and unknown fields ---------------------------------------

#[test]
fn a_missing_required_field_is_a_parse_error() {
    let err = parse("test.yaml", "schema: 2\n").expect_err("name is required");
    assert!(matches!(err, ConfigError::Parse { .. }), "{err}");
}

#[test]
fn an_unknown_top_level_field_is_rejected() {
    let source = with_preamble("colour: blue\n");
    let err = parse("test.yaml", &source).expect_err("unknown fields are rejected");
    assert!(matches!(err, ConfigError::Parse { .. }), "{err}");
}

#[test]
fn an_unknown_field_inside_a_block_is_rejected() {
    let source = with_preamble(indoc! {"
        system:
          hostname: gw01
          timezon: Europe/Berlin
    "});
    let err = parse("test.yaml", &source).expect_err("a typo must not be ignored");
    assert!(matches!(err, ConfigError::Parse { .. }), "{err}");
}

#[test]
fn a_wrong_type_is_a_parse_error() {
    let err = parse("test.yaml", "schema: two\nname: x\n").expect_err("schema must be a number");
    assert!(matches!(err, ConfigError::Parse { .. }), "{err}");
}

// --- the build name ----------------------------------------------------

#[test]
fn build_names_that_cannot_work_are_rejected() {
    for (name, why) in [
        ("", "empty"),
        ("Office Gateway", "spaces and uppercase"),
        ("office-gateway", "hyphen"),
        ("\u{c4}", "non-ascii"), // written escaped: the source stays ASCII (§1)
        ("a.b", "dot"),
    ] {
        let source = format!("schema: 2\nname: {name:?}\n");
        let err = parse("test.yaml", &source);
        assert!(err.is_err(), "{name:?} should be rejected ({why})");
    }
}

#[test]
fn a_build_name_at_the_length_limit_is_accepted_and_one_over_is_not() {
    let at_limit = "a".repeat(64);
    parse("t.yaml", &format!("schema: 2\nname: {at_limit}\n")).expect("64 is allowed");
    let over = "a".repeat(65);
    parse("t.yaml", &format!("schema: 2\nname: {over}\n")).expect_err("65 is not");
}

// --- hostname ----------------------------------------------------------

#[test]
fn hostnames_that_violate_rfc_1123_are_rejected() {
    for bad in ["-gw", "gw-", "gw_01", "gw..01", "", &"a".repeat(64)] {
        let invalid = expect_invalid(&format!("system:\n  hostname: {bad:?}\n"));
        assert_eq!(invalid.field, "system.hostname", "for {bad:?}");
    }
}

#[test]
fn a_dotted_hostname_is_accepted() {
    let source = with_preamble("system:\n  hostname: gw01.office.example.com\n");
    parse("test.yaml", &source).expect("a fully qualified name is a hostname too");
}

// --- timezone ----------------------------------------------------------

#[test]
fn timezone_paths_and_traversal_are_rejected() {
    for bad in ["/etc/localtime", "../../etc/passwd", "Europe/Berlin/..", ""] {
        let invalid = expect_invalid(&format!("system:\n  timezone: {bad:?}\n"));
        assert_eq!(invalid.field, "system.timezone", "for {bad:?}");
    }
}

// --- keyboard ----------------------------------------------------------

#[test]
fn keyboard_layouts_must_be_layout_codes() {
    for bad in ["DE", "de,", "", "de nodeadkeys"] {
        let invalid = expect_invalid(&format!("system:\n  keyboard: {bad:?}\n"));
        assert_eq!(invalid.field, "system.keyboard", "for {bad:?}");
    }
}

#[test]
fn a_comma_separated_layout_list_is_accepted() {
    let source = with_preamble("system:\n  keyboard: de,us\n");
    parse("test.yaml", &source).expect("more than one layout is legitimate");
}

// --- locale ------------------------------------------------------------

#[test]
fn a_locale_without_a_codeset_is_rejected() {
    let invalid = expect_invalid("system:\n  locale: de_DE\n");
    assert_eq!(invalid.field, "system.locale");
    assert!(invalid.problem.contains("codeset"), "{}", invalid.problem);
}

#[test]
fn a_non_utf8_locale_is_rejected() {
    let invalid = expect_invalid("system:\n  locale: de_DE.ISO-8859-1\n");
    assert!(invalid.problem.contains("UTF-8"), "{}", invalid.problem);
}

#[test]
fn utf8_is_accepted_in_either_case() {
    for good in ["de_DE.UTF-8", "de_DE.utf-8", "C.UTF-8"] {
        let source = with_preamble(&format!("system:\n  locale: {good}\n"));
        parse("test.yaml", &source).unwrap_or_else(|e| panic!("{good} should parse: {e}"));
    }
}

// --- error quality -----------------------------------------------------

#[test]
fn a_validation_error_names_the_line_it_came_from() {
    // §6: the location is carried, not reconstructed. The bad value sits on
    // line 4, and that is what the reader must be pointed at.
    let source = indoc! {"
        schema: 2
        name: test_build
        system:
          hostname: -nope
    "};
    let ConfigError::Invalid(invalid) = parse("gw.yaml", source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert_eq!(invalid.location.line, 4, "wrong line in: {invalid}");
    assert_eq!(invalid.path, "gw.yaml");
}

#[test]
fn a_validation_error_says_what_to_do() {
    let invalid = expect_invalid("system:\n  locale: de_DE\n");
    let rendered = invalid.to_string();
    for part in ["expected:", "found:", "language_TERRITORY"] {
        assert!(rendered.contains(part), "{part} missing from:\n{rendered}");
    }
}

#[test]
fn a_parse_error_names_the_file() {
    let err = parse("somewhere/gw.yaml", "schema: 2\n").expect_err("rejected");
    assert!(err.to_string().contains("somewhere/gw.yaml"), "{err}");
}

#[test]
fn a_locale_whose_language_part_is_not_a_language_is_rejected() {
    // The codeset is right but the left half is not a language and territory:
    // an empty one, and one written with a hyphen as in a BCP 47 tag.
    for bad in [".UTF-8", "de-DE.UTF-8", "de DE.UTF-8"] {
        let invalid = expect_invalid(&format!("system:\n  locale: {bad:?}\n"));
        assert_eq!(invalid.field, "system.locale", "for {bad:?}");
        assert!(
            invalid.remedy.contains("language_TERRITORY"),
            "for {bad:?}: {}",
            invalid.remedy
        );
    }
}

// --- packages ----------------------------------------------------------

#[test]
fn package_names_that_debian_would_reject_are_rejected() {
    for bad in ["V", "Vim", "vim_extra", "vim/1.2", "-vim", "", "vim>=2"] {
        let invalid = expect_invalid(&format!("packages:\n  - {bad:?}\n"));
        assert_eq!(invalid.field, "packages", "for {bad:?}");
    }
}

#[test]
fn real_package_names_are_accepted() {
    for good in [
        "vim",
        "g++",
        "lib32z1",
        "python3.13",
        "ca-certificates",
        "7zip",
    ] {
        let source = with_preamble(&format!("packages:\n  - {good:?}\n"));
        parse("test.yaml", &source).unwrap_or_else(|e| panic!("{good} should parse: {e}"));
    }
}

#[test]
fn a_bad_package_name_names_the_line_it_is_on() {
    let source = indoc! {"
        schema: 2
        name: test_build
        packages:
          - vim
          - Nope
    "};
    let ConfigError::Invalid(invalid) = parse("t.yaml", source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert_eq!(
        invalid.location.line, 5,
        "the second entry is the bad one: {invalid}"
    );
}

// --- users -------------------------------------------------------------

const EXAMPLE_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUseAnywhereReal nick@workstation";

#[test]
fn a_user_with_a_key_and_a_group_is_accepted() {
    // A key needs something to serve it, or the file is incoherent -- see the
    // coherence tests. This one is a level-one fixture, so it is made whole.
    let source = with_preamble(&format!(
        "users:\n  - name: nick\n    groups: [sudo]\n    ssh_keys:\n      - {EXAMPLE_KEY}\n\
         networks:\n  - name: private\n    role: provider\n    address: 192.168.10.1/24\n\
         ssh:\n  reachable_from: [private]\n  users:\n    - name: nick\n      keys: declared\n"
    ));
    let config = parse("test.yaml", &source).expect("should parse");
    let user = &config.users[0];
    assert_eq!(user.name.value, "nick");
    assert_eq!(user.shell_or_default(), "/bin/bash");
}

#[test]
fn login_names_that_tools_disagree_about_are_rejected() {
    for bad in ["Nick", "1nick", "nick.h", "nick@host", "", &"n".repeat(33)] {
        let invalid = expect_invalid(&format!("users:\n  - name: {bad:?}\n"));
        assert_eq!(invalid.field, "users.name", "for {bad:?}");
    }
}

#[test]
fn the_same_account_declared_twice_is_rejected() {
    let invalid = expect_invalid("users:\n  - name: nick\n  - name: nick\n");
    assert_eq!(invalid.field, "users.name");
    assert!(invalid.problem.contains("twice"), "{}", invalid.problem);
}

#[test]
fn a_private_key_is_called_out_as_such() {
    // Pasting a private key here is a mistake with consequences, and the
    // message has to say so rather than report a malformed public key.
    let source = with_preamble(indoc! {"
        users:
          - name: nick
            ssh_keys:
              - |
                -----BEGIN OPENSSH PRIVATE KEY-----
                b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB
                -----END OPENSSH PRIVATE KEY-----
    "});
    let ConfigError::Invalid(invalid) = parse("t.yaml", &source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert!(
        invalid.problem.contains("private key"),
        "{}",
        invalid.problem
    );
    assert!(
        invalid.remedy.contains("compromised"),
        "the remedy must say the key is burned: {}",
        invalid.remedy
    );
}

#[test]
fn keys_that_are_not_keys_are_rejected() {
    for bad in [
        "ssh-ed25519",
        "not-a-type AAAAB3Nza",
        "ssh-ed25519 short",
        "ssh-ed25519 !!!!!!!!!!!!!!!!!!",
    ] {
        let invalid = expect_invalid(&format!(
            "users:\n  - name: nick\n    ssh_keys:\n      - {bad:?}\n"
        ));
        assert_eq!(invalid.field, "users.ssh_keys", "for {bad:?}");
    }
}

#[test]
fn a_relative_shell_is_rejected() {
    let invalid = expect_invalid("users:\n  - name: nick\n    shell: bash\n");
    assert_eq!(invalid.field, "users.shell");
}

#[test]
fn nologin_is_a_perfectly_good_shell() {
    let source = with_preamble("users:\n  - name: svc\n    shell: /usr/sbin/nologin\n");
    parse("test.yaml", &source).expect("a service account is still an account");
}

#[test]
fn a_bad_group_name_is_rejected_and_names_the_group_field() {
    for bad in ["Sudo", "2wheel", "sudo group", "sudo:x"] {
        let invalid = expect_invalid(&format!("users:\n  - name: nick\n    groups: [{bad:?}]\n"));
        assert_eq!(invalid.field, "users.groups", "for {bad:?}");
        assert!(invalid.remedy.contains("numeric id"), "{}", invalid.remedy);
    }
}

#[test]
fn a_long_bad_key_is_truncated_in_the_error() {
    // The `found` field goes into a message a person reads; a 400-character
    // key body would bury everything around it.
    let long = format!("ssh-bogus {}", "A".repeat(400));
    let invalid = expect_invalid(&format!(
        "users:\n  - name: nick\n    ssh_keys:\n      - {long:?}\n"
    ));
    assert!(
        invalid.found.contains("..."),
        "not truncated: {}",
        invalid.found
    );
    assert!(
        invalid.found.len() < 80,
        "still too long: {}",
        invalid.found.len()
    );
}

#[test]
fn a_parse_error_states_the_position_once() {
    // The library states the position in its own message and so do we, with the
    // file name it does not have. Printing both reads badly enough to be a bug.
    let source = "schema: 2\nname: gw\nsystem:\n  keybord: de\n";
    let err = parse("gw.yaml", source).expect_err("rejected");
    let rendered = err.to_string();
    let first = rendered.lines().next().unwrap_or_default();
    assert!(first.starts_with("gw.yaml:4:3:"), "{first}");
    assert!(
        !first.contains("line 4 column 3"),
        "the position is restated: {first}"
    );
}

// --- networks ----------------------------------------------------------

#[test]
fn network_names_that_cannot_be_interface_aliases_are_rejected() {
    // The name becomes an interface alias and a firewall chain name, and both
    // have opinions about length and character set.
    for bad in ["Private", "2lan", "lan-guest", "", &"n".repeat(16), "lan.1"] {
        let invalid = expect_invalid(&format!(
            "networks:\n  - name: {bad:?}\n    role: participant\n    address: dhcp\n"
        ));
        assert_eq!(invalid.field, "networks.name", "for {bad:?}");
    }
}

#[test]
fn addresses_that_are_not_addresses_are_rejected() {
    for bad in [
        "192.168.10.1",      // no prefix length
        "192.168.10.1/33",   // prefix out of range
        "192.168.10.1.5/24", // five octets
        "192.168.10/24",     // three octets
        "192.168.010.1/24",  // leading zero: octal to some parsers, not to others
        "192.168.10.256/24", // octet out of range
        "static",
        "",
    ] {
        let invalid = expect_invalid(&format!(
            "networks:\n  - name: lan\n    role: participant\n    address: {bad:?}\n"
        ));
        assert_eq!(invalid.field, "networks.address", "for {bad:?}");
    }
}

#[test]
fn the_three_ways_of_having_an_address_are_accepted() {
    for good in ["dhcp", "pppoe", "10.0.0.2/8"] {
        let source = with_preamble(&format!(
            "networks:\n  - name: lan\n    role: participant\n    address: {good}\n"
        ));
        parse("test.yaml", &source).unwrap_or_else(|e| panic!("{good} should parse: {e}"));
    }
}

#[test]
fn an_unknown_role_lists_the_roles_that_exist() {
    let source = with_preamble("networks:\n  - name: lan\n    role: gateway\n    address: dhcp\n");
    let err = parse("test.yaml", &source).expect_err("rejected");
    let rendered = err.to_string();
    assert!(rendered.contains("participant"), "{rendered}");
    assert!(rendered.contains("provider"), "{rendered}");
}

// --- ssh ---------------------------------------------------------------

#[test]
fn granting_the_same_account_access_twice_is_rejected() {
    let invalid = expect_invalid(indoc! {"
        users:
          - name: nick
        networks:
          - name: private
            role: provider
            address: 192.168.10.1/24
        ssh:
          reachable_from: [private]
          users:
            - name: nick
              keys: generate
            - name: nick
              keys: declared
    "});
    assert_eq!(invalid.field, "ssh.users.name");
    assert!(
        invalid.remedy.contains("silently ignored"),
        "{}",
        invalid.remedy
    );
}

// --- storage -----------------------------------------------------------

#[test]
fn a_pool_needs_at_least_one_disk_and_not_absurdly_many() {
    for (disks, why) in [(0, "none"), (65, "more than a machine has")] {
        let invalid = expect_invalid(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: {disks}\n      subvolumes:\n        - name: srv\n          mount: /srv\n"
        ));
        assert_eq!(invalid.field, "storage.pools.disks", "for {disks} ({why})");
    }
}

#[test]
fn mount_points_that_need_normalising_are_rejected() {
    // A path the reader and the system can disagree about is worse than one
    // that is simply wrong.
    for bad in [
        "srv",
        "/srv/",
        "/srv//data",
        "/srv/../etc",
        "/srv/./data",
        "",
    ] {
        let invalid = expect_invalid(&format!(
            "storage:\n  pools:\n    - name: data\n      disks: 2\n      subvolumes:\n        - name: srv\n          mount: {bad:?}\n"
        ));
        assert_eq!(
            invalid.field, "storage.pools.subvolumes.mount",
            "for {bad:?}"
        );
    }
}

#[test]
fn pool_and_subvolume_names_must_be_identifiers() {
    let invalid = expect_invalid(
        "storage:\n  pools:\n    - name: Data\n      disks: 2\n      subvolumes:\n        - name: srv\n          mount: /srv\n",
    );
    assert_eq!(invalid.field, "storage.pools.name");

    let invalid = expect_invalid(
        "storage:\n  pools:\n    - name: data\n      disks: 2\n      subvolumes:\n        - name: Srv\n          mount: /srv\n",
    );
    assert_eq!(invalid.field, "storage.pools.subvolumes.name");
}

// --- files -------------------------------------------------------------

#[test]
fn an_unquoted_mode_keeps_its_leading_zero() {
    // Worth pinning down, because the usual YAML hazard does not apply here:
    // serde-saphyr hands the scalar over as written, so `mode: 0644` arrives
    // as "0644" rather than as the number 644 or the octal 420. If that ever
    // changes, every mode in every configuration changes meaning silently.
    let source = with_preamble("files:\n  - from: ./motd\n    to: /etc/motd\n    mode: 0644\n");
    let config = parse("test.yaml", &source).expect("should parse");
    assert_eq!(config.files[0].declared_mode(), Some(0o644));
}

#[test]
fn a_source_that_climbs_out_of_the_configuration_directory_is_rejected() {
    let invalid = expect_invalid("files:\n  - from: ../../etc/shadow\n    to: /etc/motd\n");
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
fn a_numeric_owner_is_passed_through() {
    // There is nothing in the configuration to check an id against, and
    // inventing a check would mean inventing an answer.
    let source = with_preamble("files:\n  - from: ./m\n    to: /etc/motd\n    owner: \"0\"\n");
    let config = parse("test.yaml", &source).expect("should parse");
    assert_eq!(config.files[0].owner_or_default(), "0");
}

#[test]
fn an_owner_that_is_neither_a_name_nor_an_id_is_rejected() {
    let invalid =
        expect_invalid("files:\n  - from: ./m\n    to: /etc/motd\n    owner: \"Root User\"\n");
    assert_eq!(invalid.field, "files.owner");
}

#[test]
fn an_empty_source_path_is_rejected_as_such() {
    // Distinguished from a `..` escape, because they are different mistakes
    // and the message says which one was made.
    let invalid = expect_invalid("files:\n  - from: \"\"\n    to: /etc/motd\n");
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
        let invalid = expect_invalid(&format!(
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
        let invalid = expect_invalid(&format!(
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
        let config =
            parse("test.yaml", &source).unwrap_or_else(|e| panic!("{symbolic} should parse: {e}"));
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
    let config = parse("test.yaml", &source).expect("should parse");
    assert_eq!(
        config.files[0].declared_mode(),
        None,
        "there is no default mode; the source's is kept"
    );
}
