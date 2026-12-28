// SPDX-License-Identifier: Apache-2.0

//! A secret: a vault reference, and a passphrase written out refused.

use atomos_config::error::Error;
use atomos_config::project;
use indoc::indoc;

use crate::common::projects::{FILE, alone, on};
use crate::common::refusals::expect_secret_refused;

/// A project whose wireless network, `office`, somebody else runs, its
/// passphrase written as `passphrase`.
fn wireless_office(passphrase: &str) -> String {
    format!(
        "networks:\n  - name: office\n    internet: none\n    wifi:\n      ssid: OfficeNet\n      \
         passphrase: {passphrase}\nsites:\n  - name: office\n    timezone: Europe/Vienna\n"
    )
}

/// The machine's file that joins it, with the radio it joins it on.
const JOINS: &str = "networks:\n  - network: office\nhardware: [wifi]\n";

/// A secret written out: its field, the project's blocks, the machine's
/// file, and the file, line and column it is refused at.
type Case = (&'static str, String, String, (&'static str, u64, u64));

/// Verifies: REQ-VAULT-17. Technique: partition. Oracle: specification.
#[test]
fn every_secret_written_out_is_refused_as_it_is_read_before_any_other_mistake() {
    // Partition by field, one of each the file holds as a reference; the
    // oracle is the rulebook's "Secrets": a secret written out is refused by
    // the type, as the file is read, so before any check of the machine's
    // file -- the keyboard written wrongly beside each -- at the value's line
    // and column, and never repeated. Behind another error it would stay in
    // the file, and in whatever the file is committed to, while the other one
    // is fixed.
    const SECRET: &str = "hunter2secret";
    let wrong = "keyboard: DE\n";
    let uplink = "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: \
                  exposed\n";
    let cases: [Case; 6] = [
        (
            "networks.wifi.passphrase",
            wireless_office(SECRET),
            format!("{JOINS}{wrong}"),
            (project::FILE, 6, 19),
        ),
        (
            "networks.pppoe.password",
            "networks:\n  - name: wan\n    internet: none\n".to_owned(),
            format!(
                "networks:\n  - network: wan\n    pppoe:\n      username: isp\n      \
                 password: {SECRET}\n{wrong}"
            ),
            (FILE, 5, 17),
        ),
        (
            "dyndns.password",
            uplink.to_owned(),
            format!(
                "networks:\n  - network: uplink\ndyndns:\n  dyndns2: \
                 https://dyndns.example.net/nic/update\n  username: office\n  password: \
                 {SECRET}\n{wrong}"
            ),
            (FILE, 6, 13),
        ),
        (
            "dyndns.key",
            uplink.to_owned(),
            format!(
                "networks:\n  - network: uplink\ndyndns:\n  rfc2136: ns1.example.net\n  \
                 key_name: office-update.example.net\n  key: {SECRET}\n{wrong}"
            ),
            (FILE, 6, 8),
        ),
        (
            "threats.key",
            format!("threats:\n  - feed: urlhaus\n    key: {SECRET}\n"),
            format!("dns:\n  upstream: [9.9.9.9]\n{wrong}"),
            (project::FILE, 3, 10),
        ),
        (
            "location.key",
            format!("location:\n  lookup: google\n  key: {SECRET}\n"),
            wrong.to_owned(),
            (project::FILE, 3, 8),
        ),
    ];
    for (field, blocks, machine, (file, line, column)) in cases {
        let (path, at) = expect_secret_refused(on(&blocks, &machine), SECRET);
        assert_eq!(
            (path.as_str(), at.line, at.column),
            (file, line, column),
            "{field}"
        );
        // Written as a reference, the same files read, and a check refuses
        // them -- the keyboard, or what a check says before it: a mistake
        // the secret was said before.
        let referred = on(
            &blocks.replace(SECRET, "vault:entry"),
            &machine.replace(SECRET, "vault:entry"),
        )
        .expect_err("the keyboard");
        assert!(
            matches!(
                referred,
                Error::Invalid(_) | Error::Contradiction(_) | Error::Unwritten(_)
            ),
            "{field}: {}",
            atomos_error::said(&referred)
        );
    }
}

#[test]
fn a_reference_is_read_and_printed_as_the_reference_it_is() {
    let config = on(
        &wireless_office("vault:office-wifi"),
        &format!("{JOINS}vault:\n  unlock: passphrase\n"),
    )
    .expect("a reference is fine");
    let passphrase = &config.networks[0]
        .wifi
        .as_ref()
        .expect("wifi")
        .passphrase
        .value;
    assert_eq!(format!("{passphrase:?}"), "VaultRef(\"vault:office-wifi\")");
}

#[test]
fn a_mistake_beside_a_passphrase_does_not_show_the_passphrase() {
    // A parse error used to quote the lines around it, and a secret written
    // where a reference belongs could be one of them in any of the shapes
    // YAML allows: under a misspelled key, in a flow mapping, as a block
    // scalar, with its key in quotes.
    for wifi in [
        "    wifi:\n      ssid: OfficeNet\n      passphrse: hunter2secret\n",
        "    wifi: {ssid: OfficeNet, passphrase: hunter2secret, bogus: 1}\n",
        "    wifi:\n      ssid: OfficeNet\n      passphrase: |\n        hunter2secret\n      sid: x\n",
        "    wifi:\n      ssid: OfficeNet\n      \"passphrase\": hunter2secret\n      sid: x\n",
    ] {
        let project = format!("networks:\n  - name: office\n    internet: none\n{wifi}");
        let error = on(&project, JOINS).expect_err("a mistake beside the secret");
        let rendered = error.to_string();
        // Refused as the file is read: one refusal, or every one the
        // reading said (D-20261225-0413-6) -- the secret where its
        // reference belongs among them.
        assert!(
            match &error {
                Error::Parse { .. } | Error::Invalid(_) => true,
                Error::Refusals(every) => every
                    .iter()
                    .all(|refused| matches!(refused, Error::Parse { .. } | Error::Invalid(_))),
                _ => false,
            },
            "{rendered}"
        );
        assert!(
            !rendered.contains("hunter2secret"),
            "the secret was shown: {rendered}"
        );
        assert!(
            rendered.starts_with("atomos.project.yaml:"),
            "and where to look: {rendered}"
        );
    }
}

#[test]
fn a_vault_reference_names_what_the_vault_can_keep() {
    // The vault's own rule for a name, hyphen included, so that what
    // `atomos vault set` keeps can be named here.
    // Refused as read, at the value -- a quoted one's quote -- and never
    // repeated.
    let refused = |bad: &str| {
        let Err(Error::Invalid(refused)) = on(&wireless_office(&format!("{bad:?}")), JOINS) else {
            panic!("{bad:?} should be refused as it is read");
        };
        assert_eq!(
            (
                refused.path.as_str(),
                (refused.location.line, refused.location.column)
            ),
            (project::FILE, (6, 19)),
            "{bad}"
        );
        assert_eq!(refused.problem, "not a usable entry name", "{bad}");
        Error::Invalid(refused).to_string()
    };
    refused("vault:");
    for entry in ["Wifi", "wifi psk", &"a".repeat(64)] {
        let message = refused(&format!("vault:{entry}"));
        assert!(!message.contains(entry), "{message}");
    }
    for good in ["vault:wifi-psk", "vault:wifi-psk2"] {
        on(
            &wireless_office(&format!("{good:?}")),
            &format!("{JOINS}vault:\n  unlock: passphrase\n"),
        )
        .unwrap_or_else(|error| panic!("{good}: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_vault_reference_keeps_its_entry_name() {
    let config = on(
        &wireless_office("vault:office-wifi"),
        indoc! {"
            networks:
              - network: office
            hardware: [wifi]
            vault:
              unlock: passphrase
        "},
    )
    .expect("should parse");
    let wifi = config.networks[0].wifi.as_ref().expect("wifi");
    assert_eq!(wifi.passphrase.value.entry(), "office-wifi");
    assert_eq!(wifi.passphrase.value.to_string(), "vault:office-wifi");
}

#[test]
fn every_secret_a_configuration_names_is_collected_in_one_place() {
    // A field added without being collected is a secret nothing checks, which
    // is the same failure as a field added without an expectation.
    let config = on(
        "networks:\n  - name: wan\n    internet: none\n  - name: office\n    internet: none\n    \
         wifi:\n      ssid: Office 5GHz\n      passphrase: vault:office-wifi\nsites:\n  - name: office\n    \
         timezone: Europe/Vienna\n",
        "networks:\n  - network: wan\n    pppoe:\n      username: ISP-user\n      \
         password: vault:pppoe-isp\n  - network: office\nhardware: [wifi]\nvault:\n  \
         unlock: passphrase\n",
    )
    .expect("it parses");

    let references = config.references();
    let named: Vec<(&str, &str)> = references
        .iter()
        .map(|reference| (reference.field.path(), &*reference.entry))
        .collect();
    assert_eq!(
        named,
        [
            ("networks.pppoe.password", "pppoe-isp"),
            ("networks.wifi.passphrase", "office-wifi"),
        ]
    );
    assert!(
        config
            .references()
            .iter()
            .all(|reference| reference.at.line > 0 && reference.at.column > 0),
        "and each one can be pointed at"
    );
}

#[test]
fn a_configuration_that_names_no_secret_names_none() {
    let config = alone("").expect("it parses");
    assert_eq!(
        config.references(),
        Vec::<atomos_config::schema::Reference<'_>>::new()
    );
}

#[test]
fn a_field_of_a_new_type_refuses_a_secret_with_no_call_of_its_own() {
    // A fixture type that holds a reference and calls nothing: the reader
    // places the refusal at the value, by line and column, and says neither
    // the value nor its length. A type of its own here, outside the schema,
    // so that no file a user writes reaches it.
    #[derive(Debug, serde::Deserialize)]
    struct Holder {
        #[expect(dead_code, reason = "read to be refused")]
        secret: atomos_yaml::Spanned<atomos_config::schema::VaultRef>,
    }
    let secret = "hunter2secret";
    let refused =
        atomos_yaml::read::<Holder>(&format!("\nsecret: {secret}\n")).expect_err("refused");
    assert_eq!(
        (refused.location().line(), refused.location().column()),
        (2, 9)
    );
    let said = refused.to_string();
    assert!(!said.contains("hunter2"), "{said}");
    assert!(!said.contains(&secret.len().to_string()), "{said}");
    assert!(
        said.starts_with("line 2, column 9: a value where a vault reference belongs"),
        "{said}"
    );
}

#[test]
fn a_secret_s_place_is_the_project_s_by_the_one_answer_claims_and_findings_take() {
    // Partition of the matches against one value the project's file wrote,
    // `threats` at 4:3: the field itself, a field within it a dot apart
    // (a secret recorded under its block), a field it is within, a field
    // that only begins with its name, and another place.
    use atomos_config::error::Location;
    use atomos_config::project::FromTheProject;
    use atomos_config::schema::secret_floor::SecretField;

    let mut config = alone("").expect("it parses");
    let at = Location { line: 4, column: 3 };
    config.from_the_project.push(FromTheProject {
        at,
        field: "threats",
        written: "threats",
    });
    let written = |field: &str, at| config.written_in_the_project(field, at);
    assert_eq!(written("threats", at).as_deref(), Some("threats"));
    assert_eq!(written("threats.key", at).as_deref(), Some("threats.key"));
    assert_eq!(
        written("threatsx", at),
        None,
        "a name that only begins alike"
    );
    assert_eq!(written("threats", Location { line: 4, column: 4 }), None);
    // A secret is said by the same answer: the project's file, its field.
    let place = config.place_of(SecretField::ThreatsKey, at);
    assert!(place.in_project(), "{place}");
    assert_eq!(
        place.to_string(),
        format!("{}: threats.key:4:3", project::FILE)
    );
    let own = config.place_of(SecretField::ThreatsKey, Location { line: 9, column: 8 });
    assert_eq!(own.to_string(), "threats.key:9:8");
}
