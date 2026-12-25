// SPDX-License-Identifier: Apache-2.0

//! A secret: a vault reference, and a passphrase written out refused.

use atomos_config::error::Error;
use indoc::indoc;

use crate::common::projects::{alone, on};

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

/// Verifies: REQ-VAULT-17. Technique: partition. Oracle: specification.
#[test]
fn a_passphrase_written_out_is_said_before_any_other_mistake() {
    // Behind another error it would stay in the file -- and in whatever the
    // file is committed to -- while the other one is fixed.
    let invalid = match on(
        &wireless_office("hunter2"),
        &format!("{JOINS}keyboard: DE\n"),
    ) {
        Err(Error::Invalid(invalid)) => invalid,
        other => panic!("refused as invalid: {other:?}"),
    };
    assert_eq!(
        invalid.field, "networks.wifi.passphrase",
        "not the keyboard, first"
    );
}

/// Verifies: REQ-VAULT-17. Technique: partition. Oracle: specification.
#[test]
fn a_passphrase_written_out_is_refused_and_never_repeated() {
    // Refused at the field, which names the line -- and the error does not
    // quote it, because what is on that line is the secret. Nor does a
    // configuration printed for debugging.
    let Error::Invalid(invalid) = on(&wireless_office("hunter2"), JOINS).expect_err("rejected")
    else {
        panic!("expected a validation error, which quotes no source line");
    };
    assert_eq!(invalid.field, "networks.wifi.passphrase");
    // The project file's line.
    assert_eq!(
        (invalid.path.as_str(), invalid.location.line),
        ("atomos.project.yaml", 6)
    );
    let rendered = invalid.to_string();
    assert!(
        !rendered.contains("hunter2"),
        "the secret was repeated: {rendered}"
    );
    assert!(rendered.contains("atomos vault set"), "{rendered}");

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
        assert!(matches!(error, Error::Parse { .. }), "{rendered}");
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
    for bad in [
        "vault:",
        "vault:Wifi",
        "vault:wifi psk",
        &format!("vault:{}", "a".repeat(65)),
    ] {
        let Error::Invalid(invalid) = on(&wireless_office(&format!("{bad:?}")), JOINS)
            .expect_err(&format!("{bad:?} should be rejected"))
        else {
            panic!("a validation error for {bad:?}");
        };
        assert!(
            invalid.problem.contains("entry name"),
            "{bad}: {}",
            invalid.problem
        );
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
        .map(|reference| (reference.field, &*reference.entry))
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
