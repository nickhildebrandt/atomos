// SPDX-License-Identifier: Apache-2.0

//! A secret: a vault reference, and a passphrase written out refused.

use atomos_config::error::Error;
use atomos_config::read;
use indoc::indoc;

use super::with_preamble;

#[test]
fn a_passphrase_written_out_is_said_before_any_other_mistake() {
    // Behind another error it would stay in the file -- and in whatever the
    // file is committed to -- while the other one is fixed.
    let source = indoc! {"
        name: Kiosk
        networks:
          - name: office
            role: consumer
            address: dhcp
            wifi:
              ssid: x
              passphrase: hunter2
    "};
    let invalid = match read("t.yaml", source) {
        Err(Error::Invalid(invalid)) => invalid,
        other => panic!("refused as invalid: {other:?}"),
    };
    assert_eq!(
        invalid.field, "networks.wifi.passphrase",
        "not the name, first"
    );
}

#[test]
fn a_passphrase_written_out_is_refused_and_never_repeated() {
    // Refused at the field, which names the line -- and the error does not
    // quote it, because what is on that line is the secret. Nor does a
    // configuration printed for debugging.
    let source = with_preamble(indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            wifi:
              ssid: OfficeNet
              passphrase: hunter2
        drivers: [wifi]
    "});
    let Error::Invalid(invalid) = read("t.yaml", &source).expect_err("rejected") else {
        panic!("expected a validation error, which quotes no source line");
    };
    assert_eq!(invalid.field, "networks.wifi.passphrase");
    assert_eq!(invalid.location.line, 8);
    let rendered = invalid.to_string();
    assert!(
        !rendered.contains("hunter2"),
        "the secret was repeated: {rendered}"
    );
    assert!(rendered.contains("atomos vault set"), "{rendered}");

    let lenient = format!(
        "{}vault:\n  unlock: passphrase\n",
        source.replace("hunter2", "vault:office-wifi")
    );
    let config = read("t.yaml", &lenient).expect("a reference is fine");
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
        let source = with_preamble(&format!(
            "networks:\n  - name: office\n    role: consumer\n    address: dhcp\n{wifi}"
        ));
        let error = read("t.yaml", &source).expect_err("a mistake beside the secret");
        let rendered = error.to_string();
        assert!(matches!(error, Error::Parse { .. }), "{rendered}");
        assert!(
            !rendered.contains("hunter2secret"),
            "the secret was shown: {rendered}"
        );
        assert!(
            rendered.starts_with("t.yaml:"),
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
        let source = with_preamble(&format!(
            "networks:\n  - name: office\n    role: consumer\n    address: dhcp\n    wifi:\n      ssid: Net\n      passphrase: {bad:?}\n"
        ));
        let Error::Invalid(invalid) =
            read("t.yaml", &source).expect_err(&format!("{bad:?} should be rejected"))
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
        let source = with_preamble(&format!(
            "networks:\n  - name: office\n    role: consumer\n    address: dhcp\n    wifi:\n      ssid: Net\n      passphrase: {good:?}\ndrivers: [wifi]\nvault:\n  unlock: passphrase\n"
        ));
        read("t.yaml", &source)
            .unwrap_or_else(|error| panic!("{good}: {}", atomos_journal::said(&error)));
    }
}

#[test]
fn a_vault_reference_keeps_its_entry_name() {
    let source = with_preamble(indoc! {"
        networks:
          - name: office
            role: consumer
            address: dhcp
            wifi:
              ssid: OfficeNet
              passphrase: vault:office-wifi
        drivers: [wifi]
        vault:
          unlock: passphrase
    "});
    let config = read("t.yaml", &source).expect("should parse");
    let wifi = config.networks[0].wifi.as_ref().expect("wifi");
    assert_eq!(wifi.passphrase.value.entry(), "office-wifi");
    assert_eq!(wifi.passphrase.value.to_string(), "vault:office-wifi");
}

#[test]
fn every_secret_a_configuration_names_is_collected_in_one_place() {
    // A field added without being collected is a secret nothing checks, which
    // is the same failure as a field added without an expectation.
    let source = with_preamble(
        "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
         pppoe:\n      username: ISP-user\n      password: vault:pppoe-isp\n  \
         - name: office\n    role: consumer\n    address: dhcp\n    \
         wifi:\n      ssid: Office 5GHz\n      passphrase: vault:office-wifi\n\
         drivers: [wifi]\nvault:\n  unlock: passphrase\n",
    );
    let config = read("t.yaml", &source).expect("it parses");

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
    let config = read("t.yaml", &with_preamble("")).expect("it parses");
    assert_eq!(
        config.references(),
        Vec::<atomos_config::schema::Reference<'_>>::new()
    );
}
