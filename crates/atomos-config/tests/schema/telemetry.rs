// SPDX-License-Identifier: Apache-2.0

//! The project's telemetry receiver (roadmap M7.5, decision 0122): its
//! address, the domain it needs, and which machines ship their journal to
//! it with a certificate of the vault's.

use atomos_config::error::{Error, Location};
use atomos_config::schema::Config;
use atomos_config::schema::secret_floor::SecretField;

use crate::common::projects::on;
use crate::common::refusals::expect_invalid_on;

/// The project's lines that name the receiver at `to`, under a domain.
fn received_at(to: &str) -> String {
    format!("domain: office.example.com\ntelemetry:\n  to: {to}\n")
}

/// The receiver the project names, as the module's page writes it.
const RECEIVER: &str = "https://telemetry.office.example.com:4318";

/// A file that keeps its vault for an encrypted pool of its own, opened
/// at boot by its passphrase -- a vault in use whether it ships or not.
const POOLED: &str = "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 1\n    \
                      mirrored: false\n    encrypted: true\n    datasets:\n      - name: \
                      srv\n        path: /srv\n";

/// The machine `gw`'s file `source` on a project that names [`RECEIVER`].
fn shipping(source: &str) -> Config {
    on(&received_at(RECEIVER), source)
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)))
}

/// The entries `config`'s references name, by the field that names each.
fn references(config: &Config) -> Vec<(&'static str, String)> {
    config
        .references()
        .into_iter()
        .map(|reference| (reference.field.path(), reference.entry.into_owned()))
        .collect()
}

#[test]
fn a_receiver_over_https_is_taken_with_its_host_port_and_path() {
    for to in [
        "https://telemetry.office.example.com",
        RECEIVER,
        "https://telemetry.office.example.com:4318/otlp",
        "https://telemetry.office.example.com/",
        "https://192.0.2.10:4318",
    ] {
        let config = on(&received_at(to), POOLED)
            .unwrap_or_else(|error| panic!("{to} is taken:\n{}", atomos_error::said(&error)));
        let telemetry = config.telemetry.as_ref().expect("copied into the machine");
        assert_eq!(telemetry.value.to.value, to);
        assert!(config.ships_its_journal(), "{to}");
    }
}

#[test]
fn a_receiver_that_is_no_https_address_is_refused_with_what_to_write() {
    for (written, read) in [
        ("http://telemetry.office.example.com:4318", None),
        ("telemetry.office.example.com", None),
        ("https://", None),
        ("https://:4318", None),
        ("https://telemetry.office.example.com:0", None),
        ("https://telemetry.office.example.com:65536", None),
        ("https://telemetry.office.example.com:otlp", None),
        ("https://ship:secret@telemetry.office.example.com", None),
        (
            "https://telemetry.office.example.com/v1?tenant=office",
            None,
        ),
        ("https://telemetry_office.example.com", None),
        (
            "'https://telemetry.office.example.com/a path'",
            Some("https://telemetry.office.example.com/a path"),
        ),
        ("''", Some("")),
    ] {
        let read = read.unwrap_or(written);
        let refused = expect_invalid_on(&received_at(written), POOLED);
        assert_eq!(refused.path, "atomos.project.yaml", "{written}");
        assert_eq!(refused.field, "telemetry.to", "{written}");
        assert_eq!(refused.location.line, 3, "{written}");
        assert_eq!(
            refused.problem, "not the address of a receiver over HTTPS",
            "{written}"
        );
        assert!(
            refused
                .expected
                .ends_with(": https://telemetry.office.example.com:4318"),
            "{written}: {}",
            refused.expected
        );
        assert_eq!(refused.found, format!("{read:?}"), "{written}");
        assert!(
            refused.remedy.contains("no account or password in it")
                && refused
                    .remedy
                    .contains("proves who it is with its certificate"),
            "{written}: {}",
            refused.remedy
        );
    }
}

#[test]
fn a_receiver_is_refused_a_field_it_does_not_have() {
    let error = on(&format!("{}  from: gw\n", received_at(RECEIVER)), POOLED).expect_err("refused");
    let said = atomos_error::said(&error);
    assert!(
        matches!(&error, Error::Parse { location: Some(at), .. } if at.line == 4),
        "{said}"
    );
    assert!(said.contains("from"), "{said}");
}

#[test]
fn a_receiver_in_a_project_without_a_domain_is_refused_for_the_names_it_vouches_for() {
    let refused = expect_invalid_on(&format!("telemetry:\n  to: {RECEIVER}\n"), POOLED);
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(refused.field, "telemetry");
    assert_eq!(refused.location, Location { line: 2, column: 3 });
    assert_eq!(
        refused.problem,
        "a receiver of telemetry in a project with no domain"
    );
    assert_eq!(refused.expected, "a `domain:` beside it");
    assert_eq!(refused.found, "no domain");
    assert_eq!(
        refused.remedy,
        "write the project's domain: each machine proves who it is to the receiver with the \
         internal CA's certificate for its name under the domain, which is all the CA vouches \
         for"
    );
}

#[test]
fn a_machine_ships_its_journal_where_its_vault_opens_at_boot() {
    // By its passphrase, and by its hypervisor: the keyring gives the
    // shipper the certificate from the vault it opens.
    for source in [
        POOLED.to_owned(),
        "target: vm\nvault:\n  unlock: hypervisor\n".to_owned(),
    ] {
        let config = shipping(&source);
        assert!(config.ships_its_journal(), "{source}");
        assert_eq!(
            references(&config),
            [("telemetry", "telemetry_gw".to_owned())],
            "{source}"
        );
        // Named where the project writes the block.
        let reference = config
            .references()
            .into_iter()
            .find(|reference| reference.field == SecretField::Telemetry)
            .expect("named");
        assert_eq!(reference.at, Location { line: 3, column: 3 });
    }
    // A journal it keeps on its pool is not tamper-evident (Q-439 as
    // amended 2026-12-22), and the receiver's copy is said beside it.
    let pooled = shipping(POOLED);
    let said: Vec<String> = atomos_config::unbuilt::derive(&pooled)
        .into_iter()
        .filter(|part| part.entry.id == "unbuilt-journal-sealing")
        .map(|part| part.warning().text)
        .collect();
    let [warned] = said.as_slice() else {
        panic!("one warning: {said:?}");
    };
    assert!(
        warned.contains(atomos_config::schema::journal::NOT_TAMPER_EVIDENT),
        "{warned}"
    );
    assert!(
        warned.ends_with(
            ", and what the machine shipped to the project's receiver before stays as it was \
             there"
        ),
        "{warned}"
    );
    // The certificate alone needs the vault: nothing else need be in it.
    let alone = shipping("vault:\n  unlock: passphrase\n");
    assert!(alone.ships_its_journal());
    assert_eq!(
        references(&alone),
        [("telemetry", "telemetry_gw".to_owned())]
    );
}

#[test]
fn a_vault_a_tpm_opens_carries_the_certificate_and_ships_alike() {
    // The TPM opens the vault at boot as the other ways do (decision 0258),
    // and the keyring gives the shipper the certificate alike.
    let config = shipping(&format!(
        "target: installation\n{}",
        POOLED.replace("passphrase", "tpm")
    ));
    assert!(config.ships_its_journal());
    assert_eq!(
        references(&config),
        [("telemetry", "telemetry_gw".to_owned())]
    );
}

#[test]
fn a_machine_without_a_vault_neither_ships_nor_carries_a_certificate() {
    let config = shipping("");
    assert!(config.telemetry.is_some());
    assert!(!config.ships_its_journal());
    assert_eq!(references(&config), Vec::<(&str, String)>::new());
}

#[test]
fn a_machine_without_a_domain_ships_nothing() {
    // The project refuses the block without one; a machine with none
    // still says it ships nothing rather than a name the CA does not
    // vouch for.
    let mut config = shipping(POOLED);
    assert!(config.ships_its_journal());
    config.domain = None;
    assert!(!config.ships_its_journal());
}

#[test]
fn a_project_without_a_receiver_ships_nothing_and_carries_no_certificate() {
    let config = on("domain: office.example.com\n", POOLED)
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    assert!(config.telemetry.is_none());
    assert!(!config.ships_its_journal());
    assert_eq!(references(&config), Vec::<(&str, String)>::new());
}

#[test]
fn a_class_s_devices_neither_ship_nor_carry_one_certificate_between_them() {
    // Every machine of the project is told the receiver; a class's devices
    // would share one certificate, and are given none (M18.10).
    let project = format!(
        "{}name: office\nmachines:\n  - name: gw\n    instances: one\n  - name: desk\n    \
         instances: many\n",
        received_at(RECEIVER)
    );
    let every = atomos_config::recommended::every(&project, &[POOLED, POOLED])
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    let [gw, desk] = every.as_slice() else {
        panic!("two machines");
    };
    for config in [gw, desk] {
        assert_eq!(
            config
                .telemetry
                .as_ref()
                .map(|telemetry| telemetry.value.to.value.as_str()),
            Some(RECEIVER),
            "{}",
            config.name.value
        );
    }
    assert!(gw.device_of().is_none() && gw.ships_its_journal());
    assert_eq!(references(gw), [("telemetry", "telemetry_gw".to_owned())]);
    assert!(desk.device_of().is_some());
    assert!(!desk.ships_its_journal());
    assert_eq!(references(desk), Vec::<(&str, String)>::new());
}

#[test]
fn every_machine_of_a_project_with_a_receiver_trusts_the_internal_ca_s_root() {
    let config = shipping(POOLED);
    let trust = config.trust.as_ref().expect("the root trusted");
    assert!(trust.for_telemetry);
    assert_eq!(trust.for_clocks, Vec::<String>::new());
    assert_eq!(
        trust.because(),
        "the project's telemetry receiver is checked against it by every machine that ships \
         its journal there"
    );
    // A project without one trusts nothing of it for this.
    let config = on("domain: office.example.com\n", POOLED)
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    assert!(config.trust.is_none());
}

#[test]
fn a_root_trusted_for_a_clock_and_the_receiver_says_both() {
    let trust = atomos_config::project::Trust {
        for_clocks: vec!["gw".to_owned()],
        for_telemetry: true,
        entered: Location { line: 1, column: 1 },
        root: None,
    };
    assert_eq!(
        trust.because(),
        "the clock of gw is served with a certificate of the internal CA, and every machine of \
         the project may ask it; and the project's telemetry receiver is checked against it by \
         every machine that ships its journal there"
    );
}
