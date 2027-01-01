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
                      encrypted: true\n    datasets:\n      - name: \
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
        "https://office.example.com",
        "https://Telemetry.Office.Example.com",
    ] {
        let config = on(&received_at(to), POOLED)
            .unwrap_or_else(|error| panic!("{to} is taken:\n{}", atomos_error::said(&error)));
        let telemetry = config.telemetry.as_ref().expect("copied into the machine");
        assert_eq!(telemetry.value.to.value.as_written(), to);
        assert!(config.ships_its_journal(), "{to}");
    }
}

/// The certificate of an authority outside the project, PEM, as an
/// operator copies it in: a root of another domain's.
fn another_authority() -> String {
    atomos_pki::authority::Root::made("logs", "example.net", std::time::SystemTime::now())
        .and_then(|root| root.certificate())
        .expect("an authority")
}

/// The project's lines naming the receiver at `to` and `authority` beside
/// it, a block of its lines, under the domain.
fn received_with(to: &str, authority: &str) -> String {
    let indented = authority.trim_end().replace('\n', "\n    ");
    format!("{}  authority: |\n    {indented}\n", received_at(to))
}

#[test]
fn a_receiver_named_by_an_address_is_refused_with_its_name_to_write() {
    // Q-365 as the coordinator ruled it (2026-12-23): no certificate the
    // shipper takes names an address -- with an authority named or not,
    // and however the address is written: each form a resolver reads as
    // one (WHATWG URL, "ends in a number"; inet_aton), and IPv6's literal.
    let authority = another_authority();
    // What the one reader read, or its fault at the host, unquoted.
    let numeric = "the host ends in a number and is no IPv4 address written as four decimal \
                   numbers without leading zeros, at byte 8";
    for (to, found) in [
        ("https://192.0.2.10:4318", "https://192.0.2.10:4318"),
        ("https://167772674:4318", numeric),
        ("https://010.0.2.2:4318", numeric),
        ("https://10.2", numeric),
        ("https://0xa.0.2.2:4318", numeric),
        ("https://logs.example.0x1f", numeric),
        ("https://192.0.2.10./otlp", "https://192.0.2.10/otlp"),
        ("https://[2001:db8::1]:4318", "https://[2001:db8::1]:4318"),
        ("https://[2001:db8::1]", "https://[2001:db8::1]"),
    ] {
        for blocks in [received_at(to), received_with(to, &authority)] {
            let refused = expect_invalid_on(&blocks, POOLED);
            assert_eq!(refused.field, "telemetry.to", "{to}");
            assert_eq!(refused.location.line, 3, "{to}");
            assert_eq!(refused.problem, "a receiver named by an address", "{to}");
            assert_eq!(refused.found, found, "{to}");
            assert_eq!(
                refused.expected,
                "the receiver's name: https://telemetry.office.example.com:4318"
            );
            assert!(
                refused.remedy.starts_with(
                    "name the receiver: no certificate the shipper takes names an address"
                ),
                "{}",
                refused.remedy
            );
        }
    }
    // A name whose labels hold digits, its last no number, is a name.
    for to in [
        "https://10gw.office.example.com",
        "https://telemetry.office.example.com1",
    ] {
        let said = on(&received_at(to), POOLED)
            .err()
            .map(|error| atomos_error::said(&error));
        assert!(
            said.as_deref()
                .is_none_or(|said| !said.contains("named by an address")),
            "{to}: {said:?}"
        );
    }
}

#[test]
fn a_receiver_outside_the_domain_names_its_authority_or_is_refused() {
    // Outside the domain the project's CA certifies nothing: without its
    // authority named, refused with the way out; with it, taken -- and the
    // project's root is not trusted for it.
    for to in [
        "https://logs.example.net:4318",
        "https://notoffice.example.com",
        "https://example.com",
    ] {
        let refused = expect_invalid_on(&received_at(to), POOLED);
        assert_eq!(refused.field, "telemetry.to", "{to}");
        assert_eq!(refused.location.line, 3, "{to}");
        assert_eq!(
            refused.problem,
            "a receiver outside the project's domain office.example.com, with no authority named",
            "{to}"
        );
        assert!(
            refused
                .remedy
                .starts_with("name the authority that certifies the receiver"),
            "{to}: {}",
            refused.remedy
        );
    }
    let authority = another_authority();
    let config = on(
        &received_with("https://logs.example.net:4318", &authority),
        POOLED,
    )
    .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    let telemetry = &config.telemetry.as_ref().expect("copied").value;
    assert_eq!(
        telemetry
            .authority
            .as_ref()
            .map(|written| written.value.trim_end()),
        Some(authority.trim_end())
    );
    assert!(config.ships_its_journal());
    assert!(config.trust.is_none(), "{:?}", config.trust);
}

#[test]
fn an_authority_beside_a_receiver_under_the_domain_is_refused() {
    let refused = expect_invalid_on(&received_with(RECEIVER, &another_authority()), POOLED);
    assert_eq!(refused.field, "telemetry.authority");
    assert_eq!(refused.location.line, 4);
    assert_eq!(
        refused.problem,
        "an authority for telemetry.office.example.com, which the project's CA certifies"
    );
    assert!(
        refused
            .remedy
            .starts_with("take it out: a receiver under the project's domain"),
        "{}",
        refused.remedy
    );
}

#[test]
fn an_authority_that_is_no_root_alone_is_refused() {
    // Error guessing: what an operator might paste -- no certificate, two,
    // a key beside the one, or the intermediate that issued the receiver's
    // certificate rather than the root above it, which a client trusting it
    // alone completes no chain from.
    let authority = another_authority();
    let now = std::time::SystemTime::now();
    let intermediate = atomos_pki::authority::Root::made("logs", "example.net", now)
        .and_then(|root| root.issuing(now))
        .expect("an intermediate")
        .certificate()
        .to_owned();
    for (written, blocks) in [
        ("not PEM at all".to_owned(), 0),
        (format!("{authority}{authority}"), 2),
        (
            format!("{authority}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
            2,
        ),
        (intermediate, 1),
    ] {
        let refused = expect_invalid_on(
            &received_with("https://logs.example.net:4318", &written),
            POOLED,
        );
        assert_eq!(refused.field, "telemetry.authority", "{written}");
        assert!(
            refused
                .problem
                .starts_with("not a root the shipper can take the receiver by alone: "),
            "{}",
            refused.problem
        );
        assert_eq!(refused.found, format!("{blocks} PEM block(s)"));
    }
}

/// Verifies: REQ-CONFIG-727. Technique: partition, each way an address is
/// no receiver's over HTTPS -- its scheme, no host, its port, an account, a
/// query, a host no name, a byte the reader refuses, nothing at all.
/// Oracle: the brief foundaddress's forms: `found:` names what is refused,
/// part by part, and quotes no user, password or query.
#[test]
fn a_receiver_that_is_no_https_address_is_refused_with_what_to_write() {
    for (written, found) in [
        (
            "http://telemetry.office.example.com:4318",
            "http://telemetry.office.example.com:4318",
        ),
        (
            "telemetry.office.example.com",
            "telemetry.office.example.com",
        ),
        ("https://", "https://"),
        ("https://:4318", "https://:4318"),
        (
            "https://telemetry.office.example.com:0",
            "https://telemetry.office.example.com:0",
        ),
        (
            "https://telemetry.office.example.com:65536",
            "the port is no number from 0 to 65535, at byte 37",
        ),
        (
            "https://telemetry.office.example.com:otlp",
            "the port is no number from 0 to 65535, at byte 37",
        ),
        (
            "https://ship:secret@telemetry.office.example.com",
            "an address with a user and a password before its host (not shown)",
        ),
        (
            "https://telemetry.office.example.com/v1?tenant=office",
            "https://telemetry.office.example.com/v1, with a query (not shown)",
        ),
        (
            "https://telemetry_office.example.com",
            "https://telemetry_office.example.com",
        ),
        (
            "'https://telemetry.office.example.com/a path'",
            "the path holds the byte 0x20, a byte it does not take, at byte 38",
        ),
        ("''", "an empty address"),
    ] {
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
        assert_eq!(refused.found, found, "{written}");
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
        .filter(|unbuilt| unbuilt.part.entry.id == "unbuilt-journal-sealing")
        .map(|unbuilt| unbuilt.warning().text)
        .collect();
    let [warned] = said.as_slice() else {
        panic!("one warning: {said:?}");
    };
    assert!(
        warned.contains(
            "journald seals nothing, and atomos's own sealer is not built (M4.123) -- until then \
             a journal kept on a pool is not tamper-evident: whoever becomes root on the machine \
             can change or remove an entry without a trace"
        ),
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

/// The project's `telemetry` where `machine`'s file is refused for, as a
/// part not built: the receiver, at the project's line.
fn refused_for(project: &str, machines: &[&str]) -> atomos_config::unbuilt::Refused {
    match atomos_config::recommended::every(project, machines) {
        Err(Error::Unbuilt(refused)) => *refused,
        Err(other) => panic!("{}", atomos_error::said(&other)),
        Ok(_) => panic!("taken:\n{project}"),
    }
}

/// Verifies: REQ-CONFIG-733. Technique: partition -- a machine
/// with no vault. Oracle: decision 0122 and D-20261226-1701: the
/// certificate it proves who it is with is the vault's, so without one
/// it cannot ship, and `telemetry` is refused at the project's line as
/// not built rather than taken without a shipper.
#[test]
fn a_machine_without_a_vault_has_telemetry_refused_as_not_built() {
    let project = format!(
        "{}name: office\nmachines:\n  - name: gw\n    instances: one\n",
        received_at(RECEIVER)
    );
    let refused = refused_for(&project, &[""]);
    assert_eq!(
        (refused.field.as_str(), refused.location.line, refused.row),
        ("telemetry", 2, "M18.10")
    );
    assert!(refused.meanwhile.contains("gw"), "{refused:?}");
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

/// Verifies: REQ-CONFIG-733. Technique: partition -- a class's
/// devices beside a single machine, each with its vault opened at boot.
/// Oracle: decision 0122 and M18.10: a class's devices would share one
/// certificate, so that one stolen would give every other away; until
/// each makes its own key, `telemetry` is refused at the project's line,
/// naming the class.
#[test]
fn a_class_s_devices_have_telemetry_refused_as_not_built() {
    let project = format!(
        "{}name: office\nmachines:\n  - name: gw\n    instances: one\n  - name: desk\n    \
         instances: many\n",
        received_at(RECEIVER)
    );
    let refused = refused_for(&project, &[POOLED, POOLED]);
    assert_eq!(
        (refused.field.as_str(), refused.location.line, refused.row),
        ("telemetry", 2, "M18.10")
    );
    assert!(refused.meanwhile.contains("desk"), "{refused:?}");
    assert!(!refused.meanwhile.contains("gw"), "{refused:?}");
}

#[test]
fn every_machine_of_a_project_with_a_receiver_trusts_the_internal_ca_s_root() {
    let config = shipping(POOLED);
    let trust = config.trust.as_ref().expect("the root trusted");
    assert!(trust.for_telemetry);
    assert_eq!(trust.for_servers, Vec::<String>::new());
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
        for_servers: vec!["gw".to_owned()],
        for_telemetry: true,
        entered: Location { line: 1, column: 1 },
        root: None,
    };
    assert_eq!(
        trust.because(),
        "the clock and the resolver of gw are served with a certificate of the internal CA, and \
         every machine of the project may ask them; and the project's telemetry receiver is \
         checked against it by every machine that ships its journal there"
    );
}

/// The project's lines naming the journal's receiver and a security
/// receiver at `security` beside it, under the domain.
fn secured_at(security: &str) -> String {
    format!("{}  security:\n    to: {security}\n", received_at(RECEIVER))
}

/// The security receiver the project names, as the module's page writes
/// it.
const SIEM: &str = "https://siem.office.example.com:4318";

#[test]
fn a_security_receiver_is_taken_beside_the_journal_s_in_the_same_words() {
    let config = on(&secured_at(SIEM), POOLED)
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    let telemetry = &config.telemetry.as_ref().expect("copied").value;
    let receivers: Vec<(&str, &str, u64)> = telemetry
        .receivers()
        .iter()
        .map(|receiver| {
            (
                receiver.field,
                receiver.to.value.as_written(),
                receiver.to.defined.line(),
            )
        })
        .collect();
    assert_eq!(
        receivers,
        [("telemetry", RECEIVER, 3), ("telemetry.security", SIEM, 5)]
    );
    assert!(config.ships_its_journal());
    // Both under the domain: each taken by the project's root.
    assert!(config.trust.is_some());
    // None named: the journal's alone.
    assert!(
        shipping(POOLED)
            .telemetry
            .expect("named")
            .value
            .security()
            .is_none()
    );
}

#[test]
fn a_security_receiver_is_held_to_what_the_journal_s_is() {
    // Named by an address; no https:// address; outside the domain with no
    // authority; an authority beside one under the domain: refused at the
    // security receiver's own line, by its own field.
    for (security, field, line, problem) in [
        (
            "https://10.0.0.7:4318".to_owned(),
            "telemetry.security.to",
            5,
            "a receiver named by an address".to_owned(),
        ),
        (
            "http://siem.office.example.com".to_owned(),
            "telemetry.security.to",
            5,
            "not the address of a receiver over HTTPS".to_owned(),
        ),
        (
            "https://siem.example.net:6514".to_owned(),
            "telemetry.security.to",
            5,
            "a receiver outside the project's domain office.example.com, with no authority named"
                .to_owned(),
        ),
        (
            format!(
                "{SIEM}\n    authority: |\n      {}",
                another_authority().trim_end().replace('\n', "\n      ")
            ),
            "telemetry.security.authority",
            6,
            "an authority for siem.office.example.com, which the project's CA certifies".to_owned(),
        ),
    ] {
        let refused = expect_invalid_on(&secured_at(&security), POOLED);
        assert_eq!(refused.field, field, "{security}");
        assert_eq!(refused.location.line, line, "{security}");
        assert_eq!(refused.problem, problem, "{security}");
    }
    // Outside the domain with its authority, taken, and the journal's
    // receiver under the domain still trusts the project's root.
    let config = on(
        &format!(
            "{}  security:\n    to: https://siem.example.net:6514\n    authority: |\n      {}\n",
            received_at(RECEIVER),
            another_authority().trim_end().replace('\n', "\n      ")
        ),
        POOLED,
    )
    .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    assert!(config.trust.is_some());
}

#[test]
fn the_journal_s_receiver_named_again_as_the_security_receiver_is_refused() {
    // However it is written: its host in capitals, a closing `/`, or the
    // port HTTPS takes where none is named.
    let unported = "https://telemetry.office.example.com";
    for project in [
        secured_at(RECEIVER),
        secured_at(&format!("{RECEIVER}/")),
        secured_at("https://TELEMETRY.office.example.com:4318"),
        format!(
            "{}  security:\n    to: https://telemetry.office.example.com:443/\n",
            received_at(unported)
        ),
    ] {
        let refused = expect_invalid_on(&project, POOLED);
        assert_eq!(refused.field, "telemetry.security.to", "{project}");
        assert_eq!(refused.location.line, 5);
        assert_eq!(
            refused.problem,
            "the journal's receiver named again as the security receiver"
        );
        assert!(
            refused.remedy.starts_with("take the security block out"),
            "{}",
            refused.remedy
        );
    }
    // The same host on another port, or under another path, is another
    // receiver.
    for other in [
        "https://telemetry.office.example.com:6514",
        "https://telemetry.office.example.com:4318/siem",
    ] {
        assert!(on(&secured_at(other), POOLED).is_ok(), "{other}");
    }
}

#[test]
fn a_security_receiver_is_refused_a_field_it_does_not_have() {
    let error = on(&format!("{}    from: gw\n", secured_at(SIEM)), POOLED).expect_err("refused");
    let said = atomos_error::said(&error);
    assert!(
        matches!(&error, Error::Parse { location: Some(at), .. } if at.line == 6),
        "{said}"
    );
    assert!(said.contains("from"), "{said}");
}

#[test]
fn a_security_receiver_is_held_until_acknowledged_naming_the_evidence_s_period() {
    // Decision 0356, item 6, decision 0160: the security receiver keeps
    // what it is sent by its own rules -- held, raised for the receiver and
    // the period, at the receiver's line, acknowledged in the project's
    // file, which names it.
    let config = on(&secured_at(SIEM), POOLED)
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    let raised: Vec<_> = atomos_config::caveats::derive(&config)
        .into_iter()
        .filter(|warning| warning.id() == "receiver-outside-retention")
        .collect();
    assert_eq!(raised.len(), 1, "{raised:?}");
    let warning = &raised[0];
    assert_eq!(
        warning.facts.as_deref(),
        Some(
            format!("telemetry.security.to: {SIEM}; retention.security_evidence: 90d; project: gw")
                .as_str()
        )
    );
    assert_eq!(
        warning.text,
        format!(
            "the security receiver {SIEM} (line 5) keeps the machine's security events -- \
             security evidence, which the project keeps for 90 days \
             (retention.security_evidence) -- by its own rules, which the project's retention \
             does not reach: it may keep them longer"
        )
    );
    let (field, at) = warning.at.as_ref().expect("at its line");
    assert_eq!((field.as_str(), at.line), ("telemetry.security.to", 5));
    assert!(atomos_config::warnings::of_the_project(&config, warning));
    // Another period is other facts: an acknowledgement lapses.
    let kept_longer = on(
        &secured_at(SIEM).replace("domain:", "retention:\n  security_evidence: 180d\ndomain:"),
        POOLED,
    )
    .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
    let other = atomos_config::caveats::derive(&kept_longer)
        .into_iter()
        .find(|warning| warning.id() == "receiver-outside-retention")
        .expect("raised");
    assert_ne!(other.digest(), warning.digest());
    // Without a security receiver, or on a machine that ships nothing:
    // nothing raised.
    for quiet in [
        shipping(POOLED),
        on(&secured_at(SIEM), "").expect("assembles without a vault"),
    ] {
        assert!(
            atomos_config::caveats::derive(&quiet)
                .iter()
                .all(|warning| warning.id() != "receiver-outside-retention")
        );
    }
}
