// SPDX-License-Identifier: Apache-2.0

//! The warnings catalogue against a configuration (decision 0042, Q-225): a
//! warning acknowledged by its identifier with a reason is said as
//! acknowledged, and an acknowledgement is refused that names no warning,
//! one that cannot be acknowledged, one twice, or gives no reason.

use atomos_config::warnings::{self, Warning};
use atomos_config::{ConfigError, parse};

/// A gateway whose clients are isolated on a wire, which raises
/// `clients-isolated-on-a-wire`, with `acknowledge` as given.
fn isolated(acknowledge: &str) -> String {
    format!(
        "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    address: \
         192.168.10.1/24\n    clients: isolated\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         {acknowledge}"
    )
}

/// Why `source` is refused.
fn refused(source: &str) -> String {
    match parse("gw.yaml", source) {
        Err(ConfigError::Contradiction(contradiction)) => contradiction.to_string(),
        Err(other) => panic!("refused, but not as a contradiction:\n{other}"),
        Ok(_) => panic!("accepted:\n{source}"),
    }
}

#[test]
fn a_warning_acknowledged_with_a_reason_is_said_as_acknowledged() {
    let config = parse(
        "gw.yaml",
        &isolated(
            "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: the switch \
             keeps every guest port apart\n",
        ),
    )
    .expect("accepted");
    let said = warnings::said(&config, atomos_config::caveats::derive(&config), true);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].warning.id(), "clients-isolated-on-a-wire");
    assert_eq!(
        said[0].because.as_deref(),
        Some("the switch keeps every guest port apart")
    );
    // Without the acknowledgement, the same warning, said as one.
    let config = parse("gw.yaml", &isolated("")).expect("accepted");
    let said = warnings::said(&config, atomos_config::caveats::derive(&config), true);
    assert_eq!(said[0].because, None);
}

#[test]
fn an_acknowledgement_nothing_answers_is_a_warning_once_every_warning_is_known() {
    let config = parse(
        "gw.yaml",
        "name: gw\nacknowledge:\n  - warning: raw-image-is-only-the-esp\n    because: it is a \
         boot stick and nothing more\n",
    )
    .expect("accepted");
    let said = warnings::said(&config, Vec::new(), true);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].warning.id(), "acknowledged-but-not-raised");
    assert!(
        said[0].warning.text.contains("line 3"),
        "{}",
        said[0].warning.text
    );
    assert_eq!(said[0].because, None, "and not acknowledged in its turn");
    // While a command knows only some -- `validate`, before the image says
    // its own -- nothing is said of it.
    assert_eq!(warnings::said(&config, Vec::new(), false), Vec::new());
    // And raised, it is answered.
    let raised = vec![Warning::new(&warnings::RAW_IMAGE_IS_ONLY_THE_ESP, "said")];
    let said = warnings::said(&config, raised, true);
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].because.is_some());
}

#[test]
fn an_acknowledgement_is_refused_that_names_no_warning() {
    let said = refused(&isolated(
        "acknowledge:\n  - warning: clients-isolated\n    because: the switch keeps them apart\n",
    ));
    assert!(
        said.contains("\"clients-isolated\" is no warning"),
        "{said}"
    );
    assert!(said.contains("acknowledge.warning"), "{said}");
}

#[test]
fn what_is_about_one_build_cannot_be_acknowledged() {
    let said = refused(&isolated(
        "acknowledge:\n  - warning: archive-not-asked\n    because: the mirror is often down\n",
    ));
    assert!(said.contains("cannot be acknowledged"), "{said}");
    assert!(said.contains("security"), "{said}");
}

#[test]
fn an_acknowledgement_without_a_sentence_for_its_reason_is_refused() {
    for because in ["\"\"", "fine", "it is"] {
        let said = refused(&isolated(&format!(
            "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: {because}\n"
        )));
        assert!(said.contains("without a reason"), "{because}: {said}");
        assert!(said.contains("acknowledge.because"), "{said}");
    }
    // And `because` is not optional.
    assert!(
        parse(
            "gw.yaml",
            &isolated("acknowledge:\n  - warning: clients-isolated-on-a-wire\n")
        )
        .is_err()
    );
}

#[test]
fn a_warning_is_acknowledged_once() {
    let twice = "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: the switch \
                 keeps them apart\n  - warning: clients-isolated-on-a-wire\n    because: and the \
                 other reason too\n";
    assert!(refused(&isolated(twice)).contains("acknowledged twice"));
}

#[test]
fn databases_are_warned_of_where_no_pool_keeps_them() {
    // Q-172: on a machine with no pool PostgreSQL runs in memory, and every
    // reboot begins with its databases empty -- said; on one with a pool it
    // keeps them there, and there is nothing to say.
    let postgres = "postgres:\n  databases:\n    - name: notes\n";
    let warned = |source: &str| -> Vec<String> {
        let config = parse("gw.yaml", source).expect("accepted");
        atomos_config::caveats::derive(&config)
            .iter()
            .filter(|warning| warning.id() == "databases-in-memory")
            .map(|warning| warning.text.clone())
            .collect()
    };
    let in_memory = warned(&format!("name: gw\n{postgres}"));
    assert_eq!(in_memory.len(), 1, "{in_memory:?}");
    assert!(
        in_memory[0].contains("keeps notes in memory"),
        "{in_memory:?}"
    );
    let pooled = format!(
        "name: gw\nstorage:\n  pools:\n    - name: data\n      disks: 1\n      \
         enforce_integrity: false\n      subvolumes:\n        - name: srv\n          mount: \
         /srv\n{postgres}"
    );
    assert_eq!(warned(&pooled), Vec::<String>::new());
}

#[test]
fn a_setting_that_weakens_the_machine_builds_only_acknowledged() {
    // Rule 3.1 of round 15: each of these is a build error at its setting
    // until the configuration acknowledges it, with a reason.
    let lan = "networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    address: \
               192.168.10.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: \
               true\n";
    for (id, body, field, line) in [
        (
            "pool-without-integrity",
            "storage:\n  pools:\n    - name: data\n      disks: 1\n      enforce_integrity: \
             false\n      subvolumes:\n        - name: srv\n          mount: /srv\n"
                .to_owned(),
            "storage.pools.enforce_integrity",
            6,
        ),
        (
            "dns-without-dnssec",
            format!("{lan}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n  dnssec: false\n"),
            "dns.dnssec",
            13,
        ),
        (
            "root-over-ssh",
            format!(
                "{lan}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nssh:\n  reachable_from: \
                 [lan]\n  users:\n    - name: root\n      keys: [generate]\n"
            ),
            "ssh.users.name",
            16,
        ),
        (
            "service-on-the-internet",
            format!(
                "{lan}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\napps:\n  - name: game\n    \
                 description: A game server\n    command: [/usr/bin/game]\n    isolated: false\n    \
                 port: 27015\n    proxied: false\n    reachable_from: [lan]\nexposure:\n  apps: \
                 [game]\n"
            ),
            "exposure.apps",
            22,
        ),
        (
            "writable-container-root",
            "networks:\n  - name: pods\n    role: provider\n    address: 10.88.0.1/24\n\
             containers:\n  - name: cache\n    image: redis:7\n    network: pods\n    \
             writable: true\n"
                .to_owned(),
            "containers.writable",
            10,
        ),
    ] {
        let source = format!("name: gw\n{body}");
        let config = parse("gw.yaml", &source).unwrap_or_else(|error| panic!("{id}: {error}"));
        let Err(ConfigError::Invalid(refused)) = warnings::weakening("gw.yaml", &config) else {
            panic!("{id} builds unacknowledged");
        };
        assert_eq!(refused.field, field, "{id}");
        assert_eq!(refused.location.line, line, "{id}");
        assert!(refused.expected.contains(id), "{id}: {}", refused.expected);
        let acknowledged = format!(
            "{source}acknowledge:\n  - warning: {id}\n    because: this machine is right anyway\n"
        );
        let config = parse("gw.yaml", &acknowledged).expect("acknowledged");
        warnings::weakening("gw.yaml", &config).unwrap_or_else(|error| panic!("{id}: {error}"));
    }
}

#[test]
fn the_catalogue_s_page_names_each_warning_s_category_as_atomos_does() {
    // docs/warnings/README.md, a row for each warning: its identifier, its
    // category by the name atomos says it with, its title, and whether it
    // may be acknowledged -- or has to be, where it weakens the machine.
    let page = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/warnings/README.md"
    ))
    .expect("the catalogue's page");
    for entry in warnings::CATALOGUE {
        let row = format!(
            "| [`{id}`]({id}.md) | {} | {} | {} |",
            entry.category.name(),
            entry.title,
            match (entry.acknowledgeable, entry.weakens) {
                (true, true) => "yes, required",
                (true, false) => "yes",
                (false, _) => "no",
            },
            id = entry.id,
        );
        assert!(page.lines().any(|line| line == row), "no row {row}");
    }
}
