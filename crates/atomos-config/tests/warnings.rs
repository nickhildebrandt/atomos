// SPDX-License-Identifier: Apache-2.0

//! The catalogue of findings against a configuration (decision 0154,
//! Q-225): a held finding acknowledged by its identifier -- and its subject
//! -- with a reason is said as acknowledged, one not acknowledged holds the
//! command whatever the risk analysis weighs, and an acknowledgement is
//! refused that names no finding, one that is not held, one without the
//! subject its entry has or with one it has not, one twice, or one that
//! gives no reason.

mod common;

use atomos_config::error::Error;
use atomos_config::schema::Config;
use atomos_config::warnings::{self, Known, Warning};

use common::projects::{FILE, alone, on};
use common::refusals::{expect_contradiction, expect_contradiction_on};

/// A project whose `lan` keeps its clients apart, and whose `wan` the
/// internet reaches into.
const ISOLATING: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    range: \
                         192.168.10.0/24\n    vlan: 10\n    isolation: clients\n  - name: wan\n    \
                         internet: exposed\n";

/// A project of the same two networks, `lan`'s clients reaching each other.
const LAN_AND_WAN: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    range: \
                           192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: exposed\n";

/// The gateway's file that provides `lan` and goes out by `wan`, its
/// resolvers last, which a line indented by two continues.
const GATEWAY: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                       provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";

/// Why the gateway of [`ISOLATING`], its file `source`, is refused, as a
/// contradiction.
fn refusal(source: &str) -> String {
    expect_contradiction_on(ISOLATING, source).to_string()
}

/// The gateway's file in [`ISOLATING`], whose clients are isolated on a
/// wire, which raises `clients-isolated-on-a-wire`, with `acknowledge` as
/// given.
fn isolated(acknowledge: &str) -> String {
    format!("{GATEWAY}{acknowledge}")
}

/// The gateway of [`ISOLATING`], its file `source`, accepted.
fn isolating(source: &str) -> Config {
    on(ISOLATING, source)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

#[test]
fn a_warning_acknowledged_with_a_reason_is_said_as_acknowledged() {
    let config = isolating(&isolated(
        "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    subject: lan\n    because: \
         the switch keeps every guest port apart\n",
    ));
    // The one warning acknowledged; beside it, what a provider of a
    // project is warned of besides -- its root not made yet -- as it is.
    let said = warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(Known::Configuration),
    );
    let isolated_said = |said: &[warnings::Said]| -> Vec<Option<String>> {
        said.iter()
            .filter(|said| said.warning.id() == "clients-isolated-on-a-wire")
            .map(|said| said.because.clone())
            .collect()
    };
    assert_eq!(
        isolated_said(&said),
        [Some("the switch keeps every guest port apart".to_owned())]
    );
    assert!(
        said.iter()
            .filter(|said| said.warning.id() != "clients-isolated-on-a-wire")
            .all(|said| said.because.is_none()),
        "{said:?}"
    );
    // Without the acknowledgement, the same warning, said as one.
    let config = isolating(&isolated(""));
    let said = warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(Known::Configuration),
    );
    assert_eq!(isolated_said(&said), [None]);
}

#[test]
fn an_acknowledgement_nothing_answers_is_refused_once_every_finding_is_known() {
    let config = alone(
        "acknowledge:\n  - warning: account-id-displaced\n    subject: svcaal\n    because: its \
         files move with it by name\n",
    )
    .expect("accepted");
    let said = warnings::said(&config, Vec::new(), Some(Known::Configuration));
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].warning.id(), "acknowledged-but-not-raised");
    assert_eq!(said[0].warning.entry.kind, warnings::Kind::Refused);
    assert!(
        said[0]
            .warning
            .text
            .contains("\"account-id-displaced\" of \"svcaal\"")
            && said[0].warning.text.contains("line 2"),
        "{}",
        said[0].warning.text
    );
    assert_eq!(said[0].because, None, "and not acknowledged in its turn");
    // Refused: the build stops at it, at the acknowledgement's line.
    let Err(Error::Unacknowledged(refused)) = warnings::held(FILE, &config, &said) else {
        panic!("a stale acknowledgement holds the build");
    };
    let stopped = refused.to_string();
    assert!(
        stopped.starts_with("error[acknowledged-but-not-raised] gw.atomos.yaml: ")
            && stopped.contains("--> gw.atomos.yaml, line 2, acknowledge.warning"),
        "{stopped}"
    );
    // Where what is raised is not every finding of a command, nothing is
    // said of it.
    assert_eq!(warnings::said(&config, Vec::new(), None), Vec::new());
    // Raised for its subject, it is answered; for another, it is not.
    let raised = vec![Warning::new(&warnings::ACCOUNT_ID_DISPLACED, "said").of("svcaal")];
    let said = warnings::said(&config, raised, Some(Known::Configuration));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].because.is_some());
    let other = vec![Warning::new(&warnings::ACCOUNT_ID_DISPLACED, "said").of("svcaab")];
    let said = warnings::said(&config, other, Some(Known::Configuration));
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(
        said[0].because, None,
        "another account's finding is not answered"
    );
    assert_eq!(said[1].warning.id(), "acknowledged-but-not-raised");
}

#[test]
fn an_acknowledgement_is_refused_by_the_first_command_that_knows_its_entry() {
    let config = alone(
        "acknowledge:\n  - warning: account-id-held-by-the-image\n    subject: svcaal\n    \
         because: its files move with it by name\n  - warning: below-recommended-memory\n    \
         because: a router of little memory, measured enough\n  - warning: root-over-ssh\n    \
         because: the console is remote\n",
    )
    .expect("accepted");
    let refused = |read: Known| -> Vec<String> {
        warnings::said(&config, Vec::new(), Some(read))
            .into_iter()
            .map(|said| said.warning.text)
            .collect()
    };
    // `validate` reads the configuration: root over SSH, which nothing
    // raises, is refused, and what only the tree or the hardware shows is
    // left to what reads them.
    let validated = refused(Known::Configuration);
    assert_eq!(validated.len(), 1, "{validated:?}");
    assert!(validated[0].contains("\"root-over-ssh\""), "{validated:?}");
    // `build` reads its tree too.
    let built = refused(Known::Tree);
    assert_eq!(built.len(), 2, "{built:?}");
    assert!(
        built
            .iter()
            .any(|said| said.contains("\"account-id-held-by-the-image\" of \"svcaal\"")),
        "{built:?}"
    );
    // The hardware, read last, knows every one.
    assert_eq!(refused(Known::Hardware).len(), 3);
    // `validate`'s own path refuses what it knows, as the build does.
    let Err(Error::Unacknowledged(stopped)) = warnings::acknowledged(FILE, &config) else {
        panic!("a stale acknowledgement passes validate");
    };
    assert_eq!(stopped.findings.len(), 1, "{stopped}");
    assert_eq!(
        stopped.findings[0].warning.id(),
        "acknowledged-but-not-raised"
    );
    // And a project's, which `validate` alone answers: only of what the
    // configuration raises by itself.
    let unanswered = warnings::unanswered_by_the_project(
        "atomos.project.yaml",
        &config.acknowledge,
        &std::collections::BTreeSet::new(),
    );
    assert_eq!(unanswered.len(), 1, "{unanswered:?}");
    assert!(
        unanswered[0].text.contains("\"root-over-ssh\""),
        "{unanswered:?}"
    );
}

#[test]
#[should_panic(expected = "pool-without-integrity raised with subject None")]
fn a_finding_raised_without_the_subject_its_entry_has_is_a_fault() {
    // No acknowledgement could answer it: one of this entry names a pool.
    let config = alone("").expect("accepted");
    let raised = vec![Warning::new(&warnings::POOL_WITHOUT_INTEGRITY, "said")];
    let said = warnings::said(&config, raised, None);
    let _ = warnings::held(FILE, &config, &said);
}

#[test]
#[should_panic(expected = "root-over-ssh raised with subject Some(\"root\")")]
fn a_finding_raised_with_a_subject_its_entry_has_not_is_a_fault() {
    // No acknowledgement could answer it: one of this entry names none.
    let config = alone("").expect("accepted");
    let raised = vec![Warning::new(&warnings::ROOT_OVER_SSH, "said").of("root")];
    let said = warnings::said(&config, raised, None);
    let _ = warnings::held(FILE, &config, &said);
}

#[test]
fn a_held_entry_is_known_before_any_operation_and_an_operation_s_is_never_held() {
    for entry in warnings::CATALOGUE {
        // About the desired state: known by the configuration, the tree
        // built from it, or the hardware it is for.
        if matches!(entry.kind, warnings::Kind::Held | warnings::Kind::Refused) {
            assert!(entry.known < Known::Operation, "{}", entry.id);
        }
        assert_eq!(
            entry.known == Known::Hardware,
            entry.category == warnings::Category::Hardware,
            "{}",
            entry.id
        );
    }
}

#[test]
fn an_acknowledgement_is_refused_that_names_no_warning() {
    let said = refusal(&isolated(
        "acknowledge:\n  - warning: clients-isolated\n    because: the switch keeps them apart\n",
    ));
    assert!(
        said.contains("\"clients-isolated\" is no warning"),
        "{said}"
    );
    assert!(said.contains("acknowledge.warning"), "{said}");
}

#[test]
fn an_acknowledgement_of_a_warning_raised_no_more_is_refused_saying_why() {
    // The boot image's size, warned of while a machine's UKI could carry its
    // system: gone with the network boot (Q-404). And databases in memory,
    // warned of while a machine ran a PostgreSQL of its own: gone with it
    // (Q-362).
    for (id, decision) in [
        ("large-boot-image", "Q-404"),
        ("databases-in-memory", "Q-362"),
    ] {
        let said = expect_contradiction(&format!(
            "acknowledge:\n  - warning: {id}\n    because: it has 16 GiB of memory\n"
        ))
        .to_string();
        let raised = format!("\"{id}\" is raised no more");
        for part in [raised.as_str(), decision, "take the acknowledgement out"] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert!(warnings::entry(id).is_none());
    }
}

#[test]
fn what_the_operation_met_cannot_be_acknowledged() {
    // The owner's principle of 2026-12-20: an acknowledgement is for the
    // configuration's described desired state, never for what happens in
    // operation -- one build's archive, a key's days, a use of the recovery
    // key.
    for id in [
        "archive-not-asked",
        "recovery-key-used",
        "administrator-key-expiring",
        "not-tested",
        "vault-entry-unused",
    ] {
        let said = refusal(&isolated(&format!(
            "acknowledge:\n  - warning: {id}\n    because: the mirror is often down\n"
        )));
        assert!(said.contains("cannot be acknowledged"), "{id}: {said}");
        assert!(said.contains("about the operation"), "{id}: {said}");
        assert!(said.contains("acknowledge.warning"), "{said}");
    }
}

#[test]
fn information_and_an_error_cannot_be_acknowledged() {
    let said = refusal(&isolated(
        "acknowledge:\n  - warning: package-unit-disabled\n    because: the server runs by hand\n",
    ));
    assert!(said.contains("cannot be acknowledged"), "{said}");
    assert!(said.contains("it is information"), "{said}");
    assert!(said.contains("acknowledge.warning"), "{said}");
    let said = refusal(&isolated(
        "acknowledge:\n  - warning: acknowledged-but-not-raised\n    because: kept for later \
         on\n",
    ));
    assert!(said.contains("it is an error"), "{said}");
}

#[test]
fn a_subject_is_written_where_its_entry_has_one_and_nowhere_else() {
    let said = refusal(&isolated(
        "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: the switch keeps \
         every guest port apart\n",
    ));
    assert!(
        said.contains("raised once for each network, and the acknowledgement names none"),
        "{said}"
    );
    assert!(said.contains("write `subject:` beside it"), "{said}");
    let said = refusal(&isolated(&format!(
        "{}acknowledge:\n  - warning: root-over-ssh\n    subject: root\n    because: the key \
         is on a token\n",
        "ssh:\n  reachable_from: [lan]\n  users:\n    - user: root\n      keys: [generate]\n"
    )));
    assert!(
        said.contains("is raised once at most, and has no subject to name: \"root\""),
        "{said}"
    );
    assert!(said.contains("acknowledge.subject"), "{said}");
}

#[test]
fn an_acknowledgement_without_a_sentence_for_its_reason_is_refused() {
    for because in ["\"\"", "fine", "it is"] {
        let said = refusal(&isolated(&format!(
            "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    subject: lan\n    \
             because: {because}\n"
        )));
        assert!(said.contains("without a reason"), "{because}: {said}");
        assert!(said.contains("acknowledge.because"), "{said}");
    }
    // And `because` is not optional.
    assert!(
        on(
            ISOLATING,
            &isolated("acknowledge:\n  - warning: clients-isolated-on-a-wire\n    subject: lan\n")
        )
        .is_err()
    );
}

#[test]
fn a_finding_is_acknowledged_once_for_each_subject() {
    let twice = "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    subject: lan\n    \
                 because: the switch keeps them apart\n  - warning: clients-isolated-on-a-wire\n    \
                 subject: lan\n    because: and the other reason too\n";
    assert!(
        refusal(&isolated(twice))
            .contains("\"clients-isolated-on-a-wire\" of \"lan\" is acknowledged twice")
    );
    // Two subjects, two acknowledgements: each its own.
    let two = "acknowledge:\n  - warning: pool-without-integrity\n    subject: data\n    because: \
               the laptop has one disk\n  - warning: pool-without-integrity\n    subject: \
               scratch\n    because: nothing on it outlives a day\n";
    let config = isolating(&format!("{}{}{two}", isolated(""), TWO_POOLS));
    let said = warnings::said(&config, atomos_config::caveats::derive(&config), None);
    let pools: Vec<(Option<&str>, Option<&str>)> = said
        .iter()
        .filter(|said| said.warning.id() == "pool-without-integrity")
        .map(|said| (said.warning.subject.as_deref(), said.because.as_deref()))
        .collect();
    assert_eq!(
        pools,
        [
            (Some("data"), Some("the laptop has one disk")),
            (Some("scratch"), Some("nothing on it outlives a day"))
        ]
    );
}

/// Two pools of one disk each, each surviving none.
const TWO_POOLS: &str = "pools:\n  - name: data\n    disks: 1\n    holds: \
                         state\n    datasets:\n      - name: srv\n        path: /srv\n  - name: \
                         scratch\n    disks: 1\n    datasets:\n      - name: \
                         tmp\n        path: /scratch\n";

#[test]
fn an_acknowledgement_answers_its_own_subject_s_finding_and_no_other() {
    // The gap decision 0154 closes: one reason for one pool silenced every
    // pool's, a later one among them.
    let one = "acknowledge:\n  - warning: pool-without-integrity\n    subject: data\n    because: \
               the laptop has one disk\n";
    let config = isolating(&format!("{}{}{one}", isolated(""), TWO_POOLS));
    let Err(Error::Unacknowledged(refused)) = warnings::acknowledged(FILE, &config) else {
        panic!("the second pool's finding holds the build");
    };
    let pools: Vec<&warnings::Stopped> = refused
        .findings
        .iter()
        .filter(|stopped| stopped.warning.id() == "pool-without-integrity")
        .collect();
    assert_eq!(pools.len(), 1, "{refused}");
    assert_eq!(pools[0].warning.subject.as_deref(), Some("scratch"));
    let said = pools[0].to_string();
    for part in [
        "error[finding-not-acknowledged] gw.atomos.yaml: warning[pool-without-integrity] holds the \
         build until it is acknowledged",
        "acknowledge it in the machine's file",
        "         - warning: pool-without-integrity\n           subject: scratch\n           \
         because: <why it is right anyway>",
        "docs/warnings/pool-without-integrity.md",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

#[test]
fn a_written_weakening_holds_the_build_on_every_machine_until_acknowledged() {
    // Decision 0154: whatever the risk analysis weighs, a weakening written
    // in the file is held until the configuration acknowledges it with a
    // reason -- root over SSH from the LAN alone on a machine with no data
    // among them, which the weighing of M3.30 let build.
    for (id, blocks, source, field, line, subject) in [
        (
            "pool-without-integrity",
            LAN_AND_WAN,
            format!(
                "{GATEWAY}pools:\n  - name: data\n    disks: 1\n    \
                 datasets:\n      - name: srv\n        path: /srv\n"
            ),
            "pools.disks",
            11,
            Some("data"),
        ),
        (
            "pool-redundancy-lowered",
            "",
            "pools:\n  - name: data\n    disks: 3\n    survives: 1\n    datasets:\n      - \
             name: srv\n        path: /srv\n"
                .to_owned(),
            "pools.survives",
            4,
            Some("data"),
        ),
        (
            "pool-on-external-disks",
            "",
            "vault:\n  unlock: passphrase\npools:\n  - name: data\n    disks: 2\n    external: \
             true\n    encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n"
                .to_owned(),
            "pools.external",
            6,
            Some("data"),
        ),
        (
            "dns-without-dnssec",
            LAN_AND_WAN,
            format!("{GATEWAY}  dnssec: false\n"),
            "dns.dnssec",
            9,
            None,
        ),
        (
            "root-over-ssh",
            LAN_AND_WAN,
            format!(
                "{GATEWAY}ssh:\n  reachable_from: [lan]\n  users:\n    - user: root\n      \
                 keys: [generate]\n"
            ),
            "ssh.users.user",
            12,
            None,
        ),
    ] {
        let config = on(blocks, &source)
            .unwrap_or_else(|error| panic!("{id}: {}", atomos_error::said(&error)));
        let Err(Error::Unacknowledged(refused)) = warnings::acknowledged(FILE, &config) else {
            panic!("{id} builds unacknowledged");
        };
        let stopped = refused
            .findings
            .iter()
            .find(|stopped| stopped.warning.id() == id)
            .unwrap_or_else(|| panic!("{id} not held: {refused}"));
        let (at, location) = stopped.warning.at.clone().expect("at its line");
        assert_eq!((at.as_str(), location.line), (field, line), "{id}");
        assert_eq!(stopped.warning.subject.as_deref(), subject, "{id}");
        let subject =
            subject.map_or_else(String::new, |subject| format!("    subject: {subject}\n"));
        let acknowledged = format!(
            "{source}acknowledge:\n  - warning: {id}\n{subject}    because: this machine is right \
             anyway\n"
        );
        let config = on(blocks, &acknowledged).expect("acknowledged");
        let said = warnings::said(&config, warnings::of_the_configuration(&config), None);
        assert!(
            said.iter()
                .filter(|said| said.warning.id() == id)
                .all(|said| said.because.as_deref() == Some("this machine is right anyway")),
            "{id}: {said:?}"
        );
    }
}

#[test]
fn a_stop_is_refused_at_its_first_finding_s_field_or_at_acknowledge() {
    // What a page's fence names a refused configuration by: the field of
    // the first finding that holds it, and `acknowledge` where that finding
    // has no line of its own (decision 0154).
    let stopped = |warning: Warning| warnings::Stopped {
        path: FILE.to_owned(),
        warning,
        in_the_project: false,
    };
    let located = Warning::new(&warnings::DNS_WITHOUT_DNSSEC, "unchecked").at(
        "dns.dnssec",
        atomos_config::error::Location { line: 9, column: 3 },
    );
    let unlocated = Warning::new(&warnings::STATE_IN_MEMORY, "in memory");
    let first = warnings::Unacknowledged {
        findings: vec![stopped(located.clone()), stopped(unlocated.clone())],
    }
    .at();
    assert_eq!(first.field(), "dns.dnssec");
    let lineless = warnings::Unacknowledged {
        findings: vec![stopped(unlocated), stopped(located)],
    }
    .at();
    assert_eq!(lineless.field(), "acknowledge");
}

/// A public service on `wan`: the internet reaches the machine.
const PUBLIC: &str = "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    ports: \
                      [tcp/443]\n    reachable_from: [wan]\n";

#[test]
fn a_pool_without_redundancy_is_a_finding_only_where_the_risk_analysis_requires_it() {
    // Q-337, the owner's rule of 2026-12-20: a single office machine needs
    // no mirror, and a laptop of one disk could not have one; a machine
    // others depend on does.
    let pool = "pools:\n  - name: data\n    disks: 1\n    datasets:\n      - \
                name: srv\n        path: /srv\n";
    let office = alone(pool).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        atomos_config::caveats::derive(&office)
            .iter()
            .all(|warning| warning.id() != "pool-without-integrity")
    );
    let serving = on(LAN_AND_WAN, &format!("{GATEWAY}{PUBLIC}{pool}"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let raised = atomos_config::caveats::derive(&serving);
    let unrepaired = raised
        .iter()
        .find(|warning| warning.id() == "pool-without-integrity")
        .expect("raised");
    assert!(
        unrepaired.text.ends_with(
            "the risk analysis requires it to be redundant: the internet reaches service web, \
             which this file \
                        asked for on tcp/443; it serves lan; it hosts services"
        ),
        "{}",
        unrepaired.text
    );
    // A hub nobody else depends on is to be redundant for the backups it
    // holds, and says that, not that others depend on it.
    let hub = alone(&format!(
        "vault:\n  unlock: passphrase\n{}",
        pool.replace("disks: 1\n", "disks: 1\n    holds: backups\n")
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unrepaired = atomos_config::caveats::derive(&hub)
        .into_iter()
        .find(|warning| warning.id() == "pool-without-integrity")
        .expect("raised");
    assert!(
        unrepaired.text.ends_with(
            "the risk analysis requires it to be redundant: it holds its site's backups"
        ),
        "{}",
        unrepaired.text
    );
}

#[test]
fn data_nothing_backs_up_and_backups_held_once_are_findings_of_their_own() {
    let pool = "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
                path: /srv\n";
    let office = alone(pool).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let raised = atomos_config::caveats::derive(&office);
    let lost = raised
        .iter()
        .find(|warning| warning.id() == "data-without-backup")
        .expect("raised");
    assert_eq!(lost.entry.kind, warnings::Kind::Held);
    assert!(
        lost.text
            .starts_with("it keeps the pool data, and nothing backs it up"),
        "{}",
        lost.text
    );
    assert_eq!(
        lost.at
            .as_ref()
            .map(|(field, location)| (field.as_str(), location.line)),
        Some(("pools", 2))
    );
    // A machine with no pool keeps nothing to back up.
    assert!(
        atomos_config::caveats::derive(&alone("").expect("accepted"))
            .iter()
            .all(|warning| warning.id() != "data-without-backup")
    );
    // The hub holds its site's backups, the one copy of them.
    let hub = alone(&format!(
        "vault:\n  unlock: passphrase\n{}",
        pool.replace("disks: 2\n", "disks: 2\n    holds: backups\n")
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let raised = atomos_config::caveats::derive(&hub);
    assert!(
        raised
            .iter()
            .all(|warning| warning.id() != "data-without-backup")
    );
    let once = raised
        .iter()
        .find(|warning| warning.id() == "backups-held-once")
        .expect("raised");
    assert!(once.text.contains("(pools.holds, line 6)"), "{}", once.text);
}

#[test]
fn the_catalogue_s_page_names_each_warning_s_category_as_atomos_does() {
    // docs/warnings/README.md, a row for each finding: its identifier, its
    // category by the name atomos says it with, its title, its kind, and
    // the subject an acknowledgement of it names.
    let page = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/warnings/README.md"
    ))
    .expect("the catalogue's page");
    for entry in warnings::CATALOGUE {
        let row = format!(
            "| [`{id}`]({id}.md) | {} | {} | {} | {} |",
            entry.category,
            entry.title,
            entry.kind.word(),
            entry.subject.unwrap_or("--"),
            id = entry.id,
        );
        assert!(page.lines().any(|line| line == row), "no row {row}");
    }
}

/// A project whose `lan` keeps its clients apart, with `acknowledge` as
/// given: its router provides `lan` on a wire, and so raises
/// `clients-isolated-on-a-wire` at the project file's line.
fn isolated_in_a_project(acknowledge: &str) -> String {
    format!(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\n    isolation: clients\nmachines:\n  - name: gw\n    \
         instances: one\n{acknowledge}"
    )
}

/// The project's router, with `more` in its file -- after its resolvers,
/// which a line indented by two continues.
fn isolating_router(project: &str, more: &str) -> Result<Config, Error> {
    common::projects::machine(
        project,
        "gw",
        &format!(
            "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
             consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndns:\n  upstream: \
             [9.9.9.9, 149.112.112.112]\n{more}"
        ),
    )
}

const SWITCH: &str = "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    subject: lan\n    \
                      because: the switch keeps every port of the VLAN apart\n";

#[test]
fn the_project_acknowledges_a_warning_raised_at_its_own_lines() {
    let config = isolating_router(&isolated_in_a_project(SWITCH), "").expect("assembled");
    let raised = atomos_config::caveats::derive(&config);
    let clients = raised
        .iter()
        .find(|warning| warning.id() == "clients-isolated-on-a-wire")
        .expect("raised");
    assert!(warnings::of_the_project(&config, clients), "{clients:?}");
    assert_eq!(
        warnings::answered_by_the_project(&config, &raised),
        std::collections::BTreeSet::from([("clients-isolated-on-a-wire", Some("lan".to_owned()))])
    );
    let said = warnings::said(&config, raised, Some(Known::Configuration));
    assert_eq!(
        said.iter()
            .find(|said| said.warning.id() == "clients-isolated-on-a-wire")
            .and_then(|said| said.because.as_deref()),
        Some("the switch keeps every port of the VLAN apart")
    );
    // The project's acknowledgement is not the machine's: nothing is said of
    // it as unanswered by one machine's build, which knows only its own.
    assert!(
        said.iter()
            .all(|said| said.warning.id() != "acknowledged-but-not-raised"),
        "{said:?}"
    );
    // Without it, the same warning, said as one.
    let config = isolating_router(&isolated_in_a_project(""), "").expect("assembled");
    let said = warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(Known::Configuration),
    );
    assert!(said.iter().all(|said| said.because.is_none()), "{said:?}");
}

#[test]
fn the_project_does_not_acknowledge_what_a_machine_s_own_lines_raise() {
    // `dns.dnssec: false` is the router's line: the project's acknowledgement
    // answers nothing of it, so it holds the machine unacknowledged.
    let project = isolated_in_a_project(
        "acknowledge:\n  - warning: dns-without-dnssec\n    because: the plant's resolver signs \
         nothing at all\n",
    );
    let config = isolating_router(
        &project,
        "  dnssec: false\nacknowledge:\n  - warning: clients-isolated-on-a-wire\n    subject: \
         lan\n    because: the switch keeps them apart\n",
    )
    .expect("assembled");
    let raised = atomos_config::caveats::derive(&config);
    let dnssec = raised
        .iter()
        .find(|warning| warning.id() == "dns-without-dnssec")
        .expect("raised");
    assert!(!warnings::of_the_project(&config, dnssec), "{dnssec:?}");
    assert!(warnings::answered_by_the_project(&config, &raised).is_empty());
    let said = warnings::said(&config, raised, None);
    assert_eq!(
        said.iter()
            .find(|said| said.warning.id() == "dns-without-dnssec")
            .map(|said| said.because.as_deref()),
        Some(None),
        "{said:?}"
    );
    // And so it is unanswered, said with the project's file and its line.
    let unanswered = warnings::unanswered_by_the_project(
        "atomos.project.yaml",
        &config.project_acknowledge,
        &std::collections::BTreeSet::new(),
    );
    assert_eq!(unanswered.len(), 1, "{unanswered:?}");
    assert_eq!(unanswered[0].id(), "acknowledged-but-not-raised");
    for part in [
        "\"dns-without-dnssec\"",
        "atomos.project.yaml: acknowledge, line 17",
        "acknowledged in its file",
    ] {
        assert!(
            unanswered[0].text.contains(part),
            "{part}: {}",
            unanswered[0].text
        );
    }
    // Answered by a machine of the project, it is said no more.
    assert_eq!(
        warnings::unanswered_by_the_project(
            "atomos.project.yaml",
            &config.project_acknowledge,
            &std::collections::BTreeSet::from([("dns-without-dnssec", None)]),
        ),
        Vec::new()
    );
}

#[test]
fn a_machine_s_acknowledgement_answers_its_build_s_warnings_wherever_they_were_raised() {
    // A provider on a wire may answer for itself what the project raises.
    let config = isolating_router(
        &isolated_in_a_project(""),
        "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    subject: lan\n    because: \
         this router's switch keeps them apart\n",
    )
    .expect("assembled");
    let said = warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(Known::Configuration),
    );
    assert_eq!(
        said.iter()
            .find(|said| said.warning.id() == "clients-isolated-on-a-wire")
            .and_then(|said| said.because.as_deref()),
        Some("this router's switch keeps them apart")
    );
}

#[test]
fn the_project_s_acknowledgements_are_held_to_a_machine_s_rules() {
    let refused = |acknowledge: &str| {
        let error = atomos_config::project::read(
            "atomos.project.yaml",
            &isolated_in_a_project(acknowledge),
        )
        .expect_err("refused");
        assert!(
            error.to_string().starts_with("atomos.project.yaml:"),
            "{}",
            atomos_error::said(&error)
        );
        (common::refusals::refused_at(&error), error.to_string())
    };
    for (acknowledge, field, part) in [
        (
            "acknowledge:\n  - warning: clients-isolated\n    because: the switch keeps them apart\n",
            "acknowledge.warning",
            "is no warning atomos raises",
        ),
        (
            "acknowledge:\n  - warning: archive-not-asked\n    because: the mirror is often down\n",
            "acknowledge.warning",
            "cannot be acknowledged",
        ),
        (
            "acknowledge:\n  - warning: package-unit-disabled\n    because: the server runs by \
             hand\n",
            "acknowledge.warning",
            "it is information",
        ),
        (
            "acknowledge:\n  - warning: large-boot-image\n    because: it has much memory\n",
            "acknowledge.warning",
            "is raised no more",
        ),
        (
            "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    subject: lan\n    \
             because: it is\n",
            "acknowledge.because",
            "without a reason",
        ),
        (
            &format!(
                "{SWITCH}  - warning: clients-isolated-on-a-wire\n    subject: lan\n    because: and \
                 the other reason\n"
            ),
            "acknowledge.warning",
            "acknowledged twice",
        ),
        (
            "acknowledge:\n  - warning: root-over-ssh\n    because: the console is remote\n  - \
             warning: root-over-ssh\n    because: and the other reason\n",
            "acknowledge.warning",
            "\"root-over-ssh\" is acknowledged twice",
        ),
    ] {
        let (at, said) = refused(acknowledge);
        assert_eq!(at, field, "{said}");
        assert!(said.contains(part), "{part}: {said}");
    }
}

#[test]
fn every_finding_that_stops_a_command_is_said_at_once_a_blank_line_between_two() {
    // Decision 0154: a command stops naming every finding that holds it,
    // each said whole, one after the other, a blank line between.
    let stopped = |entry: &'static warnings::Entry, text: &str| warnings::Stopped {
        path: "gw.atomos.yaml".to_owned(),
        warning: Warning::new(entry, text),
        in_the_project: false,
    };
    let first = stopped(
        &warnings::UNBUILT_TPM_STAGING,
        "the vault is not sealed to the TPM",
    );
    let second = stopped(&warnings::UNBUILT_JOURNAL_SEALING, "not tamper-evident");
    let alone = warnings::Unacknowledged {
        findings: vec![first.clone()],
    }
    .to_string();
    assert_eq!(alone, first.to_string());
    let both = warnings::Unacknowledged {
        findings: vec![first.clone(), second.clone()],
    }
    .to_string();
    assert_eq!(both, format!("{first}\n\n{second}"));
    assert!(both.contains("unbuilt-tpm-staging"), "{both}");
    assert!(both.contains("unbuilt-journal-sealing"), "{both}");
}
