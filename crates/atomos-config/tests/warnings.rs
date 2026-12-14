// SPDX-License-Identifier: Apache-2.0

//! The warnings catalogue against a configuration (decision 0042, Q-225): a
//! warning acknowledged by its identifier with a reason is said as
//! acknowledged, and an acknowledgement is refused that names no warning,
//! one that cannot be acknowledged, one twice, or gives no reason.

mod common;

use atomos_config::error::Error;
use atomos_config::schema::Config;
use atomos_config::warnings::{self, Warning};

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
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_journal::said(&error)))
}

#[test]
fn a_warning_acknowledged_with_a_reason_is_said_as_acknowledged() {
    let config = isolating(&isolated(
        "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: the switch keeps \
         every guest port apart\n",
    ));
    // The one warning acknowledged; beside it, what a provider of a
    // project is warned of besides -- its root not made yet -- as it is.
    let said = warnings::said(&config, atomos_config::caveats::derive(&config), true);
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
    let said = warnings::said(&config, atomos_config::caveats::derive(&config), true);
    assert_eq!(isolated_said(&said), [None]);
}

#[test]
fn an_acknowledgement_nothing_answers_is_a_warning_once_every_warning_is_known() {
    let config = alone(
        "acknowledge:\n  - warning: raw-image-is-only-the-esp\n    because: it is a boot stick \
         and nothing more\n",
    )
    .expect("accepted");
    let said = warnings::said(&config, Vec::new(), true);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].warning.id(), "acknowledged-but-not-raised");
    assert!(
        said[0].warning.text.contains("line 2"),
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
    // system: gone with the network boot (Q-404).
    let said = expect_contradiction(
        "acknowledge:\n  - warning: large-boot-image\n    because: it has 16 GiB of memory\n",
    )
    .to_string();
    for part in [
        "\"large-boot-image\" is raised no more",
        "Q-404",
        "take the acknowledgement out",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(warnings::entry("large-boot-image").is_none());
}

#[test]
fn what_is_about_one_build_cannot_be_acknowledged() {
    let said = refusal(&isolated(
        "acknowledge:\n  - warning: archive-not-asked\n    because: the mirror is often down\n",
    ));
    assert!(said.contains("cannot be acknowledged"), "{said}");
    assert!(said.contains("security"), "{said}");
}

#[test]
fn a_notice_warns_of_nothing_and_cannot_be_acknowledged() {
    let said = refusal(&isolated(
        "acknowledge:\n  - warning: package-unit-disabled\n    because: the server runs by hand\n",
    ));
    assert!(said.contains("cannot be acknowledged"), "{said}");
    assert!(said.contains("it is a notice"), "{said}");
    assert!(said.contains("acknowledge.warning"), "{said}");
}

#[test]
fn an_acknowledgement_without_a_sentence_for_its_reason_is_refused() {
    for because in ["\"\"", "fine", "it is"] {
        let said = refusal(&isolated(&format!(
            "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: {because}\n"
        )));
        assert!(said.contains("without a reason"), "{because}: {said}");
        assert!(said.contains("acknowledge.because"), "{said}");
    }
    // And `because` is not optional.
    assert!(
        on(
            ISOLATING,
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
    assert!(refusal(&isolated(twice)).contains("acknowledged twice"));
}

#[test]
fn databases_are_warned_of_where_no_pool_keeps_them() {
    // Q-172: on a machine with no pool PostgreSQL runs in memory, and every
    // reboot begins with its databases empty -- said; on one with a pool it
    // keeps them there, and there is nothing to say.
    let postgres = "postgres:\n  databases:\n    - name: notes\n";
    let warned = |source: &str| -> Vec<String> {
        let config = alone(source).expect("accepted");
        atomos_config::caveats::derive(&config)
            .iter()
            .filter(|warning| warning.id() == "databases-in-memory")
            .map(|warning| warning.text.clone())
            .collect()
    };
    let in_memory = warned(postgres);
    assert_eq!(in_memory.len(), 1, "{in_memory:?}");
    assert!(
        in_memory[0].contains("keeps notes in memory"),
        "{in_memory:?}"
    );
    let pooled = format!(
        "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      - \
         name: srv\n        path: /srv\n{postgres}"
    );
    assert_eq!(warned(&pooled), Vec::<String>::new());
}

#[test]
fn a_setting_that_weakens_the_machine_builds_only_acknowledged() {
    // Rule 3.1 of round 15: each of these is a build error at its setting
    // until the configuration acknowledges it, with a reason -- where the
    // factors on its own path weigh enough (M3.30), as each here does.
    for (id, blocks, source, field, line) in [
        (
            "pool-without-integrity",
            "",
            "pools:\n  - name: data\n    disks: 1\n    mirrored: \
             false\n    datasets:\n      - name: srv\n        path: /srv\n"
                .to_owned(),
            "pools.mirrored",
            4,
        ),
        (
            "pool-on-external-disks",
            "",
            "pools:\n  - name: data\n    disks: 2\n    external: true\n    \
             datasets:\n      - name: srv\n        path: /srv\n"
                .to_owned(),
            "pools.external",
            4,
        ),
        (
            "dns-without-dnssec",
            LAN_AND_WAN,
            format!("{GATEWAY}  dnssec: false\n{PUBLIC}"),
            "dns.dnssec",
            9,
        ),
        (
            "root-over-ssh",
            LAN_AND_WAN,
            format!(
                "{GATEWAY}ssh:\n  reachable_from: [lan, wan]\n  users:\n    - user: root\n      \
                 keys: [generate]\n"
            ),
            "ssh.users.user",
            12,
        ),
    ] {
        let config = on(blocks, &source)
            .unwrap_or_else(|error| panic!("{id}: {}", atomos_journal::said(&error)));
        let Err(Error::Invalid(refused)) = warnings::weakening(FILE, &config) else {
            panic!("{id} builds unacknowledged");
        };
        assert_eq!(refused.field, field, "{id}");
        assert_eq!(refused.location.line, line, "{id}");
        assert!(refused.expected.contains(id), "{id}: {}", refused.expected);
        let acknowledged = format!(
            "{source}acknowledge:\n  - warning: {id}\n    because: this machine is right anyway\n"
        );
        let config = on(blocks, &acknowledged).expect("acknowledged");
        warnings::weakening(FILE, &config)
            .unwrap_or_else(|error| panic!("{id}: {}", atomos_journal::said(&error)));
    }
}

/// A public service on `wan`: the internet reaches the machine.
const PUBLIC: &str = "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    ports: \
                      [tcp/443]\n    reachable_from: [wan]\n";

#[test]
fn where_its_own_path_weighs_little_a_weakening_setting_is_a_warning_and_says_why() {
    // Q-338, M3.30: weighed by the factors on its own path, never by the
    // machine's level -- root over SSH from the LAN alone, on a machine
    // with a public service, is not required.
    let source = format!(
        "{GATEWAY}ssh:\n  reachable_from: [lan]\n  users:\n    - user: root\n      keys: \
         [generate]\n{PUBLIC}"
    );
    let config =
        on(LAN_AND_WAN, &source).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    warnings::weakening(FILE, &config)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let root = atomos_config::caveats::derive(&config)
        .into_iter()
        .find(|warning| warning.id() == "root-over-ssh")
        .expect("still said");
    assert!(!root.weakens());
    assert!(
        root.text.ends_with(
            "a warning, not required, here: SSH is reached from networks of the machine's own \
             alone; it keeps no data an image does not make again"
        ),
        "{}",
        root.text
    );
    // Acknowledged all the same: carried, and said to be no longer needed.
    let acknowledged = on(
        LAN_AND_WAN,
        &format!(
            "{source}acknowledge:\n  - warning: root-over-ssh\n    because: this machine is \
             right anyway\n"
        ),
    )
    .expect("acknowledged");
    let said = warnings::said(
        &acknowledged,
        atomos_config::caveats::derive(&acknowledged),
        false,
    );
    let root = said
        .iter()
        .find(|said| said.warning.id() == "root-over-ssh")
        .expect("said");
    assert_eq!(
        root.because.as_deref(),
        Some("this machine is right anyway -- acknowledged, but not required at this risk")
    );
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
            entry.category,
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

#[test]
fn a_pool_on_disks_anybody_can_take_out_is_a_warning_where_it_is_encrypted() {
    // Q-370, Q-338: a disk carried away, or a copy put in its place, holds
    // nothing the vault's key does not open -- so an encrypted pool's is a
    // warning, not required; a pool that says nothing raises none.
    let pool = |more: &str| {
        format!(
            "vault:\n  unlock: passphrase\npools:\n  - name: data\n    \
             disks: 2\n{more}    datasets:\n      - name: srv\n        path: /srv\n"
        )
    };
    let raised = |source: &str| {
        let config =
            alone(source).unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        warnings::weakening(FILE, &config)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        atomos_config::caveats::derive(&config)
            .into_iter()
            .filter(|warning| warning.id() == "pool-on-external-disks")
            .collect::<Vec<_>>()
    };
    let encrypted = raised(&pool("    encrypted: true\n    external: true\n"));
    assert_eq!(encrypted.len(), 1, "{encrypted:?}");
    assert!(!encrypted[0].weakens());
    assert!(
        encrypted[0].text.contains("carry a member away")
            && encrypted[0]
                .text
                .contains("it is encrypted, which counts one less"),
        "{}",
        encrypted[0].text
    );
    assert_eq!(raised(&pool("    encrypted: true\n")), []);
    assert_eq!(
        raised(&pool("    encrypted: true\n    external: false\n")),
        []
    );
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

const SWITCH: &str = "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: the \
                      switch keeps every port of the VLAN apart\n";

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
        std::collections::BTreeSet::from(["clients-isolated-on-a-wire"])
    );
    let said = warnings::said(&config, raised, true);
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
    let said = warnings::said(&config, atomos_config::caveats::derive(&config), true);
    assert!(said.iter().all(|said| said.because.is_none()), "{said:?}");
}

#[test]
fn the_project_does_not_acknowledge_what_a_machine_s_own_lines_raise() {
    // `dns.dnssec: false` is the router's line: the project's acknowledgement
    // answers nothing of it, so it weakens the machine unacknowledged.
    let project = isolated_in_a_project(
        "acknowledge:\n  - warning: dns-without-dnssec\n    because: the plant's resolver signs \
         nothing at all\n",
    );
    let config = isolating_router(
        &project,
        "  dnssec: false\nacknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: \
         the switch keeps them apart\n",
    )
    .expect("assembled");
    let raised = atomos_config::caveats::derive(&config);
    let dnssec = raised
        .iter()
        .find(|warning| warning.id() == "dns-without-dnssec")
        .expect("raised");
    assert!(!warnings::of_the_project(&config, dnssec), "{dnssec:?}");
    assert!(warnings::answered_by_the_project(&config, &raised).is_empty());
    let said = warnings::said(&config, raised, false);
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
            &std::collections::BTreeSet::from(["dns-without-dnssec"]),
        ),
        Vec::new()
    );
}

#[test]
fn a_machine_s_acknowledgement_answers_its_build_s_warnings_wherever_they_were_raised() {
    // A provider on a wire may answer for itself what the project raises.
    let config = isolating_router(
        &isolated_in_a_project(""),
        "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: this router's \
         switch keeps them apart\n",
    )
    .expect("assembled");
    let said = warnings::said(&config, atomos_config::caveats::derive(&config), true);
    assert_eq!(
        said[0].because.as_deref(),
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
            atomos_journal::said(&error)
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
            "it is a notice",
        ),
        (
            "acknowledge:\n  - warning: large-boot-image\n    because: it has much memory\n",
            "acknowledge.warning",
            "is raised no more",
        ),
        (
            "acknowledge:\n  - warning: clients-isolated-on-a-wire\n    because: it is\n",
            "acknowledge.because",
            "without a reason",
        ),
        (
            &format!(
                "{SWITCH}  - warning: clients-isolated-on-a-wire\n    because: and the other reason\n"
            ),
            "acknowledge.warning",
            "acknowledged twice",
        ),
    ] {
        let (at, said) = refused(acknowledge);
        assert_eq!(at, field, "{said}");
        assert!(said.contains(part), "{part}: {said}");
    }
}
