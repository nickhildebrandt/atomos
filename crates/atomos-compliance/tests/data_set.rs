// SPDX-License-Identifier: Apache-2.0

//! The one data set across its frameworks: a requirement in one row, every
//! decision a row names recorded, every claim a row names asked of a machine
//! of a reference project or of a fixture, every rule, crate and test a row
//! names in its registry, every gap said and carried by an open row of the
//! roadmap, and every row's words atomos's own.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use atomos_compliance::{
    Carrying, Claim, Crate, Decision, Framework, Requirement, RoadmapRow, Row, Rule, Standing,
    Test, annex_a, grundschutz, iec62443, nis2, rows,
};

/// The decisions' records and their index.
const DECISIONS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/decisions");

/// The roadmap.
const ROADMAP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/planning/roadmap.md"
);

/// The examples, the reference projects among them.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");

/// What atomos carries of `row`, or supplies to it; none for a row that
/// does not apply.
fn carrying(row: &Row) -> Option<&Carrying> {
    row.standing.carrying()
}

/// Verifies: REQ-COMPLIANCE-2. Technique: property (every row of every
/// framework). Oracle: invariant -- each requirement, by its framework and
/// identifier, is in one row of the one data set, and the data set is
/// each framework's rows, in [`Framework::ALL`]'s order.
///
/// Class: P.
#[test]
fn every_requirement_is_in_one_row_of_the_one_data_set() {
    let mut seen = BTreeSet::new();
    let mut frameworks = Vec::new();
    for row in rows() {
        let framework = row.requirement.framework();
        assert!(
            seen.insert((framework, row.requirement.identifier())),
            "{} {} twice",
            framework.word(),
            row.requirement.identifier()
        );
        if frameworks.last() != Some(&framework) {
            frameworks.push(framework);
        }
    }
    assert_eq!(frameworks, Framework::ALL);
    assert_eq!(
        seen.len(),
        annex_a::ROWS.len()
            + grundschutz::ROWS.len()
            + iec62443::SYSTEM_ROWS.len()
            + iec62443::ZONE_ROWS.len()
            + nis2::ROWS.len()
    );
    assert_eq!(
        Framework::ALL.map(Framework::word),
        [
            "ISO/IEC 27001:2022 Annex A",
            "BSI Grundschutz++",
            "IEC 62443-3-3:2013",
            "IEC 62443-3-2:2020",
            "NIS2 Article 21(2) and § 30 BSIG"
        ]
    );
}

/// The decisions the index `docs/decisions/README.md` lists, by number.
fn indexed() -> BTreeSet<u16> {
    let index = std::fs::read_to_string(Path::new(DECISIONS).join("README.md"))
        .unwrap_or_else(|error| panic!("the decisions' index: {}", atomos_error::said(&error)));
    index
        .lines()
        .filter_map(|line| line.strip_prefix("| ["))
        .filter_map(|line| line.get(..4)?.parse().ok())
        .collect()
}

/// Verifies: REQ-COMPLIANCE-5. Technique: exhaustive (every decision every
/// row names). Oracle: specification -- the decisions' index and their
/// records: a decision named is listed and has its record.
///
/// Class: P.
#[test]
fn every_decision_a_row_names_is_a_recorded_decision() {
    let indexed = indexed();
    let records: BTreeSet<String> = std::fs::read_dir(DECISIONS)
        .unwrap_or_else(|error| panic!("the decisions: {}", atomos_error::said(&error)))
        .filter_map(|entry| Some(entry.ok()?.file_name().to_str()?.get(..5)?.to_owned()))
        .collect();
    let named: BTreeSet<Decision> = rows()
        .filter_map(carrying)
        .flat_map(|carrying| carrying.decisions.iter().copied())
        .collect();
    assert!(named.len() > 50, "{named:?}");
    for decision in named {
        assert!(
            indexed.contains(&decision.number()),
            "{decision} is in no row of the index"
        );
        assert!(
            records.contains(&format!("{decision}-")),
            "{decision} has no record"
        );
    }
    assert_eq!(Decision(74).to_string(), "0074");
    assert_eq!(Decision(309).to_string(), "0309");
}

/// The roadmap's rows, each with its share done.
fn roadmap() -> BTreeMap<String, u8> {
    let text = std::fs::read_to_string(ROADMAP)
        .unwrap_or_else(|error| panic!("the roadmap: {}", atomos_error::said(&error)));
    text.lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.strip_prefix("| M")?.split(" | ").collect();
            let done = cells
                .get(cells.len().checked_sub(2)?)?
                .trim()
                .parse()
                .ok()?;
            Some((format!("M{}", cells.first()?.trim()), done))
        })
        .collect()
}

/// Verifies: REQ-COMPLIANCE-23, REQ-COMPLIANCE-6. Technique: exhaustive
/// (every row whose words name a row of the roadmap) and partition (ZCR 3,
/// whose conduits wait). Oracle: specification -- decision 0314: the
/// release document never states as present what is not built, so what a
/// row says waits names the row of the roadmap that brings it, not yet done.
///
/// Class: P.
#[test]
fn what_a_row_says_waits_names_its_open_row_of_the_roadmap() {
    let roadmap = roadmap();
    let mut waiting = Vec::new();
    for row in rows() {
        let Some(carrying) = carrying(row) else {
            continue;
        };
        for (_, after) in carrying
            .how
            .match_indices("roadmap M")
            .map(|(at, _)| carrying.how.split_at(at + "roadmap ".len()))
        {
            let id: String = after
                .chars()
                .take_while(|character| character.is_ascii_alphanumeric() || *character == '.')
                .collect();
            let id = id.trim_end_matches('.');
            let done = roadmap.get(id).unwrap_or_else(|| {
                panic!(
                    "{}: {id} is no row of the roadmap",
                    row.requirement.identifier()
                )
            });
            assert!(
                *done < 100,
                "{}: {id} is done",
                row.requirement.identifier()
            );
            waiting.push((row.requirement.identifier(), id.to_owned()));
        }
    }
    assert!(
        waiting.contains(&("ZCR 3".to_owned(), "M4.288".to_owned())),
        "ZCR 3's conduits wait on their row: {waiting:?}"
    );
}

/// Verifies: REQ-COMPLIANCE-6. Technique: exhaustive (every row carried in
/// part). Oracle: specification -- decision 0088: a gap is said, never
/// silent, and a row that closes it is a row of the roadmap not yet done.
///
/// Class: P.
#[test]
fn every_gap_is_said_and_its_closing_row_is_open_on_the_roadmap() {
    let roadmap = roadmap();
    assert!(roadmap.len() > 1000, "{}", roadmap.len());
    let mut closed_by = 0;
    for row in rows() {
        if let Standing::Partial {
            gap, closed_by: by, ..
        } = row.standing
        {
            assert!(
                gap.len() > 10,
                "{} says no gap",
                row.requirement.identifier()
            );
            assert!(
                !by.is_empty(),
                "{}: no row of the roadmap closes its gap",
                row.requirement.identifier()
            );
            for RoadmapRow(id) in by {
                let done = roadmap.get(*id).unwrap_or_else(|| {
                    panic!(
                        "{}: {id} is no row of the roadmap",
                        row.requirement.identifier()
                    )
                });
                assert!(
                    *done < 100,
                    "{}: {id} is done",
                    row.requirement.identifier()
                );
                closed_by += 1;
            }
        }
    }
    assert!(closed_by > 40, "{closed_by}");
}

/// The examples of `examples/` that are a project of their own.
const REFERENCE_PROJECTS: [&str; 5] = ["ci", "laptop-desktop", "lobby", "office", "studio"];

/// Every claim a machine of a reference project, or a fixture machine of
/// [`fixtures`], is asked.
static ASKED: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
    let mut asked = BTreeSet::new();
    for name in REFERENCE_PROJECTS {
        let directory = Path::new(EXAMPLES).join(name);
        let read = |file: &str| {
            std::fs::read_to_string(directory.join(file))
                .unwrap_or_else(|error| panic!("{name}/{file}: {}", atomos_error::said(&error)))
        };
        let project =
            atomos_config::project::read("atomos.project.yaml", &read("atomos.project.yaml"))
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let files = project
            .machines
            .iter()
            .map(|entry| {
                let file = entry.file();
                let machine =
                    atomos_config::project::image(&file, &read(&file)).unwrap_or_else(|error| {
                        panic!("{name}/{file}: {}", atomos_error::said(&error))
                    });
                (entry, file, machine)
            })
            .collect();
        let configs =
            atomos_config::project::assemble_every(&project, "atomos.project.yaml", files)
                .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        for (_, _, mut config) in configs {
            asked.extend(
                atomos_config::expectations::derive(&config)
                    .into_iter()
                    .map(|claim| claim.id),
            );
            // And as the project publishes to it, once an owner is
            // admitted (decision 0096): what a machine that takes updates
            // is asked besides.
            config.published = Some(atomos_config::schema::update::Published {
                project: project.name.value.clone(),
                at: atomos_config::error::Location { line: 1, column: 1 },
                administrators: Vec::new(),
                recovery: None,
                brake: atomos_brake::limits::Limits::default(),
                entries: atomos_brake::kept::Kept::default(),
            });
            asked.extend(
                atomos_config::expectations::derive(&config)
                    .into_iter()
                    .map(|claim| claim.id),
            );
        }
    }
    for config in fixtures() {
        asked.extend(
            atomos_config::expectations::derive(&config)
                .into_iter()
                .map(|claim| claim.id),
        );
    }
    asked
});

/// A test's Ed25519 key the build binds as the SSH host authority and as
/// the recovery key; public, as atomos-config's tests write it.
const AUTHORITY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILE4dtw96ltaO7nn+jhuuqRrzOYjYN6Ubyt7acsDA+l0";

/// A test's Ed25519 host key the project revokes.
const REVOKED: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp";

/// `key` read as an OpenSSH public key line.
fn key(line: &str) -> atomos_vault::administrator::PublicKey {
    atomos_vault::ssh::host_key(line)
        .unwrap_or_else(|error| panic!("{line}: {}", atomos_error::said(&error)))
}

/// The machine `source` on a project of `blocks`, its other choices
/// written as recommended.
fn on(blocks: &str, source: &str) -> atomos_config::schema::Config {
    atomos_config::recommended::on(blocks, source)
        .unwrap_or_else(|error| panic!("{source}: {}", atomos_error::said(&error)))
}

/// The machines the reference projects have none of, each as an
/// atomos-config test writes it: a router the internet reaches at a public
/// address, a gateway with a service narrowed to countries, a kiosk, a
/// wireless client, an SSH host with its host authority bound (once with
/// its certificate, once without), a machine a project publishes to that
/// ships its journal, a tunnel beside a wire, and a machine that installs
/// udisks. What the build binds from beside the project (decision 0268)
/// and a signed recovery block are set here, as atomos-config's own tests
/// set them.
fn fixtures() -> Vec<atomos_config::schema::Config> {
    let router = on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n  - name: uplink\n    internet: exposed\n",
        "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    address: 5.1.0.20/24\n    gateway: 5.1.0.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\nservices:\n  - name: web\n    command: [/usr/sbin/nginx]\n    speaks: [https]\n    reachable_from: [uplink]\n",
    );
    let narrowed = on(
        "domain: office.example.com\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: exposed\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: consumer\n    address: dhcp\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    - from: lan\n      to: wan\nservices:\n  - name: page\n    package: nginx\n    command: [/usr/sbin/nginx]\n    speaks: [http/8080]\n    reachable_from: [lan, wan]\n    countries: [DE, CH, AT]\n",
    );
    let kiosk = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  command: [/usr/bin/foot]\n  display: graphical\n  blank_after: 10min\n",
    )
    .unwrap_or_else(|error| panic!("the kiosk: {}", atomos_error::said(&error)));
    let wireless = on(
        "networks:\n  - name: office\n    internet: none\n    wifi:\n      ssid: Office\n      passphrase: vault:office-wifi\nsites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [wifi]\nnetworks:\n  - network: office\nvault:\n  unlock: passphrase\n",
    );
    let ssh = || {
        let mut ssh = on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n  - name: wan\n    internet: exposed\n",
            "vault:\n  unlock: passphrase\nusers:\n  - name: nick\n    service: false\n  - name: archivist\n    service: false\nnetworks:\n  - network: lan\n    role: provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nssh:\n  reachable_from: [lan]\n  users:\n    - user: nick\n      keys: [generate]\n",
        );
        ssh.ssh_hosts.authority = Some(key(AUTHORITY));
        ssh.ssh_hosts.revoked = vec![key(REVOKED)];
        ssh
    };
    let mut certified = ssh();
    certified.ssh_hosts.certificate = Some("ssh-ed25519-cert-v01@openssh.com AAAA".to_owned());
    let uncertified = ssh();
    let mut published = on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\ntime:\n  servers: [192.168.10.123]\ntelemetry:\n  to: https://telemetry.home.arpa\n",
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
    );
    // `updates` in a machine's file is refused where the project admits no
    // administrator, so it is read alone and set, as atomos-config's tests
    // do.
    published.updates =
        atomos_config::project::image("gw.atomos.yaml", "updates:\n  reachable_from: [lan]\n")
            .unwrap_or_else(|error| panic!("the updates: {}", atomos_error::said(&error)))
            .updates;
    published.published = Some(atomos_config::schema::update::Published {
        project: "gw".to_owned(),
        at: atomos_config::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        recovery: Some(atomos_config::schema::update::RecoveryKey {
            key: key(AUTHORITY),
            at: atomos_config::error::Location { line: 1, column: 1 },
        }),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    let tunnelled = on(
        "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: headquarters\n    vlan: 10\n    range: 192.168.10.0/24\n    wireguard:\n      peers:\n        - name: branch-office\n          address: 192.168.10.201\n          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        "networks:\n  - network: uplink\n  - network: headquarters\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    service: false\nvault:\n  unlock: passphrase\n",
    );
    // udisks, told to mount UDF read-only alone where a machine installs
    // it (decision 0203): no reference machine declares its package.
    let removable =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "packages:\n  - udisks2\n")
            .unwrap_or_else(|error| panic!("udisks: {}", atomos_error::said(&error)));
    vec![
        router,
        narrowed,
        kiosk,
        wireless,
        certified,
        uncertified,
        published,
        tunnelled,
        removable,
    ]
}

/// Verifies: REQ-COMPLIANCE-5. Technique: exhaustive (every claim every
/// row names). Oracle: specification -- the claims registry
/// (`atomos_config::expectations::derive`) over the reference projects'
/// machines and the fixture machines: a claim a row names is one a
/// machine is asked.
///
/// Class: P.
#[test]
fn every_claim_a_row_names_is_asked_of_a_reference_or_fixture_machine() {
    assert!(ASKED.len() > 100, "{}", ASKED.len());
    let named: BTreeSet<Claim> = rows()
        .filter_map(carrying)
        .flat_map(|carrying| carrying.claims.iter().copied())
        .collect();
    assert!(named.len() > 50, "{named:?}");
    // And every claim a mechanism of IEC 62443 is shown by in a zone.
    let named: BTreeSet<Claim> = named
        .into_iter()
        .chain(
            iec62443::Mechanism::ALL
                .into_iter()
                .filter_map(|mechanism| match mechanism.evidence() {
                    iec62443::Evidence::Claimed(claim)
                    | iec62443::Evidence::EveryPool(claim)
                    | iec62443::Evidence::UnlessWireless(claim) => Some(claim),
                    iec62443::Evidence::Provided | iec62443::Evidence::Attached => None,
                })
                .chain([iec62443::POOL]),
        )
        .collect();
    let unasked: Vec<&str> = named
        .iter()
        .filter(|claim| !ASKED.iter().any(|id| claim.names(id)))
        .map(|claim| claim.0)
        .collect();
    assert!(
        unasked.is_empty(),
        "asked of no reference machine: {unasked:?}"
    );
}

/// Verifies: REQ-COMPLIANCE-5. Technique: boundary (the stem's end at a
/// separator, at a letter, the identifier itself, longer, shorter).
/// Oracle: specification -- a stem names an identifier up to a
/// parameter's start, never a longer word.
///
/// Class: P.
#[test]
fn a_claim_s_stem_names_its_identifiers_and_no_longer_word() {
    for (stem, id) in [
        ("ssh:ciphers", "ssh:ciphers"),
        ("firewall:port/", "firewall:port/lan/22"),
        ("files:mode", "files:mode/etc/motd"),
        ("updates:brake_", "updates:brake_counted"),
        ("base:", "base:kernel"),
    ] {
        assert!(Claim(stem).names(id), "{stem} {id}");
    }
    for (stem, id) in [
        ("ssh:key", "ssh:keys"),
        ("ssh:ciphers", "ssh:cipher"),
        ("firewall:port/", "firewall:ports"),
        ("dns:validates", "dns:validated"),
        ("updates:hardware", "updates:hardware_disks"),
        ("updates:receiver", "updates:receiver_confined"),
        ("ssh:key", "ssh:key-root"),
    ] {
        assert!(!Claim(stem).names(id), "{stem} {id}");
    }
}

/// Verifies: REQ-COMPLIANCE-9, REQ-COMPLIANCE-6. Technique: exhaustive
/// (every row). Oracle: specification -- what each standing says: how
/// atomos carries it, its gap, or why it does not apply, as sentences of
/// ASCII English; an organisational row's words only where atomos supplies
/// something.
///
/// Class: P.
#[test]
fn every_row_says_in_sentences_what_its_standing_asks() {
    let sentence = |text: &str| {
        text.is_ascii()
            && text.starts_with(|first: char| first.is_ascii_alphanumeric())
            && text.ends_with(['.', ')'])
            && !text.contains("  ")
    };
    let mut standings = BTreeMap::new();
    for row in rows() {
        let id = row.requirement.identifier();
        let kind = match row.standing {
            Standing::Implemented(carrying) => {
                assert!(sentence(carrying.how), "{id}: {:?}", carrying.how);
                "implemented"
            }
            Standing::Partial { carrying, gap, .. } => {
                assert!(sentence(carrying.how) && sentence(gap), "{id}");
                "partial"
            }
            Standing::Organisational(carrying) => {
                let supplies = !carrying.decisions.is_empty()
                    || !carrying.claims.is_empty()
                    || !carrying.rules.is_empty()
                    || !carrying.code.is_empty()
                    || !carrying.tests.is_empty();
                assert!(
                    carrying.how.is_empty() && !supplies || sentence(carrying.how),
                    "{id}: {:?}",
                    carrying.how
                );
                "organisational"
            }
            Standing::NotApplicable { reason } => {
                assert!(sentence(reason), "{id}");
                "not applicable"
            }
        };
        *standings
            .entry((row.requirement.framework(), kind))
            .or_insert(0_usize) += 1;
        if let Requirement::AnnexA(control) = row.requirement {
            assert!(
                control.title.is_ascii() && !control.title.ends_with('.'),
                "{id}"
            );
        }
        // A title where the data set may hold one, and none of the
        // Grundschutz++ catalogue's licensed text (REQ-COMPLIANCE-9).
        assert_eq!(
            row.requirement.title().is_none(),
            row.requirement.framework() == Framework::GrundschutzPlusPlus,
            "{id}"
        );
    }
    assert!(
        standings.contains_key(&(Framework::Iso27001AnnexA, "implemented")),
        "{standings:?}"
    );
    assert!(
        standings.contains_key(&(Framework::GrundschutzPlusPlus, "partial")),
        "{standings:?}"
    );
}

/// The specification's pages.
const SPECIFICATION: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/specification");

/// The workspace's manifest, which names its members.
const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");

/// The workspace's crates, a directory each.
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// Every rule, crate and test the rows name, each kind's own.
fn named<T: Ord + Copy + 'static>(of: impl Fn(&Carrying) -> &'static [T]) -> BTreeSet<T> {
    rows()
        .filter_map(carrying)
        .flat_map(|carrying| of(carrying).iter().copied())
        .collect()
}

/// The requirements `docs/specification` states, by identifier, as the
/// specification's one reader reads them
/// (`atomos_conformance::specification::requirements`).
fn specified() -> BTreeSet<String> {
    let pages = std::fs::read_dir(Path::new(SPECIFICATION))
        .unwrap_or_else(|error| panic!("the specification: {}", atomos_error::said(&error)));
    let mut tree = atomos_conformance::Tree::new();
    for page in pages {
        let path = page.expect("a page").path();
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
        let name = path.file_name().expect("a page's name").to_string_lossy();
        tree.insert(format!("docs/specification/{name}"), bytes);
    }
    atomos_conformance::specification::requirements(&tree)
        .into_iter()
        .map(|requirement| requirement.id)
        .collect()
}

/// The workspace's members by their packages' names, found as Cargo finds
/// them (`atomos_cargo_workspace::members`) and each named by its manifest.
fn members() -> BTreeSet<String> {
    let read = |path: &Path| {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
        atomos_cargo_workspace::manifest::read(&text)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
    };
    let root = Path::new(CRATES)
        .parent()
        .expect("the members' folder is beneath the root");
    let workspace = read(Path::new(WORKSPACE));
    atomos_cargo_workspace::members::found(root, &workspace)
        .unwrap_or_else(|error| panic!("the members: {}", atomos_error::said(&error)))
        .into_iter()
        .filter_map(|member| read(&root.join(member).join("Cargo.toml")).name)
        .collect()
}

/// Verifies: REQ-COMPLIANCE-26. Technique: exhaustive (every rule a row
/// names). Oracle: specification -- `docs/specification`, decision 0259's
/// one place a requirement of atomos is stated, by its identifier.
///
/// Class: P.
#[test]
fn every_rule_a_row_names_is_a_requirement_of_the_specification() {
    let specified = specified();
    assert!(
        specified.contains("REQ-COMPLIANCE-1"),
        "{}",
        specified.len()
    );
    let named = named(|carrying| carrying.rules);
    assert!(!named.is_empty());
    for Rule(rule) in named {
        assert!(specified.contains(rule), "{rule} is stated nowhere");
    }
}

/// Verifies: REQ-COMPLIANCE-26. Technique: exhaustive (every crate a row
/// names). Oracle: specification -- the workspace's members as Cargo
/// finds them, each its package by name.
///
/// Class: P.
#[test]
fn every_crate_a_row_names_is_a_member_of_the_workspace() {
    let members = members();
    assert!(members.contains("atomos-compliance"), "{members:?}");
    let named = named(|carrying| carrying.code);
    assert!(!named.is_empty());
    for Crate(name) in named {
        assert!(members.contains(name), "{name} is no member");
    }
}

/// The file of a test named `<crate>/<lib|test>/<target>/<its full name>`
/// and the function's name: `tests/<target>.rs` for a test target, and for
/// the library the module its path names up to its `tests` module.
fn test_file(name: &str) -> (std::path::PathBuf, &str) {
    let mut parts = name.splitn(4, '/');
    let (Some(package), Some(kind), Some(target), Some(full)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        panic!("{name} is no test's name");
    };
    let crate_directory = Path::new(CRATES).join(package);
    let path: Vec<&str> = full.split("::").collect();
    let function = path.last().copied().expect("a function");
    let file = match kind {
        "test" => crate_directory.join("tests").join(format!("{target}.rs")),
        "lib" => {
            let modules: Vec<&str> = path
                .iter()
                .copied()
                .take_while(|segment| *segment != "tests")
                .collect();
            let stem = crate_directory.join("src").join(modules.join("/"));
            let flat = stem.with_extension("rs");
            if modules.is_empty() {
                crate_directory.join("src").join("lib.rs")
            } else if flat.is_file() {
                flat
            } else {
                stem.join("mod.rs")
            }
        }
        other => panic!("{name}: no kind {other}"),
    };
    (file, function)
}

/// Verifies: REQ-COMPLIANCE-26. Technique: exhaustive (every test a row
/// names). Oracle: specification -- decision 0259: a test names the
/// requirement it verifies on a `Verifies:` line of its doc comment.
///
/// Class: P.
#[test]
fn every_test_a_row_names_is_a_test_that_names_what_it_verifies() {
    let named = named(|carrying| carrying.tests);
    assert!(!named.is_empty());
    for Test(name) in named {
        let (file, function) = test_file(name);
        let text = std::fs::read_to_string(&file).unwrap_or_else(|error| {
            panic!("{name}: {}: {}", file.display(), atomos_error::said(&error))
        });
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|line| line.trim_start().starts_with(&format!("fn {function}(")))
            .unwrap_or_else(|| panic!("{name}: no fn {function} in {}", file.display()));
        let comment: Vec<&str> = lines[..at]
            .iter()
            .rev()
            .map(|line| line.trim_start())
            .skip_while(|line| line.starts_with("#["))
            .take_while(|line| line.starts_with("///") || line.starts_with("#["))
            .collect();
        assert!(
            comment
                .iter()
                .any(|line| line.starts_with("/// Verifies: ")),
            "{name}: no Verifies: line"
        );
    }
    assert_eq!(
        test_file("atomos-ruleset/test/proof/the_router_as_written_is_proved").1,
        "the_router_as_written_is_proved"
    );
}
