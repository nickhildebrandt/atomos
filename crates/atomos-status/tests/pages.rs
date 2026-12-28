// SPDX-License-Identifier: Apache-2.0

//! The pages and the JSON of `atomos status`, approved: a laptop where all
//! is well, and a file server with faults, warnings and an unreadable
//! source, each read as a person and as root, at 80 and 120 columns; a
//! category's page, an item's page with what to do, and the JSON. Blessed
//! with `ATOMOS_BLESS=1` (CONTRIBUTING §5d rule 32).

mod common;

use std::path::PathBuf;
use std::time::Duration;

use atomos_catalogue::status::{Category, Verdict};
use atomos_status::table::{
    self, BACKUP, BACKUP_COPIES, BACKUP_JOURNAL, BACKUP_RESTORE, HARDWARE, HEALTH, HEALTH_UNITS,
    IMAGE, ItemId, MACHINE, MACHINE_PLACE, MESSAGES, NETWORK, PEOPLE, PROJECT, SECURITY,
    SECURITY_CERTIFICATES, SERVICES, STORAGE, STORAGE_POOL, Spec, TIME, UPDATE,
};
use atomos_status::{
    Absence, Agent, Detail, Fact, Item, Reading, Status, Tier, Unreadable, Value, Via,
    category_page, first_page, item_page, json,
};

use common::{Stating, ago, item, now, read};

fn name(term: &'static str, value: &str) -> Fact {
    Fact {
        term: term.into(),
        value: Value::Name(value.to_owned()),
    }
}

fn word(term: &'static str, value: &'static str) -> Fact {
    Fact {
        term: term.into(),
        value: Value::Word(value.into()),
    }
}

fn count(term: &'static str, value: u64) -> Fact {
    Fact {
        term: term.into(),
        value: Value::Count(value),
    }
}

fn fine(spec: &'static Spec, facts: Vec<Fact>) -> Item {
    common::said(spec, &read(facts))
}

/// A laptop where every item is fine, and the restore known elsewhere.
fn laptop(tier: Tier) -> Status {
    Status {
        via: Via::Here,
        machine: "laptop".to_owned(),
        version: "20261223t0130z".to_owned(),
        tier,
        at: now(),
        agent: Agent::Answered,
        items: vec![
            fine(
                &MACHINE,
                vec![word("role", "laptop"), word("installed", "yes")],
            ),
            fine(&MACHINE_PLACE, vec![name("site", "berlin")]),
            fine(
                &IMAGE,
                vec![
                    name("version", "20261223t0130z"),
                    word("secure boot", "on"),
                    Fact {
                        term: "up".into(),
                        value: Value::Duration(Duration::from_hours(3 * 24 + 2)),
                    },
                ],
            ),
            fine(&UPDATE, vec![word("newest", "running")]),
            fine(
                &PROJECT,
                vec![count("claims holding", 214), count("running changes", 0)],
            ),
            fine(
                &HEALTH,
                vec![word("systemd", "running"), count("failed units", 0)],
            ),
            fine(
                &NETWORK,
                vec![count("networks up", 1), word("internet", "reachable")],
            ),
            fine(
                &TIME,
                vec![
                    word("clock", "synchronised"),
                    Fact {
                        term: "offset".into(),
                        value: Value::Duration(Duration::from_micros(400)),
                    },
                ],
            ),
            fine(&SECURITY, vec![word("vault", "opened by the TPM")]),
            fine(
                &STORAGE,
                vec![
                    count("pools", 1),
                    Fact {
                        term: "used".into(),
                        value: Value::Ratio {
                            part: 12,
                            whole: 100,
                        },
                    },
                ],
            ),
            fine(&BACKUP, vec![name("last copy", "5 h ago")]),
            item(
                &BACKUP_RESTORE,
                "",
                &Reading::Absent(Absence {
                    because: "a restore is tested where the copies are".into(),
                    look: "atomos status on the backup hub".to_owned(),
                }),
                Verdict::Fine,
            ),
            fine(&PEOPLE, vec![count("sessions", 1)]),
            fine(&HARDWARE, vec![count("devices well", 9)]),
            fine(&MESSAGES, vec![count("errors in a day", 0)]),
        ],
    }
}

/// The degraded pool `tank`, its details at both tiers, and the backup that
/// depends on it.
fn pool() -> Item {
    item(
        &STORAGE_POOL,
        "tank",
        &read(vec![
            word("state", "degraded"),
            Fact {
                term: "used".into(),
                value: Value::Ratio {
                    part: 83,
                    whole: 100,
                },
            },
            count("disks faulted", 1),
            word("resilver", "not started"),
        ]),
        Verdict::Fault,
    )
    .with_details(vec![
        Detail {
            fact: name("disk", "slot 4: 112 read errors"),
            tier: Tier::Anyone,
        },
        Detail {
            fact: name("permanent errors", "/srv/files/report.ods"),
            tier: Tier::Root,
        },
        Detail {
            fact: Fact {
                term: "size".into(),
                value: Value::Bytes(8_026_324_992_000),
            },
            tier: Tier::Anyone,
        },
    ])
    .with_dependents(vec![
        ItemId::about(&BACKUP_COPIES, "offsite").expect("a backup"),
    ])
}

/// A file server with a degraded pool, a failed unit, a late backup, an
/// expiring certificate and an unreadable hardware collector; its agent
/// answered.
fn server(tier: Tier) -> Status {
    Status {
        via: Via::Report {
            on: "workstation".to_owned(),
        },
        machine: "store".to_owned(),
        version: "20261216t0200z".to_owned(),
        tier,
        at: now(),
        agent: Agent::Answered,
        items: vec![
            fine(&MACHINE, vec![word("role", "file and database server")]),
            fine(&MACHINE_PLACE, vec![name("site", "berlin")]),
            fine(
                &IMAGE,
                vec![name("version", "20261216t0200z"), word("secure boot", "on")],
            ),
            item(
                &UPDATE,
                "",
                &Reading::Read {
                    value: vec![name("offered", "20261223t0130z"), word("taken", "no")],
                    at: ago(5),
                    as_of: Some(ago(7_200)),
                },
                Verdict::Warning,
            ),
            fine(&PROJECT, vec![count("claims holding", 198)]),
            item(
                &HEALTH,
                "",
                &read(vec![count("failed units", 1)]),
                Verdict::Fault,
            ),
            item(
                &HEALTH_UNITS,
                "atomos-backup-offsite.service",
                &read(vec![word("state", "failed"), name("since", "11:52")]),
                Verdict::Fault,
            ),
            fine(&SERVICES, vec![name("offered", "SMB, PostgreSQL, SSH")]),
            fine(
                &NETWORK,
                vec![
                    count("networks up", 1),
                    Fact {
                        term: "link".into(),
                        value: Value::BytesPerSecond(1_250_000_000),
                    },
                ],
            ),
            fine(&TIME, vec![word("clock", "synchronised")]),
            fine(&SECURITY, vec![word("secure boot", "on")]),
            item(
                &SECURITY_CERTIFICATES,
                "files.example.org",
                &read(vec![Fact {
                    term: "expires in".into(),
                    value: Value::Duration(Duration::from_hours(21 * 24)),
                }]),
                Verdict::Warning,
            ),
            fine(&STORAGE, vec![count("pools", 1)]),
            pool(),
            fine(&BACKUP, vec![count("backups", 1)]),
            item(
                &BACKUP_COPIES,
                "offsite",
                &read(vec![Fact {
                    term: "last good copy".into(),
                    value: Value::Moment(ago(3 * 86_400)),
                }]),
                Verdict::Fault,
            ),
            common::said(
                &BACKUP_JOURNAL,
                &Reading::Absent(Absence {
                    because: "the journal is shipped by the agent, which keeps its cursor".into(),
                    look: "the agent".to_owned(),
                }),
            ),
            fine(&PEOPLE, vec![count("sessions", 2)]),
            common::said(
                &HARDWARE,
                &Reading::Unreadable(Unreadable::Source {
                    why: "the disk collector has not reported since 11:50".to_owned(),
                }),
            ),
            fine(&MESSAGES, vec![count("errors in a day", 14)]),
        ],
    }
}

/// Where the goldens are.
fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/pages")
        .join(name)
}

/// Holds `page` to its golden, or writes it where the run blesses, by the
/// one compare-or-bless (`atomos_testkit::golden::held`).
fn approved(name: &str, page: &str) {
    atomos_testkit::golden::held(golden(name), page);
}

/// Verifies: REQ-STATUS-8, REQ-STATUS-6. Technique: scenario. Oracle: approved.
///
/// A laptop where all is well, as its person and as root reads it, at 80
/// and 120 columns: "All well.", one line per category, facts and never an
/// "OK", the restore said as known elsewhere.
#[test]
fn a_laptop_where_all_is_well_says_so_on_its_first_page() {
    for tier in [Tier::Anyone, Tier::Root] {
        for columns in [80, 120] {
            let page = first_page(&laptop(tier), columns);
            assert!(
                page.lines()
                    .nth(1)
                    .is_some_and(|line| line.starts_with("All well."))
            );
            approved(
                &format!("laptop-first-{columns}-{}.txt", tier.word()),
                &page,
            );
        }
    }
}

/// Verifies: REQ-STATUS-8, REQ-STATUS-9, REQ-STATUS-5. Technique: scenario. Oracle: approved.
///
/// A server with problems: faults first, then the unreadable, then the
/// warnings, each category's worst with how many more, the rest in their
/// order; at 120 columns a problem's command beside it; a person sees every
/// verdict and none of root's values.
#[test]
fn a_server_s_first_page_says_its_worst_problems_first() {
    for tier in [Tier::Anyone, Tier::Root] {
        for columns in [80, 120] {
            let page = first_page(&server(tier), columns);
            assert!(!page.contains("files.example.org") || tier == Tier::Root);
            approved(
                &format!("server-first-{columns}-{}.txt", tier.word()),
                &page,
            );
        }
    }
}

/// Verifies: REQ-STATUS-10, REQ-STATUS-5. Technique: scenario. Oracle: approved.
///
/// The storage category's page and the security one's: every item on its
/// line, and for a person how many hold values for root.
#[test]
fn a_category_s_page_counts_what_only_root_sees() {
    for tier in [Tier::Anyone, Tier::Root] {
        for category in [
            Category::Machine,
            Category::Storage,
            Category::Security,
            Category::Backup,
        ] {
            let page = category_page(&server(tier), category, 80);
            approved(
                &format!("server-{}-{}.txt", category.word(), tier.word()),
                &page,
            );
        }
    }
}

/// Verifies: REQ-STATUS-11, REQ-STATUS-5. Technique: scenario. Oracle: approved.
///
/// The degraded pool's page: its facts, its details at each tier, how old
/// its reading is, what to do and what depends on it; the unreadable
/// hardware's page; an item the status does not hold has none.
#[test]
fn an_item_s_page_says_its_details_its_age_and_what_to_do() {
    let pool = ItemId::read("storage.pool.tank").expect("the pool");
    let hardware = ItemId::of(&table::HARDWARE).expect("the hardware");
    for tier in [Tier::Anyone, Tier::Root] {
        let status = server(tier);
        approved(
            &format!("server-pool-{}.txt", tier.word()),
            &item_page(&status, &pool, 80).expect("the pool's page"),
        );
        approved(
            &format!("server-hardware-{}.txt", tier.word()),
            &item_page(&status, &hardware, 80).expect("the hardware's page"),
        );
        approved(
            &format!("server-update-{}.txt", tier.word()),
            &item_page(&status, &ItemId::of(&UPDATE).expect("the update"), 80)
                .expect("the update's page"),
        );
        let certificate =
            ItemId::about(&SECURITY_CERTIFICATES, "files.example.org").expect("a certificate");
        approved(
            &format!("server-certificate-{}.txt", tier.word()),
            &item_page(&status, &certificate, 80).expect("the certificate's page"),
        );
    }
    let elsewhere = ItemId::about(&STORAGE_POOL, "data").expect("another pool");
    assert_eq!(item_page(&server(Tier::Root), &elsewhere, 80), None);
}

/// Verifies: REQ-STATUS-12, REQ-STATUS-5. Technique: scenario. Oracle: approved.
///
/// The server's JSON as a person and as root reads it: the one envelope,
/// no version member, a withheld value said with `"value_for": "root"`.
#[test]
fn the_json_is_the_one_envelope_and_says_what_a_tier_lacks() {
    for tier in [Tier::Anyone, Tier::Root] {
        let written = json(&server(tier)).expect("the JSON");
        let answer: atomos_json::Value = atomos_json::from_str(&written).expect("JSON");
        assert!(answer.get("version").is_none());
        assert!(answer["result"].get("version").is_some());
        approved(&format!("server-{}.json", tier.word()), &written);
    }
    approved(
        "laptop-anyone.json",
        &json(&laptop(Tier::Anyone)).expect("the JSON"),
    );
}

/// Verifies: REQ-STATUS-7, REQ-STATUS-8. Technique: scenario. Oracle: approved.
///
/// Without the agent: said once with since when, never "All well.", the
/// items the agent alone reads unknown for it.
#[test]
fn without_the_agent_the_page_says_so_and_never_all_well() {
    let mut status = laptop(Tier::Anyone);
    status.agent = Agent::Silent {
        since: Some(ago(600)),
    };
    status.items[5] = item(
        &HEALTH,
        "",
        &Reading::Unreadable(Unreadable::Agent),
        Verdict::Fine,
    );
    let page = first_page(&status, 80);
    approved("laptop-without-the-agent.txt", &page);
    approved(
        "laptop-without-the-agent.json",
        &json(&status).expect("the JSON"),
    );
    status.items.remove(5);
    status.agent = Agent::Silent { since: None };
    approved(
        "laptop-without-the-agent-since.txt",
        &first_page(&status, 80),
    );
}

/// Verifies: REQ-STATUS-8. Technique: boundary. Oracle: specification.
///
/// A machine's name wider than the line beside the version puts the
/// version on a line of its own, whole: nothing is cut.
#[test]
fn a_header_too_wide_for_one_line_is_set_on_two() {
    let mut status = laptop(Tier::Anyone);
    status.machine = "m".repeat(60);
    let page = first_page(&status, 80);
    let mut lines = page.lines();
    assert_eq!(
        lines.next(),
        Some(format!("{}, answering here", "m".repeat(60)).as_str())
    );
    assert_eq!(lines.next(), Some("atomos 20261223t0130z"));
}

/// Every category with an item, the first of its row, `verdict` for the
/// even ones and fine for the rest; the machine's own unknown for the
/// agent's silence.
fn every_category(tier: Tier) -> Status {
    let mut status = laptop(tier);
    status.items = Category::ALL
        .iter()
        .enumerate()
        .map(|(number, category)| {
            let spec = table::ALL
                .iter()
                .copied()
                .find(|spec| spec.category == *category)
                .expect("a row of every category");
            let verdict = if number % 2 == 0 {
                Verdict::Warning
            } else {
                Verdict::Fine
            };
            let reading = if number == 0 {
                Reading::Unreadable(Unreadable::Agent)
            } else {
                read(vec![word("state", "degraded")])
            };
            item(spec, "x", &reading, verdict)
        })
        .collect();
    status
}

/// Verifies: REQ-STATUS-8. Technique: boundary. Oracle: specification.
///
/// The longest a first page's header grows at 80 columns -- a machine and
/// the computer its report went to each named in 63 characters, the agent
/// silent with items waiting for it -- and every category with a line:
/// the pointer to more is left out, and the page fits 24 lines. Narrower,
/// where the header takes seven, the blank between the problems and the
/// rest goes too.
#[test]
fn a_first_page_fits_24_lines_whatever_its_header_holds() {
    let mut status = every_category(Tier::Anyone);
    status.machine = "m".repeat(63);
    status.via = Via::Report { on: "w".repeat(63) };
    status.agent = Agent::Silent {
        since: Some(ago(600)),
    };
    let page = first_page(&status, 80);
    assert!(page.lines().count() <= 24, "{page}");
    assert!(
        page.contains("atomos-node is not answering since"),
        "{page}"
    );
    assert!(page.contains(": 1 item waits for it"), "{page}");
    assert!(!page.contains("More:"), "{page}");
    assert_eq!(page.lines().filter(|line| line.is_empty()).count(), 2);
    status.machine = "m".repeat(50);
    status.via = Via::Report { on: "w".repeat(55) };
    let narrow = first_page(&status, 60);
    assert!(narrow.lines().count() <= 24, "{narrow}");
    assert!(!narrow.contains("More:"), "{narrow}");
    assert_eq!(narrow.lines().filter(|line| line.is_empty()).count(), 1);
    assert!(
        narrow.lines().all(|line| line.chars().count() <= 60),
        "{narrow}"
    );
    approved("every-category-80-anyone.txt", &page);
}

/// Verifies: REQ-STATUS-8. Technique: partition. Oracle: specification.
///
/// A category with items but none its headline still has its line: its
/// first item, said with its name.
#[test]
fn a_category_without_its_headline_says_its_first_item() {
    let mut status = laptop(Tier::Root);
    status
        .items
        .retain(|item| item.category() != Category::Health);
    status.items.push(item(
        &HEALTH_UNITS,
        "atomos-backup.service",
        &read(vec![word("state", "inactive")]),
        Verdict::Fine,
    ));
    let page = first_page(&status, 80);
    assert!(
        page.lines()
            .any(|line| line == "  Health       Failed unit atomos-backup.service: state inactive"),
        "{page}"
    );
}

/// Verifies: REQ-STATUS-15. Technique: partition. Oracle: specification.
///
/// A subject's name holding a terminal's control sequence is escaped
/// wherever a page says it -- in its name, in the command beside a problem
/// at 120 columns, in the line that points root to more, and among what
/// depends on another item.
#[test]
fn a_subject_s_name_is_escaped_in_every_identifier_a_page_says() {
    let hostile = "tank\u{1b}[2J";
    let pool = ItemId::about(&STORAGE_POOL, hostile).expect("a pool");
    let mut status = laptop(Tier::Root);
    status.items.push(
        item(
            &STORAGE_POOL,
            hostile,
            &read(vec![word("state", "degraded")]),
            Verdict::Fault,
        )
        .with_details(vec![Detail {
            fact: word("disk", "sda"),
            tier: Tier::Root,
        }])
        .with_dependents(vec![pool.clone()]),
    );
    let first = first_page(&status, 120);
    let page = item_page(&status, &pool, 120).expect("its page");
    let category = category_page(&status, Category::Storage, 80);
    for text in [&first, &page, &category] {
        assert!(!text.contains('\u{1b}'), "{text}");
    }
    assert!(
        first.contains("atomos status storage.pool.tank\\x1b[2J"),
        "{first}"
    );
    assert!(page.contains("    storage.pool.tank\\x1b[2J"), "{page}");
    status.tier = Tier::Anyone;
    let detail = Detail {
        fact: word("disk", "sda"),
        tier: Tier::Root,
    };
    let last = status.items.len() - 1;
    status.items[last] = item(
        &STORAGE_POOL,
        hostile,
        &read(vec![word("state", "degraded")]),
        Verdict::Fault,
    )
    .with_details(vec![detail]);
    let anyone = item_page(&status, &pool, 80).expect("its page");
    assert!(
        anyone.contains("1 more for root: run0 atomos status storage.pool.tank\\x1b[2J"),
        "{anyone}"
    );
    assert!(!anyone.contains('\u{1b}'), "{anyone}");
}

/// Verifies: REQ-STATUS-5. Technique: partition. Oracle: specification.
///
/// Asked for one subject of a row above their tier, a person reads the
/// same whether it exists or not: which ones exist is root's to know.
#[test]
fn a_subject_above_the_caller_s_tier_is_answered_the_same_whether_it_exists() {
    let certificate = ItemId::about(&table::SECURITY_CERTIFICATES, "web").expect("a certificate");
    let mut with = laptop(Tier::Anyone);
    let without = with.clone();
    with.items.push(item(
        &table::SECURITY_CERTIFICATES,
        "web",
        &read(vec![word("state", "valid")]),
        Verdict::Fine,
    ));
    let page = item_page(&with, &certificate, 80).expect("an answer");
    assert_eq!(Some(page.clone()), item_page(&without, &certificate, 80));
    assert!(
        page.contains(
            "Certificate web: details for root: run0 atomos status security.certificates.web"
        ),
        "{page}"
    );
}

/// Verifies: REQ-STATUS-22. Technique: exhaustive. Oracle: the scale's one
/// table (`Verdict::presentation`).
///
/// Every verdict is said on a page and in the JSON as its row of the one
/// table says it: its mark and its word where the caller may not read the
/// value, its count in the summary where it is a problem, and its word in
/// the JSON.
#[test]
fn every_verdict_is_said_on_the_pages_by_its_row_of_the_one_table() {
    for verdict in Verdict::ALL {
        let mut status = laptop(Tier::Anyone);
        status.items = vec![item(
            &SECURITY_CERTIFICATES,
            "mail.example.org",
            &read(vec![word("state", "as told")]),
            verdict,
        )];
        let page = category_page(&status, Category::Security, 80);
        assert!(
            page.lines().any(|line| line
                == format!(
                    "{} Certificate: {}; details for root",
                    verdict.presentation().mark,
                    verdict.word()
                )),
            "{page}"
        );
        let summary = page.lines().nth(1).expect("the summary");
        let said = if verdict.is_problem() {
            verdict.counted(1)
        } else {
            "All well.".to_owned()
        };
        assert!(summary.starts_with(&format!("{said} ")), "{page}");
        let answer: atomos_json::Value =
            atomos_json::from_str(&json(&status).expect("the JSON")).expect("JSON");
        assert_eq!(answer["result"]["items"][0]["verdict"], verdict.word());
    }
}

/// Verifies: REQ-STATUS-18. Technique: partition -- an open finding on an
/// item a person sees, and on one only root sees. Oracle: decision 0302
/// and the coordinator's ruling 4 of 2026-12-28 (an open finding is said
/// on its item alone, as the moment it was raised, to whoever sees that
/// item; no row of its own).
#[test]
fn an_open_finding_s_moment_is_told_to_whoever_sees_its_item_alone() {
    let raised = |moment: atomos_status::Timestamp| Detail {
        fact: Fact {
            term: "raised".into(),
            value: Value::Moment(moment),
        },
        tier: Tier::Anyone,
    };
    let (seen, hidden) = (ago(617), ago(1213));
    let mut status = laptop(Tier::Root);
    status.items.retain(|item| item.id().to_string() != "time");
    status.items.push(
        item(
            &TIME,
            "",
            &read(vec![word("synchronised", "no")]),
            Verdict::Fault,
        )
        .with_details(vec![raised(seen)]),
    );
    status.items.push(
        item(
            &SECURITY_CERTIFICATES,
            "web",
            &read(vec![word("state", "ending")]),
            Verdict::Warning,
        )
        .with_details(vec![raised(hidden)]),
    );
    let told = |status: &Status| {
        atomos_status::wire::view(status)
            .expect("a view")
            .to_string()
    };
    let root = told(&status);
    assert!(root.contains(&seen.to_string()), "{root}");
    assert!(root.contains(&hidden.to_string()), "{root}");
    // A person: the moment of the finding on the clock, which they see;
    // of the certificate's, which is root's, neither its moment nor its
    // name.
    status.tier = Tier::Anyone;
    let anyone = told(&status);
    assert!(anyone.contains(&seen.to_string()), "{anyone}");
    assert!(!anyone.contains(&hidden.to_string()), "{anyone}");
    assert!(!anyone.contains("security.certificates.web"), "{anyone}");
}

/// Verifies: REQ-STATUS-11, REQ-STATUS-12. Technique: partition. Oracle: specification.
///
/// A build finding's kind is said in decision 0154's words, in the pages
/// and in the JSON, never as a verdict.
#[test]
fn a_build_finding_s_kind_is_said_in_its_own_words() {
    let mut status = laptop(Tier::Root);
    status.items = vec![item(
        table::ALL
            .iter()
            .copied()
            .find(|spec| spec.category == Category::Build && spec.subject.is_none())
            .expect("a row of the build"),
        "",
        &read(vec![Fact {
            term: "finding".into(),
            value: Value::Finding(atomos_catalogue::Kind::Held),
        }]),
        Verdict::Warning,
    )];
    let page = first_page(&status, 80);
    assert!(page.contains("finding held until acknowledged"), "{page}");
    let answer: atomos_json::Value =
        atomos_json::from_str(&json(&status).expect("the JSON")).expect("JSON");
    let fact = &answer["result"]["items"][0]["facts"][0];
    assert_eq!(fact["value"], "held until acknowledged");
    assert_eq!(fact["kind"], "finding");
}

/// Verifies: REQ-STATUS-9. Technique: boundary. Oracle: specification.
///
/// A problem whose first part alone is wider than the short form -- a pool
/// whose name is longer than the line -- is said as where to read it whole,
/// never cut.
#[test]
fn a_problem_too_wide_for_its_line_says_where_to_read_it_whole() {
    let mut status = laptop(Tier::Root);
    status.items.push(item(
        &STORAGE_POOL,
        &"p".repeat(70),
        &read(vec![word("state", "degraded")]),
        Verdict::Fault,
    ));
    let page = first_page(&status, 80);
    assert!(
        page.lines()
            .any(|line| line == "x Storage      see atomos status storage"),
        "{page}"
    );
}

/// Requirement: a state the machine's source said is shown in what it
/// means, the source's word beside it -- a pool's `DEGRADED` as running
/// without its full redundancy (ZFS: DEGRADED), a unit's `failed` as
/// stopped with an error (systemd: failed) -- on the item's page, beside
/// the verdict's mark (brief outcomewords, Do 2; clarity round 12, X5).
/// Technique: example, one state of each source. Oracle: the catalogue's
/// table of states, held to systemd's and ZFS's documentation in
/// atomos-catalogue's tests.
#[test]
fn an_item_s_page_says_its_source_s_state_in_what_it_means() {
    use atomos_catalogue::runtime::entries::{POOL_HEALTH, UNIT_FAILED};
    let mut status = laptop(Tier::Root);
    let pool = ItemId::about(&STORAGE_POOL, "tank").expect("a pool");
    let unit = ItemId::about(&HEALTH_UNITS, "atomos-backup.service").expect("a unit");
    status.items.push(Item::new(
        pool.clone(),
        atomos_status::judge(
            &read(vec![word("health", "DEGRADED")]),
            &Stating(&POOL_HEALTH),
            now(),
        ),
    ));
    status.items.push(Item::new(
        unit.clone(),
        atomos_status::judge(
            &read(vec![word("state", "failed")]),
            &Stating(&UNIT_FAILED),
            now(),
        ),
    ));
    let page = item_page(&status, &pool, 400).expect("the pool's page");
    assert!(
        page.lines().any(|line| line
            == "    state  running without its full redundancy: a device of it is missing or \
                failing, and enough copies remain to go on (ZFS: DEGRADED)"),
        "{page}"
    );
    let page = item_page(&status, &unit, 400).expect("the unit's page");
    assert!(
        page.lines().any(|line| line
            == "    state  stopped with an error: its process exited with an error code or \
                crashed, an operation timed out, or it was restarted too often (systemd: \
                failed)"),
        "{page}"
    );
}
