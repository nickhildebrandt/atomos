// SPDX-License-Identifier: Apache-2.0

//! The project's `retention` (decision 0160, Q-562): three classes of data,
//! one period each, written where the project keeps a kind of the class;
//! every kind of exactly one class; a consumer refused that reads further
//! back than its class keeps; an incident's hold; and the backups' period
//! beside the classes (the owner's answer to evening item 15.3), no class
//! of its own. Each test names the requirement it traces to, its technique
//! and its oracle.

mod common;

use std::net::IpAddr;

use atomos_config::error::{Error, Location};
use atomos_config::schema::retention::{
    Class, Consumer, DataKind, Hold, Item, Key, NotPersonalDetail, Period, Periods, Retention,
    Subjects, Unwritten, outlived,
};
use proptest::prelude::*;

use common::projects::on;

/// The place a consumer's window is written at, for the refusal to name.
const WRITTEN_AT: Location = Location {
    line: 12,
    column: 13,
};

/// A period of `days`, written at line 2.
fn period(days: u64) -> Period {
    Period {
        days,
        at: Location {
            line: 2,
            column: 22,
        },
    }
}

/// The periods of a project that keeps every class, each for its days.
fn periods(personal: u64, evidence: u64, aggregates: u64) -> Periods {
    Periods {
        personal_detail: Some(period(personal)),
        security_evidence: period(evidence),
        anonymous_aggregates: Some(period(aggregates)),
        backups: None,
    }
}

/// A consumer of `kind` reading `days` back.
fn consumer(kind: DataKind, days: u64) -> Consumer {
    Consumer {
        name: "the dashboard \"flows\"".to_owned(),
        kind,
        days,
        path: "atomos.project.yaml".to_owned(),
        field: "dashboards.window".to_owned(),
        at: WRITTEN_AT,
    }
}

#[test]
fn every_kind_of_data_is_of_exactly_one_class_as_the_decision_lists_them() {
    // Decision 0160, "every kind of data atomos keeps belongs to exactly one
    // class", and its lists: flows, DNS queries and refusals, IDS hits with
    // addresses personal detail; incidents, containment, the audit and the
    // journal security evidence, and with them the ledgers' records, the
    // chained evidence of decision 0307; trends anonymous aggregates; evening item
    // 7.5 (b): an application's logs and traces personal detail, its metrics
    // aggregates unless it says they carry persons. Technique: partition by
    // class; oracle: the decision's lists.
    let of = |class: Class| -> Vec<DataKind> {
        DataKind::ALL
            .into_iter()
            .filter(|kind| kind.class() == class)
            .collect()
    };
    assert_eq!(
        of(Class::PersonalDetail),
        [
            DataKind::DnsRefusals,
            DataKind::DnsQueries,
            DataKind::Flows,
            DataKind::IntrusionDetections,
            DataKind::WorkloadLogs,
            DataKind::WorkloadTraces,
            DataKind::WorkloadPersonalMetrics,
        ]
    );
    assert_eq!(
        of(Class::SecurityEvidence),
        [
            DataKind::Journal,
            DataKind::ShippedJournal,
            DataKind::Incidents,
            DataKind::Containment,
            DataKind::Audit,
            DataKind::LedgerRecords,
        ]
    );
    assert_eq!(
        of(Class::AnonymousAggregates),
        [DataKind::WorkloadMetrics, DataKind::MachineMetrics]
    );
    // Each kind listed once: the classes partition the kinds.
    let mut listed = DataKind::ALL.to_vec();
    listed.sort();
    listed.dedup();
    assert_eq!(listed.len(), DataKind::ALL.len());
}

#[test]
fn every_kind_of_data_says_what_it_is_in_its_own_words() {
    // A refusal names the kind a consumer reads (decision 0160: "naming the
    // feature, the class and the period"): each kind by words of its own,
    // none two kinds share. Technique: example per kind; oracle: the
    // decision's and evening item 7.5's names of the kinds.
    let words: Vec<&str> = DataKind::ALL.into_iter().map(DataKind::word).collect();
    assert_eq!(
        words,
        [
            "the journal",
            "the shipped journal",
            "incidents",
            "containment acts",
            "the audit trail",
            "the ledgers' records",
            "the resolver's refusals",
            "DNS queries",
            "flow records",
            "intrusion-detection hits",
            "an application's logs",
            "an application's traces",
            "an application's personal metrics",
            "an application's metrics",
            "atomos's own metrics",
        ]
    );
}

#[test]
fn the_recommendations_are_the_researched_periods_and_each_names_its_source() {
    // Decision 0160: the defaults researched from BSI, ISO/IEC 27002 and the
    // GDPR, each naming its source. Technique: example per class; oracle: the
    // sources' figures -- the BGH's seven days, the BSI's ninety, a year and
    // the longest month.
    assert_eq!(Class::PersonalDetail.recommended(), 7);
    assert_eq!(Class::SecurityEvidence.recommended(), 90);
    assert_eq!(Class::AnonymousAggregates.recommended(), 366 + 31);
    assert!(Class::PersonalDetail.source().contains("III ZR 391/13"));
    assert!(Class::SecurityEvidence.source().contains("BSI"));
    assert!(
        Class::AnonymousAggregates
            .source()
            .contains("a year before")
    );
}

#[test]
fn the_classes_atomos_keeps_today_are_the_security_evidence_alone() {
    // D7: a class's period is written where the project keeps a kind of it.
    // Every machine keeps its journal; nothing built keeps personal detail
    // apart from it, nor aggregates. Technique: partition by class; oracle:
    // decision 0160's consequences and the built keepers.
    assert!(Class::SecurityEvidence.kept());
    assert!(!Class::PersonalDetail.kept());
    assert!(!Class::AnonymousAggregates.kept());
}

#[test]
fn each_class_says_its_reason_in_a_few_words_and_what_keeps_it() {
    // Decision 0160: each recommendation names its source, in the comment
    // `init` writes; a class refused where nothing keeps it says what will
    // (§11b). Technique: example per class; oracle: the sources' authorities
    // and the roadmap's rows of the keepers (M7.69, M7.53, M7.6).
    assert!(Class::PersonalDetail.comment().ends_with("(BGH)"));
    assert!(Class::SecurityEvidence.comment().ends_with("(BSI)"));
    assert!(
        Class::AnonymousAggregates
            .comment()
            .contains("the same month a year before")
    );
    let personal = Class::PersonalDetail.kept_by();
    assert!(personal.contains("roadmap M7.69") && personal.contains("roadmap M7.53"));
    assert_eq!(
        Class::SecurityEvidence.kept_by(),
        "every machine keeps its journal"
    );
    assert!(
        Class::AnonymousAggregates
            .kept_by()
            .contains("roadmap M7.6)")
    );
}

#[test]
fn a_consumer_at_its_class_s_period_is_taken_and_a_day_over_it_is_refused() {
    // Decision 0160: "the build refuses a consumer that outlives its class",
    // naming the feature, the class and the period. Technique: boundary
    // value -- a day under, at, a day over; oracle: the decision's rule.
    let kept = periods(7, 90, 397);
    for days in [6, 7] {
        outlived(&[consumer(DataKind::Flows, days)], &kept)
            .unwrap_or_else(|error| panic!("{days} days: {}", atomos_error::said(&error)));
    }
    let Err(Error::Invalid(refused)) = outlived(&[consumer(DataKind::Flows, 8)], &kept) else {
        panic!("a day over its class, taken");
    };
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(refused.location, WRITTEN_AT);
    assert_eq!(refused.field, "dashboards.window");
    assert_eq!(
        refused.problem,
        "the dashboard \"flows\" reads flow records back 8 days, and personal detail is kept 7 \
         days (decision 0160)"
    );
    assert_eq!(refused.found, "8d");
    assert!(refused.remedy.contains("retention-outlived"), "{refused:?}");
}

#[test]
fn a_consumer_of_a_class_the_project_keeps_no_period_for_is_refused() {
    // A consumer of personal detail where the project writes no period for
    // it outlives the class whatever its window. Technique: state -- the
    // class absent; oracle: decision 0160.
    let only_evidence = Periods {
        personal_detail: None,
        security_evidence: period(90),
        anonymous_aggregates: None,
        backups: None,
    };
    let Err(Error::Invalid(refused)) =
        outlived(&[consumer(DataKind::DnsRefusals, 1)], &only_evidence)
    else {
        panic!("a consumer of a class without a period, taken");
    };
    assert!(
        refused
            .problem
            .contains("the project keeps no period for personal detail"),
        "{refused:?}"
    );
    assert_eq!(
        refused.expected,
        "`retention.personal_detail` written in the project's file"
    );
}

#[test]
fn the_refusal_of_a_consumer_that_outlives_its_class_reads_as_its_golden_copy() {
    // The check's own refusal of a consumer that outlives its class, as the
    // error renders it -- for a consumer made here, as no field of the
    // configuration writes a window yet and no `validate` path calls the
    // check until one does. Technique: golden; oracle: decision 0160's
    // refusal rule, the copy reviewed when it was blessed.
    let Err(error) = outlived(&[consumer(DataKind::Flows, 30)], &periods(7, 90, 397)) else {
        panic!("thirty days of a class kept seven, taken");
    };
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/retention/outlived.txt"),
        atomos_error::said(&error),
    );
}

#[test]
fn an_item_ages_out_at_its_period_by_a_true_time_and_never_before() {
    // The one retention rule on true time (the owner, 2026-12-22 20:02):
    // an item is outlived once the true time is its period past it, and one
    // stamped after the true time is never. Technique: boundary value;
    // oracle: the period in seconds.
    let week = period(7);
    let since = 1_766_000_000;
    let seven_days = 7 * 86_400;
    assert!(!week.outlived(since, since + seven_days - 1));
    assert!(week.outlived(since, since + seven_days));
    assert!(!week.outlived(since + 10, since));
}

#[test]
fn a_hold_keeps_its_incident_s_personal_detail_past_its_period_until_it_is_closed() {
    // Decision 0160: "an incident freezes the personal detail related to it
    // as a legal hold, kept past its class's period until the incident is
    // closed". Technique: state transition -- no hold, open, closed; oracle:
    // the decision's rule.
    let kept = periods(7, 90, 397);
    let client: IpAddr = "192.168.10.5".parse().expect("an address");
    let other: IpAddr = "192.168.10.6".parse().expect("an address");
    let since = 1_766_000_000;
    let past = since + 8 * 86_400;
    let of = |subject| Item {
        since,
        subject: Some(subject),
    };
    assert!(!kept.kept(DataKind::DnsRefusals, &of(client), past, &[]));
    let hold = Hold::of(
        "incident-2026-12-23-1",
        &[DataKind::DnsRefusals, DataKind::Flows],
        Subjects::Addresses(vec![client]),
        since - 3600,
    )
    .expect("personal detail is held");
    assert_eq!(hold.incident(), "incident-2026-12-23-1");
    let open = [hold.clone()];
    assert!(kept.kept(DataKind::DnsRefusals, &of(client), past, &open));
    // Another client's, another kind's and what came before the hold's start
    // age as ever.
    assert!(!kept.kept(DataKind::DnsRefusals, &of(other), past, &open));
    assert!(!kept.kept(DataKind::IntrusionDetections, &of(client), past, &open));
    let earlier = Item {
        since: since - 7200,
        subject: Some(client),
    };
    assert!(!kept.kept(DataKind::DnsRefusals, &earlier, past, &open));
    // Every client's, where the incident does not know them yet.
    let every = Hold::of("incident-2", &[DataKind::Flows], Subjects::Every, since)
        .expect("personal detail is held");
    assert!(kept.kept(DataKind::Flows, &of(other), past, &[every]));
    // Closed, it holds until the moment it is closed and nothing from then
    // on, and what it kept ages by its period again.
    let closed = [hold.closed(past)];
    assert!(kept.kept(DataKind::DnsRefusals, &of(client), past - 1, &closed));
    assert!(!kept.kept(DataKind::DnsRefusals, &of(client), past, &closed));
}

#[test]
fn a_hold_of_anything_but_personal_detail_cannot_be_made() {
    // Decision 0160 holds personal detail: a hold that claimed to keep the
    // evidence or the aggregates would keep nothing it says. Technique:
    // partition by class; oracle: the decision's words.
    assert_eq!(
        Hold::of(
            "incident-3",
            &[DataKind::Flows, DataKind::Journal],
            Subjects::Every,
            0
        ),
        Err(NotPersonalDetail(DataKind::Journal))
    );
    assert_eq!(
        Hold::of(
            "incident-3",
            &[DataKind::MachineMetrics],
            Subjects::Every,
            0
        ),
        Err(NotPersonalDetail(DataKind::MachineMetrics))
    );
    assert_eq!(
        NotPersonalDetail(DataKind::Journal).to_string(),
        "the journal is security evidence, not personal detail: a hold freezes personal detail \
         alone (decision 0160)"
    );
}

#[test]
fn a_project_without_its_retention_is_refused_with_the_line_to_copy() {
    // Q-518, D7: a choice where it applies is written; the refusal proposes
    // the line, its reason and the command. Technique: state -- absent;
    // oracle: decision 0100's refusal and 0160's recommendation.
    let project = atomos_config::project::read(
        atomos_config::project::FILE,
        "name: solo\nsites:\n  - name: here\n    timezone: UTC\n    people: 1\norganisation: Example Studio\ntitle: The studio's machine\nlanguage: \
         en\nmachines:\n  - name: solo\n    instances: one\n",
    )
    .expect("the project reads");
    let entry = &project.machines[0];
    let file = atomos_config::project::image(
        "solo.atomos.yaml",
        "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n",
    )
    .expect("the machine reads");
    let Err(Error::Unwritten(unwritten)) = atomos_config::choices::settle(
        &project,
        atomos_config::project::FILE,
        &[(entry, "solo.atomos.yaml".to_owned(), file)],
    ) else {
        panic!("a project without its retention, taken");
    };
    let [missing] = &unwritten.missing[..] else {
        panic!("one choice missing: {unwritten}");
    };
    assert_eq!(missing.field, "retention");
    assert_eq!(missing.after, 11);
    assert_eq!(
        missing.text,
        "retention:\n  security_evidence: 90d  # the journal, incidents, the audit: attacks \
         surface late (BSI)"
    );
    assert_eq!(
        missing.command,
        "atomos project set retention.security_evidence=90d"
    );
}

#[test]
fn a_retention_block_written_empty_is_refused_at_its_line() {
    // D1: a block written with nothing in it says what leaving it out says,
    // and is refused where it stands; the refusal of the absent block then
    // proposes its line. Technique: partition -- `{}` and the key alone;
    // oracle: the rules' "defaults and absence".
    for written in ["retention: {}\n", "retention:\n"] {
        let Err(Error::Invalid(refused)) = on(written, "") else {
            panic!("{written:?} taken");
        };
        assert_eq!(refused.field, "retention", "{refused:?}");
        assert_eq!(refused.location.line, 1, "{refused:?}");
    }
}

#[test]
fn a_period_of_a_class_nothing_keeps_yet_is_refused_at_its_line() {
    // §11b with D7: a period nothing keeps by does nothing, and is refused,
    // saying what will keep the class. Technique: partition by class;
    // oracle: decision 0160's consequences, the built keepers.
    for (line, says) in [
        ("  personal_detail: 7d\n", "kept apart"),
        ("  anonymous_aggregates: 397d\n", "telemetry stores"),
    ] {
        let blocks = format!("retention:\n  security_evidence: 90d\n{line}");
        let Err(Error::Invalid(refused)) = on(&blocks, "") else {
            panic!("{line} taken");
        };
        assert_eq!(refused.location.line, 3, "{refused:?}");
        assert!(refused.found.contains(says), "{refused:?}");
        assert!(
            refused
                .problem
                .ends_with(", which nothing the project keeps"),
            "{refused:?}"
        );
    }
}

/// The `retention` block of a project whose file writes `blocks` after its
/// sites, where it writes one.
fn block_of(blocks: &str) -> Option<atomos_yaml::Spanned<Retention>> {
    atomos_config::project::read(
        atomos_config::project::FILE,
        &format!(
            "name: solo\nsites:\n  - name: here\n    timezone: UTC\n    people: 1\n{blocks}\
             machines:\n  - name: solo\n    instances: one\n"
        ),
    )
    .expect("the project reads")
    .retention
}

#[test]
fn a_written_block_without_a_kept_class_is_proposed_the_class_s_line_beneath_its_own() {
    // D7 for a class a carrier turns on: a written block that leaves a kept
    // class out is answered with that class's line, beneath the block's last
    // period at its indentation -- not with nothing, and not with a second
    // block. Technique: state -- block absent, written short, written whole,
    // written at another indentation; oracle: decision 0100's refusal of a
    // missing choice, with the line to copy.
    let both = [
        Key::Class(Class::PersonalDetail),
        Key::Class(Class::SecurityEvidence),
    ];
    assert_eq!(
        Retention::unwritten(None, &both, 9),
        Some(Unwritten {
            field: "retention".to_owned(),
            after: 9,
            text: "retention:\n  personal_detail: 7d  # addresses and names: for stopping abuse, \
                   no longer (BGH)\n  security_evidence: 90d  # the journal, incidents, the \
                   audit: attacks surface late (BSI)"
                .to_owned(),
            keys: both.to_vec(),
        })
    );
    let short = block_of("retention:\n  security_evidence: 90d\n");
    assert_eq!(
        Retention::unwritten(short.as_ref(), &both, 9),
        Some(Unwritten {
            field: "retention.personal_detail".to_owned(),
            after: 7,
            text: "  personal_detail: 7d  # addresses and names: for stopping abuse, no longer \
                   (BGH)"
                .to_owned(),
            keys: vec![Key::Class(Class::PersonalDetail)],
        })
    );
    let deeper = block_of("retention:\n    security_evidence: 90d\n");
    assert!(
        Retention::unwritten(deeper.as_ref(), &both, 9)
            .is_some_and(|unwritten| unwritten.text.starts_with("    personal_detail: 7d")),
    );
    assert_eq!(
        Retention::unwritten(short.as_ref(), &[Key::Class(Class::SecurityEvidence)], 9),
        None
    );
}

/// Verifies: REQ-CONFIG-728. Technique: partition. Oracle: specification.
///
/// The owner's answer of 2026-12-22 to evening item 15.3 (the backups' days
/// in the project's `retention`), decision 0160 ("a new class needs a
/// decision of its own"): a partition over the block's keys, held to the
/// decision's three classes and the backup's recommendation as its text
/// states it.
#[test]
fn the_block_writes_the_three_classes_and_the_backups_period_which_is_no_class() {
    let keys: Vec<&str> = Key::ALL.iter().map(|key| key.key()).collect();
    assert_eq!(
        keys,
        [
            "personal_detail",
            "security_evidence",
            "anonymous_aggregates",
            "backups"
        ]
    );
    // A class's key says what its class says.
    for class in Class::ALL {
        let key = Key::Class(class);
        assert_eq!(
            (
                key.key(),
                key.word(),
                key.recommended(),
                key.source(),
                key.comment()
            ),
            (
                class.key(),
                class.word(),
                class.recommended(),
                class.source(),
                class.comment()
            )
        );
    }
    // The backups' period, a quarter, with its reason.
    assert_eq!(
        (
            Key::Backups.word(),
            Key::Backups.recommended(),
            Key::Backups.comment()
        ),
        ("backups", 90, "how far back a restore reaches")
    );
    assert!(
        Key::Backups
            .source()
            .contains("longer than an intrusion commonly goes unseen"),
        "{}",
        Key::Backups.source()
    );
    // The classes stay three: every key but the backups' is a class's.
    assert_eq!(
        Key::ALL
            .iter()
            .filter(|key| !matches!(key, Key::Class(_)))
            .collect::<Vec<_>>(),
        [&Key::Backups]
    );
    // Where a pool holds backups, a written block without the backups'
    // period is proposed its line beneath its own.
    let short = block_of("retention:\n  security_evidence: 90d\n");
    assert_eq!(
        Retention::unwritten(
            short.as_ref(),
            &[Key::Class(Class::SecurityEvidence), Key::Backups],
            9
        ),
        Some(Unwritten {
            field: "retention.backups".to_owned(),
            after: 7,
            text: "  backups: 90d  # how far back a restore reaches".to_owned(),
            keys: vec![Key::Backups],
        })
    );
}

#[test]
fn the_periods_settle_only_once_every_kept_class_is_written() {
    // Decision 0160 with D7: a keeper never finds its class without a
    // period -- the periods settle once the block writes every class kept,
    // and a class not kept has none even where written. Technique: decision
    // table over block and kept classes; oracle: the written days.
    let both = [Class::PersonalDetail, Class::SecurityEvidence];
    let short = block_of("retention:\n  security_evidence: 90d\n");
    let whole = block_of("retention:\n  personal_detail: 7d\n  security_evidence: 90d\n");
    let settled = |block: &Option<atomos_yaml::Spanned<Retention>>, kept: &[Class]| {
        Periods::settled(block.as_ref().map(|block| &block.value), kept)
    };
    assert_eq!(settled(&None, &both), None);
    assert_eq!(settled(&short, &both), None, "a kept class left out");
    assert_eq!(
        settled(&short, &[]),
        None,
        "the evidence not among the kept"
    );
    let evidence_alone = settled(&whole, &[Class::SecurityEvidence]).expect("settled");
    assert_eq!(evidence_alone.security_evidence.days, 90);
    assert_eq!(evidence_alone.personal_detail, None, "written, not kept");
    let kept = settled(&whole, &both).expect("settled");
    assert_eq!(kept.personal_detail.map(|period| period.days), Some(7));
    assert_eq!(kept.anonymous_aggregates, None);
    // The backups' period, no class, is carried where the block writes it,
    // and nowhere else: what a machine says of its hub's copies is the
    // project's alike on every machine.
    assert_eq!(kept.backups, None, "no backups' period written");
    let held = block_of("retention:\n  security_evidence: 90d\n  backups: 180d\n");
    let with = settled(&held, &[Class::SecurityEvidence]).expect("settled");
    assert_eq!(
        with.backups.map(|period| (period.days, period.at.line)),
        Some((180, 8))
    );
}

#[test]
fn a_recommendation_fills_each_key_s_own_field() {
    // One field per class (decision 0160), and one for the backups: what
    // fills a key's period fills its own field and no other's. Technique:
    // example per key; oracle: the block's reading of the same field.
    for key in Key::ALL {
        let mut block = Retention::default();
        *block.written_mut(key) = block_of("retention:\n  security_evidence: 3d\n")
            .and_then(|written| written.value.security_evidence);
        for other in Key::ALL {
            assert_eq!(
                block.written(other).is_some(),
                other == key,
                "{key:?} filled, {other:?} read"
            );
        }
    }
}

#[test]
fn every_machine_of_a_project_takes_its_one_period_for_the_journal() {
    // Decision 0160: one value per kind of data -- the journal's period is
    // the security evidence's, the same on every machine, from the
    // project's one line. Technique: example; oracle: the written line.
    let config = on("retention:\n  security_evidence: 30d\n", "").expect("it assembles");
    assert_eq!(config.journal_keeps(), 30);
    assert_eq!(config.retention.security_evidence.at.line, 2);
    assert_eq!(
        config.retention.of_kind(DataKind::Journal),
        Some(config.retention.security_evidence)
    );
    assert_eq!(config.retention.of(Class::PersonalDetail), None);
    assert_eq!(config.retention.of(Class::AnonymousAggregates), None);
}

/// The finding a period of security evidence below the recommendation
/// raises.
const KEPT_SHORT: &str = "security-evidence-kept-short";

/// Verifies: REQ-CONFIG-729. Technique: boundary. Oracle: specification.
///
/// Decision 0160's sourced recommendation (the BSI's ninety days), Q-518
/// (the period the project's choice), the owner's "detect and warn"
/// (archreview-r103 R103-17): boundary values -- a day, the day below the
/// recommendation, the recommendation, the longest.
#[test]
fn security_evidence_kept_fewer_days_than_recommended_is_held_until_acknowledged() {
    for (days, held) in [(1, true), (89, true), (90, false), (3650, false)] {
        let config =
            on(&format!("retention:\n  security_evidence: {days}d\n"), "").expect("it assembles");
        assert_eq!(
            common::projects::held_by(&config, KEPT_SHORT).is_some(),
            held,
            "{days} days"
        );
    }
    let config = on("retention:\n  security_evidence: 1d\n", "").expect("it assembles");
    let stopped = common::projects::held_by(&config, KEPT_SHORT).expect("held");
    // Said at the project's line, naming the ninety days and their source.
    assert_eq!(
        stopped
            .warning
            .at
            .as_ref()
            .map(|(field, at)| (field.as_str(), at.line)),
        Some(("retention.security_evidence", 2))
    );
    for words in ["for 1d", "line 2", "fewer than the 90 days", "BSI"] {
        assert!(
            stopped.warning.text.contains(words),
            "{words} not in {}",
            stopped.warning.text
        );
    }
    // Acknowledged with its reason, it holds nothing. The digest of
    // "security-evidence-kept-short", "", "retention.security_evidence: 1d;
    // project: gw" (`digest::framed`, the domain "atomos finding facts"), as
    // an independent implementation -- Python's hashlib over the fields,
    // each after its length as eight bytes, least significant first --
    // computes it.
    let acknowledged = on(
        "retention:\n  security_evidence: 1d\nacknowledge:\n  - warning: \
         security-evidence-kept-short\n    digest: \
         8d305fa1ee7b97bd59003005bf7acefda3bc950483e266af442d15b7daa663f1\n    because: the works \
         agreement keeps the journal for a day\n",
        "",
    )
    .expect("it assembles");
    assert!(common::projects::held_by(&acknowledged, KEPT_SHORT).is_none());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Decision 0160: every consumer's window is held to its own kind's
    /// class -- taken exactly where it is no longer than that class's
    /// period. Technique: property over every kind, period and window;
    /// oracle: the decision's rule, by the class's period alone.
    #[test]
    fn a_consumer_is_taken_exactly_where_its_class_keeps_what_it_reads(
        personal in 1u64..=3650,
        evidence in 1u64..=3650,
        aggregates in 1u64..=3650,
        kind in 0..DataKind::ALL.len(),
        days in 0u64..=4000,
    ) {
        let kind = DataKind::ALL[kind];
        let kept = periods(personal, evidence, aggregates);
        let class_days = match kind.class() {
            Class::PersonalDetail => personal,
            Class::SecurityEvidence => evidence,
            Class::AnonymousAggregates => aggregates,
        };
        prop_assert_eq!(
            outlived(&[consumer(kind, days)], &kept).is_ok(),
            days <= class_days
        );
    }

    /// Without a hold, an item is kept exactly while its class's period has
    /// not passed by the true time. Technique: property; oracle: the period
    /// in seconds.
    #[test]
    fn without_a_hold_an_item_is_kept_exactly_within_its_period(
        days in 1u64..=3650,
        since in 0i64..=4_000_000_000,
        later in 0i64..=400_000_000,
        kind in 0..DataKind::ALL.len(),
    ) {
        let kind = DataKind::ALL[kind];
        let kept = periods(days, days, days);
        let item = Item { since, subject: None };
        let within = later < i64::try_from(days).unwrap_or(i64::MAX) * 86_400;
        prop_assert_eq!(kept.kept(kind, &item, since + later, &[]), within);
    }
}
