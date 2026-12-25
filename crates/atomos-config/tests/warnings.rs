// SPDX-License-Identifier: Apache-2.0

//! The catalogue of findings against a configuration (decision 0154,
//! Q-225): a held finding acknowledged by its identifier -- and its subject
//! -- with a reason is said as acknowledged, one not acknowledged holds the
//! command whatever the risk analysis weighs, and an acknowledgement is
//! refused that names no finding, one that is not held, one without the
//! subject its entry has or with one it has not, one twice, or one that
//! gives no reason.

mod common;

use atomos_catalogue::Known;
use atomos_config::error::Error;
use atomos_config::schema::Config;
use atomos_config::warnings::{self, Warning};

use common::projects::{FILE, alone, on};
use common::refusals::{expect_contradiction, expect_contradiction_on};

/// A project whose `lan` lets its clients reach each other, `isolation:
/// none`, and whose `wan` the internet reaches into.
const TOGETHER: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    range: \
                         192.168.10.0/24\n    vlan: 10\n    isolation: none\n  - name: wan\n    \
                         internet: exposed\n";

/// A project of the same two networks, `lan`'s clients kept apart, the
/// standard.
const LAN_AND_WAN: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    range: \
                           192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: exposed\n";

/// The gateway's file that provides `lan` and goes out by `wan`, its
/// resolvers last, which a line indented by two continues.
const GATEWAY: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                       provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";

/// Why the gateway of [`TOGETHER`], its file `source`, is refused, as a
/// contradiction.
fn refusal(source: &str) -> String {
    expect_contradiction_on(TOGETHER, source).to_string()
}

/// The gateway's file in [`TOGETHER`], whose clients reach each other
/// unfiltered, which raises `clients-not-isolated`, with `acknowledge` as
/// given.
fn unfiltered(acknowledge: &str) -> String {
    format!("{GATEWAY}{acknowledge}")
}

/// The digest of the facts of `clients-not-isolated` of `lan`: the framed digest (`digest::framed`,
/// domain "atomos finding facts") of "clients-not-isolated", "lan", "networks.isolation: none", as
/// an independent implementation (Python's hashlib over the length-prefixed fields) computes it.
const LAN: &str = "dc5411759ef9840eecf76151abecea530c73a4544994635c4d2223b4185e42f3";

/// The gateway of [`TOGETHER`], its file `source`, accepted.
fn together(source: &str) -> Config {
    on(TOGETHER, source).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

#[test]
fn a_warning_acknowledged_with_a_reason_is_said_as_acknowledged() {
    let config = together(&unfiltered(&format!(
        "acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n    digest: {LAN}\n    \
         because: its phones call each other directly\n"
    )));
    // The one warning acknowledged; beside it, what a provider of a
    // project is warned of besides -- its root not made yet -- as it is.
    let said = warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(Known::Configuration),
    );
    let unfiltered_said = |said: &[warnings::Said]| -> Vec<Option<String>> {
        said.iter()
            .filter(|said| said.warning.id() == "clients-not-isolated")
            .map(|said| said.because.clone())
            .collect()
    };
    assert_eq!(
        unfiltered_said(&said),
        [Some("its phones call each other directly".to_owned())]
    );
    assert!(
        said.iter()
            .filter(|said| said.warning.id() != "clients-not-isolated")
            .all(|said| said.because.is_none()),
        "{said:?}"
    );
    // Without the acknowledgement, the same warning, said as one.
    let config = together(&unfiltered(""));
    let said = warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(Known::Configuration),
    );
    assert_eq!(unfiltered_said(&said), [None]);
}

/// The acknowledgement of `clients-not-isolated` of `lan`, with
/// `more` beside its reason.
fn isolation_acknowledged_with(more: &str) -> String {
    unfiltered(&format!(
        "acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n{more}    \
         because: its phones call each other directly\n"
    ))
}

/// The isolation finding of `config`, as `validate` says it.
fn isolation_said(config: &Config) -> warnings::Said {
    warnings::said(
        config,
        atomos_config::caveats::derive(config),
        Some(Known::Configuration),
    )
    .into_iter()
    .find(|said| said.warning.id() == "clients-not-isolated")
    .expect("raised")
}

/// State transition of the one acknowledgement (evening item 3.4 (a), the
/// owner's 2026-12-22 20:56): written with the digest the refusal says, it
/// answers the finding; once the facts differ from those it names, or the
/// day after its last day, it answers no more, the finding holds again and
/// the stop says why -- and is no acknowledgement nothing answers.
#[test]
fn an_acknowledgement_answers_the_facts_it_names_until_they_change_or_it_expires() {
    let digest = isolation_said(&together(&unfiltered("")))
        .warning
        .digest()
        .expect("a held finding's");
    // The facts its producer names, by an independent oracle.
    assert_eq!(digest, LAN);
    let named = isolation_said(&together(&isolation_acknowledged_with(&format!(
        "    digest: {digest}\n"
    ))));
    assert_eq!(
        named.because.as_deref(),
        Some("its phones call each other directly")
    );
    assert_eq!(named.lapsed, None);
    let lasting =
        isolation_acknowledged_with(&format!("    digest: {digest}\n    expires: 2999-12-31\n"));
    let answered = isolation_said(&together(&lasting));
    assert_eq!((answered.because.is_some(), answered.lapsed), (true, None));

    let other = "0".repeat(64);
    let changed = together(&isolation_acknowledged_with(&format!(
        "    digest: {other}\n"
    )));
    let said = isolation_said(&changed);
    assert_eq!(said.because, None);
    assert_eq!(
        said.lapsed,
        Some(atomos_config::schema::acknowledge::Lapse::FactsChanged {
            written: other.clone(),
            now: digest.clone(),
        })
    );
    let Err(Error::Unacknowledged(stopped)) = warnings::acknowledged(FILE, &changed) else {
        panic!("held again");
    };
    let told = stopped
        .findings
        .iter()
        .find(|held| held.warning.id() == "clients-not-isolated")
        .expect("the isolation held again")
        .to_string();
    assert!(
        told.contains(&format!(
            "   = its acknowledgement answers it no more: the facts it was given for have \
             changed: it names the digest {other}, and theirs is now {digest}"
        )) && told.contains(&format!("           digest: {digest}\n")),
        "{told}"
    );

    let expired = together(&isolation_acknowledged_with(&format!(
        "    digest: {digest}\n    expires: 2020-01-31\n"
    )));
    assert_eq!(
        isolation_said(&expired)
            .lapsed
            .map(|lapse| lapse.to_string())
            .as_deref(),
        Some("it expired on 2020-01-31")
    );
    assert!(
        matches!(
            warnings::acknowledged(FILE, &expired),
            Err(Error::Unacknowledged(held)) if held
                .findings
                .iter()
                .any(|stopped| stopped.warning.id() == "clients-not-isolated")
        ),
        "held again"
    );
}

/// Partition of what binds an acknowledgement, as written (decision 0282,
/// E1: a refused value): a digest that is not SHA-256's 64 lower-case
/// hexadecimal digits, and a last day that is no day, are refused at their
/// lines; and a finding of the hardware, whose record keeps a reason alone,
/// is acknowledged for neither.
#[test]
fn an_acknowledgement_s_digest_and_last_day_are_refused_where_they_do_not_read() {
    let a_digest = format!("    digest: {}\n", "a".repeat(64));
    let upper = format!("    digest: {}\n", "A".repeat(64));
    for (source, field, said) in [
        (
            isolation_acknowledged_with("    digest: ABC\n"),
            "acknowledge.digest",
            "a digest that is none",
        ),
        (
            isolation_acknowledged_with(&upper),
            "acknowledge.digest",
            "a digest that is none",
        ),
        (
            isolation_acknowledged_with("    expires: 31.12.2027\n"),
            "acknowledge.expires",
            "a day that is none",
        ),
        (
            isolation_acknowledged_with("    expires: 2027-02-30\n"),
            "acknowledge.expires",
            "a day that is none",
        ),
        (
            hardware_acknowledged(&a_digest),
            "acknowledge.digest",
            "acknowledged for no digest",
        ),
        (
            hardware_acknowledged("    expires: 2027-06-30\n"),
            "acknowledge.expires",
            "acknowledged for no time",
        ),
    ] {
        let Err(Error::Invalid(refused)) = on(TOGETHER, &source) else {
            panic!("refused as a value: {source}");
        };
        assert_eq!(refused.field, field, "{source}");
        assert!(
            refused.problem.contains(said),
            "{source}: {}",
            refused.problem
        );
        assert_eq!(Error::Invalid(refused).entry().id, "value-refused");
    }
    // A hardware finding acknowledged as it is, with its reason alone, reads.
    assert!(on(TOGETHER, &hardware_acknowledged("")).is_ok());
}

/// The gateway's file acknowledging `below-recommended-memory`, with `more`
/// beside its reason.
fn hardware_acknowledged(more: &str) -> String {
    format!(
        "{GATEWAY}acknowledge:\n  - warning: below-recommended-memory\n{more}    because: the \
         router's board has four gigabytes soldered on\n"
    )
}

#[test]
fn an_acknowledgement_nothing_answers_is_refused_once_every_finding_is_known() {
    let config = alone(
        "acknowledge:\n  - warning: account-id-displaced\n    subject: svcaal\n    digest: \
         f0de85594f74bdc505d84898eb081ef35fcaad06adac7efd1b400900a37f0acc\n    because: its \
         files move with it by name\n",
    )
    .expect("accepted");
    let said = warnings::said(&config, Vec::new(), Some(Known::Configuration));
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].warning.id(), "acknowledged-but-not-raised");
    assert_eq!(said[0].warning.entry.kind, atomos_catalogue::Kind::Refused);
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
        stopped.starts_with("gw.atomos.yaml: ")
            && stopped.contains("--> gw.atomos.yaml, line 2, acknowledge.warning"),
        "{stopped}"
    );
    // Where what is raised is not every finding of a command, nothing is
    // said of it.
    assert_eq!(warnings::said(&config, Vec::new(), None), Vec::new());
    // Raised for its subject, it is answered; for another, it is not.
    let raised =
        vec![Warning::held(&warnings::ACCOUNT_ID_DISPLACED, "the facts", "said").of("svcaal")];
    let said = warnings::said(&config, raised, Some(Known::Configuration));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].because.is_some());
    let other =
        vec![Warning::held(&warnings::ACCOUNT_ID_DISPLACED, "the facts", "said").of("svcaab")];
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
         because: the console is remote\n  - warning: known-vulnerability\n    subject: \
         CVE-2024-6387 openssh 1:9.2p1-2\n    digest: \
         abababababababababababababababababababababababababababababababab\n    because: \
         nothing reaches its SSH server\n",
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
    // The hardware, read last, knows every one but the finished image's,
    // which the software-advisory step alone holds to the feeds: it refuses
    // that one, and only that one (decision 0162).
    assert_eq!(refused(Known::Hardware).len(), 3);
    let of_the_image: Vec<String> = warnings::said_of_the_image(&config, Vec::new(), true)
        .into_iter()
        .map(|said| said.warning.text)
        .collect();
    assert_eq!(of_the_image.len(), 1, "{of_the_image:?}");
    assert!(
        of_the_image[0].contains("\"known-vulnerability\" of \"CVE-2024-6387 openssh 1:9.2p1-2\""),
        "{of_the_image:?}"
    );
    // A run that did not hold every image whole to today's feeds -- one
    // image incomplete, or an earlier report reproduced -- cannot say that
    // nothing raises it: it keeps the acknowledgement, and counts it.
    assert_eq!(
        warnings::said_of_the_image(&config, Vec::new(), false).len(),
        0
    );
    assert_eq!(warnings::unanswered_of_the_image(&config, &[]), 1);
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
    let raised = vec![Warning::held(
        &warnings::POOL_WITHOUT_INTEGRITY,
        "the facts",
        "said",
    )];
    let said = warnings::said(&config, raised, None);
    let _ = warnings::held(FILE, &config, &said);
}

#[test]
#[should_panic(expected = "root-over-ssh raised with subject Some(\"root\")")]
fn a_finding_raised_with_a_subject_its_entry_has_not_is_a_fault() {
    // No acknowledgement could answer it: one of this entry names none.
    let config = alone("").expect("accepted");
    let raised = vec![Warning::held(&warnings::ROOT_OVER_SSH, "the facts", "said").of("root")];
    let said = warnings::said(&config, raised, None);
    let _ = warnings::held(FILE, &config, &said);
}

#[test]
fn a_held_entry_is_known_before_any_operation_and_an_operation_s_is_never_held() {
    for entry in warnings::CATALOGUE {
        // About the desired state: known by the configuration, the tree
        // built from it, or the hardware it is for.
        if matches!(
            entry.kind,
            atomos_catalogue::Kind::Held | atomos_catalogue::Kind::Refused
        ) {
            assert!(entry.known < Known::Operation, "{}", entry.id);
        }
        assert_eq!(
            entry.known == Known::Hardware,
            entry.category == atomos_catalogue::Category::Hardware,
            "{}",
            entry.id
        );
    }
}

#[test]
fn an_acknowledgement_is_refused_that_names_no_warning() {
    let said = refusal(&unfiltered(
        "acknowledge:\n  - warning: clients-isolated\n    because: its phones call each other\n",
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
        let said = refusal(&unfiltered(&format!(
            "acknowledge:\n  - warning: {id}\n    because: the mirror is often down\n"
        )));
        assert!(said.contains("cannot be acknowledged"), "{id}: {said}");
        assert!(said.contains("about the operation"), "{id}: {said}");
        assert!(said.contains("acknowledge.warning"), "{said}");
    }
}

/// Verifies: REQ-OBSERVE-369. Technique: partition. Oracle: specification.
#[test]
fn a_check_a_running_machine_judges_cannot_be_acknowledged() {
    // A runtime entry is of the one catalogue and of the operational kind
    // (decision 0256 §2): written in an acknowledgement, it is refused as
    // about the operation, never as an identifier nothing knows -- one with
    // a subject and one without.
    for id in ["pool-room", "clock-offset"] {
        let said = refusal(&unfiltered(&format!(
            "acknowledge:\n  - warning: {id}\n    because: the pool is meant to be full\n"
        )));
        assert!(said.contains("about the operation"), "{id}: {said}");
        assert!(said.contains("docs/warnings/"), "{id}: {said}");
        assert!(warnings::entry(id).is_some_and(|entry| entry.check.is_some()));
    }
}

#[test]
fn information_and_an_error_cannot_be_acknowledged() {
    let said = refusal(&unfiltered(
        "acknowledge:\n  - warning: package-unit-disabled\n    because: the server runs by hand\n",
    ));
    assert!(said.contains("cannot be acknowledged"), "{said}");
    assert!(said.contains("it is information"), "{said}");
    assert!(said.contains("acknowledge.warning"), "{said}");
    let said = refusal(&unfiltered(
        "acknowledge:\n  - warning: acknowledged-but-not-raised\n    because: kept for later \
         on\n",
    ));
    assert!(said.contains("it is an error"), "{said}");
}

#[test]
fn a_subject_is_written_where_its_entry_has_one_and_nowhere_else() {
    let said = refusal(&unfiltered(
        "acknowledge:\n  - warning: clients-not-isolated\n    because: its phones call \
         each other directly\n",
    ));
    assert!(
        said.contains("raised once for each network, and the acknowledgement names none"),
        "{said}"
    );
    assert!(said.contains("write `subject:` beside it"), "{said}");
    let said = refusal(&unfiltered(&format!(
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
        let said = refusal(&unfiltered(&format!(
            "acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n    \
             because: {because}\n"
        )));
        assert!(said.contains("without a reason"), "{because}: {said}");
        assert!(said.contains("acknowledge.because"), "{said}");
    }
    // And `because` is not optional.
    assert!(
        on(
            TOGETHER,
            &unfiltered("acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n")
        )
        .is_err()
    );
}

#[test]
fn a_finding_is_acknowledged_once_for_each_subject() {
    let twice = "acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n    \
                 because: its phones call each other\n  - warning: clients-not-isolated\n    \
                 subject: lan\n    because: and the other reason too\n";
    assert!(
        refusal(&unfiltered(twice))
            .contains("\"clients-not-isolated\" of \"lan\" is acknowledged twice")
    );
    // Two subjects, two acknowledgements: each its own.
    let pooled = together(&format!("{}{}", unfiltered(""), TWO_POOLS));
    let two = format!(
        "acknowledge:\n{}{}",
        common::acknowledging(
            &pooled,
            "pool-without-integrity",
            Some("data"),
            "the laptop has one disk"
        ),
        common::acknowledging(
            &pooled,
            "pool-without-integrity",
            Some("scratch"),
            "nothing on it outlives a day"
        )
    );
    let config = together(&format!("{}{}{two}", unfiltered(""), TWO_POOLS));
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

/// Two pools of one disk each, neither mirrored.
const TWO_POOLS: &str = "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    holds: \
                         [state]\n    datasets:\n      - name: srv\n        path: /srv\n  - name: \
                         scratch\n    disks: 1\n    mirrored: false\n    datasets:\n      - name: \
                         tmp\n        path: /scratch\n";

#[test]
fn an_acknowledgement_answers_its_own_subject_s_finding_and_no_other() {
    // The gap decision 0154 closes: one reason for one pool silenced every
    // pool's, a later one among them.
    let one = format!(
        "acknowledge:\n{}",
        common::acknowledging(
            &together(&format!("{}{}", unfiltered(""), TWO_POOLS)),
            "pool-without-integrity",
            Some("data"),
            "the laptop has one disk"
        )
    );
    let config = together(&format!("{}{}{one}", unfiltered(""), TWO_POOLS));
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
    let copied = format!(
        "         - warning: pool-without-integrity\n           subject: scratch\n           \
         digest: {}\n           because: <why it is right anyway>",
        pools[0].warning.digest().expect("a held finding's")
    );
    for part in [
        "gw.atomos.yaml: warning[pool-without-integrity] holds the build until it is acknowledged",
        "acknowledge it in the machine's file",
        copied.as_str(),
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
                "{GATEWAY}pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    \
                 datasets:\n      - name: srv\n        path: /srv\n"
            ),
            "pools.mirrored",
            12,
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
        // Acknowledged as the refusal says it to copy: its own item, the
        // digest of the facts it was refused for among it.
        let acknowledged = format!(
            "{source}acknowledge:\n{}",
            common::listed(
                &stopped
                    .warning
                    .acknowledgement_item("this machine is right anyway")
            )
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
        lapsed: None,
    };
    let located = Warning::held(&warnings::DNS_WITHOUT_DNSSEC, "the facts", "unchecked").at(
        "dns.dnssec",
        atomos_config::error::Location { line: 9, column: 3 },
    );
    let unlocated = Warning::held(&warnings::STATE_IN_MEMORY, "the facts", "in memory");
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
const PUBLIC: &str = "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    speaks: \
                      [https]\n    reachable_from: [wan]\n";

#[test]
fn a_pool_without_redundancy_is_a_finding_only_where_the_risk_analysis_requires_it() {
    // Q-337, the owner's rule of 2026-12-20: a machine nobody depends on
    // needs no mirror, and a pool of one disk could not have one; a machine
    // others depend on does.
    let pool = "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      - \
                name: srv\n        path: /srv\n";
    let lone = alone(pool).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        atomos_config::caveats::derive(&lone)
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
            "the risk analysis requires it to be redundant: the internet reaches service web \
             (https), which this file asked for on tcp/443; it serves lan; it hosts services"
        ),
        "{}",
        unrepaired.text
    );
    // A hub nobody else depends on is to be redundant for the backups it
    // holds, and says that, not that others depend on it.
    let hub = alone(&format!(
        "vault:\n  unlock: passphrase\n{}",
        pool.replace(
            "mirrored: false\n",
            "mirrored: false\n    holds: [backups]\n"
        )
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
    let lone = alone(pool).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let raised = atomos_config::caveats::derive(&lone);
    let lost = raised
        .iter()
        .find(|warning| warning.id() == "data-without-backup")
        .expect("raised");
    assert_eq!(lost.entry.kind, atomos_catalogue::Kind::Held);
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
        pool.replace("disks: 2\n", "disks: 2\n    holds: [backups]\n")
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

/// A project whose `lan` lets its clients reach each other, with
/// `acknowledge` as given: its router provides `lan`, and so raises
/// `clients-not-isolated` at the project file's line.
fn together_in_a_project(acknowledge: &str) -> String {
    format!(
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
         range: 192.168.10.0/24\n    vlan: 10\n    isolation: none\nmachines:\n  - name: gw\n    \
         instances: one\n{acknowledge}"
    )
}

/// The project's router, with `more` in its file -- after its resolvers,
/// which a line indented by two continues.
fn together_router(project: &str, more: &str) -> Result<Config, Error> {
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

/// The project's acknowledgement of `clients-not-isolated` of `lan`, by the
/// digest of its facts ([`LAN`]).
const PHONES: &str = "acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n    \
                      digest: dc5411759ef9840eecf76151abecea530c73a4544994635c4d2223b4185e42f3\n    \
                      because: the phones of the VLAN call each other\n";

#[test]
fn the_project_acknowledges_a_warning_raised_at_its_own_lines() {
    let config = together_router(&together_in_a_project(PHONES), "").expect("assembled");
    let raised = atomos_config::caveats::derive(&config);
    let clients = raised
        .iter()
        .find(|warning| warning.id() == "clients-not-isolated")
        .expect("raised");
    assert!(warnings::of_the_project(&config, clients), "{clients:?}");
    assert_eq!(
        warnings::answered_by_the_project(&config, &raised),
        std::collections::BTreeSet::from([("clients-not-isolated", Some("lan".to_owned()))])
    );
    let said = warnings::said(&config, raised, Some(Known::Configuration));
    assert_eq!(
        said.iter()
            .find(|said| said.warning.id() == "clients-not-isolated")
            .and_then(|said| said.because.as_deref()),
        Some("the phones of the VLAN call each other")
    );
    // The project's acknowledgement is not the machine's: nothing is said of
    // it as unanswered by one machine's build, which knows only its own.
    assert!(
        said.iter()
            .all(|said| said.warning.id() != "acknowledged-but-not-raised"),
        "{said:?}"
    );
    // Without it, the same warning, said as one.
    let config = together_router(&together_in_a_project(""), "").expect("assembled");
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
    let project = together_in_a_project(
        "acknowledge:\n  - warning: dns-without-dnssec\n    because: the plant's resolver signs \
         nothing at all\n",
    );
    let config = together_router(
        &project,
        "  dnssec: false\nacknowledge:\n  - warning: clients-not-isolated\n    subject: \
         lan\n    because: its phones call each other\n",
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
    let config = together_router(
        &together_in_a_project(""),
        &format!(
            "acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n    digest: \
             {LAN}\n    because: this router's phones call each other\n"
        ),
    )
    .expect("assembled");
    let said = warnings::said(
        &config,
        atomos_config::caveats::derive(&config),
        Some(Known::Configuration),
    );
    assert_eq!(
        said.iter()
            .find(|said| said.warning.id() == "clients-not-isolated")
            .and_then(|said| said.because.as_deref()),
        Some("this router's phones call each other")
    );
}

#[test]
fn the_project_s_acknowledgements_are_held_to_a_machine_s_rules() {
    let refused = |acknowledge: &str| {
        let error = atomos_config::project::read(
            "atomos.project.yaml",
            &together_in_a_project(acknowledge),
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
            "acknowledge:\n  - warning: clients-isolated\n    because: its phones call each other\n",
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
            "acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n    \
             because: it is\n",
            "acknowledge.because",
            "without a reason",
        ),
        (
            &format!(
                "{PHONES}  - warning: clients-not-isolated\n    subject: lan\n    because: and \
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
    let stopped = |entry: &'static atomos_catalogue::Entry, text: &str| warnings::Stopped {
        path: "gw.atomos.yaml".to_owned(),
        warning: if entry.kind == atomos_catalogue::Kind::Held {
            Warning::held(entry, "the facts", text)
        } else {
            Warning::new(entry, text)
        },
        in_the_project: false,
        lapsed: None,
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

/// The digest of the facts of `pppoe-password-in-the-clear` of `wan`: the
/// framed digest (`digest::framed`, domain "atomos finding facts") of
/// "pppoe-password-in-the-clear", "wan", "networks.pppoe.authentication:
/// pap", as an independent implementation (Python's hashlib over the
/// length-prefixed fields) computes it.
const WAN_PAP: &str = "4a79911c3d00f4064eeda14f50877a2718851d3fe8a1c10126e7ec2a95fdb044";

/// The machine `gw` dialling `wan`, its session's `methods` and its
/// `acknowledge` as given.
fn wan_session(methods: &str, acknowledge: &str) -> Config {
    on(
        "networks:\n  - name: wan\n    internet: none\n",
        &format!(
            "networks:\n  - network: wan\n    pppoe:\n      username: ISP-user\n      password: \
             vault:isp\n{methods}vault:\n  unlock: passphrase\n{acknowledge}"
        ),
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// The findings `pppoe-password-in-the-clear` of `config`, as `validate`
/// says them.
fn password_in_the_clear(config: &Config) -> Vec<warnings::Said> {
    warnings::said(
        config,
        atomos_config::caveats::derive(config),
        Some(Known::Configuration),
    )
    .into_iter()
    .filter(|said| said.warning.id() == "pppoe-password-in-the-clear")
    .collect()
}

/// Whether `config` is held for `pppoe-password-in-the-clear`.
fn held_for_pap(config: &Config) -> bool {
    matches!(
        warnings::acknowledged(FILE, config),
        Err(Error::Unacknowledged(held)) if held
            .findings
            .iter()
            .any(|stopped| stopped.warning.id() == "pppoe-password-in-the-clear")
    )
}

/// REQ: A-7, Q-547's answer -- PAP is admitted only with the word
/// `pppoe-password-in-the-clear` acknowledged: raised once for the network
/// whose session writes `pap`, at that line, held until the configuration
/// acknowledges it for the network's facts, and never raised for CHAP, the
/// standard. Technique: state transition (left out -> `pap` held -> `pap`
/// acknowledged), partition of the field. Oracle: the decisions, and the
/// digest by an independent implementation ([`WAN_PAP`]).
#[test]
fn pap_written_is_the_password_in_the_clear_held_for_its_network_until_acknowledged() {
    // The standard: nothing raised, nothing held.
    let standard = wan_session("", "");
    assert_eq!(password_in_the_clear(&standard), []);
    assert!(!held_for_pap(&standard));
    // `pap`: raised once, for `wan`, at the line that writes it, held.
    let written = wan_session("      authentication: pap\n", "");
    let said = password_in_the_clear(&written);
    assert_eq!(said.len(), 1, "{said:?}");
    let warning = &said[0].warning;
    assert_eq!(
        (warning.entry.kind, warning.entry.impact),
        (
            atomos_catalogue::Kind::Held,
            Some(atomos_catalogue::Severity::Medium)
        )
    );
    assert_eq!(warning.entry.subject, Some("network"));
    assert_eq!(warning.subject.as_deref(), Some("wan"));
    assert_eq!(
        warning
            .at
            .as_ref()
            .map(|(field, location)| (field.as_str(), location.line)),
        Some(("networks.pppoe.authentication", 6))
    );
    assert_eq!(warning.digest().as_deref(), Some(WAN_PAP));
    for words in ["\"wan\"", "PAP", "in the clear", "discovery", "line 6"] {
        assert!(warning.text.contains(words), "{words}: {}", warning.text);
    }
    assert_eq!(said[0].because, None);
    assert!(held_for_pap(&written));
    // The hold as `validate` says it, held to
    // `tests/golden/pppoe-password-in-the-clear/held.txt` (`ATOMOS_BLESS=1`
    // writes it again, and `git diff` is what to read).
    let held =
        atomos_error::said(&warnings::acknowledged(FILE, &written).expect_err("held for the word"));
    for words in ["pppoe-password-in-the-clear", "subject: wan", WAN_PAP] {
        assert!(held.contains(words), "{words}: {held}");
    }
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/pppoe-password-in-the-clear/held.txt"),
        format!("{held}\n"),
    );
    // Acknowledged for `wan`'s facts: said as acknowledged, held no more.
    let acknowledged = wan_session(
        "      authentication: pap\n",
        &format!(
            "acknowledge:\n  - warning: pppoe-password-in-the-clear\n    subject: wan\n    \
             digest: {WAN_PAP}\n    because: the provider's concentrator takes PAP alone\n"
        ),
    );
    let said = password_in_the_clear(&acknowledged);
    assert_eq!(
        said.iter()
            .map(|said| said.because.as_deref())
            .collect::<Vec<_>>(),
        [Some("the provider's concentrator takes PAP alone")]
    );
    assert!(!held_for_pap(&acknowledged));
}

/// The digest of the facts of `tls-1-2-alone` of `dynupdate.no-ip.com`: the
/// framed digest (`digest::framed`, domain "atomos finding facts") of
/// "tls-1-2-alone", "dynupdate.no-ip.com" and "dynupdate.no-ip.com: TLS 1.2
/// by ECDHE with AES-256-GCM (ECDHE-ECDSA-AES256-GCM-SHA384:
/// ECDHE-RSA-AES256-GCM-SHA384)" -- the service and what its connection
/// takes -- as an independent implementation (Python's hashlib over the
/// length-prefixed fields) computes it.
const NO_IP: &str = "dd65aebb2b7f5a85dc4d2f2e9dcc4c415d78f9e8eb1700faa537c059af59cc68";

/// The same, of `carol.selfhost.de`.
const SELFHOST: &str = "e225c5593a7df36edaca00e8b9c0541e7e4239b41417d62cec70243eaa002e33";

/// A project whose `uplink` the internet reaches into, and its domain.
const KEPT: &str =
    "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n";

/// The machine's file keeping the domain by dyndns2 at `url`, its
/// `acknowledge` as given.
fn kept_at(url: &str, acknowledge: &str) -> String {
    format!(
        "networks:\n  - network: uplink\nvault:\n  unlock: passphrase\ndyndns:\n  dyndns2: \
         {url}\n  username: office\n  password: vault:dyndns\n{acknowledge}"
    )
}

/// An acknowledgement of `tls-1-2-alone` for `host`, with `more` beside
/// its reason.
fn tls_1_2_acknowledged(host: &str, more: &str) -> String {
    format!(
        "acknowledge:\n  - warning: tls-1-2-alone\n    subject: {host}\n{more}    because: the \
         provider's update host speaks nothing newer\n"
    )
}

/// Today, as the checks read it.
fn today() -> atomos_vault::administrator::Day {
    atomos_vault::administrator::Day::of(std::time::SystemTime::now())
}

/// The findings `tls-1-2-alone` of `config`, as `validate` says them.
fn tls_1_2_alone(config: &Config) -> Vec<warnings::Said> {
    warnings::said(
        config,
        atomos_config::caveats::derive(config),
        Some(Known::Configuration),
    )
    .into_iter()
    .filter(|said| said.warning.id() == "tls-1-2-alone")
    .collect()
}

/// Whether `config` is held for `tls-1-2-alone`.
fn held_for_tls_1_2(config: &Config) -> bool {
    matches!(
        warnings::acknowledged(FILE, config),
        Err(Error::Unacknowledged(held)) if held
            .findings
            .iter()
            .any(|stopped| stopped.warning.id() == "tls-1-2-alone")
    )
}

/// The acknowledgement a refusal `held` says to write for `tls-1-2-alone`,
/// its item as the list holds it, the reason filled in.
fn the_refusal_s_item(held: &str) -> String {
    let stop = held
        .split("\n\n")
        .find(|stop| stop.contains("warning[tls-1-2-alone]"))
        .expect("its stop");
    let lines: Vec<&str> = stop
        .lines()
        .skip_while(|line| line.trim() != "acknowledge:")
        .skip(1)
        .collect();
    let indent = lines
        .first()
        .map_or(0, |line| line.len() - line.trim_start().len());
    lines
        .iter()
        .flat_map(|line| [&line[indent..], "\n"])
        .collect::<String>()
        .replace(
            "<why it is right anyway>",
            "the provider speaks nothing newer",
        )
}

/// The words the machine's claim `dyndns:reads/tls_1_2` asks the program's
/// journal for, where `config` claims it -- asked of this boot's journal of
/// the program's own lines, by the name it says them under.
fn tls_1_2_claimed(config: &Config) -> Option<String> {
    let claim = atomos_config::expectations::derive(config)
        .into_iter()
        .find(|claim| claim.id == "dyndns:reads/tls_1_2")?;
    match claim.check {
        atomos_config::expectations::Check::CommandOutputContains { argv, needle }
            if argv
                == [
                    "journalctl".to_owned(),
                    "--boot".to_owned(),
                    format!("SYSLOG_IDENTIFIER={}", atomos_programs::DYNDNS.name),
                    "--output=cat".to_owned(),
                    "--no-pager".to_owned(),
                ] =>
        {
            Some(needle)
        }
        _ => None,
    }
}

/// REQ: D-20261222-2056-2 (the owner's F8 (b) and F45 (b)), Q-412 -- a
/// provider of dynamic DNS that atomos measured speaking TLS 1.2 alone is
/// raised once, for its host, at the URL that names it, and held; the
/// refusal says plainly what the provider speaks and the acknowledgement to
/// write, digest and review day included, and that text, pasted as it says,
/// answers it -- only then is the host the one the program speaks TLS 1.2
/// with. A provider of TLS 1.3 raises nothing. Technique: state transition
/// (TLS 1.3's provider -> TLS 1.2's held -> its refusal's acknowledgement
/// pasted). Oracle: the decisions, the measurement (decision 0066, amended
/// 2026-12-25), and the digest by an independent implementation
/// ([`NO_IP`]).
#[test]
fn a_provider_of_tls_1_2_alone_is_held_until_the_acknowledgement_its_refusal_says_is_written() {
    // TLS 1.3's providers -- OVH's API host among them: nothing raised.
    for url in [
        "https://dyndns.example.net/nic/update",
        "https://dns.eu.ovhapis.com/nic/update",
    ] {
        let config = on(KEPT, &kept_at(url, "")).expect("accepted");
        assert_eq!(tls_1_2_alone(&config), [], "{url}");
        assert!(!held_for_tls_1_2(&config), "{url}");
        let dyndns = config.dyndns.as_ref().expect("the block");
        assert_eq!(dyndns.tls_1_2_with(&config), None, "{url}");
    }
    // No-IP's update host, in whatever case: raised once, held.
    let written =
        on(KEPT, &kept_at("https://DynUpdate.No-IP.com/nic/update", "")).expect("accepted");
    let said = tls_1_2_alone(&written);
    assert_eq!(said.len(), 1, "{said:?}");
    let warning = &said[0].warning;
    assert_eq!(
        (warning.entry.kind, warning.entry.impact),
        (
            atomos_catalogue::Kind::Held,
            Some(atomos_catalogue::Severity::Medium)
        )
    );
    assert_eq!(warning.subject.as_deref(), Some("dynupdate.no-ip.com"));
    assert_eq!(
        warning
            .at
            .as_ref()
            .map(|(field, location)| (field.as_str(), location.line)),
        Some(("dyndns.dyndns2", 6))
    );
    assert_eq!(warning.digest().as_deref(), Some(NO_IP));
    for words in [
        "No-IP's update host (dynupdate.no-ip.com)",
        "speaks TLS 1.2 alone -- measured 2026-12-25",
        "every update fails at its handshake",
        "TLS 1.2 by ECDHE with AES-256-GCM",
        "every other connection of the machine stays TLS 1.3's",
        "at most a year ahead (Q-412)",
    ] {
        assert!(warning.text.contains(words), "{words}: {}", warning.text);
    }
    assert!(held_for_tls_1_2(&written));
    let held =
        atomos_error::said(&warnings::acknowledged(FILE, &written).expect_err("held for it"));
    assert!(
        held.contains("warning[tls-1-2-alone] holds the build until it is acknowledged"),
        "{held}"
    );
    // What the refusal says to write, pasted as it says it, a reason given.
    let item = the_refusal_s_item(&held);
    // Its review day the latest the bound allows -- a year from the day it
    // was said, which the check below holds it to.
    for line in [
        "- warning: tls-1-2-alone\n",
        "  subject: dynupdate.no-ip.com\n",
        &format!("  digest: {NO_IP}\n"),
        "  expires: ",
    ] {
        assert!(item.contains(line), "{line:?} in {item:?}");
    }
    let expires: atomos_vault::administrator::Day = item
        .lines()
        .find_map(|line| line.strip_prefix("  expires: "))
        .expect("a review day")
        .parse()
        .expect("a day");
    let now = today();
    assert!(
        [now.years_later(1), now.days_later(-1).years_later(1)].contains(&expires),
        "{expires} is not a year from {now}"
    );
    let pasted: String = item.lines().flat_map(|line| ["  ", line, "\n"]).collect();
    let acknowledged = on(
        KEPT,
        &kept_at(
            "https://dynupdate.no-ip.com/nic/update",
            &format!("acknowledge:\n{pasted}"),
        ),
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    assert_eq!(
        tls_1_2_alone(&acknowledged)
            .iter()
            .map(|said| said.because.as_deref())
            .collect::<Vec<_>>(),
        [Some("the provider speaks nothing newer")]
    );
    assert!(!held_for_tls_1_2(&acknowledged));
    let dyndns = acknowledged.dyndns.as_ref().expect("the block");
    assert_eq!(
        dyndns
            .tls_1_2_with(&acknowledged)
            .map(|service| service.host),
        Some("dynupdate.no-ip.com")
    );
    // The program is told so, and the machine's claim asks for its words.
    assert_eq!(
        tls_1_2_claimed(&acknowledged).as_deref(),
        Some("; TLS 1.2 is spoken with dynupdate.no-ip.com alone, as the project acknowledges")
    );
}

/// REQ: Q-412 -- a declared cryptographic exception names a review day at
/// most a year ahead: an acknowledgement of `tls-1-2-alone` without one, or
/// with one past a year from today, is refused at its line. Technique:
/// boundary values (none; past a year by more than the day a test may
/// straddle -- the exact day is the unit test's, on a fixed today). Oracle:
/// the owner's words.
#[test]
fn a_declared_tls_1_2_without_a_review_day_within_a_year_is_refused() {
    let past = today().years_later(1).days_later(2);
    for (more, found) in [
        (format!("    digest: {NO_IP}\n"), "nothing".to_owned()),
        (
            format!("    digest: {NO_IP}\n    expires: {past}\n"),
            format!("\"{past}\""),
        ),
    ] {
        let source = kept_at(
            "https://dynupdate.no-ip.com/nic/update",
            &tls_1_2_acknowledged("dynupdate.no-ip.com", &more),
        );
        let Err(Error::Invalid(refused)) = on(KEPT, &source) else {
            panic!("refused as a value: {source}");
        };
        assert_eq!(refused.field, "acknowledge.expires", "{source}");
        assert_eq!(refused.found, found, "{source}");
        assert!(
            refused
                .problem
                .contains("a review day at most a year ahead (Q-412)")
                && refused.expected.ends_with(" at the latest"),
            "{refused:?}"
        );
    }
}

/// REQ: D-20261222-2056-2 -- an acknowledgement of a service atomos does
/// not list as speaking TLS 1.2 alone is refused as needless, saying so; one
/// of a listed service the machine does not ask is refused as nothing
/// raises it. Technique: equivalence classes of the acknowledged host (a
/// provider of TLS 1.3; a listed provider not asked). Oracle: the policy's
/// table, and decision 0154 (an acknowledgement nothing answers is
/// refused).
#[test]
fn an_acknowledgement_of_tls_1_2_nothing_needs_is_refused_as_needless() {
    let until = format!(
        "    digest: {SELFHOST}\n    expires: {}\n",
        today().years_later(1).days_later(-2)
    );
    for (url, host, says) in [
        (
            "https://dns.eu.ovhapis.com/nic/update",
            "dns.eu.ovhapis.com",
            "nothing raises it -- dns.eu.ovhapis.com is no service atomos lists as speaking TLS \
             1.2 alone, and is asked in TLS 1.3 as every other is: the acknowledgement is needless",
        ),
        (
            "https://dyndns.example.net/nic/update",
            "carol.selfhost.de",
            "and nothing raises it: take the acknowledgement out",
        ),
    ] {
        let needless =
            on(KEPT, &kept_at(url, &tls_1_2_acknowledged(host, &until))).expect("accepted");
        let Err(Error::Unacknowledged(refused)) = warnings::acknowledged(FILE, &needless) else {
            panic!("refused: {host}");
        };
        let stopped: Vec<_> = refused
            .findings
            .iter()
            .filter(|stopped| stopped.warning.id() == "acknowledged-but-not-raised")
            .collect();
        assert_eq!(stopped.len(), 1, "{refused}");
        assert!(stopped[0].warning.text.contains(says), "{refused}");
        assert_eq!(
            needless
                .dyndns
                .as_ref()
                .and_then(|dyndns| dyndns.tls_1_2_with(&needless)),
            None
        );
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Property of the reader of a declared TLS 1.2 (Q-412): an
    /// acknowledgement of `tls-1-2-alone` is read exactly where its review
    /// day is written, reads as a day, and is no more than a year from
    /// today -- a day already past reads, and lapses (decision 0154) -- and
    /// then answers only while that day has not passed. The days a day
    /// either side of today and of the year's end are left to the unit test
    /// of the bound, which holds today fixed: a run may straddle midnight.
    #[test]
    fn a_declared_tls_1_2_is_read_exactly_within_its_year(
        offset in -800i64..800,
        written in proptest::bool::ANY,
    ) {
        let today = today();
        let day = today.days_later(offset);
        let latest = today.years_later(1);
        proptest::prop_assume!(day.number().abs_diff(latest.number()) > 1);
        proptest::prop_assume!(day.number().abs_diff(today.number()) > 1);
        let expires = if written { format!("    expires: {day}\n") } else { String::new() };
        let source = kept_at(
            "https://carol.selfhost.de/nic/update",
            &tls_1_2_acknowledged(
                "carol.selfhost.de",
                &format!("    digest: {SELFHOST}\n{expires}"),
            ),
        );
        let read = on(KEPT, &source);
        proptest::prop_assert_eq!(read.is_ok(), written && day <= latest, "{}", source);
        if let Ok(config) = read {
            proptest::prop_assert_eq!(held_for_tls_1_2(&config), day < today);
        }
    }
}
