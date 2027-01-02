// SPDX-License-Identifier: Apache-2.0

//! The catalogue of findings against a configuration (decision 0154,
//! Q-225): a held finding acknowledged by its identifier -- and its subject
//! -- with a reason is said as acknowledged, one not acknowledged holds the
//! command whatever the risk analysis weighs, and an acknowledgement is
//! refused that names no finding, one that is not held, one without the
//! subject its entry has or with one it has not, one twice, or one that
//! gives no reason.

mod common;

use std::fmt::Write as _;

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

/// The digest of the facts of `clients-not-isolated` of `lan` in the project
/// `gw` of [`TOGETHER`]: the framed digest (`digest::framed`, domain "atomos
/// finding facts") of "clients-not-isolated", "lan", "networks.isolation:
/// none; project: gw" -- the project's name among the facts of a finding of
/// its file's line -- as an independent implementation (Python's hashlib
/// over the length-prefixed fields) computes it.
const LAN: &str = "25a7ceec0e17dc2beccf22c72e7efe746e01f68223540e5e0b1eb828d356281f";

/// The same in the project `office` of [`together_in_a_project`], its facts
/// "networks.isolation: none; project: office".
const LAN_OFFICE: &str = "f01a7457a27e5d618fb14a15838d0b5eca0ef3f63cf29f93b1baf128b84dca1d";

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
        said.lapsed.map(|lapsed| lapsed.why),
        Some(atomos_config::schema::acknowledge::Lapse::FactsChanged {
            written: other.clone(),
            now: digest.clone(),
        })
    );
    let Err(Error::Unacknowledged(stopped)) = warnings::acknowledged(FILE, &changed.clone().into())
    else {
        panic!("held again");
    };
    let told = stopped
        .files
        .iter()
        .find(|file| {
            file.stops
                .iter()
                .any(|held| held.warning.id() == "clients-not-isolated")
        })
        .expect("the isolation held again")
        .to_string();
    assert!(
        told.contains(&format!(
            "  = its acknowledgement answers it no more: the facts it was given for have \
             changed: it names the digest {other}, and theirs is now {digest}"
        )) && told.contains(&format!("          digest: {digest}\n")),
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
            warnings::acknowledged(FILE, &expired.clone().into()),
            Err(Error::Unacknowledged(held)) if held
                .stops()
                .any(|(_, stop)| stop.warning.id() == "clients-not-isolated")
        ),
        "held again"
    );
}

/// Partition of what binds an acknowledgement, as written (decision 0282,
/// E1: a refused value): a last day that is no day is refused at its line;
/// a finding of the hardware, whose record keeps a reason alone, is
/// acknowledged for neither a digest nor a last day; and a digest that is
/// not SHA-256's 64 lower-case hexadecimal digits answers nothing, its
/// finding held again with the digest to write -- one edit mends it
/// (clarity round 51, A51-12).
#[test]
fn an_acknowledgement_s_digest_and_last_day_are_refused_where_they_do_not_read() {
    let a_digest = format!("    digest: {}\n", "a".repeat(64));
    let digest = isolation_said(&together(&unfiltered("")))
        .warning
        .digest()
        .expect("a held finding's");
    for written in ["ABC", &digest.to_uppercase(), "3f9a...c1"] {
        let said = isolation_said(&together(&isolation_acknowledged_with(&format!(
            "    digest: {written}\n"
        ))));
        assert_eq!(
            said.lapsed.map(|lapsed| lapsed.why),
            Some(atomos_config::schema::acknowledge::Lapse::Undigestible {
                written: written.to_owned(),
                now: digest.clone(),
            }),
            "{written}"
        );
    }
    for (source, field, said) in [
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
    // The digest of the facts the finding raised below says.
    let digest = Warning::held(&warnings::POOL_ON_EXTERNAL_DISKS, "the facts", "said")
        .of("data")
        .digest()
        .expect("a finding with facts");
    let config = alone(&format!(
        "acknowledge:\n  - warning: pool-on-external-disks\n    subject: data\n    digest: \
         {digest}\n    because: its disks stay where the machine stays\n"
    ))
    .expect("accepted");
    let said = warnings::said(&config, Vec::new(), Some(Known::Configuration));
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].warning.id(), "acknowledged-but-not-raised");
    assert_eq!(said[0].warning.entry.kind, atomos_catalogue::Kind::Refused);
    assert!(
        said[0]
            .warning
            .text
            .contains("\"pool-on-external-disks\" of \"data\"")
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
        vec![Warning::held(&warnings::POOL_ON_EXTERNAL_DISKS, "the facts", "said").of("data")];
    let said = warnings::said(&config, raised, Some(Known::Configuration));
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].because.is_some());
    let other =
        vec![Warning::held(&warnings::POOL_ON_EXTERNAL_DISKS, "the facts", "said").of("spare")];
    let said = warnings::said(&config, other, Some(Known::Configuration));
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(
        said[0].because, None,
        "another pool's finding is not answered"
    );
    assert_eq!(said[1].warning.id(), "acknowledged-but-not-raised");
}

/// Verifies: REQ-CONFIG-194. Technique: partition -- the one entry held
/// on one way and said alone on another, acknowledged on each. Oracle: the
/// coordinator's ruling of 2026-12-28 and decision 0154 -- an
/// acknowledgement answers a finding that holds the build, and one that
/// answers nothing is refused, as it would silence the finding unread the
/// day it holds again.
#[test]
fn an_acknowledgement_of_a_finding_said_without_holding_is_refused() {
    let acknowledged = |unlock: &str| {
        // The digest of the facts the held finding says.
        let digest = Warning::held(
            &warnings::UNBUILT_TPM_STAGING,
            format!("vault: unlock: {unlock}"),
            "said",
        )
        .digest()
        .expect("a finding with facts");
        // An encrypted pool, which the vault opens.
        let config = alone(&format!(
            "pools:\n  - name: data\n    disks: 1\n    encrypted: true\n    datasets:\n      - \
             name: srv\n        path: /srv\nvault:\n  unlock: {unlock}\nacknowledge:\n  - \
             warning: unbuilt-tpm-staging\n    digest: {digest}\n    because: the test stands \
             in for atomos Setup\n"
        ))
        .expect("accepted");
        let raised = warnings::of_the_configuration(&config.clone().into());
        warnings::said(&config, raised, Some(Known::Configuration))
    };
    // The TPM's way: held, and answered.
    let said = acknowledged("tpm");
    let staging = said
        .iter()
        .find(|said| said.warning.id() == "unbuilt-tpm-staging")
        .expect("raised");
    assert!(staging.because.is_some(), "{said:?}");
    assert!(
        said.iter()
            .all(|said| said.warning.id() != "acknowledged-but-not-raised"),
        "{said:?}"
    );
    // A passphrase's way: said, not held, and its acknowledgement refused.
    let said = acknowledged("passphrase");
    let staging = said
        .iter()
        .find(|said| said.warning.id() == "unbuilt-tpm-staging")
        .expect("raised");
    assert_eq!(staging.because, None, "{said:?}");
    let refused: Vec<&warnings::Said> = said
        .iter()
        .filter(|said| said.warning.id() == "acknowledged-but-not-raised")
        .collect();
    assert_eq!(refused.len(), 1, "{said:?}");
    let text = &refused[0].warning.text;
    assert!(
        text.contains("\"unbuilt-tpm-staging\" is acknowledged")
            && text.contains("said without holding the build")
            && text.contains("take the acknowledgement out"),
        "{text}"
    );
    assert!(warnings::stops(refused[0]));
}

#[test]
fn an_acknowledgement_is_refused_by_the_first_command_that_knows_its_entry() {
    let config = alone(
        "acknowledge:\n  - warning: below-recommended-memory\n    \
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
    // `build` reads its tree too, which knows no held finding of its own
    // (an account's id the image holds is refused, REQ-PERM-184).
    let built = refused(Known::Tree);
    assert_eq!(built.len(), 1, "{built:?}");
    // The hardware, read last, knows every one but the finished image's,
    // which the software-advisory step alone holds to the feeds: it refuses
    // that one, and only that one (decision 0162).
    let known = refused(Known::Hardware);
    assert_eq!(known.len(), 2, "{known:?}");
    assert!(
        known
            .iter()
            .any(|said| said.contains("\"below-recommended-memory\"")),
        "{known:?}"
    );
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
    let Err(Error::Unacknowledged(stopped)) = warnings::acknowledged(FILE, &config.clone().into())
    else {
        panic!("a stale acknowledgement passes validate");
    };
    let stops: Vec<&warnings::Stop> = stopped.stops().map(|(_, stop)| stop).collect();
    assert_eq!(stops.len(), 1, "{stopped}");
    assert_eq!(stops[0].warning.id(), "acknowledged-but-not-raised");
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
    for entry in warnings::catalogue() {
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
        "emergency-sheet-outdated",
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
        assert!(
            said.contains(&format!(
                "its page says how, https://atomos.ts13.de/manual/reference/warnings/{id}.html"
            )),
            "{id}: {said}"
        );
        assert!(warnings::entry(id).is_some_and(|entry| entry.check().is_some()));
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

/// Two pools of one disk each, each surviving none.
const TWO_POOLS: &str = "pools:\n  - name: data\n    disks: 1\n    holds: \
                         [state]\n    datasets:\n      - name: srv\n        path: /srv\n  - name: \
                         scratch\n    disks: 1\n    datasets:\n      - name: \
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
    let Err(Error::Unacknowledged(refused)) = warnings::acknowledged(FILE, &config.clone().into())
    else {
        panic!("the second pool's finding holds the build");
    };
    let pools: Vec<(&warnings::Stopped, &warnings::Stop)> = refused
        .stops()
        .filter(|(_, stop)| stop.warning.id() == "pool-without-integrity")
        .collect();
    assert_eq!(pools.len(), 1, "{refused}");
    let (file, pool) = pools[0];
    assert_eq!(pool.warning.subject.as_deref(), Some("scratch"));
    let said = file.to_string();
    let copied = format!(
        "        - warning: pool-without-integrity\n          subject: scratch\n          \
         digest: {}\n          because: <why it is right anyway>",
        pool.warning.digest().expect("a held finding's")
    );
    for part in [
        "gw.atomos.yaml: warning[pool-without-integrity] holds the build until it is acknowledged",
        "acknowledge it in the machine's file",
        copied.as_str(),
        "mend it, or acknowledge it in the machine's file",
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
            "pool-headroom-lowered",
            "",
            "pools:\n  - name: data\n    disks: 3\n    headroom: 2%\n    datasets:\n      - \
             name: srv\n        path: /srv\n"
                .to_owned(),
            "pools.headroom",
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
        let Err(Error::Unacknowledged(refused)) =
            warnings::acknowledged(FILE, &config.clone().into())
        else {
            panic!("{id} builds unacknowledged");
        };
        let (_, stopped) = refused
            .stops()
            .find(|(_, stop)| stop.warning.id() == id)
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
                    .acknowledgement_item("this machine is right anyway", None)
            )
        );
        let config = on(blocks, &acknowledged).expect("acknowledged");
        let said = warnings::said(
            &config,
            warnings::of_the_configuration(&config.clone().into()),
            None,
        );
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
    let stopped = |warnings: [Warning; 2]| warnings::Unacknowledged {
        files: vec![warnings::Stopped {
            path: FILE.to_owned(),
            in_the_project: false,
            stops: warnings
                .into_iter()
                .map(|warning| warnings::Stop {
                    warning,
                    in_the_project: false,
                    lapsed: None,
                })
                .collect(),
            listed: None,
        }],
    };
    let located = Warning::held(&warnings::DNS_WITHOUT_DNSSEC, "the facts", "unchecked").at(
        "dns.dnssec",
        atomos_config::error::Location { line: 9, column: 3 },
    );
    let unlocated = Warning::held(&warnings::STATE_IN_MEMORY, "the facts", "in memory");
    let first = stopped([located.clone(), unlocated.clone()]).at();
    assert_eq!(first.field(), "dns.dnssec");
    let lineless = stopped([unlocated, located]).at();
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
    let pool = "pools:\n  - name: data\n    disks: 1\n    datasets:\n      - \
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
        pool.replace("disks: 1\n", "disks: 1\n    holds: [backups]\n")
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
/// digest of its facts ([`LAN_OFFICE`]).
const PHONES: &str = "acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n    \
                      digest: f01a7457a27e5d618fb14a15838d0b5eca0ef3f63cf29f93b1baf128b84dca1d\n    \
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
             {LAN_OFFICE}\n    because: this router's phones call each other\n"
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
    // each said whole, one after the other, a blank line between -- and the
    // findings of one file answered by one block, below its last.
    let stop = |entry: &'static atomos_catalogue::Entry, text: &str| warnings::Stop {
        warning: if entry.kind == atomos_catalogue::Kind::Held {
            Warning::held(entry, "the facts", text)
        } else {
            Warning::new(entry, text)
        },
        in_the_project: false,
        lapsed: None,
    };
    let stopped = |stops: Vec<warnings::Stop>| warnings::Stopped {
        path: "gw.atomos.yaml".to_owned(),
        in_the_project: false,
        stops,
        listed: None,
    };
    let first = stop(
        &warnings::UNBUILT_TPM_STAGING,
        "the vault is not sealed to the TPM",
    );
    let second = stop(&warnings::UNBUILT_JOURNAL_SEALING, "not tamper-evident");
    let alone = stopped(vec![first.clone()]);
    assert_eq!(
        warnings::Unacknowledged {
            files: vec![alone.clone()],
        }
        .to_string(),
        alone.to_string()
    );
    let both = stopped(vec![first, second]);
    let said = both.to_string();
    let [one, other] = both.diagnostics().try_into().expect("one each");
    assert_eq!(
        said,
        format!(
            "{}\n\n{}",
            one.rendered(&|_: &str| None),
            other.rendered(&|_: &str| None)
        )
    );
    assert!(one.block.is_none() && other.block.is_some(), "{said}");
    assert!(
        said.contains("unbuilt-tpm-staging") && said.contains("unbuilt-journal-sealing"),
        "{said}"
    );
    // Two files: each said whole, a blank line between.
    let project = warnings::Stopped {
        in_the_project: true,
        ..alone.clone()
    };
    assert_eq!(
        warnings::Unacknowledged {
            files: vec![alone.clone(), project.clone()],
        }
        .to_string(),
        format!("{alone}\n\n{project}")
    );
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
        warnings::acknowledged(FILE, &config.clone().into()),
        Err(Error::Unacknowledged(held)) if held
            .stops()
            .any(|(_, stop)| stop.warning.id() == "pppoe-password-in-the-clear")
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
    let held = atomos_error::said(
        &warnings::acknowledged(FILE, &written.clone().into()).expect_err("held for the word"),
    );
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

/// The acknowledgements a property's configuration of `wan` may write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Acknowledged {
    /// None.
    Not,
    /// `pppoe-password-in-the-clear` for `wan`, by another digest than its
    /// facts'.
    Stale,
    /// `pppoe-password-in-the-clear` for `wan`, by its facts' digest.
    Right,
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// REQ: A-7 -- no configuration admits PAP without its acknowledgement:
    /// whatever method a session writes, and whatever acknowledgement
    /// beside it, a configuration whose session admits PAP is held for
    /// `pppoe-password-in-the-clear` unless that word is acknowledged by
    /// its facts' digest -- and a configuration held is never built, so no
    /// line's engine is ever handed PAP unacknowledged, where atomos's own
    /// client Naks a concentrator's PAP for CHAP (the client's breakers).
    /// Technique: property over the method's words, the standard's and the
    /// refused ones among them, and three acknowledgements. Oracle: the
    /// policy (A-7, Q-547's answer).
    #[test]
    fn no_configuration_admits_pap_without_its_acknowledgement(
        method in proptest::sample::select(vec![
            "", "pap", "chap", "PAP", "ms_chap", "ms_chap_v1", "ms_chap_v2", "eap", "eap_md5",
            "pap,chap", "none",
        ]),
        acknowledged in proptest::sample::select(vec![
            Acknowledged::Not,
            Acknowledged::Stale,
            Acknowledged::Right,
        ]),
    ) {
        let methods = if method.is_empty() {
            String::new()
        } else {
            format!("      authentication: {method}\n")
        };
        let digest = match acknowledged {
            Acknowledged::Not => None,
            Acknowledged::Stale => Some("0".repeat(64)),
            Acknowledged::Right => Some(WAN_PAP.to_owned()),
        };
        let acknowledge = digest.map_or_else(String::new, |digest| {
            format!(
                "acknowledge:\n  - warning: pppoe-password-in-the-clear\n    subject: wan\n    \
                 digest: {digest}\n    because: the provider's concentrator takes PAP alone\n"
            )
        });
        let read = on(
            "networks:\n  - name: wan\n    internet: none\n",
            &format!(
                "networks:\n  - network: wan\n    pppoe:\n      username: ISP-user\n      \
                 password: vault:isp\n{methods}vault:\n  unlock: passphrase\n{acknowledge}"
            ),
        );
        let Ok(config) = read else {
            // Refused: nothing is built of it. What the policy admits is
            // never refused for its method.
            proptest::prop_assert!(
                !((method.is_empty() && acknowledged == Acknowledged::Not)
                    || (method == "pap" && acknowledged != Acknowledged::Stale)),
                "{method:?} {acknowledged:?} refused"
            );
            return Ok(());
        };
        let pppoe = config.networks[0].pppoe.as_ref().expect("the session");
        let admits = pppoe.methods().admits_pap();
        proptest::prop_assert_eq!(admits, method == "pap");
        proptest::prop_assert_eq!(
            held_for_pap(&config),
            admits && acknowledged != Acknowledged::Right,
            "{} {:?}", method, acknowledged
        );
    }
}

/// The project `home` of two single machines, `gw` and `files`, with `more`
/// after its machines: an owner and a recovery key, an acknowledgement.
fn home(more: &str) -> String {
    format!(
        "name: home\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
         instances: one\n{more}"
    )
}

/// The end of a machine's file whose vault its TPM opens, for its pool
/// [`with_an_encrypted_pool`] lays: `unbuilt-tpm-staging` and that pool's
/// `data-without-backup` acknowledged -- each by the digest of its facts,
/// `vault: unlock: tpm` and `pools: data; backed up: no`, as Python's
/// hashlib computes the framing -- so that what is left to hold it is what
/// this file's tests are about.
const TPM: &str = "vault:\n  unlock: tpm\nacknowledge:\n  - warning: unbuilt-tpm-staging\n    \
                   digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753\n    \
                   because: the test's stand-in seals the vault\n  - warning: \
                   data-without-backup\n    digest: \
                   7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e\n    because: \
                   the test's pool holds nothing to lose\n";

/// A machine's file with an encrypted pool `data`, mounted at /srv, which
/// its vault, opened as `vault` says, gives its key: the vault opened for
/// something.
fn with_an_encrypted_pool(vault: &str) -> String {
    format!(
        "pools:\n  - name: data\n    disks: 2\n    encrypted: true\n    datasets:\n      - name: \
         srv\n        path: /srv\n{vault}"
    )
}

/// The digest of the facts of `unlock-key-without-escrow` in the project
/// `home`: the framed digest (`digest::framed`, domain "atomos finding
/// facts") of "unlock-key-without-escrow", no subject, and "vault.unlock:
/// tpm; recovery: none; project: home", as Python's hashlib over the
/// length-prefixed fields computes it -- the project's facts, one for every
/// machine of it.
const NO_RECOVERY_KEY: &str = "ae060038d91f34b85761e33f28d2811f16ec5f4acaa9178fab2cc0c4d401bb4d";

/// The same in a project of another name, `away`, its facts "...;
/// project: away".
const NO_RECOVERY_KEY_AWAY: &str =
    "29901538e5f3d43730a6cce940f4a3c7ff6087c6a30c2f0044c37b7586e9aedd";

/// The machines of the project `project`, each read from its file in
/// `files` -- one it names nothing for from an empty file -- as `validate`
/// assembles them.
fn validated_machines(project: &str, files: &[(&str, &str)]) -> Vec<Config> {
    atomos_config::recommended::by_name(project, files)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// `unlock-key-without-escrow` as `config` raises it, if it does.
fn escrowed_nowhere(config: &Config) -> Option<Warning> {
    warnings::of_the_configuration(&config.clone().into())
        .into_iter()
        .find(|warning| warning.id() == warnings::UNLOCK_KEY_WITHOUT_ESCROW.id)
}

/// Verifies: REQ-VAULT-340, REQ-VAULT-341. Technique: decision-table.
/// Oracle: specification.
///
/// Its two conditions, every row: raised on a machine whose TPM opens its
/// vault in a project with no recovery key, and on no other -- a
/// passphrase's vault, no vault, a project with a recovery key -- where a
/// project with a key gives every machine of it the key, which its image
/// carries (`updates:recovery`), whatever opens the vault.
#[test]
fn a_machine_its_tpm_opens_is_held_where_its_project_has_no_recovery_key_and_nowhere_else() {
    let (recovered, key) = common::administrators::admitting_with_a_recovery_key("home");
    for vault in ["", "vault:\n  unlock: passphrase\n", TPM] {
        let file = if vault.is_empty() {
            String::new()
        } else {
            with_an_encrypted_pool(vault)
        };
        for (with_a_key, more) in [(false, ""), (true, recovered.as_str())] {
            let machines = validated_machines(&home(more), &[("gw", &file)]);
            let gw = common::projects::named(&machines, "gw");
            let row = format!("vault {vault:?}, a recovery key: {with_a_key}");
            assert_eq!(
                escrowed_nowhere(gw).is_some(),
                vault == TPM && !with_a_key,
                "{row}"
            );
            // The key the project has is every machine's, the TPM's or not.
            assert_eq!(
                gw.recovery
                    .as_ref()
                    .map(|recovery| recovery.key.to_string()),
                with_a_key.then(|| key.to_string()),
                "{row}"
            );
            let claims = atomos_config::expectations::derive(gw);
            let carried = claims.iter().find(|claim| claim.id == "updates:recovery");
            assert_eq!(carried.is_some(), with_a_key, "{row}");
            if let Some(carried) = carried {
                assert_eq!(
                    carried.check,
                    atomos_config::expectations::Check::FileContains {
                        path: "/etc/atomos/recovery".to_owned(),
                        needle: format!("{key}\n"),
                    },
                    "{row}"
                );
            }
        }
    }
}

/// Verifies: REQ-VAULT-340. Technique: partition. Oracle: specification.
///
/// Held, and said where the project's file can answer it: at the machine's
/// entry in its `machines`, a reliability finding of high impact, named by
/// the project's facts alone -- one digest on every machine -- with what
/// the machine loses with its TPM: what each encrypted pool holds, or, with
/// none, its vault until it is installed anew.
#[test]
fn a_machine_whose_unlock_key_is_escrowed_nowhere_is_told_what_it_loses_with_its_tpm() {
    let mut machines = validated_machines(
        &home(""),
        &[
            ("gw", &with_an_encrypted_pool(TPM)),
            ("files", &with_an_encrypted_pool(TPM)),
        ],
    );
    // gw stands for a machine whose vault holds no pool's key -- a secret a
    // field references, say: its pool is taken out once the files are read.
    machines
        .iter_mut()
        .filter(|machine| machine.name.value == "gw")
        .for_each(|gw| gw.pools.clear());
    let gw = common::projects::named(&machines, "gw");
    let files = common::projects::named(&machines, "files");
    let (bare, keeping) = (
        escrowed_nowhere(gw).expect("raised on gw"),
        escrowed_nowhere(files).expect("raised on files"),
    );
    for (machine, raised) in [(gw, &bare), (files, &keeping)] {
        assert_eq!(
            (
                raised.entry.category,
                raised.entry.kind,
                raised.entry.impact
            ),
            (
                atomos_catalogue::Category::Reliability,
                atomos_catalogue::Kind::Held,
                Some(atomos_catalogue::Severity::High)
            )
        );
        assert_eq!(raised.digest().as_deref(), Some(NO_RECOVERY_KEY));
        assert_eq!(raised.subject, None);
        assert_eq!(
            raised.at,
            Some(("name".to_owned(), atomos_config::schema::at(&machine.name)))
        );
        assert!(
            warnings::of_the_project(machine, raised),
            "{}: at a line of the project's file",
            machine.name.value
        );
        for words in [
            "TPM opens its vault",
            "no recovery key",
            "escrowed to nobody",
            "atomos key create recovery",
            "atomos admin init",
            "of this machine's file",
        ] {
            assert!(raised.text.contains(words), "{words}: {}", raised.text);
        }
        // The two acts in the order they run, each with its arguments.
        let admitted = raised
            .text
            .find("`atomos admin init <your name> --mail <address>` admits the first");
        let made = raised.text.find("then `atomos key create recovery`");
        assert!(
            matches!((admitted, made), (Some(admitted), Some(made)) if admitted < made),
            "the first administrator is admitted before the recovery key is made: {}",
            raised.text
        );
    }
    assert!(
        bare.text
            .contains("leaves its vault shut until the machine is installed anew"),
        "{}",
        bare.text
    );
    assert!(
        keeping
            .text
            .contains("takes what its encrypted pools \"data\" hold for good"),
        "{}",
        keeping.text
    );
    // The stop names the project's file and the line to copy.
    let held = atomos_error::said(
        &warnings::acknowledged("gw.atomos.yaml", &gw.clone().into())
            .expect_err("held until acknowledged"),
    );
    for words in [
        "warning[unlock-key-without-escrow] holds the build",
        "--> the project's file, line",
        "machines.name",
        "acknowledge it in the project's file",
        NO_RECOVERY_KEY,
    ] {
        assert!(held.contains(words), "{words}: {held}");
    }
}

/// Verifies: REQ-VAULT-340. Technique: partition. Oracle: specification.
///
/// Acknowledged where it can be: once in the project's file, for every
/// machine of it the TPM opens, or in a machine's own file, for that machine
/// alone; and a project's acknowledgement that no machine of it raises --
/// none the TPM opens -- is refused as answering nothing.
#[test]
fn one_acknowledgement_in_the_project_s_file_answers_every_machine_its_tpm_opens() {
    let because = "the machines keep nothing a new installation does not make again";
    let item = format!(
        "acknowledge:\n  - warning: unlock-key-without-escrow\n    digest: {NO_RECOVERY_KEY}\n    \
         because: {because}\n"
    );
    let project = home(&item);
    let machines = validated_machines(
        &project,
        &[
            ("gw", &with_an_encrypted_pool(TPM)),
            ("files", &with_an_encrypted_pool(TPM)),
        ],
    );
    let mut answered = std::collections::BTreeSet::new();
    for machine in &machines {
        let path = format!("{}.atomos.yaml", machine.name.value);
        warnings::acknowledged(&path, &machine.clone().into())
            .unwrap_or_else(|error| panic!("{path} answered:\n{}", atomos_error::said(&error)));
        let raised = warnings::of_the_configuration(&machine.clone().into());
        let said = warnings::said(machine, raised.clone(), Some(Known::Configuration));
        assert!(
            said.iter().any(
                |said| said.warning.id() == warnings::UNLOCK_KEY_WITHOUT_ESCROW.id
                    && said.because.as_deref() == Some(because)
            ),
            "{path}: said as acknowledged"
        );
        answered.extend(warnings::answered_by_the_project(machine, &raised));
    }
    let read = atomos_config::project::read(atomos_config::project::FILE, &project)
        .expect("the project reads");
    assert_eq!(
        warnings::unanswered_by_the_project(
            atomos_config::project::FILE,
            &read.acknowledge,
            &answered
        ),
        []
    );
    // A machine's own file answers it for itself.
    let own = format!(
        "{}  - warning: unlock-key-without-escrow\n    digest: {NO_RECOVERY_KEY}\n    \
         because: {because}\n",
        with_an_encrypted_pool(TPM)
    );
    let machines = validated_machines(&home(""), &[("gw", &own)]);
    let gw = common::projects::named(&machines, "gw");
    warnings::acknowledged("gw.atomos.yaml", &gw.clone().into())
        .unwrap_or_else(|error| panic!("gw answered:\n{}", atomos_error::said(&error)));
    // No machine of the project the TPM opens: the project's acknowledgement
    // answers nothing, and is refused.
    let machines = validated_machines(&project, &[]);
    let answered: std::collections::BTreeSet<_> = machines
        .iter()
        .flat_map(|machine| {
            warnings::answered_by_the_project(
                machine,
                &warnings::of_the_configuration(&machine.clone().into()),
            )
        })
        .collect();
    let refused = warnings::unanswered_by_the_project(
        atomos_config::project::FILE,
        &read.acknowledge,
        &answered,
    );
    assert_eq!(
        refused.iter().map(Warning::id).collect::<Vec<_>>(),
        ["acknowledged-but-not-raised"]
    );
}

/// Verifies: REQ-VAULT-340. Technique: partition. Oracle: the coordinator's
/// rule of 2026-12-26 (fix round 1 of keyrefusal) -- a finding raised at a
/// line of the project's file names the project among its facts: the same
/// files in a project of another name raise it for other facts, and the
/// acknowledgement copied with them answers it no more, its facts changed.
#[test]
fn an_acknowledgement_of_the_project_s_finding_copied_into_another_project_answers_nothing() {
    let item = format!(
        "acknowledge:\n  - warning: unlock-key-without-escrow\n    digest: {NO_RECOVERY_KEY}\n    \
         because: copied with the project's file\n"
    );
    let copied = home(&item).replacen("name: home\n", "name: away\n", 1);
    let machines = validated_machines(&copied, &[("gw", &with_an_encrypted_pool(TPM))]);
    let gw = common::projects::named(&machines, "gw");
    let raised = escrowed_nowhere(gw).expect("raised in the project away");
    assert_eq!(raised.digest().as_deref(), Some(NO_RECOVERY_KEY_AWAY));
    let held = atomos_error::said(
        &warnings::acknowledged("gw.atomos.yaml", &gw.clone().into())
            .expect_err("held in the project away"),
    );
    for words in [
        "warning[unlock-key-without-escrow] holds the build",
        "the facts it was given for have changed",
        NO_RECOVERY_KEY_AWAY,
    ] {
        assert!(held.contains(words), "{words}: {held}");
    }
}

/// Verifies: decision 0352 (D-20261224-1426). Technique: boundary-value-analysis. Oracle: specification.
///
/// The day raised detail expires, read after the build: before it nothing
/// is said; from it on `diagnostic-detail-past-its-date` is said at
/// `expires`' line -- operational, so nothing holds a command for it --
/// and the configuration is never refused for a day nobody edited.
#[test]
fn raised_detail_past_its_day_is_said_and_never_refused() {
    use atomos_config::schema::diagnostics::past_its_date;
    use atomos_vault::administrator::Day;

    let day = |text: &str| text.parse::<Day>().expect("a day");
    let raised = alone("diagnostics:\n  debug: [desktop]\n  expires: 2027-01-31\n")
        .unwrap_or_else(|error| panic!("read:\n{}", atomos_error::said(&error)));
    assert!(past_its_date(&raised, day("2027-01-30")).is_none());
    for today in ["2027-01-31", "2027-02-01", "2031-06-01"] {
        let said = past_its_date(&raised, day(today)).expect("past its date");
        assert_eq!(said.id(), "diagnostic-detail-past-its-date", "{today}");
        assert!(
            said.text.contains("of desktop expired on 2027-01-31"),
            "{}",
            said.text
        );
        let (field, location) = said.at.expect("at its line");
        assert_eq!((field.as_str(), location.line), ("diagnostics.expires", 3));
    }
    let gone = alone("diagnostics:\n  debug: [everything]\n  expires: 2020-01-01\n")
        .unwrap_or_else(|error| panic!("read:\n{}", atomos_error::said(&error)));
    assert!(
        warnings::of_the_configuration(&gone.clone().into())
            .iter()
            .any(|warning| warning.id() == "diagnostic-detail-past-its-date")
    );
    assert!(
        warnings::acknowledged(FILE, &gone.clone().into()).is_ok(),
        "nothing holds it"
    );
    let unraised = alone("").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(past_its_date(&unraised, day("2031-06-01")).is_none());
}

/// Verifies: decision 0352 (the review's finding 8). Technique:
/// equivalence-partitioning. Oracle: measurement 0351 §4.
///
/// Raising `system` sends the service manager's and the kernel's debug to
/// the main journal: where its largest room no longer holds the security
/// evidence's days beside them, every command says so at `debug`'s line;
/// raising components without `system` says nothing of it.
#[test]
fn raised_system_detail_that_crowds_the_journal_is_said() {
    use atomos_config::schema::diagnostics::{SYSTEM_DEBUG_PER_DAY, crowds_the_journal};
    use atomos_journal::room::FILLED_MOST;

    let read = |debug: &str| {
        alone(&format!(
            "diagnostics:\n  debug: {debug}\n  expires: 2027-01-31\n"
        ))
        .unwrap_or_else(|error| panic!("read:\n{}", atomos_error::said(&error)))
    };
    let held = FILLED_MOST * 24 / SYSTEM_DEBUG_PER_DAY;
    // Measured (0351 §4): about 30 MB a minute, two hours of the 4 GiB.
    assert_eq!(held, 2);
    for debug in ["[everything]", "[system]", "[desktop, system]"] {
        let config = read(debug);
        assert!(
            held < config.journal_keeps() * 24,
            "the measured rate crowds the days"
        );
        let said = crowds_the_journal(&config).expect("said");
        assert_eq!(said.id(), "diagnostic-detail-crowds-the-journal");
        assert!(
            said.text
                .contains("holds 2 hours of it, where the security evidence's period is"),
            "{}",
            said.text
        );
        let (field, location) = said.at.expect("at its line");
        assert_eq!((field.as_str(), location.line), ("diagnostics.debug", 2));
        assert!(
            warnings::of_the_configuration(&config.clone().into())
                .iter()
                .any(|warning| warning.id() == "diagnostic-detail-crowds-the-journal")
        );
    }
    assert!(crowds_the_journal(&read("[desktop, networks]")).is_none());
    let unraised = alone("").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(crowds_the_journal(&unraised).is_none());
}

/// What a machine's file of the gateway in [`LAN_AND_WAN`] writes, each
/// held finding of it there or not: DNSSEC off, root over SSH, pools each
/// weakened its own way, and a pool `kept` its file already acknowledges.
#[derive(Debug, Clone)]
struct Weakened {
    /// `dns.dnssec: false`, `dns-without-dnssec`.
    dnssec: bool,
    /// Root over SSH from the LAN, `root-over-ssh`.
    root: bool,
    /// One pool each, by its weakening: one disk, one disk of three that
    /// may fail, or headroom lowered.
    pools: Vec<usize>,
    /// The `acknowledge:` list written before the pools, of the pool
    /// `kept`, each item's dash indented by so many spaces -- or none, in
    /// brackets over two lines -- and its item answering, or expired and
    /// renewed; none where no list is written.
    listed: Option<(Option<usize>, bool)>,
}

/// The pools' weakenings, each as its pool's fields write it.
const WEAKENINGS: [&str; 3] = [
    "disks: 1\n",
    "disks: 3\n    survives: 1\n",
    "disks: 3\n    headroom: 2%\n",
];

/// The reason the pool `kept` is acknowledged for, as written.
const KEPT: &str = "nothing on the kept pool outlives a day";

impl Weakened {
    /// The file before its `acknowledge:` list and the list's item, the
    /// list's lines aside.
    fn lines(&self) -> (String, String) {
        let mut head = GATEWAY.to_owned();
        if self.dnssec {
            head.push_str("  dnssec: false\n");
        }
        if self.root {
            head.push_str(
                "ssh:\n  reachable_from: [lan]\n  users:\n    - user: root\n      keys: \
                 [generate]\n",
            );
        }
        let mut pools = String::from("pools:\n");
        let named = self
            .pools
            .iter()
            .enumerate()
            .map(|(index, weakening)| (format!("p{index}"), WEAKENINGS[*weakening]))
            .chain(self.listed.map(|_| ("kept".to_owned(), WEAKENINGS[0])));
        for (name, weakening) in named {
            let _ = write!(
                pools,
                "  - name: {name}\n    {weakening}    datasets:\n      - name: {name}\n        \
                 path: /{name}\n"
            );
        }
        if pools == "pools:\n" {
            pools.clear();
        }
        (head, pools)
    }

    /// The file as written: its `acknowledge:` list, where it writes one,
    /// before its pools.
    fn source(&self) -> String {
        let (head, pools) = self.lines();
        let Some((indent, expired)) = self.listed else {
            return format!("{head}{pools}");
        };
        let unlisted = on(LAN_AND_WAN, &format!("{head}{pools}"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let kept = warnings::of_the_configuration(&unlisted.clone().into())
            .into_iter()
            .find(|warning| {
                warning.id() == "pool-without-integrity"
                    && warning.subject.as_deref() == Some("kept")
            })
            .expect("the kept pool's finding");
        let item = kept.acknowledgement_item(
            KEPT,
            Some(if expired { "2020-01-31" } else { "2999-12-31" }),
        );
        let Some(indent) = indent else {
            // In brackets, its item in braces over two lines.
            let fields: Vec<&str> = item
                .lines()
                .map(|line| line.trim_start_matches("- ").trim())
                .collect();
            return format!(
                "{head}acknowledge: [{{{},\n    {}}}]\n{pools}",
                fields[..2].join(", "),
                fields[2..].join(", ")
            );
        };
        let pad = " ".repeat(indent);
        let listed: String = item
            .lines()
            .flat_map(|line| [pad.as_str(), line, "\n"])
            .collect();
        format!("{head}acknowledge:\n{listed}{pools}")
    }
}

/// `source` with the block to copy `stopped` says pasted where it says to:
/// written at the file's end, in place of the file's list written
/// otherwise than one item a line, or its items added to the file's list,
/// in place of those of the items that answer no more.
fn pasted_as_told(source: &str, stopped: &warnings::Stopped, block: &str) -> String {
    let Some(listed) = &stopped.listed else {
        return format!("{source}{block}");
    };
    if listed.replaced.is_some() {
        let mut pasted = String::new();
        for (line, text) in (1..).zip(source.lines()) {
            if line == listed.first {
                pasted.push_str(block);
            }
            if !(listed.first..=listed.last).contains(&line) {
                pasted.push_str(text);
                pasted.push('\n');
            }
        }
        return pasted;
    }
    let renewed: Vec<(u64, u64)> = stopped
        .stops
        .iter()
        .filter_map(|stop| stop.lapsed.as_ref())
        .map(|lapsed| {
            let lines: Vec<u64> = [
                Some(&lapsed.written.warning),
                lapsed.written.subject.as_ref(),
                lapsed.written.digest.as_ref(),
                Some(&lapsed.written.because),
                lapsed.written.expires.as_ref(),
            ]
            .into_iter()
            .flatten()
            .map(|field| field.defined.line())
            .collect();
            (
                lines.iter().copied().min().expect("a field"),
                lines.iter().copied().max().expect("a field"),
            )
        })
        .collect();
    let mut pasted = String::new();
    for (line, text) in (1..).zip(source.lines()) {
        if !renewed
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&line))
        {
            pasted.push_str(text);
            pasted.push('\n');
        }
        if line == listed.last {
            pasted.push_str(block);
        }
    }
    pasted
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: the block to copy a run prints for the findings that hold
    /// a file, its placeholders replaced by a reason and a later day and
    /// pasted where the stop says -- at the file's end, into the
    /// `acknowledge:` list it writes, in place of the item that answers no
    /// more, or in place of a list in brackets --
    /// gives a file `validate` accepts with exactly those findings
    /// acknowledged, each for the reason written, and the one the file
    /// already acknowledged for its own (S-ACK-7, decision 0154 as amended
    /// 2027-01-01; the review's decision 2 (a)). Technique: property over
    /// which findings a file holds, the list it writes and how -- a block
    /// indented three ways, or brackets over two lines -- and the reason's
    /// words, some a plain value would read as more than text. Oracle: the
    /// reader, the same that refused the file.
    #[test]
    fn the_block_a_run_prints_pasted_as_told_acknowledges_exactly_its_findings(
        dnssec in proptest::bool::ANY,
        root in proptest::bool::ANY,
        pools in proptest::collection::vec(0..WEAKENINGS.len(), 0..=3),
        listed in proptest::option::of((
            proptest::sample::select(vec![Some(0_usize), Some(2), Some(4), None]),
            proptest::bool::ANY,
        )),
        because in "[a-z]{1,8}( [a-z]{1,8}| #[a-z]{1,4}| [a-z]{1,6}:| '[a-z]{1,6}'| \\$\\{[a-z]{1,4}\\}){2,5}",
        (year, month, day) in (2090_u32..2100, 1_u32..=12, 1_u32..=28),
    ) {
        let weakened = Weakened { dnssec, root, pools, listed };
        let source = weakened.source();
        let config = on(LAN_AND_WAN, &source)
            .unwrap_or_else(|error| panic!("{}\n{source}", atomos_error::said(&error)));
        let refused = match warnings::acknowledged(FILE, &config.clone().into()) {
            Ok(()) => {
                proptest::prop_assert!(
                    !dnssec && !root && weakened.pools.is_empty() && listed.is_none_or(|(_, expired)| !expired),
                    "nothing held:\n{source}"
                );
                return Ok(());
            }
            Err(Error::Unacknowledged(refused)) => refused,
            Err(other) => panic!("{}\n{source}", atomos_error::said(&other)),
        };
        let [stopped] = refused.files.as_slice() else {
            panic!("one file holds them:\n{refused}");
        };
        proptest::prop_assert_eq!(stopped.path.as_str(), FILE);
        let expires = format!("{year}-{month:02}-{day:02}");
        let block = stopped
            .block()
            .replace(warnings::BECAUSE_PROPOSED, &atomos_yaml_edit::one_line(&because))
            .replace(warnings::EXPIRES_PROPOSED, &expires);
        let written = pasted_as_told(&source, stopped, &block);
        let config = on(LAN_AND_WAN, &written)
            .unwrap_or_else(|error| panic!("{}\n{written}", atomos_error::said(&error)));
        if let Err(error) = warnings::acknowledged(FILE, &config.clone().into()) {
            panic!("{}\n{written}", atomos_error::said(&error));
        }
        // Each held finding acknowledged for the reason pasted -- written as
        // YAML's text, as a person writes a reason a plain value would read
        // as more than it is -- a renewed one for the reason it was written
        // with; the kept pool's answering one for its own; nothing else.
        let mut expected: Vec<(String, Option<String>, String)> = stopped
            .stops
            .iter()
            .map(|stop| {
                (
                    stop.warning.id().to_owned(),
                    stop.warning.subject.clone(),
                    if stop.lapsed.is_some() { KEPT } else { because.as_str() }.to_owned(),
                )
            })
            .collect();
        if listed.is_some_and(|(_, expired)| !expired) {
            expected.push(("pool-without-integrity".to_owned(), Some("kept".to_owned()), KEPT.to_owned()));
        }
        expected.sort();
        expected.dedup();
        let mut said: Vec<(String, Option<String>, String)> =
            warnings::said(&config, warnings::of_the_configuration(&config.clone().into()), None)
                .into_iter()
                .filter_map(|said| {
                    let because = said.because?;
                    Some((said.warning.id().to_owned(), said.warning.subject, because))
                })
                .collect();
        said.sort();
        said.dedup();
        proptest::prop_assert_eq!(said, expected, "{}", written);
    }
}

/// The line of `text` whose first word is `key`, the first such.
fn line_of_key(text: &str, key: &str) -> u64 {
    (1_u64..)
        .zip(text.lines())
        .find(|(_, line)| line.trim_start().starts_with(key))
        .map_or_else(|| panic!("{key} in:\n{text}"), |(number, _)| number)
}

/// Verifies: the block to copy pasted unedited is refused at its
/// placeholder's line, as a value -- never taken as a reason -- and the
/// refusal says what to write in its place (A29-12: one problem sentence
/// for every placeholder left in). Technique: state transition -- refused
/// for the finding, pasted as printed, its reason written. Oracle: the
/// line the block's `because:` stands on in the file pasted.
#[test]
fn a_block_pasted_unedited_is_refused_at_its_placeholder_s_line() {
    let source = format!("{GATEWAY}  dnssec: false\n");
    let config =
        on(LAN_AND_WAN, &source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Err(Error::Unacknowledged(refused)) = warnings::acknowledged(FILE, &config.clone().into())
    else {
        panic!("held for DNSSEC");
    };
    let unedited = format!("{source}{}", refused.files[0].block());
    let placeholder = common::refusals::expect_invalid_on(LAN_AND_WAN, &unedited);
    assert_eq!(
        (
            placeholder.field.as_str(),
            placeholder.location.line,
            placeholder.problem.as_str(),
            placeholder.found.as_str(),
        ),
        (
            "acknowledge.because",
            line_of_key(&unedited, "because:"),
            atomos_config::diagnostic::PLACEHOLDER_LEFT_IN,
            "\"<why it is right anyway>\"",
        ),
        "{unedited}"
    );
    // What the field takes, in the words every refusal of the field says it
    // by (the line's field of text, `acknowledge.because`).
    assert_eq!(
        placeholder.expected,
        "a sentence saying why the configuration is right anyway"
    );
    assert!(
        placeholder
            .remedy
            .contains("write your reason in its place")
    );
    let reasoned = unedited.replace(
        warnings::BECAUSE_PROPOSED,
        "the resolvers upstream check it for us",
    );
    let config =
        on(LAN_AND_WAN, &reasoned).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        warnings::acknowledged(FILE, &config.clone().into()).is_ok(),
        "{reasoned}"
    );
}

/// Verifies: a file whose `acknowledge:` is no list one item a line is
/// never told to add a second key (the review of acknowledgeform, decision
/// 2 (a)): written empty, `acknowledge: []`, it is refused at that line as
/// a field with nothing in it, before any block is proposed; written in
/// brackets, the stop tells the block to take that list's place, the
/// block writes its item again among the new ones, and pasted there, their
/// reasons written, it is accepted with each acknowledged. Technique: state
/// transition -- empty, in brackets and held, pasted as told. Oracle: the
/// lines the key takes in the file, and the reader.
#[test]
fn a_list_written_empty_or_in_brackets_is_never_given_a_second_key() {
    let root = "ssh:\n  reachable_from: [lan]\n  users:\n    - user: root\n      keys: \
                [generate]\n";
    let source = format!("{GATEWAY}  dnssec: false\n{root}");
    let empty =
        common::refusals::expect_invalid_on(LAN_AND_WAN, &format!("{source}acknowledge: []\n"));
    assert_eq!(
        (empty.field.as_str(), empty.location.line),
        (
            "acknowledge",
            line_of_key(&format!("{source}acknowledge: []\n"), "acknowledge:")
        ),
        "{empty:?}"
    );
    let unchecked = warnings::of_the_configuration(
        &on(LAN_AND_WAN, &source)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .into(),
    )
    .into_iter()
    .find(|warning| warning.id() == "dns-without-dnssec")
    .expect("raised")
    .digest()
    .expect("a held finding's");
    let bracketed = format!(
        "{source}acknowledge: [{{warning: dns-without-dnssec, digest: {unchecked},\n    because: \
         the resolvers upstream check it}}]\n"
    );
    let config = on(LAN_AND_WAN, &bracketed)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Err(Error::Unacknowledged(refused)) = warnings::acknowledged(FILE, &config.clone().into())
    else {
        panic!("held for root over SSH");
    };
    let [stopped] = refused.files.as_slice() else {
        panic!("one file: {refused}");
    };
    let first = line_of_key(&bracketed, "acknowledge:");
    let told = stopped.told();
    assert!(
        told[0].contains(&format!(
            "write it into the machine's file in place of lines {first} to {}, where its \
             `acknowledge:` is written otherwise than one item a line",
            first + 1
        )),
        "{told:?}"
    );
    let block = stopped.block();
    assert_eq!(
        block.matches("- warning: ").count(),
        1 + stopped.stops.len(),
        "its own item again, and the new ones: {block}"
    );
    assert!(
        block.contains("because: the resolvers upstream check it"),
        "{block}"
    );
    let pasted: String = (1_u64..)
        .zip(bracketed.lines())
        .map(|(number, written)| {
            if number == first {
                block.replace(
                    warnings::BECAUSE_PROPOSED,
                    "the machine is reached from the LAN alone",
                )
            } else if number == first + 1 {
                String::new()
            } else {
                format!("{written}\n")
            }
        })
        .collect();
    let config = on(LAN_AND_WAN, &pasted)
        .unwrap_or_else(|error| panic!("{}\n{pasted}", atomos_error::said(&error)));
    assert!(
        warnings::acknowledged(FILE, &config.clone().into()).is_ok(),
        "{pasted}"
    );
    let said = warnings::said(
        &config,
        warnings::of_the_configuration(&config.clone().into()),
        None,
    );
    for (id, because) in [
        ("dns-without-dnssec", "the resolvers upstream check it"),
        ("root-over-ssh", "the machine is reached from the LAN alone"),
    ] {
        assert!(
            said.iter()
                .any(|said| said.warning.id() == id && said.because.as_deref() == Some(because)),
            "{id}: {said:?}"
        );
    }
}

/// Verifies: S-ACK-7's one item for each finding: a finding stopped at
/// twice in one file's stop -- raised alike more than once -- is one item of
/// its block, and the stop says it answers the one finding. Technique:
/// equivalence. Oracle: decision 0154 as amended 2027-01-01.
#[test]
fn a_finding_stopped_at_twice_is_one_item_of_its_block() {
    let held = Warning::held(
        &warnings::DNS_WITHOUT_DNSSEC,
        "dns.dnssec: false",
        "the resolver does not check answers",
    );
    let stop = || warnings::Stop {
        warning: held.clone(),
        in_the_project: false,
        lapsed: None,
    };
    let stopped = warnings::Stopped {
        path: FILE.to_owned(),
        in_the_project: false,
        stops: vec![stop(), stop()],
        listed: None,
    };
    let block = stopped.block();
    assert_eq!(block.matches("- warning: ").count(), 1, "{block}");
    assert!(
        stopped
            .told()
            .iter()
            .any(|told| told.contains("the finding")),
        "{:?}",
        stopped.told()
    );
}

/// Verifies: a renewal of more than one item of a file's list names each
/// lapsed item's lines, in place of which its renewal goes (A40-2).
/// Technique: state transition -- two items acknowledged until a day past.
/// Oracle: the lines each item stands on in the file.
#[test]
fn two_items_of_one_list_past_their_day_are_each_named_to_renew() {
    let root = "ssh:\n  reachable_from: [lan]\n  users:\n    - user: root\n      keys: \
                [generate]\n";
    let source = format!("{GATEWAY}  dnssec: false\n{root}");
    let config =
        on(LAN_AND_WAN, &source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let digest = |id: &str| {
        warnings::of_the_configuration(&config.clone().into())
            .into_iter()
            .find(|warning| warning.id() == id)
            .unwrap_or_else(|| panic!("{id} raised"))
            .digest()
            .expect("a held finding's")
    };
    let item = |id: &str, because: &str| {
        format!(
            "  - warning: {id}\n    digest: {}\n    because: {because}\n    expires: 2020-01-31\n",
            digest(id)
        )
    };
    let expired = format!(
        "{source}acknowledge:\n{}{}",
        item("dns-without-dnssec", "the resolvers upstream check it"),
        item("root-over-ssh", "the machine is reached from the LAN alone")
    );
    let config =
        on(LAN_AND_WAN, &expired).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Err(Error::Unacknowledged(refused)) = warnings::acknowledged(FILE, &config.clone().into())
    else {
        panic!("held again, both past their day");
    };
    let [stopped] = refused.files.as_slice() else {
        panic!("one file: {refused}");
    };
    let first = line_of_key(&expired, "- warning: dns-without-dnssec");
    let (dns, root) = (
        format!("lines {first} to {}", first + 3),
        format!("lines {} to {}", first + 4, first + 7),
    );
    let told = stopped.told();
    assert!(
        told.iter()
            .any(|told| told.contains(&format!("at {dns} and {root}"))
                || told.contains(&format!("at {root} and {dns}"))),
        "{told:?}"
    );
}

/// Verifies: a list written in brackets whose item acknowledges a finding
/// nothing raises, in a file held for another, is replaced by a block that
/// leaves that item out -- it is said to be taken out -- so that, pasted as
/// told, the file is accepted (the interdiff review of acknowledgeform,
/// finding 1). Technique: state transition -- the item's finding mended
/// and another held, the block pasted. Oracle: the reader.
#[test]
fn a_bracketed_item_refused_is_left_out_of_the_block_that_replaces_its_list() {
    let unchecked = on(LAN_AND_WAN, &format!("{GATEWAY}  dnssec: false\n"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let digest = warnings::of_the_configuration(&unchecked.clone().into())
        .into_iter()
        .find(|warning| warning.id() == "dns-without-dnssec")
        .expect("raised")
        .digest()
        .expect("a held finding's");
    let root = "ssh:\n  reachable_from: [lan]\n  users:\n    - user: root\n      keys: \
                [generate]\n";
    let bracketed = format!(
        "{GATEWAY}{root}acknowledge: [{{warning: dns-without-dnssec, digest: \
         {digest}, because: the resolvers upstream check it}}]\n"
    );
    let config = on(LAN_AND_WAN, &bracketed)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Err(Error::Unacknowledged(refused)) = warnings::acknowledged(FILE, &config.clone().into())
    else {
        panic!("held for root over SSH");
    };
    let [stopped] = refused.files.as_slice() else {
        panic!("one file: {refused}");
    };
    assert!(
        stopped
            .stops
            .iter()
            .any(|stop| stop.warning.id() == "acknowledged-but-not-raised"),
        "{stopped}"
    );
    let line = line_of_key(&bracketed, "acknowledge:");
    let block = stopped.block();
    let pasted: String = (1_u64..)
        .zip(bracketed.lines())
        .map(|(number, written)| {
            if number == line {
                block.replace(
                    warnings::BECAUSE_PROPOSED,
                    "the machine is reached from the LAN alone",
                )
            } else {
                format!("{written}\n")
            }
        })
        .collect();
    let config = on(LAN_AND_WAN, &pasted)
        .unwrap_or_else(|error| panic!("{}\n{pasted}", atomos_error::said(&error)));
    let accepted = warnings::acknowledged(FILE, &config.clone().into());
    assert!(
        accepted.is_ok(),
        "{pasted}\n{}",
        accepted.map_or_else(|error| atomos_error::said(&error), |()| String::new())
    );
}
