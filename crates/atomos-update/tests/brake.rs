// SPDX-License-Identifier: Apache-2.0

//! The velocity brake as the writer executes it, on a machine in the test's
//! directory (decision 0097): a publish counted by what it does to what the
//! running image carries -- its publication, its administrators, its
//! recovery key, its limits -- from the ledger on the ESP, as of the least
//! of the wall clock, the boot's clock and the TPM's; passed below a limit;
//! past it -- every signer a machine trusts is an owner of full rights,
//! whom no count blocks (the owner, 2026-12-24 14:52) -- passed, recorded
//! as exceeded and open until a second administrator acknowledges it;
//! blocked where it wants a consent, and so until an approval naming every
//! act gives it; the ledger never taken for one with nothing in it.

mod common;

use std::collections::BTreeMap;

use atomos_brake::approval::{Approval, Named, Statement};
use atomos_brake::class::Class;
use atomos_brake::decision::{Consent, Stage};
use atomos_brake::ledger::{Block, Cause, Ledger, Outcome, Record};
use atomos_brake::limits::{Limit, Limits, Scope};
use atomos_ledger::anchor::BEGUN;
use atomos_update::braked::{self, Clocks, Publish};
use atomos_update::manifest::{Declared, Manifest};
use atomos_update::written::{self, Newest, Pass};
use atomos_vault::administrator::{Administrator, PrivateKey};

use common::{Handing, Machine, NEWER, Update, today};

/// The boot the machine runs in, as the kernel names it.
const BOOT: &str = "6f1c2e0a9b4d4c7e8a352d0b9e7f41c6";

/// Another boot of it.
const NEXT_BOOT: &str = "0b7e3d551a2c4f609e8d7c4b2a1f0e93";

/// A minute, an hour and a day, in milliseconds.
const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// The `n`th version after [`NEWER`], a minute apart.
fn version(n: u32) -> String {
    format!("20261213t12{:02}z", n + 1)
}

/// The files the push hands over for `update` signed with `key`, and
/// the SHA-256 of its manifest as handed over -- what an approval names.
fn handed_over(update: &Update, key: &PrivateKey) -> (BTreeMap<String, Vec<u8>>, [u8; 32]) {
    let files = update.served(key);
    let statement = atomos_cryptography::digest::content(&files["manifest"]);
    (files, statement)
}

/// The update to `version` declaring what `machine` trusts, `declared`,
/// changed by `change`.
fn update(
    machine: &Machine,
    version: &str,
    declared: &Declared,
    change: impl FnOnce(&mut Declared),
) -> Update {
    let mut declared = declared.clone();
    change(&mut declared);
    Update::of(version, &machine.key).declaring(declared)
}

/// The clocks `after` milliseconds past [`common::now`], by the wall
/// clock and the boot's clock alike.
fn later(after: u64) -> Clocks {
    let now = common::now();
    Clocks {
        wall: now.wall + i64::try_from(after).expect("small"),
        boottime: now.boottime + after,
        ..now
    }
}

/// A pass of the writer's on [`today`], the clocks reading `clocks`.
fn at(clocks: Clocks) -> Pass {
    Pass {
        today: today(),
        now: clocks,
    }
}

/// What the writer makes of `served` on `machine` at `clocks`.
fn newest(machine: &Machine, served: &BTreeMap<String, Vec<u8>>, clocks: Clocks) -> Newest {
    written::newest(&machine.updater(), &Handing::of(served.clone()), at(clocks)).expect("judged")
}

/// The verdict the writer reaches: passed, or blocked.
fn passed(newest: Newest) -> braked::Passed {
    match newest {
        Newest::Newer { braked, .. } => braked,
        Newest::Blocked { blocked, .. } => panic!("blocked: {blocked:?}"),
        _ => panic!("not judged"),
    }
}

/// The same, blocked.
fn blocked(newest: Newest) -> braked::Blocked {
    match newest {
        Newest::Blocked { blocked, .. } => blocked,
        Newest::Newer { braked, .. } => panic!("passed: {braked:?}"),
        _ => panic!("not judged"),
    }
}

/// The ledger the machine keeps on its ESP.
fn ledger(machine: &Machine) -> Ledger {
    machine.ledger()
}

/// The class, weight and outcome of every act the ledger records, in order.
fn outcomes(machine: &Machine) -> Vec<(Class, u64, Outcome)> {
    ledger(machine)
        .entries()
        .iter()
        .filter_map(|entry| match &entry.record {
            Record::Act(acted) => Some((acted.class, acted.weight, acted.outcome.clone())),
            _ => None,
        })
        .collect()
}

/// An administrator named `name` holding `key`.
fn administrator(name: &str, key: &PrivateKey) -> Administrator {
    Administrator {
        name: name.to_owned(),
        key: key.public().expect("public"),
        created: "2026-12-01".parse().expect("a day"),
        expires: "2027-12-01".parse().expect("a day"),
    }
}

/// Three administrators the machine trusts -- `nick`, holding the
/// machine's key, `anna` and `ben` -- and the keys of the other two.
fn three(machine: &Machine) -> (Declared, PrivateKey, PrivateKey) {
    let (anna, ben) = (
        PrivateKey::generate().expect("a key"),
        PrivateKey::generate().expect("a key"),
    );
    let declared = Declared::administrators(vec![
        administrator("nick", &machine.key),
        administrator("anna", &anna),
        administrator("ben", &ben),
    ]);
    machine.trusts(&declared);
    (declared, anna, ben)
}

/// The acts the machine finds `manifest` signed by `signer` to make: what
/// an approval names.
fn named(machine: &Machine, manifest: &Manifest, signer: &str) -> Vec<Named> {
    let running = machine.updater().declared().expect("carried");
    let publish = Publish {
        statement: [0; 32],
        signer,
        version: &manifest.version,
        declared: &manifest.declared,
    };
    braked::acts(&running, &publish)
        .iter()
        .map(Named::of)
        .collect()
}

/// The approval the push hands over for `statement`, signed by
/// `actor` and naming `acts`, signed by `signers` in order.
fn approval(
    (statement, actor, acts): ([u8; 32], &str, Vec<Named>),
    signers: &[&PrivateKey],
) -> (String, Vec<u8>) {
    let mut signed = Approval {
        project: "office".to_owned(),
        because: "onboarding the new office".to_owned(),
        statements: vec![Statement {
            digest: statement,
            actor: actor.to_owned(),
            acts,
        }],
    }
    .signed(signers[0])
    .expect("signed");
    for signer in &signers[1..] {
        signed.cosign(signer).expect("signed");
    }
    (
        format!("approval.{}", hex::encode(statement)),
        signed.text().into_bytes(),
    )
}

/// The statements the machine's ledger holds executed past a limit and
/// not acknowledged, each once, oldest first.
fn unacknowledged(machine: &Machine) -> Vec<[u8; 32]> {
    let mut open: Vec<[u8; 32]> = Vec::new();
    for acted in ledger(machine).unacknowledged() {
        if !open.contains(&acted.statement) {
            open.push(acted.statement);
        }
    }
    open
}

/// The acts an approval names of a publication of `version` alone.
fn publication_of(version: &str) -> Vec<Named> {
    vec![Named {
        class: Class::Publications,
        weight: 1,
        objects: vec![version.to_owned()],
    }]
}

/// The update to `version` the machine's administrator signs, declaring
/// what `running` declares with the actor's publications held to one an
/// hour: the second within an hour goes past the limit.
fn one_an_hour(machine: &Machine, version: &str, running: &Declared) -> Update {
    update(machine, version, running, |declared| {
        declared.limits = declared.limits.clone().with(
            Class::Publications,
            Scope::Actor,
            Limit { hour: 1, day: 9 },
        );
    })
}

/// Verifies: REQ-UPDATE-93. Technique: scenario. Oracle: specification.
#[test]
fn a_publish_is_one_publication_counted_once_and_decided_once() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    let braked = passed(newest(&machine, &files, common::now()));
    assert_eq!(braked.judgements.len(), 1);
    assert_eq!(braked.judgements[0].act.class, Class::Publications);
    assert_eq!(braked.judgements[0].act.objects, [NEWER]);
    assert_eq!(braked.judgements[0].stage, Stage::Passed);
    assert_eq!(braked.kept.unsensed, None);
    assert_eq!(braked.kept.unread, None);
    assert_eq!(braked.kept.epochs, []);
    // The next pass asks again, and finds the first's decision.
    let braked = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(braked.judgements, []);
    assert_eq!(
        outcomes(&machine),
        [(Class::Publications, 1, Outcome::Executed)]
    );
}

/// Verifies: REQ-UPDATE-95, REQ-UPDATE-98. Technique: boundary, state-transition.
/// Oracle: specification (the default limit of five publications an hour).
///
/// Requirement: the owner, 2026-12-24 14:52 -- no count ever blocks an
/// administrator of full rights; past a limit the act passes, is recorded
/// as exceeded, and is counted as every act done. Technique: boundary
/// values of the hour's limit (half, at, one past, two past). Oracle: the
/// owner's rule and decision 0097's counts.
#[test]
fn a_burst_of_publishes_alerts_at_half_and_passes_past_the_limit_recorded_and_counted() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    // Five an hour pass, the third on alerted.
    for n in 0..5 {
        let (files, _) = handed_over(&Update::of(&version(n), &machine.key), &machine.key);
        let braked = passed(newest(&machine, &files, later(u64::from(n) * MINUTE)));
        let expected = if n >= 2 {
            Stage::Alerted
        } else {
            Stage::Passed
        };
        assert_eq!(braked.judgements[0].stage, expected, "{n}");
    }
    // The sixth passes past the limit: to be written, recorded as exceeded.
    let (files, statement) = handed_over(&Update::of(&version(5), &machine.key), &machine.key);
    let sixth = passed(newest(&machine, &files, later(5 * MINUTE)));
    assert_eq!(sixth.statement, statement);
    assert_eq!(sixth.judgements[0].stage, Stage::Exceeded);
    assert_eq!(sixth.judgements[0].act.consent, Consent::Counted);
    assert!(sixth.judgements[0].past());
    assert_eq!(sixth.judgements[0].counts[0].with, 6);
    assert_eq!(sixth.approvers, None);
    assert_eq!(sixth.unapproved, None);
    assert_eq!(
        outcomes(&machine).last(),
        Some(&(Class::Publications, 1, Outcome::Exceeded))
    );
    // Counted as every act done: the seventh sees six before it.
    let (files, _) = handed_over(&Update::of(&version(6), &machine.key), &machine.key);
    let seventh = passed(newest(&machine, &files, later(7 * MINUTE)));
    assert_eq!(seventh.judgements[0].stage, Stage::Exceeded);
    assert_eq!(seventh.judgements[0].counts[0].before, 6);
    // Two days on, below every limit: the next passes as any other.
    machine.sensed(BOOT, Some(5 * HOUR + 2 * DAY));
    let (files, _) = handed_over(&Update::of(&version(7), &machine.key), &machine.key);
    let calm = passed(newest(&machine, &files, later(2 * DAY)));
    assert_eq!(calm.judgements[0].stage, Stage::Passed);
}

/// The machine's one administrator, nick, with a recovery key the machine
/// trusts: what it runs, and the recovery key.
fn alone_with_recovery(machine: &Machine) -> (Declared, PrivateKey) {
    let recovery = PrivateKey::generate().expect("a key");
    let running = Declared {
        recovery: Some(recovery.public().expect("public")),
        ..Declared::administrators(common::administrators(&machine.key))
    };
    machine.trusts(&running);
    (running, recovery)
}

/// Requirement: the owner, 2026-12-24 14:52 -- an owner's act past a limit
/// stays an alert until a second person acknowledges it; the actor's own
/// signature closes nothing, so with one administrator the recovery key
/// alone does; never a key the machine does not trust; each refusal said.
/// Technique: state transitions of an exceeded statement over later
/// passes (a stranger's approval, the actor's own, the recovery key's).
/// Oracle: the owner's words, "until a second person has acknowledged it".
#[test]
fn an_owner_past_a_limit_passes_said_and_stays_open_until_a_second_person_acknowledges_it() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, recovery) = alone_with_recovery(&machine);
    let (files, _) = handed_over(&one_an_hour(&machine, &version(0), &running), &machine.key);
    passed(newest(&machine, &files, common::now()));
    let (files, past) = handed_over(&one_an_hour(&machine, &version(1), &running), &machine.key);
    let braked = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(braked.judgements[0].stage, Stage::Exceeded);
    assert_eq!(unacknowledged(&machine), [past]);
    // Handed again: decided, and still open.
    let again = passed(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(again.judgements, []);
    assert_eq!(unacknowledged(&machine), [past]);
    // A later push hands an approval of it by a key the machine does not
    // trust: nothing acknowledged, and said why.
    let stranger = PrivateKey::generate().expect("a key");
    let (mut files, next) =
        handed_over(&one_an_hour(&machine, &version(2), &running), &machine.key);
    let (name, bytes) = approval((past, "nick", publication_of(&version(1))), &[&stranger]);
    files.insert(name, bytes);
    let refused = passed(newest(&machine, &files, later(3 * MINUTE)));
    assert_eq!(refused.kept.acknowledged, []);
    assert_eq!(refused.kept.unacknowledged.len(), 1);
    assert_eq!(refused.kept.unacknowledged[0].0, past);
    assert_eq!(unacknowledged(&machine), [past, next]);
    // The actor's own: no second person, refused and said.
    let (mut files, mine) =
        handed_over(&one_an_hour(&machine, &version(3), &running), &machine.key);
    let (name, bytes) = approval((past, "nick", publication_of(&version(1))), &[&machine.key]);
    files.insert(name, bytes);
    let own = passed(newest(&machine, &files, later(4 * MINUTE)));
    assert_eq!(own.kept.acknowledged, []);
    assert!(
        own.kept.unacknowledged[0]
            .1
            .contains("acknowledges nothing: an act past a limit is acknowledged by a second"),
        "{own:?}"
    );
    assert_eq!(unacknowledged(&machine), [past, next, mine]);
    // The recovery key's: acknowledged, recorded and said; the others stay
    // open. It names acts the project's record holds otherwise -- as of a
    // machine that missed a version -- and acknowledges all the same: its
    // statement and actor pin what was executed (the security review's
    // second pass, finding 2).
    let (mut files, last) =
        handed_over(&one_an_hour(&machine, &version(4), &running), &machine.key);
    let (name, bytes) = approval((past, "nick", publication_of(&version(9))), &[&recovery]);
    files.insert(name, bytes);
    let acknowledged = passed(newest(&machine, &files, later(5 * MINUTE)));
    assert_eq!(
        acknowledged.kept.acknowledged,
        [(past, vec!["+recovery".to_owned()])]
    );
    assert_eq!(acknowledged.kept.unacknowledged, []);
    assert!(
        ledger(&machine).entries().iter().any(|entry| entry.record
            == Record::Acknowledged {
                statement: past,
                by: vec!["+recovery".to_owned()],
            }),
        "acknowledged"
    );
    assert_eq!(unacknowledged(&machine), [next, mine, last]);
}

/// Requirement: REQ-UPDATE-192 -- an acknowledgement closes its statement
/// whole: a statement past two limits at once -- a publication and a limit
/// raised, each the second within the hour -- holds two acts open, and one
/// approval acknowledges it once, closing both. Technique: equivalence
/// partitioning, a statement of two acts past their limits beside the one
/// of one act above. Oracle: the owner's words, "until a second person has
/// acknowledged it", said of what was executed: the statement.
#[test]
fn a_statement_past_two_limits_is_acknowledged_once_and_closed_whole() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, recovery) = alone_with_recovery(&machine);
    // Each publishes and raises the actor's limit of device locks, a
    // weakening: one of each an hour.
    let raising = |version: &str| {
        update(&machine, version, &running, |declared| {
            let locks = running.limits.of(Class::DeviceLocks, Scope::Actor);
            let weakenings = running.limits.of(Class::Weakenings, Scope::Actor);
            let publications = running.limits.of(Class::Publications, Scope::Actor);
            declared.limits = declared
                .limits
                .clone()
                .with(
                    Class::Publications,
                    Scope::Actor,
                    Limit {
                        hour: 1,
                        ..publications
                    },
                )
                .with(
                    Class::Weakenings,
                    Scope::Actor,
                    Limit {
                        hour: 1,
                        ..weakenings
                    },
                )
                .with(
                    Class::DeviceLocks,
                    Scope::Actor,
                    Limit {
                        hour: locks.hour + 1,
                        ..locks
                    },
                );
        })
    };
    let (files, _) = handed_over(&raising(&version(0)), &machine.key);
    passed(newest(&machine, &files, common::now()));
    let (files, past) = handed_over(&raising(&version(1)), &machine.key);
    let braked = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(
        braked
            .judgements
            .iter()
            .map(|judgement| (judgement.act.class, judgement.stage))
            .collect::<Vec<_>>(),
        [
            (Class::Publications, Stage::Exceeded),
            (Class::Weakenings, Stage::Exceeded)
        ]
    );
    assert_eq!(ledger(&machine).unacknowledged().len(), 2);
    // The recovery key's approval of it: acknowledged once, both closed.
    let (mut files, next) =
        handed_over(&one_an_hour(&machine, &version(2), &running), &machine.key);
    let (name, bytes) = approval((past, "nick", publication_of(&version(1))), &[&recovery]);
    files.insert(name, bytes);
    let closed = passed(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(
        closed.kept.acknowledged,
        [(past, vec!["+recovery".to_owned()])]
    );
    assert_eq!(
        ledger(&machine)
            .entries()
            .iter()
            .filter(|entry| matches!(
                &entry.record,
                Record::Acknowledged { statement, .. } if *statement == past
            ))
            .count(),
        1
    );
    assert_eq!(unacknowledged(&machine), [next]);
}

/// Requirement: the owner, 2026-12-24 14:52, and decision 0097 -- an
/// acknowledgement is a second person's: where several administrators are
/// trusted, the actor alone gives none, and an administrator the actor
/// added in the last day is no second person; after a day they are,
/// alone. Technique: state transitions over a statement exceeded while one
/// administrator was trusted, acknowledged once two are -- a
/// machine of several never takes a publication past a limit, as each
/// wants four eyes first. Oracle: decision 0097's co-signer rule.
#[test]
fn an_acknowledgement_where_several_are_trusted_wants_one_the_actor_did_not_just_add() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, recovery) = alone_with_recovery(&machine);
    let (files, _) = handed_over(&one_an_hour(&machine, &version(0), &running), &machine.key);
    passed(newest(&machine, &files, common::now()));
    let (files, past) = handed_over(&one_an_hour(&machine, &version(1), &running), &machine.key);
    let exceeded = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(exceeded.judgements[0].stage, Stage::Exceeded);
    // nick adds anna with the recovery key, and the machine runs it.
    let anna = PrivateKey::generate().expect("a key");
    let adding = update(&machine, &version(2), &running, |declared| {
        declared.administrators.push(administrator("anna", &anna));
    });
    let (mut files, statement) = handed_over(&adding, &machine.key);
    let acts = named(&machine, &adding.manifest, "nick");
    let (name, bytes) = approval((statement, "nick", acts), &[&recovery]);
    files.insert(name, bytes);
    passed(newest(&machine, &files, later(2 * MINUTE)));
    let both = adding.manifest.declared.clone();
    machine.trusts(&both);
    // Each later push wants four eyes; the acknowledgement it carries is
    // judged whatever its own decision.
    let offered = |n: u32, signers: &[&PrivateKey], after: u64| {
        let (mut files, _) =
            handed_over(&update(&machine, &version(n), &both, |_| ()), &machine.key);
        let (name, bytes) = approval((past, "nick", publication_of(&version(1))), signers);
        files.insert(name, bytes);
        blocked(newest(&machine, &files, later(after)))
            .kept
            .acknowledged
    };
    // The actor alone: no second person.
    assert_eq!(offered(3, &[&machine.key], 3 * MINUTE), []);
    // With anna, whom nick added a minute ago: none either.
    assert_eq!(offered(4, &[&machine.key, &anna], 4 * MINUTE), []);
    assert_eq!(unacknowledged(&machine), [past]);
    // Two days on, by every clock, anna is a second person: her signature
    // alone acknowledges, the actor's not needed.
    machine.sensed(BOOT, Some(5 * HOUR + 2 * DAY));
    assert_eq!(
        offered(5, &[&anna], 2 * DAY),
        [(past, vec!["anna".to_owned()])]
    );
    assert_eq!(unacknowledged(&machine), Vec::<[u8; 32]>::new());
}

/// Requirement: decision 0097 -- known bulk work is approved before as a
/// signed plan; past a limit, a plan a second person signed, given with
/// the publish, records it planned and leaves no alert open, and one that
/// does not hold -- a stranger's, the actor's own -- leaves it exceeded and
/// says why. Technique: equivalence partitioning of the approval handed
/// with a publish past a limit. Oracle: decision 0097 and the owner's rule.
#[test]
fn a_plan_a_second_person_signed_handed_with_a_publish_past_a_limit_leaves_no_alert_open() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, recovery) = alone_with_recovery(&machine);
    let (files, _) = handed_over(&one_an_hour(&machine, &version(0), &running), &machine.key);
    passed(newest(&machine, &files, common::now()));
    // A plan by a stranger: passed past the limit all the same, said why.
    let stranger = PrivateKey::generate().expect("a key");
    let (mut files, statement) =
        handed_over(&one_an_hour(&machine, &version(1), &running), &machine.key);
    let (name, bytes) = approval(
        (statement, "nick", publication_of(&version(1))),
        &[&stranger],
    );
    files.insert(name, bytes);
    let unplanned = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(unplanned.approvers, None);
    assert!(
        unplanned
            .unapproved
            .as_deref()
            .is_some_and(|why| why.contains("no signature of an administrator's")),
        "{unplanned:?}"
    );
    assert_eq!(unacknowledged(&machine), [statement]);
    // The actor's own plan: no second person's, passed past the limit and
    // open, said why.
    let (mut files, own) = handed_over(&one_an_hour(&machine, &version(2), &running), &machine.key);
    let (name, bytes) = approval((own, "nick", publication_of(&version(2))), &[&machine.key]);
    files.insert(name, bytes);
    let alone = passed(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(alone.approvers, None);
    assert!(
        alone
            .unapproved
            .as_deref()
            .is_some_and(|why| why.contains("a second person")),
        "{alone:?}"
    );
    assert_eq!(unacknowledged(&machine), [statement, own]);
    // The recovery key's plan: planned, nothing open for it.
    let (mut files, planned) =
        handed_over(&one_an_hour(&machine, &version(3), &running), &machine.key);
    let (name, bytes) = approval((planned, "nick", publication_of(&version(3))), &[&recovery]);
    files.insert(name, bytes);
    let braked = passed(newest(&machine, &files, later(3 * MINUTE)));
    assert_eq!(braked.judgements[0].stage, Stage::Exceeded);
    assert!(braked.approvers.expect("planned").recovery);
    assert_eq!(
        outcomes(&machine).last(),
        Some(&(
            Class::Publications,
            1,
            Outcome::Planned {
                by: vec!["+recovery".to_owned()]
            }
        ))
    );
    assert_eq!(unacknowledged(&machine), [statement, own]);
}

/// Verifies: REQ-UPDATE-96, REQ-UPDATE-98. Technique: decision-table. Oracle: specification.
#[test]
fn a_lone_administrator_adds_a_second_only_with_the_recovery_key() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let recovery = PrivateKey::generate().expect("a key");
    let running = Declared {
        recovery: Some(recovery.public().expect("public")),
        ..Declared::administrators(common::administrators(&machine.key))
    };
    machine.trusts(&running);
    let anna = PrivateKey::generate().expect("a key");
    let adding = update(&machine, NEWER, &running, |declared| {
        declared.administrators.push(administrator("anna", &anna));
    });
    let (mut files, statement) = handed_over(&adding, &machine.key);
    let first = blocked(newest(&machine, &files, common::now()));
    assert_eq!(first.wants, Consent::Recovery);
    // The one administrator's own approval is not four eyes beginning.
    let acts = named(&machine, &adding.manifest, "nick");
    let (name, bytes) = approval((statement, "nick", acts.clone()), &[&machine.key]);
    files.insert(name.clone(), bytes);
    let refused = blocked(newest(&machine, &files, later(MINUTE)));
    assert!(
        refused
            .unapproved
            .as_deref()
            .is_some_and(|why| why.contains("needs the recovery key")),
        "{refused:?}"
    );
    // The recovery key's: released, recorded, said.
    let (name, bytes) = approval((statement, "nick", acts), &[&recovery]);
    files.insert(name, bytes);
    let braked = passed(newest(&machine, &files, later(2 * MINUTE)));
    let approvers = braked.approvers.expect("approved");
    assert!(approvers.recovery);
    assert!(outcomes(&machine).contains(&(
        Class::AdministratorGrants,
        1,
        Outcome::Released {
            by: vec!["+recovery".to_owned()]
        }
    )));
}

/// Verifies: REQ-UPDATE-96, REQ-UPDATE-97. Technique: decision-table. Oracle: specification.
#[test]
fn every_publication_wants_four_eyes_where_several_administrators_are_trusted() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, anna, _) = three(&machine);
    // A version that changes nobody's trust: its publication alone, and
    // blocked all the same, as an image is its own executor.
    let plain = update(&machine, NEWER, &running, |_| {});
    let (mut files, statement) = handed_over(&plain, &machine.key);
    let held = blocked(newest(&machine, &files, common::now()));
    assert_eq!(held.judgements.len(), 1);
    assert_eq!(held.judgements[0].act.class, Class::Publications);
    assert_eq!(held.judgements[0].act.consent, Consent::FourEyes);
    assert_eq!(held.judgements[0].stage, Stage::Blocked);
    assert_eq!(held.wants, Consent::FourEyes);
    // Its signer's approval alone is short of four eyes.
    let acts = named(&machine, &plain.manifest, "nick");
    let (name, bytes) = approval((statement, "nick", acts.clone()), &[&machine.key]);
    files.insert(name, bytes);
    let short = blocked(newest(&machine, &files, later(MINUTE)));
    assert!(
        short
            .unapproved
            .as_deref()
            .is_some_and(|why| why.contains("needs 2 administrators")),
        "{short:?}"
    );
    // A second administrator's releases it.
    let (name, bytes) = approval((statement, "nick", acts), &[&machine.key, &anna]);
    files.insert(name, bytes);
    passed(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(
        outcomes(&machine).last(),
        Some(&(
            Class::Publications,
            1,
            Outcome::Released {
                by: vec!["nick".to_owned(), "anna".to_owned()]
            }
        ))
    );
}

/// Verifies: REQ-UPDATE-97. Technique: decision-table. Oracle: specification.
#[test]
fn several_administrators_add_one_by_four_eyes_and_no_puppet_co_signs() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, anna, ben) = three(&machine);
    let cleo = PrivateKey::generate().expect("a key");
    let adding = update(&machine, NEWER, &running, |declared| {
        declared.administrators.push(administrator("cleo", &cleo));
    });
    let (mut files, statement) = handed_over(&adding, &machine.key);
    // Planned: the approval handed over at the first pass.
    let acts = named(&machine, &adding.manifest, "nick");
    let (name, bytes) = approval((statement, "nick", acts), &[&machine.key, &anna]);
    files.insert(name, bytes);
    let braked = passed(newest(&machine, &files, common::now()));
    assert_eq!(braked.approvers.expect("approved").names, ["nick", "anna"]);
    assert!(outcomes(&machine).contains(&(
        Class::AdministratorGrants,
        1,
        Outcome::Planned {
            by: vec!["nick".to_owned(), "anna".to_owned()]
        }
    )));
    // cleo now runs: nick adds dora, and cleo -- whom nick added today --
    // is no second pair of eyes.
    let mut now_running = running.clone();
    now_running
        .administrators
        .push(administrator("cleo", &cleo));
    machine.trusts(&now_running);
    let dora = PrivateKey::generate().expect("a key");
    let next = update(&machine, &version(1), &now_running, |declared| {
        declared.administrators.push(administrator("dora", &dora));
    });
    let (mut files, statement) = handed_over(&next, &machine.key);
    let acts = named(&machine, &next.manifest, "nick");
    let (name, bytes) = approval((statement, "nick", acts.clone()), &[&machine.key, &cleo]);
    files.insert(name.clone(), bytes);
    let refused = blocked(newest(&machine, &files, later(MINUTE)));
    assert!(
        refused
            .unapproved
            .as_deref()
            .is_some_and(|why| why.contains("no co-signer")),
        "{refused:?}"
    );
    // ben is.
    let (name, bytes) = approval((statement, "nick", acts), &[&machine.key, &ben]);
    files.insert(name, bytes);
    passed(newest(&machine, &files, later(2 * MINUTE)));
}

/// Verifies: REQ-UPDATE-96. Technique: decision-table. Oracle: specification.
#[test]
fn removing_another_wants_four_eyes_and_one_s_own_key_goes_at_once() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, anna, _) = three(&machine);
    // Removing ben and anna: four eyes, a stolen key never sole.
    let removing = update(&machine, NEWER, &running, |declared| {
        declared.administrators.truncate(1);
    });
    let (files, _) = handed_over(&removing, &machine.key);
    let first = blocked(newest(&machine, &files, common::now()));
    assert_eq!(first.wants, Consent::FourEyes);
    let removals = first
        .judgements
        .iter()
        .find(|judgement| judgement.act.class == Class::AdministratorRemovals)
        .expect("removals");
    assert_eq!(removals.act.objects, ["anna", "ben"]);
    // anna revokes her own key: a response, never what blocks -- but the
    // version carrying it wants four eyes as every publication does where
    // several are trusted, as its image could carry anything.
    let leaving = update(&machine, &version(1), &running, |declared| {
        declared.administrators.retain(|each| each.name != "anna");
    });
    let (mut files, statement) = handed_over(&leaving, &anna);
    let held = blocked(newest(&machine, &files, later(MINUTE)));
    let removal = held
        .judgements
        .iter()
        .find(|judgement| judgement.act.class == Class::AdministratorRemovals)
        .expect("removal");
    assert_eq!(removal.act.consent, Consent::Response);
    assert_ne!(removal.stage, Stage::Blocked);
    assert_eq!(
        held.judgements
            .iter()
            .filter(|judgement| judgement.stage == Stage::Blocked)
            .map(|judgement| judgement.act.class)
            .collect::<Vec<_>>(),
        [Class::Publications]
    );
    // nick's second pair of eyes lets it go, the removal a response still.
    let acts = named(&machine, &leaving.manifest, "anna");
    let (name, bytes) = approval((statement, "anna", acts), &[&anna, &machine.key]);
    files.insert(name, bytes);
    passed(newest(&machine, &files, later(2 * MINUTE)));
    assert!(outcomes(&machine).contains(&(Class::AdministratorRemovals, 1, Outcome::Responded)));
}

/// Verifies: REQ-UPDATE-96, REQ-UPDATE-95. Technique: decision-table, state-transition.
/// Oracle: specification.
///
/// Requirement: the owner, 2026-12-24 14:52, and Q-480 -- removing another
/// administrator wants four eyes where several are trusted, even right
/// after their acts went past a limit: no count is a ground to remove an
/// owner alone; one's own removal stays a response. Technique: state
/// transition from an actor past their own count to their removal.
/// Oracle: Q-480 and the closed list of decision 0097.
#[test]
fn removing_another_wants_four_eyes_even_after_their_acts_passed_a_limit() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (mut running, anna, ben) = three(&machine);
    running.limits =
        Limits::default().with(Class::Publications, Scope::Actor, Limit { hour: 1, day: 9 });
    machine.trusts(&running);
    // anna publishes twice in the hour where one is her limit, each with
    // ben's second pair of eyes, as several are trusted.
    let planned = |n: u32, after: u64| {
        let publish = update(&machine, &version(n), &running, |_| ());
        let (mut files, statement) = handed_over(&publish, &anna);
        let acts = named(&machine, &publish.manifest, "anna");
        let (name, bytes) = approval((statement, "anna", acts), &[&anna, &ben]);
        files.insert(name, bytes);
        passed(newest(&machine, &files, later(after)))
    };
    assert!(!planned(0, 0).judgements[0].past());
    let second = planned(1, MINUTE);
    assert!(second.judgements[0].past());
    assert_eq!(second.approvers.expect("planned").names, ["anna", "ben"]);
    // nick removes her: four eyes, not a response.
    let removing = update(&machine, &version(2), &running, |declared| {
        declared.administrators.retain(|each| each.name != "anna");
    });
    let (mut files, statement) = handed_over(&removing, &machine.key);
    let held = blocked(newest(&machine, &files, later(2 * MINUTE)));
    let removal = held
        .judgements
        .iter()
        .find(|judgement| judgement.act.class == Class::AdministratorRemovals)
        .expect("removal");
    assert_eq!(removal.act.consent, Consent::FourEyes);
    assert_eq!(removal.stage, Stage::Blocked);
    // nick alone releases nothing; ben's second pair of eyes does.
    let acts = named(&machine, &removing.manifest, "nick");
    let (name, bytes) = approval((statement, "nick", acts.clone()), &[&machine.key]);
    files.insert(name.clone(), bytes);
    let alone = blocked(newest(&machine, &files, later(3 * MINUTE)));
    assert!(alone.unapproved.is_some(), "{alone:?}");
    let (_, bytes) = approval((statement, "nick", acts), &[&machine.key, &ben]);
    files.insert(name, bytes);
    passed(newest(&machine, &files, later(4 * MINUTE)));
    assert!(outcomes(&machine).contains(&(
        Class::AdministratorRemovals,
        1,
        Outcome::Released {
            by: vec!["nick".to_owned(), "ben".to_owned()]
        }
    )));
    // anna's own removal: a response still.
    let leaving = update(&machine, &version(3), &running, |declared| {
        declared.administrators.retain(|each| each.name != "anna");
    });
    let (files, _) = handed_over(&leaving, &anna);
    let own = blocked(newest(&machine, &files, later(5 * MINUTE)));
    let removal = own
        .judgements
        .iter()
        .find(|judgement| judgement.act.class == Class::AdministratorRemovals)
        .expect("removal");
    assert_eq!(removal.act.consent, Consent::Response);
    assert_ne!(removal.stage, Stage::Blocked);
}

/// Verifies: REQ-UPDATE-93, REQ-UPDATE-96. Technique: decision-table. Oracle: specification.
#[test]
fn extending_another_s_days_is_a_grant_wanting_four_eyes_and_one_s_own_is_counted() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, _, _) = three(&machine);
    // Days extended within what a key is good for, a year at most from the
    // day it was made (Q-389): an entry good longer reads in no list.
    let extend = |name: &'static str| {
        move |declared: &mut Declared| {
            for each in &mut declared.administrators {
                if each.name == name {
                    each.created = "2027-01-01".parse().expect("a day");
                    each.expires = "2027-12-31".parse().expect("a day");
                }
            }
        }
    };
    let other = update(&machine, NEWER, &running, extend("ben"));
    let (files, _) = handed_over(&other, &machine.key);
    let first = blocked(newest(&machine, &files, common::now()));
    assert_eq!(first.wants, Consent::FourEyes);
    assert_eq!(first.judgements[1].act.class, Class::AdministratorGrants);
    assert_eq!(first.judgements[1].act.objects, ["ben"]);
    // Cut another's days: a removal, wanting four eyes too.
    let cut = update(&machine, &version(1), &running, |declared| {
        declared.administrators[2].expires = "2026-12-20".parse().expect("a day");
    });
    let (files, _) = handed_over(&cut, &machine.key);
    let cut = blocked(newest(&machine, &files, later(MINUTE)));
    assert_eq!(cut.judgements[1].act.class, Class::AdministratorRemovals);
    // One's own: counted, and blocked by nothing but its version's four
    // eyes.
    let own = update(&machine, &version(2), &running, extend("nick"));
    let (files, _) = handed_over(&own, &machine.key);
    let held = blocked(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(held.judgements[1].act.class, Class::AdministratorGrants);
    assert_eq!(held.judgements[1].act.consent, Consent::Counted);
    assert_eq!(held.judgements[1].stage, Stage::Passed);
    assert_eq!(held.judgements[0].act.consent, Consent::FourEyes);
}

/// Verifies: REQ-UPDATE-105, REQ-UPDATE-96. Technique: partition. Oracle: specification.
///
/// Requirement: Q-480 and decision 0097 -- a limit raised is a weakening:
/// four eyes where several administrators are trusted, the one alone where
/// one is; a limit lowered holds at once, the publish that lowers held to
/// it itself. Technique: equivalence partitioning by how many are trusted;
/// boundary of the lowered limit. Oracle: Q-480 and the closed list.
#[test]
fn a_limit_raised_wants_four_eyes_where_several_are_trusted_and_one_lowered_holds_at_once() {
    let raise = |declared: &mut Declared| {
        declared.limits = declared.limits.clone().with(
            Class::AdministratorGrants,
            Scope::Actor,
            Limit {
                hour: 300,
                day: 300,
            },
        );
    };
    // One administrator: the one acts alone.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let running = machine.updater().declared().expect("carried");
    let (files, _) = handed_over(&update(&machine, NEWER, &running, raise), &machine.key);
    let alone = passed(newest(&machine, &files, common::now()));
    assert_eq!(alone.judgements[1].act.class, Class::Weakenings);
    assert_eq!(
        alone.judgements[1].act.objects,
        ["administrator_grants:actor"]
    );
    assert_eq!(alone.judgements[1].act.consent, Consent::Counted);
    assert!(outcomes(&machine).contains(&(Class::Weakenings, 1, Outcome::Executed)));
    // Several: four eyes.
    let several = Machine::new(None);
    several.sensed(BOOT, Some(5 * HOUR));
    let (trusted, _, _) = three(&several);
    let (files, _) = handed_over(&update(&several, NEWER, &trusted, raise), &several.key);
    let held = blocked(newest(&several, &files, common::now()));
    assert_eq!(held.judgements[1].act.class, Class::Weakenings);
    assert_eq!(held.judgements[1].act.consent, Consent::FourEyes);
    assert_eq!(held.judgements[1].stage, Stage::Blocked);
    // Lowered: the publish that lowers is held to the lower limit itself,
    // and the next, before the machine runs it, too -- past it, exceeded.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let running = machine.updater().declared().expect("carried");
    let lower = |declared: &mut Declared| {
        declared.limits = declared.limits.clone().with(
            Class::Publications,
            Scope::Actor,
            Limit { hour: 1, day: 1 },
        );
    };
    let (files, _) = handed_over(
        &update(&machine, &version(1), &running, lower),
        &machine.key,
    );
    let first = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(first.judgements[0].counts[0].limit, 1);
    assert!(!first.judgements[0].past());
    let (files, _) = handed_over(
        &update(&machine, &version(2), &running, lower),
        &machine.key,
    );
    let next = passed(newest(&machine, &files, later(2 * MINUTE)));
    assert!(next.judgements[0].past());
    assert_eq!(next.judgements[0].stage, Stage::Exceeded);
}

/// Verifies: REQ-UPDATE-94. Technique: boundary. Oracle: specification.
///
/// Requirement: decision 0097 -- every actor's acts are counted together
/// against the project's limit; where several are trusted a publication
/// wants four eyes, and past the project's count it wants no more.
/// Technique: two actors, one within her own limit and past the project's.
/// Oracle: decision 0097's two scopes.
#[test]
fn many_actors_are_held_to_the_project_s_limit_together() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (mut running, anna, _) = three(&machine);
    running.limits = Limits::default()
        .with(Class::Publications, Scope::Actor, Limit { hour: 3, day: 9 })
        .with(
            Class::Publications,
            Scope::Project,
            Limit { hour: 4, day: 9 },
        );
    machine.trusts(&running);
    // Each publication with the other's second pair of eyes, as several
    // are trusted: approved, and counted all the same.
    let approved = |n: u32, (signer, name): (&PrivateKey, &str), other: &PrivateKey| {
        let publish = update(&machine, &version(n), &running, |_| ());
        let (mut files, statement) = handed_over(&publish, signer);
        let acts = named(&machine, &publish.manifest, name);
        let (file, bytes) = approval((statement, name, acts), &[signer, other]);
        files.insert(file, bytes);
        passed(newest(&machine, &files, later(u64::from(n) * MINUTE)));
    };
    for n in 0..3 {
        approved(n, (&machine.key, "nick"), &anna);
    }
    approved(3, (&anna, "anna"), &machine.key);
    // anna's second: within her own limit, past the project's -- held for
    // its four eyes, and wanting no more than them.
    let publish = update(&machine, &version(4), &running, |_| ());
    let (mut files, statement) = handed_over(&publish, &anna);
    let held = blocked(newest(&machine, &files, later(4 * MINUTE)));
    let counts = held.judgements[0].counts;
    assert!(!counts[0].past() && counts[2].past(), "{counts:?}");
    assert_eq!(held.wants, Consent::FourEyes);
    let acts = named(&machine, &publish.manifest, "anna");
    let (file, bytes) = approval((statement, "anna", acts), &[&anna, &machine.key]);
    files.insert(file, bytes);
    passed(newest(&machine, &files, later(5 * MINUTE)));
}

/// Verifies: REQ-UPDATE-99. Technique: partition. Oracle: specification.
#[test]
fn an_approval_that_names_fewer_acts_than_the_machine_finds_releases_nothing() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, anna, _) = three(&machine);
    let (cleo, dora) = (
        PrivateKey::generate().expect("a key"),
        PrivateKey::generate().expect("a key"),
    );
    let adding = update(&machine, NEWER, &running, |declared| {
        declared.administrators.push(administrator("cleo", &cleo));
        declared.administrators.push(administrator("dora", &dora));
    });
    let (mut files, statement) = handed_over(&adding, &machine.key);
    let mut acts = named(&machine, &adding.manifest, "nick");
    acts[1].objects.pop();
    acts[1].weight = 1;
    let (name, bytes) = approval((statement, "nick", acts), &[&machine.key, &anna]);
    files.insert(name, bytes);
    let held = blocked(newest(&machine, &files, common::now()));
    assert!(
        held.unapproved
            .as_deref()
            .is_some_and(|why| why.contains("which the approval does not name")),
        "{held:?}"
    );
    // Nor one signed for another signer, or of other statements.
    let acts = named(&machine, &adding.manifest, "nick");
    for (offered, why) in [
        (
            approval((statement, "anna", acts.clone()), &[&machine.key, &anna]),
            "as the statement's signer",
        ),
        (
            {
                let (_, bytes) =
                    approval(([0x42; 32], "nick", acts.clone()), &[&machine.key, &anna]);
                (format!("approval.{}", hex::encode(statement)), bytes)
            },
            "names other statements",
        ),
        (
            (
                format!("approval.{}", hex::encode(statement)),
                b"no approval".to_vec(),
            ),
            "approval",
        ),
        // A second signature by no administrator's key: passed over, said.
        (
            approval((statement, "nick", acts.clone()), &[&machine.key, &cleo]),
            "no administrator's and not the recovery key",
        ),
        // An approval of another project.
        (
            {
                let mut signed = Approval {
                    project: "elsewhere".to_owned(),
                    because: "onboarding the new office".to_owned(),
                    statements: vec![Statement {
                        digest: statement,
                        actor: "nick".to_owned(),
                        acts: acts.clone(),
                    }],
                }
                .signed(&machine.key)
                .expect("signed");
                signed.cosign(&anna).expect("signed");
                (
                    format!("approval.{}", hex::encode(statement)),
                    signed.text().into_bytes(),
                )
            },
            "elsewhere",
        ),
    ] {
        let mut files = files.clone();
        files.insert(offered.0, offered.1);
        let held = blocked(newest(&machine, &files, later(MINUTE)));
        let why_said = held.unapproved.expect("said why");
        assert!(why_said.contains(why), "{why_said}");
    }
}

/// Verifies: REQ-UPDATE-93, REQ-UPDATE-96. Technique: decision-table. Oracle: specification.
#[test]
fn a_key_replaced_by_another_is_a_grant_and_a_removal_and_the_recovery_key_is_counted_too() {
    let machine = Machine::new(None);
    let (trusted, _, _) = three(&machine);
    let (first, second) = (
        PrivateKey::generate().expect("a key"),
        PrivateKey::generate().expect("a key"),
    );
    let running = Declared {
        recovery: Some(first.public().expect("public")),
        ..trusted
    };
    let acts_of = |change: &dyn Fn(&mut Declared)| {
        let mut declared = running.clone();
        change(&mut declared);
        braked::acts(
            &running,
            &Publish {
                statement: [0; 32],
                signer: "nick",
                version: NEWER,
                declared: &declared,
            },
        )
        .into_iter()
        .map(|act| (act.class, act.objects, act.consent))
        .collect::<Vec<_>>()
    };
    let recovery = atomos_brake::ledger::RECOVERY.to_owned();
    // Three administrators trusted: the version itself wants four eyes.
    let published = (
        Class::Publications,
        vec![NEWER.to_owned()],
        Consent::FourEyes,
    );
    // anna's key replaced by nick, and the recovery key with it: each a
    // grant wanting four eyes, and anna's old key a removal.
    let rekeyed = acts_of(&|declared| {
        declared.administrators[1].key = second.public().expect("public");
        declared.recovery = Some(second.public().expect("public"));
    });
    assert_eq!(
        rekeyed,
        [
            published.clone(),
            (
                Class::AdministratorGrants,
                vec!["anna".to_owned(), recovery.clone()],
                Consent::FourEyes
            ),
            (
                Class::AdministratorRemovals,
                vec!["anna".to_owned()],
                Consent::FourEyes
            ),
        ]
    );
    // The recovery key taken away: a removal wanting four eyes.
    let unrecovered = acts_of(&|declared| declared.recovery = None);
    assert_eq!(
        unrecovered,
        [
            published,
            (
                Class::AdministratorRemovals,
                vec![recovery],
                Consent::FourEyes
            ),
        ]
    );
}

/// Verifies: REQ-UPDATE-104. Technique: partition. Oracle: specification.
///
/// Requirement: decision 0097 -- elapsed time is the least of three
/// clocks: a wall clock set forward ends no window early. Technique: the
/// wall clock a day ahead, the boot's and the TPM's a minute. Oracle: the
/// sixth in the hour is past the limit.
#[test]
fn a_wall_clock_set_forward_does_not_shorten_a_window() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    for n in 0..5 {
        let (files, _) = handed_over(&Update::of(&version(n), &machine.key), &machine.key);
        passed(newest(&machine, &files, later(u64::from(n))));
    }
    machine.sensed(BOOT, Some(5 * HOUR + MINUTE));
    let jumped = Clocks {
        wall: common::now().wall + i64::try_from(DAY).expect("small"),
        boottime: common::now().boottime + MINUTE,
        ..common::now()
    };
    let (files, _) = handed_over(&Update::of(&version(5), &machine.key), &machine.key);
    let braked = passed(newest(&machine, &files, jumped));
    assert_eq!(braked.judgements[0].counts[0].before, 5);
    assert_eq!(braked.judgements[0].stage, Stage::Exceeded);
}

/// Verifies: REQ-UPDATE-104. Technique: partition. Oracle: specification.
///
/// Requirement: decision 0097 -- a restart resets nothing: the TPM's clock
/// carries over and the ledger is on disk. Technique: another boot a minute
/// later. Oracle: the sixth in the hour is past the limit.
#[test]
fn a_restart_does_not_reset_the_count() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    for n in 0..5 {
        let (files, _) = handed_over(&Update::of(&version(n), &machine.key), &machine.key);
        passed(newest(&machine, &files, later(u64::from(n))));
    }
    machine.sensed(NEXT_BOOT, Some(5 * HOUR + MINUTE));
    let restarted = Clocks {
        wall: common::now().wall + i64::try_from(MINUTE).expect("small"),
        boottime: 10_000,
        ..common::now()
    };
    let (files, _) = handed_over(&Update::of(&version(5), &machine.key), &machine.key);
    let braked = passed(newest(&machine, &files, restarted));
    assert_eq!(braked.judgements[0].counts[0].before, 5);
    assert_eq!(braked.judgements[0].stage, Stage::Exceeded);
}

/// Verifies: REQ-UPDATE-104. Technique: partition. Oracle: specification.
#[test]
fn without_the_tpm_a_wall_clock_nts_set_ends_a_window_and_one_unset_does_not() {
    for synchronised in [false, true] {
        // The kernel's word on the wall clock, the same at every pass.
        let later = |after| Clocks {
            synchronised,
            ..later(after)
        };
        let machine = Machine::new(None);
        machine.sensed(BOOT, None);
        for n in 0..5 {
            let (files, _) = handed_over(&Update::of(&version(n), &machine.key), &machine.key);
            passed(newest(&machine, &files, later(u64::from(n))));
        }
        machine.sensed(NEXT_BOOT, None);
        let (files, _) = handed_over(&Update::of(&version(5), &machine.key), &machine.key);
        let after = Clocks {
            boottime: 10_000,
            ..later(2 * DAY)
        };
        // Set by NTS, two days on: out of every window; unset, the boot
        // that reads has run ten seconds: still in them.
        let braked = passed(newest(&machine, &files, after));
        let expected = if synchronised {
            Stage::Passed
        } else {
            Stage::Exceeded
        };
        assert_eq!(braked.judgements[0].stage, expected, "{synchronised}");
        // Unset, a boot that has run a day: what was counted before it
        // began is a day old at least -- never counted for ever.
        if !synchronised {
            let (files, _) = handed_over(&Update::of(&version(6), &machine.key), &machine.key);
            let a_day_on = Clocks {
                boottime: DAY + 10_000,
                ..later(DAY)
            };
            assert_eq!(
                passed(newest(&machine, &files, a_day_on)).judgements[0].stage,
                Stage::Passed,
                "a day of this boot ends the day's window"
            );
        }
    }
    // Neither the boot nor the TPM read: why is said.
    let machine = Machine::new(None);
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    let braked = passed(newest(&machine, &files, common::now()));
    assert!(
        braked
            .kept
            .unsensed
            .as_deref()
            .is_some_and(|why| why.contains(atomos_brake::clock::SENSED)),
        "{braked:?}"
    );
}

/// Verifies: REQ-UPDATE-107, REQ-UPDATE-109, REQ-UPDATE-102. Technique: state-transition.
/// Oracle: specification.
#[test]
fn the_ledger_is_anchored_in_the_tpm_and_a_ledger_behind_its_anchor_begins_an_epoch() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(&version(9), &machine.key), &machine.key);
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    machine.begun(4);
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(5));
    // The counter not yet raised, or raised: either holds.
    machine.anchor(4);
    let (files, _) = handed_over(&Update::of(&version(1), &machine.key), &machine.key);
    assert_eq!(
        passed(newest(&machine, &files, later(MINUTE))).kept.epochs,
        []
    );
    machine.anchor(5);
    assert_eq!(ledger(&machine).anchor(), Some(5));
    let (files, _) = handed_over(&Update::of(&version(2), &machine.key), &machine.key);
    assert_eq!(
        passed(newest(&machine, &files, later(2 * MINUTE)))
            .kept
            .epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(6));
    // The counter ahead: the ledger lost its tail, or was put back.
    machine.anchor(9);
    let (files, _) = handed_over(&Update::of(&version(3), &machine.key), &machine.key);
    let behind = passed(newest(&machine, &files, later(3 * MINUTE)));
    assert_eq!(behind.kept.epochs, [Cause::Anchor]);
    assert_eq!(behind.judgements[0].stage, Stage::Exceeded);
    assert_eq!(ledger(&machine).anchor(), Some(10));
    // The anchor not read: said, and held to the history alone.
    let (files, _) = handed_over(&Update::of(&version(4), &machine.key), &machine.key);
    std::fs::remove_dir_all(machine.path(atomos_brake::clock::ANCHOR.trim_start_matches('/')))
        .expect("taken away");
    let unread = passed(newest(&machine, &files, later(4 * MINUTE)));
    assert!(unread.kept.unanchored.is_some());
    // The TPM refused it: said with what the unit said.
    machine.write(
        &format!(
            "{}/{}",
            atomos_brake::clock::ANCHOR.trim_start_matches('/'),
            atomos_update::kept::ANCHOR_FAILED
        ),
        "TPM2_NV_Read: 0x921, the TPM is in lockout\n",
    );
    let refused = passed(newest(&machine, &files, later(5 * MINUTE)));
    assert_eq!(
        refused.kept.unanchored.as_deref(),
        Some(
            "the velocity brake's ledger anchor in the TPM, as the brake's clock unit read it \
             into /run/atomos-brake/anchor: the TPM's ledger anchor was not read: TPM2_NV_Read: \
             0x921, the TPM is in lockout"
        )
    );
}

/// Verifies: REQ-UPDATE-107, REQ-UPDATE-109. Technique: state-transition.
/// Oracle: specification.
#[test]
fn the_anchor_is_begun_once_the_ledger_holds_something_and_a_ledger_taken_away_is_behind_it() {
    // An installed machine -- no update in its history to miss -- whose
    // TPM holds no anchor yet: the first pass asks for it to be begun.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.ledger_taken_away();
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    assert_eq!(
        passed(newest(&machine, &files, common::now())).kept.epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    // Begun by the units, above every count the TPM had: no epoch, and
    // the next pass anchors to it.
    machine.begun(731);
    let (files, _) = handed_over(&Update::of(&version(1), &machine.key), &machine.key);
    assert_eq!(
        passed(newest(&machine, &files, later(MINUTE))).kept.epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(732));
    machine.anchor(732);
    // Taken away: no history says so on an installed machine, the TPM
    // does -- for a day every count unknown, said.
    machine.ledger_taken_away();
    let (files, _) = handed_over(&Update::of(&version(2), &machine.key), &machine.key);
    let behind = passed(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(behind.kept.epochs, [Cause::Anchor]);
    assert!(matches!(behind.judgements[0].unsound, Some(Cause::Anchor)));
    assert_eq!(behind.judgements[0].stage, Stage::Exceeded);
    // Emptied, the same.
    machine.ledger_emptied();
    let emptied = passed(newest(&machine, &files, later(3 * MINUTE)));
    assert_eq!(emptied.kept.epochs, [Cause::Anchor]);
    // The TPM cleared, its counter gone, under a ledger anchored: behind
    // too.
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(&version(3), &machine.key), &machine.key);
    let cleared = passed(newest(&machine, &files, later(4 * MINUTE)));
    assert_eq!(cleared.kept.epochs, [Cause::Anchor]);
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
}

/// Verifies: REQ-UPDATE-109. Technique: state-transition. Oracle: specification.
#[test]
fn a_ledger_put_back_to_a_copy_from_before_its_counter_was_begun_is_behind_it() {
    // The security review, finding 3: a ledger anchored at the begin was
    // taken for the first pass after it whatever the counter had counted
    // since -- so a copy made before the begin, put back, passed.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    let copy = machine.ledger_copied();
    // Begun: a pass that decides nothing new keeps nothing, and the begin
    // waits in the TPM's record for the next pass that adds.
    machine.begun(40);
    let again = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(again.judgements, []);
    assert_eq!(again.kept.epochs, []);
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    let (files, _) = handed_over(&Update::of(&version(1), &machine.key), &machine.key);
    assert_eq!(
        passed(newest(&machine, &files, later(2 * MINUTE)))
            .kept
            .epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(41));
    machine.anchor(41);
    let (files, _) = handed_over(&Update::of(&version(2), &machine.key), &machine.key);
    assert_eq!(
        passed(newest(&machine, &files, later(3 * MINUTE)))
            .kept
            .epochs,
        []
    );
    machine.anchor(42);
    // Put back: anchored at the begin, the counter counted on past the
    // count its record holds -- behind it.
    machine.ledger_put_back(copy.path());
    let (files, _) = handed_over(&Update::of(&version(3), &machine.key), &machine.key);
    let behind = passed(newest(&machine, &files, later(4 * MINUTE)));
    assert_eq!(behind.kept.epochs, [Cause::Anchor]);
    assert_eq!(behind.judgements[0].stage, Stage::Exceeded);
}

/// Verifies: REQ-UPDATE-108, REQ-UPDATE-109. Technique: state-transition.
/// Oracle: specification.
#[test]
fn a_begin_outlives_a_restart_before_any_pass_and_the_pass_after_it_anchors_it() {
    // QA, 2026-12-22: a claim's start of the writer ran the unit, which
    // began the counter, and ended before the program; the machine was
    // started again, and the next pass found the ledger anchored at the
    // begin under a counted counter. The record of the begin is in the
    // TPM: the restart leaves it, and the pass anchors one count above.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    machine.begun(731);
    machine.sensed(NEXT_BOOT, Some(6 * HOUR));
    let (files, _) = handed_over(&Update::of(&version(1), &machine.key), &machine.key);
    assert_eq!(
        passed(newest(&machine, &files, later(HOUR))).kept.epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(732));
    // Raised: the record still holds the begin, the counter its raise.
    machine.anchor(732);
    let (files, _) = handed_over(&Update::of(&version(2), &machine.key), &machine.key);
    assert_eq!(
        passed(newest(&machine, &files, later(HOUR + MINUTE)))
            .kept
            .epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(733));
}

/// Verifies: REQ-UPDATE-108, REQ-UPDATE-109. Technique: state-transition, fault-injection.
/// Oracle: specification.
#[test]
fn a_begin_stopped_before_its_record_was_written_is_begun_at_the_count_it_holds() {
    // Cut off between the first count and the record's write: the record
    // is defined unwritten, and no raise comes before it is written -- so
    // the counter holds the count it was begun at.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    passed(newest(&machine, &files, common::now()));
    let copy = machine.ledger_copied();
    machine.anchor(40);
    machine.recorded(None);
    machine.sensed(NEXT_BOOT, Some(6 * HOUR));
    let (files, _) = handed_over(&Update::of(&version(1), &machine.key), &machine.key);
    assert_eq!(
        passed(newest(&machine, &files, later(HOUR))).kept.epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(41));
    // Filled by the unit's next run and raised: a copy from before the
    // begin, put back, is behind.
    machine.recorded(Some(40));
    machine.anchor(41);
    machine.ledger_put_back(copy.path());
    let (files, _) = handed_over(&Update::of(&version(2), &machine.key), &machine.key);
    let behind = passed(newest(&machine, &files, later(HOUR + MINUTE)));
    assert_eq!(behind.kept.epochs, [Cause::Anchor]);
}

#[test]
fn an_anchor_left_unread_or_refused_leaves_it_unknown_and_said() {
    // Held to the history alone, as an anchor that did not read is, and
    // never taken for a begin.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    passed(newest(&machine, &files, common::now()));
    machine.begun(40);
    let directory = atomos_brake::clock::ANCHOR.trim_start_matches('/');
    // What is no reading: said, never a begin.
    machine.write(
        &format!("{directory}/{}", atomos_update::kept::ANCHOR_READING),
        "begun\n",
    );
    let (files, _) = handed_over(&Update::of(&version(1), &machine.key), &machine.key);
    let braked = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(braked.kept.epochs, []);
    let said = braked.kept.unanchored.expect("said");
    assert!(said.contains("is no reading"), "{said}");
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    // Refused by the TPM -- another program's index at the record's
    // handle: what the unit said.
    machine.write(
        &format!("{directory}/{}", atomos_update::kept::ANCHOR_FAILED),
        "the NV index at the handle of the record, 0x01a70004, is named 000b00\n",
    );
    let braked = passed(newest(&machine, &files, later(3 * MINUTE)));
    assert_eq!(braked.kept.epochs, []);
    assert_eq!(
        braked.kept.unanchored.as_deref(),
        Some(
            "the velocity brake's ledger anchor in the TPM, as the brake's clock unit read it \
             into /run/atomos-brake/anchor: the TPM's ledger anchor was not read: the NV index \
             at the handle of the record, 0x01a70004, is named 000b00"
        )
    );
}

/// Verifies: REQ-UPDATE-102, REQ-UPDATE-104. Technique: partition. Oracle: specification.
#[test]
fn the_tpm_s_clock_gone_back_begins_an_epoch_and_a_shutdown_s_loss_does_not() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    passed(newest(&machine, &files, common::now()));
    // Back ten minutes after a shutdown the TPM was not told of: lost
    // counting, no reset.
    machine.sensed_safe(NEXT_BOOT, Some(5 * HOUR - 10 * MINUTE), false);
    let (files, _) = handed_over(&Update::of(&version(1), &machine.key), &machine.key);
    let braked = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(braked.kept.epochs, []);
    // Back four hours: reset.
    machine.sensed(NEXT_BOOT, Some(HOUR));
    let (files, _) = handed_over(&Update::of(&version(2), &machine.key), &machine.key);
    let reset = passed(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(reset.kept.epochs, [Cause::Clock]);
    assert_eq!(reset.judgements[0].stage, Stage::Exceeded);
}

/// Verifies: REQ-UPDATE-102. Technique: partition. Oracle: specification.
///
/// Requirement: decision 0097 -- a ledger that does not read is put aside
/// and begun anew with an epoch: for a day no count is known, and an
/// owner's act counted is exceeded, never blocked (the owner, 2026-12-24
/// 14:52). Technique: a ledger of garbage. Oracle: decision 0097.
#[test]
fn a_ledger_that_does_not_read_is_put_aside_and_leaves_every_count_unknown_a_day() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.ledger_spoilt();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    let unread = passed(newest(&machine, &files, common::now()));
    assert!(unread.kept.unread.is_some());
    assert!(unread.judgements[0].unsound.is_some());
    assert_eq!(unread.judgements[0].stage, Stage::Exceeded);
    assert_eq!(
        std::fs::read(
            machine
                .esp()
                .join(atomos_update::ledger::aside(b"not a checkpoint\n"))
                .join("checkpoint")
        )
        .expect("aside"),
        b"not a checkpoint\n"
    );
    assert!(matches!(
        ledger(&machine).entries()[0].record,
        Record::Broken(Cause::Unread { .. })
    ));
    // The next pass reads the ledger begun anew.
    let braked = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(braked.kept.unread, None);
}

/// Verifies: REQ-UPDATE-93. Technique: fault-injection. Oracle: specification.
#[test]
fn what_the_image_carries_that_does_not_read_judges_nothing() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.write(
        atomos_brake::limits::IN_IMAGE.trim_start_matches('/'),
        "administrator_grants 5\n",
    );
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    let error = written::newest(&machine.updater(), &Handing::of(files), common::pass())
        .expect_err("unjudged");
    assert!(
        atomos_error::said(&error).contains(atomos_brake::limits::IN_IMAGE),
        "{}",
        atomos_error::said(&error)
    );
    // Nor entries that do not read: what an update takes away is not known.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.write(
        atomos_brake::kept::IN_IMAGE.trim_start_matches('/'),
        "volume b
volume a
",
    );
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    let error = written::newest(&machine.updater(), &Handing::of(files), common::pass())
        .expect_err("unjudged");
    assert!(
        atomos_error::said(&error).contains(atomos_brake::kept::IN_IMAGE),
        "{}",
        atomos_error::said(&error)
    );
    // Nor a recovery key that is no file to read.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let recovery = machine.path(atomos_update::administrators::RECOVERY);
    std::fs::create_dir_all(&recovery).expect("a directory in its place");
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    let error = written::newest(&machine.updater(), &Handing::of(files), common::pass())
        .expect_err("unjudged");
    assert!(
        atomos_error::said(&error).contains(&recovery.display().to_string()),
        "{}",
        atomos_error::said(&error)
    );
}

/// The value the brake's `family` of `exposed` holds for the subject whose
/// labels include every one of `labels`, as the one reader reads it; none
/// where no subject has them.
fn gauged(
    exposed: &[atomos_metrics::Family],
    family: &str,
    labels: &[(&str, &str)],
) -> Option<atomos_metrics::Number> {
    let named = format!("{}.{family}", atomos_brake::metrics::INTERFACE);
    let found = exposed
        .iter()
        .find(|exposed| exposed.name().as_str() == named)
        .unwrap_or_else(|| panic!("the family {named}"));
    let atomos_metrics::Points::Gauge(values) = found.points() else {
        panic!("a gauge: {found:?}");
    };
    values
        .iter()
        .find(|(subject, _)| {
            labels.iter().all(|(field, wanted)| {
                subject
                    .labels
                    .iter()
                    .any(|(named, said)| named.as_str() == *field && said == *wanted)
            })
        })
        .map(|(_, found)| *found)
}

/// Verifies: REQ-UPDATE-112. Technique: scenario. Oracle: specification.
#[test]
fn what_the_brake_counts_is_shown_alerts_first_and_exposed() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    for n in 0..5 {
        let (files, _) = handed_over(&Update::of(&version(n), &machine.key), &machine.key);
        let _ = newest(&machine, &files, later(u64::from(n)));
    }
    let (files, statement) = handed_over(&Update::of(&version(5), &machine.key), &machine.key);
    let _ = newest(&machine, &files, later(MINUTE));
    let at = later(2 * MINUTE);
    let now = machine.updater().reading(at).now;
    let shown = braked::overview(&ledger(&machine), &Limits::default(), &now);
    let alert = format!(
        "ALERT: 1 publications by nick executed past its limit, open until a second \
         administrator acknowledges it -- `atomos approve {}`",
        hex::encode(statement)
    );
    let past = format!(
        "Past its limit: {} publications by nick, 1 ({}), open until a second administrator \
         acknowledges it",
        hex::encode(statement),
        version(5)
    );
    let counts = "publications: at most 5 an hour and 20 a day by one administrator, 10 and 40 \
                  by all\n  all: 6 in the last hour, 6 in the last day\n  nick: 6 in the last \
                  hour";
    for said in [
        alert.as_str(),
        past.as_str(),
        counts,
        "administrator grants: at most 3 an hour",
    ] {
        assert!(shown.contains(said), "{said:?} in {shown}");
    }
    assert!(shown.find("ALERT") < shown.find("publications: at most"));
    let exposed = atomos_brake::metrics::families(
        &ledger(&machine),
        &Limits::default(),
        &now,
        &["nick".to_owned()],
    );
    // Each family's value for the class -- and the outcome -- named: the
    // publication past its limit passed, open until acknowledged, and none
    // blocked.
    for (family, labels, expected) in [
        ("Unacknowledged", &[("class", "publications")][..], 1_u32),
        ("Blocked", &[("class", "publications")][..], 0),
        (
            "Decisions",
            &[("class", "publications"), ("outcome", "exceeded")][..],
            1,
        ),
    ] {
        assert_eq!(
            gauged(&exposed, family, labels),
            Some(atomos_metrics::Number::from(expected)),
            "{family} {labels:?}"
        );
    }
    // An act that names no object, decided twice: said once, as decided
    // last.
    let mut planned = Ledger::default();
    let acted = |outcome| {
        Record::Act(atomos_brake::ledger::Acted {
            class: Class::Publications,
            actor: "nick".to_owned(),
            weight: 1,
            objects: Vec::new(),
            statement: [9; 32],
            outcome,
        })
    };
    planned
        .append(now, acted(Outcome::Blocked(Block::Consent)))
        .expect("appended");
    planned
        .append(
            now,
            acted(Outcome::Planned {
                by: vec!["nick".to_owned(), atomos_brake::ledger::RECOVERY.to_owned()],
            }),
        )
        .expect("appended");
    let shown = braked::overview(&planned, &Limits::default(), &now);
    assert!(
        shown.contains(&format!(
            "Planned: {} publications by nick, 1, by nick and the recovery key",
            "09".repeat(32)
        )),
        "{shown}"
    );
    assert!(!shown.contains("blocked until approved"), "{shown}");
}

/// What a machine that runs `kept` volumes declares, its administrators the
/// one `machine` trusts.
fn keeping(machine: &Machine, kept: usize) -> Declared {
    Declared {
        entries: atomos_brake::kept::Kept::of((0..kept).map(|number| atomos_brake::kept::Entry {
            kind: atomos_brake::kept::Kind::Volume,
            name: format!("volume-{number:02}"),
        })),
        ..Declared::administrators(common::administrators(&machine.key))
    }
}

/// Verifies: REQ-UPDATE-237 (roadmap M5.87 and decision 0097) -- an entry
/// that keeps a workload's data, taken out of the version a machine runs,
/// is a deletion the machine counts before it writes a byte, weighed by how
/// many entries go, and past the class's limit passed and recorded as
/// exceeded: the signer is an owner of full rights, whom no count blocks
/// (the owner, 2026-12-24 14:52). Technique: boundary value analysis at
/// one actor's hour's limit of deletions, ten. Oracle: decision 0097's
/// limits (`deletions 10 20 20 40`) -- the count at the limit passes as
/// executed, one more passes as exceeded, and the entries kept or added
/// count nothing.
#[test]
fn entries_taken_out_are_deletions_counted_to_their_limit_and_exceeded_past_it() {
    for (removed, within) in [(10, true), (11, false)] {
        let machine = Machine::new(None);
        machine.sensed(BOOT, Some(5 * HOUR));
        let running = keeping(&machine, 12);
        machine.trusts(&running);
        let newer = update(&machine, NEWER, &running, |declared| {
            *declared = Declared {
                entries: atomos_brake::kept::Kept::of(
                    keeping(&machine, 12)
                        .entries
                        .entries()
                        .skip(removed)
                        .cloned()
                        .chain([atomos_brake::kept::Entry {
                            kind: atomos_brake::kept::Kind::Bucket,
                            name: "added".to_owned(),
                        }]),
                ),
                ..running.clone()
            };
        });
        let acts = braked::acts(
            &running,
            &Publish {
                statement: [0; 32],
                signer: "nick",
                version: NEWER,
                declared: &newer.manifest.declared,
            },
        );
        let deletions = acts
            .iter()
            .find(|act| act.class == Class::Deletions)
            .expect("deletions");
        assert_eq!(deletions.weight, u64::try_from(removed).expect("small"));
        assert_eq!(deletions.consent, Consent::Counted);
        assert_eq!(deletions.objects[0], "volume:volume-00");
        let (files, _) = handed_over(&newer, &machine.key);
        let braked = passed(newest(&machine, &files, common::now()));
        let judged = braked
            .judgements
            .iter()
            .find(|judgement| judgement.act.class == Class::Deletions)
            .expect("judged");
        assert_eq!(judged.past(), !within);
        let outcome = if within {
            Outcome::Executed
        } else {
            assert_eq!(judged.stage, Stage::Exceeded);
            Outcome::Exceeded
        };
        assert!(outcomes(&machine).contains(&(
            Class::Deletions,
            u64::try_from(removed).expect("small"),
            outcome
        )));
    }
    // Nothing taken out: no deletion at all.
    let machine = Machine::new(None);
    let running = keeping(&machine, 3);
    let acts = braked::acts(
        &running,
        &Publish {
            statement: [0; 32],
            signer: "nick",
            version: NEWER,
            declared: &running,
        },
    );
    assert!(acts.iter().all(|act| act.class != Class::Deletions));
}

/// Verifies: REQ-TPM-22. Requirement: decision 0097 as amended -- the
/// brake's clock unit begins the anchor a pass asked to begin and raises it
/// to the count the next pass recorded, through `atomos-tpm`. Technique:
/// scenario, the writer's passes and the unit's runs in their order.
/// Oracle: what the unit left of the TPM's own answers after each run.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_brake_s_unit_begins_and_raises_the_anchor_its_ledger_asks_for() {
    use atomos_ledger::anchor::Reading;
    let directory = atomos_testkit::shallow::directory("brake-anchor").expect("a directory");
    let emulator = atomos_testkit::tpm::Emulator::started(directory.path());
    emulator.with_parent("ecc256:aes128cfb", directory.path());
    emulator.extend(7, b"secure boot, with the project's db");
    let device = atomos_cryptography::tpm::Device::Emulator {
        port: emulator.port(),
    };
    let installed = atomos_update::floor::day_of(common::RUNNING).expect("a day");
    atomos_tpm::nv::lay(
        device,
        atomos_image::floor::count(installed.number()),
        &atomos_monotonic::Moved::default(),
    )
    .expect("provisioned");
    let machine = Machine::new(None);
    let context = atomos_update::program::Context {
        root: machine.root().to_path_buf(),
        today: today(),
        idle: atomos_testkit::timeout::Timeout::Answer.duration(),
        credentials: None,
        clock: common::clock(true),
        clocks: atomos_update::braked::Clocks::read,
        peak: common::held,
        tpm: device,
    };
    let left = || {
        let directory = machine.path(atomos_brake::clock::ANCHOR.trim_start_matches('/'));
        let text = std::fs::read_to_string(directory.join(atomos_update::kept::ANCHOR_READING))
            .expect("left");
        atomos_update::kept::anchor_left(Some(&text), None).expect("a reading")
    };
    // A pass that finds the TPM holding none asks for the begin.
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(&version(9), &machine.key), &machine.key);
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    assert_eq!(common::ran(&context, &["brake", "anchor"]), 0);
    let Reading::Begun(first) = left() else {
        panic!("not begun: {:?}", left());
    };
    // The next pass anchors one count above it, and the unit raises the
    // counter to it.
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), &machine.key);
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(first + 1));
    assert_eq!(common::ran(&context, &["brake", "anchor"]), 0);
    assert_eq!(left(), Reading::Counted(first + 1));
}
