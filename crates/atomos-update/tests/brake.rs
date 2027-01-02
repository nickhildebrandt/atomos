// SPDX-License-Identifier: Apache-2.0

//! The velocity brake as the writer executes it, on a machine in the test's
//! directory (decision 0097): a publish counted by what it does to what the
//! running image carries -- its publication, its administrators, its
//! recovery key, its limits -- from the ledger on the ESP, as of the least
//! of the wall clock, the boot's clock and the TPM's; passed below a limit,
//! blocked past it or wanting a consent, and so until an approval naming
//! every act gives it; the ledger never taken for one with nothing in it.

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
use atomos_update::written::{self, Error, Newest, Pass};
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

/// The files the push hands over for `update` to `machine`, signed with
/// `key` following the publication it took last, and
/// the SHA-256 of its manifest as handed over -- what an approval names.
fn handed_over(
    update: &Update,
    (machine, key): (&Machine, &PrivateKey),
) -> (BTreeMap<String, Vec<u8>>, [u8; 32]) {
    let files = update.served_by(machine, key);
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
        follows: None,
        declared: &manifest.declared,
    };
    braked::acts(&running, &publish, &[])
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
        format!("approval.{}", atomos_hexadecimal::encode(statement)),
        signed.text().into_bytes(),
    )
}

#[test]
fn a_publish_is_one_publication_counted_once_and_decided_once() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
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

#[test]
fn a_burst_of_publishes_alerts_at_half_is_blocked_past_and_stays_blocked_until_approved() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    // Five an hour pass, the third on alerted.
    for n in 0..5 {
        let (files, _) = handed_over(
            &Update::of(&version(n), &machine.key),
            (&machine, &machine.key),
        );
        let braked = passed(newest(&machine, &files, later(u64::from(n) * MINUTE)));
        let expected = if n >= 2 {
            Stage::Alerted
        } else {
            Stage::Passed
        };
        assert_eq!(braked.judgements[0].stage, expected, "{n}");
    }
    // The sixth is blocked, and nothing is written.
    let (mut files, statement) = handed_over(
        &Update::of(&version(5), &machine.key),
        (&machine, &machine.key),
    );
    let first = blocked(newest(&machine, &files, later(5 * MINUTE)));
    assert_eq!(first.statement, statement);
    assert!(!first.before);
    assert_eq!(first.wants, Consent::FourEyes);
    assert!(first.judgements[0].past());
    let slot_b = machine.slot_b();
    let error = written::written(
        &machine.updater(),
        &Handing::of(files.clone()),
        at(later(6 * MINUTE)),
        atomos_update::machine::SlotName::B,
    )
    .expect_err("blocked");
    assert!(
        matches!(&error, Error::Blocked { version: held, signer, blocked }
            if *held == version(5) && signer == "nick" && blocked.statement == statement),
        "{}",
        atomos_error::said(&error)
    );
    assert!(machine.slot_b() == slot_b, "slot B changed");
    // Two days on, below every limit: still blocked, as waiting is no
    // release -- and still wanting four eyes, the one administrator's
    // where there is one, though its count alone would ask nothing (the
    // security review, finding 2).
    machine.sensed(BOOT, Some(5 * HOUR + 2 * DAY));
    let again = blocked(newest(&machine, &files, later(2 * DAY)));
    assert!(again.before);
    assert!(!again.judgements[0].past());
    assert_eq!(again.wants, Consent::FourEyes);
    // An approval nobody the machine trusts signed releases nothing.
    let acts = named(
        &machine,
        &Update::of(&version(5), &machine.key).manifest,
        "nick",
    );
    let stranger = PrivateKey::generate().expect("a key");
    let (name, bytes) = approval((statement, "nick", acts), &[&stranger]);
    files.insert(name, bytes);
    let unsigned = blocked(newest(&machine, &files, later(2 * DAY + MINUTE / 2)));
    assert!(
        unsigned
            .unapproved
            .as_deref()
            .is_some_and(|why| why.contains("no signature of an administrator's")),
        "{unsigned:?}"
    );
    assert_eq!(
        outcomes(&machine).last(),
        Some(&(Class::Publications, 1, Outcome::Blocked(Block::Count)))
    );
    // The one administrator releases it alone.
    let acts = named(
        &machine,
        &Update::of(&version(5), &machine.key).manifest,
        "nick",
    );
    let (name, bytes) = approval((statement, "nick", acts), &[&machine.key]);
    files.insert(name, bytes);
    let braked = passed(newest(&machine, &files, later(2 * DAY + MINUTE)));
    assert_eq!(braked.approvers.expect("approved").names, ["nick"]);
    assert_eq!(
        outcomes(&machine).last(),
        Some(&(
            Class::Publications,
            1,
            Outcome::Released {
                by: vec!["nick".to_owned()]
            }
        ))
    );
}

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
    let (mut files, statement) = handed_over(&adding, (&machine, &machine.key));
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

#[test]
fn every_publication_wants_four_eyes_where_several_administrators_are_trusted() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, anna, _) = three(&machine);
    // A version that changes nobody's trust: its publication alone, and
    // blocked all the same, as an image is its own executor.
    let plain = update(&machine, NEWER, &running, |_| {});
    let (mut files, statement) = handed_over(&plain, (&machine, &machine.key));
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

#[test]
fn several_administrators_add_one_by_four_eyes_and_no_puppet_co_signs() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, anna, ben) = three(&machine);
    let cleo = PrivateKey::generate().expect("a key");
    let adding = update(&machine, NEWER, &running, |declared| {
        declared.administrators.push(administrator("cleo", &cleo));
    });
    let (mut files, statement) = handed_over(&adding, (&machine, &machine.key));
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
    let (mut files, statement) = handed_over(&next, (&machine, &machine.key));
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

#[test]
fn removing_another_wants_four_eyes_and_one_s_own_key_goes_at_once() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (running, anna, _) = three(&machine);
    // Removing ben and anna: four eyes, a stolen key never sole.
    let removing = update(&machine, NEWER, &running, |declared| {
        declared.administrators.truncate(1);
    });
    let (files, _) = handed_over(&removing, (&machine, &machine.key));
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
    let (mut files, statement) = handed_over(&leaving, (&machine, &anna));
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

#[test]
fn only_an_actor_blocked_by_their_own_count_is_removed_as_a_response() {
    // The security review, finding 1: every publication of a machine that
    // trusts several administrators wants four eyes, so each of them is
    // blocked for a consent at once -- which stops nobody, and is no ground
    // to remove them without four eyes.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (mut running, anna, ben) = three(&machine);
    running.limits =
        Limits::default().with(Class::Publications, Scope::Actor, Limit { hour: 1, day: 9 });
    machine.trusts(&running);
    let (files, _) = handed_over(
        &update(&machine, &version(0), &running, |_| ()),
        (&machine, &ben),
    );
    blocked(newest(&machine, &files, common::now()));
    assert_eq!(
        outcomes(&machine).last(),
        Some(&(Class::Publications, 1, Outcome::Blocked(Block::Consent)))
    );
    let without = |name: &'static str| {
        move |declared: &mut Declared| declared.administrators.retain(|each| each.name != name)
    };
    let removal = |held: &braked::Blocked| {
        held.judgements
            .iter()
            .find(|judgement| judgement.act.class == Class::AdministratorRemovals)
            .map(|judgement| judgement.act.consent)
    };
    let (files, _) = handed_over(
        &update(&machine, &version(1), &running, without("ben")),
        (&machine, &machine.key),
    );
    let held = blocked(newest(&machine, &files, later(MINUTE)));
    assert_eq!(removal(&held), Some(Consent::FourEyes));
    // anna past her own hour -- two publications where one is her limit:
    // blocked by her count, whose removal is then a response.
    let (files, _) = handed_over(
        &update(&machine, &version(2), &running, |_| ()),
        (&machine, &anna),
    );
    let acts = named(
        &machine,
        &update(&machine, &version(2), &running, |_| ()).manifest,
        "anna",
    );
    let statement = atomos_cryptography::digest::content(&files["manifest"]);
    let mut files = files;
    let (name, bytes) = approval((statement, "anna", acts), &[&anna, &ben]);
    files.insert(name, bytes);
    passed(newest(&machine, &files, later(2 * MINUTE)));
    let (files, _) = handed_over(
        &update(&machine, &version(3), &running, |_| ()),
        (&machine, &anna),
    );
    blocked(newest(&machine, &files, later(3 * MINUTE)));
    assert_eq!(
        outcomes(&machine).last(),
        Some(&(Class::Publications, 1, Outcome::Blocked(Block::Count)))
    );
    let removing = update(&machine, &version(4), &running, without("anna"));
    let (mut files, statement) = handed_over(&removing, (&machine, &machine.key));
    let held = blocked(newest(&machine, &files, later(4 * MINUTE)));
    assert_eq!(removal(&held), Some(Consent::Response));
    // A response still signed by someone other than its actor, or by the
    // recovery key: the version carrying it wants four eyes, so nick's
    // own approval alone releases nothing, and ben's second pair of eyes
    // does.
    let acts = named(&machine, &removing.manifest, "nick");
    let (name, bytes) = approval((statement, "nick", acts.clone()), &[&machine.key]);
    files.insert(name.clone(), bytes);
    let alone = blocked(newest(&machine, &files, later(5 * MINUTE)));
    assert!(alone.unapproved.is_some(), "{alone:?}");
    let (_, bytes) = approval((statement, "nick", acts), &[&machine.key, &ben]);
    files.insert(name, bytes);
    passed(newest(&machine, &files, later(6 * MINUTE)));
    assert!(outcomes(&machine).contains(&(Class::AdministratorRemovals, 1, Outcome::Responded)));
}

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
    let (files, _) = handed_over(&other, (&machine, &machine.key));
    let first = blocked(newest(&machine, &files, common::now()));
    assert_eq!(first.wants, Consent::FourEyes);
    assert_eq!(first.judgements[1].act.class, Class::AdministratorGrants);
    assert_eq!(first.judgements[1].act.objects, ["ben"]);
    // Cut another's days: a removal, wanting four eyes too.
    let cut = update(&machine, &version(1), &running, |declared| {
        declared.administrators[2].expires = "2026-12-20".parse().expect("a day");
    });
    let (files, _) = handed_over(&cut, (&machine, &machine.key));
    let cut = blocked(newest(&machine, &files, later(MINUTE)));
    assert_eq!(cut.judgements[1].act.class, Class::AdministratorRemovals);
    // One's own: counted, and blocked by nothing but its version's four
    // eyes.
    let own = update(&machine, &version(2), &running, extend("nick"));
    let (files, _) = handed_over(&own, (&machine, &machine.key));
    let held = blocked(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(held.judgements[1].act.class, Class::AdministratorGrants);
    assert_eq!(held.judgements[1].act.consent, Consent::Counted);
    assert_eq!(held.judgements[1].stage, Stage::Passed);
    assert_eq!(held.judgements[0].act.consent, Consent::FourEyes);
}

#[test]
fn a_limit_raised_wants_four_eyes_and_one_lowered_holds_at_once() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let running = machine.updater().declared().expect("carried");
    let raised = update(&machine, NEWER, &running, |declared| {
        declared.limits = declared.limits.clone().with(
            Class::AdministratorGrants,
            Scope::Actor,
            Limit {
                hour: 300,
                day: 300,
            },
        );
    });
    let (files, _) = handed_over(&raised, (&machine, &machine.key));
    let first = blocked(newest(&machine, &files, common::now()));
    assert_eq!(first.judgements[1].act.class, Class::Weakenings);
    assert_eq!(
        first.judgements[1].act.objects,
        ["administrator_grants:actor"]
    );
    // Lowered: the publish that lowers is held to the lower limit itself,
    // and the next, before the machine runs it, too.
    let lower = |declared: &mut Declared| {
        declared.limits = declared.limits.clone().with(
            Class::Publications,
            Scope::Actor,
            Limit { hour: 1, day: 1 },
        );
    };
    let (files, _) = handed_over(
        &update(&machine, &version(1), &running, lower),
        (&machine, &machine.key),
    );
    passed(newest(&machine, &files, later(MINUTE)));
    let (files, _) = handed_over(
        &update(&machine, &version(2), &running, lower),
        (&machine, &machine.key),
    );
    let held = blocked(newest(&machine, &files, later(2 * MINUTE)));
    assert!(held.judgements[0].past());
}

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
        let (mut files, statement) = handed_over(&publish, (&machine, signer));
        let acts = named(&machine, &publish.manifest, name);
        let (file, bytes) = approval((statement, name, acts), &[signer, other]);
        files.insert(file, bytes);
        passed(newest(&machine, &files, later(u64::from(n) * MINUTE)));
    };
    for n in 0..3 {
        approved(n, (&machine.key, "nick"), &anna);
    }
    approved(3, (&anna, "anna"), &machine.key);
    // anna's second: within her own limit, past the project's.
    let (files, _) = handed_over(
        &update(&machine, &version(4), &running, |_| ()),
        (&machine, &anna),
    );
    let held = blocked(newest(&machine, &files, later(4 * MINUTE)));
    let counts = held.judgements[0].counts;
    assert!(!counts[0].past() && counts[2].past(), "{counts:?}");
}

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
    let (mut files, statement) = handed_over(&adding, (&machine, &machine.key));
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
                (
                    format!("approval.{}", atomos_hexadecimal::encode(statement)),
                    bytes,
                )
            },
            "names other statements",
        ),
        (
            (
                format!("approval.{}", atomos_hexadecimal::encode(statement)),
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
                    format!("approval.{}", atomos_hexadecimal::encode(statement)),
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
                follows: None,
                declared: &declared,
            },
            &[],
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

/// A change a version makes to what the machine runs: what it is, what it
/// does to the declaration, and each object the machine counts of it with
/// the words the act of its class must say of it.
type Change = (
    &'static str,
    Box<dyn Fn(&mut Declared)>,
    &'static [(&'static str, &'static [&'static str])],
);

/// Each change of [`unnamed_by_the_machine`]: `second` the key anna's
/// and the recovery key are replaced by, `dora` the key of the administrator
/// added.
fn counted_changes(second: &PrivateKey, dora: &PrivateKey) -> [Change; 10] {
    let (replacing, recovering) = (
        second.public().expect("public"),
        second.public().expect("public"),
    );
    let added = administrator("dora", dora);
    [
        (
            "the version",
            Box::new(|_: &mut Declared| {}),
            &[(NEWER, &["a version published for a machine"])],
        ),
        (
            "a limit raised",
            Box::new(|declared: &mut Declared| {
                declared.limits = declared.limits.clone().with(
                    Class::AdministratorGrants,
                    Scope::Actor,
                    Limit {
                        hour: 300,
                        day: 300,
                    },
                );
            }),
            &[(
                "administrator_grants:actor",
                &["a limit of the brake raised"],
            )],
        ),
        (
            "dora added",
            Box::new(move |declared: &mut Declared| {
                declared.administrators.push(added.clone());
            }),
            &[("dora", &["an administrator added"])],
        ),
        (
            "anna's key replaced",
            Box::new(move |declared: &mut Declared| {
                declared.administrators[1].key = replacing.clone();
            }),
            &[
                ("anna", &["a key admitted for one"]),
                ("anna", &["another's key replaced"]),
            ],
        ),
        (
            "ben's days extended",
            Box::new(administered("ben", "2027-01-01", "2027-12-31")),
            &[("ben", &["its days extended"])],
        ),
        (
            "ben's days cut",
            Box::new(administered("ben", "2026-12-01", "2026-12-20")),
            &[("ben", &["a key's days cut"])],
        ),
        (
            "ben removed",
            Box::new(|declared: &mut Declared| {
                declared.administrators.retain(|each| each.name != "ben");
            }),
            &[("ben", &["an administrator removed"])],
        ),
        (
            "the recovery key replaced",
            Box::new(move |declared: &mut Declared| declared.recovery = Some(recovering.clone())),
            &[(
                atomos_brake::ledger::RECOVERY,
                &["the recovery key named or replaced"],
            )],
        ),
        (
            "the recovery key removed",
            Box::new(|declared: &mut Declared| declared.recovery = None),
            &[(
                atomos_brake::ledger::RECOVERY,
                &["the recovery key removed"],
            )],
        ),
        (
            "a volume taken out",
            Box::new(|declared: &mut Declared| {
                declared.entries = atomos_brake::kept::Kept::default();
            }),
            &[(
                "volume:volume-00",
                &["a volume", "taken out of the version a machine runs"],
            )],
        ),
    ]
}

/// `name`'s key made on `created` and good until `expires`.
fn administered(
    name: &'static str,
    created: &'static str,
    expires: &'static str,
) -> impl Fn(&mut Declared) {
    move |declared: &mut Declared| {
        for each in &mut declared.administrators {
            if each.name == name {
                each.created = created.parse().expect("a day");
                each.expires = expires.parse().expect("a day");
            }
        }
    }
}

/// The objects of the changes the machine counts whose class's act, as
/// `act` says it, does not say them: `<change>: <object>`.
fn unnamed_by_the_machine(act: impl Fn(Class) -> &'static str) -> Vec<String> {
    let machine = Machine::new(None);
    let (trusted, _, _) = three(&machine);
    let (first, second, dora) = (
        PrivateKey::generate().expect("a key"),
        PrivateKey::generate().expect("a key"),
        PrivateKey::generate().expect("a key"),
    );
    let running = Declared {
        recovery: Some(first.public().expect("public")),
        entries: atomos_brake::kept::Kept::of([atomos_brake::kept::Entry {
            kind: atomos_brake::kept::Kind::Volume,
            name: "volume-00".to_owned(),
        }]),
        ..trusted
    };
    let changes = counted_changes(&second, &dora);
    let mut unnamed = Vec::new();
    for (change, changing, objects) in &changes {
        let mut declared = running.clone();
        changing(&mut declared);
        let acts = braked::acts(
            &running,
            &Publish {
                statement: [0; 32],
                signer: "nick",
                version: NEWER,
                follows: None,
                declared: &declared,
            },
            &[],
        );
        for (object, words) in *objects {
            let named = acts.iter().any(|made| {
                let said = act(made.class);
                made.objects.iter().any(|each| each == object)
                    && words.iter().all(|word| said.contains(word))
            });
            if !named {
                unnamed.push(format!("{change}: {object}"));
            }
        }
    }
    unnamed
}

/// Verifies: S-DOC-1. Technique: partition over the changes a version makes
/// that the machine counts. Oracle: specification (`Class::act`, which names
/// every act counted in its class today).
///
/// Every act the machine counts of a version -- the version itself, a limit
/// of the brake raised, an administrator added, rekeyed, given days, cut or
/// removed, the recovery key replaced or removed, an entry that keeps data
/// taken out -- is named by the act of the class it is counted in.
#[test]
fn each_act_the_machine_counts_is_named_by_its_class_s_act() {
    assert_eq!(unnamed_by_the_machine(Class::act), Vec::<String>::new());
}

/// Verifies: S-DOC-1. Technique: partition. Oracle: specification.
///
/// The breaker of the check above: the acts as they were said before the
/// machine's counts were read name none of another's key replaced, a key's
/// days cut, the recovery key replaced or removed, a volume taken out.
#[test]
fn an_act_the_machine_counts_and_its_class_does_not_name_is_found() {
    let before = |class| match class {
        Class::AdministratorGrants => {
            "an administrator added, a key admitted for one or its days extended, or the \
             recovery key replaced"
        }
        Class::AdministratorRemovals => {
            "an administrator removed, or another's key revoked or its days cut"
        }
        Class::Deletions => {
            "a dataset, a pool or a virtual machine's disk removed, or an entry that keeps a \
             workload's data"
        }
        other => other.act(),
    };
    let recovery = atomos_brake::ledger::RECOVERY;
    assert_eq!(
        unnamed_by_the_machine(before),
        [
            "anna's key replaced: anna".to_owned(),
            "ben's days cut: ben".to_owned(),
            format!("the recovery key replaced: {recovery}"),
            format!("the recovery key removed: {recovery}"),
            "a volume taken out: volume:volume-00".to_owned(),
        ]
    );
}

#[test]
fn a_wall_clock_set_forward_does_not_shorten_a_window() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    for n in 0..5 {
        let (files, _) = handed_over(
            &Update::of(&version(n), &machine.key),
            (&machine, &machine.key),
        );
        passed(newest(&machine, &files, later(u64::from(n))));
    }
    machine.sensed(BOOT, Some(5 * HOUR + MINUTE));
    let jumped = Clocks {
        wall: common::now().wall + i64::try_from(DAY).expect("small"),
        boottime: common::now().boottime + MINUTE,
        ..common::now()
    };
    let (files, _) = handed_over(
        &Update::of(&version(5), &machine.key),
        (&machine, &machine.key),
    );
    blocked(newest(&machine, &files, jumped));
}

#[test]
fn a_restart_does_not_reset_the_count() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    for n in 0..5 {
        let (files, _) = handed_over(
            &Update::of(&version(n), &machine.key),
            (&machine, &machine.key),
        );
        passed(newest(&machine, &files, later(u64::from(n))));
    }
    machine.sensed(NEXT_BOOT, Some(5 * HOUR + MINUTE));
    let restarted = Clocks {
        wall: common::now().wall + i64::try_from(MINUTE).expect("small"),
        boottime: 10_000,
        ..common::now()
    };
    let (files, _) = handed_over(
        &Update::of(&version(5), &machine.key),
        (&machine, &machine.key),
    );
    blocked(newest(&machine, &files, restarted));
}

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
            let (files, _) = handed_over(
                &Update::of(&version(n), &machine.key),
                (&machine, &machine.key),
            );
            passed(newest(&machine, &files, later(u64::from(n))));
        }
        machine.sensed(NEXT_BOOT, None);
        let (files, _) = handed_over(
            &Update::of(&version(5), &machine.key),
            (&machine, &machine.key),
        );
        let after = Clocks {
            boottime: 10_000,
            ..later(2 * DAY)
        };
        match newest(&machine, &files, after) {
            Newest::Newer { .. } => assert!(synchronised),
            Newest::Blocked { .. } => assert!(!synchronised),
            _ => panic!("not judged"),
        }
        // Unset, a boot that has run a day: what was counted before it
        // began is a day old at least -- never counted for ever.
        if !synchronised {
            let (files, _) = handed_over(
                &Update::of(&version(6), &machine.key),
                (&machine, &machine.key),
            );
            let a_day_on = Clocks {
                boottime: DAY + 10_000,
                ..later(DAY)
            };
            assert!(
                matches!(newest(&machine, &files, a_day_on), Newest::Newer { .. }),
                "a day of this boot ends the day's window"
            );
        }
    }
    // Neither the boot nor the TPM read: why is said.
    let machine = Machine::new(None);
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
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

#[test]
fn the_ledger_is_anchored_in_the_tpm_and_a_ledger_behind_its_anchor_begins_an_epoch() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(
        &Update::of(&version(9), &machine.key),
        (&machine, &machine.key),
    );
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    machine.begun(4);
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(5));
    // The counter not yet raised, or raised: either holds.
    machine.anchor(4);
    let (files, _) = handed_over(
        &Update::of(&version(1), &machine.key),
        (&machine, &machine.key),
    );
    assert_eq!(
        passed(newest(&machine, &files, later(MINUTE))).kept.epochs,
        []
    );
    machine.anchor(5);
    assert_eq!(ledger(&machine).anchor(), Some(5));
    let (files, _) = handed_over(
        &Update::of(&version(2), &machine.key),
        (&machine, &machine.key),
    );
    assert_eq!(
        passed(newest(&machine, &files, later(2 * MINUTE)))
            .kept
            .epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(6));
    // The counter ahead: the ledger lost its tail, or was put back.
    machine.anchor(9);
    let (files, _) = handed_over(
        &Update::of(&version(3), &machine.key),
        (&machine, &machine.key),
    );
    let held = blocked(newest(&machine, &files, later(3 * MINUTE)));
    assert_eq!(held.kept.epochs, [Cause::Anchor]);
    assert_eq!(ledger(&machine).anchor(), Some(10));
    // The anchor not read: said, and held to the history alone.
    let (files, _) = handed_over(
        &Update::of(&version(4), &machine.key),
        (&machine, &machine.key),
    );
    std::fs::remove_dir_all(machine.path(atomos_brake::clock::ANCHOR.trim_start_matches('/')))
        .expect("taken away");
    let held = blocked(newest(&machine, &files, later(4 * MINUTE)));
    assert!(held.kept.unanchored.is_some());
    // The TPM refused it: said with what the unit said.
    machine.write(
        &format!(
            "{}/{}",
            atomos_brake::clock::ANCHOR.trim_start_matches('/'),
            atomos_update::kept::ANCHOR_FAILED
        ),
        "TPM2_NV_Read: 0x921, the TPM is in lockout\n",
    );
    let held = blocked(newest(&machine, &files, later(5 * MINUTE)));
    assert_eq!(
        held.kept.unanchored.as_deref(),
        Some(
            "the velocity brake's ledger anchor in the TPM, as the brake's clock unit read it \
             into /run/atomos-brake/anchor: the TPM's ledger anchor was not read: TPM2_NV_Read: \
             0x921, the TPM is in lockout"
        )
    );
}

#[test]
fn the_anchor_is_begun_once_the_ledger_holds_something_and_a_ledger_taken_away_is_behind_it() {
    // An installed machine -- no update in its history to miss -- whose
    // TPM holds no anchor yet: the first pass asks for it to be begun.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.ledger_taken_away();
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
    assert_eq!(
        passed(newest(&machine, &files, common::now())).kept.epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    // Begun by the units, above every count the TPM had: no epoch, and
    // the next pass anchors to it.
    machine.begun(731);
    let (files, _) = handed_over(
        &Update::of(&version(1), &machine.key),
        (&machine, &machine.key),
    );
    assert_eq!(
        passed(newest(&machine, &files, later(MINUTE))).kept.epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(732));
    machine.anchor(732);
    // Taken away: no history says so on an installed machine, the TPM
    // does -- every act held for a day, said.
    machine.ledger_taken_away();
    let (files, _) = handed_over(
        &Update::of(&version(2), &machine.key),
        (&machine, &machine.key),
    );
    let held = blocked(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(held.kept.epochs, [Cause::Anchor]);
    assert!(matches!(held.judgements[0].unsound, Some(Cause::Anchor)));
    // Emptied, the same.
    machine.ledger_emptied();
    let held = blocked(newest(&machine, &files, later(3 * MINUTE)));
    assert_eq!(held.kept.epochs, [Cause::Anchor]);
    // The TPM cleared, its counter gone, under a ledger anchored: behind
    // too.
    machine.unanchored();
    let (files, _) = handed_over(
        &Update::of(&version(3), &machine.key),
        (&machine, &machine.key),
    );
    let held = blocked(newest(&machine, &files, later(4 * MINUTE)));
    assert_eq!(held.kept.epochs, [Cause::Anchor]);
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
}

#[test]
fn a_ledger_put_back_to_a_copy_from_before_its_counter_was_begun_is_behind_it() {
    // The security review, finding 3: a ledger anchored at the begin was
    // taken for the first pass after it whatever the counter had counted
    // since -- so a copy made before the begin, put back, passed.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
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
    let (files, _) = handed_over(
        &Update::of(&version(1), &machine.key),
        (&machine, &machine.key),
    );
    assert_eq!(
        passed(newest(&machine, &files, later(2 * MINUTE)))
            .kept
            .epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(41));
    machine.anchor(41);
    let (files, _) = handed_over(
        &Update::of(&version(2), &machine.key),
        (&machine, &machine.key),
    );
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
    let (files, _) = handed_over(
        &Update::of(&version(3), &machine.key),
        (&machine, &machine.key),
    );
    let held = blocked(newest(&machine, &files, later(4 * MINUTE)));
    assert_eq!(held.kept.epochs, [Cause::Anchor]);
}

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
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    machine.begun(731);
    machine.sensed(NEXT_BOOT, Some(6 * HOUR));
    let (files, _) = handed_over(
        &Update::of(&version(1), &machine.key),
        (&machine, &machine.key),
    );
    assert_eq!(
        passed(newest(&machine, &files, later(HOUR))).kept.epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(732));
    // Raised: the record still holds the begin, the counter its raise.
    machine.anchor(732);
    let (files, _) = handed_over(
        &Update::of(&version(2), &machine.key),
        (&machine, &machine.key),
    );
    assert_eq!(
        passed(newest(&machine, &files, later(HOUR + MINUTE)))
            .kept
            .epochs,
        []
    );
    assert_eq!(ledger(&machine).anchor(), Some(733));
}

#[test]
fn a_begin_stopped_before_its_record_was_written_is_begun_at_the_count_it_holds() {
    // Cut off between the first count and the record's write: the record
    // is defined unwritten, and no raise comes before it is written -- so
    // the counter holds the count it was begun at.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
    passed(newest(&machine, &files, common::now()));
    let copy = machine.ledger_copied();
    machine.anchor(40);
    machine.recorded(None);
    machine.sensed(NEXT_BOOT, Some(6 * HOUR));
    let (files, _) = handed_over(
        &Update::of(&version(1), &machine.key),
        (&machine, &machine.key),
    );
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
    let (files, _) = handed_over(
        &Update::of(&version(2), &machine.key),
        (&machine, &machine.key),
    );
    let held = blocked(newest(&machine, &files, later(HOUR + MINUTE)));
    assert_eq!(held.kept.epochs, [Cause::Anchor]);
}

#[test]
fn an_anchor_left_unread_or_refused_leaves_it_unknown_and_said() {
    // Held to the history alone, as an anchor that did not read is, and
    // never taken for a begin.
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.unanchored();
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
    passed(newest(&machine, &files, common::now()));
    machine.begun(40);
    let directory = atomos_brake::clock::ANCHOR.trim_start_matches('/');
    // What is no reading: said, never a begin.
    machine.write(
        &format!("{directory}/{}", atomos_update::kept::ANCHOR_READING),
        "begun\n",
    );
    let (files, _) = handed_over(
        &Update::of(&version(1), &machine.key),
        (&machine, &machine.key),
    );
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

#[test]
fn the_tpm_s_clock_gone_back_begins_an_epoch_and_a_shutdown_s_loss_does_not() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
    passed(newest(&machine, &files, common::now()));
    // Back ten minutes after a shutdown the TPM was not told of: lost
    // counting, no reset.
    machine.sensed_safe(NEXT_BOOT, Some(5 * HOUR - 10 * MINUTE), false);
    let (files, _) = handed_over(
        &Update::of(&version(1), &machine.key),
        (&machine, &machine.key),
    );
    let braked = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(braked.kept.epochs, []);
    // Back four hours: reset.
    machine.sensed(NEXT_BOOT, Some(HOUR));
    let (files, _) = handed_over(
        &Update::of(&version(2), &machine.key),
        (&machine, &machine.key),
    );
    let held = blocked(newest(&machine, &files, later(2 * MINUTE)));
    assert_eq!(held.kept.epochs, [Cause::Clock]);
}

#[test]
fn a_ledger_that_does_not_read_is_put_aside_and_holds_every_act_a_day() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.ledger_spoilt();
    let (mut files, statement) =
        handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
    let held = blocked(newest(&machine, &files, common::now()));
    assert!(held.kept.unread.is_some());
    assert!(held.judgements[0].unsound.is_some());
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
    let acts = named(&machine, &Update::of(NEWER, &machine.key).manifest, "nick");
    let (name, bytes) = approval((statement, "nick", acts), &[&machine.key]);
    files.insert(name, bytes);
    let braked = passed(newest(&machine, &files, later(MINUTE)));
    assert_eq!(braked.kept.unread, None);
}

#[test]
fn what_the_image_carries_that_does_not_read_judges_nothing() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    machine.write(
        atomos_brake::limits::IN_IMAGE.trim_start_matches('/'),
        "administrator_grants 5\n",
    );
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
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
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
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
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
    let error = written::newest(&machine.updater(), &Handing::of(files), common::pass())
        .expect_err("unjudged");
    assert!(
        atomos_error::said(&error).contains(&recovery.display().to_string()),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn what_the_brake_counts_is_shown_alerts_first_and_exposed() {
    let machine = Machine::new(None);
    machine.sensed(BOOT, Some(5 * HOUR));
    for n in 0..5 {
        let (files, _) = handed_over(
            &Update::of(&version(n), &machine.key),
            (&machine, &machine.key),
        );
        let _ = newest(&machine, &files, later(u64::from(n)));
    }
    let (files, statement) = handed_over(
        &Update::of(&version(5), &machine.key),
        (&machine, &machine.key),
    );
    let _ = newest(&machine, &files, later(MINUTE));
    let at = later(2 * MINUTE);
    let now = machine.updater().reading(at).now;
    let shown = braked::overview(&ledger(&machine), &Limits::default(), &now);
    let alert = format!(
        "ALERT: 1 publication by nick blocked until approved -- `atomos approve {}`",
        atomos_hexadecimal::encode(statement)
    );
    let counts = "publications: at most 5 an hour and 20 a day by one administrator, 10 and 40 \
                  by all\n  all: 5 in the last hour, 5 in the last day\n  nick: 5 in the last \
                  hour";
    for said in [
        alert.as_str(),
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
    let blocked = exposed
        .iter()
        .find(|family| family.name().as_str() == "de.ts13.atomos.Brake.Blocked")
        .expect("the blocked family");
    let atomos_metrics::Points::Gauge(values) = blocked.points() else {
        panic!("a gauge: {blocked:?}");
    };
    assert_eq!(
        values
            .iter()
            .find(|(subject, _)| subject
                .labels
                .iter()
                .any(|(field, value)| field.as_str() == "class" && value == "publications"))
            .map(|(_, value)| *value),
        Some(atomos_metrics::Number::from(1_u32)),
        "{blocked:?}"
    );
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
/// many entries go, and blocked past the class's limit until approved.
/// Technique: boundary value analysis at one actor's hour's limit of
/// deletions, ten. Oracle: decision 0097's limits (`deletions 10 20 20
/// 40`) -- the count at the limit passes, one more is blocked, and the
/// entries kept or added count nothing.
#[test]
fn entries_taken_out_are_deletions_counted_to_their_limit_and_blocked_past_it() {
    for (removed, passes) in [(10, true), (11, false)] {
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
                follows: None,
                declared: &newer.manifest.declared,
            },
            &[],
        );
        let deletions = acts
            .iter()
            .find(|act| act.class == Class::Deletions)
            .expect("deletions");
        assert_eq!(deletions.weight, u64::try_from(removed).expect("small"));
        assert_eq!(deletions.consent, Consent::Counted);
        assert_eq!(deletions.objects[0], "volume:volume-00");
        let (files, _) = handed_over(&newer, (&machine, &machine.key));
        if passes {
            passed(newest(&machine, &files, common::now()));
            assert!(outcomes(&machine).contains(&(Class::Deletions, 10, Outcome::Executed)));
        } else {
            let held = blocked(newest(&machine, &files, common::now()));
            let judged = held
                .judgements
                .iter()
                .find(|judgement| judgement.act.class == Class::Deletions)
                .expect("judged");
            assert_eq!(judged.stage, Stage::Blocked);
        }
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
            follows: None,
            declared: &running,
        },
        &[],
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
        clocks: common::clocks(true),
        boottime: atomos_update::braked::boottime,
        peak: common::held,
        wait_for_the_clock: common::never_waited,
        tpm: device,
        trigger: None,
        floor_read: atomos_update::program::read_the_tpm,
        manager: atomos_journal::notify::Systemd::default(),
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
    let (files, _) = handed_over(
        &Update::of(&version(9), &machine.key),
        (&machine, &machine.key),
    );
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(BEGUN));
    assert_eq!(common::ran(&context, &["brake", "anchor"]), 0);
    let Reading::Begun(first) = left() else {
        panic!("not begun: {:?}", left());
    };
    // The next pass anchors one count above it, and the unit raises the
    // counter to it.
    let (files, _) = handed_over(&Update::of(NEWER, &machine.key), (&machine, &machine.key));
    passed(newest(&machine, &files, common::now()));
    assert_eq!(ledger(&machine).anchor(), Some(first + 1));
    assert_eq!(common::ran(&context, &["brake", "anchor"]), 0);
    assert_eq!(left(), Reading::Counted(first + 1));
}
