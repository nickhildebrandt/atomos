// SPDX-License-Identifier: Apache-2.0

//! What a record the register does not keep asks of it (the project
//! ledger, decision 0349 as 0379 amends it): who its signers are and what
//! they hold, the register as it stood at a head the record names, and
//! which acts a day cannot have missed.

mod common;

use atomos_brake::limits::Limits;
use atomos_ledger::hash::{self, Frontier};
use atomos_ledger::key::Composite;
use atomos_register::act::{Kind, Person};
use atomos_register::checkpoint::origin;
use atomos_register::identity::Subject;
use atomos_register::kept::{Kept, Replay};
use atomos_register::standing::{Refusal, Signatory};
use atomos_vault::administrator::rights::{Grants, Right};
use atomos_vault::administrator::{Day, PrivateKey};

use common::{ANNA, BEN, Office, PROJECT, bare, grant, key, on_project, public, signed, signer};

/// The person `key` is, the register asked: none for the recovery key.
fn person(register: &atomos_register::standing::Register, key: &PrivateKey) -> Option<Person> {
    match register.signatory(&public(key)).expect("a known key") {
        Signatory::Administrator(administrator) => Some(administrator.person),
        Signatory::Recovery => None,
    }
}

#[test]
fn each_signer_is_named_as_the_register_knows_its_key_and_strangers_are_refused() {
    // Technique: equivalence classes of a signer's key (an administrator's,
    // a second key of one, the recovery key, a key removed, suspended,
    // never granted); oracle: decision 0379 item 3 -- a suspended key signs
    // nothing, a key the register does not name is refused.
    let mut office = Office::staffed();
    for (key, expected) in [
        (&office.ben, Some(BEN)),
        (&office.recovery, None),
        (&office.anna_second, Some(ANNA)),
    ] {
        assert_eq!(person(&office.register, key), expected);
    }
    let stranger = key();
    assert!(matches!(
        office.register.signatory(&public(&stranger)),
        Err(Refusal::Stranger { fingerprint }) if fingerprint == public(&stranger).fingerprint()
    ));
    // Dora's key suspended by Anna, Carla's removed by Anna and Ben.
    let (anna, ben) = (office.anna.clone(), office.ben.clone());
    let dora = office.register.key_id(&public(&office.dora));
    office.apply(bare(Kind::Suspend, Subject::Administrator, dora), &[&anna]);
    let carla = office.register.key_id(&public(&office.carla));
    office.apply(
        bare(Kind::Removal, Subject::Administrator, carla),
        &[&anna, &ben],
    );
    assert!(matches!(
        office.register.signatory(&public(&office.dora)),
        Err(Refusal::Suspended { .. })
    ));
    assert!(matches!(
        office.register.signatory(&public(&office.carla)),
        Err(Refusal::Stranger { .. })
    ));
}

#[test]
fn an_administrator_holds_a_right_on_the_whole_project_and_a_key_suspended_or_removed_nothing() {
    // Technique: decision table over who signed and what they hold;
    // oracle: decision 0379 item 3 -- a right held on the whole project,
    // or `full`; a suspended or removed key holds nothing.
    let mut office = Office::staffed();
    let register = &office.register;
    let held = |key: &PrivateKey, right: Right| {
        register
            .administrator(&public(key))
            .is_some_and(|administrator| administrator.holds(right))
    };
    assert!(held(&office.anna, Right::Full) && held(&office.ben, Right::Full));
    assert!(!held(&office.dora, Right::Full) && held(&office.dora, Right::Enrol));
    assert!(
        !held(&office.carla, Right::Lock),
        "Carla holds `lock` at one site, not on the project"
    );
    // Dora suspended, Ben's key removed: neither signs anything.
    let (anna, ben) = (office.anna.clone(), office.ben.clone());
    let dora = office.register.key_id(&public(&office.dora));
    office.apply(bare(Kind::Suspend, Subject::Administrator, dora), &[&anna]);
    let ben_key = office.register.key_id(&public(&office.ben));
    office.apply(
        bare(Kind::Removal, Subject::Administrator, ben_key),
        &[&anna, &ben],
    );
    assert!(matches!(
        office.register.signatory(&public(&office.dora)),
        Err(Refusal::Suspended { .. })
    ));
    assert!(matches!(
        office.register.signatory(&public(&office.ben)),
        Err(Refusal::Stranger { .. })
    ));
}

/// Milliseconds since the epoch at noon of `day`.
fn noon(day: &str) -> u64 {
    let day: Day = day.parse().expect("a day");
    u64::try_from(day.number()).expect("after the epoch") * 86_400_000 + 43_200_000
}

#[test]
fn a_replay_stands_where_the_register_stood_at_each_size_and_the_roots_are_its_heads() {
    // Technique: model-based -- the register replayed to every size, forward
    // and back, against the register as its writer stood after each act;
    // oracle: decision 0379 item 4 (an act counts once it is logged) and
    // RFC 9162 (the root of each size the tree of its first entries).
    let directory = tempfile::tempdir().expect("a directory");
    let mut kept = Kept::open(directory.path(), signer(3), PROJECT).expect("opened");
    let (anna, recovery, ben) = (key(), key(), key());
    let mut stood = vec![kept.register().clone()];
    let offer = |kept: &mut Kept<Composite>, act, keys: &[&_], day: &str| {
        kept.offer(signed(act, keys), noon(day), &Limits::default())
            .expect("logged");
    };
    let act = grant(kept.register(), &anna, ANNA, Grants::full());
    offer(&mut kept, act, &[&anna], "2026-12-20");
    stood.push(kept.register().clone());
    let act = common::recovery(kept.register(), &recovery);
    offer(&mut kept, act, &[&anna], "2026-12-21");
    stood.push(kept.register().clone());
    let act = grant(kept.register(), &ben, BEN, on_project(Right::Enrol));
    offer(&mut kept, act, &[&recovery], "2026-12-23");
    stood.push(kept.register().clone());
    let read = kept.read().clone();
    let mut tree = Frontier::new();
    assert_eq!(read.root(0), Some(tree.root()));
    for (size, entry) in read.entries.iter().enumerate() {
        tree.push(hash::leaf(entry.text().as_bytes()));
        assert_eq!(read.root(size as u64 + 1), Some(tree.root()));
    }
    assert_eq!(read.root(3), Some(read.checkpoint.root));
    assert_eq!(read.root(4), None);
    assert_eq!(read.root(u64::MAX), None);
    let mut replay = Replay::new(&read);
    for size in [0, 2, 3, 1, 1, 9] {
        let register = replay.at(&read, size).clone();
        let at = usize::try_from(size.min(3)).expect("small");
        assert_eq!(register, stood[at], "{size}");
        assert_eq!(replay.size(), size.min(3));
    }
    // A record dated a day sees every act logged on the days before.
    let day = |written: &str| written.parse::<Day>().expect("a day");
    assert_eq!(read.before(day("2026-12-20")), 0);
    assert_eq!(read.before(day("2026-12-21")), 1);
    assert_eq!(read.before(day("2026-12-23")), 2);
    assert_eq!(read.before(day("2026-12-24")), 3);
    // A project that keeps no register reads the empty one's.
    let empty = atomos_register::kept::Read::empty(PROJECT);
    assert_eq!(empty.register.project(), PROJECT);
    assert_eq!(empty.checkpoint.origin, origin(PROJECT));
    assert_eq!(
        (empty.checkpoint.size, empty.root(0)),
        (0, Some(hash::EMPTY))
    );
    assert_eq!(empty.before(day("2026-12-24")), 0);
    assert_eq!(Replay::new(&empty).at(&empty, 5), &empty.register);
    // Reopened, the register reads the same roots back.
    drop(kept);
    let reopened = Kept::open(directory.path(), signer(3), PROJECT).expect("reopened");
    for size in 0..=3 {
        assert_eq!(reopened.read().root(size), read.root(size));
    }
}

#[test]
fn an_act_logged_later_with_an_earlier_day_never_reaches_back_past_one_logged_before_it() {
    // Technique: error guessing -- a writer's clock that ran slow logs an
    // act after another with an earlier day; oracle: decision 0349 as
    // amended on 2026-12-27 -- an act logged later never reaches back, so
    // the acts a day cannot have missed end at the first one logged on it
    // or after.
    let directory = tempfile::tempdir().expect("a directory");
    let mut kept = Kept::open(directory.path(), signer(3), PROJECT).expect("opened");
    let (anna, recovery, ben) = (key(), key(), key());
    let offer = |kept: &mut Kept<Composite>, act, keys: &[&_], day: &str| {
        kept.offer(signed(act, keys), noon(day), &Limits::default())
            .expect("logged");
    };
    let act = grant(kept.register(), &anna, ANNA, Grants::full());
    offer(&mut kept, act, &[&anna], "2026-12-21");
    let act = common::recovery(kept.register(), &recovery);
    offer(&mut kept, act, &[&anna], "2026-12-23");
    // Logged third, its clock a day behind the second's.
    let act = grant(kept.register(), &ben, BEN, on_project(Right::Enrol));
    offer(&mut kept, act, &[&recovery], "2026-12-22");
    let read = kept.read();
    let day = |written: &str| written.parse::<Day>().expect("a day");
    assert_eq!(read.before(day("2026-12-21")), 0);
    assert_eq!(read.before(day("2026-12-22")), 1);
    assert_eq!(read.before(day("2026-12-23")), 1);
    assert_eq!(read.before(day("2026-12-24")), 3);
}
