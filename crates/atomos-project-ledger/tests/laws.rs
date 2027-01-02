// SPDX-License-Identifier: Apache-2.0

//! The ledger's laws over generated entries (decision 0349 as amended on
//! 2026-12-27): whether a signer may sign is the admission register's at
//! the head an entry names and at the acts its day cannot have missed --
//! held against a model of decision 0379's rule -- an entry naming a head
//! beyond the register held here is judged by its signer's standing there
//! (D-20261231-0250), and appending never changes an earlier entry's
//! verdict.

mod common;

use atomos_project_ledger::entry::{Body, Entry, Seen};
use atomos_project_ledger::kind::Kind;
use atomos_project_ledger::verify::{Error, Judged, State, Waiting, verify};
use atomos_register::act::{Kind as Acting, Person};
use atomos_register::standing::Refusal;
use atomos_statement::Field;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::administrator::rights::{Grants, Right};
use proptest::prelude::{Strategy, prop, prop_assert, prop_assert_eq, proptest};

use common::{Office, Standings, TODAY, day, entry_on, fields, holding, key, signed, version};

/// The days the register's acts are logged on, by its size after each:
/// five acts on the 20th, two on the 22nd, one on the 23rd, one on the
/// 25th.
const LOGGED: [&str; 9] = [
    "2026-12-20",
    "2026-12-20",
    "2026-12-20",
    "2026-12-20",
    "2026-12-20",
    "2026-12-22",
    "2026-12-22",
    "2026-12-23",
    "2026-12-25",
];

/// The days an entry is signed on: the day before the first act to the
/// second day after the last.
const DAYS: [&str; 9] = [
    "2026-12-19",
    "2026-12-20",
    "2026-12-21",
    "2026-12-22",
    "2026-12-23",
    "2026-12-24",
    "2026-12-25",
    "2026-12-26",
    "2026-12-27",
];

/// Who signs: Anna, Ben, Carla, Dora, or a key the register never names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    Anna,
    Ben,
    Carla,
    Dora,
    Stranger,
}

/// The register of the laws: staffed on the 20th; Dora's key removed and
/// Ben's lowered to `enrol` on the 22nd; Ben suspended on the 23rd and
/// released on the 25th.
fn office() -> (Office, PrivateKey) {
    let mut office = Office::staffed(LOGGED[0]);
    let (anna, ben, dora, recovery) = (
        office.anna.clone(),
        office.ben.clone(),
        office.dora.clone(),
        office.recovery.clone(),
    );
    office.bare(Acting::Removal, &dora, &[&anna, &ben], LOGGED[5]);
    office.scope(&ben, holding(Right::Enrol), &[&anna, &recovery], LOGGED[6]);
    office.bare(Acting::Suspend, &ben, &[&anna], LOGGED[7]);
    office.bare(Acting::Release, &ben, &[&anna, &recovery], LOGGED[8]);
    (office, key())
}

/// The key of `who`.
fn key_of<'a>(office: &'a Office, stranger: &'a PrivateKey, who: Who) -> &'a PrivateKey {
    match who {
        Who::Anna => &office.anna,
        Who::Ben => &office.ben,
        Who::Carla => &office.carla,
        Who::Dora => &office.dora,
        Who::Stranger => stranger,
    }
}

/// The model of decision 0379's rule over the laws' register: whether
/// `who` is an administrator the register at `size` acts lists, neither
/// suspended nor removed -- and whether they hold `full` there.
fn model(who: Who, size: u64) -> (bool, bool) {
    match who {
        Who::Anna => (size >= 1, size >= 1),
        // Granted at the third act, lowered at the seventh, suspended at
        // the eighth and released at the ninth.
        Who::Ben => (size >= 3 && size != 8, (3..7).contains(&size)),
        Who::Carla => (size >= 4, false),
        // Granted at the fifth act, removed at the sixth.
        Who::Dora => (size == 5, size == 5),
        Who::Stranger => (false, false),
    }
}

/// How many of the register's first acts were logged, each, two days or
/// more before `on`: those an entry dated `on` cannot have missed, its
/// clocks' day between.
fn before(on: &str) -> u64 {
    LOGGED
        .iter()
        .take_while(|logged| day(logged).days_later(1) < day(on))
        .count() as u64
}

/// Who signs, the register's size an entry names, its day, and whether it
/// is a version -- `full`'s -- or an incident's record -- any
/// administrator's.
fn signing() -> impl Strategy<Value = (Who, u64, usize, bool)> {
    (
        prop::sample::select(vec![
            Who::Anna,
            Who::Ben,
            Who::Carla,
            Who::Dora,
            Who::Stranger,
        ]),
        0..=9_u64,
        0..DAYS.len(),
        prop::bool::ANY,
    )
}

/// A signer's standing at the head held here, as the laws of a head beyond
/// draw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Anna: known and allowed.
    Allowed,
    /// Dora: removed.
    Removed,
    /// Eva's first key: renewed away.
    Renewed,
    /// Fay: `full` until the 25th.
    Expiring,
    /// Carla: `enrol` alone, asked for a version; granted `full` on the way
    /// where the drawn acts grant it.
    Unentitled,
    /// The recovery key: the actor of nothing.
    Recovery,
    /// Ben: suspended; released on the way where the drawn acts release him.
    Suspended,
    /// Gus: suspended, and `full` until the 25th.
    SuspendedExpiring,
    /// A key the register never names.
    Stranger,
}

/// What an entry's verdict is, as the model of D-20261231-0250 says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Holds,
    Dated,
    Retired,
    Expired,
    Lag,
    Unentitled,
    Suspended,
    Unknown,
    /// At the head it names: refused there for the right its kind asks.
    Actor,
    /// At the head it names: refused there as suspended.
    SuspendedThere,
    /// At the head it names: refused there as no key of the register.
    Stranger,
}

/// The verdict `found` is, as the model names it.
fn verdict_of(found: &Result<Judged, atomos_project_ledger::verify::Refused>) -> Verdict {
    match found {
        Ok(Judged::Held(_)) => Verdict::Holds,
        Ok(Judged::Aside(aside)) => match aside.waiting {
            Waiting::Lag { .. } => Verdict::Lag,
            Waiting::Unentitled { .. } => Verdict::Unentitled,
            Waiting::Suspended { .. } => Verdict::Suspended,
            Waiting::Unknown { .. } => Verdict::Unknown,
            Waiting::On { .. } => panic!("nothing set aside before it: {aside:?}"),
        },
        Err(refused) => match &refused.why {
            Error::Dated { .. } => Verdict::Dated,
            Error::Retired { .. } => Verdict::Retired,
            Error::Expired { .. } => Verdict::Expired,
            Error::Actor { .. } => Verdict::Actor,
            Error::Register {
                why: Refusal::Suspended { .. },
                ..
            } => Verdict::SuspendedThere,
            Error::Register {
                why: Refusal::Stranger { .. },
                ..
            } => Verdict::Stranger,
            _ => panic!("{}", atomos_error::said(refused)),
        },
    }
}

/// The model's verdict on a version by a signer of `standing`, dated
/// `ahead` days after today here, naming a head beyond the register held
/// here -- judged here, and by a reader that holds that head, reached by
/// acts that grant Carla `full` where `granted` and release Ben where
/// `released`.
fn beyond_model(
    standing: Standing,
    ahead: i64,
    granted: bool,
    released: bool,
) -> (Verdict, Verdict) {
    // Fay's and Gus's keys expire on the 25th, today here being the 24th.
    let expired = ahead >= 1;
    if ahead > 1 {
        return (Verdict::Dated, Verdict::Dated);
    }
    match standing {
        Standing::Removed | Standing::Renewed => (Verdict::Retired, Verdict::Retired),
        Standing::Expiring | Standing::SuspendedExpiring if expired => {
            (Verdict::Expired, Verdict::Expired)
        }
        Standing::Allowed | Standing::Expiring => (Verdict::Lag, Verdict::Holds),
        Standing::Unentitled if granted => (Verdict::Unentitled, Verdict::Holds),
        Standing::Unentitled | Standing::Recovery => (Verdict::Unentitled, Verdict::Actor),
        Standing::Suspended if released => (Verdict::Suspended, Verdict::Holds),
        Standing::Suspended | Standing::SuspendedExpiring => {
            (Verdict::Suspended, Verdict::SuspendedThere)
        }
        Standing::Stranger => (Verdict::Unknown, Verdict::Stranger),
    }
}

/// Every standing the laws of a head beyond judge.
const STANDINGS: [Standing; 9] = [
    Standing::Allowed,
    Standing::Removed,
    Standing::Renewed,
    Standing::Expiring,
    Standing::Unentitled,
    Standing::Recovery,
    Standing::Suspended,
    Standing::SuspendedExpiring,
    Standing::Stranger,
];

/// How many days after today here the entries are dated, and the acts that
/// move the register on: Carla granted `full`, Ben released, and how many
/// unrelated grants.
fn beyond_cases() -> impl Strategy<Value = (Vec<i64>, bool, bool, usize)> {
    (
        prop::collection::vec(-1..=3_i64, 1..=3),
        prop::bool::ANY,
        prop::bool::ANY,
        0..=2_usize,
    )
}

/// What an entry judged after one set aside is, as the laws of its own
/// faults draw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Later {
    /// Anna's, naming a size the register here holds with another root: a
    /// fork of it.
    Fork,
    /// Carla's version at the head held here, where she holds no `full`.
    Unentitled,
    /// Dora's, removed here, naming a head beyond.
    Removed,
    /// Anna's, at the head held here.
    Honest,
}

proptest! {
    // 48 cases, fewer than the tier's: each writes a register of nine acts
    // with Ed25519 keys made for it, and signs and judges entries on it.
    #![proptest_config(atomos_testkit::properties::with_cases(48))]

    #[test]
    fn a_signer_holds_exactly_where_the_register_says_at_the_head_and_on_the_day(
        cases in prop::collection::vec(signing(), 1..24),
    ) {
        // Technique: property-based against a model; oracle: decision 0379
        // items 3 and 4 as modelled by `model` -- an entry holds where its
        // signer is listed, and holds `full` for a version, at the head it
        // names and at every act its day cannot have missed.
        let (office, stranger) = office();
        for (who, size, on, is_version) in cases {
            let mut state = State::new(office.read());
            let body = if is_version {
                version(None, "a version")
            } else {
                fields(Kind::IncidentRecord)
            };
            let mut entry = entry_on(&state, DAYS[on], body);
            entry.register = office.head_at(size);
            let verdict = state.accept(&signed(&entry, &[key_of(&office, &stranger, who)]));
            let beyond = size.max(before(DAYS[on]));
            let holds = [size, beyond].into_iter().all(|size| {
                let (listed, full) = model(who, size);
                listed && (full || !is_version)
            });
            prop_assert_eq!(
                verdict.is_ok(),
                holds,
                "{:?} at {} on {}: {:?}",
                who,
                size,
                DAYS[on],
                verdict.map(|accepted| accepted.position).map_err(|refused| atomos_error::said(&refused))
            );
        }
    }

    #[test]
    fn appending_never_changes_an_earlier_entry_s_verdict(
        steps in prop::collection::vec(signing(), 0..16),
    ) {
        // Technique: property-based; oracle: decision 0349 -- an entry is
        // judged by the entries before it and the register alone, so every
        // prefix of a ledger verifies, and each entry offered is judged
        // alike on the ledger before it, made again from its bytes.
        let (office, stranger) = office();
        let mut state = State::new(office.read());
        let mut ledger: Vec<Vec<u8>> = Vec::new();
        let mut offered: Vec<(usize, Vec<u8>, bool)> = Vec::new();
        let mut last = 0;
        for (count, (who, size, on, _)) in steps.into_iter().enumerate() {
            // Days never go back: each step's day is the furthest so far.
            last = last.max(on);
            let event = Field::new("event", &format!("event {count}")).expect("a field");
            let body = Body::Fields { kind: Kind::IncidentRecord, fields: vec![event] };
            let mut entry = entry_on(&state, DAYS[last], body);
            entry.register = office.head_at(size);
            let bytes = signed(&entry, &[key_of(&office, &stranger, who)]);
            let held = state.accept(&bytes).is_ok();
            offered.push((ledger.len(), bytes.clone(), held));
            if held {
                ledger.push(bytes);
            }
        }
        let whole = verify(ledger.iter().map(Vec::as_slice), office.read());
        prop_assert!(whole.is_ok());
        prop_assert_eq!(whole.map(|whole| whole.root()).ok(), Some(state.root()));
        for (at, bytes, held) in offered {
            let mut before = verify(ledger[..at].iter().map(Vec::as_slice), office.read())
                .expect("a prefix of the ledger holds");
            prop_assert_eq!(before.accept(&bytes).is_ok(), held, "entry offered at {}", at);
        }
    }

    #[test]
    fn a_signer_naming_a_head_beyond_is_judged_by_its_standing_at_the_head_held(
        (aheads, granted, released, unrelated) in beyond_cases(),
    ) {
        // Technique: property-based against a model; oracle:
        // D-20261231-0250 as the coordinator narrowed it and answered after
        // 03:26 -- one day bounds every signer; a removal and an expiry are
        // final, refused at once and with the same reason at the head
        // named; a signer known and allowed waits for a lag, one without
        // the right or suspended waits in its own words, a key the register
        // does not hold is unknown here; and once the register here holds
        // the head named, the verdict is that of a reader that held it from
        // the start -- held where the right was granted or the key released
        // on the way (a register that lags voids nothing).
        let mut standings = Standings::new();
        let (anna, carla, ben, recovery) = (
            standings.office.anna.clone(),
            standings.office.carla.clone(),
            standings.office.ben.clone(),
            standings.office.recovery.clone(),
        );
        if granted {
            standings.office.scope(&carla, Grants::full(), &[&anna, &recovery], "2026-12-23");
        }
        if released {
            standings.office.bare(Acting::Release, &ben, &[&anna, &recovery], "2026-12-23");
        }
        for count in 0..unrelated.max(usize::from(!granted && !released)) {
            standings.office.grant(
                &key(),
                Person([10 + u8::try_from(count).expect("a few"); 16]),
                holding(Right::Enrol),
                &[&recovery],
                "2026-12-23",
            );
        }
        let stranger = key();
        let Standings { office, held, eva, fay, gus } = &standings;
        for (standing, ahead) in STANDINGS.into_iter().flat_map(|standing| {
            aheads.iter().map(move |ahead| (standing, *ahead))
        }) {
            let signer = match standing {
                Standing::Allowed => &office.anna,
                Standing::Removed => &office.dora,
                Standing::Renewed => eva,
                Standing::Expiring => fay,
                Standing::Unentitled => &office.carla,
                Standing::Recovery => &office.recovery,
                Standing::Suspended => &office.ben,
                Standing::SuspendedExpiring => gus,
                Standing::Stranger => &stranger,
            };
            let entry = Entry {
                day: day(TODAY).days_later(ahead),
                after: Seen::empty(),
                register: office.head(),
                body: version(None, "a version"),
            };
            let bytes = signed(&entry, &[signer]);
            let (lagging, caught_up) = (
                State::on(held.clone(), day(TODAY)).judge(&bytes),
                State::on(office.read(), day(TODAY)).judge(&bytes),
            );
            let expected = beyond_model(standing, ahead, granted, released);
            prop_assert_eq!(
                (verdict_of(&lagging), verdict_of(&caught_up)),
                expected,
                "{:?}, {} days ahead",
                standing,
                ahead
            );
            // A refusal here that is final is the same refusal at the head
            // named.
            if let (Err(here), Err(there)) = (&lagging, &caught_up)
                && matches!(here.why, Error::Retired { .. } | Error::Expired { .. })
            {
                prop_assert_eq!(
                    std::mem::discriminant(&here.why),
                    std::mem::discriminant(&there.why)
                );
            }
        }
    }

    #[test]
    fn an_entry_s_own_faults_come_before_any_wait_behind_one_set_aside(
        later in prop::sample::select(vec![Later::Fork, Later::Unentitled, Later::Removed, Later::Honest]),
        before_it in prop::bool::ANY,
        size in 1..=4_u64,
        root in prop::num::u8::ANY,
    ) {
        // Technique: property-based against a model, the fork at a held
        // head among the draws; oracle: finding foldtrainp-0r-9 and
        // `refused_once_held`'s own rule -- an entry waits for one set aside
        // only for what it would be refused for once that one holds, so a
        // fork of the register held at a held head, a signer without the
        // right there, and a signer removed here naming a head beyond are
        // refused whatever the set-aside entry becomes; an honest entry
        // dated before the one set aside waits, one dated on its day holds.
        let mut office = Office::staffed("2026-12-20");
        let (anna, ben, dora) = (office.anna.clone(), office.ben.clone(), office.dora.clone());
        office.bare(Acting::Removal, &dora, &[&anna, &ben], "2026-12-20");
        let held = office.read();
        let newcomer = key();
        office.grant(&newcomer, Person([9; 16]), Grants::full(), &[&anna, &ben], "2026-12-21");
        let mut state = State::on(held.clone(), day(TODAY));
        let proposed = Entry {
            day: day("2026-12-25"),
            after: Seen::empty(),
            register: office.head(),
            body: version(None, "the newcomer's"),
        };
        let aside = state.judge(&signed(&proposed, &[&newcomer])).expect("judged");
        prop_assert!(matches!(aside, Judged::Aside(_)));
        let on = if before_it { TODAY } else { "2026-12-25" };
        let mut entry = entry_on(&state, on, fields(Kind::IncidentOpen));
        let signer = match later {
            Later::Fork => {
                let size = size.min(held.checkpoint.size);
                let mut forked = [root; 32];
                if held.root(size) == Some(forked) {
                    forked[0] ^= 1;
                }
                entry.register = Seen { size, root: forked };
                &anna
            }
            Later::Unentitled => {
                entry.body = version(None, "Carla's");
                &office.carla
            }
            Later::Removed => {
                entry.register = office.head();
                &dora
            }
            Later::Honest => &anna,
        };
        let verdict = state.judge(&signed(&entry, &[signer]));
        let expected = match later {
            Later::Fork => matches!(&verdict, Err(refused) if matches!(refused.why, Error::RegisterFork { .. })),
            Later::Unentitled => matches!(&verdict, Err(refused) if matches!(refused.why, Error::Actor { .. })),
            Later::Removed => matches!(&verdict, Err(refused) if matches!(refused.why, Error::Retired { .. })),
            Later::Honest if before_it => matches!(&verdict, Ok(Judged::Aside(aside)) if aside.waiting == Waiting::On { entry: 0 }),
            Later::Honest => matches!(&verdict, Ok(Judged::Held(_))),
        };
        prop_assert!(
            expected,
            "{:?}, dated {}: {:?}",
            later,
            on,
            verdict.map_err(|refused| atomos_error::said(&refused))
        );
    }
}
