// SPDX-License-Identifier: Apache-2.0

//! The ledger's laws over generated entries (decision 0349 as amended on
//! 2026-12-27): whether a signer may sign is the admission register's at
//! the head an entry names and at the acts its day cannot have missed --
//! held against a model of decision 0379's rule -- and appending never
//! changes an earlier entry's verdict.

mod common;

use atomos_project_ledger::entry::Body;
use atomos_project_ledger::kind::Kind;
use atomos_project_ledger::verify::{State, verify};
use atomos_register::act::Kind as Acting;
use atomos_statement::Field;
use atomos_vault::administrator::PrivateKey;
use atomos_vault::administrator::rights::Right;
use proptest::prelude::{Strategy, prop, prop_assert, prop_assert_eq, proptest};

use common::{Office, day, entry_on, fields, holding, key, signed, version};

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
}
