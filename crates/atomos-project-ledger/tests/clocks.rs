// SPDX-License-Identifier: Apache-2.0

//! Administrators whose computers' clocks are apart, appending to one
//! project ledger through its real writer, each dating by its own clock
//! (finding assurance-r17-3; decision 0349's day between, D-20261231-1241):
//! the writer gives the day an entry is signed with, so a clock behind
//! another's within that day is never refused, and an entry dated past
//! tomorrow at a reader is refused there for its day.

mod common;

use atomos_project_ledger::entry::{Body, Entry};
use atomos_project_ledger::replica::{Error, Writer};
use atomos_statement::Digest;
use atomos_vault::administrator::rights::Grants;
use atomos_vault::administrator::{Day, PrivateKey};
use proptest::prelude::{Strategy, prop, prop_assert, prop_assert_eq, prop_oneof, proptest};

use common::{ORIGIN, Office, TODAY, day, named, signed, signer_of, trust, version};

/// A minute, in milliseconds.
const MINUTE: i64 = 60_000;

/// A day, in milliseconds.
const DAY: i64 = 86_400_000;

/// The true clock's first moment: the 24th, at midnight UTC.
fn start() -> i64 {
    day(TODAY).number() * DAY
}

/// The day the moment `at`, in milliseconds since 1970, falls on.
fn day_at(at: i64) -> Day {
    Day::at(at.div_euclid(1000))
}

/// The one replica the administrators share, and the highest checkpoint
/// its writers kept.
struct Shared {
    root: tempfile::TempDir,
    note: String,
}

impl Shared {
    /// A new replica, begun by a true clock at [`start`].
    fn new(office: &Office) -> Self {
        let root = tempfile::tempdir().expect("a directory");
        let writer = Writer::create(
            root.path(),
            ORIGIN,
            signer_of(1),
            office.read(),
            day_at(start()),
        )
        .expect("made");
        let note = writer.note().to_owned();
        Self { root, note }
    }

    /// The replica opened by a writer whose clock says `clock`.
    fn writer(
        &self,
        office: &Office,
        clock: i64,
    ) -> Result<Writer<atomos_ledger::key::Composite>, Error> {
        Writer::open(
            self.root.path(),
            signer_of(1),
            &trust(&self.note),
            office.read(),
            day_at(clock),
        )
    }

    /// One administrator's act, by `key` on a computer whose clock says
    /// `clock`: a version after `parent` and its publication, each signed
    /// with the day the writer gives. The version's digest and the day,
    /// or the refusal.
    fn act(
        &mut self,
        office: &Office,
        (key, clock): (&PrivateKey, i64),
        parent: Option<Digest>,
        what: &str,
    ) -> Result<(Digest, Day), Error> {
        let mut writer = self.writer(office, clock)?;
        let on = writer.day();
        let entry = |writer: &Writer<_>, body| Entry {
            day: on,
            after: writer.state().seen(),
            register: writer.state().register_head(),
            body,
        };
        let proposed = entry(&writer, version(parent, what));
        let digest = writer.append(&signed(&proposed, &[key]))?.digest;
        let plan = named(what);
        let publication = entry(
            &writer,
            Body::Publish {
                version: digest,
                plan,
            },
        );
        writer.append(&signed(&publication, &[key]))?;
        writer.note().clone_into(&mut self.note);
        Ok((digest, on))
    }
}

/// The publishers of the clocks' cases, the office and their keys: Anna, Ben
/// and Dora hold `full`, and Eva, granted `full` on the 20th.
fn publishers() -> (Office, Vec<PrivateKey>) {
    let mut office = Office::staffed("2026-12-20");
    let (anna, ben, dora, recovery) = (
        office.anna.clone(),
        office.ben.clone(),
        office.dora.clone(),
        office.recovery.clone(),
    );
    let eva = common::key();
    office.grant(
        &eva,
        common::EVA,
        Grants::full(),
        &[&recovery],
        "2026-12-20",
    );
    (office, vec![anna, ben, dora, eva])
}

#[test]
fn a_clock_an_hour_behind_after_midnight_dates_by_the_ledger_s_last_day() {
    // Known answer of the sweep (assurance-r17 L2): Anna's clock true at
    // 00:20, Ben's an hour behind six minutes later, still the day before
    // by his clock. Technique: boundary value of the day around midnight;
    // oracle: decision 0349's day between, as the writer gives it -- Ben
    // is within the day, his act dated Anna's day, never refused.
    let (office, keys) = publishers();
    let mut shared = Shared::new(&office);
    let at = start() + 20 * MINUTE;
    let (first, day_of_first) = shared
        .act(&office, (&keys[0], at), None, "Anna's")
        .expect("Anna's");
    assert_eq!(day_of_first, day(TODAY));
    let bens = at + 6 * MINUTE - 60 * MINUTE;
    assert_eq!(day_at(bens), day("2026-12-23"));
    let (second, on) = shared
        .act(&office, (&keys[1], bens), Some(first), "Ben's")
        .expect("Ben's, an hour behind");
    assert_eq!(on, day(TODAY));
    let (_, on) = shared
        .act(
            &office,
            (&keys[0], at + 12 * MINUTE),
            Some(second),
            "Anna's again",
        )
        .expect("Anna's again");
    assert_eq!(on, day(TODAY));
}

#[test]
fn a_clock_a_day_ahead_at_midnight_holds_no_true_clock_back() {
    // Known answer of the sweep (assurance-r17 L3): Ben's clock a day
    // ahead at 00:00, Anna's true. Technique: boundary value of the day
    // between (a day ahead, the most 0349 allows); oracle: the finding's
    // own case -- Anna was refused in 143 of 144 moments; the writer gives
    // her Ben's day, tomorrow by her clock, and she appends.
    let (office, keys) = publishers();
    let mut shared = Shared::new(&office);
    let at = start();
    let (first, _) = shared
        .act(&office, (&keys[0], at), None, "Anna's")
        .expect("Anna's");
    let (second, on) = shared
        .act(
            &office,
            (&keys[1], at + 6 * MINUTE + DAY),
            Some(first),
            "Ben's",
        )
        .expect("Ben's, a day ahead");
    assert_eq!(on, day("2026-12-25"));
    let (_, on) = shared
        .act(
            &office,
            (&keys[0], at + 12 * MINUTE),
            Some(second),
            "Anna's again",
        )
        .expect("Anna's again, dated Ben's day");
    assert_eq!(on, day("2026-12-25"));
}

#[test]
fn an_entry_dated_past_tomorrow_is_refused_for_its_day_and_held_on_its_day() {
    // Technique: state transition (a writer whose clock is 31 days ahead
    // appends; a true clock then opens the replica, and a clock on that
    // entry's day); oracle: D-20261231-1241 -- refused at the reader for
    // its day, with words that say so, and judged on its own day as any
    // other entry.
    let (office, keys) = publishers();
    let mut shared = Shared::new(&office);
    let (first, _) = shared
        .act(&office, (&keys[0], start()), None, "Anna's")
        .expect("Anna's");
    let ahead = start() + 31 * DAY;
    let (_, on) = shared
        .act(&office, (&keys[1], ahead), Some(first), "Ben's")
        .expect("Ben's, by his own clock");
    assert_eq!(on, day("2027-01-24"));
    let error = shared
        .writer(&office, start() + 10 * MINUTE)
        .expect_err("refused for its day");
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "the ledger holds an entry that does not hold: entry 2 does not hold: it is dated \
             2027-01-24, more than a day after 2026-12-24, today here, signed by {}: the clock \
             that dated it ran ahead of the clock here -- no writer dates an entry past its \
             tomorrow, and it is judged again on a later day",
            common::public(&keys[1]).fingerprint()
        )
    );
    let writer = shared
        .writer(&office, ahead - DAY)
        .expect("held the day before its day");
    assert_eq!(writer.state().position(), 4);
}

#[test]
fn a_reader_a_day_behind_refuses_an_entry_of_tomorrow_naming_its_own_day() {
    // Known answer of archreview-r166 R166-4 (b): the price of
    // D-20261231-1241 said, not hidden. Technique: boundary value of the
    // reader's clock (a day behind the true one) against an honest entry
    // dated tomorrow by a clock a day ahead, the most 0349 allows; oracle:
    // that ruling -- refused at that reader until its clock passes the
    // entry's day, the refusal naming the reader's own day as today here.
    let (office, keys) = publishers();
    let mut shared = Shared::new(&office);
    let (first, _) = shared
        .act(&office, (&keys[0], start()), None, "Anna's")
        .expect("Anna's");
    let (_, on) = shared
        .act(&office, (&keys[1], start() + DAY), Some(first), "Ben's")
        .expect("Ben's, a day ahead");
    assert_eq!(on, day("2026-12-25"));
    let behind = start() - DAY + 10 * MINUTE;
    let said = atomos_error::said(
        &shared
            .writer(&office, behind)
            .expect_err("refused at a reader a day behind"),
    );
    assert!(
        said.contains(
            "entry 2 does not hold: it is dated 2026-12-25, more than a day after 2026-12-23, \
             today here"
        ),
        "{said}"
    );
    let reader = shared
        .writer(&office, start() + 10 * MINUTE)
        .expect("held at a true clock");
    assert_eq!(reader.state().position(), 4);
}

/// A clock's offset from the true clock, in minutes: five minutes, an hour
/// or a day either way, or any up to 31 days either way.
fn offset() -> impl Strategy<Value = i64> {
    prop_oneof![
        prop::sample::select(vec![-5, 5, -60, 60, -1440, 1440]),
        -31 * 1440..=31 * 1440_i64,
    ]
}

proptest! {
    // 32 cases, fewer than the tier's: each writes a register and a replica
    // with Ed25519 keys made for it, and opens the replica for every act.
    #![proptest_config(atomos_testkit::properties::with_cases(32))]

    #[test]
    fn every_clock_within_the_day_appends_and_a_true_clock_reads_the_ledger_whole(
        offsets in prop::collection::vec(offset(), 2..=4),
        first in 0..1440_i64,
        acts in prop::collection::vec((0..4_usize, 1..=600_i64), 1..8),
    ) {
        // Technique: property-based over drawn clocks and acts at drawn true
        // moments, each writer dating through the real writer by its own
        // clock; oracle: decision 0349's day between and D-20261231-1241 --
        // (1) every act of a writer whose clock is within a day behind
        // every clock that appended before it is taken; (2) a reader at the
        // true clock after the last act reads the ledger whole, its
        // publications in the order appended, where no entry is dated past
        // its tomorrow; (3) every refusal says an entry's day and the day
        // here; (4) an entry past tomorrow at that reader is refused for its
        // day and held on its day, the ledger whole.
        let (office, keys) = publishers();
        let mut shared = Shared::new(&office);
        let mut moment = start() + first * MINUTE;
        let mut ahead: Option<i64> = None;
        let mut published: Option<Digest> = None;
        let mut latest = day_at(start());
        let mut taken = 0_u64;
        for (count, (who, gap)) in acts.into_iter().enumerate() {
            moment += gap * MINUTE;
            let who = who % offsets.len();
            let offset = offsets[who] * MINUTE;
            let within = ahead.is_none_or(|ahead| ahead - offset <= DAY);
            let act = shared.act(
                &office,
                (&keys[who], moment + offset),
                published,
                &format!("act {count}"),
            );
            match act {
                Ok((digest, on)) => {
                    published = Some(digest);
                    latest = latest.max(on);
                    ahead = Some(ahead.map_or(offset, |ahead| ahead.max(offset)));
                    taken += 1;
                }
                Err(error) => {
                    prop_assert!(!within, "act {} refused: {}", count, atomos_error::said(&error));
                    let said = atomos_error::said(&error);
                    prop_assert!(
                        said.contains(", today here, signed by ") && said.contains("it is dated "),
                        "{}",
                        said
                    );
                }
            }
        }
        let reader = shared.writer(&office, moment);
        if latest <= day_at(moment).days_later(1) {
            let reader = reader.map_err(|error| atomos_error::said(&error));
            prop_assert!(reader.is_ok(), "{:?}", reader.as_ref().err());
            let reader = reader.expect("it opens");
            prop_assert_eq!(reader.state().position(), 2 * taken);
            prop_assert_eq!(reader.state().published(), published.as_ref());
        } else {
            let said = atomos_error::said(&reader.expect_err("refused for its day"));
            let here = day_at(moment);
            prop_assert!(
                said.contains(&format!(", more than a day after {here}, today here, signed by ")),
                "{}",
                said
            );
            let on_its_day = shared
                .writer(&office, latest.number() * DAY)
                .map_err(|error| atomos_error::said(&error));
            prop_assert!(on_its_day.is_ok(), "{:?}", on_its_day.as_ref().err());
            let on_its_day = on_its_day.expect("it opens");
            prop_assert_eq!(on_its_day.state().position(), 2 * taken);
            prop_assert_eq!(on_its_day.state().published(), published.as_ref());
        }
    }
}
