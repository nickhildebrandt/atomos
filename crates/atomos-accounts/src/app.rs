// SPDX-License-Identifier: MIT OR Apache-2.0

//! The numbers a person's apps run under, by atomos's own rule
//! ([decision 0396](../../../docs/decisions/0396-every-application-of-a-person-runs-under-an-app-uid-of-its-own.md)):
//! every app of a person runs under a user id of its own, fixed for the
//! person and the app, given by arithmetic alone -- no account is made, and
//! no list of users shows one (the owner, D-20261226-1654 and
//! D-20261226-1655). The kernel separates the apps by these numbers: the
//! signals, `/proc`, the user keyring, the per-user limits and the files of
//! one are closed to every other and to the person's session.
//!
//! **The rule**, written here once: app `a` of the person of user id `p`
//! runs under
//!
//! ```text
//! N(p, a) = 1 900 000 000 + 1000 p + a        p in PERSONS, 0 <= a <= 998
//! G(p)    = N(p, 999)                          the group of p's apps
//! ```
//!
//! ([`app_uid`], [`apps_gid`], and the inverse, [`Number::of`]). Read in
//! decimal, `19 | ppppp | aaa`: `1943207007` is app 7 of the person 43207.
//! The persons are Debian's ([`PERSONS`], `UID_MIN` to `UID_MAX`, the ids
//! atomos gives a person's account), so every number lies in
//! [`IDS`], 1 901 000 000 to 1 959 999 999: inside the range systemd
//! leaves without a purpose, 0x70000000 to 0x7FFDFFFF (systemd's
//! `docs/UIDS-GIDS.md`, its summary's table at v263), clear of the
//! container ranges below it and the foreign range above it, and below
//! 2^31, so that every program that keeps a user id in a signed 32-bit
//! integer reads it right. A person's uid is the same on every machine
//! (Q-125), and so is each of their apps'.
//!
//! **An app's index** is its row of the image's table of apps, which is
//! append-only and gives no index twice ([`AppIndex`] holds one; the table
//! is `atomos-program-manifest`'s): nothing an app left can ever belong to
//! another.
//!
//! **Its names.** systemd starts no unit under a number nobody names
//! (status 217/USER, measurement 0433), so each number is named by a
//! record, found by its name alone: `<short name>-<p>` for an app's user
//! and group ([`ShortName`], [`ShortName::account`]), `apps-<p>` for the
//! group of a person's apps ([`apps_group`]). A unit of an app names them
//! by its instance, the person's uid, as `calculator-%i`.
//!
//! ```
//! use atomos_accounts::app::{AppIndex, Number, ShortName, app_uid, apps_gid, apps_group};
//!
//! let seven = AppIndex::new(7).expect("an index below 999");
//! assert_eq!(app_uid(43_207, seven), Some(1_943_207_007));
//! assert_eq!(apps_gid(1000), Some(1_901_000_999));
//! assert_eq!(
//!     Number::of(1_943_207_007),
//!     Some(Number::App { person: 43_207, app: seven })
//! );
//! assert_eq!(Number::of(1_901_000_999), Some(Number::Apps { person: 1000 }));
//! // An index of 999 is the group's, no app's; a person outside the
//! // persons' range has no apps.
//! assert_eq!(AppIndex::new(999), None);
//! assert_eq!(app_uid(60_000, seven), None);
//!
//! let calculator = ShortName::new("calculator").expect("a short name");
//! assert_eq!(calculator.account("43207"), "calculator-43207");
//! assert_eq!(calculator.account("%i"), "calculator-%i");
//! assert_eq!(apps_group("%i"), "apps-%i");
//! ```

use std::ops::RangeInclusive;

use crate::person;

/// Where the rule's numbers begin: N(p, a) is this, and 1000 for every id
/// of the person's, and the app's index.
pub const BASE: u32 = 1_900_000_000;

/// The ids each person has of the rule's: 999 apps and the group of them.
pub const PER_PERSON: u32 = 1000;

/// The persons the rule gives apps: Debian's `UID_MIN` to `UID_MAX`
/// ([`person::Rule::Debian`]), the ids atomos gives a person's account
/// (`atomos_config::accounts::PEOPLE`) -- and the persons atomos Identity
/// adds, which it gives ids of the same range alone.
pub const PERSONS: RangeInclusive<u32> = person::Rule::Debian.first()..=person::Rule::Debian.last();

/// Every number of the rule: the first person's first app to the last
/// person's group, 1 901 000 000 to 1 959 999 999.
pub const IDS: RangeInclusive<u32> = (BASE + PER_PERSON * person::Rule::Debian.first())
    ..=(BASE + PER_PERSON * person::Rule::Debian.last() + PER_PERSON - 1);

/// What the group of a person's apps is called before the person's uid:
/// `apps-<p>` ([`apps_group`]). No app's short name is it
/// ([`ShortName::new`]).
pub const APPS: &str = "apps";

/// An app's index: its row of the image's table of apps, 0 to 998. The
/// one above, 999, is the group of a person's apps', so no index holds it
/// or more ([`AppIndex::new`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppIndex(u16);

impl AppIndex {
    /// How many indexes a person's apps have: 0 to 998.
    pub const COUNT: u16 = 999;

    /// `index` as an app's; none from [`Self::COUNT`] on.
    #[must_use]
    pub const fn new(index: u16) -> Option<Self> {
        if index < Self::COUNT {
            Some(Self(index))
        } else {
            None
        }
    }

    /// The index, 0 to 998.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// The number app `app` of the person of uid `person` runs under,
/// N(p, a); none for a person outside [`PERSONS`].
#[must_use]
pub fn app_uid(person: u32, app: AppIndex) -> Option<u32> {
    numbered(person, u32::from(app.0))
}

/// The group of every app of the person of uid `person`, G(p) = N(p, 999);
/// none for a person outside [`PERSONS`].
#[must_use]
pub fn apps_gid(person: u32) -> Option<u32> {
    numbered(person, u32::from(AppIndex::COUNT))
}

/// N(`person`, `slot`), for a slot of 0 to 999, where `person` is one of
/// [`PERSONS`]: in [`IDS`], without an overflow -- at most
/// 1 900 000 000 + 59 999 000 + 999, below 2^31.
fn numbered(person: u32, slot: u32) -> Option<u32> {
    PERSONS
        .contains(&person)
        .then(|| BASE + PER_PERSON * person + slot)
}

/// What a number of the rule is ([`Number::of`]): the inverse of
/// [`app_uid`] and [`apps_gid`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Number {
    /// App `app` of the person of uid `person`.
    App {
        /// The person's uid.
        person: u32,
        /// The app's index.
        app: AppIndex,
    },
    /// The group of every app of the person of uid `person`.
    Apps {
        /// The person's uid.
        person: u32,
    },
}

impl Number {
    /// What `id` is by the rule; none for an id outside [`IDS`].
    #[must_use]
    pub fn of(id: u32) -> Option<Self> {
        if !IDS.contains(&id) {
            return None;
        }
        let offset = id - BASE;
        let person = offset / PER_PERSON;
        let slot = u16::try_from(offset % PER_PERSON).ok()?;
        Some(match AppIndex::new(slot) {
            Some(app) => Self::App { person, app },
            None => Self::Apps { person },
        })
    }

    /// The person whose number it is.
    #[must_use]
    pub const fn person(self) -> u32 {
        match self {
            Self::App { person, .. } | Self::Apps { person } => person,
        }
    }
}

/// An app's short name: one or more words of lower-case ASCII letters,
/// joined by `-` -- `calculator`, `text-editor` -- that names its user and
/// group for each person, `<short name>-<p>` ([`ShortName::account`]).
/// No digit, so that the person's uid after it is told apart; never
/// [`APPS`]; and at most [`ShortName::LONGEST`] bytes, so that every
/// account it names is one systemd's strict rule of a name takes
/// ([`crate::name::Rule::Systemd`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShortName(&'static str);

impl ShortName {
    /// The longest short name, in bytes: systemd's 31 less a `-` and the
    /// five digits of the largest person's uid.
    pub const LONGEST: usize = 25;

    /// `name` as an app's short name; none where it is no such name
    /// ([`ShortName::admits`]).
    #[must_use]
    pub const fn new(name: &'static str) -> Option<Self> {
        if Self::admits(name) {
            Some(Self(name))
        } else {
            None
        }
    }

    /// Whether `name` is an app's short name: words of lower-case ASCII
    /// letters joined by single dashes, at most [`Self::LONGEST`] bytes,
    /// and not [`APPS`].
    #[must_use]
    pub const fn admits(name: &str) -> bool {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > Self::LONGEST || equal(bytes, APPS.as_bytes()) {
            return false;
        }
        let mut at = 0;
        let mut after_dash = true;
        while at < bytes.len() {
            let byte = bytes[at];
            if byte == b'-' {
                // Never first, never two together.
                if after_dash {
                    return false;
                }
                after_dash = true;
            } else if byte.is_ascii_lowercase() {
                after_dash = false;
            } else {
                return false;
            }
            at += 1;
        }
        // Never last.
        !after_dash
    }

    /// The name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.0
    }

    /// The account -- the user and its group -- of the app for the person
    /// `person`, `<short name>-<person>`: `person` a uid's digits, or the
    /// instance's specifier `%i` in a unit that is a template of the
    /// person's instances.
    #[must_use]
    pub fn account(self, person: &str) -> String {
        format!("{}-{person}", self.0)
    }
}

/// The group of every app of the person `person`, `apps-<person>`:
/// `person` a uid's digits, or the instance's specifier `%i` in a unit that
/// is a template of the person's instances.
#[must_use]
pub fn apps_group(person: &str) -> String {
    format!("{APPS}-{person}")
}

/// Whether `left` and `right` are the same bytes.
const fn equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut at = 0;
    while at < left.len() {
        if left[at] != right[at] {
            return false;
        }
        at += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        APPS, AppIndex, BASE, IDS, Number, PER_PERSON, PERSONS, ShortName, app_uid, apps_gid,
        apps_group,
    };
    use crate::name;

    // Technique: boundary values of the persons and the indexes, and a
    // property over every person and index; oracle: decision 0396's rule,
    // N(p, a) = 1 900 000 000 + 1000 p + a, written out by hand in each
    // case, and systemd's own table of its ranges (docs/UIDS-GIDS.md,
    // v263's summary), copied below.

    /// systemd's ranges at v263 that have a purpose, as its summary's table
    /// lists them, each with it: what no number of the rule may meet.
    const SYSTEMD_RANGES: [(u32, u32, &str); 14] = [
        (0, 0, "root"),
        (1, 4, "system users"),
        (5, 5, "the tty group"),
        (6, 999, "system users"),
        (1000, 60_000, "regular users"),
        (60_001, 60_513, "human users (homed)"),
        (60_514, 60_577, "host users mapped into containers"),
        (60_578, 60_705, "dynamic greeter users"),
        (61_184, 65_519, "dynamic service users"),
        (65_534, 65_534, "nobody"),
        (65_535, 65_535, "the 16-bit (uid_t) -1"),
        (524_288, 1_879_048_191, "container ranges"),
        (2_147_352_576, 2_147_418_111, "the foreign range"),
        (4_294_967_295, 4_294_967_295, "the 32-bit (uid_t) -1"),
    ];

    /// The range systemd's table leaves without a purpose that the rule's
    /// numbers lie in: 0x70000000 to 0x7FFDFFFF.
    const UNUSED: (u32, u32) = (1_879_048_192, 2_147_352_575);

    /// The index `index`, which a case gives below 999.
    fn index(index: u16) -> AppIndex {
        AppIndex::new(index).expect("an index below 999")
    }

    /// Verifies: R18.1. Technique: boundary. Oracle: specification (decision
    /// 0396 point 1, the rule written out by hand).
    ///
    /// The first and last person and index, and one between, each read back
    /// as its person and app; the group of a person's apps at the 999th
    /// place.
    #[test]
    fn the_rule_s_numbers_read_as_the_person_and_the_app() {
        for (person, app, uid) in [
            (1000, 0, 1_901_000_000),
            (1000, 7, 1_901_000_007),
            (43_207, 7, 1_943_207_007),
            (43_207, 998, 1_943_207_998),
            (59_999, 998, 1_959_999_998),
        ] {
            assert_eq!(app_uid(person, index(app)), Some(uid), "{person} {app}");
            assert_eq!(
                Number::of(uid),
                Some(Number::App {
                    person,
                    app: index(app)
                })
            );
        }
        for (person, gid) in [(1000, 1_901_000_999), (59_999, 1_959_999_999)] {
            assert_eq!(apps_gid(person), Some(gid));
            assert_eq!(Number::of(gid), Some(Number::Apps { person }));
            assert_eq!(Number::of(gid).map(Number::person), Some(person));
        }
        assert_eq!(IDS, 1_901_000_000..=1_959_999_999);
        assert_eq!((BASE, PER_PERSON), (1_900_000_000, 1000));
    }

    /// Verifies: R18.1. Technique: boundary. Oracle: specification (decision
    /// 0396 point 1: p in the people's range).
    ///
    /// No number for a person outside the people's range, and none read
    /// from an id just outside the rule's.
    #[test]
    fn no_person_outside_the_persons_range_has_apps() {
        for person in [0, 999, 60_000, 60_001, 65_534, u32::MAX] {
            assert_eq!(app_uid(person, index(0)), None, "{person}");
            assert_eq!(apps_gid(person), None, "{person}");
        }
        assert_eq!(PERSONS, 1000..=59_999);
        for id in [0, 1_900_999_999, 1_960_000_000, u32::MAX] {
            assert_eq!(Number::of(id), None, "{id}");
        }
    }

    /// Verifies: R18.1. Technique: boundary. Oracle: specification (decision
    /// 0396 point 1: 0 <= a <= 998).
    #[test]
    fn an_index_holds_998_at_most() {
        assert_eq!(AppIndex::new(0).map(AppIndex::get), Some(0));
        assert_eq!(AppIndex::new(998).map(AppIndex::get), Some(998));
        assert_eq!(AppIndex::new(999), None);
        assert_eq!(AppIndex::new(u16::MAX), None);
        assert_eq!(AppIndex::COUNT, 999);
    }

    /// Verifies: R18.1. Technique: boundary. Oracle: reference (systemd's
    /// summary table of its ranges, UIDS-GIDS.md at v263).
    ///
    /// Every number of the rule lies in the range systemd leaves without a
    /// purpose, below 2^31, and meets none of systemd's ranges.
    #[test]
    fn the_rule_s_numbers_lie_where_systemd_gives_no_range_a_purpose() {
        // Oracle: systemd's summary table (UIDS-GIDS.md at v263), whose
        // unused range 0x70000000..0x7FFDFFFF holds them, below 2^31.
        assert!(UNUSED.0 <= *IDS.start() && *IDS.end() <= UNUSED.1);
        assert!(*IDS.end() < 1 << 31);
        for (first, last, purpose) in SYSTEMD_RANGES {
            assert!(
                *IDS.end() < first || last < *IDS.start(),
                "the rule meets systemd's {purpose}"
            );
        }
    }

    /// Verifies: R18.1. Technique: partition. Oracle: specification (decision
    /// 0396 point 2: a record named `<short name>-<p>`, which systemd's and
    /// Debian's rules of a name take).
    #[test]
    fn a_short_name_is_lower_case_words_joined_by_dashes() {
        for name in [
            "calculator",
            "text-editor",
            "a",
            "a-b-c",
            "abcdefghijklmnopqrstuvwxy",
        ] {
            assert_eq!(ShortName::new(name).map(ShortName::word), Some(name));
        }
        for name in [
            "",
            "-calculator",
            "calculator-",
            "text--editor",
            "Calculator",
            "calc7",
            "text_editor",
            "text editor",
            "abcdefghijklmnopqrstuvwxyz",
            APPS,
        ] {
            assert_eq!(ShortName::new(name), None, "{name:?}");
        }
        assert_eq!(ShortName::LONGEST, 25);
    }

    /// Verifies: R18.1. Technique: partition. Oracle: specification (decision
    /// 0396 point 2: `<short name>-<p>`, and the person's apps' group).
    #[test]
    fn an_app_s_and_the_group_s_names_are_the_records_names() {
        let calculator = ShortName::new("calculator").expect("a short name");
        assert_eq!(calculator.account("43207"), "calculator-43207");
        assert_eq!(calculator.account("%i"), "calculator-%i");
        assert_eq!(apps_group("1000"), "apps-1000");
        assert_eq!(apps_group("%i"), "apps-%i");
        // The longest short name of the last person's: the longest account
        // the rule names, which systemd's strict rule still takes.
        let longest = ShortName::new("abcdefghijklmnopqrstuvwxy").expect("a short name");
        let account = longest.account("59999");
        assert_eq!(account.len(), 31);
        assert!(name::Rule::Systemd.admits(&account), "{account}");
        assert!(name::Rule::Person.admits(&account), "{account}");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R18.1. Technique: property. Oracle: specification
        /// (decision 0396 point 1, the rule written out).
        ///
        /// Every person's every app and group has a number of the rule's,
        /// read back as itself, and two of them never meet: the rule is a
        /// bijection of the persons and the 1000 slots onto IDS. Half the
        /// draws are the group's slot, 999, so that every run holds the
        /// group against the apps as well as an app against another.
        #[test]
        fn the_rule_is_a_bijection_onto_its_ids(
            person in PERSONS,
            slot in prop_oneof![0..999_u16, Just(999_u16)],
            other_person in PERSONS,
            other_slot in prop_oneof![0..999_u16, Just(999_u16)],
        ) {
            let number = |person: u32, slot: u16| match AppIndex::new(slot) {
                Some(app) => app_uid(person, app),
                None => apps_gid(person),
            };
            let id = number(person, slot).expect("a person of the range");
            prop_assert!(IDS.contains(&id));
            // Oracle: the rule written out.
            prop_assert_eq!(id, 1_900_000_000 + 1000 * person + u32::from(slot));
            let read = Number::of(id).expect("a number of the rule");
            prop_assert_eq!(read.person(), person);
            match read {
                Number::App { app, .. } => prop_assert_eq!(app.get(), slot),
                Number::Apps { .. } => prop_assert_eq!(slot, 999),
            }
            let other = number(other_person, other_slot).expect("a person of the range");
            prop_assert_eq!(id == other, (person, slot) == (other_person, other_slot));
        }

        /// Verifies: R18.1. Technique: property. Oracle: specification
        /// (decision 0396 point 1).
        ///
        /// Every id of IDS is one person's app or group, and no id outside
        /// it is any.
        #[test]
        fn every_id_of_the_range_is_one_number_of_the_rule(id in any::<u32>()) {
            match Number::of(id) {
                Some(Number::App { person, app }) => {
                    prop_assert_eq!(app_uid(person, app), Some(id));
                }
                Some(Number::Apps { person }) => prop_assert_eq!(apps_gid(person), Some(id)),
                None => prop_assert!(!IDS.contains(&id)),
            }
        }

        /// Verifies: R18.1. Technique: property. Oracle: reference
        /// (`atomos_accounts::name`'s rules of systemd's and Debian's names).
        ///
        /// Every account a short name names for a person is one systemd's
        /// strict rule of a name takes, and Debian's rule of a person's
        /// account too.
        #[test]
        fn every_account_of_a_short_name_is_a_name_systemd_takes(
            words in prop::collection::vec("[a-z]{1,9}", 1..4),
            person in PERSONS,
        ) {
            let joined = words.join("-");
            if ShortName::admits(&joined) {
                let account = format!("{joined}-{person}");
                prop_assert!(name::Rule::Systemd.admits(&account), "{}", account);
                prop_assert!(name::Rule::Person.admits(&account), "{}", account);
            } else {
                prop_assert!(joined.len() > ShortName::LONGEST || joined == APPS);
            }
        }
    }
}
