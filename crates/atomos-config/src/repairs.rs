// SPDX-License-Identifier: Apache-2.0

//! What a finished image still sets again at every start on a place that
//! outlives the start: a closed list that only shrinks (study stopgaps §6,
//! `RepairDebt`).
//!
//! A state is set once, where it arises: by the build laying the image's
//! tree, or by whatever makes the pool, the dataset, the home or the
//! account -- never put right again at a start, a login or on a timer
//! (the owner, D-20261226-1659 and D-20261226-1701), and a departure from
//! the plan is said, never mended (D-20261223-0423-2). A line of
//! `tmpfiles.d(5)` on a persistent place does just that: `systemd-tmpfiles`
//! applies it at every start, so an owner or a mode a person changed is put
//! back without a word, and a place deleted, or lost with its dataset, is
//! made again empty -- which masks the loss.
//!
//! The image's audit refuses every such line, whoever wrote it, unless a
//! member of [`RepairDebt`] names it (`atomos_engine::audit`), and the one
//! writer of the lines atomos writes builds one on a persistent place only
//! for a member (`atomos_modules::tmpfiles`). Each member names the files
//! it covers, the places they may reach there, what it is and the brief
//! that removes it.
//!
//! Each member is a debt (decision 0279 §5; the coordinator's rulings
//! Q-R33-1, Q-R33-3 and Q-R33-5 of 2026-12-27): its [`Record`] gives its
//! last day, the roadmap row whose work removes it and the owner's grant
//! where one widened it, typed here and nowhere else. This crate's tests
//! write them into `ci/repair-debts.tsv` (`cargo xtask build golden
//! --package atomos-config --test repairs`), a list of exceptions the lists' rules hold (CONTRIBUTING
//! §10): a debt past its day, or whose roadmap row is built or closed,
//! fails C-LISTS-1; a member the base commit's list has not, a later day
//! or another roadmap row fails C-LISTS-2 but by the owner's grant -- so
//! the list only shrinks. A test pins [`RepairDebt::ALL`] to its members,
//! so a member added or taken away is a deliberate change to that test.

/// One repair an image still ships, until its carrier removes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RepairDebt {
    /// A dataset's top that is a person's home given its person and `0700`
    /// at every start, as ZFS makes it root's (study stopgaps A-1, of which
    /// it is what is left: a home below a dataset's top is made once, and a
    /// mount's home given once by its maker).
    DatasetHomesGiven,
    /// Each state place of the state model given its owner and mode at
    /// every start, made again where it is missing (A-2).
    StatePlacesOwned,
    /// systemd's own lines on the journal's place -- its owner, mode,
    /// access control lists and the `+C` attribute -- applied at every
    /// start to the journal's dataset (found by this list's audit; not
    /// among the study's nine).
    JournalSetAgain,
}

/// The places a member covers in its files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Covered {
    /// Every place a line of its files reaches: a file atomos writes for
    /// the repair alone.
    Every,
    /// Only these, each a persistent place's path: a file that holds other
    /// lines as well.
    Only(&'static [&'static str]),
    /// Only a line that stands at a persistent place itself -- a dataset's
    /// top --, at every place it reaches; never one that only reaches
    /// places from below or above: a line of its file that sets a place
    /// below a top again at every start is no line of the member's.
    Tops,
}

/// What a member is: its files, the places it covers there, what it is and
/// who removes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The study's name of it, `A-<n>`, or `new` for one the audit found,
    /// with what of it is left where only part is.
    pub named: &'static str,
    /// The `tmpfiles.d` files it covers, absolute.
    pub files: &'static [&'static str],
    /// The places it covers in them.
    pub covered: Covered,
    /// What it is, in a line.
    pub what: &'static str,
    /// The brief that removes it, and how.
    pub carrier: &'static str,
    /// The debt's last day, `YYYY-MM-DD`: 2027-02-15, or an earlier day
    /// its carrier's brief names (Q-R33-3), and moved later only by the
    /// owner's grant.
    pub until: &'static str,
    /// The roadmap row whose work removes it, `M<milestone>.<item>`: its
    /// carrier's.
    pub row: &'static str,
    /// The owner's grant it stands by, a settled question, `Q-<n>`, where
    /// one names this very debt: none of the three has one.
    pub granted: Option<&'static str>,
}

/// The last day of every member: 2027-02-15, none of the carriers' briefs
/// naming an earlier one (the coordinator's ruling Q-R33-3, 2026-12-27).
const LAST_DAY: &str = "2027-02-15";

/// The file of [`RepairDebt::StatePlacesOwned`], the storage module's.
pub const STATE_PLACES: &str = "/etc/tmpfiles.d/atomos-state.conf";

impl RepairDebt {
    /// Every member, in order.
    pub const ALL: [Self; 3] = [
        Self::DatasetHomesGiven,
        Self::StatePlacesOwned,
        Self::JournalSetAgain,
    ];

    /// What it is.
    #[must_use]
    pub const fn record(self) -> Record {
        match self {
            // Its file's lines with `:` -- a home below a dataset's top,
            // made where the start finds it not there -- set nothing again
            // and are no finding of the audit; what it covers is the lines
            // of the tops alone.
            Self::DatasetHomesGiven => Record {
                named: "A-1, a dataset's top alone",
                files: &[crate::schema::storage::HOMES_MADE],
                covered: Covered::Tops,
                what: "a dataset's top that is a person's home given its person and 0700 at every \
                       start",
                carrier: "M6.39's brief: a dataset at a home made with its person's owner and \
                          mode once, where the dataset is made",
                until: LAST_DAY,
                row: "M6.39",
                granted: None,
            },
            Self::StatePlacesOwned => Record {
                named: "A-2",
                files: &[STATE_PLACES],
                covered: Covered::Every,
                what: "each state place given its owner and mode at every start",
                carrier: "05-datasetsonce: each state dataset made complete, owner and \
                          mode set once by the one create function",
                until: LAST_DAY,
                row: "M19.66",
                granted: None,
            },
            Self::JournalSetAgain => Record {
                named: "new",
                files: &[
                    "/usr/lib/tmpfiles.d/systemd.conf",
                    "/usr/lib/tmpfiles.d/journal-nocow.conf",
                ],
                covered: Covered::Only(&[crate::schema::journal::DIRECTORY]),
                what: "systemd's lines on the journal's place -- owner, mode, access control \
                       lists, +C -- applied to the journal's dataset at every start",
                carrier: "05-datasetsonce: the journal's dataset made with its owner, \
                          mode and access control lists once, and systemd's lines on it left \
                          out of the image (the coordinator's addendum of 2026-12-27 23:0x to \
                          its brief)",
                until: LAST_DAY,
                row: "M19.66",
                granted: None,
            },
        }
    }

    /// The member that covers a line of `file` standing at the persistent
    /// place at `place`, both absolute; none where no member does.
    #[must_use]
    pub fn covering(file: &str, place: &str) -> Option<Self> {
        Self::covering_reached(file, place, true)
    }

    /// The member that covers a line of `file` reaching the persistent
    /// place at `place`, both absolute, the line standing `at` a persistent
    /// place itself or only reaching places from below or above; none where
    /// no member does.
    #[must_use]
    pub fn covering_reached(file: &str, place: &str, at: bool) -> Option<Self> {
        Self::ALL.into_iter().find(|debt| {
            let record = debt.record();
            record.files.contains(&file)
                && match record.covered {
                    Covered::Every => true,
                    Covered::Only(places) => places.contains(&place),
                    Covered::Tops => at,
                }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Covered, RepairDebt, STATE_PLACES};
    use crate::schema::storage::HOMES_MADE;

    #[test]
    fn a_member_covers_its_files_and_only_the_places_it_names_there() {
        assert_eq!(
            RepairDebt::covering(STATE_PLACES, "/var/lib/kea"),
            Some(RepairDebt::StatePlacesOwned)
        );
        assert_eq!(
            RepairDebt::covering(HOMES_MADE, "/home/alice"),
            Some(RepairDebt::DatasetHomesGiven)
        );
        // A line of the homes' file that reaches a dataset from below it --
        // a home below a top set again at every start -- is covered by none.
        assert_eq!(
            RepairDebt::covering_reached(HOMES_MADE, "/home", false),
            None
        );
        // The places of a person's home the session sees (A-8) are made by
        // the person's own unit from a file outside `tmpfiles.d`
        // (D-20261226-1659): the old file is covered by none.
        assert_eq!(
            RepairDebt::covering("/etc/tmpfiles.d/atomos-session.conf", "/home/alice"),
            None
        );
        assert_eq!(
            RepairDebt::covering("/usr/lib/tmpfiles.d/systemd.conf", "/var/log/journal"),
            Some(RepairDebt::JournalSetAgain)
        );
        // systemd's home.conf is left out of the image by its recipe, and
        // no member covers it.
        assert_eq!(
            RepairDebt::covering("/usr/lib/tmpfiles.d/home.conf", "/srv"),
            None
        );
        // The same file on a place its member does not name, and a file no
        // member names, are covered by none.
        assert_eq!(
            RepairDebt::covering("/usr/lib/tmpfiles.d/systemd.conf", "/srv"),
            None
        );
        assert_eq!(
            RepairDebt::covering("/usr/lib/tmpfiles.d/colord.conf", "/srv"),
            None
        );
        for debt in RepairDebt::ALL {
            let record = debt.record();
            assert!(
                !record.files.is_empty() && !record.carrier.is_empty(),
                "{debt:?}"
            );
            assert!(
                record.files.iter().all(|file| file.starts_with('/')
                    && std::path::Path::new(file)
                        .extension()
                        .is_some_and(|extension| extension == "conf")),
                "{debt:?}"
            );
            if let Covered::Only(places) = record.covered {
                assert!(
                    places.iter().all(|place| place.starts_with('/')),
                    "{debt:?}"
                );
            }
        }
    }

    /// The list only shrinks: its members are these three -- what is left
    /// of the study's A-1, a dataset's top at a home, its A-2 and the
    /// journal's -- until a carrier removes one: A-8
    /// removed by encryptedhomes (M6.40), whose person's own unit makes the
    /// places of the person's home.
    /// A member added fails here first, where it must be argued: in `ALL`
    /// by the list below, outside it by the match, which then does not
    /// compile.
    #[test]
    fn the_list_holds_exactly_its_three_members() {
        let at = |debt: RepairDebt| match debt {
            RepairDebt::DatasetHomesGiven => 0,
            RepairDebt::StatePlacesOwned => 1,
            RepairDebt::JournalSetAgain => 2,
        };
        assert_eq!(RepairDebt::ALL.map(at), [0, 1, 2]);
        assert_eq!(
            RepairDebt::ALL,
            [
                RepairDebt::DatasetHomesGiven,
                RepairDebt::StatePlacesOwned,
                RepairDebt::JournalSetAgain,
            ]
        );
        assert_eq!(
            RepairDebt::ALL.map(|debt| debt.record().named),
            ["A-1, a dataset's top alone", "A-2", "new"]
        );
    }
}
