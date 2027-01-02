// SPDX-License-Identifier: Apache-2.0

//! The fixed catalogue of administrators' rights ([decision 0096]): what an
//! administrator may do, and on which machines.
//!
//! atomos defines the rights, here and nowhere else; a project grants them
//! and never defines one. There are five ([`Right::ALL`]): `full`, the
//! owner's, which holds every other and alone authors and signs a new
//! version of the project, manages the administrators and opens the vault;
//! `rollout`, which starts, pauses and advances the rollout of versions
//! already signed; `enrol`, which installs and admits devices;
//! `diagnostics`, which reads the machines' state and changes nothing; and
//! `lock`, which locks a device and unlocks it again. A right other than
//! `full` is held on the whole project or on named machines or sites
//! ([`Scope`]) -- flat sets, never a tree.
//!
//! Every place that acts on an administrator's word asks the same two
//! questions of the same list: what the administrator holds on the machine
//! at hand ([`Grants::on`], a [`Held`]), and whether that covers the right
//! the act uses ([`Held::holds`]). The vault's recipients are the holders
//! of `full`, and the velocity brake asks [`Grants::cosigns`] whether a
//! second administrator is competent to co-sign an act. An act on the project
//! itself -- signing a version, an approval, a change of the administrators
//! -- asks whether the signer holds its right on every machine
//! ([`Grants::throughout`]), in the one authorisation of a signer,
//! [`super::signing_administrator`].
//!
//! [decision 0096]: ../../../../docs/decisions/0096-the-administrators-rights.md

use std::collections::BTreeSet;
use std::fmt;

/// One right of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Right {
    /// The owner's: every other right on every machine, and what no other
    /// right gives -- authoring and signing a new version of the project
    /// (publishing), managing the administrators, and the vault.
    Full,
    /// Starting, pausing and advancing the rollout of versions and security
    /// updates already signed; never authoring one.
    Rollout,
    /// Installing devices and admitting them.
    Enrol,
    /// Reading the machines' state, and changing nothing: what is to admit
    /// an administrator to a machine's attested report read from afar
    /// (roadmap M17.17); it gives no login at the machine.
    Diagnostics,
    /// Locking a device, and unlocking it again.
    Lock,
}

impl Right {
    /// Every right, in the catalogue's order: how a list of them is written.
    pub const ALL: [Self; 5] = [
        Self::Full,
        Self::Rollout,
        Self::Enrol,
        Self::Diagnostics,
        Self::Lock,
    ];

    /// The word the project's file and every statement write it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Rollout => "rollout",
            Self::Enrol => "enrol",
            Self::Diagnostics => "diagnostics",
            Self::Lock => "lock",
        }
    }

    /// The right `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|right| right.word() == word)
    }

    /// Whether it is held on chosen machines rather than the whole project:
    /// every right but `full`, which is the project's whole and nothing less.
    #[must_use]
    pub const fn scoped(self) -> bool {
        !matches!(self, Self::Full)
    }

    /// What it permits, in a sentence: what `atomos admin list` and the
    /// documentation say of it.
    #[must_use]
    pub const fn permits(self) -> &'static str {
        match self {
            Self::Full => {
                "everything: publishing a new version, the administrators, the vault, and every \
                 other right on every machine"
            }
            Self::Rollout => {
                "starting, pausing and advancing the rollout of signed versions and security \
                 updates"
            }
            Self::Enrol => "installing devices and admitting them",
            Self::Diagnostics => "reading the machines' state, and changing nothing",
            Self::Lock => "locking a device, and unlocking it again",
        }
    }
}

impl fmt::Display for Right {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// The machines a right is held on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every machine of the project.
    Project,
    /// The machines named.
    Machines(BTreeSet<String>),
    /// Every machine at the sites named.
    Sites(BTreeSet<String>),
}

impl Scope {
    /// Whether it covers `place`.
    #[must_use]
    pub fn covers(&self, place: Place<'_>) -> bool {
        match self {
            Self::Project => true,
            Self::Machines(machines) => machines.contains(place.machine),
            Self::Sites(sites) => place.site.is_some_and(|site| sites.contains(site)),
        }
    }

    /// As a statement writes it: nothing for the project, else `machines`
    /// or `sites` and each name, in order, each after a space.
    fn said(&self) -> String {
        let (kind, names) = match self {
            Self::Project => return String::new(),
            Self::Machines(names) => ("machines", names),
            Self::Sites(names) => ("sites", names),
        };
        names.iter().fold(format!(" {kind}"), |mut said, name| {
            said.push(' ');
            said.push_str(name);
            said
        })
    }
}

/// A machine as a scope is judged against: its name, and its site where it
/// has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place<'a> {
    /// The machine's name in the project.
    pub machine: &'a str,
    /// Its site.
    pub site: Option<&'a str>,
}

/// One right granted, and where it is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The right.
    pub right: Right,
    /// Where it is held.
    pub scope: Scope,
}

atomos_error::error! {
    /// What is wrong with a list of grants -- a right granted twice, `full`
    /// anywhere but everywhere or beside another, a right on nowhere -- and the
    /// place in the list, from nought, of the grant it is about.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// A right granted again.
        Twice(usize, Right),
        /// `full` granted on less than the whole project.
        Narrowed(usize),
        /// A right granted on no machine or site at all.
        Nowhere(usize, Right),
        /// Another right beside `full`, which holds it already.
        Beside(usize, Right),
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Twice(_, right) => write!(formatter, "{right} is granted twice: each right once, with every machine it is held on"),
            Self::Narrowed(..) => formatter.write_str("full is granted on chosen machines, and is the whole project's or nothing: grant the \
         other rights where they are wanted instead"),
            Self::Nowhere(_, right) => write!(formatter, "{right} is granted on an empty list, which is no machine"),
            Self::Beside(_, right) => write!(formatter, "{right} is granted beside full, which holds it already on every machine"),
        }
    }
}

impl Refused {
    /// The place in the list, from nought, of the grant it is about.
    #[must_use]
    pub const fn index(&self) -> usize {
        match self {
            Self::Twice(index, _)
            | Self::Narrowed(index)
            | Self::Nowhere(index, _)
            | Self::Beside(index, _) => *index,
        }
    }
}

/// Every right one administrator holds, each once and where it is held, as
/// their admission grants them: in the catalogue's order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Grants(Vec<Grant>);

impl Grants {
    /// The grants `grants` say, in the catalogue's order.
    ///
    /// # Errors
    ///
    /// [`Refused`] for a right twice, `full` on chosen machines or beside
    /// another, and a right on an empty list.
    pub fn new(mut grants: Vec<Grant>) -> Result<Self, Refused> {
        let full = grants.iter().any(|grant| grant.right == Right::Full);
        for (index, grant) in grants.iter().enumerate() {
            if grants[..index]
                .iter()
                .any(|before| before.right == grant.right)
            {
                return Err(Refused::Twice(index, grant.right));
            }
            if full && grant.right != Right::Full {
                return Err(Refused::Beside(index, grant.right));
            }
            if let Scope::Machines(names) | Scope::Sites(names) = &grant.scope {
                if !grant.right.scoped() {
                    return Err(Refused::Narrowed(index));
                }
                if names.is_empty() {
                    return Err(Refused::Nowhere(index, grant.right));
                }
            }
        }
        grants.sort_by_key(|grant| grant.right);
        Ok(Self(grants))
    }

    /// The project's owner: `full`, alone.
    #[must_use]
    pub fn full() -> Self {
        Self(vec![Grant {
            right: Right::Full,
            scope: Scope::Project,
        }])
    }

    /// Each grant, in the catalogue's order.
    pub fn iter(&self) -> impl Iterator<Item = &Grant> {
        self.0.iter()
    }

    /// Whether it grants nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether it grants `full`.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.0.iter().any(|grant| grant.right == Right::Full)
    }

    /// Whether it grants `right` on every machine of the project: `full`,
    /// or `right` held on the whole project rather than on chosen machines
    /// or sites -- what an act on the project itself, rather than on a
    /// machine, asks of a signer.
    #[must_use]
    pub fn throughout(&self, right: Right) -> bool {
        self.0.iter().any(|grant| {
            grant.right == Right::Full || (grant.right == right && grant.scope == Scope::Project)
        })
    }

    /// What it grants on `place`.
    #[must_use]
    pub fn on(&self, place: Place<'_>) -> Held {
        Held(
            self.0
                .iter()
                .filter(|grant| grant.scope.covers(place))
                .map(|grant| grant.right)
                .collect(),
        )
    }

    /// Whether the administrator these grants are a second administrator's
    /// competent co-signer of an act that uses `used` on `place` (decision
    /// 0096): they hold that right there, or `full`. Whether they are the
    /// actor, or one the actor added lately, is the velocity brake's to ask
    /// (decision 0097); this is the one question of rights it asks. An act
    /// on several machines asks it of each; one on the project itself --
    /// admitting, removing, publishing -- is `full`'s, which every place
    /// answers alike.
    #[must_use]
    pub fn cosigns(&self, used: Right, place: Place<'_>) -> bool {
        self.on(place).holds(used)
    }

    /// As an admission's statement writes them: a line each, `right: `, the
    /// right and its scope.
    #[must_use]
    pub fn said(&self) -> String {
        self.0.iter().fold(String::new(), |mut said, grant| {
            said.push_str("right: ");
            said.push_str(grant.right.word());
            said.push_str(&grant.scope.said());
            said.push('\n');
            said
        })
    }
}

/// The rights an administrator holds on one machine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Held(BTreeSet<Right>);

impl Held {
    /// Whether they hold `right` there: it, or `full`, which holds every
    /// right.
    #[must_use]
    pub fn holds(&self, right: Right) -> bool {
        self.0.contains(&Right::Full) || self.0.contains(&right)
    }

    /// Whether they hold nothing there.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Grant, Grants, Place, Refused, Right, Scope};

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn grant(right: Right, scope: Scope) -> Grant {
        Grant { right, scope }
    }

    const GW: Place<'static> = Place {
        machine: "gw",
        site: Some("berlin"),
    };

    const NAS: Place<'static> = Place {
        machine: "nas",
        site: Some("hamburg"),
    };

    #[test]
    fn every_right_reads_back_from_its_word_and_says_what_it_permits() {
        for right in Right::ALL {
            assert_eq!(Right::read(right.word()), Some(right));
            assert_eq!(right.to_string(), right.word());
            assert_ne!(right.permits(), "");
            assert_eq!(right.scoped(), right != Right::Full);
        }
        assert_eq!(Right::read("owner"), None);
        assert_eq!(Right::read("Full"), None);
        assert_eq!(
            Right::ALL.map(Right::word),
            ["full", "rollout", "enrol", "diagnostics", "lock"]
        );
    }

    /// The rights a page's table of the catalogue lists, in its order, each
    /// with whether the page says the code has it: the first table after
    /// `heading` whose first column is `Right`, each row's first cell the
    /// right's word and its last `yes`, or `no: ` and what decided it and
    /// what builds it.
    fn catalogue_listed(page: &str, heading: &str) -> Vec<(String, bool)> {
        let (_, below) = page.split_once(heading).expect("the page has the heading");
        below
            .lines()
            .skip_while(|line| !line.starts_with("| Right |"))
            .skip(2)
            .take_while(|line| line.starts_with('|'))
            .map(|row| {
                let cells: Vec<&str> = row.trim_matches('|').split('|').map(str::trim).collect();
                let word = cells.first().expect("a first cell");
                let built = *cells.last().expect("a last cell");
                assert!(word.starts_with('`') && word.ends_with('`'), "{row}");
                assert!(built == "yes" || built.starts_with("no: "), "{row}");
                (word.trim_matches('`').to_owned(), built == "yes")
            })
            .collect()
    }

    /// Decision 0456 and the manual's page on the administrators' rights
    /// list the catalogue the code has: the rights they say are built are
    /// `Right::ALL`, in its order, and every other right they list is a word
    /// the code does not read yet -- so the block that adds a right to the
    /// code says so on both pages in the same change.
    #[test]
    fn the_record_and_the_manual_list_the_catalogue_the_code_has() {
        const RECORD: &str = include_str!(
            "../../../../docs/decisions/0456-who-may-do-what-on-a-device-as-one-model.md"
        );
        const MANUAL: &str =
            include_str!("../../../../manual/src/concepts/administrators-and-rights.md");
        for (page, heading) in [
            (RECORD, "**1. The catalogue.**"),
            (MANUAL, "## Who may do what here"),
        ] {
            let listed = catalogue_listed(page, heading);
            let built: Vec<&str> = listed
                .iter()
                .filter(|(_, built)| *built)
                .map(|(word, _)| word.as_str())
                .collect();
            assert_eq!(built, Right::ALL.map(Right::word), "{heading}");
            for (word, _) in listed.iter().filter(|(_, built)| !built) {
                assert_eq!(Right::read(word), None, "{heading}: {word}");
            }
        }
    }

    #[test]
    fn a_scope_covers_its_machines_or_the_machines_at_its_sites() {
        assert!(Scope::Project.covers(GW));
        let machines = Scope::Machines(names(&["gw"]));
        assert!(machines.covers(GW) && !machines.covers(NAS));
        let sites = Scope::Sites(names(&["hamburg"]));
        assert!(sites.covers(NAS) && !sites.covers(GW));
        // A machine with no site is at none of them.
        assert!(!sites.covers(Place {
            machine: "nas",
            site: None
        }));
    }

    #[test]
    fn full_holds_every_right_everywhere_and_a_scoped_right_only_where_it_is_held() {
        let owner = Grants::full();
        assert!(owner.is_full());
        for right in Right::ALL {
            assert!(owner.on(GW).holds(right) && owner.on(NAS).holds(right));
        }
        let helpdesk = Grants::new(vec![
            grant(Right::Lock, Scope::Sites(names(&["berlin"]))),
            grant(Right::Diagnostics, Scope::Project),
        ])
        .expect("grants");
        assert!(!helpdesk.is_full());
        assert!(helpdesk.on(GW).holds(Right::Lock));
        assert!(!helpdesk.on(NAS).holds(Right::Lock));
        assert!(helpdesk.on(NAS).holds(Right::Diagnostics));
        assert!(!helpdesk.on(GW).holds(Right::Rollout));
        assert!(!helpdesk.on(GW).holds(Right::Full));
        assert!(Grants::default().on(GW).is_empty());
        assert!(!helpdesk.on(GW).is_empty());
    }

    #[test]
    fn a_cosigner_is_competent_with_the_right_used_there_or_with_full() {
        let rollout = Grants::new(vec![grant(Right::Rollout, Scope::Machines(names(&["gw"])))])
            .expect("grants");
        assert!(rollout.cosigns(Right::Rollout, GW));
        assert!(!rollout.cosigns(Right::Rollout, NAS));
        assert!(!rollout.cosigns(Right::Full, GW));
        assert!(!rollout.cosigns(Right::Lock, GW));
        assert!(Grants::full().cosigns(Right::Lock, NAS));
        assert!(Grants::full().cosigns(Right::Full, NAS));
    }

    #[test]
    fn grants_are_each_right_once_full_alone_and_everywhere_and_never_on_nothing() {
        let refused = |grants: Vec<Grant>| Grants::new(grants).expect_err("refused");
        let twice = refused(vec![
            grant(Right::Diagnostics, Scope::Project),
            grant(Right::Lock, Scope::Project),
            grant(Right::Lock, Scope::Sites(names(&["berlin"]))),
        ]);
        assert_eq!(twice, Refused::Twice(2, Right::Lock));
        assert_eq!(twice.index(), 2);
        assert_eq!(
            twice.to_string(),
            "lock is granted twice: each right once, with every machine it is held on"
        );
        let narrowed = refused(vec![grant(Right::Full, Scope::Machines(names(&["gw"])))]);
        assert_eq!(narrowed, Refused::Narrowed(0));
        assert_eq!(narrowed.index(), 0);
        assert!(
            narrowed
                .to_string()
                .starts_with("full is granted on chosen machines")
        );
        for empty in [
            Scope::Sites(BTreeSet::new()),
            Scope::Machines(BTreeSet::new()),
        ] {
            let nowhere = refused(vec![grant(Right::Lock, empty)]);
            assert_eq!(nowhere, Refused::Nowhere(0, Right::Lock));
            assert_eq!(nowhere.index(), 0);
            assert_eq!(
                nowhere.to_string(),
                "lock is granted on an empty list, which is no machine"
            );
        }
        let beside = refused(vec![
            grant(Right::Diagnostics, Scope::Project),
            grant(Right::Full, Scope::Project),
        ]);
        assert_eq!(beside, Refused::Beside(0, Right::Diagnostics));
        assert_eq!(beside.index(), 0);
        assert_eq!(
            beside.to_string(),
            "diagnostics is granted beside full, which holds it already on every machine"
        );
    }

    #[test]
    fn grants_are_said_in_the_catalogue_s_order_each_scope_s_names_in_order() {
        let grants = Grants::new(vec![
            grant(Right::Lock, Scope::Sites(names(&["hamburg", "berlin"]))),
            grant(Right::Diagnostics, Scope::Project),
            grant(Right::Rollout, Scope::Machines(names(&["nas", "gw"]))),
        ])
        .expect("grants");
        assert_eq!(
            grants.said(),
            "right: rollout machines gw nas\nright: diagnostics\nright: lock sites berlin \
             hamburg\n"
        );
        assert_eq!(
            grants.iter().map(|grant| grant.right).collect::<Vec<_>>(),
            [Right::Rollout, Right::Diagnostics, Right::Lock]
        );
        assert_eq!(Grants::full().said(), "right: full\n");
        assert!(Grants::default().is_empty() && Grants::default().said().is_empty());
    }

    /// Verifies: decision 0096. Technique: partition. Oracle: specification.
    /// Partition over where a right is granted, for an act on the project
    /// itself: `full` is every right throughout, a right on the whole
    /// project is that right throughout, and a right on named machines or
    /// sites, or another right, is none. Oracle: decision 0096.
    #[test]
    fn a_right_is_held_throughout_on_the_whole_project_or_as_full() {
        let full = Grants::full();
        assert!(Right::ALL.into_iter().all(|right| full.throughout(right)));
        let project = Grants::new(vec![grant(Right::Rollout, Scope::Project)]).expect("grants");
        assert!(project.throughout(Right::Rollout));
        assert!(!project.throughout(Right::Full));
        assert!(!project.throughout(Right::Lock));
        let sites = Grants::new(vec![grant(
            Right::Rollout,
            Scope::Sites(names(&["berlin"])),
        )])
        .expect("grants");
        assert!(!sites.throughout(Right::Rollout));
        let machines =
            Grants::new(vec![grant(Right::Lock, Scope::Machines(names(&["gw"])))]).expect("grants");
        assert!(!machines.throughout(Right::Lock));
        assert!(!Grants::default().throughout(Right::Diagnostics));
    }

    mod properties {
        //! What the catalogue promises, over any grants and any machine.

        use std::collections::BTreeSet;

        use proptest::prelude::*;

        use super::super::{Grant, Grants, Place, Right, Scope};

        const MACHINES: [&str; 3] = ["gw", "nas", "ap"];
        const SITES: [&str; 2] = ["berlin", "hamburg"];

        fn scope() -> impl Strategy<Value = Scope> {
            prop_oneof![
                Just(Scope::Project),
                proptest::sample::subsequence(MACHINES.to_vec(), 0..=3).prop_map(|names| {
                    Scope::Machines(names.into_iter().map(str::to_owned).collect())
                }),
                proptest::sample::subsequence(SITES.to_vec(), 0..=2).prop_map(|names| {
                    Scope::Sites(names.into_iter().map(str::to_owned).collect())
                }),
            ]
        }

        fn grants() -> impl Strategy<Value = Vec<Grant>> {
            proptest::collection::vec(
                (proptest::sample::select(Right::ALL.to_vec()), scope())
                    .prop_map(|(right, scope)| Grant { right, scope }),
                0..6,
            )
        }

        fn place() -> impl Strategy<Value = (usize, Option<usize>)> {
            (0..MACHINES.len(), proptest::option::of(0..SITES.len()))
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn what_is_held_somewhere_is_granted_there_and_full_is_everything(
                written in grants(),
                (machine, site) in place(),
            ) {
                let place = Place { machine: MACHINES[machine], site: site.map(|site| SITES[site]) };
                let read = Grants::new(written.clone());
                if let Err(refused) = &read {
                    prop_assert!(refused.index() < written.len());
                }
                let Ok(read) = read else {
                    // Refused only for a right twice, full narrowed or
                    // beside another, or a right on nothing -- at a grant
                    // of the list.
                    let rights: BTreeSet<Right> = written.iter().map(|grant| grant.right).collect();
                    let empty = written.iter().any(|grant| matches!(
                        &grant.scope,
                        Scope::Machines(names) | Scope::Sites(names) if names.is_empty()
                    ));
                    let narrowed = written.iter().any(|grant| {
                        grant.right == Right::Full && grant.scope != Scope::Project
                    });
                    prop_assert!(
                        rights.len() < written.len()
                            || empty
                            || narrowed
                            || (rights.contains(&Right::Full) && rights.len() > 1)
                    );
                    return Ok(());
                };
                let held = read.on(place);
                for right in Right::ALL {
                    let granted_here = read.iter().any(|grant| {
                        (grant.right == right || grant.right == Right::Full)
                            && grant.scope.covers(place)
                    });
                    prop_assert_eq!(held.holds(right), granted_here);
                    prop_assert_eq!(read.cosigns(right, place), granted_here);
                }
                prop_assert_eq!(read.is_full(), held.holds(Right::Full));
                // The statement is one line a grant, in the catalogue's order.
                let said = read.said();
                prop_assert_eq!(said.lines().count(), read.iter().count());
                let order: Vec<Right> = read.iter().map(|grant| grant.right).collect();
                let mut sorted = order.clone();
                sorted.sort();
                prop_assert_eq!(order, sorted);
            }
        }
    }
}
