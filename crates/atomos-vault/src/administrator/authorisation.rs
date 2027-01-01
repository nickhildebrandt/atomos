// SPDX-License-Identifier: Apache-2.0

//! Whether a key signs for the project (decision 0096): the one
//! authorisation every command that signs in the project's name asks -- an
//! administrator's approval, the manifest that proves a build's version, a
//! version published to a machine, and every change of the administrators
//! and of whom the vault is encrypted to.
//!
//! Three questions, in this order, of the project's admitted
//! administrators: whose the key is ([`Refusal::NotAdmitted`]), whether
//! their admission grants the right the act uses on the whole project
//! ([`Refusal::LacksRight`]), and whether the key signs on the day it is
//! asked to ([`Refusal::Expired`], Q-389). The day is the caller's, so that
//! every command counts it from one clock, [`Day::today`], and a test from
//! the day it names.
//!
//! It judges an offline signature right: the holder of a private key, held
//! to the project's own list on a day. Who may call a service on a machine
//! -- a local process, judged by its peer's credentials -- is
//! `atomos-peer`'s admission, and shares nothing with it but the word.

use super::rights::{Grants, Right};
use super::{Administrator, Day, Error, PublicKey};

/// An administrator the project admits, as an authorisation reads them:
/// the record of their key, and the rights their admission grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// Their key's record: their name, the key, and its days.
    pub administrator: Administrator,
    /// The rights their admission grants, and where.
    pub rights: Grants,
}

impl Admitted {
    /// An owner the project lists as one -- admitted with `full`, which is
    /// what a list of owners says of each of them, as a machine's image
    /// lists the administrators whose signatures it takes (decision 0096).
    #[must_use]
    pub fn owner(administrator: Administrator) -> Self {
        Self {
            administrator,
            rights: Grants::full(),
        }
    }
}

atomos_error::error! {
    /// Why a key does not sign for the project.
    #[derive(Debug)]
    pub enum Refusal {
        /// No administrator the project admits holds the key.
        #[error("the key {fingerprint} is no administrator's the project admits")]
        NotAdmitted {
            /// The key's fingerprint.
            fingerprint: String,
        },

        /// The administrator holding it is not granted the right on the whole
        /// project.
        #[error(
            "{name} holds no `{right}` on the whole project, and signing this is `{right}`'s \
             (decision 0096)"
        )]
        LacksRight {
            /// The administrator.
            name: String,
            /// The right the act uses.
            right: Right,
        },

        /// The administrator's key does not sign on the day: before the day it
        /// was made, or from the day it expires (Q-389). The key's own refusal,
        /// [`Error::Expired`], is the source and says its days.
        #[error("{name} is admitted, and their key does not sign on the day it is asked to")]
        Expired {
            /// The administrator.
            name: String,
            /// Why the key does not sign on the day: [`Error::Expired`].
            #[source]
            expired: Error,
        },
    }
}

/// The administrator among `admitted` whose key `key` is, where their
/// admission grants `right` on the whole project and their key signs on
/// `day`: what signing for the project in that right takes.
///
/// # Errors
///
/// [`Refusal::NotAdmitted`] for a key none of them holds,
/// [`Refusal::LacksRight`] for one whose holder is not granted `right` on
/// every machine of the project, and [`Refusal::Expired`] for one that does
/// not sign on `day`: before the day it was made, or from the day it
/// expires.
pub fn signing_administrator<'a>(
    key: &PublicKey,
    admitted: &'a [Admitted],
    right: Right,
    day: Day,
) -> Result<&'a Administrator, Refusal> {
    let holder = admitted
        .iter()
        .find(|each| each.administrator.key == *key)
        .ok_or_else(|| Refusal::NotAdmitted {
            fingerprint: key.fingerprint(),
        })?;
    if !holder.rights.throughout(right) {
        return Err(Refusal::LacksRight {
            name: holder.administrator.name.clone(),
            right,
        });
    }
    let administrator = &holder.administrator;
    administrator
        .signs_on(day)
        .map_err(|expired| Refusal::Expired {
            name: administrator.name.clone(),
            expired,
        })?;
    Ok(administrator)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{Admitted, Refusal, signing_administrator};
    use crate::administrator::rights::{Grant, Grants, Right, Scope};
    use crate::administrator::{Administrator, Day, Error, PrivateKey, PublicKey};

    fn day(written: &str) -> Day {
        written.parse().expect("a day")
    }

    fn key() -> PublicKey {
        PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key")
    }

    /// `name`'s entry, its key good from 2026-12-12 to the day before
    /// 2027-12-12, granted `rights`.
    fn admitted(name: &str, rights: Grants) -> Admitted {
        Admitted {
            administrator: Administrator {
                name: name.to_owned(),
                key: key(),
                created: day("2026-12-12"),
                expires: day("2027-12-12"),
            },
            rights,
        }
    }

    fn granted(grants: Vec<Grant>) -> Grants {
        Grants::new(grants).expect("grants the catalogue takes")
    }

    /// Verifies: decision 0096, decision 0060. Technique: partition. Oracle: specification.
    /// Partition over the three refusals and the one admission: an owner
    /// signs `full`; a key nobody holds, one whose holder holds `rollout`
    /// alone, and the owner's on a day past its days are each refused with
    /// their own refusal. Oracle: decision 0096 (`full` alone signs for the
    /// project) and Q-389 (an expired key signs nothing new).
    #[test]
    fn a_key_signs_for_the_project_only_where_its_holder_is_admitted_to_the_right_on_its_day() {
        let owner = admitted("nick", Grants::full());
        let rollout = admitted(
            "anna",
            granted(vec![Grant {
                right: Right::Rollout,
                scope: Scope::Project,
            }]),
        );
        let list = [owner.clone(), rollout.clone()];
        let today = day("2027-01-05");

        let signer = signing_administrator(&owner.administrator.key, &list, Right::Full, today)
            .expect("the owner signs");
        assert_eq!(signer, &owner.administrator);

        let stranger = key();
        match signing_administrator(&stranger, &list, Right::Full, today) {
            Err(Refusal::NotAdmitted { fingerprint }) => {
                assert_eq!(fingerprint, stranger.fingerprint());
            }
            other => panic!("not refused as unadmitted: {other:?}"),
        }

        match signing_administrator(&rollout.administrator.key, &list, Right::Full, today) {
            Err(Refusal::LacksRight { name, right }) => {
                assert_eq!((name.as_str(), right), ("anna", Right::Full));
            }
            other => panic!("not refused for the right: {other:?}"),
        }

        let later = day("2028-01-05");
        match signing_administrator(&owner.administrator.key, &list, Right::Full, later) {
            Err(Refusal::Expired {
                name,
                expired: Error::Expired { day, .. },
            }) => {
                assert_eq!((name.as_str(), day), ("nick", later));
            }
            other => panic!("not refused as expired: {other:?}"),
        }
    }

    /// Verifies: decision 0060. Technique: example. Oracle: specification.
    /// An expired key's refusal carries the key's own refusal as its source,
    /// and the chain says the key's days once: the authorisation names whose
    /// key it is, [`Error::Expired`] says from when to when it signs. Oracle:
    /// `Administrator::signs_on` on the same day, compared as text.
    #[test]
    fn an_expired_key_s_refusal_carries_the_key_s_own_refusal_as_its_source() {
        let owner = admitted("nick", Grants::full());
        let list = [owner.clone()];
        let later = day("2028-01-05");
        let refused = signing_administrator(&owner.administrator.key, &list, Right::Full, later)
            .expect_err("an expired key does not sign");
        let own = owner
            .administrator
            .signs_on(later)
            .expect_err("the key itself refuses the day");
        let source = std::error::Error::source(&refused).expect("the key's refusal as source");
        assert_eq!(source.to_string(), own.to_string());
        let said = atomos_error::said(&refused);
        assert_eq!(
            said.matches("to the day before 2027-12-12").count(),
            1,
            "{said}"
        );
        assert!(said.starts_with("nick is admitted"), "{said}");
    }

    /// Verifies: decision 0060. Technique: boundary value. Oracle: specification.
    /// Boundary values on the key's days: the day it was made and the last
    /// day before it expires sign, the day before it was made and the day
    /// it expires -- the day an appointment ends -- do not. Oracle: Q-389,
    /// a key signs from `created` to the day before `expires`.
    #[test]
    fn a_key_signs_from_the_day_it_was_made_to_the_day_before_it_expires() {
        let owner = admitted("nick", Grants::full());
        let list = [owner.clone()];
        let signs = |on: &str| {
            signing_administrator(&owner.administrator.key, &list, Right::Full, day(on)).is_ok()
        };
        assert!(signs("2026-12-12"), "the day it was made");
        assert!(signs("2027-12-11"), "the last day before it expires");
        assert!(!signs("2026-12-11"), "the day before it was made");
        assert!(!signs("2027-12-12"), "the day it expires");
    }

    /// Verifies: decision 0096. Technique: partition. Oracle: specification.
    /// Partition over where a right is granted: on the whole project it
    /// signs for the project, on named machines or sites it does not, and
    /// `full` signs for every right. Oracle: decision 0096, an act on the
    /// project itself is `full`'s or the right's on every machine.
    #[test]
    fn a_right_held_on_chosen_machines_signs_nothing_for_the_whole_project() {
        let named = |scope: Scope| {
            admitted(
                "anna",
                granted(vec![Grant {
                    right: Right::Rollout,
                    scope,
                }]),
            )
        };
        let today = day("2027-01-05");
        let signs = |entry: &Admitted, right: Right| {
            signing_administrator(
                &entry.administrator.key,
                std::slice::from_ref(entry),
                right,
                today,
            )
            .is_ok()
        };
        assert!(signs(&named(Scope::Project), Right::Rollout));
        let machines = Scope::Machines(BTreeSet::from(["gw".to_owned()]));
        assert!(!signs(&named(machines), Right::Rollout));
        let sites = Scope::Sites(BTreeSet::from(["berlin".to_owned()]));
        assert!(!signs(&named(sites), Right::Rollout));
        let owner = admitted("nick", Grants::full());
        for right in Right::ALL {
            assert!(signs(&owner, right), "full holds {right}");
        }
    }

    /// Verifies: decision 0096. Technique: example. Oracle: specification.
    /// An owner as a machine's image lists one is admitted with `full`, and
    /// nothing beside it. Oracle: decision 0096, the image lists the
    /// project's owners.
    #[test]
    fn an_owner_a_list_names_is_admitted_with_full_alone() {
        let entry = admitted("nick", Grants::default());
        let owner = Admitted::owner(entry.administrator.clone());
        assert_eq!(owner.administrator, entry.administrator);
        assert_eq!(owner.rights, Grants::full());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0096, decision 0060. Technique: property. Oracle: specification.
        /// Property: whatever the list, the day and the right asked, a key
        /// is admitted exactly where the specification's three conditions
        /// all hold of its holder -- listed, granted the right on the whole
        /// project or `full`, and the day within its days -- and the refusal
        /// otherwise names the first that fails. Oracle: decision 0096 and
        /// Q-389, restated as a predicate over the generated list.
        #[test]
        fn the_authorisation_is_the_conjunction_of_its_three_conditions(
            holders in proptest::collection::vec(
                (proptest::option::of(0_usize..5), any::<bool>(), 0_i64..400),
                1..5,
            ),
            asked in 0_usize..5,
            offset in -10_i64..420,
            stranger in any::<bool>(),
        ) {
            let created = day("2026-12-12");
            let list: Vec<Admitted> = holders
                .iter()
                .enumerate()
                .map(|(index, (right, project_wide, length))| {
                    let rights = match right {
                        None => Grants::full(),
                        Some(index) => {
                            let right = Right::ALL[1 + index % 4];
                            let scope = if *project_wide {
                                Scope::Project
                            } else {
                                Scope::Sites(BTreeSet::from(["berlin".to_owned()]))
                            };
                            granted(vec![Grant { right, scope }])
                        }
                    };
                    Admitted {
                        administrator: Administrator {
                            name: format!("admin{index}"),
                            key: key(),
                            created,
                            expires: created.days_later(1 + length),
                        },
                        rights,
                    }
                })
                .collect();
            let right = Right::ALL[asked];
            let on = created.days_later(offset);
            let holder = list.first().filter(|_| !stranger);
            let asked_key = holder.map_or_else(key, |holder| holder.administrator.key.clone());
            let judged = signing_administrator(&asked_key, &list, right, on);
            match holder {
                None => prop_assert!(
                    matches!(judged, Err(Refusal::NotAdmitted { .. })),
                    "{judged:?}"
                ),
                Some(holder) => {
                    // From the generator's own table, never from the grants'
                    // methods: the first holder was generated `full`, or
                    // granted one right on the project or at one site.
                    let (generated, project_wide, _) = holders[0];
                    let granted = match generated {
                        None => true,
                        Some(index) => Right::ALL[1 + index % 4] == right && project_wide,
                    };
                    let within = holder.administrator.created <= on
                        && on < holder.administrator.expires;
                    match (granted, within) {
                        (false, _) => prop_assert!(
                            matches!(judged, Err(Refusal::LacksRight { .. })),
                            "{judged:?}"
                        ),
                        (true, false) => prop_assert!(
                            matches!(judged, Err(Refusal::Expired { .. })),
                            "{judged:?}"
                        ),
                        (true, true) => prop_assert_eq!(
                            judged.ok(),
                            Some(&holder.administrator)
                        ),
                    }
                }
            }
        }
    }
}
