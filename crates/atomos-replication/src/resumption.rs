// SPDX-License-Identifier: Apache-2.0

//! Whether a home resumes a send a copy's receive was cut short in: the
//! scope of a resume token (replication-review §3.11, catch 7).
//!
//! A first whole send of a large volume to another site takes a day over
//! a slow link (a terabyte at 100 Mbit/s), and a cut would begin it again.
//! OpenZFS's receiver keeps what it received, and a token naming where it
//! stands; a sender handed the token sends the rest (`zfs send -t`). The
//! token is the receiver's word, so the sender reads it and holds it to its
//! scope before it sends anything ([`resumable`]):
//!
//! - **only on the path to another site** ([`Scope::OtherSite`]): within a
//!   site, and at the hub, a cut send is sent again from the same base,
//!   which is short; a token there is one more input a sender would trust
//!   (roadmap M10.24 as changed 2026-12-20);
//! - **only of the scope's volume**: the dataset the token names is the
//!   one the volume is on here, and nothing else on the machine;
//! - **only of what the home lists**: the snapshot the token resumes is
//!   one it lists, by name and GUID, and the base it goes on from, where it
//!   names one, is a snapshot or a bookmark it lists;
//! - **only raw**: the token says the stream was raw. The endpoint's
//!   account holds `send:encrypted` alone, under which the kernel refuses
//!   any stream but a raw one whatever a token says (OpenZFS #14153); the
//!   check is kept beside it, so that the scope says itself what it allows.
//!
//! What the token says is read by `atomos_config::schema::backup`'s reader
//! of it, which hands it here as a [`Resumption`].

use crate::interval::Scope;

/// What a resume token says of the send it resumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resumption<'a> {
    /// The dataset whose snapshot is sent, as the sender names it: the
    /// token's `toname` before its `@`.
    pub dataset: &'a str,
    /// The snapshot's name, after the `@`.
    pub snapshot: &'a str,
    /// The snapshot's GUID: the token's `toguid`.
    pub to: u64,
    /// The GUID the stream goes on from: the token's `fromguid`, none for a
    /// whole stream.
    pub from: Option<u64>,
    /// Whether the stream was raw: the token's `rawok`.
    pub raw: bool,
}

/// What the home serves of the scope's volume: the dataset it is on here,
/// and what it lists of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Served<'a> {
    /// The dataset the volume is on, on this machine.
    pub dataset: &'a str,
    /// Its snapshots the home lists, each by name and GUID.
    pub snapshots: &'a [(&'a str, u64)],
    /// The GUIDs of its bookmarks the home lists.
    pub bookmarks: &'a [u64],
}

atomos_error::error! {
    /// Why a token is not honoured.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unresumed {
        /// The copy is in the home's own site -- or the client no copy at
        /// all, as the hub, whose scope admits no resumption before this is
        /// asked.
        #[error("a send is resumed only for a copy at another site: send it again from its base")]
        InSite,
        /// The token's stream was no raw one.
        #[error("the token resumes a stream that was not raw, which no copy is sent")]
        Plain,
        /// The token names another dataset than the scope's volume's.
        #[error("the token names {named}, which is not the volume's dataset {served}")]
        Dataset {
            /// What the token names.
            named: String,
            /// The volume's dataset here.
            served: String,
        },
        /// The snapshot the token resumes is not one the home lists.
        #[error("the token resumes {snapshot} with GUID {guid}, which the home does not list")]
        Target {
            /// The snapshot's name the token says.
            snapshot: String,
            /// Its GUID the token says.
            guid: u64,
        },
        /// The base the token goes on from is not one the home lists.
        #[error(
            "the token goes on from GUID {0}, which the home lists neither as a snapshot nor as a bookmark"
        )]
        Base(u64),
    }
}

/// Whether the home resumes the send `token` names for a copy in `scope`,
/// serving `served`.
///
/// # Errors
///
/// [`Unresumed`], the first fault in the order the module states.
pub fn resumable(
    scope: Scope,
    token: &Resumption<'_>,
    served: &Served<'_>,
) -> Result<(), Unresumed> {
    if scope != Scope::OtherSite {
        return Err(Unresumed::InSite);
    }
    if !token.raw {
        return Err(Unresumed::Plain);
    }
    if token.dataset != served.dataset {
        return Err(Unresumed::Dataset {
            named: token.dataset.to_owned(),
            served: served.dataset.to_owned(),
        });
    }
    if !served.snapshots.contains(&(token.snapshot, token.to)) {
        return Err(Unresumed::Target {
            snapshot: token.snapshot.to_owned(),
            guid: token.to,
        });
    }
    match token.from {
        Some(from)
            if !served.snapshots.iter().any(|&(_, guid)| guid == from)
                && !served.bookmarks.contains(&from) =>
        {
            Err(Unresumed::Base(from))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{Resumption, Served, Unresumed, resumable};
    use crate::interval::Scope;

    /// The volume's dataset on the home, as the tests serve it.
    const DATASET: &str = "data/atomos-volumes/forgejo";

    /// What the home serves: two snapshots and a bookmark of a third.
    const SERVED: Served<'static> = Served {
        dataset: DATASET,
        snapshots: &[
            ("atomos-20261222T183000Z", 41),
            ("atomos-20261222T183500Z", 42),
        ],
        bookmarks: &[40],
    };

    /// A token resuming the send of `snapshot` with GUID `to` from `from`.
    fn token<'a>(
        dataset: &'a str,
        snapshot: &'a str,
        to: u64,
        from: Option<u64>,
        raw: bool,
    ) -> Resumption<'a> {
        Resumption {
            dataset,
            snapshot,
            to,
            from,
            raw,
        }
    }

    /// Verifies: REQ-BACKUP-185. Technique: combinatorial, every pairing
    /// of the four inputs the scope rests on -- (another site, the site) x
    /// (the volume's dataset, another) x (a listed target, an unlisted one)
    /// x (raw, plain), all 16. Oracle: specification, replication-review
    /// §3.11 catch 7 -- only a raw token of the scope's volume, of what the
    /// home lists, on the path to another site, is honoured.
    #[test]
    fn a_token_is_honoured_only_within_its_scope_on_the_path_to_another_site() {
        for scope in [Scope::OtherSite, Scope::Site] {
            for dataset in [DATASET, "data/atomos-volumes/other"] {
                for (snapshot, to) in [
                    ("atomos-20261222T183500Z", 42),
                    ("atomos-20261222T183500Z", 43),
                ] {
                    for raw in [true, false] {
                        let honoured =
                            resumable(scope, &token(dataset, snapshot, to, Some(41), raw), &SERVED);
                        let within =
                            scope == Scope::OtherSite && dataset == DATASET && to == 42 && raw;
                        assert_eq!(
                            honoured.is_ok(),
                            within,
                            "{scope:?} {dataset} {to} {raw}: {honoured:?}"
                        );
                    }
                }
            }
        }
    }

    /// Verifies: REQ-BACKUP-185. Technique: partition, each fault alone,
    /// then two at once to show the order. Oracle: specification, the
    /// order [`resumable`] states.
    #[test]
    fn each_refusal_names_what_is_out_of_the_scope_in_the_order_it_is_checked() {
        let within = token(DATASET, "atomos-20261222T183500Z", 42, Some(41), true);
        assert_eq!(resumable(Scope::OtherSite, &within, &SERVED), Ok(()));
        assert_eq!(
            resumable(Scope::Site, &within, &SERVED),
            Err(Unresumed::InSite)
        );
        assert_eq!(
            resumable(
                Scope::Site,
                &Resumption {
                    raw: false,
                    ..within
                },
                &SERVED
            ),
            Err(Unresumed::InSite)
        );
        assert_eq!(
            resumable(
                Scope::OtherSite,
                &Resumption {
                    raw: false,
                    ..within
                },
                &SERVED
            ),
            Err(Unresumed::Plain)
        );
        assert_eq!(
            resumable(
                Scope::OtherSite,
                &Resumption {
                    dataset: "data/other",
                    ..within
                },
                &SERVED
            ),
            Err(Unresumed::Dataset {
                named: "data/other".to_owned(),
                served: DATASET.to_owned()
            })
        );
        // The right GUID under another snapshot's name is no listed target.
        assert_eq!(
            resumable(
                Scope::OtherSite,
                &Resumption {
                    snapshot: "atomos-20261222T183000Z",
                    ..within
                },
                &SERVED
            ),
            Err(Unresumed::Target {
                snapshot: "atomos-20261222T183000Z".to_owned(),
                guid: 42
            })
        );
        assert_eq!(
            resumable(
                Scope::OtherSite,
                &Resumption {
                    from: Some(39),
                    ..within
                },
                &SERVED
            ),
            Err(Unresumed::Base(39))
        );
    }

    /// Verifies: REQ-BACKUP-185. Technique: partition of the base -- none,
    /// a snapshot, a bookmark. Oracle: specification, catch 7 -- its GUIDs
    /// are snapshots or bookmarks the sender lists.
    #[test]
    fn a_whole_send_or_one_from_a_bookmark_is_resumed() {
        let whole = token(DATASET, "atomos-20261222T183000Z", 41, None, true);
        assert_eq!(resumable(Scope::OtherSite, &whole, &SERVED), Ok(()));
        let marked = token(DATASET, "atomos-20261222T183500Z", 42, Some(40), true);
        assert_eq!(resumable(Scope::OtherSite, &marked, &SERVED), Ok(()));
    }

    /// Verifies: REQ-BACKUP-185. Technique: partition, each refusal once.
    /// Oracle: specification -- a refusal says what the sender does
    /// instead, or what is out of the scope.
    #[test]
    fn every_refusal_says_what_the_sender_does_instead_or_what_is_wrong() {
        assert_eq!(
            Unresumed::InSite.to_string(),
            "a send is resumed only for a copy at another site: send it again from its base"
        );
        assert_eq!(
            Unresumed::Plain.to_string(),
            "the token resumes a stream that was not raw, which no copy is sent"
        );
        assert_eq!(
            Unresumed::Base(39).to_string(),
            "the token goes on from GUID 39, which the home lists neither as a snapshot nor as a bookmark"
        );
        assert_eq!(
            Unresumed::Dataset {
                named: "data/other".to_owned(),
                served: DATASET.to_owned()
            }
            .to_string(),
            "the token names data/other, which is not the volume's dataset data/atomos-volumes/forgejo"
        );
        assert_eq!(
            Unresumed::Target {
                snapshot: "atomos-20261222T183000Z".to_owned(),
                guid: 42
            }
            .to_string(),
            "the token resumes atomos-20261222T183000Z with GUID 42, which the home does not list"
        );
    }
}
