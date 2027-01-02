// SPDX-License-Identifier: Apache-2.0

//! A change of etcd's voter set, proposed in one place ([`proposed`]):
//! a learner added, a learner promoted, a member removed -- one change a
//! proposal, and the next only once every member has applied the one
//! before (the sites' agreement group's rule 4, decision 0081 as amended
//! 2026-12-31; D-20261229-2152-7).
//!
//! **Why every member, and not a quorum.** etcd's raft applies a voter-set
//! change when it is committed, and a follower that crashes between two
//! changes in a row can come back with a configuration the leader no
//! longer has (etcd-io/raft#558, open when this was written: "Yes, I see.
//! It's a valid bug."). A change proposed only once every member's applied
//! index has reached the committed index the proposer read after the
//! change before it never meets a member between two changes. The member
//! the change removes is the one not waited for: it leaves with the
//! change, and after its unplanned loss it would hold every change for
//! ever ([`Change::Removed`]).
//!
//! What a member says of itself is etcd's `Status`
//! (`etcdctl endpoint status`'s question, `POST /v3/maintenance/status`):
//! its committed index (`raftIndex`) and its applied index
//! (`raftAppliedIndex`), read by [`crate::answers::status`]. Each member
//! is asked at its own client address, as the member list names it
//! ([`crate::answers::listed`]); the committed index is the leader's, as
//! its own status says it -- a follower that lags would name less, and
//! hold the others to too little.
//!
//! **One proposer at a time.** Every member proposes from its own machine
//! -- a start that joins, a promotion, a takeover -- and two that read the
//! same committed index at once would each find every member caught up,
//! and propose two changes back to back. So a change is proposed only
//! once its proposer holds the group's claim ([`CLAIM`]): a key put by one
//! compare-and-swap, holding the member list the change was claimed over
//! ([`over`]), under a lease of [`CLAIMED_FOR`]. A second proposer that
//! finds the claim over the list it read waits -- the change claimed has
//! not reached the list yet --; one whose swap loses waits; one that finds
//! the list moved on swaps it. A claimant that stops before its change is
//! made holds the others no longer than its lease.

use std::collections::BTreeMap;

use crate::answers::{Listed, Status, Transacted};
use crate::{Error, Expected};

/// The group's claim of the next voter-set change: the key a proposer
/// swaps in before it proposes, holding the member list it claimed over.
pub const CLAIM: &str = "/atomos/sites/voters/claim";

/// How long a claim stands, in seconds: past the longest a change takes to
/// be answered (`atomos_http_agent::policy::QUORUM`'s ten seconds) many
/// times over, and short enough that a claimant gone holds the next change
/// for a minute at most.
pub const CLAIMED_FOR: u64 = 60;

/// One change of the voter set: what [`proposed`] proposes, one at a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A learner added, at these peer addresses: a member that receives the
    /// log and counts for no quorum until it is promoted.
    Learner {
        /// Its peer addresses, one for each path to it.
        peers: Vec<String>,
    },
    /// The learner of this ID promoted to a voter: etcd refuses it until
    /// the learner's log has caught up with the leader's.
    Promoted(u64),
    /// The member of this ID removed.
    Removed(u64),
}

impl Change {
    /// The member the change removes, which leaves with it and is not
    /// waited for.
    #[must_use]
    pub fn leaving(&self) -> Option<u64> {
        match self {
            Self::Removed(id) => Some(*id),
            Self::Learner { .. } | Self::Promoted(_) => None,
        }
    }
}

impl std::fmt::Display for Change {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Learner { peers } => {
                write!(formatter, "a learner added at {}", peers.join(", "))
            }
            Self::Promoted(id) => write!(formatter, "the learner {id:x} promoted"),
            Self::Removed(id) => write!(formatter, "the member {id:x} removed"),
        }
    }
}

atomos_error::error! {
    /// Why a change was not proposed: a member that has not applied what the
    /// proposer knows committed, or did not say what it applied.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Held {
        /// A member applied less than the committed index.
        #[error(
            "{change} is held: the member {member:x} has applied {applied} of the {committed} entries \
             committed, and a change waits until every member applied the one before (etcd-io/raft#558)"
        )]
        Lagging {
            /// The change held.
            change: String,
            /// The member, by its ID.
            member: u64,
            /// What it applied.
            applied: u64,
            /// What the proposer read committed.
            committed: u64,
        },
        /// A member did not answer what it applied.
        #[error(
            "{change} is held: the member {member:x} did not say what it applied ({why}), and a change \
             waits until every member applied the one before (etcd-io/raft#558)"
        )]
        Unanswered {
            /// The change held.
            change: String,
            /// The member, by its ID.
            member: u64,
            /// Why it did not.
            why: String,
        },
        /// The member asked named no index committed: nothing to hold the
        /// others to.
        #[error(
            "{change} is held: the member asked named no index committed, and a change waits until \
             every member applied the one before (etcd-io/raft#558)"
        )]
        Unindexed {
            /// The change held.
            change: String,
        },
        /// The group has no leader the member list names, whose committed
        /// index the others are held to.
        #[error(
            "{change} is held: the group names no leader among its members, whose committed index \
             every member must have applied (etcd-io/raft#558)"
        )]
        Leaderless {
            /// The change held.
            change: String,
        },
        /// Another proposer's change was claimed over the members as they
        /// are, and has not reached them yet.
        #[error(
            "{change} is held: another change was claimed over the members as they are and is not made \
             yet -- one change at a time (etcd-io/raft#558)"
        )]
        Claimed {
            /// The change held.
            change: String,
        },
        /// The members changed between their listing and the claim's being
        /// taken: what rule 4 read of them is another list's.
        #[error(
            "{change} is held: the members changed while it was claimed -- one change at a time \
             (etcd-io/raft#558)"
        )]
        Moved {
            /// The change held.
            change: String,
        },
        /// Another proposer swapped the claim first.
        #[error(
            "{change} is held: another proposer claimed the next change first -- one change at a time \
             (etcd-io/raft#558)"
        )]
        Raced {
            /// The change held.
            change: String,
        },
    }
}

/// Whether `change` may be proposed now, by rule 4: every member of
/// `members` but the one it removes has applied `committed` -- the index
/// the proposer read committed now, which covers every change it saw
/// applied before -- as `applied` says, each member's own answer or why
/// it gave none.
///
/// # Errors
///
/// [`Held`], naming the first member, by its ID, that holds it.
pub fn proposable(
    change: &Change,
    members: &[Listed],
    committed: u64,
    applied: &BTreeMap<u64, Result<u64, String>>,
) -> Result<(), Held> {
    if committed == 0 {
        return Err(Held::Unindexed {
            change: change.to_string(),
        });
    }
    let leaving = change.leaving();
    for member in members
        .iter()
        .filter(|member| Some(member.id) != leaving && started(member))
    {
        match applied.get(&member.id) {
            Some(Ok(applied)) if *applied >= committed => {}
            Some(Ok(applied)) => {
                return Err(Held::Lagging {
                    change: change.to_string(),
                    member: member.id,
                    applied: *applied,
                    committed,
                });
            }
            Some(Err(why)) => {
                return Err(Held::Unanswered {
                    change: change.to_string(),
                    member: member.id,
                    why: why.clone(),
                });
            }
            None => {
                return Err(Held::Unanswered {
                    change: change.to_string(),
                    member: member.id,
                    why: "it was not asked".to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// What a voter-set change is proposed through: the member it is asked of,
/// and every member at its own client address.
pub trait Voters {
    /// Every member, as the member asked lists them, with its addresses.
    ///
    /// # Errors
    ///
    /// Why it did not list them.
    fn listed(&self) -> Result<Vec<Listed>, Error>;

    /// What the member asked says of itself.
    ///
    /// # Errors
    ///
    /// Why it did not say it.
    fn status(&self) -> Result<Status, Error>;

    /// What `member` says of itself, asked at its own client addresses.
    ///
    /// # Errors
    ///
    /// Why it did not say it.
    fn status_of(&self, member: &Listed) -> Result<Status, Error>;

    /// The group's claim ([`CLAIM`]) put, holding `claim`, under a lease
    /// of [`CLAIMED_FOR`] seconds, where it is as `expected`: what the
    /// compare-and-swap came to, the claim it found where it did not hold.
    ///
    /// # Errors
    ///
    /// Why the lease or the swap was not answered.
    fn claimed(&self, expected: &Expected, claim: &[u8]) -> Result<Transacted, Error>;

    /// The group's claim taken away where it still holds `claim`: given
    /// back by a proposer that does not propose after all.
    ///
    /// # Errors
    ///
    /// Why the swap was not answered.
    fn released(&self, claim: &[u8]) -> Result<Transacted, Error>;

    /// `change` proposed to the member asked: the members it lists after
    /// it applied it.
    ///
    /// # Errors
    ///
    /// Why etcd refused it, or its answer was not read.
    fn changed(&self, change: &Change) -> Result<Vec<Listed>, Error>;
}

atomos_error::error! {
    /// Why a change was not made.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unchanged {
        /// Rule 4 holds it.
        #[error(transparent)]
        Held(#[from] Held),
        /// etcd did not list its members, say its status, or take the change.
        #[error(transparent)]
        Etcd(#[from] Error),
    }
}

/// `change` proposed through `voters`, the one place a voter-set change of
/// the sites' agreement group is proposed: the members listed, the group's
/// claim taken over them (`claim`) -- before anything rule 4 reads, so
/// that no other proposer's change is made between the reading and the
/// proposal --, then the index the leader holds committed read, every
/// member asked what it applied and the members listed again
/// (`checked`); the change proposed only where [`proposable`] says so and
/// the members are those it was claimed over, the claim given back
/// otherwise -- and where etcd refuses the change, which it did not make
/// (a status below 500: a time-out or a lost leader, said as 503, may be
/// made yet).
/// The members etcd lists after it.
///
/// # Errors
///
/// [`Unchanged::Held`] where a member has not applied what is committed,
/// the group names no leader, another proposer holds the claim, or the
/// members moved on while it was taken;
/// [`Unchanged::Etcd`] where etcd did not answer or refused the change.
pub fn proposed(voters: &impl Voters, change: &Change) -> Result<Vec<Listed>, Unchanged> {
    let members = voters.listed()?;
    let over = claim(voters, &members, change)?;
    if let Err(why) = checked(voters, &members, change) {
        // The claim given back, so that the next try -- this proposer's
        // or another's -- need not wait out its lease; one not given back
        // ends with its lease.
        let _ = voters.released(&over);
        return Err(why);
    }
    match voters.changed(change) {
        // Refused (4xx): no change made, and the claim given back as above.
        // One not answered, or a 5xx -- etcd's "request timed out" or
        // "leader changed" once raft has it --, may be made yet, and holds
        // the claim to its lease.
        Err(refused @ Error::Status { status, .. }) if status < 500 => {
            let _ = voters.released(&over);
            Err(refused.into())
        }
        changed => Ok(changed?),
    }
}

/// Whether `change`, claimed over `members`, may be proposed now: the
/// index the leader holds committed read, every member that has started
/// asked what it applied ([`proposable`]), and the members listed again --
/// the same as claimed over, so that no change was made since they were
/// read.
///
/// # Errors
///
/// [`Unchanged::Held`] where rule 4 holds it or the members moved on;
/// [`Unchanged::Etcd`] where etcd did not answer.
fn checked(voters: &impl Voters, members: &[Listed], change: &Change) -> Result<(), Unchanged> {
    let committed = committed(voters, members, change)?;
    let applied: BTreeMap<u64, Result<u64, String>> = members
        .iter()
        .filter(|member| Some(member.id) != change.leaving() && started(member))
        .map(|member| {
            (
                member.id,
                voters
                    .status_of(member)
                    .map_err(|error| atomos_error::said(&error))
                    .and_then(|status| {
                        answered_by(member, &status).map_err(|error| atomos_error::said(&error))
                    }),
            )
        })
        .collect();
    proposable(change, members, committed, &applied)?;
    if over(&voters.listed()?) != over(members) {
        return Err(Held::Moved {
            change: change.to_string(),
        }
        .into());
    }
    Ok(())
}

/// Whether `member` has started: a learner added and never started has no
/// name, has applied no configuration, and takes the group's whole when it
/// starts -- rule 4 waits on it for nothing.
fn started(member: &Listed) -> bool {
    !(member.learner && member.name.is_empty())
}

/// The index the group's leader says it holds committed: the member asked
/// tells which member leads, and the leader is asked at its own addresses
/// where it is another -- a follower that lags names less.
///
/// # Errors
///
/// [`Held::Leaderless`] where `members` hold no leader the member asked
/// names; [`Held::Unanswered`] where the leader did not say it, or another
/// answered at its address.
fn committed(voters: &impl Voters, members: &[Listed], change: &Change) -> Result<u64, Unchanged> {
    let asked = voters.status()?;
    let leader = members
        .iter()
        .find(|member| member.id == asked.leader)
        .ok_or_else(|| Held::Leaderless {
            change: change.to_string(),
        })?;
    if asked.member == leader.id {
        return Ok(asked.committed);
    }
    let unanswered = |why: String| Held::Unanswered {
        change: change.to_string(),
        member: leader.id,
        why,
    };
    let status = voters
        .status_of(leader)
        .map_err(|error| unanswered(atomos_error::said(&error)))?;
    answered_by(leader, &status).map_err(|error| unanswered(atomos_error::said(&error)))?;
    Ok(status.committed)
}

/// The member list `members` as a claim holds it: each member's ID and
/// whether it votes, in the order of their IDs -- the same list, the same
/// bytes.
#[must_use]
pub fn over(members: &[Listed]) -> Vec<u8> {
    let mut ids: Vec<(u64, bool)> = members
        .iter()
        .map(|member| (member.id, member.learner))
        .collect();
    ids.sort_unstable();
    ids.iter()
        .map(|(id, learner)| format!("{id:x}:{}", if *learner { "learner" } else { "voter" }))
        .collect::<Vec<String>>()
        .join(",")
        .into_bytes()
}

/// The group's claim taken for `change`, proposed over `members`: put where
/// there is none; swapped where the one there was claimed over another
/// list and the members, listed again, are `members` -- its change made,
/// the list moved on to these. What it holds.
///
/// # Errors
///
/// [`Held::Claimed`] where the claim there was made over these members --
/// its change not made yet, or its claimant gone before its lease ends --;
/// [`Held::Moved`] where the members listed again are not `members`: this
/// proposer's list is out of date, and the claim there may be a live
/// one's, never swapped by it; [`Held::Raced`] where another proposer
/// swapped it first.
fn claim(voters: &impl Voters, members: &[Listed], change: &Change) -> Result<Vec<u8>, Unchanged> {
    let over = over(members);
    let put = voters.claimed(&Expected::Absent, &over)?;
    if put.succeeded {
        return Ok(over);
    }
    let change = change.to_string();
    match put.value {
        Some(there) if there == over => Err(Held::Claimed { change }.into()),
        Some(there) => {
            if self::over(&voters.listed()?) != over {
                return Err(Held::Moved { change }.into());
            }
            if voters.claimed(&Expected::Holding(there), &over)?.succeeded {
                Ok(over)
            } else {
                Err(Held::Raced { change }.into())
            }
        }
        None => Err(Held::Raced { change }.into()),
    }
}

atomos_error::error! {
    /// Why a member's status says nothing of what it applied.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Unanswered {
        /// Another member answered at its address, by its ID.
        #[error("the member {0:x} answered at its address")]
        Elsewhere(u64),
    }
}

/// What `status` says `member` applied, where it is that member's own --
/// another member that answered at its address says nothing of it.
fn answered_by(member: &Listed, status: &Status) -> Result<u64, Unanswered> {
    if status.member == member.id {
        Ok(status.applied)
    } else {
        Err(Unanswered::Elsewhere(status.member))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::{Change, Held, Unchanged, Voters, proposable, proposed};
    use crate::answers::{Listed, Status, Transacted};
    use crate::{Error, Expected};

    fn member(id: u64, learner: bool) -> Listed {
        Listed {
            id,
            name: format!("m{id}"),
            peers: vec![format!("https://10.0.{id}.1:2380")],
            clients: vec![format!("https://10.0.{id}.1:2379")],
            learner,
        }
    }

    fn applied(pairs: &[(u64, Result<u64, &str>)]) -> BTreeMap<u64, Result<u64, String>> {
        pairs
            .iter()
            .map(|(id, applied)| (*id, applied.map_err(str::to_owned)))
            .collect()
    }

    /// Verifies: REQ-CLUSTER-322. Technique: decision table -- each member
    /// applied, lagging or silent, against each kind of change. Oracle:
    /// rule 4 as the brief and the study (sitesagreement-report.md §0 item
    /// 2.4) state it.
    #[test]
    fn a_change_is_proposed_only_once_every_member_but_the_leaving_one_applied_the_last() {
        let members = [member(1, false), member(2, false), member(3, true)];
        let add = Change::Learner {
            peers: vec!["https://10.0.4.1:2380".to_owned()],
        };
        // Every member at or past the committed index: proposable.
        let whole = applied(&[(1, Ok(40)), (2, Ok(41)), (3, Ok(40))]);
        for change in [add.clone(), Change::Promoted(3), Change::Removed(2)] {
            assert_eq!(
                proposable(&change, &members, 40, &whole),
                Ok(()),
                "{change}"
            );
        }
        // A learner one entry behind holds every change but its own removal.
        let behind = applied(&[(1, Ok(40)), (2, Ok(40)), (3, Ok(39))]);
        assert_eq!(
            proposable(&Change::Promoted(3), &members, 40, &behind),
            Err(Held::Lagging {
                change: "the learner 3 promoted".to_owned(),
                member: 3,
                applied: 39,
                committed: 40,
            })
        );
        assert_eq!(
            proposable(&Change::Removed(3), &members, 40, &behind),
            Ok(())
        );
        // A member gone holds every change but its own removal; the
        // removal waits on no machine that is gone.
        let gone = applied(&[(1, Ok(40)), (2, Err("refused")), (3, Ok(40))]);
        assert_eq!(
            proposable(&add, &members, 40, &gone),
            Err(Held::Unanswered {
                change: "a learner added at https://10.0.4.1:2380".to_owned(),
                member: 2,
                why: "refused".to_owned(),
            })
        );
        assert_eq!(proposable(&Change::Removed(2), &members, 40, &gone), Ok(()));
        // A member never asked is no member that applied it.
        let unasked = applied(&[(1, Ok(40)), (3, Ok(40))]);
        assert!(matches!(
            proposable(&Change::Promoted(3), &members, 40, &unasked),
            Err(Held::Unanswered { member: 2, .. })
        ));
        assert_eq!(
            proposable(&Change::Promoted(3), &members, 40, &unasked)
                .expect_err("held")
                .to_string(),
            "the learner 3 promoted is held: the member 2 did not say what it applied (it was not \
             asked), and a change waits until every member applied the one before \
             (etcd-io/raft#558)"
        );
        assert_eq!(
            proposable(&Change::Promoted(3), &members, 40, &behind)
                .expect_err("held")
                .to_string(),
            "the learner 3 promoted is held: the member 3 has applied 39 of the 40 entries \
             committed, and a change waits until every member applied the one before \
             (etcd-io/raft#558)"
        );
        // Breaker: a proposer that names no index committed holds every
        // change -- nothing to hold the others to, rather than all passing.
        assert_eq!(
            proposable(&Change::Promoted(3), &members, 0, &whole_at(0))
                .expect_err("held")
                .to_string(),
            "the learner 3 promoted is held: the member asked named no index committed, and a \
             change waits until every member applied the one before (etcd-io/raft#558)"
        );
    }

    /// Every member of three at `index`.
    fn whole_at(index: u64) -> BTreeMap<u64, Result<u64, String>> {
        [1, 2, 3].into_iter().map(|id| (id, Ok(index))).collect()
    }

    /// Verifies: REQ-CLUSTER-322. Technique: fault injection -- another
    /// member answers at a member's address. Oracle: rule 4 counts a
    /// member's own answer alone.
    #[test]
    fn a_member_s_applied_index_is_its_own_answer_alone() {
        let member = Listed {
            id: 3,
            name: "m3".to_owned(),
            peers: Vec::new(),
            clients: Vec::new(),
            learner: false,
        };
        let status = |id| Status {
            member: id,
            leader: 1,
            committed: 40,
            applied: 40,
            learner: false,
        };
        assert_eq!(super::answered_by(&member, &status(3)), Ok(40));
        assert_eq!(
            super::answered_by(&member, &status(2))
                .expect_err("another's")
                .to_string(),
            "the member 2 answered at its address"
        );
    }

    /// Members that answer as `applied` says, the leader at `committed`
    /// and the member asked, 1, at `asked` where it is not the leader; the
    /// group's claim, and changes made to the members as etcd makes them.
    struct Group {
        members: RefCell<Vec<Listed>>,
        leader: u64,
        asked: u64,
        committed: u64,
        applied: BTreeMap<u64, Result<u64, String>>,
        claim: RefCell<Option<Vec<u8>>>,
        /// Another proposer swaps the claim between this one's look and
        /// its swap.
        raced: bool,
        /// Another member answers at every member's address, by its ID.
        elsewhere: Option<u64>,
        /// A member another proposer's change adds once the members were
        /// listed.
        moving: RefCell<Option<Listed>>,
        /// What a lagging view lists once, before the members as they are.
        stale: RefCell<Option<Vec<Listed>>>,
        /// A claim's swap that fails says no value.
        unsaid: bool,
        proposals: RefCell<Vec<Change>>,
        refuses: Option<Error>,
    }

    impl Group {
        /// Members 1 to 3, 3 a learner, 1 leading, each at `applied`.
        fn of(committed: u64, applied: BTreeMap<u64, Result<u64, String>>) -> Self {
            Self {
                members: RefCell::new(vec![member(1, false), member(2, false), member(3, true)]),
                leader: 1,
                asked: committed,
                committed,
                applied,
                claim: RefCell::new(None),
                raced: false,
                elsewhere: None,
                moving: RefCell::new(None),
                stale: RefCell::new(None),
                unsaid: false,
                proposals: RefCell::new(Vec::new()),
                refuses: None,
            }
        }
    }

    impl Voters for Group {
        fn listed(&self) -> Result<Vec<Listed>, Error> {
            if let Some(stale) = self.stale.borrow_mut().take() {
                return Ok(stale);
            }
            let listed = self.members.borrow().clone();
            if let Some(moved) = self.moving.borrow_mut().take() {
                self.members.borrow_mut().push(moved);
            }
            Ok(listed)
        }

        fn status(&self) -> Result<Status, Error> {
            let committed = if self.leader == 1 {
                self.committed
            } else {
                self.asked
            };
            Ok(Status {
                member: 1,
                leader: self.leader,
                committed,
                applied: committed,
                learner: false,
            })
        }

        fn status_of(&self, member: &Listed) -> Result<Status, Error> {
            match self.applied.get(&member.id) {
                Some(Ok(applied)) => Ok(Status {
                    member: self.elsewhere.unwrap_or(member.id),
                    leader: self.leader,
                    committed: self.committed,
                    applied: *applied,
                    learner: member.learner,
                }),
                Some(Err(why)) => Err(Error::Unreached(why.clone())),
                None => Err(Error::Unreached("no answer".to_owned())),
            }
        }

        fn claimed(&self, expected: &Expected, claim: &[u8]) -> Result<Transacted, Error> {
            if self.unsaid {
                return Ok(Transacted {
                    succeeded: false,
                    value: None,
                });
            }
            let mut held = self.claim.borrow_mut();
            let holds = match expected {
                Expected::Absent => held.is_none(),
                Expected::Holding(value) => !self.raced && held.as_ref() == Some(value),
            };
            if holds {
                *held = Some(claim.to_vec());
            }
            Ok(Transacted {
                succeeded: holds,
                value: if holds { None } else { held.clone() },
            })
        }

        fn released(&self, claim: &[u8]) -> Result<Transacted, Error> {
            let mut held = self.claim.borrow_mut();
            let holds = held.as_deref() == Some(claim);
            if holds {
                *held = None;
            }
            Ok(Transacted {
                succeeded: holds,
                value: None,
            })
        }

        fn changed(&self, change: &Change) -> Result<Vec<Listed>, Error> {
            if let Some(error) = &self.refuses {
                return Err(error.clone());
            }
            self.proposals.borrow_mut().push(change.clone());
            let mut members = self.members.borrow_mut();
            match change {
                Change::Learner { .. } => members.push(member(9, true)),
                Change::Promoted(id) => members
                    .iter_mut()
                    .filter(|member| member.id == *id)
                    .for_each(|member| member.learner = false),
                Change::Removed(id) => members.retain(|member| member.id != *id),
            }
            Ok(members.clone())
        }
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition -- a change
    /// proposed through the one place, held by a lagging or silent member,
    /// and proposed once it caught up; a refusal of etcd's said. Oracle:
    /// rule 4; the proposals the stand-in received.
    #[test]
    fn the_one_place_proposes_a_change_only_where_rule_4_lets_it() {
        let mut group = Group::of(52, applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(50))]));
        // The learner has not caught up: nothing proposed.
        assert!(matches!(
            proposed(&group, &Change::Promoted(3)),
            Err(Unchanged::Held(Held::Lagging { member: 3, .. }))
        ));
        assert!(group.proposals.borrow().is_empty());
        // Caught up: proposed once.
        group.applied.insert(3, Ok(52));
        assert_eq!(
            proposed(&group, &Change::Promoted(3)).expect("proposed"),
            [member(1, false), member(2, false), member(3, false)]
        );
        assert_eq!(*group.proposals.borrow(), [Change::Promoted(3)]);
        // A member that does not answer holds an addition, and is not
        // asked where the change removes it.
        group.applied.remove(&2);
        assert!(matches!(
            proposed(
                &group,
                &Change::Learner {
                    peers: vec!["https://10.0.4.1:2380".to_owned()]
                }
            ),
            Err(Unchanged::Held(Held::Unanswered { member: 2, .. }))
        ));
        proposed(&group, &Change::Removed(2)).expect("removed");
        assert_eq!(
            *group.proposals.borrow(),
            [Change::Promoted(3), Change::Removed(2)]
        );
        // etcd's refusal is said as etcd said it.
        group.refuses = Some(Error::Status {
            status: 400,
            said: "etcdserver: can only promote a learner member which is in sync with leader"
                .to_owned(),
        });
        group.members.borrow_mut()[1].learner = true;
        assert_eq!(
            proposed(&group, &Change::Promoted(3))
                .expect_err("refused")
                .to_string(),
            "HTTP 400: etcdserver: can only promote a learner member which is in sync with leader"
        );
        // The refused change was not made: its claim given back, so that
        // the promotion's next try is not held by its own claim.
        assert_eq!(*group.claim.borrow(), None, "given back");
        // Not answered, or etcd's time-out once raft has it (503): the
        // change may be made yet, and the claim is held -- breaker: given
        // back, a second change proposed beside one in flight.
        for unknown in [
            Error::Unreached("timed out".to_owned()),
            Error::Status {
                status: 503,
                said: "etcdserver: request timed out".to_owned(),
            },
        ] {
            *group.claim.borrow_mut() = None;
            group.refuses = Some(unknown);
            assert!(proposed(&group, &Change::Promoted(3)).is_err());
            assert!(group.claim.borrow().is_some(), "held to its lease");
        }
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition -- two
    /// proposers of one group at once: the second while the first's claim
    /// stands over the members as they are, once the first's change reached
    /// them, and where another swaps the claim first. Oracle: rule 4's "one
    /// change at a time" (etcd-io/raft#558): never two proposals over one
    /// member list.
    #[test]
    fn two_proposers_at_once_propose_one_change_and_the_second_waits_for_it() {
        let group = Group::of(
            52,
            applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(52)), (9, Ok(52))]),
        );
        let add = Change::Learner {
            peers: vec!["https://10.0.4.1:2380".to_owned()],
        };
        // The first claims over the three members, and its change is not
        // made yet -- as though it stopped between its claim and its
        // proposal: the second, over the same three, is held.
        let three = group.members.borrow().clone();
        *group.claim.borrow_mut() = Some(super::over(&three));
        assert_eq!(
            proposed(&group, &Change::Promoted(3))
                .expect_err("held")
                .to_string(),
            "the learner 3 promoted is held: another change was claimed over the members as they \
             are and is not made yet -- one change at a time (etcd-io/raft#558)"
        );
        assert!(group.proposals.borrow().is_empty());
        // The first's change made: the members moved on, and the second
        // swaps the claim and proposes.
        group.members.borrow_mut().push(member(9, true));
        proposed(&group, &Change::Promoted(3)).expect("proposed");
        assert_eq!(*group.proposals.borrow(), [Change::Promoted(3)]);
        assert_eq!(
            group.claim.borrow().as_deref(),
            Some(b"1:voter,2:voter,3:learner,9:learner".as_slice()),
            "claimed over the four it read, before its change"
        );
        // Another swaps the claim between this one's look and its swap.
        let raced = Group {
            raced: true,
            claim: RefCell::new(Some(b"1:voter".to_vec())),
            ..Group::of(52, applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(52))]))
        };
        assert!(matches!(
            proposed(&raced, &add),
            Err(Unchanged::Held(Held::Raced { .. }))
        ));
        assert!(raced.proposals.borrow().is_empty());
        assert_eq!(
            proposed(&raced, &add).expect_err("raced").to_string(),
            "a learner added at https://10.0.4.1:2380 is held: another proposer claimed the next \
             change first -- one change at a time (etcd-io/raft#558)"
        );
        // Breaker: a proposer whose list is out of date -- a change made
        // since, and a live claim over the members as they are -- never
        // swaps that claim: held, nothing proposed, the claim as it was.
        let stale = Group::of(52, applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(52))]));
        let live = super::over(&stale.members.borrow());
        *stale.claim.borrow_mut() = Some(live.clone());
        *stale.stale.borrow_mut() = Some(vec![member(1, false), member(2, false)]);
        assert!(matches!(
            proposed(&stale, &add),
            Err(Unchanged::Held(Held::Moved { .. }))
        ));
        assert!(stale.proposals.borrow().is_empty());
        assert_eq!(stale.claim.borrow().as_deref(), Some(live.as_slice()));
        // A put that fails and says no value: another proposer's, held.
        let unsaid = Group {
            unsaid: true,
            ..Group::of(52, applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(52))]))
        };
        assert!(matches!(
            proposed(&unsaid, &add),
            Err(Unchanged::Held(Held::Raced { .. }))
        ));
        assert_eq!(Change::Removed(0x2a).to_string(), "the member 2a removed");
        // None there: put, and proposed.
        let first = Group::of(52, applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(52))]));
        proposed(&first, &add).expect("proposed");
        assert_eq!(*first.proposals.borrow(), [add]);
    }

    /// Verifies: REQ-CLUSTER-322. Technique: fault injection -- the member
    /// asked a follower that lags, the leader another; a group with no
    /// leader; a leader that does not answer, or another at its address.
    /// Oracle: rule 4 holds every member to what the leader committed.
    #[test]
    fn every_member_is_held_to_the_index_the_leader_committed() {
        // The follower asked names 40, the leader 52; a member at 50 holds
        // the change, which the follower's index would have let pass.
        let lagging = Group {
            leader: 2,
            asked: 40,
            ..Group::of(52, applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(50))]))
        };
        assert!(matches!(
            proposed(&lagging, &Change::Promoted(3)),
            Err(Unchanged::Held(Held::Lagging {
                member: 3,
                applied: 50,
                committed: 52,
                ..
            }))
        ));
        // No leader among the members.
        let leaderless = Group {
            leader: 0,
            ..Group::of(52, applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(52))]))
        };
        assert_eq!(
            proposed(&leaderless, &Change::Promoted(3))
                .expect_err("held")
                .to_string(),
            "the learner 3 promoted is held: the group names no leader among its members, whose \
             committed index every member must have applied (etcd-io/raft#558)"
        );
        // The leader does not answer.
        let silent = Group {
            leader: 2,
            ..Group::of(52, applied(&[(1, Ok(52)), (3, Ok(52))]))
        };
        assert!(matches!(
            proposed(&silent, &Change::Promoted(3)),
            Err(Unchanged::Held(Held::Unanswered { member: 2, .. }))
        ));
        assert!(silent.proposals.borrow().is_empty());
        // Another answers at the leader's address: nothing of the leader's.
        let another = Group {
            leader: 2,
            elsewhere: Some(7),
            ..Group::of(52, applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(52))]))
        };
        assert_eq!(
            proposed(&another, &Change::Promoted(3))
                .expect_err("held")
                .to_string(),
            "the learner 3 promoted is held: the member 2 did not say what it applied (the member \
             7 answered at its address), and a change waits until every member applied the one \
             before (etcd-io/raft#558)"
        );
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition -- the
    /// members moved on between their listing and the claim, rule 4
    /// holding a change after the claim was taken, and a learner added that
    /// never started. Oracle: the fresh reader's scenario of a proposer
    /// reading a stale list (the claim taken first, the list read again);
    /// a claim given back where nothing is proposed; a learner that never
    /// started has applied no configuration.
    #[test]
    fn a_claim_is_given_back_where_nothing_is_proposed_and_an_unstarted_learner_holds_nothing() {
        let whole = || applied(&[(1, Ok(52)), (2, Ok(52)), (3, Ok(52))]);
        // Another proposer's change lands between the listing and the
        // claim: what rule 4 read is another list's -- held, nothing
        // proposed, the claim given back.
        let moved = Group {
            moving: RefCell::new(Some(member(8, false))),
            ..Group::of(52, whole())
        };
        assert_eq!(
            proposed(&moved, &Change::Promoted(3))
                .expect_err("moved")
                .to_string(),
            "the learner 3 promoted is held: the members changed while it was claimed -- one \
             change at a time (etcd-io/raft#558)"
        );
        assert!(moved.proposals.borrow().is_empty());
        assert_eq!(*moved.claim.borrow(), None, "given back");
        // Rule 4 holds it after the claim was taken: given back too.
        let lagging = Group::of(52, applied(&[(1, Ok(52)), (2, Ok(51)), (3, Ok(52))]));
        assert!(matches!(
            proposed(&lagging, &Change::Promoted(3)),
            Err(Unchanged::Held(Held::Lagging { member: 2, .. }))
        ));
        assert_eq!(*lagging.claim.borrow(), None, "given back");
        // A learner added that never started -- no name, no answer -- holds
        // no change.
        let added = Group::of(52, whole());
        added.members.borrow_mut().push(Listed {
            name: String::new(),
            clients: Vec::new(),
            ..member(7, true)
        });
        proposed(&added, &Change::Promoted(3)).expect("proposed");
        assert_eq!(*added.proposals.borrow(), [Change::Promoted(3)]);
        assert_eq!(
            proposable(&Change::Promoted(3), &added.members.borrow(), 52, &whole()),
            Ok(())
        );
    }
}
