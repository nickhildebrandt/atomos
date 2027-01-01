// SPDX-License-Identifier: Apache-2.0

//! A site's member's seat taken by its learner (D-20261231-0500-3; the
//! brief's item 5 and acts-r18's Do 3): only by voter-set changes, one at a
//! time under rule 4, through the one proposer
//! (`atomos_etcd::voters::proposed`) -- etcd's promotion of a learner and
//! its removal of a member two changes, never one, in the order the loss
//! allows ([`way`]):
//!
//! - **planned** (the member's machine switched off by intent): the
//!   learner promoted first, while the member still answers, then the
//!   member removed -- the hand-over rule's form (47-siterules item 5);
//! - **unplanned, three sites or more**: the lost member removed first, so
//!   that rule 4 waits on no machine that is gone, by the remaining
//!   voters' majority, which stands without it; then the learner promoted;
//! - **unplanned, one or two sites**: no quorum is left to commit either
//!   change, so the learner's state is handed to the founding anew
//!   (10-absencefence's, with its window kept) -- never promoted directly,
//!   never an empty register.
//!
//! When a loss is one is not decided here: the hand-over's conditions and
//! the narrowing are 47-siterules', the trigger 47-sitecut's. A member
//! seat's own learner -- one that joined as a learner, as every member
//! does -- is promoted once it caught up ([`promoted`]).
//!
//! **Held to the image's seats**: only a machine the image seats as its
//! site's member promotes itself, and a seat is taken only by its own
//! site's learner -- never a second vote for a site. **Taken up where it
//! stopped**: rule 4 holds the second change until every member applied
//! the first, so a takeover that stopped between them is asked again, and
//! does what is left.

use atomos_etcd::answers::Listed;
use atomos_etcd::voters::{Change, Unchanged, Voters, proposed};

use super::{Seat, Settings};

/// How a member was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loss {
    /// Its machine switched off by intent, while it still answers.
    Planned,
    /// Without warning.
    Unplanned,
}

impl Loss {
    /// The loss `word` says: `planned` or `unplanned`.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        match word {
            "planned" => Some(Self::Planned),
            "unplanned" => Some(Self::Unplanned),
            _ => None,
        }
    }
}

/// A step of a seat taken over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The learner promoted to its site's voter.
    Promote,
    /// The lost member removed.
    Remove,
}

/// How a site's learner takes its member's seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// By these two changes, in this order.
    Changes([Step; 2]),
    /// By the founding anew from the learner's state: no quorum is left.
    Founding,
}

/// How a site's learner takes the seat of a member lost as `loss` says, in
/// a group of `voters` voters, the lost one among them.
#[must_use]
pub fn way(loss: Loss, voters: usize) -> Way {
    match loss {
        Loss::Planned => Way::Changes([Step::Promote, Step::Remove]),
        Loss::Unplanned if voters >= 3 => Way::Changes([Step::Remove, Step::Promote]),
        Loss::Unplanned => Way::Founding,
    }
}

atomos_error::error! {
    /// Why a seat was not taken over.
    #[derive(Debug)]
    pub enum Untaken {
        /// The group lists no member of this name.
        #[error("the group lists no member called {0}")]
        Unlisted(String),
        /// The member named is a learner, or the learner named a voter --
        /// in the group, or in the image's seats, or not of one site.
        #[error("{0} is not seated as the change needs it")]
        Unseated(String),
        /// No quorum is left: the founding anew takes the learner's state.
        #[error(
            "no quorum is left without {member}: {learner}'s state goes to the founding anew \
             (10-absencefence), never promoted without the round"
        )]
        Founding {
            /// The member lost.
            member: String,
            /// The learner.
            learner: String,
        },
        /// A change was held or refused.
        #[error(transparent)]
        Unchanged(#[from] Unchanged),
        /// No other voter answered: each one asked, and why it did not.
        #[error("no other voter of the group answered -- {0}")]
        Unanswered(String),
    }
}

/// `step` taken through the group as each other voter of `voters` answers
/// it -- at its own client addresses, in turn, as a start joins --: a
/// member's own etcd is a learner until it is promoted, and a learner
/// answers no question of its group's members or its claim. The first
/// voter that answers decides; one that does not answer is passed over.
///
/// # Errors
///
/// What `step` said through the first voter that answered;
/// [`Untaken::Unanswered`] where none did.
pub fn through<V, T>(
    voters: impl Iterator<Item = (String, Result<V, atomos_etcd::Error>)>,
    step: impl Fn(&V) -> Result<T, Untaken>,
) -> Result<T, Untaken> {
    let mut said = Vec::new();
    for (name, client) in voters {
        match client
            .map_err(|error| Untaken::Unchanged(Unchanged::Etcd(error)))
            .and_then(|client| step(&client))
        {
            Err(Untaken::Unchanged(Unchanged::Etcd(error))) => {
                said.push(format!("{name}: {}", atomos_error::said(&error)));
            }
            taken => return taken,
        }
    }
    if said.is_empty() {
        said.push("the group has no other voter".to_owned());
    }
    Err(Untaken::Unanswered(said.join("; ")))
}

/// The member of `listed` called `name`.
fn named<'a>(listed: &'a [Listed], name: &str) -> Result<&'a Listed, Untaken> {
    listed
        .iter()
        .find(|member| member.name == name)
        .ok_or_else(|| Untaken::Unlisted(name.to_owned()))
}

/// Whether the image's `settings` seat `name` as `seat`, at `site` where
/// one is named; its site.
fn seated<'a>(settings: &'a Settings, name: &str, seat: Seat) -> Result<&'a str, Untaken> {
    settings
        .peers
        .iter()
        .find(|peer| peer.name == name && peer.seat == seat)
        .map(|peer| peer.site.as_str())
        .ok_or_else(|| Untaken::Unseated(name.to_owned()))
}

/// The seat of the member `member` taken by the learner `learner` of its
/// site, as the image's `settings` seat them, lost as `loss` says, through
/// `voters`: the two changes in [`way`]'s order -- each only where the
/// group does not show it done already, so that a takeover rule 4 held
/// between them is taken up where it stopped. The members etcd lists
/// after them.
///
/// # Errors
///
/// [`Untaken::Founding`] where no quorum is left; [`Untaken::Unlisted`] and
/// [`Untaken::Unseated`] where the group or the image does not hold them as
/// named; [`Untaken::Unchanged`] where rule 4 holds a change or etcd
/// refuses it.
pub fn replaced(
    voters: &impl Voters,
    settings: &Settings,
    (member, learner): (&str, &str),
    loss: Loss,
) -> Result<Vec<Listed>, Untaken> {
    if seated(settings, member, Seat::Member)? != seated(settings, learner, Seat::Learner)? {
        return Err(Untaken::Unseated(learner.to_owned()));
    }
    let listed = voters.listed().map_err(Unchanged::Etcd)?;
    let taking = named(&listed, learner)?;
    // The lost member removed already: the takeover's first half done.
    let gone = listed.iter().find(|listed| listed.name == member);
    if gone.is_some_and(|gone| gone.learner) {
        return Err(Untaken::Unseated(member.to_owned()));
    }
    if gone.is_none() && !taking.learner {
        return Ok(listed);
    }
    // The voters the loss is judged among, the lost one counted.
    let count =
        listed.iter().filter(|listed| !listed.learner).count() + usize::from(gone.is_none());
    let Way::Changes(steps) = way(loss, count) else {
        return Err(Untaken::Founding {
            member: member.to_owned(),
            learner: learner.to_owned(),
        });
    };
    let (gone, taking) = (gone.map(|gone| gone.id), (taking.id, taking.learner));
    let mut after = listed;
    for step in steps {
        let change = match (step, gone) {
            (Step::Promote, _) if taking.1 => Change::Promoted(taking.0),
            (Step::Remove, Some(gone)) => Change::Removed(gone),
            _ => continue,
        };
        after = proposed(voters, &change)?;
    }
    Ok(after)
}

/// [`replaced`] taken [`through`] `voters`: the takeover that `atomos-node
/// sites-member replace` asks of the group, the first voter that answers
/// deciding it.
///
/// # Errors
///
/// What [`replaced`] said through the first voter that answered;
/// [`Untaken::Unanswered`] where none did.
pub fn replace<V: Voters>(
    voters: impl Iterator<Item = (String, Result<V, atomos_etcd::Error>)>,
    settings: &Settings,
    taking: (&str, &str),
    loss: Loss,
) -> Result<Vec<Listed>, Untaken> {
    through(voters, |client| replaced(client, settings, taking, loss))
}

/// This machine -- seated as its site's member by the image's `settings`,
/// joined as a learner -- promoted through `voters`, where it is still a
/// learner; the members etcd lists after.
///
/// # Errors
///
/// [`Untaken::Unseated`] where the image seats it as no member -- a learner
/// never promotes itself, which would give its site a second vote;
/// [`Untaken::Unlisted`] where the group lists no such member;
/// [`Untaken::Unchanged`] where rule 4 holds the change or etcd refuses it
/// -- a learner not yet caught up with the leader is refused by etcd.
pub fn promoted(voters: &impl Voters, settings: &Settings) -> Result<Vec<Listed>, Untaken> {
    let name = settings.name.as_str();
    seated(settings, name, Seat::Member)?;
    let listed = voters.listed().map_err(Unchanged::Etcd)?;
    let own = named(&listed, name)?;
    if !own.learner {
        return Ok(listed);
    }
    Ok(proposed(voters, &Change::Promoted(own.id))?)
}

/// The promotion of this machine's member (`atomos-node sites-member
/// promote`): none where its `own` etcd says it votes already -- a learner
/// says it is one, and the founder of a group, or a member promoted, has
/// no change to ask of the others, and none of them where its site is the
/// group's only one --, else [`promoted`] through the first of the `others`
/// that answers; the status it ends with ([`promotion`]). Where none of
/// them answers, why its own did not is said with theirs.
pub fn promote<O: Voters, V: Voters>(
    own: Result<O, atomos_etcd::Error>,
    others: impl Iterator<Item = (String, Result<V, atomos_etcd::Error>)>,
    settings: &Settings,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let own = own.and_then(|own| own.status());
    if own.as_ref().is_ok_and(|status| !status.learner) {
        return 0;
    }
    let taken = match (through(others, |client| promoted(client, settings)), own) {
        (Err(Untaken::Unanswered(others)), Err(why)) => Err(Untaken::Unanswered(format!(
            "{others}; its own member: {}",
            atomos_error::said(&why)
        ))),
        (taken, _) => taken,
    };
    promotion(taken, journal)
}

/// The status the promotion ends with, `promotion` said to `journal`
/// where it is no success: 0 where the member votes; [`super::AGAIN`]
/// where the group held the change or etcd refused or did not answer it
/// -- the learner not caught up yet, another change claimed, no other
/// voter up --, so that
/// its unit starts it again; 1 where the seats are not as the change needs
/// them, which another try does not change.
pub fn promotion(
    promotion: Result<Vec<Listed>, Untaken>,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let again = matches!(
        promotion,
        Err(Untaken::Unchanged(_) | Untaken::Unanswered(_))
    );
    if !super::said(promotion, journal) {
        return if again { super::AGAIN } else { 1 };
    }
    0
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use atomos_etcd::Expected;
    use atomos_etcd::answers::{Listed, Status, Transacted};
    use atomos_etcd::voters::{Change, Held, Unchanged, Voters};

    use super::{
        Loss, Step, Untaken, Way, promote, promoted, promotion, replace, replaced, through, way,
    };
    use crate::sites::{Peer, Seat, Settings};

    /// The image's seats of three sites, Berlin's learner beside its
    /// member, as `name` is told.
    fn seats(name: &str) -> Settings {
        let peer = |name: &str, site: &str, seat| Peer {
            name: name.to_owned(),
            site: site.to_owned(),
            seat,
            addresses: vec![std::net::IpAddr::from([10, 0, 0, 1])],
        };
        Settings {
            name: name.to_owned(),
            peers: vec![
                peer("gw-berlin", "berlin", Seat::Member),
                peer("gw-hamburg", "hamburg", Seat::Member),
                peer("gw-munich", "munich", Seat::Member),
                peer("srv-berlin", "berlin", Seat::Learner),
                peer("srv-hamburg", "hamburg", Seat::Learner),
            ],
        }
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition over
    /// (planned, unplanned) x (one, two, three sites). Oracle: acts-r18's
    /// Do 3 -- planned: promotion, then removal; unplanned at three or
    /// more: removal, then promotion; unplanned at one or two: the
    /// founding anew, never a direct promotion.
    #[test]
    fn a_learner_takes_its_member_s_seat_in_the_order_its_loss_allows() {
        for voters in 1..=3 {
            assert_eq!(
                way(Loss::Planned, voters),
                Way::Changes([Step::Promote, Step::Remove]),
                "{voters}"
            );
        }
        assert_eq!(way(Loss::Unplanned, 1), Way::Founding);
        assert_eq!(way(Loss::Unplanned, 2), Way::Founding);
        assert_eq!(
            way(Loss::Unplanned, 3),
            Way::Changes([Step::Remove, Step::Promote])
        );
        assert_eq!(
            way(Loss::Unplanned, 5),
            Way::Changes([Step::Remove, Step::Promote])
        );
        assert_eq!(
            ["planned", "unplanned", "lost"].map(Loss::read),
            [Some(Loss::Planned), Some(Loss::Unplanned), None]
        );
    }

    /// A group whose lost member answers nothing, the changes recorded;
    /// rule 4 as the one proposer applies it.
    struct Group {
        members: RefCell<Vec<Listed>>,
        lost: Option<u64>,
        proposals: RefCell<Vec<Change>>,
        claim: RefCell<Option<Vec<u8>>>,
        /// Whether the member asked says it is a learner.
        learning: bool,
    }

    fn member(id: u64, name: &str, learner: bool) -> Listed {
        Listed {
            id,
            name: name.to_owned(),
            peers: vec![format!("https://10.0.{id}.1:2386")],
            clients: vec![format!("https://10.0.{id}.1:2385")],
            learner,
        }
    }

    impl Voters for Group {
        fn listed(&self) -> Result<Vec<Listed>, atomos_etcd::Error> {
            Ok(self.members.borrow().clone())
        }

        fn status(&self) -> Result<Status, atomos_etcd::Error> {
            Ok(Status {
                member: 2,
                leader: 2,
                committed: 30,
                applied: 30,
                learner: self.learning,
            })
        }

        fn status_of(&self, member: &Listed) -> Result<Status, atomos_etcd::Error> {
            if Some(member.id) == self.lost {
                return Err(atomos_etcd::Error::Unreached("gone".to_owned()));
            }
            Ok(Status {
                member: member.id,
                leader: 2,
                committed: 30,
                applied: 30,
                learner: member.learner,
            })
        }

        fn claimed(
            &self,
            expected: &Expected,
            claim: &[u8],
        ) -> Result<Transacted, atomos_etcd::Error> {
            let mut held = self.claim.borrow_mut();
            let holds = match expected {
                Expected::Absent => held.is_none(),
                Expected::Holding(value) => held.as_ref() == Some(value),
            };
            if holds {
                *held = Some(claim.to_vec());
            }
            Ok(Transacted {
                succeeded: holds,
                value: held.clone().filter(|_| !holds),
            })
        }

        fn released(&self, claim: &[u8]) -> Result<Transacted, atomos_etcd::Error> {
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

        fn changed(&self, change: &Change) -> Result<Vec<Listed>, atomos_etcd::Error> {
            self.proposals.borrow_mut().push(change.clone());
            let mut members = self.members.borrow_mut();
            match change {
                Change::Promoted(id) => {
                    for member in members.iter_mut().filter(|member| member.id == *id) {
                        member.learner = false;
                    }
                }
                Change::Removed(id) => members.retain(|member| member.id != *id),
                Change::Learner { .. } => {}
            }
            Ok(members.clone())
        }
    }

    fn three(lost: Option<u64>) -> Group {
        Group {
            members: RefCell::new(vec![
                member(1, "gw-berlin", false),
                member(2, "gw-hamburg", false),
                member(3, "gw-munich", false),
                member(4, "srv-berlin", true),
            ]),
            lost,
            proposals: RefCell::new(Vec::new()),
            claim: RefCell::new(None),
            learning: false,
        }
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition, with the
    /// breakers -- after an unplanned loss the promotion proposed before
    /// the lost member's removal, which rule 4 holds for ever; a direct
    /// promotion with no quorum. Oracle: the changes proposed, in order.
    #[test]
    fn the_two_changes_come_in_their_order_and_rule_4_holds_the_wrong_one() {
        // Unplanned, three sites: the lost member first.
        let group = three(Some(1));
        let after = replaced(
            &group,
            &seats("srv-berlin"),
            ("gw-berlin", "srv-berlin"),
            Loss::Unplanned,
        )
        .expect("taken over");
        assert_eq!(
            *group.proposals.borrow(),
            [Change::Removed(1), Change::Promoted(4)]
        );
        assert!(
            after
                .iter()
                .any(|member| member.name == "srv-berlin" && !member.learner)
        );
        // Breaker: the promotion first, while the lost member is listed --
        // rule 4 holds it, since the lost member never applies anything.
        let group = three(Some(1));
        assert!(matches!(
            super::proposed(&group, &Change::Promoted(4)),
            Err(atomos_etcd::voters::Unchanged::Held(_))
        ));
        // Planned: promoted while the member answers, then removed.
        let group = three(None);
        replaced(
            &group,
            &seats("srv-berlin"),
            ("gw-berlin", "srv-berlin"),
            Loss::Planned,
        )
        .expect("handed over");
        assert_eq!(
            *group.proposals.borrow(),
            [Change::Promoted(4), Change::Removed(1)]
        );
        // Asked again once done: nothing left to do.
        replaced(
            &group,
            &seats("srv-berlin"),
            ("gw-berlin", "srv-berlin"),
            Loss::Planned,
        )
        .expect("done");
        assert_eq!(group.proposals.borrow().len(), 2);
        // Stopped between the two -- held by rule 4 -- and asked again:
        // the half left, in each order.
        for (loss, first) in [
            (Loss::Planned, Change::Promoted(4)),
            (Loss::Unplanned, Change::Removed(1)),
        ] {
            let group = three((loss == Loss::Unplanned).then_some(1));
            group.changed(&first).expect("the first half");
            group.proposals.borrow_mut().clear();
            replaced(
                &group,
                &seats("srv-berlin"),
                ("gw-berlin", "srv-berlin"),
                loss,
            )
            .expect("taken up");
            let left = match first {
                Change::Promoted(_) => Change::Removed(1),
                _ => Change::Promoted(4),
            };
            assert_eq!(*group.proposals.borrow(), [left], "{loss:?}");
        }
    }

    /// Verifies: REQ-CLUSTER-322. Technique: equivalence partitioning --
    /// too few sites for a quorum, a seat named wrongly, a group that holds
    /// the seats otherwise. Oracle: the refusal said, nothing proposed.
    #[test]
    fn a_takeover_without_a_quorum_or_of_the_wrong_seats_proposes_nothing() {
        // Unplanned, two sites: no change at all, the founding anew.
        let two = Group {
            members: RefCell::new(vec![
                member(1, "gw-berlin", false),
                member(2, "gw-hamburg", false),
                member(4, "srv-berlin", true),
            ]),
            lost: Some(1),
            proposals: RefCell::new(Vec::new()),
            claim: RefCell::new(None),
            learning: false,
        };
        assert_eq!(
            replaced(
                &two,
                &seats("srv-berlin"),
                ("gw-berlin", "srv-berlin"),
                Loss::Unplanned
            )
            .expect_err("no quorum")
            .to_string(),
            "no quorum is left without gw-berlin: srv-berlin's state goes to the founding anew \
             (10-absencefence), never promoted without the round"
        );
        assert!(two.proposals.borrow().is_empty());
        // Named wrongly: said, nothing proposed -- another site's learner,
        // seats the image does not give them.
        let group = three(None);
        let seated = seats("srv-berlin");
        assert!(matches!(
            replaced(&group, &seated, ("gw-berlin", "srv-hamburg"), Loss::Planned),
            Err(Untaken::Unseated(name)) if name == "srv-hamburg"
        ));
        assert!(matches!(
            replaced(&group, &seated, ("srv-berlin", "gw-berlin"), Loss::Planned),
            Err(Untaken::Unseated(name)) if name == "srv-berlin"
        ));
        assert!(matches!(
            replaced(&group, &seated, ("gw-berlin", "gw-hamburg"), Loss::Planned),
            Err(Untaken::Unseated(name)) if name == "gw-hamburg"
        ));
        // The group holds the image's member as a learner, or lists no
        // learner of that name.
        let mut odd = three(None);
        odd.members.get_mut()[0].learner = true;
        assert!(matches!(
            replaced(&odd, &seated, ("gw-berlin", "srv-berlin"), Loss::Planned),
            Err(Untaken::Unseated(name)) if name == "gw-berlin"
        ));
        odd.members
            .get_mut()
            .retain(|member| member.name != "srv-berlin");
        assert!(matches!(
            replaced(&odd, &seated, ("gw-berlin", "srv-berlin"), Loss::Planned),
            Err(Untaken::Unlisted(name)) if name == "srv-berlin"
        ));
        assert!(group.proposals.borrow().is_empty());
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition. Oracle: a
    /// member's seat joined as a learner is promoted once, a voter left as
    /// it is.
    #[test]
    fn a_member_s_seat_joined_as_a_learner_is_promoted_once() {
        // Hamburg's member, joined as a learner.
        let group = three(None);
        group.members.borrow_mut()[1].learner = true;
        promoted(&group, &seats("gw-hamburg")).expect("promoted");
        promoted(&group, &seats("gw-hamburg")).expect("a voter already");
        assert_eq!(*group.proposals.borrow(), [Change::Promoted(2)]);
        // Breaker: a learner's seat never promotes itself -- its site
        // would vote twice.
        assert!(matches!(
            promoted(&group, &seats("srv-berlin")),
            Err(Untaken::Unseated(name)) if name == "srv-berlin"
        ));
        let mut unlisted = seats("gw-nowhere");
        unlisted.peers.push(Peer {
            name: "gw-nowhere".to_owned(),
            site: "nowhere".to_owned(),
            seat: Seat::Member,
            addresses: Vec::new(),
        });
        assert!(matches!(
            promoted(&group, &unlisted),
            Err(Untaken::Unlisted(_))
        ));
        assert_eq!(group.proposals.borrow().len(), 1);
        // Berlin's member silent: rule 4 holds the promotion after the
        // claim was taken, and the claim is given back.
        let held = three(Some(1));
        held.members.borrow_mut()[1].learner = true;
        assert!(matches!(
            promoted(&held, &seats("gw-hamburg")),
            Err(Untaken::Unchanged(Unchanged::Held(Held::Unanswered {
                member: 1,
                ..
            })))
        ));
        assert_eq!(*held.claim.borrow(), None, "given back");
    }

    /// Verifies: REQ-CLUSTER-322. Technique: equivalence partitioning --
    /// the first other voter unreachable and the next answering, the seats'
    /// refusal (the group's answer, not asked again), no voter answering,
    /// no voter at all. Oracle: the fresh reader's finding -- a member's
    /// own etcd is a learner and answers no change, so a step goes through
    /// the other voters.
    #[test]
    fn a_step_is_taken_through_the_first_other_voter_that_answers() {
        let group = three(None);
        group.members.borrow_mut()[1].learner = true;
        let unreached = |name: &str| {
            (
                name.to_owned(),
                Err::<&Group, _>(atomos_etcd::Error::Unreached("no route".to_owned())),
            )
        };
        let taken = through(
            [unreached("gw-munich"), ("gw-berlin".to_owned(), Ok(&group))].into_iter(),
            |client| promoted(*client, &seats("gw-hamburg")),
        );
        assert!(taken.is_ok());
        assert_eq!(*group.proposals.borrow(), [Change::Promoted(2)]);
        // The seats refused: the group's answer, the next never asked.
        let asked = RefCell::new(0);
        let refused = through(
            [
                ("gw-berlin".to_owned(), Ok(&group)),
                ("gw-munich".to_owned(), Ok(&group)),
            ]
            .into_iter(),
            |client| {
                *asked.borrow_mut() += 1;
                promoted(*client, &seats("srv-berlin"))
            },
        );
        assert!(matches!(refused, Err(Untaken::Unseated(_))));
        assert_eq!(*asked.borrow(), 1);
        // No voter answers, the group's etcd refusing through the one that
        // is reached: said, each with why.
        let down = through(
            [unreached("gw-munich"), ("gw-berlin".to_owned(), Ok(&group))].into_iter(),
            |_| {
                Err::<(), _>(Untaken::Unchanged(Unchanged::Etcd(
                    atomos_etcd::Error::Unreached("refused".to_owned()),
                )))
            },
        );
        assert_eq!(
            down.expect_err("unanswered").to_string(),
            "no other voter of the group answered -- gw-munich: no route; gw-berlin: refused"
        );
        let none = through(
            std::iter::empty::<(String, Result<&Group, _>)>(),
            |_| Ok(()),
        );
        assert_eq!(
            none.expect_err("no voter").to_string(),
            "no other voter of the group answered -- the group has no other voter"
        );
        // A takeover goes the same way: the unreached voter passed over,
        // the planned handover taken through the next.
        let after = replace(
            [
                (
                    "gw-hamburg".to_owned(),
                    Err(atomos_etcd::Error::Unreached("no route".to_owned())),
                ),
                ("gw-munich".to_owned(), Ok(three(None))),
            ]
            .into_iter(),
            &seats("srv-berlin"),
            ("gw-berlin", "srv-berlin"),
            Loss::Planned,
        )
        .expect("handed over");
        assert_eq!(
            after
                .iter()
                .map(|member| (member.name.as_str(), member.learner))
                .collect::<Vec<_>>(),
            [
                ("gw-hamburg", false),
                ("gw-munich", false),
                ("srv-berlin", false)
            ]
        );
        let mut journal = atomos_journal::Recording::default();
        assert_eq!(
            promotion(Err(Untaken::Unanswered("x".to_owned())), &mut journal),
            crate::sites::AGAIN
        );
    }

    /// Verifies: REQ-CLUSTER-322. Technique: equivalence partitioning --
    /// promoted, held by the group, refused by the seats. Oracle: the
    /// promotion's unit starts it again on [`crate::sites::AGAIN`] alone.
    #[test]
    fn a_promotion_the_group_holds_is_asked_again_and_a_wrong_seat_stays_failed() {
        let mut journal = atomos_journal::Recording::default();
        assert_eq!(promotion(Ok(Vec::new()), &mut journal), 0);
        let held = Untaken::Unchanged(Unchanged::Held(Held::Claimed {
            change: "the learner 2 promoted".to_owned(),
        }));
        assert_eq!(promotion(Err(held), &mut journal), crate::sites::AGAIN);
        assert_eq!(
            promotion(
                Err(Untaken::Unseated("srv-berlin".to_owned())),
                &mut journal
            ),
            1
        );
        let said: Vec<&str> = journal
            .entries
            .iter()
            .map(|entry| entry.text.as_str())
            .collect();
        assert_eq!(
            said,
            [
                "atomos-node: the learner 2 promoted is held: another change was claimed over the \
                 members as they are and is not made yet -- one change at a time \
                 (etcd-io/raft#558)",
                "atomos-node: srv-berlin is not seated as the change needs it",
            ]
        );
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition -- the
    /// group's founder alone, with no other voter; a member its own etcd
    /// does not answer for, with no other voter, or held by the group
    /// through the others; its own etcd a learner, which asks the others.
    /// Oracle: the review's group of one -- a founder has no change to ask
    /// of the others, and its unit is never started again for ever.
    #[test]
    fn a_member_that_votes_already_asks_no_other_and_ends_its_promotion() {
        let mut journal = atomos_journal::Recording::default();
        let nobody = std::iter::empty::<(String, Result<Group, atomos_etcd::Error>)>;
        let silent = || Err::<Group, _>(atomos_etcd::Error::Silent("refused".to_owned()));
        // Its own etcd says it votes: done, no other asked.
        assert_eq!(
            promote(
                Ok(three(None)),
                nobody(),
                &seats("gw-hamburg"),
                &mut journal
            ),
            0
        );
        // Breaker: its own etcd silent and no other voter -- asked again,
        // as a learner whose group is not up is.
        assert_eq!(
            promote(silent(), nobody(), &seats("gw-hamburg"), &mut journal),
            crate::sites::AGAIN
        );
        // Breaker: its own etcd answers, as a learner -- the promotion is
        // asked of the others, never ended by any answer of its own.
        let learning = Group {
            learning: true,
            ..three(None)
        };
        assert_eq!(
            promote(Ok(learning), nobody(), &seats("gw-hamburg"), &mut journal),
            crate::sites::AGAIN
        );
        // The journal holds the breakers' lines alone: the founder said
        // nothing; its own etcd's refusal said where nothing answered.
        let said: Vec<&str> = journal
            .entries
            .iter()
            .map(|entry| entry.text.as_str())
            .collect();
        assert_eq!(
            said,
            [
                "atomos-node: no other voter of the group answered -- the group has no other \
                 voter; its own member: refused",
                "atomos-node: no other voter of the group answered -- the group has no other voter"
            ]
        );
        // Its own etcd silent, the group holding the promotion -- Berlin's
        // member lost: asked again through the others.
        let held = three(Some(1));
        held.members.borrow_mut()[1].learner = true;
        assert_eq!(
            promote(
                silent(),
                [("gw-munich".to_owned(), Ok(held))].into_iter(),
                &seats("gw-hamburg"),
                &mut journal
            ),
            crate::sites::AGAIN
        );
    }
}
