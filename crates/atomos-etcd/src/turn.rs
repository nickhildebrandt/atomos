// SPDX-License-Identifier: Apache-2.0

//! The cluster's one turn to take a voter away (decision 0148, amended
//! 2026-12-26; roadmap M5.244): what a member of a cluster restarting into
//! a new version holds, from the moment it is admitted until it is back and
//! the quorum is whole again, so that of two members asked to restart at
//! the same moment -- two administrators' `atomos publish`, each from a
//! shell of their own, who do not know of each other -- exactly one goes.
//!
//! **The mechanism.** The turn is one key of the cluster's own etcd,
//! [`KEY`], taken by a transaction that puts it only where it is absent,
//! its value the taker's member ID. etcd runs every transaction through
//! raft, in one order every member agrees on (linearizable, etcd's API
//! guarantees): of two that ask at once, the first puts the key and the
//! second finds it, and is told whose it is. Asking how the others stand
//! cannot do this alone -- two members that look at the same moment each
//! find the others reached, and each would go.
//!
//! **An admission** ([`Admission`]) asks, in this order, one question at a
//! time: the members -- where this server's own etcd takes no connection
//! its voter is down already, and a restart takes nothing more; where it is
//! no voter, or alone, it takes none -- then the turn, then whether the
//! others keep the quorum without it ([`crate::quorum`]). Holding the turn
//! is asked first, so that the standing it then reads is one no other
//! admission is changing: a member that held it before gave it back only
//! once it was back and the quorum whole. Not admitted within its bound,
//! it gives the turn back.
//!
//! **A rejoin** ([`Rejoin`]) is a member's look once it starts again: its
//! etcd answering, and the others keeping the quorum without it -- the
//! moment another may go -- it gives the turn back.
//!
//! **The lease.** The turn is put under a lease of [`HELD_FOR`], so that a
//! member that never comes back holds it no longer. It outlasts the one
//! stretch nothing else covers: the admission that took it and the stop
//! of its machine after it, minutes. Once the member's etcd answers again
//! on its start, it puts the turn again under a lease of its own
//! ([`Renewal`]), so that the turn outlasts its trial of the new version
//! and its rejoin however long the start took -- a slow firmware, a vault
//! that waited for its passphrase. Where a lease lapses anyway -- a start
//! that took longer than [`HELD_FOR`], a member that never comes back --
//! nothing is lost: a member away is read as away by any admission, and a
//! start again the machine decides alone on trial, into the version before,
//! is itself admitted (decision 0148, amended 2026-12-26), so that no
//! restart of atomos's takes a second voter.

use std::time::Duration;

use atomos_monotonic::Clock;

use crate::answers::Members;
use crate::quorum::{LOOKED_AGAIN, Standing, looked, takes_no_voter};
use crate::{Error, Expected, Keys, Then};

/// The key of the cluster's turn, in its etcd: beside Kubernetes'
/// `/registry/`, which k3s keeps there, and none of it.
pub const KEY: &str = "/atomos/voters/turn";

/// How long the turn lasts where its holder never gives it back: half an
/// hour -- from its admission, [`WITHIN`] and its last questions, a
/// shutdown, systemd's 90 seconds a unit, and a start, until its etcd
/// answers and [`Renewal`] puts it again; and from that renewal, the trial
/// window of a quarter of an hour after which a version not marked good is
/// started out of (decision 0067), counted from the vault's opening before
/// k3s starts, and the rejoin's [`WITHIN`], with a margin. A member back
/// gives it back at once ([`Rejoin`]).
pub const HELD_FOR: Duration = Duration::from_mins(30);

/// How long an admission and a rejoin are waited for: a start of k3s,
/// which brings a voter that was stopped back and makes a member that joins
/// a voter -- four minutes, the bound the test daemon's attack round gives
/// a machine to be back.
pub const WITHIN: Duration = Duration::from_mins(4);

/// The turn's value for the member `id`: its ID, hexadecimal, as etcd
/// writes an ID.
fn whose(id: u64) -> Vec<u8> {
    format!("{id:x}").into_bytes()
}

/// The most of a holder's value said: an ID is sixteen digits.
const LONGEST_HOLDER: usize = 32;

/// Who holds the turn.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Taken {
    /// This member.
    Own,
    /// Another, as its value says it.
    By(String),
}

/// The turn taken for `own`, under the lease in `lease` -- granted at the
/// first try and kept there for the next, so that a turn taken after a
/// wait has what remains of it: where its key is absent, put; where it
/// holds `own`'s from an ask before, put again under this lease.
fn take(etcd: &dyn Keys, own: u64, lease: &mut Option<i64>) -> Result<Taken, Error> {
    let granted = if let Some(granted) = *lease {
        granted
    } else {
        let granted = etcd.granted(HELD_FOR.as_secs())?;
        *lease = Some(granted);
        granted
    };
    let value = whose(own);
    let put = Then::Put {
        value: value.clone(),
        lease: granted,
    };
    let first = etcd.compared(KEY, &Expected::Absent, &put)?;
    if first.succeeded {
        return Ok(Taken::Own);
    }
    match first.value {
        Some(held) if held == value => {
            if etcd
                .compared(KEY, &Expected::Holding(value), &put)?
                .succeeded
            {
                Ok(Taken::Own)
            } else {
                Err(Error::ChangedHands)
            }
        }
        Some(held) => Ok(Taken::By(
            String::from_utf8_lossy(&held)
                .chars()
                .filter(|character| !character.is_control())
                .take(LONGEST_HOLDER)
                .collect(),
        )),
        None => Err(Error::NeitherFreeNorHeld),
    }
}

/// The turn given back where `own` holds it, and left where it does not.
///
/// # Errors
///
/// Where etcd did not run the transaction.
pub fn given_back(etcd: &dyn Keys, own: u64) -> Result<(), Error> {
    etcd.compared(KEY, &Expected::Holding(whose(own)), &Then::Delete)
        .map(|_| ())
}

/// What one step of a wait came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Advanced<T> {
    /// It came to its end.
    Done(T),
    /// The next question is asked at once.
    Asking,
    /// The next is asked after a pause: what it waits for is its
    /// [`Waiting::last`].
    Waiting,
}

/// A wait that asks etcd one question a step.
pub trait Waiting<T> {
    /// One question asked of `etcd`, and what it came to.
    fn advance(&mut self, etcd: &dyn Keys) -> Advanced<T>;

    /// What it waits for, as the last answer said it.
    fn last(&self) -> &str;

    /// What it comes to where its bound ends it: nothing, by default -- it
    /// was not done.
    fn ended(&self) -> Option<T> {
        None
    }
}

/// Why a restart is admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admitted {
    /// This server's own etcd took no connection for as long as the
    /// admission waits -- a start of k3s: its voter is down, and the
    /// restart takes nothing more.
    Down,
    /// This server holds no voter: a learner, a member not listed, or one
    /// alone in its cluster.
    NoVoter,
    /// The turn held, and the other voters keep the quorum without it.
    Kept,
}

impl Admitted {
    /// Why, said.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Down => {
                "this server's etcd took no connection while it was waited for: its voter is down"
            }
            Self::NoVoter => "this server holds no voter of its cluster's etcd",
            Self::Kept => {
                "the cluster's turn taken, and the other voters keep the quorum without this one"
            }
        }
    }
}

/// Where an admission is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Step {
    /// The members are asked.
    Listing,
    /// The turn is asked, for the members listed.
    Taking(Members),
    /// Whether the others keep the quorum is asked.
    Judging(Members),
}

/// A restart of this server asked to be admitted: a step a question.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Admission {
    step: Step,
    /// The lease the turn is put under, once granted.
    lease: Option<i64>,
    /// This member, once listed.
    own: Option<u64>,
    /// Whether this server's own etcd took no connection at every look so
    /// far: once one answered, it is no longer down for this admission.
    down: bool,
    last: String,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            step: Step::Listing,
            lease: None,
            own: None,
            down: true,
            last: "nothing asked yet".to_owned(),
        }
    }
}

impl Admission {
    /// The turn given back, where this admission may have taken it: what
    /// one that ends without admitting does, so that the next member is not
    /// held for its lease.
    ///
    /// # Errors
    ///
    /// Where etcd did not run the transaction.
    pub fn given_back(&self, etcd: &dyn Keys) -> Result<(), Error> {
        match (self.lease, self.own) {
            (Some(_), Some(own)) => given_back(etcd, own),
            _ => Ok(()),
        }
    }
}

impl Waiting<Admitted> for Admission {
    fn advance(&mut self, etcd: &dyn Keys) -> Advanced<Admitted> {
        match std::mem::replace(&mut self.step, Step::Listing) {
            Step::Listing => {
                let members = etcd.members();
                // Down is said only where it stayed so at every look: k3s
                // may be starting again, its voter back in a moment, and a
                // look that found it answering -- or k3s restarting while
                // another voter is away -- is no voter down.
                self.down &= matches!(members, Ok(None));
                match members {
                    Ok(None) => {
                        "this server's etcd takes no connection: k3s may be starting again"
                            .clone_into(&mut self.last);
                        Advanced::Waiting
                    }
                    Ok(Some(members)) if takes_no_voter(&members) => {
                        Advanced::Done(Admitted::NoVoter)
                    }
                    Ok(Some(members)) => {
                        self.own = Some(members.answering);
                        self.step = Step::Taking(members);
                        Advanced::Asking
                    }
                    Err(why) => {
                        self.last = format!("etcd did not say its members: {why}");
                        Advanced::Waiting
                    }
                }
            }
            Step::Taking(members) => match take(etcd, members.answering, &mut self.lease) {
                Ok(Taken::Own) => {
                    self.step = Step::Judging(members);
                    Advanced::Asking
                }
                Ok(Taken::By(holder)) => {
                    self.last = format!(
                        "member {holder} holds the cluster's turn: it restarts, and gives the \
                         turn back once it is back and the quorum whole"
                    );
                    Advanced::Waiting
                }
                Err(why) => {
                    self.last = format!("the cluster's turn was not taken: {why}");
                    Advanced::Waiting
                }
            },
            Step::Judging(members) => match looked(etcd, &members) {
                Standing::Kept => Advanced::Done(Admitted::Kept),
                short @ Standing::Short { .. } => {
                    self.last = short.said();
                    Advanced::Waiting
                }
            },
        }
    }

    fn last(&self) -> &str {
        &self.last
    }

    fn ended(&self) -> Option<Admitted> {
        self.down.then_some(Admitted::Down)
    }
}

/// The turn taken at once where it is free, for a restart an administrator
/// risked: one try, no wait, so that another server's admission waits for
/// this one while it is away. Whether it was taken.
///
/// # Errors
///
/// Where etcd did not say its members or did not run the transaction.
pub fn taken_at_once(etcd: &dyn Keys) -> Result<bool, Error> {
    let Some(members) = etcd.members()? else {
        return Ok(false);
    };
    if takes_no_voter(&members) {
        return Ok(false);
    }
    Ok(take(etcd, members.answering, &mut None)? == Taken::Own)
}

/// What a renewal came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewed {
    /// This member held the turn, and holds it again under a lease of
    /// [`HELD_FOR`] from now.
    Held,
    /// This member does not hold the turn: nothing to renew.
    NotHeld,
    /// This server holds no voter of its cluster's etcd.
    NoVoter,
}

impl Renewed {
    /// What it came to, said.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Held => {
                "the cluster's turn this server holds is held again for half an hour, through its \
                 trial and its rejoin"
            }
            Self::NotHeld => "this server does not hold the cluster's turn: nothing to renew",
            Self::NoVoter => "this server holds no voter of its cluster's etcd",
        }
    }
}

/// Where a renewal is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Renewing {
    /// The members are asked.
    Listing,
    /// The turn is put again for this member, where it holds it.
    Putting(u64),
}

/// This server's turn renewed once its etcd answers on a start: where it
/// holds the turn -- it restarted on it -- the turn put again, compared on
/// its own value, under a lease granted now, so that the lease the
/// admission took counts no longer than to this start.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Renewal {
    step: Renewing,
    last: String,
}

impl Default for Renewal {
    fn default() -> Self {
        Self {
            step: Renewing::Listing,
            last: "nothing asked yet".to_owned(),
        }
    }
}

impl Waiting<Renewed> for Renewal {
    fn advance(&mut self, etcd: &dyn Keys) -> Advanced<Renewed> {
        match std::mem::replace(&mut self.step, Renewing::Listing) {
            Renewing::Listing => match etcd.members() {
                Ok(None) => {
                    "this server's etcd takes no connection yet".clone_into(&mut self.last);
                    Advanced::Waiting
                }
                Ok(Some(members)) if takes_no_voter(&members) => Advanced::Done(Renewed::NoVoter),
                Ok(Some(members)) => {
                    self.step = Renewing::Putting(members.answering);
                    Advanced::Asking
                }
                Err(why) => {
                    self.last = format!("etcd did not say its members: {why}");
                    Advanced::Waiting
                }
            },
            Renewing::Putting(own) => match renewed(etcd, own) {
                Ok(true) => Advanced::Done(Renewed::Held),
                Ok(false) => Advanced::Done(Renewed::NotHeld),
                Err(why) => {
                    self.last = format!("the cluster's turn was not put again: {why}");
                    self.step = Renewing::Putting(own);
                    Advanced::Waiting
                }
            },
        }
    }

    fn last(&self) -> &str {
        &self.last
    }
}

/// The turn put again for `own` under a lease granted now, where `own`
/// holds it: whether it held it.
fn renewed(etcd: &dyn Keys, own: u64) -> Result<bool, Error> {
    let lease = etcd.granted(HELD_FOR.as_secs())?;
    let value = whose(own);
    Ok(etcd
        .compared(
            KEY,
            &Expected::Holding(value.clone()),
            &Then::Put { value, lease },
        )?
        .succeeded)
}

/// Where a rejoin is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Again {
    /// The members are asked.
    Listing,
    /// Whether the others keep the quorum is asked.
    Judging(Members),
    /// The turn is given back by this member.
    GivingBack(u64),
}

/// This server's look once it starts again: back, and the quorum whole.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rejoin {
    step: Again,
    last: String,
}

impl Default for Rejoin {
    fn default() -> Self {
        Self {
            step: Again::Listing,
            last: "nothing asked yet".to_owned(),
        }
    }
}

impl Waiting<()> for Rejoin {
    fn advance(&mut self, etcd: &dyn Keys) -> Advanced<()> {
        match std::mem::replace(&mut self.step, Again::Listing) {
            Again::Listing => match etcd.members() {
                Ok(None) => {
                    "this server's etcd takes no connection yet".clone_into(&mut self.last);
                    Advanced::Waiting
                }
                Ok(Some(members)) => {
                    self.step = Again::Judging(members);
                    Advanced::Asking
                }
                Err(why) => {
                    self.last = format!("etcd did not say its members: {why}");
                    Advanced::Waiting
                }
            },
            Again::Judging(members) => match looked(etcd, &members) {
                Standing::Kept => {
                    self.step = Again::GivingBack(members.answering);
                    Advanced::Asking
                }
                short @ Standing::Short { .. } => {
                    self.last = short.said();
                    Advanced::Waiting
                }
            },
            Again::GivingBack(own) => match given_back(etcd, own) {
                Ok(()) => Advanced::Done(()),
                Err(why) => {
                    self.last = format!("the cluster's turn was not given back: {why}");
                    self.step = Again::GivingBack(own);
                    Advanced::Waiting
                }
            },
        }
    }

    fn last(&self) -> &str {
        &self.last
    }
}

/// What one look of a wait came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Looked<T> {
    /// It came to its end.
    Done(T),
    /// It waits, and is looked at again after [`LOOKED_AGAIN`].
    Waits,
    /// It waits, and its bound is over: what the bound ends it with --
    /// what it comes to there, or that it did not within the bound.
    Bound(Result<T, Error>),
}

/// One look of a wait: `waiting` advanced against `etcd`, a question
/// after another, until it comes to its end or waits -- where it waits
/// and the time `waited` says then has reached `within`, ended by its
/// bound. The time is read once the look's questions are answered, each
/// of which may take its own deadline, so that a look begun within the
/// bound and ended past it is the last. What [`waited`] does between two
/// pauses, and what a simulation of several members runs at each of its
/// ticks, so that both run the one rule.
pub fn looked_once<T>(
    waiting: &mut dyn Waiting<T>,
    etcd: &dyn Keys,
    waited: &dyn Fn() -> Duration,
    within: Duration,
) -> Looked<T> {
    loop {
        match waiting.advance(etcd) {
            Advanced::Done(done) => return Looked::Done(done),
            Advanced::Asking => {}
            Advanced::Waiting if waited() >= within => {
                return Looked::Bound(waiting.ended().ok_or_else(|| Error::NotWithin {
                    seconds: within.as_secs(),
                    last: waiting.last().to_owned(),
                }));
            }
            Advanced::Waiting => return Looked::Waits,
        }
    }
}

/// `waiting` advanced against `etcd` until it comes to its end, pausing
/// [`LOOKED_AGAIN`] by `clock` where a step says to wait, for as long as
/// `within`; each time what it waits for changes, `said` is told it.
///
/// # Errors
///
/// Where it did not come to its end within it: what it waited for last.
pub fn waited<T>(
    waiting: &mut dyn Waiting<T>,
    etcd: &dyn Keys,
    clock: &dyn Clock,
    (within, said): (Duration, &mut dyn FnMut(&str)),
) -> Result<T, Error> {
    let started = clock.now();
    let mut told = String::new();
    loop {
        let waited = || clock.now().saturating_duration_since(started);
        let ended = match looked_once(waiting, etcd, &waited, within) {
            Looked::Done(done) => return Ok(done),
            Looked::Waits => None,
            Looked::Bound(ended) => Some(ended),
        };
        if told != waiting.last() {
            waiting.last().clone_into(&mut told);
            said(&told);
        }
        if let Some(ended) = ended {
            return ended;
        }
        // What it waits for -- etcd answering, the turn, the quorum -- is
        // asked again after the pause (decision 0148, amended 2026-12-26).
        clock.pause(LOOKED_AGAIN, atomos_monotonic::Pausing::RemoteBackoff);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeSet, VecDeque};
    use std::time::Duration;

    use atomos_monotonic::{Moved, Now as _};

    use super::{
        Admission, Admitted, Advanced, HELD_FOR, KEY, Looked, Rejoin, Renewal, Renewed, WITHIN,
        Waiting, given_back, looked_once, taken_at_once, waited,
    };
    use crate::answers::{Member, Members, Transacted};
    use crate::quorum::LOOKED_AGAIN;
    use crate::{Error, Etcd, Expected, Keys, Then};

    /// Three voters, this server the first, 0x1.
    fn three() -> Members {
        Members {
            answering: 1,
            members: (1..=3).map(|id| Member { id, learner: false }).collect(),
        }
    }

    /// A transaction's answer.
    fn came(succeeded: bool, value: Option<&[u8]>) -> Transacted {
        Transacted {
            succeeded,
            value: value.map(<[u8]>::to_vec),
        }
    }

    /// A member of etcd answering from queues, the last answer of each
    /// again once it is used up; and every key question it was asked.
    struct Scripted {
        members: RefCell<VecDeque<Result<Option<Members>, Error>>>,
        reached: RefCell<VecDeque<Result<BTreeSet<u64>, Error>>>,
        granted: RefCell<VecDeque<Result<i64, Error>>>,
        compared: RefCell<VecDeque<Result<Transacted, Error>>>,
        asked: RefCell<Vec<(String, Expected, Then)>>,
        leases: RefCell<Vec<u64>>,
    }

    /// The next of `queue`: its front, the last kept.
    fn next<T: Clone>(queue: &RefCell<VecDeque<T>>) -> T {
        let mut queue = queue.borrow_mut();
        if queue.len() > 1 {
            queue.pop_front().expect("answered")
        } else {
            queue.front().cloned().expect("answered")
        }
    }

    impl Etcd for Scripted {
        fn members(&self) -> Result<Option<Members>, Error> {
            next(&self.members)
        }

        fn reached(&self) -> Result<BTreeSet<u64>, Error> {
            next(&self.reached)
        }
    }

    impl Keys for Scripted {
        fn granted(&self, seconds: u64) -> Result<i64, Error> {
            self.leases.borrow_mut().push(seconds);
            next(&self.granted)
        }

        fn compared(
            &self,
            key: &str,
            expected: &Expected,
            then: &Then,
        ) -> Result<Transacted, Error> {
            self.asked
                .borrow_mut()
                .push((key.to_owned(), expected.clone(), then.clone()));
            next(&self.compared)
        }
    }

    fn scripted(
        members: Vec<Result<Option<Members>, Error>>,
        reached: Vec<&[u64]>,
        compared: Vec<Result<Transacted, Error>>,
    ) -> Scripted {
        Scripted {
            members: RefCell::new(members.into()),
            reached: RefCell::new(
                reached
                    .into_iter()
                    .map(|reached| Ok(reached.iter().copied().collect()))
                    .collect(),
            ),
            granted: RefCell::new([Ok(7)].into()),
            compared: RefCell::new(compared.into()),
            asked: RefCell::new(Vec::new()),
            leases: RefCell::new(Vec::new()),
        }
    }

    /// The turn put for this server, 0x1, under lease 7.
    fn put() -> Then {
        Then::Put {
            value: b"1".to_vec(),
            lease: 7,
        }
    }

    /// `waiting` advanced until it is done or waits, and what it came to.
    fn until_it_waits<T>(waiting: &mut dyn Waiting<T>, etcd: &Scripted) -> Advanced<T> {
        loop {
            match waiting.advance(etcd) {
                Advanced::Asking => {}
                other => return other,
            }
        }
    }

    #[test]
    fn a_restart_is_admitted_with_the_turn_held_and_the_others_keeping_the_quorum() {
        // Requirement: roadmap M5.244 -- a member restarts only while the
        // other voters keep the quorum without it, holding the cluster's
        // one turn. Technique: state transitions, a question a step, in
        // the order the module gives. Oracle: the questions asked, by key,
        // comparison and request, and the lease's length.
        let etcd = scripted(
            vec![Ok(Some(three()))],
            vec![&[2, 3]],
            vec![Ok(came(true, None))],
        );
        let mut admission = Admission::default();
        assert_eq!(admission.advance(&etcd), Advanced::Asking);
        assert_eq!(admission.advance(&etcd), Advanced::Asking);
        assert_eq!(admission.advance(&etcd), Advanced::Done(Admitted::Kept));
        assert_eq!(
            *etcd.asked.borrow(),
            [(KEY.to_owned(), Expected::Absent, put())]
        );
        assert_eq!(*etcd.leases.borrow(), [HELD_FOR.as_secs()]);
        assert_eq!(HELD_FOR, Duration::from_mins(30));
        assert_eq!(
            Admitted::Kept.said(),
            "the cluster's turn taken, and the other voters keep the quorum without this one"
        );
    }

    #[test]
    fn a_risked_restart_takes_the_turn_where_it_is_free_with_one_try() {
        // Requirement: roadmap M5.244 -- a restart an administrator risked
        // waits for nothing, and still holds the turn where it is free, so
        // that another server's admission waits for it. Technique:
        // equivalence partitioning over what etcd says: the turn free, held
        // by another, this server down or holding no voter, etcd not
        // answering. Oracle: the transactions asked, one at most.
        let free = scripted(
            vec![Ok(Some(three()))],
            vec![&[]],
            vec![Ok(came(true, None))],
        );
        assert_eq!(taken_at_once(&free), Ok(true));
        assert_eq!(
            *free.asked.borrow(),
            [(KEY.to_owned(), Expected::Absent, put())]
        );
        let held = scripted(
            vec![Ok(Some(three()))],
            vec![&[]],
            vec![Ok(came(false, Some(b"2")))],
        );
        assert_eq!(taken_at_once(&held), Ok(false));
        assert_eq!(held.asked.borrow().len(), 1);
        let alone = Members {
            answering: 1,
            members: vec![Member {
                id: 1,
                learner: false,
            }],
        };
        for members in [Ok(None), Ok(Some(alone))] {
            let etcd = scripted(vec![members], vec![&[]], vec![]);
            assert_eq!(taken_at_once(&etcd), Ok(false));
            assert!(etcd.asked.borrow().is_empty());
        }
        let silent = scripted(
            vec![Err(Error::Unreached("refused".to_owned()))],
            vec![&[]],
            vec![],
        );
        assert_eq!(
            taken_at_once(&silent),
            Err(Error::Unreached("refused".to_owned()))
        );
    }

    #[test]
    fn a_server_whose_voter_is_down_or_that_holds_none_is_admitted_without_the_turn() {
        // Technique: equivalence partitioning over what the members say:
        // its own etcd down, this server a learner, alone. Oracle: decision
        // 0148, amended 2026-12-26 -- a voter down already is taken by
        // nothing more, and a server that holds none takes none; no turn
        // asked for either.
        // Down where it stays so for the whole wait, a start of k3s; and
        // where it answers again within it, asked as any.
        let down = scripted(vec![Ok(None)], vec![&[]], vec![]);
        let mut admission = Admission::default();
        assert_eq!(admission.advance(&down), Advanced::Waiting);
        assert_eq!(admission.ended(), Some(Admitted::Down));
        let clock = Moved::new();
        let started = clock.now();
        assert_eq!(
            waited(
                &mut Admission::default(),
                &down,
                &clock,
                (WITHIN, &mut |_: &str| {})
            ),
            Ok(Admitted::Down)
        );
        assert_eq!(clock.now() - started, WITHIN);
        assert!(down.asked.borrow().is_empty());
        let back = scripted(
            vec![Ok(None), Ok(Some(three()))],
            vec![&[2, 3]],
            vec![Ok(came(true, None))],
        );
        assert_eq!(
            waited(
                &mut Admission::default(),
                &back,
                &Moved::new(),
                (WITHIN, &mut |_: &str| {})
            ),
            Ok(Admitted::Kept)
        );
        let mut learning = three();
        learning.members[0].learner = true;
        let alone = Members {
            answering: 1,
            members: vec![Member {
                id: 1,
                learner: false,
            }],
        };
        for members in [learning, alone] {
            let etcd = scripted(vec![Ok(Some(members))], vec![&[]], vec![]);
            assert_eq!(
                Admission::default().advance(&etcd),
                Advanced::Done(Admitted::NoVoter)
            );
            assert!(etcd.asked.borrow().is_empty());
        }
        assert_eq!(
            Admitted::Down.said(),
            "this server's etcd took no connection while it was waited for: its voter is down"
        );
        assert_eq!(
            Admitted::NoVoter.said(),
            "this server holds no voter of its cluster's etcd"
        );
    }

    #[test]
    fn a_turn_another_member_holds_is_waited_for_and_named() {
        // Requirement: of two members that ask at once, exactly one goes:
        // the second finds the first's key. Technique: the transaction
        // failing with the holder's value. Oracle: what it says it waits
        // for, naming the holder as etcd writes an ID.
        let etcd = scripted(
            vec![Ok(Some(three()))],
            vec![&[2, 3]],
            vec![Ok(came(false, Some(b"2a")))],
        );
        let mut admission = Admission::default();
        assert_eq!(admission.last(), "nothing asked yet");
        assert_eq!(until_it_waits(&mut admission, &etcd), Advanced::Waiting);
        assert_eq!(
            admission.last(),
            "member 2a holds the cluster's turn: it restarts, and gives the turn back once it is \
             back and the quorum whole"
        );
        // A holder's value of control characters and length is said
        // without them, and cut.
        let etcd = scripted(
            vec![Ok(Some(three()))],
            vec![&[2, 3]],
            vec![
                Ok(came(false, Some(&[b'a'; 40]))),
                Ok(came(false, Some(b"\x1b[2J"))),
            ],
        );
        let mut admission = Admission::default();
        until_it_waits(&mut admission, &etcd);
        assert!(
            admission
                .last()
                .starts_with(&format!("member {} holds", "a".repeat(32)))
        );
        until_it_waits(&mut admission, &etcd);
        assert!(admission.last().starts_with("member [2J holds"));
    }

    #[test]
    fn its_own_turn_from_an_ask_before_is_taken_again_under_the_new_lease() {
        // Technique: state transitions over the key: held by this member
        // from an ask before -- put again where it still holds its value --
        // and lost between the two transactions, or said neither free nor
        // held. Oracle: the comparisons asked, and what it waits for.
        let etcd = scripted(
            vec![Ok(Some(three()))],
            vec![&[2, 3]],
            vec![Ok(came(false, Some(b"1"))), Ok(came(true, None))],
        );
        let mut admission = Admission::default();
        assert_eq!(
            until_it_waits(&mut admission, &etcd),
            Advanced::Done(Admitted::Kept)
        );
        assert_eq!(
            *etcd.asked.borrow(),
            [
                (KEY.to_owned(), Expected::Absent, put()),
                (KEY.to_owned(), Expected::Holding(b"1".to_vec()), put())
            ]
        );
        for (compared, said) in [
            (
                vec![Ok(came(false, Some(b"1"))), Ok(came(false, Some(b"2")))],
                "the cluster's turn was not taken: it changed hands while this member took it \
                 again",
            ),
            (
                vec![Ok(came(false, None))],
                "the cluster's turn was not taken: etcd said it was neither free nor held",
            ),
            (
                vec![Err(Error::Status {
                    status: 503,
                    said: "no leader".to_owned(),
                })],
                "the cluster's turn was not taken: HTTP 503: no leader",
            ),
        ] {
            let etcd = scripted(vec![Ok(Some(three()))], vec![&[2, 3]], compared);
            let mut admission = Admission::default();
            assert_eq!(until_it_waits(&mut admission, &etcd), Advanced::Waiting);
            assert_eq!(admission.last(), said);
        }
        // A lease etcd does not grant: nothing put, said.
        let etcd = scripted(vec![Ok(Some(three()))], vec![&[2, 3]], vec![]);
        *etcd.granted.borrow_mut() = [Err(Error::Status {
            status: 503,
            said: "no leader".to_owned(),
        })]
        .into();
        let mut admission = Admission::default();
        assert_eq!(until_it_waits(&mut admission, &etcd), Advanced::Waiting);
        assert_eq!(
            admission.last(),
            "the cluster's turn was not taken: HTTP 503: no leader"
        );
        assert!(etcd.asked.borrow().is_empty());
    }

    #[test]
    fn an_admission_without_the_quorum_waits_its_bound_then_gives_the_turn_back_and_says_why() {
        // Requirement: roadmap M5.244 -- it waits, bounded by one start of
        // k3s, saying what it waits for, then refuses with the counts; and
        // the turn it took is given back. Technique: state transitions on a
        // clock that moves only by the pauses: a member gone for good.
        // Oracle: the bound, the counts, what was said and when, and the
        // transaction that gives the turn back.
        let etcd = scripted(
            vec![Ok(Some(three()))],
            vec![&[3]],
            vec![Ok(came(true, None))],
        );
        let clock = Moved::new();
        let started = clock.now();
        let mut said = Vec::new();
        let mut admission = Admission::default();
        let refused = waited(
            &mut admission,
            &etcd,
            &clock,
            (WITHIN, &mut |what: &str| said.push(what.to_owned())),
        )
        .expect_err("short");
        assert_eq!(
            refused.to_string(),
            "not within 240 s: 1 of the 2 other voters reached, of 3 voters, whose quorum is 2; \
             member 2: no raft stream of this member's reaches it"
        );
        assert_eq!(clock.now() - started, WITHIN);
        // Said once, as it began to wait: it did not change.
        assert_eq!(
            said,
            [
                "1 of the 2 other voters reached, of 3 voters, whose quorum is 2; member 2: no raft \
              stream of this member's reaches it"
            ]
        );
        admission.given_back(&etcd).expect("given back");
        assert_eq!(
            etcd.asked.borrow().last(),
            Some(&(
                KEY.to_owned(),
                Expected::Holding(b"1".to_vec()),
                Then::Delete
            ))
        );
        // One that took nothing gives nothing back.
        let silent = scripted(
            vec![Err(Error::Unreached("io: timed out".to_owned()))],
            vec![&[]],
            vec![],
        );
        let mut admission = Admission::default();
        let refused = waited(
            &mut admission,
            &silent,
            &Moved::new(),
            (Duration::ZERO, &mut |_: &str| {}),
        )
        .expect_err("silent");
        assert_eq!(
            refused.to_string(),
            "not within 0 s: etcd did not say its members: io: timed out"
        );
        admission.given_back(&silent).expect("nothing to give back");
        assert!(silent.asked.borrow().is_empty());
    }

    #[test]
    fn a_wait_that_comes_to_its_end_says_each_change_and_pauses_between_looks() {
        // Technique: state transitions -- etcd silent, then the other
        // member's turn, then kept. Oracle: the clock and what was said.
        let etcd = scripted(
            vec![
                Err(Error::Unreached("io: Connection refused".to_owned())),
                Ok(Some(three())),
            ],
            vec![&[2, 3]],
            vec![Ok(came(false, Some(b"2"))), Ok(came(true, None))],
        );
        let clock = Moved::new();
        let started = clock.now();
        let mut said = Vec::new();
        let admitted = waited(
            &mut Admission::default(),
            &etcd,
            &clock,
            (WITHIN, &mut |what: &str| said.push(what.to_owned())),
        );
        assert_eq!(admitted, Ok(Admitted::Kept));
        assert_eq!(clock.now() - started, LOOKED_AGAIN * 2);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].starts_with("etcd did not say its members"));
        assert!(said[1].starts_with("member 2 holds the cluster's turn"));
    }

    /// Verifies: REQ-UPDATE-231. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn one_look_asks_until_its_wait_waits_and_its_bound_ends_it_as_the_wait_does() {
        // The one step a unit's wait and a simulation of several members
        // both take: below the bound by the least time a clock says, it
        // waits; at the bound, it ends as the wait ends -- not within it,
        // or with what it comes to there; done within the look whatever
        // the time.
        let short = || {
            scripted(
                vec![Ok(Some(three()))],
                vec![&[3]],
                vec![Ok(came(true, None))],
            )
        };
        let etcd = short();
        let mut admission = Admission::default();
        let below = WITHIN
            .checked_sub(Duration::from_nanos(1))
            .expect("a bound above nought");
        assert_eq!(
            looked_once(&mut admission, &etcd, &|| below, WITHIN),
            Looked::Waits
        );
        assert_eq!(
            looked_once(&mut admission, &etcd, &|| WITHIN, WITHIN),
            Looked::Bound(Err(Error::NotWithin {
                seconds: WITHIN.as_secs(),
                last: admission.last().to_owned(),
            }))
        );
        let down = scripted(vec![Ok(None)], vec![&[]], vec![]);
        assert_eq!(
            looked_once(&mut Admission::default(), &down, &|| WITHIN, WITHIN),
            Looked::Bound(Ok(Admitted::Down))
        );
        let kept = scripted(
            vec![Ok(Some(three()))],
            vec![&[2, 3]],
            vec![Ok(came(true, None))],
        );
        assert_eq!(
            looked_once(&mut Admission::default(), &kept, &|| WITHIN * 2, WITHIN),
            Looked::Done(Admitted::Kept)
        );
        // The time is read once the look's questions are answered: what
        // was asked as the clock was read is all the look asked.
        let slow = short();
        let asked_then = Cell::new(None);
        let past = || {
            asked_then.set(Some(slow.asked.borrow().len()));
            WITHIN
        };
        assert!(matches!(
            looked_once(&mut Admission::default(), &slow, &past, WITHIN),
            Looked::Bound(Err(Error::NotWithin { .. }))
        ));
        assert_eq!(asked_then.get(), Some(1));
        assert_eq!(slow.asked.borrow().len(), 1);
    }

    #[test]
    fn a_member_started_again_gives_the_turn_back_once_it_is_back_and_the_quorum_whole() {
        // Requirement: roadmap M5.244 -- the turn is held until the member
        // is back and the quorum whole; then the next may go. Technique:
        // state transitions over its look once it starts: its etcd not yet
        // answering, the others not yet reached, a refusal to give back,
        // then given back. Oracle: what it waits for, and the transaction.
        let etcd = scripted(
            vec![Ok(None), Ok(Some(three()))],
            vec![&[3], &[2, 3]],
            vec![
                Err(Error::Status {
                    status: 503,
                    said: "no leader".to_owned(),
                }),
                Ok(came(true, None)),
            ],
        );
        let mut rejoin = Rejoin::default();
        assert_eq!(rejoin.last(), "nothing asked yet");
        assert_eq!(until_it_waits(&mut rejoin, &etcd), Advanced::Waiting);
        assert_eq!(rejoin.last(), "this server's etcd takes no connection yet");
        assert_eq!(until_it_waits(&mut rejoin, &etcd), Advanced::Waiting);
        assert!(rejoin.last().starts_with("1 of the 2 other voters reached"));
        assert_eq!(until_it_waits(&mut rejoin, &etcd), Advanced::Waiting);
        assert_eq!(
            rejoin.last(),
            "the cluster's turn was not given back: HTTP 503: no leader"
        );
        assert_eq!(until_it_waits(&mut rejoin, &etcd), Advanced::Done(()));
        assert_eq!(
            *etcd.asked.borrow(),
            [
                (
                    KEY.to_owned(),
                    Expected::Holding(b"1".to_vec()),
                    Then::Delete
                ),
                (
                    KEY.to_owned(),
                    Expected::Holding(b"1".to_vec()),
                    Then::Delete
                )
            ]
        );
        // etcd silent: said.
        let silent = scripted(
            vec![Err(Error::Unreached("io: timed out".to_owned()))],
            vec![&[]],
            vec![],
        );
        let mut rejoin = Rejoin::default();
        assert_eq!(rejoin.advance(&silent), Advanced::Waiting);
        assert_eq!(rejoin.last(), "etcd did not say its members: io: timed out");
        // Given back by a member that holds none leaves the key alone: the
        // comparison does not hold, and nothing is deleted.
        let held = scripted(vec![Ok(None)], vec![&[]], vec![Ok(came(false, Some(b"2")))]);
        assert_eq!(given_back(&held, 1), Ok(()));
    }

    #[test]
    fn a_member_that_answered_once_is_never_read_as_down_at_the_bound() {
        // Requirement: decision 0148, amended 2026-12-26 -- a restart is
        // admitted for a voter down only where its etcd took no connection
        // for all of its wait. Technique: fault injection -- the quorum
        // short while another voter is away, and k3s on this server
        // restarting at the very last look. Oracle: the wait ends unadmitted,
        // as the short quorum said it, never as a voter down.
        let restarting = scripted(
            vec![Ok(Some(three())), Ok(None)],
            vec![&[3]],
            vec![Ok(came(true, None))],
        );
        let refused = waited(
            &mut Admission::default(),
            &restarting,
            &Moved::new(),
            (WITHIN, &mut |_: &str| {}),
        );
        assert_eq!(
            refused,
            Err(Error::NotWithin {
                seconds: WITHIN.as_secs(),
                last: "this server's etcd takes no connection: k3s may be starting again"
                    .to_owned()
            })
        );
    }

    #[test]
    fn a_member_back_puts_the_turn_it_holds_again_under_a_lease_of_its_own() {
        // Requirement: decision 0148, amended 2026-12-26 -- once its etcd
        // answers on a start, the member that restarted holding the turn
        // holds it under a lease granted then, so that the lease outlasts
        // its trial and its rejoin however long its start took. Technique:
        // equivalence partitioning over the turn -- this member's, another's
        // -- and over this server -- a voter, a learner -- with etcd not yet
        // answering, and a transaction that fails once. Oracle: what it came
        // to, the transaction asked -- the turn compared on this member's own
        // value, never put where it is another's -- and the lease's length.
        let held = scripted(
            vec![Ok(None), Ok(Some(three()))],
            vec![&[]],
            vec![
                Err(Error::Unreached("the member did not answer".to_owned())),
                Ok(came(true, None)),
            ],
        );
        let mut told = Vec::new();
        assert_eq!(
            waited(
                &mut Renewal::default(),
                &held,
                &Moved::new(),
                (WITHIN, &mut |said: &str| told.push(said.to_owned()))
            ),
            Ok(Renewed::Held)
        );
        assert_eq!(
            told,
            [
                "this server's etcd takes no connection yet",
                "the cluster's turn was not put again: the member did not answer",
            ]
        );
        assert_eq!(
            *held.asked.borrow(),
            vec![(KEY.to_owned(), Expected::Holding(b"1".to_vec()), put()); 2]
        );
        assert_eq!(*held.leases.borrow(), [HELD_FOR.as_secs(); 2]);
        let another = scripted(
            vec![Ok(Some(three()))],
            vec![&[]],
            vec![Ok(came(false, Some(b"2")))],
        );
        assert_eq!(
            waited(
                &mut Renewal::default(),
                &another,
                &Moved::new(),
                (WITHIN, &mut |_: &str| {})
            ),
            Ok(Renewed::NotHeld)
        );
        let mut learning = three();
        learning.members[0].learner = true;
        let learner = scripted(vec![Ok(Some(learning))], vec![&[]], vec![]);
        assert_eq!(
            waited(
                &mut Renewal::default(),
                &learner,
                &Moved::new(),
                (WITHIN, &mut |_: &str| {})
            ),
            Ok(Renewed::NoVoter)
        );
        assert!(learner.asked.borrow().is_empty());
        // Its etcd never answers, or says no members: not within the bound.
        for (members, last) in [
            (
                Ok(None),
                "this server's etcd takes no connection yet".to_owned(),
            ),
            (
                Err(Error::Unreached("refused".to_owned())),
                "etcd did not say its members: refused".to_owned(),
            ),
        ] {
            let silent = scripted(vec![members], vec![&[]], vec![]);
            assert_eq!(
                waited(
                    &mut Renewal::default(),
                    &silent,
                    &Moved::new(),
                    (WITHIN, &mut |_: &str| {})
                ),
                Err(Error::NotWithin {
                    seconds: WITHIN.as_secs(),
                    last
                })
            );
        }
        assert_eq!(
            [Renewed::Held, Renewed::NotHeld, Renewed::NoVoter].map(Renewed::said),
            [
                "the cluster's turn this server holds is held again for half an hour, through \
                 its trial and its rejoin",
                "this server does not hold the cluster's turn: nothing to renew",
                "this server holds no voter of its cluster's etcd",
            ]
        );
    }
}
