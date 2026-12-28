// SPDX-License-Identifier: Apache-2.0

//! Whether the other voters keep the cluster's quorum without this
//! server's (decision 0148, amended 2026-12-26), from what its own member
//! of etcd says: its members as it lists them -- each a voter or a learner,
//! which counts for no quorum -- and the other voters its raft streams reach
//! now. etcd marks a peer inactive once a read or a write on its streams
//! fails, a stopped member's within the streams' five seconds. Of `V`
//! voters, this one among them, the others keep the quorum without it where
//! more than half of `V` of them are reached (Raft, section 5.2): this
//! member's own view, which says nothing of whether the others reach each
//! other -- the most a client on the server can ask, another member's HTTP
//! listener being its own loopback's. A server that is no voter takes none,
//! and one with no other member beside it has no quorum but its own to keep.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use crate::answers::{Member, Members};
use crate::{Error, Etcd};

/// How long between two looks at the members: etcd says no event when a
/// member is reached again -- whether it is is a question asked of it.
pub const LOOKED_AGAIN: Duration = Duration::from_secs(2);

/// How long one question is given whole, its policy's
/// ([`atomos_http_agent::policy::QUORUM`]): etcd answers its members, its
/// metrics, a lease and a transaction from what it holds -- one it does not
/// answer in this long is asked again at the next look.
pub const ANSWERED_WITHIN: Duration = atomos_http_agent::policy::QUORUM.deadline();

/// How the cluster stands for this server's voter taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// Taken, the others keep the quorum without it -- or it is no voter,
    /// or no other member stands beside it.
    Kept,
    /// Taken, the quorum would end: of `voters`, this one among them,
    /// `answered` of the others reached, `learners` beside them joining.
    Short {
        /// How many voters the cluster has.
        voters: usize,
        /// How many of the others are reached.
        answered: usize,
        /// How many members join as learners.
        learners: usize,
        /// Each other voter not counted: its ID as etcd writes it, and why.
        uncounted: Vec<(u64, String)>,
    },
}

impl Standing {
    /// What it is, said: how many of how many voters answered.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Kept => "the other voters keep the quorum without it".to_owned(),
            Self::Short {
                voters,
                answered,
                learners,
                uncounted,
            } => {
                let joining = match learners {
                    0 => String::new(),
                    1 => ", and one member joins".to_owned(),
                    more => format!(", and {more} members join"),
                };
                let why = uncounted.iter().fold(String::new(), |mut said, (id, why)| {
                    let _ = write!(said, "; member {id:x}: {why}");
                    said
                });
                let plural = if *voters == 1 { "voter" } else { "voters" };
                format!(
                    "{answered} of the {} other voters reached, of {voters} {plural}, whose quorum \
                     is {}{joining}{why}",
                    voters.saturating_sub(1),
                    voters / 2 + 1
                )
            }
        }
    }
}

/// Whether `members` leave this server's voter nothing to take: it is a
/// learner, or not listed, or no other member stands beside it.
#[must_use]
pub fn takes_no_voter(members: &Members) -> bool {
    let own = members
        .members
        .iter()
        .find(|member| member.id == members.answering);
    let alone = members
        .members
        .iter()
        .all(|member| member.id == members.answering);
    own.is_none_or(|own| own.learner) || alone
}

/// How the cluster `members` stands for this server's voter taken: each
/// other voter counted where `reached` says it is reached, and set down
/// with why where it says not.
pub fn standing(members: &Members, reached: impl Fn(&Member) -> Result<(), String>) -> Standing {
    if takes_no_voter(members) {
        return Standing::Kept;
    }
    let voters = members.members.iter().filter(|member| !member.learner);
    let (mut count, mut answered, mut uncounted) = (0, 0, Vec::new());
    for member in voters {
        count += 1;
        if member.id == members.answering {
            continue;
        }
        match reached(member) {
            Ok(()) => answered += 1,
            Err(why) => uncounted.push((member.id, why)),
        }
    }
    if 2 * answered > count {
        Standing::Kept
    } else {
        Standing::Short {
            voters: count,
            answered,
            learners: members
                .members
                .iter()
                .filter(|member| member.learner)
                .count(),
            uncounted,
        }
    }
}

/// How `members` stands for this server's voter taken, each other voter
/// counted where `etcd` reaches it.
pub fn looked(etcd: &dyn Etcd, members: &Members) -> Standing {
    let reached = etcd.reached();
    standing(members, |member| match &reached {
        Ok(reached) if reached.contains(&member.id) => Ok(()),
        Ok(_) => Err("no raft stream of this member's reaches it".to_owned()),
        Err(why) => Err(format!("this member's metrics were not read: {why}")),
    })
}

/// The time a wait is measured in and paused by: the monotonic clock on a
/// machine, one a test moves by the pauses alone.
pub trait Clock {
    /// The time now.
    fn now(&self) -> Instant;

    /// Wait for `pause`.
    fn pause(&self, pause: Duration);
}

/// The machine's own clock: [`Instant`] and a sleep of the thread.
#[derive(Debug, Clone, Copy, Default)]
pub struct Monotonic;

impl Clock for Monotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause(&self, pause: Duration) {
        #[expect(
            clippy::disallowed_methods,
            reason = "the pause between two looks at etcd's members, which say no event when a \
                      member is reached again (decision 0148, amended 2026-12-26); the Clock seam \
                      lets the tests move time without it"
        )]
        std::thread::sleep(pause);
    }
}

/// Asked of `etcd` until the other voters keep the quorum without this
/// one, looking again each [`LOOKED_AGAIN`] by `clock`, for as long as
/// `within`. Where this server's own etcd takes no connection, its voter is
/// down already, and what takes it takes nothing more.
///
/// # Errors
///
/// Where they did not within it: how many of how many voters answered at
/// the last look, or why etcd said no members.
pub fn kept_without_this(
    etcd: &dyn Etcd,
    clock: &dyn Clock,
    within: Duration,
) -> Result<(), Error> {
    let started = clock.now();
    loop {
        let last = match etcd.members() {
            Ok(None) => return Ok(()),
            Ok(Some(members)) => match looked(etcd, &members) {
                Standing::Kept => return Ok(()),
                short @ Standing::Short { .. } => short.said(),
            },
            Err(why) => format!("etcd did not say its members: {why}"),
        };
        if clock.now().saturating_duration_since(started) >= within {
            return Err(Error::NotKept {
                seconds: within.as_secs(),
                last,
            });
        }
        clock.pause(LOOKED_AGAIN);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;
    use std::time::Duration;

    use super::{
        Clock as _, Error, Etcd, LOOKED_AGAIN, Member, Members, Standing, kept_without_this,
        standing,
    };
    use crate::turn::WITHIN;

    /// A clock that moves by the pauses alone.
    pub(crate) struct Moved(std::cell::Cell<std::time::Instant>);

    impl Moved {
        pub(crate) fn new() -> Self {
            Self(std::cell::Cell::new(std::time::Instant::now()))
        }
    }

    impl super::Clock for Moved {
        fn now(&self) -> std::time::Instant {
            self.0.get()
        }

        fn pause(&self, pause: Duration) {
            self.0.set(self.0.get() + pause);
        }
    }

    /// A cluster of `voters` voters and `learners` learners, this server
    /// the first voter: each member's id its place, counted from one.
    fn cluster(voters: u64, learners: u64) -> Members {
        Members {
            answering: 1,
            members: (1..=voters + learners)
                .map(|id| Member {
                    id,
                    learner: id > voters,
                })
                .collect(),
        }
    }

    /// Why a voter the member here does not reach is not counted.
    const UNANSWERED: &str = "no raft stream of this member's reaches it";

    /// The other voters but the first `away` reached.
    fn away(count: u64) -> impl Fn(&Member) -> Result<(), String> {
        move |member: &Member| {
            if member.id > count + 1 {
                Ok(())
            } else {
                Err(UNANSWERED.to_owned())
            }
        }
    }

    /// Short, of `voters`, `answered` of the others reached and the rest
    /// unanswered, no learner beside them.
    fn short(voters: u64, answered: u64) -> Standing {
        Standing::Short {
            voters: usize::try_from(voters).expect("small"),
            answered: usize::try_from(answered).expect("small"),
            learners: 0,
            uncounted: (2..=voters - answered)
                .map(|id| (id, UNANSWERED.to_owned()))
                .collect(),
        }
    }

    #[test]
    fn the_voter_is_taken_where_more_than_half_of_the_voters_answer_without_it() {
        // Requirement: decision 0148, amended 2026-12-26 -- a voter is
        // taken only while the others keep the quorum. Technique: the
        // brief's table, voters 1, 2, 3 and 5 with 0, 1 and 2 of the others
        // away, as many as there are. Oracle: etcd's quorum, more than half
        // of the voters (Raft, section 5.2): of three, two; of five, three.
        for (voters, gone, expected) in [
            // Alone: no other member, no quorum but its own.
            (1, 0, Standing::Kept),
            (2, 0, short(2, 1)),
            (2, 1, short(2, 0)),
            (3, 0, Standing::Kept),
            (3, 1, short(3, 1)),
            (3, 2, short(3, 0)),
            (5, 0, Standing::Kept),
            (5, 1, Standing::Kept),
            (5, 2, short(5, 2)),
        ] {
            assert_eq!(
                standing(&cluster(voters, 0), away(gone)),
                expected,
                "{voters} voters, {gone} away"
            );
        }
    }

    #[test]
    fn a_learner_counts_for_no_quorum_and_a_server_that_is_none_takes_none() {
        // Technique: equivalence partitioning over this server's own part
        // (a voter, a learner, not listed) and its company (none, a learner
        // joining). Oracle: etcd's learners, which vote in no election, and
        // its quorum: a founder with one member joining keeps a quorum
        // without its own voter only once a third voter stands beside it
        // -- two voters of two have a quorum of two.
        assert_eq!(
            standing(&cluster(1, 1), |_| Ok(())),
            Standing::Short {
                voters: 1,
                answered: 0,
                learners: 1,
                uncounted: Vec::new(),
            }
        );
        assert_eq!(standing(&cluster(2, 0), |_| Ok(())), short(2, 1));
        // Two of three reached, a learner beside them: kept.
        assert_eq!(standing(&cluster(3, 1), |_| Ok(())), Standing::Kept);
        // This server a learner, or no member of the list: it takes none.
        let mut learning = cluster(3, 1);
        learning.answering = 4;
        assert_eq!(standing(&learning, away(3)), Standing::Kept);
        let mut stranger = cluster(3, 0);
        stranger.answering = 9;
        assert_eq!(standing(&stranger, away(3)), Standing::Kept);
    }

    #[test]
    fn what_is_short_says_how_many_of_how_many_voters_answered_and_why_not() {
        // Oracle: the brief -- it fails and says how many of how many
        // voters answered; and each it did not count, by the ID etcd
        // writes (hexadecimal), with why.
        assert_eq!(
            Standing::Short {
                voters: 3,
                answered: 1,
                learners: 0,
                uncounted: vec![(0x2a, UNANSWERED.to_owned())],
            }
            .said(),
            "1 of the 2 other voters reached, of 3 voters, whose quorum is 2; member 2a: no raft \
             stream of this member's reaches it"
        );
        assert_eq!(
            Standing::Short {
                voters: 1,
                answered: 0,
                learners: 1,
                uncounted: Vec::new(),
            }
            .said(),
            "0 of the 0 other voters reached, of 1 voter, whose quorum is 1, and one member joins"
        );
        assert!(
            Standing::Short {
                voters: 2,
                answered: 0,
                learners: 2,
                uncounted: Vec::new(),
            }
            .said()
            .ends_with(", and 2 members join")
        );
        assert_eq!(
            Standing::Kept.said(),
            "the other voters keep the quorum without it"
        );
    }

    /// What etcd lists at one look: its members, none where its member
    /// here takes no connection.
    type Listed = Result<Option<Members>, Error>;

    /// One look a stand-in answers: what etcd lists, and the members its
    /// streams reach.
    type Look = (Listed, BTreeSet<u64>);

    /// A stand-in for etcd's answer: the members it lists at each look, in
    /// turn -- the last again once they are used up -- and the members its
    /// streams reach at each.
    struct StoodIn {
        looks: Vec<Look>,
        asked: Mutex<usize>,
    }

    impl StoodIn {
        fn asked(&self) -> usize {
            *self.asked.lock().expect("counted")
        }
    }

    impl Etcd for StoodIn {
        fn members(&self) -> Result<Option<Members>, Error> {
            let mut asked = self.asked.lock().expect("counted");
            let members = self.looks[(*asked).min(self.looks.len() - 1)].0.clone();
            *asked += 1;
            members
        }

        fn reached(&self) -> Result<BTreeSet<u64>, Error> {
            let at = self.asked().saturating_sub(1).min(self.looks.len() - 1);
            Ok(self.looks[at].1.clone())
        }
    }

    fn stood_in(looks: Vec<(Listed, &[u64])>) -> StoodIn {
        StoodIn {
            looks: looks
                .into_iter()
                .map(|(members, reached)| (members, reached.iter().copied().collect()))
                .collect(),
            asked: Mutex::new(0),
        }
    }

    #[test]
    fn it_waits_for_the_others_to_keep_the_quorum_and_fails_saying_how_many_answered() {
        // Requirement: decision 0148, amended 2026-12-26 -- without a
        // quorum among the others it does not take: it waits, bounded, and
        // fails naming how many of how many voters answered; it never
        // passes by skipping. Technique: state transitions over the looks
        // -- a third voter not yet joined, then joined; a member stopped
        // that never comes back; etcd unanswered -- on a clock that moves
        // only by the waits. Oracle: the bound, the attack round's.
        let clock = Moved::new();
        let started = clock.now();
        let joined = stood_in(vec![
            (Ok(Some(cluster(2, 0))), &[2]),
            (Ok(Some(cluster(2, 1))), &[2, 3]),
            (Ok(Some(cluster(3, 0))), &[2, 3]),
        ]);
        assert_eq!(kept_without_this(&joined, &clock, WITHIN), Ok(()));
        assert_eq!(joined.asked(), 3);
        assert_eq!(clock.now() - started, LOOKED_AGAIN * 2);
        // One of two others gone for good: asked until the bound, and
        // failed saying so -- never passed.
        let clock = Moved::new();
        let started = clock.now();
        let gone = stood_in(vec![(Ok(Some(cluster(3, 0))), &[3])]);
        assert_eq!(
            kept_without_this(&gone, &clock, WITHIN).map_err(|error| error.to_string()),
            Err(
                "the other voters did not keep the cluster's quorum without this one within 240 \
                 s -- 1 of the 2 other voters reached, of 3 voters, whose quorum is 2; member 2: \
                 no raft stream of this member's reaches it"
                    .to_owned()
            )
        );
        assert_eq!(clock.now() - started, WITHIN);
        assert_eq!(
            gone.asked(),
            usize::try_from(WITHIN.as_secs() / LOOKED_AGAIN.as_secs()).expect("small") + 1
        );
        // etcd that does not answer: its reason said at the end.
        let unanswered = stood_in(vec![(
            Err(Error::Unreached("io: timed out".to_owned())),
            &[],
        )]);
        assert_eq!(
            kept_without_this(&unanswered, &Moved::new(), Duration::ZERO)
                .map_err(|error| error.to_string()),
            Err(
                "the other voters did not keep the cluster's quorum without this one within 0 s \
                 -- etcd did not say its members: io: timed out"
                    .to_owned()
            )
        );
        // This server's own etcd taking no connection -- k3s stopped, as
        // a breaker stops it before its claim is asked: the voter is down
        // already, and what takes it takes nothing more.
        let down = stood_in(vec![(Ok(None), &[])]);
        assert_eq!(kept_without_this(&down, &Moved::new(), WITHIN), Ok(()));
        assert_eq!(down.asked(), 1);
        // etcd that does not answer at first -- k3s starting -- and then
        // does, its quorum kept: waited for, and kept.
        let clock = Moved::new();
        let started = clock.now();
        let starting = stood_in(vec![
            (
                Err(Error::Unreached("io: Connection refused".to_owned())),
                &[],
            ),
            (Ok(Some(cluster(3, 1))), &[2, 3]),
        ]);
        assert_eq!(kept_without_this(&starting, &clock, WITHIN), Ok(()));
        assert_eq!(clock.now() - started, LOOKED_AGAIN);
    }

    #[test]
    fn the_machine_s_clock_pauses_as_long_as_it_is_asked() {
        // Oracle: the monotonic clock, which a pause moves by at least it.
        let clock = super::Monotonic;
        let before = clock.now();
        clock.pause(Duration::from_millis(5));
        assert!(clock.now() - before >= Duration::from_millis(5));
    }
}
