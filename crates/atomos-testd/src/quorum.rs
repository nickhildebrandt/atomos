// SPDX-License-Identifier: Apache-2.0

//! A voter taken only while the others keep the quorum (decision 0148,
//! amended 2026-12-26): a claim or a breaker that takes this server's voter
//! of its cluster's etcd -- k3s frozen, starved, stopped or killed, as an
//! attack does on a member and as the running cluster's breakers do -- is
//! asked or broken only once the other voters keep the cluster's quorum
//! without it. Taken while they do not, it would end the quorum, every
//! other server's k3s with it, and whatever was asked of them next would be
//! red by chance (the cluster's QEMU run of 2026-12-26: a member killed its
//! k3s while one other voter stood beside it, and the founder's k3s exited
//! as its leader election was lost).
//!
//! Asked of etcd itself, never of Kubernetes, whose node that is `Ready`
//! says nothing of its etcd member: of the member on this server, at k3s's
//! HTTP listener for it, its members as etcd lists them -- each a voter or
//! a learner, which counts for no quorum -- and from its metrics the other
//! voters its raft streams reach now. etcd marks a peer inactive once a
//! read or a write on its streams fails, a stopped member's within the
//! streams' five seconds; another member's own client port, which k3s
//! serves gRPC alone on, is asked nothing. Of `V` voters, this one among
//! them, the others keep the quorum without it where more than half of `V`
//! of them are reached. A server that is no voter takes
//! none, and one with no other member beside it has no quorum but its own
//! to keep. Where the others do not keep it yet, it is asked again until
//! they do, for as long as a k3s start takes -- what brings a voter that
//! was stopped or killed back, and what makes a member that joins a voter
//! -- and where that ends, the claim or the breaker fails, saying how many
//! of how many voters answered, and why each it did not count was not. It
//! never passes by being left out. A wait that ended so makes the next
//! look once only, until a look finds the quorum kept again: the start
//! waited for did not come, and every attack and breaker after it waiting
//! as long again would outlast what the harness waits for the round. And
//! where this server's own etcd takes no connection, its voter is down
//! already: what takes it takes nothing more.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls;
use atomos_error::said;
use atomos_testd::etcd::{self, Member, Members};

use crate::settling::Clock;

/// Where this server's etcd answers its HTTP clients: the listener k3s
/// gives its embedded etcd on the loopback for them (`listen-client-http-
/// urls`), its JSON gateway and its metrics -- etcd's client port, 2379,
/// serving gRPC alone beside it (etcd's own line at its start, `"traffic":
/// "grpc"`, in the cluster's QEMU run of 2026-12-26).
pub(crate) const CLIENT: &str = "https://127.0.0.1:2382";

/// etcd's client port on the loopback, which k3s serves gRPC alone on: asked
/// only whether it takes a connection, where [`CLIENT`] refuses one -- both
/// refusing, k3s is down and its voter with it; this one taking it, the
/// HTTP listener is not where k3s has it, and nothing is known of the
/// voter.
pub(crate) const PORT: &str = "https://127.0.0.1:2379";

/// The files a client of this server's etcd is taken by, as k3s keeps them
/// under its data: the authority that issued every member's server
/// certificate -- the cluster's own, which the vault laid down -- and the
/// client's certificate and key that etcd's own authority issued.
pub(crate) const FILES: Files<'static> = Files {
    authority: "/var/lib/rancher/k3s/server/tls/etcd/server-ca.crt",
    certificate: "/var/lib/rancher/k3s/server/tls/etcd/client.crt",
    key: "/var/lib/rancher/k3s/server/tls/etcd/client.key",
};

/// How long the other voters are waited for to keep the quorum without
/// this one: a start of k3s, which brings a voter stopped or killed back
/// and makes a member that joins a voter -- the time the attack round gives
/// a machine to be back ([`crate::attacks::BACK_WITHIN`]).
pub(crate) const KEPT_WITHIN: Duration = crate::attacks::BACK_WITHIN;

/// How long between two looks at the members: as often as a claim of k3s
/// asks its API server again (`k3s:below_the_base`), since etcd says no
/// event when a member is reached again -- whether it is is a question
/// asked of it.
const LOOKED_AGAIN: Duration = Duration::from_secs(2);

/// How long a member is given to take a connection: three seconds, as
/// `atomos-node` gives a member's API server it asks whether to join
/// (decision 0148); a member stopped where it is answers nothing.
const CONNECTED_WITHIN: Duration = Duration::from_secs(3);

/// How long one question is given whole: etcd answers its members and its
/// metrics from what it holds -- one that answers neither in this long is
/// asked again at the next look.
const ANSWERED_WITHIN: Duration = Duration::from_secs(10);

/// When the last wait on this machine ended short, where none found the
/// quorum kept since.
static ENDED_SHORT: Mutex<Option<Instant>> = Mutex::new(None);

/// The most of a client's key read.
const LONGEST_KEY: usize = 64 << 10;

/// Where a client of etcd finds what it is taken by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Files<'a> {
    /// The authority every member's server certificate is taken by.
    pub(crate) authority: &'a str,
    /// The client's certificate, which etcd asks for.
    pub(crate) certificate: &'a str,
    /// Its key.
    pub(crate) key: &'a str,
}

/// How the cluster stands for this server's voter taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Standing {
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
    fn said(&self) -> String {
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

/// How the cluster `members` stands for this server's voter taken: each
/// other voter counted where `reached` says it is reached, and set down
/// with why where it says not.
pub(crate) fn standing(
    members: &Members,
    reached: impl Fn(&Member) -> Result<(), String>,
) -> Standing {
    let own = members
        .members
        .iter()
        .find(|member| member.id == members.answering);
    let alone = members
        .members
        .iter()
        .all(|member| member.id == members.answering);
    if own.is_none_or(|own| own.learner) || alone {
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

/// What the member of a cluster's etcd on this server is asked.
pub(crate) trait Etcd {
    /// Its members, as it lists them -- none where it takes no connection:
    /// this server's voter is down.
    ///
    /// # Errors
    ///
    /// Why it did not say them.
    fn members(&self) -> Result<Option<Members>, String>;

    /// The other members its raft streams reach now, by their ids.
    ///
    /// # Errors
    ///
    /// Why it did not say them.
    fn reached(&self) -> Result<BTreeSet<u64>, String>;
}

/// How `members` stands for this server's voter taken, each other voter
/// counted where `etcd` reaches it.
fn looked(etcd: &dyn Etcd, members: &Members) -> Standing {
    let reached = etcd.reached();
    standing(members, |member| match &reached {
        Ok(reached) if reached.contains(&member.id) => Ok(()),
        Ok(_) => Err("no raft stream of this member's reaches it".to_owned()),
        Err(why) => Err(format!("this member's metrics were not read: {why}")),
    })
}

/// Asked of `etcd` until the other voters keep the quorum without this
/// one, looking again each [`LOOKED_AGAIN`] by `clock`, for as long as
/// `within`.
///
/// # Errors
///
/// Where they did not within it: how many of how many voters answered at
/// the last look, or why etcd said no members.
pub(crate) fn kept_without_this(
    etcd: &dyn Etcd,
    clock: &impl Clock,
    within: Duration,
) -> Result<(), String> {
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
            return Err(format!(
                "the other voters did not keep the cluster's quorum without this one within {} s \
                 -- {last}",
                within.as_secs()
            ));
        }
        clock.pause(LOOKED_AGAIN);
    }
}

/// What says whether this server's voter may be taken now: [`kept`] on the
/// machine, a stand-in in a test.
pub(crate) type Kept = fn() -> Result<(), String>;

/// Whether this server's voter may be taken now, asked of its etcd on the
/// machine ([`CLIENT`], [`FILES`]) for as long as [`KEPT_WITHIN`] -- once
/// only where the last wait ended short ([`ENDED_SHORT`]).
///
/// # Errors
///
/// As [`kept_without_this`]; and where no client of etcd could be made of
/// its files, at once.
pub(crate) fn kept() -> Result<(), String> {
    kept_at(FILES, (CLIENT, PORT))
}

/// [`kept`], of the etcd at `at`, reached by `files`.
///
/// # Errors
///
/// As [`kept`].
fn kept_at(files: Files<'_>, at: (&str, &str)) -> Result<(), String> {
    let etcd = Reached::by(files, at)?;
    remembered(&etcd, &crate::settling::Monotonic, &ENDED_SHORT)
}

/// Whether the other voters keep the quorum without this one, asked as
/// [`kept`] asks it but waited for whole, whatever a wait before it came
/// to: the line's question once another member that was stopped goes on
/// (`quorum`), whose streams take seconds to come back. Kept, what was
/// remembered of a wait that ended short is forgotten.
///
/// # Errors
///
/// As [`kept_without_this`]; and where no client of etcd could be made of
/// its files, at once.
pub(crate) fn whole() -> Result<(), String> {
    whole_at(FILES, (CLIENT, PORT))
}

/// [`whole`], of the etcd at `at`, reached by `files`.
///
/// # Errors
///
/// As [`whole`].
fn whole_at(files: Files<'_>, at: (&str, &str)) -> Result<(), String> {
    let etcd = Reached::by(files, at)?;
    let whole = kept_without_this(&etcd, &crate::settling::Monotonic, KEPT_WITHIN);
    let mut ended = ENDED_SHORT.lock().unwrap_or_else(PoisonError::into_inner);
    *ended = ended.filter(|_| whole.is_err());
    whole
}

/// [`kept_without_this`] for as long as [`KEPT_WITHIN`], or once only where
/// `ended` says a wait ended short since the quorum was last found kept --
/// and `ended` kept for the next: when the wait that ended short did, or
/// none once the quorum is kept.
///
/// # Errors
///
/// As [`kept_without_this`], said as this server's voter not taken, and
/// when the wait before ended where this one looked once.
fn remembered(
    etcd: &dyn Etcd,
    clock: &impl Clock,
    ended: &Mutex<Option<Instant>>,
) -> Result<(), String> {
    let mut ended = ended.lock().unwrap_or_else(PoisonError::into_inner);
    let kept = match *ended {
        None => kept_without_this(etcd, clock, KEPT_WITHIN),
        Some(at) => kept_without_this(etcd, clock, Duration::ZERO).map_err(|why| {
            format!(
                "{why} (looked at once: a wait of {} s for it ended short {} s before)",
                KEPT_WITHIN.as_secs(),
                clock.now().saturating_duration_since(at).as_secs()
            )
        }),
    };
    let since = ended.unwrap_or_else(|| clock.now());
    *ended = kept.as_ref().err().map(|_| since);
    kept.map_err(|why| format!("this server's voter was not taken: {why}"))
}

/// This server's etcd, reached at its client address over TLS, taken by
/// the cluster's own authority and showing the client's certificate.
pub(crate) struct Reached {
    agent: ureq::Agent,
    client: String,
    port: String,
}

impl Reached {
    /// The etcd at `client` -- its HTTP listener, and its client `port`
    /// beside it -- reached by the files `files` names.
    ///
    /// # Errors
    ///
    /// Where a file cannot be read, or holds nothing a client is made of.
    pub(crate) fn by(files: Files<'_>, (client, port): (&str, &str)) -> Result<Self, String> {
        let read = |path: &str| {
            std::fs::read(path)
                .map_err(|error| format!("{path} could not be read: {}", said(&error)))
        };
        let authority = read(files.authority)?;
        let certificate = read(files.certificate)?;
        let key = std::fs::File::open(files.key)
            .and_then(|mut file| atomos_secret::whole(&mut file, LONGEST_KEY))
            .map_err(|error| format!("{} could not be read: {}", files.key, said(&error)))?;
        let certified = tls::Certified::read(&certificate, &key)
            .map_err(|error| format!("etcd's client certificate: {}", said(&error)))?;
        let agent = atomos_https::agent_trusting_only_presenting(
            ureq::Agent::config_builder()
                .https_only(true)
                .max_redirects(0)
                .http_status_as_error(false)
                .timeout_connect(Some(CONNECTED_WITHIN))
                .timeout_global(Some(ANSWERED_WITHIN)),
            std::str::from_utf8(&authority)
                .map_err(|_| format!("{} is no PEM text", files.authority))?,
            &certified,
        )
        .map_err(|error| format!("{}: {}", files.authority, said(&error)))?;
        Ok(Self {
            agent,
            client: client.to_owned(),
            port: port.to_owned(),
        })
    }
}

/// Whether `answer` is a connection refused: nothing listens there.
fn refused<T>(answer: &Result<T, ureq::Error>) -> bool {
    matches!(answer, Err(ureq::Error::Io(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused)
}

/// The bound of an answer's body of at most `longest` bytes: arrived
/// within the time the whole answer is given.
const fn within(longest: u64) -> atomos_https::Bound {
    atomos_https::Bound::new(longest, ANSWERED_WITHIN)
}

/// What `answer` holds, where it is etcd's `200`: its body, read within the
/// bound it was asked with, as text.
fn body(answer: Result<atomos_https::Answer, ureq::Error>) -> Result<String, String> {
    let answer = answer.map_err(|error| said(&error))?;
    let status = answer.status();
    let body = answer.read().map_err(|unread| said(&unread))?;
    let body = String::from_utf8(body).map_err(|_| "the answer is no UTF-8 text".to_owned())?;
    if status == 200 {
        Ok(body)
    } else {
        Err(format!("HTTP {status}: {}", body.trim()))
    }
}

impl Etcd for Reached {
    /// Its member list, by etcd's JSON gateway (`etcdctl member list`'s
    /// question): `POST /v3/cluster/member/list`.
    fn members(&self) -> Result<Option<Members>, String> {
        let answer = atomos_https::send(
            self.agent
                .post(format!("{}/v3/cluster/member/list", self.client))
                .header("Content-Type", "application/json"),
            "{}",
            within(etcd::LONGEST),
        );
        if refused(&answer) {
            // Down only where its client port refuses too.
            return if refused(&self.agent.get(&self.port).call()) {
                Ok(None)
            } else {
                Err(format!(
                    "{} refuses while etcd's client port {} takes a connection",
                    self.client, self.port
                ))
            };
        }
        body(answer).and_then(|body| etcd::read(&body).map(Some).map_err(|error| said(&error)))
    }

    /// The other members its raft streams reach, from its metrics:
    /// `GET /metrics`, `etcd_network_active_peers`.
    fn reached(&self) -> Result<BTreeSet<u64>, String> {
        body(atomos_https::call(
            self.agent.get(format!("{}/metrics", self.client)),
            within(etcd::LONGEST_METRICS),
        ))
        .map(|metrics| etcd::active(&metrics))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;
    use std::time::Duration;

    use atomos_testd::etcd::{Member, Members};

    use super::{
        ANSWERED_WITHIN, Etcd, FILES, Files, KEPT_WITHIN, LOOKED_AGAIN, Standing,
        kept_without_this, remembered, standing,
    };
    use crate::settling::Clock as _;
    use crate::settling::tests::Moved;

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
    type Listed = Result<Option<Members>, String>;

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
        fn members(&self) -> Result<Option<Members>, String> {
            let mut asked = self.asked.lock().expect("counted");
            let members = self.looks[(*asked).min(self.looks.len() - 1)].0.clone();
            *asked += 1;
            members
        }

        fn reached(&self) -> Result<BTreeSet<u64>, String> {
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
        assert_eq!(KEPT_WITHIN, crate::attacks::BACK_WITHIN);
        let clock = Moved::new();
        let started = clock.now();
        let joined = stood_in(vec![
            (Ok(Some(cluster(2, 0))), &[2]),
            (Ok(Some(cluster(2, 1))), &[2, 3]),
            (Ok(Some(cluster(3, 0))), &[2, 3]),
        ]);
        assert_eq!(kept_without_this(&joined, &clock, KEPT_WITHIN), Ok(()));
        assert_eq!(joined.asked(), 3);
        assert_eq!(clock.now() - started, LOOKED_AGAIN * 2);
        // One of two others gone for good: asked until the bound, and
        // failed saying so -- never passed.
        let clock = Moved::new();
        let started = clock.now();
        let gone = stood_in(vec![(Ok(Some(cluster(3, 0))), &[3])]);
        assert_eq!(
            kept_without_this(&gone, &clock, KEPT_WITHIN),
            Err(
                "the other voters did not keep the cluster's quorum without this one within 240 \
                 s -- 1 of the 2 other voters reached, of 3 voters, whose quorum is 2; member 2: \
                 no raft stream of this member's reaches it"
                    .to_owned()
            )
        );
        assert_eq!(clock.now() - started, KEPT_WITHIN);
        assert_eq!(
            gone.asked(),
            usize::try_from(KEPT_WITHIN.as_secs() / LOOKED_AGAIN.as_secs()).expect("small") + 1
        );
        // etcd that does not answer: its reason said at the end.
        let unanswered = stood_in(vec![(Err("io: timed out".to_owned()), &[])]);
        assert_eq!(
            kept_without_this(&unanswered, &Moved::new(), Duration::ZERO),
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
        assert_eq!(kept_without_this(&down, &Moved::new(), KEPT_WITHIN), Ok(()));
        assert_eq!(down.asked(), 1);
        // etcd that does not answer at first -- k3s starting -- and then
        // does, its quorum kept: waited for, and kept.
        let clock = Moved::new();
        let started = clock.now();
        let starting = stood_in(vec![
            (Err("io: Connection refused".to_owned()), &[]),
            (Ok(Some(cluster(3, 1))), &[2, 3]),
        ]);
        assert_eq!(kept_without_this(&starting, &clock, KEPT_WITHIN), Ok(()));
        assert_eq!(clock.now() - started, LOOKED_AGAIN);
    }

    #[test]
    fn a_wait_that_ended_short_makes_the_next_look_once_until_the_quorum_is_kept() {
        // Requirement: a quorum that does not come back costs the round
        // one wait, not one an attack or a breaker -- each up to minutes,
        // which would outlast what the harness waits for the round.
        // Technique: state transitions over what was remembered: none,
        // ended short, kept again. Oracle: the clock, which moves only by
        // the waits, and the remembered instant.
        let ended = Mutex::new(None);
        let clock = Moved::new();
        let gone = stood_in(vec![(Ok(Some(cluster(3, 0))), &[3])]);
        let why = remembered(&gone, &clock, &ended).expect_err("short");
        assert!(
            why.starts_with(
                "this server's voter was not taken: the other voters did not keep the cluster's \
                 quorum without this one within 240 s -- "
            ),
            "{why}"
        );
        let after = clock.now();
        assert_eq!(*ended.lock().expect("ended"), Some(after));
        // The next looks once, and says when the wait before it ended:
        // three pauses between looks later.
        clock.pause(LOOKED_AGAIN * 3);
        let why = remembered(&gone, &clock, &ended).expect_err("short");
        assert!(
            why.ends_with("(looked at once: a wait of 240 s for it ended short 6 s before)"),
            "{why}"
        );
        assert_eq!(clock.now() - after, LOOKED_AGAIN * 3);
        // And the next again: counted from the wait that ended short, not
        // from the look before.
        clock.pause(LOOKED_AGAIN);
        let why = remembered(&gone, &clock, &ended).expect_err("short");
        assert!(
            why.ends_with("(looked at once: a wait of 240 s for it ended short 8 s before)"),
            "{why}"
        );
        assert_eq!(*ended.lock().expect("ended"), Some(after));
        // Kept again: forgotten, and the next waits whole again.
        let back = stood_in(vec![(Ok(Some(cluster(3, 0))), &[2, 3])]);
        assert_eq!(remembered(&back, &clock, &ended), Ok(()));
        assert_eq!(*ended.lock().expect("ended"), None);
        let later = clock.now();
        assert!(remembered(&gone, &clock, &ended).is_err());
        assert_eq!(clock.now() - later, KEPT_WITHIN);
    }

    #[test]
    fn the_document_s_example_of_a_voter_not_taken_is_what_the_daemon_says() {
        // Requirement: docs/boot/testd.md shows the line of an attack not
        // made for the quorum as the daemon writes it, word for word (the
        // review of block quorumfirst, finding 6). Technique: the line made
        // by the code for the document's case -- three voters, this one 1,
        // the one at 144591e4d196a778 unreached -- and found in the document.
        // Oracle: the document.
        let gone = stood_in(vec![(
            Ok(Some(Members {
                answering: 1,
                members: [1, 0x1445_91e4_d196_a778, 3]
                    .into_iter()
                    .map(|id| Member { id, learner: false })
                    .collect(),
            })),
            &[3],
        )]);
        let why =
            remembered(&gone, &Moved::new(), &Mutex::new(None)).expect_err("the quorum is short");
        let line = format!(
            "TESTD failed k3s:below_the_base [atomos.project.yaml: sites.cluster:14]\tnot made: \
             {why}\n"
        );
        assert!(
            include_str!("../../../docs/boot/testd.md").contains(&line),
            "{line}"
        );
    }

    #[test]
    fn a_look_takes_two_questions_time_at_most() {
        // The members, and the member's metrics: the bound
        // the harness adds to its own for a breaker that takes a voter
        // (atomos_test_world::answer::VOTER_WAITED): the members, and
        // then the metrics.
        assert_eq!(
            atomos_test_world::answer::VOTER_WAITED,
            KEPT_WITHIN + LOOKED_AGAIN + ANSWERED_WITHIN * 2
        );
    }

    #[test]
    fn the_files_are_the_k3s_module_s_and_the_address_k3s_s_http_listener() {
        // The directory k3s's certificates are in: the one definition,
        // atomos-config's. And the listener k3s gives etcd's HTTP clients
        // on the loopback, which no configuration of atomos's moves: beside
        // etcd's client port, which serves gRPC alone (etcd's own line at
        // its start in the cluster's QEMU run of 2026-12-26).
        let tls = atomos_config::project::K3S_TLS;
        assert_eq!(
            FILES,
            Files {
                authority: &format!("{tls}/etcd/server-ca.crt"),
                certificate: &format!("{tls}/etcd/client.crt"),
                key: &format!("{tls}/etcd/client.key"),
            }
        );
        assert_eq!(super::CLIENT, "https://127.0.0.1:2382");
        assert_ne!(atomos_config::project::ETCD_CLIENT_PORT, 2382);
        // And the client port asked whether etcd runs at all is the one
        // atomos-config gives etcd: moved there, a probe of the old one would
        // read a running etcd as down and take its voter.
        assert_eq!(
            super::PORT,
            format!(
                "https://127.0.0.1:{}",
                atomos_config::project::ETCD_CLIENT_PORT
            )
        );
    }

    #[test]
    fn a_machine_without_etcd_s_files_takes_no_voter_and_says_which_is_missing() {
        // Technique: error guessing -- a machine whose k3s never laid down
        // its client: refused at once, never passed. Oracle: the files'
        // own absence on the host the tests run on, which runs no k3s:
        // where it does, this test is the wrong one for it.
        assert!(
            !std::path::Path::new(FILES.authority).exists(),
            "{} is on this host",
            FILES.authority
        );
        for why in [
            super::kept().expect_err("no etcd on the host"),
            super::whole().expect_err("no etcd on the host"),
        ] {
            assert!(
                why.starts_with(&format!("{} could not be read: ", FILES.authority)),
                "{why}"
            );
        }
    }

    /// The member of a cluster's etcd on the machine, over mutual TLS on
    /// the loopback as k3s's HTTP listener for it answers: a server showing
    /// a certificate the cluster's authority issued for 127.0.0.1 and
    /// asking every client for one the clients' authority issued --
    /// answering its members and its metrics.
    mod over_tls {
        use std::sync::Arc;
        use std::time::SystemTime;

        use atomos_cryptography::tls::Server;
        use atomos_testkit::http::{self, Answer, Asked, Greeting, Origin, Settings};
        use atomos_vault::authority::Root;

        use super::super::{Etcd, Files, Reached, Standing, kept_at, looked, whole_at};

        /// An address nothing on the loopback listens at.
        const REFUSING: &str = "https://127.0.0.1:1";

        /// The member's server: the members it lists, and its metrics.
        struct Member {
            tls: Arc<Server>,
            listed: &'static str,
        }

        /// A member alone in its cluster.
        const ALONE: &str = r#"{"header":{"member_id":"1"},"members":[{"ID":"1"}]}"#;

        /// The members it lists: itself and two others, the third listed
        /// at two addresses.
        const LISTED: &str = r#"{"header":{"member_id":"1"},"members":[{"ID":"1","clientURLs":["https://10.9.1.11:2379"]},{"ID":"2","clientURLs":["https://10.9.1.12:2379"]},{"ID":"3","isLearner":false,"clientURLs":["https://10.9.1.13:2379","https://10.9.2.13:2379"]}]}"#;

        impl Origin for Member {
            fn greeting(&self) -> Greeting {
                Greeting::Tls(Arc::clone(&self.tls))
            }

            fn answer(&self, asked: &Asked<'_>) -> Answer {
                match (asked.request().method(), asked.request().target()) {
                    ("POST", "/v3/cluster/member/list") if asked.body() == b"{}" => {
                        Answer::new(200).with_body(self.listed.as_bytes().to_vec())
                    }
                    ("GET", "/metrics") => Answer::new(200).with_body(
                        include_bytes!("../../../fuzz/corpus/read_etcd_members/metrics.txt")
                            .to_vec(),
                    ),
                    // An answer of no text, which no reading takes.
                    ("GET", "/garbled/metrics") => Answer::new(200).with_body(vec![0xff, 0xfe]),
                    _ => Answer::new(404).with_body(b"404 page not found\n".to_vec()),
                }
            }
        }

        /// The member on the loopback, and the files k3s keeps for etcd's
        /// client, written.
        struct Lab {
            own: http::Server<Member>,
            /// The same member, alone in its cluster.
            alone: http::Server<Member>,
            /// Where the files are, kept for as long as the lab is.
            _directory: tempfile::TempDir,
            authority: String,
            certificate: String,
            key: String,
            /// A file of no text.
            binary: String,
        }

        impl Lab {
            fn files(&self) -> Files<'_> {
                Files {
                    authority: &self.authority,
                    certificate: &self.certificate,
                    key: &self.key,
                }
            }

            fn at(&self) -> String {
                format!("https://{}", self.own.address())
            }
        }

        /// The lab: the member's certificate for the loopback, as the test
        /// world signs one for an address, and its authority, the
        /// cluster's; the client's, of an authority of its own that the
        /// member asks clients' certificates of.
        fn lab() -> Lab {
            let now = SystemTime::now();
            let signed =
                atomos_engine::world::signed(now, &["127.0.0.1".to_owned()]).expect("the world");
            let cluster = atomos_engine::world::authority().expect("its authority");
            let at_key = signed
                .clock
                .find("-----BEGIN PRIVATE KEY-----")
                .expect("its key");
            let (certificate, key) = signed.clock.split_at(at_key);
            let clients = Root::made("lab", "lab.example", now).expect("etcd's own authority");
            let client = clients
                .clients(now)
                .and_then(|issuing| issuing.client("node2.lab.example", now))
                .expect("the client's certificate");
            let tls = Arc::new(
                Server::presenting_and_asking(
                    certificate.as_bytes(),
                    key.as_bytes(),
                    clients.certificate().expect("its certificate").as_bytes(),
                )
                .expect("a member's TLS"),
            );
            let member = |listed| {
                http::Server::start(
                    Member {
                        tls: Arc::clone(&tls),
                        listed,
                    },
                    Settings::closing("a member of etcd's"),
                )
            };
            let (own, alone) = (member(LISTED), member(ALONE));
            let directory = tempfile::tempdir().expect("a directory");
            let written = |name: &str, content: &[u8]| {
                let path = directory.path().join(name);
                std::fs::write(&path, content).expect("written");
                path.to_string_lossy().into_owned()
            };
            Lab {
                authority: written("server-ca.crt", cluster.as_bytes()),
                certificate: written("client.crt", client.certificate().as_bytes()),
                key: written("client.key", client.key().expose_secret().as_bytes()),
                binary: written("binary", &[0xff, 0xfe, 0x00]),
                _directory: directory,
                own,
                alone,
            }
        }

        #[test]
        fn etcd_is_asked_its_members_and_the_members_it_reaches_showing_a_certificate() {
            // Technique: an integration over the loopback: the client made
            // of the files k3s keeps, the member list and the metrics asked
            // of the member on the machine, a refusal of the question, and
            // the member taking no connection. Oracle: etcd's gateway and
            // its metrics, and the server's demand for a client certificate
            // (a client without one completes no handshake).
            let lab = lab();
            let etcd = Reached::by(lab.files(), (&lab.at(), REFUSING)).expect("a client of etcd");
            let members = etcd.members().expect("its members").expect("answered");
            assert_eq!(members.answering, 1);
            assert_eq!(
                members
                    .members
                    .iter()
                    .map(|member| member.id)
                    .collect::<Vec<_>>(),
                [1, 2, 3]
            );
            assert_eq!(
                etcd.reached().expect("its metrics"),
                [0x1445_91e4_d196_a778].into_iter().collect()
            );
            // A question etcd does not answer: its status and its words.
            let elsewhere =
                Reached::by(lab.files(), (&format!("{}/elsewhere", lab.at()), REFUSING))
                    .expect("a client of etcd");
            assert_eq!(
                elsewhere.members(),
                Err("HTTP 404: 404 page not found".to_owned())
            );
            assert_eq!(
                elsewhere.reached(),
                Err("HTTP 404: 404 page not found".to_owned())
            );
            // Metrics it does not answer: no other voter counted, each
            // said why.
            let why = "this member's metrics were not read: HTTP 404: 404 page not found";
            assert_eq!(
                looked(&elsewhere, &members),
                Standing::Short {
                    voters: 3,
                    answered: 0,
                    learners: 0,
                    uncounted: vec![(2, why.to_owned()), (3, why.to_owned())],
                }
            );
            // An answer that is no text: refused, never read as metrics.
            let garbled = Reached::by(lab.files(), (&format!("{}/garbled", lab.at()), REFUSING))
                .expect("a client of etcd");
            assert_eq!(
                garbled.reached(),
                Err("the answer is no UTF-8 text".to_owned())
            );
            // This server's etcd taking no connection at either port: none,
            // its voter down.
            let down = Reached::by(lab.files(), (REFUSING, REFUSING)).expect("a client of etcd");
            assert_eq!(down.members(), Ok(None));
            // Its HTTP listener refusing while its client port takes a
            // connection: the listener is not where k3s has it, and nothing
            // is known of the voter.
            let moved = Reached::by(lab.files(), (REFUSING, &lab.at())).expect("a client of etcd");
            assert_eq!(
                moved.members(),
                Err(format!(
                    "{REFUSING} refuses while etcd's client port {} takes a connection",
                    lab.at()
                ))
            );
            // And asked as the machine asks it, by the files: a member
            // alone in its cluster takes nobody's quorum, waited for whole
            // too.
            let alone = format!("https://{}", lab.alone.address());
            assert_eq!(kept_at(lab.files(), (&alone, REFUSING)), Ok(()));
            assert_eq!(whole_at(lab.files(), (&alone, REFUSING)), Ok(()));
            // Files that make no client: refused before etcd is asked.
            let none = Files {
                key: "/nonexistent/client.key",
                ..lab.files()
            };
            assert!(
                kept_at(none, (&alone, REFUSING))
                    .is_err_and(|said| said.starts_with("/nonexistent"))
            );
            assert!(
                whole_at(none, (&alone, REFUSING))
                    .is_err_and(|said| said.starts_with("/nonexistent"))
            );
        }

        #[test]
        fn files_that_make_no_client_of_etcd_are_each_named() {
            // Technique: error guessing over the three files, each missing
            // and each of the wrong kind. Oracle: the path or the part
            // named first in the refusal.
            let lab = lab();
            let files = lab.files();
            for (broken, why) in [
                (
                    Files {
                        authority: "/nonexistent/server-ca.crt",
                        ..files
                    },
                    "/nonexistent/server-ca.crt could not be read".to_owned(),
                ),
                (
                    Files {
                        certificate: "/nonexistent/client.crt",
                        ..files
                    },
                    "/nonexistent/client.crt could not be read".to_owned(),
                ),
                (
                    Files {
                        key: "/nonexistent/client.key",
                        ..files
                    },
                    "/nonexistent/client.key could not be read".to_owned(),
                ),
                (
                    Files {
                        key: &lab.authority,
                        ..files
                    },
                    "etcd's client certificate: ".to_owned(),
                ),
                (
                    Files {
                        authority: &lab.key,
                        ..files
                    },
                    format!("{}: ", lab.key),
                ),
                (
                    Files {
                        authority: &lab.binary,
                        ..files
                    },
                    format!("{} is no PEM text", lab.binary),
                ),
            ] {
                assert!(
                    Reached::by(broken, (&lab.at(), REFUSING))
                        .is_err_and(|said| said.starts_with(&why)),
                    "{why}"
                );
            }
        }
    }
}
