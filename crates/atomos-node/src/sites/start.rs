// SPDX-License-Identifier: Apache-2.0

//! How the sites' agreement member's etcd starts (decision 0081 as amended
//! 2026-12-31; the brief's items 2, 6 and 7 and the cold start's items 2
//! to 4), decided before every start of etcd by a unit of its own and
//! laid for etcd's unit as the variables etcd reads ([`laid`],
//! `EnvironmentFile=`): the program that decides starts nothing.
//!
//! - **From its data** ([`How::Kept`]): persistent state decides -- etcd
//!   reads no initial cluster where it has data, and a member never forms
//!   the group anew because the others are silent (no
//!   `--force-new-cluster`): with too few members up it waits for its
//!   majority, which its start says to the journal (corollary 2: quorum
//!   loss stops change, never start).
//! - **Founded** ([`How::Founding`]): where the founding call left its
//!   record ([`found`]) -- the one call the register's hand-over to the
//!   plane makes, at the project's first site -- a group of one, this
//!   member alone. Made once: a member with data, or with a founding
//!   record, is refused another.
//! - **Joined** ([`How::Joining`]): with neither, it asks the group --
//!   the other voters at their static addresses, the first that answers
//!   -- to add it as a learner, through rule 4's one proposer
//!   (`atomos_etcd::voters::proposed`): one change at a time, each only
//!   once every member applied the one before. Where none answers, its
//!   start fails, said, and its unit starts it again after its pause: the
//!   group is founded, or comes back, on another machine, of which this
//!   one hears no event.
//!
//! **Its timings from the round trip** ([`Timing`]): the heartbeat the
//! longest median round trip measured to the other voters, at least
//! etcd's own 100 ms; the election timeout ten heartbeats, as etcd's
//! tuning guide asks ("at least 10 times the round-trip time"); where no
//! other voter answers, the conservative point the study measured
//! (300/3000 ms, sitesagreement-report.md §3).

use std::path::Path;
use std::time::Duration;

use atomos_etcd::answers::{Listed, Status};
use atomos_etcd::voters::{Change, Unchanged, Voters, proposed};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use super::{Peer, Settings};

/// A variable etcd reads, and its value.
pub type Variable = (&'static str, String);

/// Below the member's data, the record the founding call leaves.
pub const FOUNDING: &str = "founding";

/// Below the member's data, etcd's own member directory: there once it
/// has founded or joined the group.
pub const ETCD_MEMBER: &str = "etcd/member";

/// The heartbeat etcd's own default gives, the least given here.
const LEAST_HEARTBEAT: Duration = Duration::from_millis(100);

/// The most etcd takes as its election timeout (`--election-timeout`).
const MOST_ELECTION: Duration = Duration::from_secs(50);

/// How many elections' heartbeats: etcd's guide asks an election timeout
/// of at least ten round trips.
const HEARTBEATS_AN_ELECTION: u32 = 10;

/// The timings where no other voter answers: the conservative point the
/// study measured at a round trip of 150 ms (sitesagreement-report.md §3:
/// a failover's median 4.20 s).
pub const CONSERVATIVE: Timing = Timing {
    heartbeat: Duration::from_millis(300),
    election: Duration::from_millis(3000),
};

/// How often each other voter's round trip is measured: its median taken.
pub const SAMPLES: usize = 5;

/// etcd's heartbeat and election timeout, from the round trip between the
/// sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// How often the leader tells the followers it leads.
    pub heartbeat: Duration,
    /// How long a follower that hears nothing waits before it stands.
    pub election: Duration,
}

impl Timing {
    /// The timings for the longest round trip measured, `round_trip`;
    /// [`CONSERVATIVE`] where none was.
    #[must_use]
    pub fn of(round_trip: Option<Duration>) -> Self {
        let Some(round_trip) = round_trip else {
            return CONSERVATIVE;
        };
        // Whole milliseconds, as etcd reads them, rounded up.
        let millis = round_trip.as_micros().div_ceil(1000);
        let heartbeat = Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX))
            .max(LEAST_HEARTBEAT)
            .min(MOST_ELECTION / HEARTBEATS_AN_ELECTION);
        Self {
            heartbeat,
            election: heartbeat * HEARTBEATS_AN_ELECTION,
        }
    }
}

/// Each voter of `settings` other than itself with the median round trip
/// to it, each measured [`SAMPLES`] times at each of its addresses by
/// `measured` -- a TCP handshake to its peer port, one round trip --; none
/// for one that answered none.
pub fn medians(
    settings: &Settings,
    measured: impl Fn(std::net::SocketAddr) -> Option<Duration>,
) -> Vec<(String, Option<Duration>)> {
    let measured = &measured;
    settings
        .voters()
        .filter(|peer| peer.name != settings.name)
        .map(|peer| {
            let mut samples: Vec<Duration> = peer
                .addresses
                .iter()
                .flat_map(|address| {
                    let at =
                        std::net::SocketAddr::new(*address, atomos_etcd::client::SITES_PEER_PORT);
                    (0..SAMPLES).filter_map(move |_| measured(at))
                })
                .collect();
            samples.sort_unstable();
            (peer.name.clone(), samples.get(samples.len() / 2).copied())
        })
        .collect()
}

/// The longest of `medians`: none where no voter answered.
#[must_use]
pub fn round_trip(medians: &[(String, Option<Duration>)]) -> Option<Duration> {
    medians.iter().filter_map(|(_, median)| *median).max()
}

/// How the member stood at its start, as it says it for `atomos status`
/// -- the services' item reads a service's own record (roadmap M17.48 as
/// amended 2026-12-31) --: how it started, the group's voters, and how many
/// of them answered its start, itself among them where it is one. Laid
/// beside its start ([`STANDING`](super::STANDING)), and taken away with
/// it. It is the start's, never refreshed: whether the member waits now is
/// its own etcd's answer, which the reader asks ([`Standing::waits_now`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    /// How it started: `kept`, `founding` or `joining`.
    pub how: &'static str,
    /// The group's voters, as the image seats them.
    pub voters: usize,
    /// How many of them answered its start, itself among them where it is
    /// one.
    pub answered: usize,
}

impl Standing {
    /// How the member of `settings` started as `how`, `medians` measured
    /// to the other voters.
    #[must_use]
    pub fn of(settings: &Settings, how: &How, medians: &[(String, Option<Duration>)]) -> Self {
        let own = settings
            .own()
            .is_some_and(|own| own.seat == super::Seat::Member);
        Self {
            how: match how {
                How::Kept => "kept",
                How::Founding => "founding",
                How::Joining(_) => "joining",
            },
            voters: settings.voters().count(),
            answered: medians
                .iter()
                .filter(|(_, median)| median.is_some())
                .count()
                + usize::from(own),
        }
    }

    /// Whether it waited for its group's majority at its start: started
    /// from its data with fewer than a majority of the voters answering --
    /// it starts, and the group changes nothing until they do (corollary
    /// 2).
    #[must_use]
    pub fn waits(&self) -> bool {
        self.how == "kept" && self.answered * 2 <= self.voters
    }

    /// Whether the member waits for its group's majority now, its own
    /// etcd's `status` asked -- none where it did not answer: not where
    /// etcd names a leader -- the group has its majority, whatever its
    /// start saw --; where etcd names none, it waits, whatever its start
    /// saw; where etcd does not answer, as its start saw it.
    #[must_use]
    pub fn waits_now(&self, status: Option<&Status>) -> bool {
        status.map_or_else(|| self.waits(), |status| status.leader == 0)
    }

    /// The record as its file holds it: a line each, and `started waiting`
    /// where it waited at its start.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = format!(
            "how {}\nvoters {}\nanswered {}\n",
            self.how, self.voters, self.answered
        );
        if self.waits() {
            text.push_str("started waiting\n");
        }
        text
    }

    /// The record `input` holds, as [`Standing::written`] writes it: none
    /// where it is no such record.
    #[must_use]
    pub fn read(input: &[u8]) -> Option<Self> {
        let mut lines = atomos_setting_lines::read(input).ok()?;
        let said = lines.one("how").ok()?.value;
        let how = ["kept", "founding", "joining"]
            .into_iter()
            .find(|how| *how == said)?;
        let mut count = |name| {
            lines
                .one(name)
                .ok()
                .and_then(|said| said.value.parse::<usize>().ok())
        };
        let standing = Self {
            how,
            voters: count("voters")?,
            answered: count("answered")?,
        };
        let waits: Vec<&str> = lines
            .each("started")
            .iter()
            .map(|said| said.value)
            .collect();
        lines.end().ok()?;
        let waits = match waits.as_slice() {
            [] => false,
            ["waiting"] => true,
            _ => return None,
        };
        (waits == standing.waits()).then_some(standing)
    }
}

/// How etcd starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum How {
    /// From its data.
    Kept,
    /// The group founded, this member alone.
    Founding,
    /// Joined to the group, whose members etcd lists as these: each
    /// started one's name and peer addresses.
    Joining(Vec<(String, Vec<String>)>),
}

/// What the founding call names: the machine the group is founded on, and
/// the voter set it is founded with (acts-r20: the one founding call, which
/// the register's hand-over makes and the founding anew uses alike).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Founding {
    /// The machine the group is founded on, which the call is made on.
    pub on: String,
    /// The founded voter set: a seat's machine each, one a site, the
    /// machine founded on among them.
    pub voters: Vec<String>,
}

impl Founding {
    /// The record the founding leaves: the machine on its first line, a
    /// voter on each after.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = format!("on {}\n", self.on);
        for voter in &self.voters {
            text.push_str("voter ");
            text.push_str(voter);
            text.push('\n');
        }
        text
    }
}

atomos_error::error! {
    /// Why the founding call was refused.
    #[derive(Debug)]
    pub enum Unfounded {
        /// The member has data, or was founded already.
        #[error(
            "the group is founded only once: this member holds {0} -- persistent state decides, and a \
             member only joins"
        )]
        Founded(&'static str),
        /// The founding names another machine.
        #[error("the founding names {on}: it is made on that machine, never on {here}")]
        Elsewhere {
            /// The machine it names.
            on: String,
            /// This one.
            here: String,
        },
        /// The voter set is not one seat's machine a site, the machine founded
        /// on among them.
        #[error("the founded voter set {0}")]
        Voters(String),
        /// Another seat answers as a member of a group -- with a leader or
        /// waiting for its majority alike: the group lives, and a founding
        /// would make a second.
        #[error(
            "{0} answers as a member of a group: the group lives, and is never founded a second time \
             -- a member only joins it"
        )]
        Living(String),
        /// Another seat was not asked for a reason other than its being out of
        /// reach: whether a group lives there is not known.
        #[error(
            "{name} was not asked whether a group lives there: {why} -- the founding waits until \
             every other seat answers or is out of reach"
        )]
        Unasked {
            /// The seat's machine.
            name: String,
            /// Why.
            why: String,
        },
        /// Its record was not written.
        #[error("{path}: {why}")]
        Unwritten {
            /// Its path.
            path: String,
            /// Why.
            why: String,
        },
    }
}

/// Why `founding`'s voter set is not one the image's `settings` seat: a
/// machine no member's or learner's seat, two of one site, or without the
/// machine founded on.
fn unseated(settings: &Settings, founding: &Founding) -> Option<String> {
    let mut sites = Vec::new();
    for voter in &founding.voters {
        let Some(peer) = settings.peers.iter().find(|peer| peer.name == *voter) else {
            return Some(format!("names {voter}, which holds no seat of the group"));
        };
        if sites.contains(&peer.site.as_str()) {
            return Some(format!("names two machines of the site {}", peer.site));
        }
        sites.push(peer.site.as_str());
    }
    (!founding.voters.contains(&founding.on))
        .then(|| format!("leaves out {}, the machine it is founded on", founding.on))
}

/// The founding call (`atomos-node sites-member found <machine>
/// <voter>...`): the record of the group's `founding` left in `state`, the
/// member's data, so that its next start founds a group of one, this
/// member, which the other voters then join one at a time -- refused on
/// another machine than the one it names, for a voter set the image does
/// not seat, where the member has data or the record is there, where any
/// other seat answers through `asked` -- a member of a group, with a leader
/// or waiting for its majority: founding there would make a second group
/// --, and where one is not asked for a reason other than its being out of
/// reach: silent ([`atomos_etcd::Error::Silent`]), a TLS refusal no
/// silence.
///
/// # Errors
///
/// [`Unfounded`].
pub fn found<V: Voters>(
    settings: &Settings,
    state: &Path,
    founding: &Founding,
    asked: impl Iterator<Item = (String, Result<V, atomos_etcd::Error>)>,
) -> Result<(), Unfounded> {
    if founding.on != settings.name {
        return Err(Unfounded::Elsewhere {
            on: founding.on.clone(),
            here: settings.name.clone(),
        });
    }
    if let Some(why) = unseated(settings, founding) {
        return Err(Unfounded::Voters(why));
    }
    if state.join(ETCD_MEMBER).exists() {
        return Err(Unfounded::Founded("etcd's data"));
    }
    // Any seat that answers: a group lives there. Only one where nothing
    // was heard -- no connection taken, or none in time -- is silent; a
    // TLS refusal is a machine there.
    for (name, client) in asked {
        match client.and_then(|client| client.status()) {
            Ok(_) => return Err(Unfounded::Living(name)),
            Err(atomos_etcd::Error::Silent(_)) => {}
            Err(error) => {
                return Err(Unfounded::Unasked {
                    name,
                    why: atomos_error::said(&error),
                });
            }
        }
    }
    let path = state.join(FOUNDING);
    replace(
        &path,
        Attributes::mode(0o600),
        Existing::Refused,
        |mut file| std::io::Write::write_all(&mut file, founding.written().as_bytes()),
    )
    .map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            Unfounded::Founded("the record of its founding")
        } else {
            Unfounded::Unwritten {
                path: path.display().to_string(),
                why: atomos_error::said(&error),
            }
        }
    })
}

atomos_error::error! {
    /// Why etcd does not start.
    #[derive(Debug)]
    pub enum Unstarted {
        /// No other voter answered, or every one refused the change.
        #[error(
            "the member has no data and no founding, and no member of the group took it as a learner \
             -- {0}: it starts once the group is founded or answers"
        )]
        Unjoined(String),
        /// The group lists this member as one that started, or as a voter,
        /// and its data are gone: taken again, it would vote on an empty log.
        #[error(
            "the group lists this member as {0}, and its data are gone: it starts again only once \
             the group removed it and it is added anew (readmission), never on an empty log"
        )]
        Lost(&'static str),
        /// The founding record was not taken away once the group was founded.
        #[error("{path}: {why}")]
        Unspent {
            /// Its path.
            path: String,
            /// Why.
            why: String,
        },
    }
}

/// How the member whose data are in `state` starts, as the group answers
/// through each other voter's client in turn, `voters`: from its data,
/// founded, or joined as a learner its own peer addresses name.
///
/// # Errors
///
/// [`Unstarted::Unjoined`] where it must join and no voter took it.
pub fn how<V: Voters>(
    settings: &Settings,
    state: &Path,
    voters: impl Iterator<Item = (String, Result<V, atomos_etcd::Error>)>,
) -> Result<How, Unstarted> {
    let founding = state.join(FOUNDING);
    if state.join(ETCD_MEMBER).exists() {
        // The founding spent: a member whose data are lost later never
        // founds the group anew.
        return match std::fs::remove_file(&founding) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(Unstarted::Unspent {
                path: founding.display().to_string(),
                why: atomos_error::said(&error),
            }),
            _ => Ok(How::Kept),
        };
    }
    if founding.exists() {
        return Ok(How::Founding);
    }
    let own = sorted(settings.own().map_or_else(Vec::new, Peer::peer_urls));
    let mut said = Vec::new();
    for (name, client) in voters {
        let joined = client.map_err(Unchanged::Etcd).and_then(|client| {
            let listed = client.listed()?;
            match listed
                .iter()
                .find(|member| sorted(member.peers.clone()) == own)
            {
                // A learner added by a start before that never came up:
                // taken again as it is, never added twice.
                Some(member) if member.learner && member.name.is_empty() => Ok(Ok(listed)),
                // One that started, or votes: its data lost.
                Some(member) => Ok(Err(Unstarted::Lost(if member.learner {
                    "a learner that started"
                } else {
                    "a voter"
                }))),
                None => proposed(&client, &Change::Learner { peers: own.clone() }).map(Ok),
            }
        });
        match joined {
            Ok(Ok(listed)) => return Ok(How::Joining(started(&listed))),
            Ok(Err(lost)) => return Err(lost),
            Err(error) => said.push(format!("{name}: {}", atomos_error::said(&error))),
        }
    }
    if said.is_empty() {
        said.push("the group has no other voter".to_owned());
    }
    Err(Unstarted::Unjoined(said.join("; ")))
}

/// `urls`, in order: etcd keeps a member's addresses sorted.
fn sorted(mut urls: Vec<String>) -> Vec<String> {
    urls.sort_unstable();
    urls
}

/// The members of `listed` that have started, by name and peer addresses:
/// a learner added and not started has no name, and is no part of an
/// initial cluster but the joiner's own.
fn started(listed: &[Listed]) -> Vec<(String, Vec<String>)> {
    listed
        .iter()
        .filter(|member| !member.name.is_empty())
        .map(|member| (member.name.clone(), member.peers.clone()))
        .collect()
}

/// The variables etcd starts with, for `settings`'s own member started as
/// `how`, at `timing`: its initial cluster and its state where it founds
/// or joins the group, and its timings.
#[must_use]
pub fn variables(settings: &Settings, how: &How, timing: Timing) -> Vec<Variable> {
    let own = (
        settings.name.clone(),
        settings.own().map_or_else(Vec::new, Peer::peer_urls),
    );
    let cluster = |members: &[(String, Vec<String>)]| {
        members
            .iter()
            .flat_map(|(name, peers)| peers.iter().map(move |peer| format!("{name}={peer}")))
            .collect::<Vec<String>>()
            .join(",")
    };
    let mut out = Vec::new();
    match how {
        How::Kept => {}
        How::Founding => {
            out.push(("ETCD_INITIAL_CLUSTER", cluster(std::slice::from_ref(&own))));
            out.push(("ETCD_INITIAL_CLUSTER_STATE", "new".to_owned()));
        }
        How::Joining(members) => {
            let mut members = members.clone();
            members.retain(|(name, _)| *name != own.0);
            members.push(own);
            out.push(("ETCD_INITIAL_CLUSTER", cluster(&members)));
            out.push(("ETCD_INITIAL_CLUSTER_STATE", "existing".to_owned()));
        }
    }
    out.push((
        "ETCD_HEARTBEAT_INTERVAL",
        timing.heartbeat.as_millis().to_string(),
    ));
    out.push((
        "ETCD_ELECTION_TIMEOUT",
        timing.election.as_millis().to_string(),
    ));
    out
}

atomos_error::error! {
    /// Why the start's variables were not laid for etcd's unit.
    #[derive(Debug)]
    pub enum Unlaid {
        /// A value is not what etcd's flag of the variable takes: nothing is
        /// written, and etcd's unit does not start.
        #[error(
            "{name} would be {value:?}, which is not what etcd's flag of it takes: nothing is written, \
             and etcd does not start"
        )]
        Untyped {
            /// The variable.
            name: &'static str,
            /// What it would have been.
            value: String,
        },
        /// The file could not be taken away or written.
        #[error("{path} could not be laid: {why}")]
        Unwritten {
            /// Its path.
            path: String,
            /// Why.
            why: String,
        },
    }
}

/// The start a decision before this one left at `path` taken away, as the
/// start's first act: a decision that fails leaves no file, and etcd's
/// unit, which reads it, fails without it.
///
/// # Errors
///
/// [`Unlaid::Unwritten`] where it is there and could not be taken away.
pub fn cleared(path: &Path) -> Result<(), Unlaid> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(Unlaid::Unwritten {
            path: path.display().to_string(),
            why: atomos_error::said(&error),
        }),
        _ => Ok(()),
    }
}

/// Whether `value` is what etcd's flag of `name` takes: the initial
/// cluster a list of `<name>=https://<address>:<port>`, each name of a
/// host's letters, digits and hyphens; its state `new` or `existing`; a
/// timing a count of milliseconds. Any other variable is none of etcd's
/// the start sets.
fn typed(name: &str, value: &str) -> bool {
    let named = |member: &str| {
        (1..=63).contains(&member.len())
            && member
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    let addressed = |url: &str| {
        url.strip_prefix("https://")
            .is_some_and(|address| address.parse::<std::net::SocketAddr>().is_ok())
    };
    match name {
        "ETCD_INITIAL_CLUSTER" => value.split(',').all(|member| {
            member
                .split_once('=')
                .is_some_and(|(member, url)| named(member) && addressed(url))
        }),
        "ETCD_INITIAL_CLUSTER_STATE" => value == "new" || value == "existing",
        "ETCD_HEARTBEAT_INTERVAL" | "ETCD_ELECTION_TIMEOUT" => {
            !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    }
}

/// `variables` laid at `path` for etcd's unit (`EnvironmentFile=`), each
/// held to what etcd's flag of it takes first: a line `NAME=value` each,
/// the file written whole and put in place by its name (`rename(2)`),
/// readable by etcd's account, which its unit gives it read-only.
///
/// # Errors
///
/// [`Unlaid::Untyped`] for a value etcd's flag does not take, nothing
/// written; [`Unlaid::Unwritten`] where the file could not be written.
pub fn laid(path: &Path, variables: &[Variable]) -> Result<(), Unlaid> {
    let mut text = String::new();
    for (name, value) in variables {
        if !typed(name, value) {
            return Err(Unlaid::Untyped {
                name,
                value: value.clone(),
            });
        }
        text.push_str(name);
        text.push('=');
        text.push_str(value);
        text.push('\n');
    }
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| std::io::Write::write_all(&mut file, text.as_bytes()),
    )
    .map_err(|error| Unlaid::Unwritten {
        path: path.display().to_string(),
        why: atomos_error::said(&error),
    })
}

/// `atomos-node sites-member start`: how the member whose data are in
/// `state` starts, its group asked through `voters`, its round trip
/// measured by `measured`, said to `journal` -- the variables etcd starts
/// with ([`laid`] for its unit) and how it stands ([`Standing`]), or none
/// where it may not start.
pub fn started_as<V: Voters>(
    settings: &Settings,
    state: &Path,
    voters: impl Iterator<Item = (String, Result<V, atomos_etcd::Error>)>,
    measured: impl Fn(std::net::SocketAddr) -> Option<Duration>,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<(Vec<Variable>, Standing)> {
    use atomos_journal::Priority;
    let medians = medians(settings, measured);
    let timing = Timing::of(round_trip(&medians));
    match how(settings, state, voters) {
        Ok(how) => {
            let standing = Standing::of(settings, &how, &medians);
            let started = match how {
                How::Kept if standing.waits() => format!(
                    "from its data, and waits for its group's majority: {} of its {} voters \
                     answer",
                    standing.answered, standing.voters
                ),
                How::Kept => "from its data".to_owned(),
                How::Founding => "founding the group".to_owned(),
                How::Joining(_) => "joining the group as a learner".to_owned(),
            };
            crate::program::say(
                journal,
                Priority::Info,
                format!(
                    "the sites' agreement member starts {started}, its heartbeat {} ms and its \
                     election timeout {} ms",
                    timing.heartbeat.as_millis(),
                    timing.election.as_millis()
                ),
            );
            Some((variables(settings, &how, timing), standing))
        }
        Err(why) => {
            crate::program::say(journal, Priority::Error, atomos_error::said(&why));
            None
        }
    }
}

/// `standing` laid at `path`, written whole and put in place by its name,
/// readable by anyone: what `atomos status` reads of the member.
///
/// # Errors
///
/// [`Unlaid::Unwritten`] where it could not be written.
pub fn stood(path: &Path, standing: &Standing) -> Result<(), Unlaid> {
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| std::io::Write::write_all(&mut file, standing.written().as_bytes()),
    )
    .map_err(|error| Unlaid::Unwritten {
        path: path.display().to_string(),
        why: atomos_error::said(&error),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::SocketAddr;
    use std::time::Duration;

    use atomos_etcd::answers::{Listed, Status, Transacted};
    use atomos_etcd::voters::{Change, Voters};

    use super::{
        CONSERVATIVE, ETCD_MEMBER, FOUNDING, Founding, How, Standing, Timing, Unfounded, Unlaid,
        Unstarted, Variable, cleared, found, how, laid, medians, round_trip, started_as, stood,
        variables,
    };
    use crate::sites::{Peer, Seat, Settings};

    fn peer(name: &str, site: &str, seat: Seat, address: &str) -> Peer {
        Peer {
            name: name.to_owned(),
            site: site.to_owned(),
            seat,
            addresses: vec![address.parse().expect("an address")],
        }
    }

    /// Three sites' members and a learner of the first, as `name` is told.
    fn settings(name: &str) -> Settings {
        Settings {
            name: name.to_owned(),
            peers: vec![
                peer("gw-berlin", "berlin", Seat::Member, "10.0.1.1"),
                peer("srv-berlin", "berlin", Seat::Learner, "10.0.1.10"),
                peer("gw-hamburg", "hamburg", Seat::Member, "10.0.2.1"),
                peer("gw-munich", "munich", Seat::Member, "10.0.3.1"),
            ],
        }
    }

    /// `millis` milliseconds: a round trip the test hands the start.
    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    /// `micros` microseconds: a round trip the test hands the start.
    fn micros(micros: u64) -> Duration {
        Duration::from_micros(micros)
    }

    fn state() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-node-sites-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// Verifies: REQ-CLUSTER-322. Technique: boundary -- no round trip,
    /// one below etcd's least heartbeat, the study's three, one past
    /// etcd's most election timeout. Oracle: the study's lab, which ran
    /// 100/1000 at 10 and 50 ms and 150/1500 at 150 ms; etcd's bounds.
    #[test]
    fn the_timings_follow_the_longest_round_trip_between_the_sites() {
        assert_eq!(Timing::of(None), CONSERVATIVE);
        let at = |millis: u64| Timing::of(Some(Duration::from_millis(millis)));
        let timing = |heartbeat: u64, election: u64| Timing {
            heartbeat: Duration::from_millis(heartbeat),
            election: Duration::from_millis(election),
        };
        assert_eq!(at(10), timing(100, 1000));
        assert_eq!(at(50), timing(100, 1000));
        assert_eq!(at(150), timing(150, 1500));
        assert_eq!(Timing::of(Some(micros(150_001))), timing(151, 1510));
        assert_eq!(at(6000), timing(5000, 50_000));
        assert_eq!(
            Timing::of(Some(Duration::MAX)),
            timing(5000, 50_000),
            "a round trip past every bound"
        );
    }

    /// Verifies: REQ-CLUSTER-322. Technique: scenario -- each other voter
    /// measured at its peer port, a learner and itself never, one that
    /// answers no handshake left out. Oracle: the median of each voter's
    /// samples, the longest of them.
    #[test]
    fn the_round_trip_is_the_longest_median_to_another_voter() {
        let asked = RefCell::new(Vec::new());
        let measured = |at: SocketAddr| {
            asked.borrow_mut().push(at);
            match at.ip().to_string().as_str() {
                "10.0.2.1" => Some(Duration::from_millis(
                    [9, 11, 10, 40, 10][asked.borrow().len() % 5],
                )),
                "10.0.3.1" => Some(ms(52)),
                _ => None,
            }
        };
        let medians = medians(&settings("gw-berlin"), measured);
        assert_eq!(
            medians,
            [
                ("gw-hamburg".to_owned(), Some(ms(10))),
                ("gw-munich".to_owned(), Some(ms(52))),
            ]
        );
        assert_eq!(round_trip(&medians), Some(ms(52)));
        let asked = asked.into_inner();
        assert!(asked.iter().all(|at| at.port() == 2386));
        assert_eq!(asked.len(), 10, "two other voters, five samples each");
        // None answers: none measured.
        let silent = self::medians(&settings("gw-berlin"), |_| None);
        assert_eq!(round_trip(&silent), None);
        assert_eq!(silent.len(), 2);
    }

    /// Verifies: REQ-CLUSTER-322. Technique: decision table -- a member
    /// with data and too few voters answering, with a majority, a learner,
    /// a founding and a join; the record read back, and records it does
    /// not write refused. Oracle: the cold start's item 3 -- a member with
    /// data that waits for its majority says so in `atomos status` --, a
    /// majority of three being two.
    #[test]
    fn a_member_waiting_for_its_majority_says_so_in_its_standing() {
        let answering = |names: &[&str]| -> Vec<(String, Option<Duration>)> {
            ["gw-hamburg", "gw-munich"]
                .iter()
                .map(|name| {
                    let answered = names.contains(name).then_some(ms(9));
                    ((*name).to_owned(), answered)
                })
                .collect()
        };
        let berlin = settings("gw-berlin");
        // Alone of three: it waits.
        let alone = Standing::of(&berlin, &How::Kept, &answering(&[]));
        assert_eq!(
            alone,
            Standing {
                how: "kept",
                voters: 3,
                answered: 1
            }
        );
        assert!(alone.waits());
        assert_eq!(
            alone.written(),
            "how kept\nvoters 3\nanswered 1\nstarted waiting\n"
        );
        // The record is its start's; whether it waits now is its own
        // etcd's word: once the others came up and a leader is named, it
        // no longer waits -- breaker: the start's record alone, which says
        // it waits until its next boot.
        let status = |leader| Status {
            member: 1,
            leader,
            committed: 9,
            applied: 9,
            learner: false,
        };
        assert!(alone.waits_now(Some(&status(0))));
        assert!(!alone.waits_now(Some(&status(2))));
        assert!(alone.waits_now(None));
        // Two of three: a majority.
        let two = Standing::of(&berlin, &How::Kept, &answering(&["gw-munich"]));
        assert!(!two.waits());
        // Started with its majority, its group lost it since: it waits.
        assert!(two.waits_now(Some(&status(0))));
        assert!(!two.waits_now(None));
        assert_eq!(two.written(), "how kept\nvoters 3\nanswered 2\n");
        // A learner is no voter it counts; a founding and a join wait for
        // no majority of their own.
        let learner = Standing::of(
            &settings("srv-berlin"),
            &How::Kept,
            &answering(&["gw-munich"]),
        );
        assert_eq!(learner.answered, 1);
        assert!(learner.waits());
        for (how, word) in [
            (How::Founding, "founding"),
            (How::Joining(Vec::new()), "joining"),
        ] {
            let standing = Standing::of(&berlin, &how, &answering(&[]));
            assert_eq!(standing.how, word);
            assert!(!standing.waits());
            assert_eq!(
                Standing::read(standing.written().as_bytes()),
                Some(standing)
            );
        }
        // Read back as written; a record it does not write is none.
        assert_eq!(Standing::read(alone.written().as_bytes()), Some(alone));
        assert_eq!(Standing::read(two.written().as_bytes()), Some(two));
        for odd in [
            "how kept\nvoters 3\nanswered 2\nstarted waiting\n",
            "how kept\nvoters 3\nanswered 1\n",
            "how kept\nvoters 3\nanswered 1\nstarted quorum\n",
            "how lost\nvoters 3\nanswered 1\n",
            "how kept\nvoters three\nanswered 1\n",
            "how kept\nanswered 1\n",
            "how kept\nvoters 3\n",
            "how kept\nvoters 3\nanswered 1\nstarted waiting\nmore 1\n",
            "voters 3\n",
            "\u{0}",
        ] {
            assert_eq!(Standing::read(odd.as_bytes()), None, "{odd:?}");
        }
    }

    /// Members that answer as the test says.
    struct Member {
        listed: Vec<Listed>,
        proposals: RefCell<Vec<Change>>,
        refuses: bool,
        /// The leader its status names: none where it waits for its
        /// majority.
        leading: u64,
    }

    impl Member {
        /// A member that lists `listed`, or `refuses` every question.
        fn answering(listed: Vec<Listed>, refuses: bool) -> Self {
            Self {
                listed,
                proposals: RefCell::new(Vec::new()),
                refuses,
                leading: 1,
            }
        }
    }

    /// No other voter asked.
    fn none<'a>() -> std::iter::Empty<(String, Result<&'a Member, atomos_etcd::Error>)> {
        std::iter::empty()
    }

    /// The founding on `on`, of Berlin's and Hamburg's members.
    fn founding(on: &str) -> Founding {
        Founding {
            on: on.to_owned(),
            voters: vec!["gw-berlin".to_owned(), "gw-hamburg".to_owned()],
        }
    }

    impl Voters for &Member {
        fn listed(&self) -> Result<Vec<Listed>, atomos_etcd::Error> {
            if self.refuses {
                return Err(atomos_etcd::Error::Silent("refused".to_owned()));
            }
            Ok(self.listed.clone())
        }

        fn status(&self) -> Result<Status, atomos_etcd::Error> {
            if self.refuses {
                return Err(atomos_etcd::Error::Silent("refused".to_owned()));
            }
            Ok(Status {
                member: 1,
                leader: self.leading,
                committed: 9,
                applied: 9,
                learner: false,
            })
        }

        fn status_of(&self, member: &Listed) -> Result<Status, atomos_etcd::Error> {
            Ok(Status {
                member: member.id,
                leader: 1,
                committed: 9,
                applied: 9,
                learner: member.learner,
            })
        }

        fn claimed(
            &self,
            _: &atomos_etcd::Expected,
            _: &[u8],
        ) -> Result<Transacted, atomos_etcd::Error> {
            Ok(Transacted {
                succeeded: true,
                value: None,
            })
        }

        fn released(&self, _: &[u8]) -> Result<Transacted, atomos_etcd::Error> {
            Ok(Transacted {
                succeeded: true,
                value: None,
            })
        }

        fn changed(&self, change: &Change) -> Result<Vec<Listed>, atomos_etcd::Error> {
            self.proposals.borrow_mut().push(change.clone());
            let mut listed = self.listed.clone();
            if let Change::Learner { peers } = change {
                listed.push(Listed {
                    id: 7,
                    name: String::new(),
                    peers: peers.clone(),
                    clients: Vec::new(),
                    learner: true,
                });
            }
            Ok(listed)
        }
    }

    fn listed(id: u64, name: &str, peer: &str) -> Listed {
        Listed {
            id,
            name: name.to_owned(),
            peers: vec![peer.to_owned()],
            clients: Vec::new(),
            learner: false,
        }
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition -- a member
    /// with neither data nor a founding, one founded, one with data; the
    /// founding refused a second time. Oracle: the cold start's item 3
    /// (made once) and the variables etcd's documentation names.
    #[test]
    fn a_member_starts_from_its_data_or_founded_and_is_founded_once() {
        let state = state();
        let settings = settings("gw-hamburg");
        // Neither data nor founding, and no voter: no start.
        let unjoined = how(&settings, state.path(), none()).expect_err("no group");
        assert!(matches!(unjoined, Unstarted::Unjoined(_)));
        assert!(
            unjoined
                .to_string()
                .contains("the group has no other voter")
        );
        // The founding call, once.
        found(&settings, state.path(), &founding("gw-hamburg"), none()).expect("founded");
        assert!(matches!(
            found(&settings, state.path(), &founding("gw-hamburg"), none()),
            Err(Unfounded::Founded("the record of its founding"))
        ));
        assert_eq!(
            how(&settings, state.path(), none()).expect("how"),
            How::Founding
        );
        assert_eq!(
            variables(&settings, &How::Founding, CONSERVATIVE),
            pairs(&[
                ("ETCD_INITIAL_CLUSTER", "gw-hamburg=https://10.0.2.1:2386"),
                ("ETCD_INITIAL_CLUSTER_STATE", "new"),
                ("ETCD_HEARTBEAT_INTERVAL", "300"),
                ("ETCD_ELECTION_TIMEOUT", "3000"),
            ])
        );
        // Data: kept, whatever else is there; the founding spent with them,
        // and never founded again.
        std::fs::create_dir_all(state.path().join(ETCD_MEMBER)).expect("made");
        assert_eq!(
            how(&settings, state.path(), none()).expect("how"),
            How::Kept
        );
        assert!(state.path().join(FOUNDING).metadata().is_err(), "spent");
        assert_eq!(
            how(&settings, state.path(), none()).expect("how"),
            How::Kept
        );
        // A founding record that cannot be taken away: no start.
        let stuck = self::state();
        std::fs::create_dir_all(stuck.path().join(ETCD_MEMBER)).expect("made");
        std::fs::create_dir_all(stuck.path().join(FOUNDING).join("held")).expect("made");
        assert!(matches!(
            how(&settings, stuck.path(), none()),
            Err(Unstarted::Unspent { .. })
        ));
        assert!(matches!(
            found(&settings, state.path(), &founding("gw-hamburg"), none()),
            Err(Unfounded::Founded("etcd's data"))
        ));
        assert_eq!(
            variables(&settings, &How::Kept, CONSERVATIVE),
            pairs(&[
                ("ETCD_HEARTBEAT_INTERVAL", "300"),
                ("ETCD_ELECTION_TIMEOUT", "3000"),
            ])
        );
    }

    /// Verifies: REQ-CLUSTER-322. Technique: state transition -- a member
    /// that joins through the first voter that answers, one added before
    /// and taken again, one the group lists as started with its data gone.
    /// Oracle: the cold start's item 2 (one member more at a time) and the
    /// variables etcd's documentation names.
    #[test]
    fn a_member_without_data_joins_as_a_learner_once_and_never_on_an_empty_log() {
        let settings = settings("gw-hamburg");
        // Joining: the first voter refuses, the second names no leader --
        // rule 4 holds the change after its claim, which is given back --,
        // the third adds it as a learner.
        let fresh = self::state();
        let gone = Member::answering(Vec::new(), true);
        let group = Member::answering(vec![listed(1, "gw-berlin", "https://10.0.1.1:2386")], false);
        let leaderless = Member {
            leading: 0,
            ..Member::answering(group.listed.clone(), false)
        };
        let voters = [
            ("gw-munich".to_owned(), Ok(&gone)),
            ("gw-munich".to_owned(), Ok(&leaderless)),
            ("gw-berlin".to_owned(), Ok(&group)),
        ];
        let joining = how(&settings, fresh.path(), voters.into_iter()).expect("joined");
        assert!(leaderless.proposals.borrow().is_empty());
        assert_eq!(
            *group.proposals.borrow(),
            [Change::Learner {
                peers: vec!["https://10.0.2.1:2386".to_owned()]
            }]
        );
        assert_eq!(
            joining,
            How::Joining(vec![(
                "gw-berlin".to_owned(),
                vec!["https://10.0.1.1:2386".to_owned()]
            )])
        );
        assert_eq!(
            variables(&settings, &joining, Timing::of(Some(ms(150)))),
            pairs(&[
                (
                    "ETCD_INITIAL_CLUSTER",
                    "gw-berlin=https://10.0.1.1:2386,gw-hamburg=https://10.0.2.1:2386"
                ),
                ("ETCD_INITIAL_CLUSTER_STATE", "existing"),
                ("ETCD_HEARTBEAT_INTERVAL", "150"),
                ("ETCD_ELECTION_TIMEOUT", "1500"),
            ])
        );
        // Added by a start before that never came up: not added twice.
        let unstarted = Listed {
            learner: true,
            ..listed(7, "", "https://10.0.2.1:2386")
        };
        let added = Member::answering(
            vec![
                listed(1, "gw-berlin", "https://10.0.1.1:2386"),
                unstarted.clone(),
            ],
            false,
        );
        let voters = [("gw-berlin".to_owned(), Ok(&added))];
        assert!(matches!(
            how(&settings, fresh.path(), voters.into_iter()),
            Ok(How::Joining(members)) if members.len() == 1
        ));
        assert!(added.proposals.borrow().is_empty());
        // Breaker: listed as one that started, or as a voter, its data
        // gone -- refused, never taken again on an empty log.
        for (lost, said) in [
            (
                Listed {
                    name: "gw-hamburg".to_owned(),
                    ..unstarted.clone()
                },
                "a learner that started",
            ),
            (listed(7, "gw-hamburg", "https://10.0.2.1:2386"), "a voter"),
        ] {
            let group = Member::answering(
                vec![listed(1, "gw-berlin", "https://10.0.1.1:2386"), lost],
                false,
            );
            let voters = [("gw-berlin".to_owned(), Ok(&group))];
            assert!(matches!(
                how(&settings, fresh.path(), voters.into_iter()),
                Err(Unstarted::Lost(as_listed)) if as_listed == said
            ));
            assert!(group.proposals.borrow().is_empty());
        }
    }

    /// Verifies: REQ-CLUSTER-322. Technique: error guessing -- no voter
    /// that answers, a founding record that cannot be written. Oracle: the
    /// cold start's item 2 -- a member without data starts only once the
    /// group is founded or takes it.
    #[test]
    fn a_member_no_voter_takes_says_why_and_starts_nothing() {
        let settings = settings("gw-hamburg");
        let fresh = self::state();
        let gone = Member::answering(Vec::new(), true);
        // No voter that answers: said, each with why.
        let voters = [
            ("gw-munich".to_owned(), Ok(&gone)),
            (
                "gw-berlin".to_owned(),
                Err(atomos_etcd::Error::Unreached("no route".to_owned())),
            ),
        ];
        assert_eq!(
            how(&settings, fresh.path(), voters.into_iter())
                .expect_err("unjoined")
                .to_string(),
            "the member has no data and no founding, and no member of the group took it as a \
             learner -- gw-munich: refused; gw-berlin: no route: it starts once the group is \
             founded or answers"
        );
        // The record cannot be written where its directory is not.
        assert!(matches!(
            found(
                &settings,
                &fresh.path().join("gone"),
                &founding("gw-hamburg"),
                none()
            ),
            Err(Unfounded::Unwritten { .. })
        ));
        assert!(fresh.path().join(FOUNDING).metadata().is_err());
    }

    /// Verifies: REQ-CLUSTER-322. Technique: decision table over two
    /// sites' founding -- made on the machine it names or on the other
    /// site's, a voter set the image seats or not, every other seat out of
    /// reach. Oracle: acts-r20 (the one founding call takes the machine to
    /// start on and the voter set, and names that machine). The refusals
    /// beside a living group are the next test's.
    #[test]
    fn the_founding_is_made_on_the_machine_it_names_and_never_beside_a_living_group() {
        let berlin = settings("gw-berlin");
        let founding = founding("gw-berlin");
        let state = state();
        // Made on Hamburg's machine: refused.
        assert_eq!(
            found(&settings("gw-hamburg"), state.path(), &founding, none())
                .expect_err("elsewhere")
                .to_string(),
            "the founding names gw-berlin: it is made on that machine, never on gw-hamburg"
        );
        // A voter set the image does not seat as one a site, with the
        // machine founded on.
        for (voters, why) in [
            (
                ["gw-berlin", "gw-paris"],
                "names gw-paris, which holds no seat of the group",
            ),
            (
                ["gw-berlin", "srv-berlin"],
                "names two machines of the site berlin",
            ),
            (
                ["gw-hamburg", "gw-munich"],
                "leaves out gw-berlin, the machine it is founded on",
            ),
        ] {
            let odd = Founding {
                voters: voters.map(str::to_owned).to_vec(),
                ..founding.clone()
            };
            assert_eq!(
                found(&berlin, state.path(), &odd, none())
                    .expect_err("unseated")
                    .to_string(),
                format!("the founded voter set {why}")
            );
        }
        // Every other seat out of reach: founded, the record naming the
        // machine and the voters.
        let silent = Member::answering(Vec::new(), true);
        let asked = [
            ("gw-hamburg".to_owned(), Ok(&silent)),
            (
                "srv-berlin".to_owned(),
                Err(atomos_etcd::Error::Silent("no route".to_owned())),
            ),
        ];
        found(&berlin, state.path(), &founding, asked.into_iter()).expect("founded");
        assert_eq!(
            std::fs::read_to_string(state.path().join(FOUNDING)).expect("read"),
            "on gw-berlin\nvoter gw-berlin\nvoter gw-hamburg\n"
        );
        // Its start founds a group of one, on it; Hamburg joins after.
        assert_eq!(
            how(&berlin, state.path(), none()).expect("how"),
            How::Founding
        );
        assert_eq!(
            variables(&berlin, &How::Founding, CONSERVATIVE)[..2],
            pairs(&[
                ("ETCD_INITIAL_CLUSTER", "gw-berlin=https://10.0.1.1:2386"),
                ("ETCD_INITIAL_CLUSTER_STATE", "new"),
            ])
        );
    }

    /// Verifies: REQ-CLUSTER-322. Technique: error guessing over another
    /// seat's answer to the founding -- leading a group, waiting for its
    /// majority, its TLS handshake failing, not asked for its client's
    /// certificate. Oracle: the reviews' second founding -- refused where
    /// any other seat answers as a member of a group, and where one was
    /// not heard to be silent.
    #[test]
    fn the_founding_is_refused_where_another_seat_answers_or_is_not_asked() {
        let berlin = settings("gw-berlin");
        let founding = founding("gw-berlin");
        let state = state();
        // Breakers: Munich's member leads a group, or waits for its
        // majority -- the group lives either way, and founding here would
        // make a second. Munich is no voter the founding names: every
        // other seat is asked.
        let living = Member::answering(Vec::new(), false);
        let waiting = Member {
            leading: 0,
            ..Member::answering(Vec::new(), false)
        };
        for answering in [&living, &waiting] {
            assert_eq!(
                found(
                    &berlin,
                    state.path(),
                    &founding,
                    [("gw-munich".to_owned(), Ok(answering))].into_iter()
                )
                .expect_err("a living group")
                .to_string(),
                "gw-munich answers as a member of a group: the group lives, and is never founded \
                 a second time -- a member only joins it"
            );
        }
        // Breaker: a seat whose TLS handshake fails -- a certificate struck
        // or rotated -- may lead a living group: refused, never silent.
        assert!(matches!(
            found(
                &berlin,
                state.path(),
                &founding,
                [(
                    "gw-munich".to_owned(),
                    Err::<&Member, _>(atomos_etcd::Error::Unreached(
                        "TLS refused the server".to_owned()
                    ))
                )]
                .into_iter()
            ),
            Err(Unfounded::Unasked { name, .. }) if name == "gw-munich"
        ));
        // Breaker: a seat not asked for another reason than being out of
        // reach -- whether a group lives there is not known.
        assert_eq!(
            found(
                &berlin,
                state.path(),
                &founding,
                [(
                    "gw-munich".to_owned(),
                    Err::<&Member, _>(atomos_etcd::Error::Certificate("no key".to_owned()))
                )]
                .into_iter()
            )
            .expect_err("unasked")
            .to_string(),
            "gw-munich was not asked whether a group lives there: etcd's client certificate: no \
             key -- the founding waits until every other seat answers or is out of reach"
        );
        assert!(state.path().join(FOUNDING).metadata().is_err());
    }

    /// Verifies: REQ-CLUSTER-322. Technique: scenario -- a member without
    /// data taken by a voter as a learner. Oracle: the journal's line.
    #[test]
    fn a_start_taken_as_a_learner_says_so() {
        let mut journal = atomos_journal::Recording::default();
        let fresh = self::state();
        let group = Member::answering(vec![listed(1, "gw-berlin", "https://10.0.1.1:2386")], false);
        let (_, joined) = started_as(
            &settings("gw-hamburg"),
            fresh.path(),
            [("gw-berlin".to_owned(), Ok(&group))].into_iter(),
            |_| None,
            &mut journal,
        )
        .expect("joined");
        assert_eq!(joined.how, "joining");
        assert!(
            journal.entries[0]
                .text
                .contains("starts joining the group as a learner"),
            "{}",
            journal.entries[0].text
        );
    }

    /// The variables `given`, as [`variables`] gives them.
    fn pairs(given: &[(&'static str, &str)]) -> Vec<Variable> {
        given
            .iter()
            .map(|(name, value)| (*name, (*value).to_owned()))
            .collect()
    }

    /// Verifies: REQ-CLUSTER-322. Technique: scenario. Oracle: the
    /// variables etcd reads, and the journal's lines.
    #[test]
    fn the_start_gives_etcd_what_it_starts_with_and_says_how() {
        let state = state();
        found(
            &settings("gw-berlin"),
            state.path(),
            &founding("gw-berlin"),
            none(),
        )
        .expect("founded");
        let mut journal = atomos_journal::Recording::default();
        let given = started_as(
            &settings("gw-berlin"),
            state.path(),
            none(),
            |_| Some(ms(52)),
            &mut journal,
        )
        .expect("started");
        assert!(
            given
                .0
                .contains(&("ETCD_INITIAL_CLUSTER_STATE", "new".to_owned()))
        );
        assert_eq!(given.1.how, "founding");
        // Its standing laid where `atomos status` reads it, whole.
        let standing = state.path().join("standing");
        stood(&standing, &given.1).expect("laid");
        assert_eq!(
            std::fs::read_to_string(&standing).expect("read"),
            "how founding\nvoters 3\nanswered 3\n"
        );
        assert!(matches!(
            stood(&state.path().join("gone").join("standing"), &given.1),
            Err(Unlaid::Unwritten { .. })
        ));
        // With data and no other voter answering: it waits, and says so.
        let kept = self::state();
        std::fs::create_dir_all(kept.path().join(ETCD_MEMBER)).expect("made");
        let (_, waiting) = started_as(
            &settings("gw-berlin"),
            kept.path(),
            none(),
            |_| None,
            &mut journal,
        )
        .expect("started");
        assert!(waiting.waits());
        let (_, up) = started_as(
            &settings("gw-berlin"),
            kept.path(),
            none(),
            |_| Some(ms(9)),
            &mut journal,
        )
        .expect("started");
        assert!(!up.waits());
        let fresh = self::state();
        assert_eq!(
            started_as(
                &settings("gw-berlin"),
                fresh.path(),
                none(),
                |_| None,
                &mut journal,
            ),
            None
        );
        let said: Vec<&str> = journal
            .entries
            .iter()
            .map(|entry| entry.text.as_str())
            .collect();
        assert_eq!(said.len(), 4);
        assert_eq!(
            said[0],
            "atomos-node: the sites' agreement member starts founding the group, its heartbeat \
             100 ms and its election timeout 1000 ms"
        );
        assert_eq!(
            said[1],
            "atomos-node: the sites' agreement member starts from its data, and waits for its \
             group's majority: 1 of its 3 voters answer, its heartbeat 300 ms and its election \
             timeout 3000 ms"
        );
        assert_eq!(
            said[2],
            "atomos-node: the sites' agreement member starts from its data, its heartbeat 100 ms \
             and its election timeout 1000 ms"
        );
        assert!(said[3].contains("no member of the group took it"));
    }

    /// Verifies: REQ-CLUSTER-322. Technique: equivalence partitioning --
    /// each variable's value as etcd's flag takes it, and one of each kind
    /// it does not (a name with a newline, an address no socket's, a state
    /// of another word, a timing of another unit, a variable the start does
    /// not set); the file there before taken away whole. Oracle: etcd's
    /// flags (`server/etcdmain/help.go`) and systemd's `EnvironmentFile=`,
    /// a line `NAME=value` each.
    #[test]
    fn the_start_is_laid_for_etcd_s_unit_typed_whole_or_not_at_all() {
        let state = state();
        let path = state.path().join("start.env");
        cleared(&path).expect("nothing to take away");
        let variables = vec![
            (
                "ETCD_INITIAL_CLUSTER",
                "gw-berlin=https://10.0.1.1:2386,gw-hamburg=https://[fd00::1]:2386".to_owned(),
            ),
            ("ETCD_INITIAL_CLUSTER_STATE", "existing".to_owned()),
            ("ETCD_HEARTBEAT_INTERVAL", "150".to_owned()),
            ("ETCD_ELECTION_TIMEOUT", "1500".to_owned()),
        ];
        laid(&path, &variables).expect("laid");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "ETCD_INITIAL_CLUSTER=gw-berlin=https://10.0.1.1:2386,gw-hamburg=https://[fd00::1]:\
             2386\nETCD_INITIAL_CLUSTER_STATE=existing\nETCD_HEARTBEAT_INTERVAL=150\n\
             ETCD_ELECTION_TIMEOUT=1500\n"
        );
        for (name, value) in [
            (
                "ETCD_INITIAL_CLUSTER",
                "gw-berlin\nETCD_X=1=https://10.0.1.1:2386",
            ),
            ("ETCD_INITIAL_CLUSTER", "gw-berlin=https://gw-berlin:2386"),
            ("ETCD_INITIAL_CLUSTER", "gw-berlin"),
            ("ETCD_INITIAL_CLUSTER_STATE", "new\n"),
            ("ETCD_HEARTBEAT_INTERVAL", "150ms"),
            ("ETCD_ELECTION_TIMEOUT", ""),
            ("ETCD_FORCE_NEW_CLUSTER", "true"),
        ] {
            let refused = laid(&path, &[(name, value.to_owned())]).expect_err("untyped");
            assert!(
                matches!(refused, Unlaid::Untyped { .. }),
                "{name}={value:?}"
            );
            let said = atomos_error::said(&refused);
            assert!(said.starts_with(name), "{said}");
        }
        // The one before is left where a value is refused, and the start's
        // first act takes it away.
        assert!(path.exists());
        cleared(&path).expect("taken away");
        assert!(!path.exists());
        // Where it cannot be taken away or written: said.
        let directory = state.path().join("held");
        std::fs::create_dir_all(directory.join("inside")).expect("made");
        assert!(matches!(cleared(&directory), Err(Unlaid::Unwritten { .. })));
        assert!(matches!(
            laid(&state.path().join("gone").join("start.env"), &variables),
            Err(Unlaid::Unwritten { .. })
        ));
    }
}
