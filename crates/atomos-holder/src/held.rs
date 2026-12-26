// SPDX-License-Identifier: Apache-2.0

//! The node agent's decisions, around one [`Agent`] per guard Lease that
//! names this machine among its volume's: what it read handed in, each
//! action the agent returns carried out once and in order -- as an
//! [`Effect`] the program does -- and nothing besides (decision 0127 rule
//! 1). The program around it is input and output alone: it asks the API
//! ([`Ask`]), asks the fence, writes the records of the pods it guards, and
//! tells systemd it is alive, and hands back what came of each.
//!
//! **Moments** are the boot clock's, read by the program (rule 7): a
//! write's before its request leaves -- when this asks for it -- and a
//! read's after its answer arrived -- when the program hands it in.
//!
//! **The watchdog** is pinged only where every agent asked for a ping at
//! the tick: an agent fencing itself asks none, so that a fence that hangs
//! is the watchdog's (rule 4).
//!
//! **A fence's deadline** is the end of the belief its agent held by, the
//! last one a renewal bought: each kill is confirmed by then, or the
//! machine is reset -- whatever came before it, another fence among it.
//!
//! **A pod not there yet** -- the fence found no group of it, as the
//! kubelet had not made it -- stays recorded, and is fenced again at every
//! tick, until the API says it is gone, or bound to another machine; or
//! until this machine holds its Lease again and guards it. A fence of
//! those that is not confirmed pings the watchdog no more.
//!
//! **An agent is one Lease's**, known by the Lease's uid as well as its
//! name: a Lease deleted and made again under its name is another, whose
//! generations start anew, and is never compared with the one before.
//!
//! **What waits for the next parts of roadmap M5.114:** the seal (holder2)
//! -- here a workload is sealed once its pod is read and claims no volume,
//! and one whose pod claims a volume is never sealed, so never held: until
//! the seal sets its datasets read-only and snapshots them, no copy of it
//! may be received; the copies' reports, which no machine makes yet, so
//! that no agent takes a Lease over and a successor is never found; the
//! drain (holder3), whose actions no part of this program begins.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use atomos_journal::Priority;
use atomos_kubernetes::lease::Lease;
use atomos_kubernetes::node::Node;
use atomos_kubernetes::object::Object;
use atomos_kubernetes::pod::{Pod, Uid};
use atomos_replication::clock::Moment;
use atomos_replication::lease::{Action, Agent, Answer, Record, State, View};
use atomos_replication::timing::Timing;

use crate::fence::{Reply, Unanswered};
use crate::guard::{self, Guard};

/// A guard Lease, by its namespace, its name and its uid.
pub type Key = (String, String, String);

/// How long a workload tolerates its node's loss before Kubernetes evicts
/// it: the owner's 30 s (2026-12-20, F4), after which the node is declared
/// lost.
pub const TOLERATION: Duration = Duration::from_secs(30);

/// How long before its certificate ends the holder warns of it, every day:
/// a month. A boot issues it anew; until it is renewed while a member runs
/// (roadmap M5.241), a member that runs past its end can hold nothing, and
/// fences every guarded workload.
pub const CERTIFICATE_WARNED: Duration = Duration::from_hours(30 * 24);

/// How often that warning is said: once a day.
const WARNED_EVERY: Duration = Duration::from_hours(24);

/// What the program asks of the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// Every guard Lease of every namespace.
    Leases,
    /// A Lease written over the version it names.
    Write {
        /// The Lease.
        key: Key,
        /// When it was asked for, by the boot clock.
        sent: Moment,
        /// Its path.
        path: String,
        /// The Lease as written.
        body: Vec<u8>,
    },
    /// A guarded workload's pod.
    Pod {
        /// The Lease that guards it.
        key: Key,
        /// Its path.
        path: String,
    },
    /// A pod not there yet when it was fenced, by the path it was at.
    Lingering {
        /// Its uid.
        uid: Uid,
        /// Its path.
        path: String,
    },
    /// A pod released to this machine.
    Release {
        /// The Lease that guards it.
        key: Key,
        /// Its path.
        path: String,
        /// The pod as written.
        body: Vec<u8>,
    },
    /// A node, for its verdict.
    Node {
        /// Its name.
        name: String,
    },
}

/// What the program does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Ask the API, and hand back what came of it.
    Ask(Ask),
    /// Ask the fence to stop these pods, and hand back its reply.
    Fence {
        /// The Lease whose workload it is.
        key: Key,
        /// The pods.
        uids: Vec<Uid>,
        /// By when each kill is confirmed, or the machine reset.
        deadline: Moment,
    },
    /// Ask the fence to stop again the pods not there yet when they were
    /// fenced, and hand back its reply.
    Refence {
        /// The pods.
        uids: Vec<Uid>,
        /// By when each kill is confirmed, or the machine reset.
        deadline: Moment,
    },
    /// Ask the fence to thaw this pod.
    Thaw(Uid),
    /// Record the pod as guarded, by its path, for the unit's stop to
    /// fence and the next run to know.
    Guard {
        /// Its uid.
        uid: Uid,
        /// Its path.
        path: String,
    },
    /// Take its record away.
    Unguard(Uid),
    /// Tell systemd the program is alive.
    Ping,
    /// Say this in the journal.
    Say(Priority, String),
}

/// One guarded workload.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four facts of a workload's own, each true or false apart from the others: what waits for its pod's read, what was said, and whether it was listed"
)]
struct Workload {
    guard: Guard,
    agent: Agent,
    /// The pod as last read; none before it was, or where there is none.
    pod: Option<Pod>,
    /// Whether the seal waits for the pod's read.
    sealing: bool,
    /// Whether the promotion waits for the pod's read, to release it.
    promoting: bool,
    /// The pod this machine runs and guards, recorded.
    guarded: Option<Uid>,
    /// Whether it was said that its seal waits for holder2.
    said_unsealable: bool,
    /// Whether its Lease was in the last list: one gone is held by nobody
    /// else, and its agent is kept until it holds nothing.
    listed: bool,
    /// The end of the belief its agent last held by: a fence's deadline.
    believed: Option<Moment>,
}

/// Every guard Lease this machine may hold, each with its agent.
#[derive(Debug)]
pub struct Holder {
    machine: String,
    timing: Timing,
    workloads: BTreeMap<Key, Workload>,
    /// The nodes' verdicts, by name, as last read.
    nodes: BTreeMap<String, Node>,
    /// When the Leases were last asked for; none while an answer is awaited.
    listed: Option<Moment>,
    /// Whether a list is awaited.
    listing: bool,
    /// The pods not there yet when they were fenced, by uid, each with its
    /// path: fenced again at every tick until the API says each is gone.
    lingering: BTreeMap<Uid, String>,
    /// Whether the last fence of those was not confirmed: no ping until
    /// one is.
    unconfirmed: bool,
    /// When its certificate ends, where it is known.
    certified_until: Option<jiff::Timestamp>,
    /// When the certificate's end was last warned of.
    warned: Option<jiff::Timestamp>,
}

impl Holder {
    /// The holder of `machine`'s guard Leases, by `timing`.
    #[must_use]
    pub fn new(machine: &str, timing: Timing) -> Self {
        Self {
            machine: machine.to_owned(),
            timing,
            workloads: BTreeMap::new(),
            nodes: BTreeMap::new(),
            listed: None,
            listing: false,
            lingering: BTreeMap::new(),
            unconfirmed: false,
            certified_until: None,
            warned: None,
        }
    }

    /// Its certificate ends at `until`, where that is known: warned of
    /// every day from a month before ([`CERTIFICATE_WARNED`]).
    pub fn certified_until(&mut self, until: Option<jiff::Timestamp>) {
        self.certified_until = until;
    }

    /// The pod `uid`, recorded at `path` by a run before, is fenced again
    /// until the API says it is gone, or this machine guards it again.
    pub fn linger(&mut self, uid: Uid, path: String) {
        self.lingering.insert(uid, path);
    }

    /// The Leases it holds, each with its generation in the site.
    #[must_use]
    pub fn holds(&self) -> Vec<(Key, u32)> {
        self.workloads
            .iter()
            .filter_map(|(key, workload)| {
                workload
                    .agent
                    .holds()
                    .map(|generation| (key.clone(), generation.in_site))
            })
            .collect()
    }

    /// The moment the program is to wake next: the earliest any agent asks
    /// ([`crate::schedule::next`]), a quarter of the watchdog at the most.
    #[must_use]
    pub fn next(&self, now: Moment) -> Moment {
        self.workloads
            .values()
            .map(|workload| crate::schedule::next(&workload.agent, &self.timing, now))
            .min()
            .unwrap_or_else(|| now.later_by(crate::schedule::period(&self.timing)))
    }

    /// Time passed: it is `now` by the boot clock and `wall` by the wall
    /// clock, which a write's `renewTime` takes.
    #[must_use]
    pub fn tick(&mut self, now: Moment, wall: jiff::Timestamp) -> Vec<Effect> {
        let mut effects = Vec::new();
        let due = self
            .listed
            .is_none_or(|listed| now.since(listed) >= self.timing.renewal);
        if due && !self.listing {
            self.listing = true;
            self.listed = Some(now);
            effects.push(Effect::Ask(Ask::Leases));
        }
        effects.extend(self.certificate_warned(wall));
        let mut pinged = !self.unconfirmed;
        if !self.lingering.is_empty() {
            effects.push(Effect::Refence {
                uids: self.lingering.keys().cloned().collect(),
                deadline: now.later_by(self.timing.holder_margin),
            });
        }
        // Each agent ticked, then each one's actions carried out: what one
        // workload's actions do touches no other agent.
        let ticked: Vec<(Key, Vec<Action>)> = self
            .workloads
            .iter_mut()
            .map(|(key, workload)| (key.clone(), workload.agent.tick(now)))
            .collect();
        for (key, actions) in ticked {
            pinged &= actions.contains(&Action::Ping);
            effects.extend(self.carried_out(&key, actions, (now, wall)));
        }
        // A workload is kept while its Lease is listed, while it holds,
        // and while its pod is recorded as running: a fence that failed
        // keeps its agent fencing, which pings no more, so that the
        // watchdog stops this program and its unit's stop fences again.
        self.workloads.retain(|_, workload| {
            workload.listed || workload.agent.holds().is_some() || workload.guarded.is_some()
        });
        if pinged {
            effects.push(Effect::Ping);
        }
        effects
    }

    /// The warning of the certificate's end, where it is due at `wall`.
    fn certificate_warned(&mut self, wall: jiff::Timestamp) -> Option<Effect> {
        let until = self.certified_until?;
        let seconds = |span: Duration| i64::try_from(span.as_secs()).unwrap_or(i64::MAX);
        let left = until.as_second().saturating_sub(wall.as_second());
        let due = left <= seconds(CERTIFICATE_WARNED)
            && self.warned.is_none_or(|warned| {
                wall.as_second().saturating_sub(warned.as_second()) >= seconds(WARNED_EVERY)
            });
        if !due {
            return None;
        }
        self.warned = Some(wall);
        Some(Effect::Say(
            Priority::Warning,
            format!(
                "the holder's certificate ends at {until} -- in {} days: a boot of this member \
                 issues it anew, and it is not renewed while the member runs (roadmap M5.241); \
                 past its end the holder holds nothing, and every guarded workload on this member \
                 is stopped",
                left.max(0) / 86_400
            ),
        ))
    }

    /// The guard Leases were read, at `now`: `read`, every object the list
    /// held, or why none could be.
    #[must_use]
    pub fn leases(
        &mut self,
        read: Result<Vec<Object>, String>,
        (now, wall): (Moment, jiff::Timestamp),
    ) -> Vec<Effect> {
        self.listing = false;
        let objects = match read {
            Ok(objects) => objects,
            Err(why) => {
                return vec![Effect::Say(
                    Priority::Warning,
                    format!("the guard Leases could not be read: {why}"),
                )];
            }
        };
        let mut effects: Vec<Effect> = self
            .lingering
            .iter()
            .map(|(uid, path)| {
                Effect::Ask(Ask::Lingering {
                    uid: uid.clone(),
                    path: path.clone(),
                })
            })
            .collect();
        let mut seen = BTreeSet::new();
        // Each other machine that holds a Lease asked for once a list.
        let mut holders = BTreeSet::new();
        for object in objects {
            let guard = match Lease::of(object)
                .map_err(|error| atomos_error::said(&error))
                .and_then(|lease| Guard::of(lease).map_err(|error| atomos_error::said(&error)))
            {
                Ok(guard) => guard,
                Err(why) => {
                    effects.push(Effect::Say(
                        Priority::Warning,
                        format!("a guard Lease is none this machine takes: {why}"),
                    ));
                    continue;
                }
            };
            if !guard.admits(&self.machine) {
                continue;
            }
            let key = (
                guard.lease.namespace.clone(),
                guard.lease.object.name.clone(),
                guard.lease.object.uid.clone().unwrap_or_default(),
            );
            holders.extend(
                guard
                    .lease
                    .holder
                    .clone()
                    .filter(|holder| *holder != self.machine),
            );
            effects.extend(self.observed(&key, guard, (now, wall)));
            seen.insert(key);
        }
        for (key, workload) in &mut self.workloads {
            workload.listed = seen.contains(key);
        }
        effects.extend(
            holders
                .into_iter()
                .map(|name| Effect::Ask(Ask::Node { name })),
        );
        effects
    }

    /// `guard` as read at `now`, handed to its agent -- made where it has
    /// none -- with the verdict on its holder's node.
    fn observed(
        &mut self,
        key: &Key,
        guard: Guard,
        (now, wall): (Moment, jiff::Timestamp),
    ) -> Vec<Effect> {
        let mut effects = Vec::new();
        let holder_lost = guard
            .lease
            .holder
            .as_ref()
            .and_then(|holder| self.nodes.get(holder))
            .is_some_and(|node| node.lost(TOLERATION, wall));
        let view = View {
            record: guard.record(),
            holder_lost,
            copies: Vec::new(),
        };
        let workload = match self.workloads.entry(key.clone()) {
            std::collections::btree_map::Entry::Occupied(occupied) => {
                let workload = occupied.into_mut();
                workload.guard = guard;
                workload
            }
            std::collections::btree_map::Entry::Vacant(vacant) => {
                let agent = match Agent::new(&self.machine, 0, self.timing) {
                    Ok(agent) => agent,
                    Err(unsound) => {
                        effects.push(Effect::Say(
                            Priority::Error,
                            format!(
                                "no agent holds by this timing: {}",
                                atomos_error::said(&unsound)
                            ),
                        ));
                        return effects;
                    }
                };
                vacant.insert(Workload {
                    guard,
                    agent,
                    pod: None,
                    sealing: false,
                    promoting: false,
                    guarded: None,
                    said_unsealable: false,
                    listed: true,
                    believed: None,
                })
            }
        };
        workload.listed = true;
        let actions = workload.agent.observed(&view, now);
        effects.extend(self.carried_out(key, actions, (now, wall)));
        effects
    }

    /// The write asked for at `sent` was answered, heard at `now`: `read`,
    /// the Lease the API holds after it, or why it was not written --
    /// `Err(true)` where the API rejected it by its rules, surely not made
    /// ([`atomos_kubernetes::Error::rejected`]), `Err(false)` where whether
    /// it was made is not known: no answer, a fault of the server's, or an
    /// answer that could not be read.
    #[must_use]
    pub fn written(
        &mut self,
        key: &Key,
        sent: Moment,
        read: Result<Vec<Object>, bool>,
        (now, wall): (Moment, jiff::Timestamp),
    ) -> Vec<Effect> {
        let answer = match read {
            Ok(mut objects) if objects.len() == 1 => match Lease::of(objects.remove(0)) {
                Ok(lease) => Answer::Written(Record {
                    holder: lease.holder,
                    transitions: lease.transitions,
                    version: lease.object.version,
                }),
                Err(_) => Answer::Lost,
            },
            Err(true) => Answer::Conflict,
            Ok(_) | Err(false) => Answer::Lost,
        };
        let Some(workload) = self.workloads.get_mut(key) else {
            return Vec::new();
        };
        let actions = workload.agent.answered(sent, &answer, now);
        self.carried_out(key, actions, (now, wall))
    }

    /// The workload's pod was read: `read`, the pod, none where the API has
    /// none, or why it could not be read.
    #[must_use]
    pub fn pod(&mut self, key: &Key, read: Result<Option<Pod>, String>) -> Vec<Effect> {
        let Some(workload) = self.workloads.get_mut(key) else {
            return Vec::new();
        };
        let pod = match read {
            Ok(pod) => pod,
            Err(why) => {
                // Asked again at the next tick that needs it.
                return vec![Effect::Say(
                    Priority::Warning,
                    format!(
                        "the pod {} of {}/{} could not be read: {why}",
                        workload.guard.pod, key.0, key.1
                    ),
                )];
            }
        };
        workload.pod = pod;
        let mut effects = Vec::new();
        if workload.sealing {
            match workload.pod.as_ref().filter(|pod| pod.claims) {
                None => {
                    workload.sealing = false;
                    workload.agent.sealed();
                }
                Some(_) if !workload.said_unsealable => {
                    workload.said_unsealable = true;
                    effects.push(Effect::Say(
                        Priority::Warning,
                        format!(
                            "{}/{}'s pod {} claims a volume: its seal, which sets the volume's \
                             datasets read-only and snapshots them, is not built yet (roadmap \
                             M5.114, holder2), so this machine does not hold it",
                            key.0, key.1, workload.guard.pod
                        ),
                    ));
                }
                Some(_) => {}
            }
        }
        if workload.promoting
            && workload.agent.holds().is_some()
            && let Some(pod) = &workload.pod
        {
            workload.promoting = false;
            // Guarded by this workload, no longer fenced as not there yet.
            self.lingering.remove(&pod.uid);
            if workload.guarded.as_ref() != Some(&pod.uid) {
                workload.guarded = Some(pod.uid.clone());
                effects.push(Effect::Guard {
                    uid: pod.uid.clone(),
                    path: pod.path(),
                });
            }
            effects.push(Effect::Thaw(pod.uid.clone()));
            if let Some(body) = pod.released(guard::GATE, &self.machine) {
                effects.push(Effect::Ask(Ask::Release {
                    key: key.clone(),
                    path: pod.path(),
                    body,
                }));
            }
        }
        effects
    }

    /// The release of the workload's pod was answered: `Ok` where it was
    /// written, else why not -- read again and released at the next
    /// promotion's read.
    #[must_use]
    pub fn released(&mut self, key: &Key, read: Result<(), String>) -> Vec<Effect> {
        match read {
            Ok(()) => vec![Effect::Say(
                Priority::Info,
                format!("{}/{}'s pod is released to {}", key.0, key.1, self.machine),
            )],
            Err(why) => {
                if let Some(workload) = self.workloads.get_mut(key) {
                    workload.promoting = true;
                }
                vec![Effect::Say(
                    Priority::Warning,
                    format!("{}/{}'s pod was not released: {why}", key.0, key.1),
                )]
            }
        }
    }

    /// The node `name` was read: its verdict, or why it could not be.
    pub fn node(&mut self, name: &str, read: Result<Node, String>) {
        match read {
            Ok(node) => {
                self.nodes.insert(name.to_owned(), node);
            }
            Err(_) => {
                self.nodes.remove(name);
            }
        }
    }

    /// The fence answered `reply` for the pods `uids` of the workload of
    /// `key`, at `now`: stopped, their records taken away; not there yet,
    /// each kept recorded and fenced again at every tick.
    #[must_use]
    pub fn fenced(
        &mut self,
        key: &Key,
        uids: Vec<Uid>,
        reply: Result<Reply, Unanswered>,
        clocks: (Moment, jiff::Timestamp),
    ) -> Vec<Effect> {
        let Some(workload) = self.workloads.get_mut(key) else {
            return Vec::new();
        };
        match reply {
            Ok(Reply::Stopped) => {
                let mut effects: Vec<Effect> = workload
                    .guarded
                    .take()
                    .map(Effect::Unguard)
                    .into_iter()
                    .collect();
                let actions = workload.agent.stopped();
                effects.extend(self.carried_out(key, actions, clocks));
                effects
            }
            Ok(Reply::Absent) => {
                let guarded = workload.guarded.take();
                let path = atomos_kubernetes::pod::path(&key.0, &workload.guard.pod);
                let mut effects = Vec::new();
                for uid in uids {
                    if guarded.as_ref() != Some(&uid) {
                        effects.push(Effect::Guard {
                            uid: uid.clone(),
                            path: path.clone(),
                        });
                    }
                    effects.push(Effect::Say(
                        Priority::Warning,
                        format!(
                            "{}/{}'s pod {} is not there yet: it is fenced again until the API \
                             says it is gone",
                            key.0,
                            key.1,
                            uid.as_str()
                        ),
                    ));
                    self.lingering.insert(uid, path.clone());
                }
                let actions = workload.agent.stopped();
                effects.extend(self.carried_out(key, actions, clocks));
                effects
            }
            other => vec![Effect::Say(
                Priority::Critical,
                format!(
                    "{}/{}'s workload was not stopped, and the machine not reset: {}; the \
                     watchdog stops this program, and its unit's stop fences again",
                    key.0,
                    key.1,
                    other.map_or_else(
                        |why| atomos_error::said(&why),
                        |reply| format!("the fence answered {reply:?}")
                    )
                ),
            )],
        }
    }

    /// The fence answered `reply` for the pods not there yet when they were
    /// fenced: confirmed, or said, and the watchdog pinged no more until a
    /// fence of them is.
    #[must_use]
    pub fn refenced(&mut self, reply: Result<Reply, Unanswered>) -> Vec<Effect> {
        self.unconfirmed = !matches!(reply, Ok(Reply::Stopped | Reply::Absent));
        if !self.unconfirmed {
            return Vec::new();
        }
        vec![Effect::Say(
            Priority::Critical,
            format!(
                "the pods not there yet when they were fenced were not fenced again, and the \
                 machine not reset: {}; the watchdog stops this program, and its unit's stop \
                 fences again",
                reply.map_or_else(
                    |why| atomos_error::said(&why),
                    |reply| format!("the fence answered {reply:?}")
                )
            ),
        )]
    }

    /// The pod `uid`, not there yet when it was fenced, was read at the
    /// path it was at: `read`, the pod there, none, or why it could not be.
    /// Gone -- none there, another pod by its name, or one bound to another
    /// machine -- it is fenced no more, and its record taken away.
    #[must_use]
    pub fn lingered(&mut self, uid: &Uid, read: Result<Option<Pod>, String>) -> Vec<Effect> {
        let gone = match read {
            Ok(None) => true,
            Ok(Some(pod)) => pod.uid != *uid || pod.node.is_some_and(|node| node != self.machine),
            Err(why) => {
                return vec![Effect::Say(
                    Priority::Warning,
                    format!(
                        "the pod {} not there yet could not be read: {why}",
                        uid.as_str()
                    ),
                )];
            }
        };
        if !gone || self.lingering.remove(uid).is_none() {
            return Vec::new();
        }
        vec![
            Effect::Unguard(uid.clone()),
            Effect::Say(
                Priority::Info,
                format!(
                    "the pod {} is gone, or bound to another machine: it is fenced no more",
                    uid.as_str()
                ),
            ),
        ]
    }

    /// `actions`, the agent's of `key`, carried out in order -- and what
    /// the agent asks next where one of them is done at once.
    fn carried_out(
        &mut self,
        key: &Key,
        actions: Vec<Action>,
        (now, wall): (Moment, jiff::Timestamp),
    ) -> Vec<Effect> {
        let mut effects = Vec::new();
        let mut actions: VecDeque<Action> = actions.into();
        while let Some(action) = actions.pop_front() {
            let Some(workload) = self.workloads.get_mut(key) else {
                break;
            };
            let pod_path = atomos_kubernetes::pod::path(&key.0, &workload.guard.pod);
            match action {
                Action::Write { expected, record } => match record.holder.as_deref() {
                    Some(holder) => effects.push(Effect::Ask(Ask::Write {
                        key: key.clone(),
                        sent: now,
                        path: workload.guard.lease.path(),
                        body: workload.guard.lease.written(
                            &expected,
                            holder,
                            record.transitions,
                            (wall, self.timing.duration),
                        ),
                    })),
                    None => effects.push(Effect::Say(
                        Priority::Error,
                        format!(
                            "{}/{}: a write that names no holder is never made",
                            key.0, key.1
                        ),
                    )),
                },
                Action::Promote { generation } => {
                    workload.promoting = true;
                    effects.push(Effect::Say(
                        Priority::Notice,
                        format!(
                            "{}/{} is held by {} in generation {}.{}",
                            key.0, key.1, self.machine, generation.site, generation.in_site
                        ),
                    ));
                    effects.push(Effect::Ask(Ask::Pod {
                        key: key.clone(),
                        path: pod_path,
                    }));
                }
                Action::Fence { generation } => {
                    workload.promoting = false;
                    let mut uids: Vec<Uid> = workload.guarded.iter().cloned().collect();
                    if let Some(pod) = workload
                        .pod
                        .as_ref()
                        .filter(|pod| pod.node.as_deref() == Some(self.machine.as_str()))
                        .filter(|pod| !uids.contains(&pod.uid))
                    {
                        uids.push(pod.uid.clone());
                    }
                    effects.push(Effect::Say(
                        Priority::Warning,
                        format!(
                            "{}/{} is held no more by {} (generation {}.{}): its workload is \
                             stopped",
                            key.0, key.1, self.machine, generation.site, generation.in_site
                        ),
                    ));
                    if uids.is_empty() {
                        // Nothing of it runs here: stopped as it is.
                        actions.extend(workload.agent.stopped());
                    } else {
                        effects.push(Effect::Fence {
                            key: key.clone(),
                            uids,
                            deadline: workload
                                .believed
                                .unwrap_or(now.later_by(self.timing.holder_margin)),
                        });
                    }
                }
                Action::Seal => {
                    workload.sealing = true;
                    effects.push(Effect::Ask(Ask::Pod {
                        key: key.clone(),
                        path: pod_path,
                    }));
                }
                Action::Ping => {}
                Action::Stop
                | Action::Snapshot
                | Action::Pull { .. }
                | Action::Restart
                | Action::Demote { .. } => effects.push(Effect::Say(
                    Priority::Error,
                    format!(
                        "{}/{}: a drain's action ({action:?}), which no part of this program \
                         begins (roadmap M5.114, holder3), is not carried out",
                        key.0, key.1
                    ),
                )),
            }
        }
        self.believe(key);
        effects
    }

    /// The end of the belief the agent of `key` holds by now, where it
    /// holds, kept as its next fence's deadline.
    fn believe(&mut self, key: &Key) {
        if let Some(workload) = self.workloads.get_mut(key)
            && let State::Holding(held) = workload.agent.state()
        {
            workload.believed = Some(held.belief_end);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_journal::Priority;
    use atomos_kubernetes::object::{self, Object};
    use atomos_kubernetes::pod::{Pod, Uid};
    use atomos_replication::clock::Moment;
    use atomos_replication::generation::Generation;
    use atomos_replication::lease::{Action, Record};
    use atomos_replication::timing::Timing;
    use serde_json::{Value, json};

    use super::{Ask, Effect, Holder, Key};
    use crate::fence::Reply;

    const UID: &str = "7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3a";

    fn at(seconds: u64) -> Moment {
        Moment::since_boot(Duration::from_secs(seconds))
    }

    fn wall() -> jiff::Timestamp {
        jiff::Timestamp::new(1_798_200_000, 0).expect("a moment")
    }

    /// The uid of the Lease `lease` makes.
    const LEASE_UID: &str = "5e0d0000-0000-0000-0000-000000000001";

    fn key() -> Key {
        ("shop".to_owned(), "db".to_owned(), LEASE_UID.to_owned())
    }

    /// Where the pod of the Lease `lease` makes is.
    const POD_PATH: &str = "/api/v1/namespaces/shop/pods/db-0";

    fn lease(holder: Option<&str>, transitions: u32, version: &str, machines: &str) -> Object {
        let text = json!({
            "kind": "Lease", "apiVersion": "coordination.k8s.io/v1",
            "metadata": {"name": "db", "namespace": "shop", "resourceVersion": version,
                         "uid": LEASE_UID, "labels": {"atomos.dev/guard": ""},
                         "annotations": {"atomos.dev/machines": machines, "atomos.dev/pod": "db-0"}},
            "spec": {"holderIdentity": holder, "leaseTransitions": transitions},
        });
        object::read(text.to_string().as_bytes())
            .expect("read")
            .remove(0)
    }

    fn pod(volumes: &Value, node: Option<&str>, gated: bool) -> Pod {
        let scheduling = if gated {
            json!([{"name": "atomos.dev/holder"}])
        } else {
            json!([])
        };
        let text = json!({
            "kind": "Pod", "apiVersion": "v1",
            "metadata": {"name": "db-0", "namespace": "shop", "uid": UID, "resourceVersion": "3"},
            "spec": {"schedulingGates": scheduling, "volumes": volumes, "nodeName": node},
        });
        Pod::of(
            object::read(text.to_string().as_bytes())
                .expect("read")
                .remove(0),
        )
        .expect("a pod")
    }

    fn uid() -> Uid {
        Uid::read(UID).expect("a uid")
    }

    fn asks(effects: &[Effect]) -> Vec<&Ask> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Ask(ask) => Some(ask),
                _ => None,
            })
            .collect()
    }

    /// The write among `effects`: when it was asked for, and the Lease it
    /// writes, read back as the API would answer it with `version`.
    fn write_in(effects: &[Effect], version: &str) -> (Moment, Object) {
        let (sent, body) = effects
            .iter()
            .find_map(|effect| match effect {
                Effect::Ask(Ask::Write {
                    sent, body, path, ..
                }) => {
                    assert_eq!(
                        path,
                        "/apis/coordination.k8s.io/v1/namespaces/shop/leases/db"
                    );
                    Some((*sent, body.clone()))
                }
                _ => None,
            })
            .expect("a write");
        let mut written: Value = serde_json::from_slice(&body).expect("JSON");
        written["metadata"]["resourceVersion"] = json!(version);
        (
            sent,
            object::read(written.to_string().as_bytes())
                .expect("read")
                .remove(0),
        )
    }

    /// A holder of node1 whose Lease names it, sealed and confirmed: it
    /// holds from `at(10)`.
    fn holding() -> Holder {
        let mut holder = Holder::new("node1", Timing::STANDARD);
        let effects = holder.tick(at(1), wall());
        assert_eq!(asks(&effects), [&Ask::Leases]);
        assert!(effects.contains(&Effect::Ping));
        // The Lease, which names node1: the agent seals first, and asks
        // for the pod to.
        let effects = holder.leases(
            Ok(vec![lease(Some("node1"), 1, "5", "node1,node2")]),
            (at(2), wall()),
        );
        assert_eq!(
            asks(&effects),
            [&Ask::Pod {
                key: key(),
                path: "/api/v1/namespaces/shop/pods/db-0".to_owned()
            }]
        );
        // A pod that claims no volume: sealed.
        let effects = holder.pod(&key(), Ok(Some(pod(&json!([]), None, true))));
        assert!(effects.is_empty(), "{effects:?}");
        // Read again: it confirms.
        let effects = holder.leases(
            Ok(vec![lease(Some("node1"), 1, "5", "node1,node2")]),
            (at(10), wall()),
        );
        let (sent, written) = write_in(&effects, "6");
        assert_eq!(sent, at(10));
        // Confirmed: promoted, and the pod asked for to release it.
        let effects = holder.written(&key(), sent, Ok(vec![written]), (at(10), wall()));
        assert!(
            matches!(&effects[0], Effect::Say(Priority::Notice, text) if text == "shop/db is held by node1 in generation 0.1")
        );
        assert_eq!(
            asks(&effects),
            [&Ask::Pod {
                key: key(),
                path: "/api/v1/namespaces/shop/pods/db-0".to_owned()
            }]
        );
        assert_eq!(holder.holds(), [(key(), 1)]);
        holder
    }

    /// Verifies: REQ-REPLICATION-15. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_lease_that_names_this_machine_is_sealed_confirmed_promoted_and_its_pod_released() {
        let mut holder = holding();
        let effects = holder.pod(&key(), Ok(Some(pod(&json!([]), None, true))));
        // Recorded before it may run, thawed, then released to node1.
        assert_eq!(
            effects[0],
            Effect::Guard {
                uid: uid(),
                path: POD_PATH.to_owned()
            }
        );
        assert_eq!(effects[1], Effect::Thaw(uid()));
        let Effect::Ask(Ask::Release { path, body, .. }) = &effects[2] else {
            panic!("no release: {effects:?}");
        };
        assert_eq!(path, "/api/v1/namespaces/shop/pods/db-0");
        let released = Pod::of(object::read(body).expect("read").remove(0)).expect("a pod");
        let left = &released.gates;
        assert!(left.is_empty(), "{left:?}");
        assert_eq!(effects.len(), 3);
        // Its release answered.
        let effects = holder.released(&key(), Ok(()));
        assert!(matches!(&effects[..], [Effect::Say(Priority::Info, _)]));
        // A pod already released and recorded: thawed alone.
        let _ = holder.released(&key(), Err("read again".to_owned()));
        let effects = holder.pod(&key(), Ok(Some(pod(&json!([]), Some("node1"), false))));
        assert_eq!(effects, [Effect::Thaw(uid())]);
    }

    /// Verifies: REQ-REPLICATION-15. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_holder_renews_by_its_timing_and_fences_once_its_belief_may_end() {
        let mut holder = holding();
        let _ = holder.pod(&key(), Ok(Some(pod(&json!([]), Some("node1"), false))));
        // Before the renewal: a ping alone.
        let effects = holder.tick(at(12), wall());
        assert!(effects.contains(&Effect::Ping), "{effects:?}");
        assert!(
            !asks(&effects)
                .iter()
                .any(|ask| matches!(ask, Ask::Write { .. }))
        );
        // At it: the write, with the wall clock as its renewTime, and a
        // ping.
        let effects = holder.tick(at(15), wall());
        let (sent, written) = write_in(&effects, "7");
        assert_eq!(sent, at(15));
        assert_eq!(
            written.member("spec").expect("spec")["renewTime"],
            "2026-12-25T12:00:00.000000Z"
        );
        assert!(effects.contains(&Effect::Ping));
        // Its answer lost: no new belief, no renewal until read again --
        // and when the belief may end, a fence of the pod it guards, and
        // no ping.
        let effects = holder.written(&key(), sent, Err(false), (at(16), wall()));
        let left = &effects;
        assert!(left.is_empty(), "{left:?}");
        let effects = holder.tick(at(21), wall());
        assert!(effects.contains(&Effect::Ping), "{effects:?}");
        let belief_end = Timing::STANDARD.belief_end(at(10));
        let past = belief_end
            .uptime()
            .checked_sub(Timing::STANDARD.watchdog)
            .expect("after the boot")
            + Duration::from_millis(1);
        let effects = holder.tick(Moment::since_boot(past), wall());
        assert!(!effects.contains(&Effect::Ping), "{effects:?}");
        // Its kill confirmed by the end of the belief the last renewal
        // that succeeded bought, whenever the fence starts.
        assert!(effects.contains(&Effect::Fence {
            key: key(),
            uids: vec![uid()],
            deadline: belief_end,
        }));
        let left = &holder.holds();
        assert!(left.is_empty(), "{left:?}");
        // Stopped: the record taken away, and the seal asked for.
        let effects = holder.fenced(
            &key(),
            vec![uid()],
            Ok(Reply::Stopped),
            (Moment::since_boot(past), wall()),
        );
        assert_eq!(effects[0], Effect::Unguard(uid()));
        assert_eq!(
            asks(&effects),
            [&Ask::Pod {
                key: key(),
                path: "/api/v1/namespaces/shop/pods/db-0".to_owned()
            }]
        );
    }

    /// Verifies: REQ-REPLICATION-17. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_fence_not_confirmed_is_said_and_leaves_the_watchdog_unpinged() {
        let mut holder = holding();
        let _ = holder.pod(&key(), Ok(Some(pod(&json!([]), Some("node1"), false))));
        // Another holds the record now: fenced at once.
        let effects = holder.leases(
            Ok(vec![lease(Some("node2"), 2, "9", "node1,node2")]),
            (at(12), wall()),
        );
        assert!(effects.contains(&Effect::Fence {
            key: key(),
            uids: vec![uid()],
            deadline: Timing::STANDARD.belief_end(at(10)),
        }));
        assert!(effects.contains(&Effect::Ask(Ask::Node {
            name: "node2".to_owned()
        })));
        for reply in [
            Ok(Reply::Unconfirmed),
            Err(crate::fence::Unanswered::Late(Duration::from_secs(1))),
        ] {
            let effects = holder.fenced(&key(), vec![uid()], reply, (at(12), wall()));
            assert!(
                matches!(&effects[..], [Effect::Say(Priority::Critical, _)]),
                "{effects:?}"
            );
        }
        let effects = holder.tick(at(13), wall());
        assert!(!effects.contains(&Effect::Ping), "{effects:?}");
    }

    /// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification.
    #[test]
    fn a_workload_whose_pod_claims_a_volume_is_never_sealed_and_never_held() {
        let mut holder = Holder::new("node1", Timing::STANDARD);
        let _ = holder.leases(
            Ok(vec![lease(Some("node1"), 1, "5", "node1")]),
            (at(2), wall()),
        );
        let claimed = pod(
            &json!([{"name": "data", "persistentVolumeClaim": {"claimName": "data"}}]),
            None,
            true,
        );
        let effects = holder.pod(&key(), Ok(Some(claimed.clone())));
        assert!(
            matches!(&effects[..], [Effect::Say(Priority::Warning, text)] if text.contains("holder2"))
        );
        // Said once.
        let left = &holder.pod(&key(), Ok(Some(claimed)));
        assert!(left.is_empty(), "{left:?}");
        let effects = holder.leases(
            Ok(vec![lease(Some("node1"), 1, "5", "node1")]),
            (at(10), wall()),
        );
        assert!(
            asks(&effects)
                .iter()
                .all(|ask| !matches!(ask, Ask::Write { .. })),
            "{effects:?}"
        );
        let left = &holder.holds();
        assert!(left.is_empty(), "{left:?}");
    }

    /// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification.
    #[test]
    fn leases_not_this_machine_s_or_not_guards_are_left_and_said() {
        let mut holder = Holder::new("node1", Timing::STANDARD);
        let mut unannotated = lease(None, 0, "1", "node1");
        unannotated.annotations.clear();
        let node =
            object::read(br#"{"kind":"Node","metadata":{"name":"n","resourceVersion":"1"}}"#)
                .expect("read")
                .remove(0);
        let effects = holder.leases(
            Ok(vec![lease(None, 0, "1", "node2,node3"), unannotated, node]),
            (at(2), wall()),
        );
        assert_eq!(effects.len(), 2, "{effects:?}");
        assert!(
            effects
                .iter()
                .all(|effect| matches!(effect, Effect::Say(Priority::Warning, _)))
        );
        let effects = holder.leases(
            Err("the API server did not answer".to_owned()),
            (at(3), wall()),
        );
        assert!(
            matches!(&effects[..], [Effect::Say(Priority::Warning, text)] if text.ends_with("did not answer"))
        );
        // Nothing is held, and a tick waits a quarter of the watchdog.
        assert_eq!(
            holder.next(at(3)),
            at(3).later_by(Duration::from_millis(500))
        );
        // A read of a pod, a write's answer, a release or a fence of a Lease
        // it does not know change nothing.
        let other = ("x".to_owned(), "y".to_owned(), String::new());
        let left = &holder.pod(&other, Ok(None));
        assert!(left.is_empty(), "{left:?}");
        let left = &holder.written(&other, at(3), Err(true), (at(3), wall()));
        assert!(left.is_empty(), "{left:?}");
        let left = &holder.fenced(&other, Vec::new(), Ok(Reply::Stopped), (at(3), wall()));
        assert!(left.is_empty(), "{left:?}");
        assert!(matches!(
            &holder.released(&other, Err("gone".to_owned()))[..],
            [Effect::Say(Priority::Warning, _)]
        ));
    }

    /// Verifies: REQ-REPLICATION-15. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_holder_s_node_declared_lost_is_handed_to_the_agent_as_its_verdict() {
        let mut holder = Holder::new("node1", Timing::STANDARD);
        let node = |ready: &str| {
            let text = json!({"kind": "Node", "metadata": {"name": "node2", "resourceVersion": "1"},
                "status": {"conditions": [{"type": "Ready", "status": ready}]},
                "spec": {"taints": [{"key": "node.kubernetes.io/unreachable", "effect": "NoExecute",
                                     "timeAdded": "2026-12-25T11:00:00Z"}]}});
            atomos_kubernetes::node::Node::of(
                &object::read(text.to_string().as_bytes()).expect("read")[0],
            )
            .expect("a node")
        };
        holder.node("node2", Ok(node("Unknown")));
        let _ = holder.leases(
            Ok(vec![lease(Some("node2"), 1, "5", "node1,node2")]),
            (at(2), wall()),
        );
        let _ = holder.pod(&key(), Ok(None));
        // The pod gone: nothing ran here, sealed. A copy that has seen the
        // record unchanged no longer than now takes nothing over, whatever
        // the verdict -- and one with no copy of its own never does.
        let effects = holder.leases(
            Ok(vec![lease(Some("node2"), 1, "5", "node1,node2")]),
            (at(40), wall()),
        );
        assert_eq!(
            asks(&effects),
            [&Ask::Node {
                name: "node2".to_owned()
            }]
        );
        holder.node("node2", Err("gone".to_owned()));
        let left = &holder.holds();
        assert!(left.is_empty(), "{left:?}");
    }

    /// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification.
    #[test]
    fn a_write_answered_with_a_refusal_or_another_object_buys_nothing() {
        for read in [Err(true), Ok(Vec::new())] {
            let mut holder = Holder::new("node1", Timing::STANDARD);
            let _ = holder.leases(
                Ok(vec![lease(Some("node1"), 1, "5", "node1")]),
                (at(2), wall()),
            );
            let _ = holder.pod(&key(), Ok(None));
            let effects = holder.leases(
                Ok(vec![lease(Some("node1"), 1, "5", "node1")]),
                (at(10), wall()),
            );
            let (sent, _) = write_in(&effects, "6");
            let left = &holder.written(&key(), sent, read, (at(10), wall()));
            assert!(left.is_empty(), "{left:?}");
            let left = &holder.holds();
            assert!(left.is_empty(), "{left:?}");
        }
        // An answer that is no Lease is one lost.
        let mut holder = Holder::new("node1", Timing::STANDARD);
        let _ = holder.leases(
            Ok(vec![lease(Some("node1"), 1, "5", "node1")]),
            (at(2), wall()),
        );
        let _ = holder.pod(&key(), Ok(None));
        let effects = holder.leases(
            Ok(vec![lease(Some("node1"), 1, "5", "node1")]),
            (at(10), wall()),
        );
        let (sent, _) = write_in(&effects, "6");
        let node =
            object::read(br#"{"kind":"Node","metadata":{"name":"n","resourceVersion":"1"}}"#)
                .expect("read");
        let left = &holder.written(&key(), sent, Ok(node), (at(10), wall()));
        assert!(left.is_empty(), "{left:?}");
        let left = &holder.holds();
        assert!(left.is_empty(), "{left:?}");
    }

    /// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification.
    #[test]
    fn a_pod_unread_or_unreleased_is_said_and_asked_for_again() {
        let mut holder = holding();
        let effects = holder.pod(&key(), Err("refused".to_owned()));
        assert!(
            matches!(&effects[..], [Effect::Say(Priority::Warning, text)] if text.starts_with("the pod db-0 of shop/db"))
        );
        let effects = holder.released(&key(), Err("conflict".to_owned()));
        assert!(matches!(&effects[..], [Effect::Say(Priority::Warning, _)]));
        // Still to release: the next read of the pod releases it.
        let effects = holder.pod(&key(), Ok(Some(pod(&json!([]), None, true))));
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::Ask(Ask::Release { .. })))
        );
    }

    /// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification.
    #[test]
    fn actions_this_part_does_not_carry_out_are_said_never_done() {
        let mut holder = holding();
        let generation = Generation {
            site: 0,
            in_site: 1,
        };
        let effects = holder.carried_out(
            &key(),
            vec![
                Action::Write {
                    expected: "1".to_owned(),
                    record: Record {
                        holder: None,
                        transitions: 1,
                        version: "1".to_owned(),
                    },
                },
                Action::Stop,
                Action::Snapshot,
                Action::Restart,
                Action::Demote { generation },
                Action::Ping,
            ],
            (at(11), wall()),
        );
        assert_eq!(effects.len(), 5, "{effects:?}");
        assert!(
            effects
                .iter()
                .all(|effect| matches!(effect, Effect::Say(Priority::Error, _)))
        );
        // Actions of a workload no longer there: nothing done.
        let gone = ("shop".to_owned(), "gone".to_owned(), String::new());
        assert_eq!(
            holder.carried_out(&gone, vec![Action::Seal], (at(11), wall())),
            []
        );
        // A fence of a workload nothing of which runs here is stopped at
        // once, and sealed.
        let mut holder = holding();
        let effects = holder.tick(at(30), wall());
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::Ask(Ask::Pod { .. }))),
            "{effects:?}"
        );
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, Effect::Fence { .. }))
        );
    }

    /// Verifies: REQ-REPLICATION-15. Technique: scenario. Oracle: specification.
    #[test]
    fn a_timing_no_agent_holds_by_is_said_and_takes_no_lease() {
        let unsound = Timing {
            renewal: Timing::STANDARD.duration,
            ..Timing::STANDARD
        };
        let mut holder = Holder::new("node1", unsound);
        let effects = holder.leases(
            Ok(vec![lease(Some("node1"), 1, "5", "node1,node2")]),
            (at(2), wall()),
        );
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::Say(Priority::Error, text)
                if text.starts_with("no agent holds by this timing: "))),
            "{effects:?}"
        );
        assert_eq!(holder.holds(), []);
    }

    /// Verifies: REQ-REPLICATION-15. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_pod_that_runs_here_unrecorded_is_fenced_with_the_ones_recorded() {
        let mut holder = holding();
        // The pod read as running on node1, its release not yet recorded.
        if let Some(workload) = holder.workloads.get_mut(&key()) {
            workload.pod = Some(pod(&json!([]), Some("node1"), false));
            workload.guarded = None;
        }
        let effects = holder.tick(at(30), wall());
        assert!(
            effects.contains(&Effect::Fence {
                key: key(),
                uids: vec![uid()],
                deadline: Timing::STANDARD.belief_end(at(10)),
            }),
            "{effects:?}"
        );
        // A pod that runs here under a workload that never held: confirmed
        // within the holder's margin.
        let mut holder = Holder::new("node1", Timing::STANDARD);
        let _ = holder.leases(
            Ok(vec![lease(Some("node1"), 1, "5", "node1,node2")]),
            (at(2), wall()),
        );
        let effects = holder.carried_out(
            &key(),
            vec![Action::Fence {
                generation: Generation {
                    site: 0,
                    in_site: 1,
                },
            }],
            (at(3), wall()),
        );
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, Effect::Fence { .. })),
            "{effects:?}"
        );
        if let Some(workload) = holder.workloads.get_mut(&key()) {
            workload.pod = Some(pod(&json!([]), Some("node1"), false));
        }
        let effects = holder.carried_out(
            &key(),
            vec![Action::Fence {
                generation: Generation {
                    site: 0,
                    in_site: 1,
                },
            }],
            (at(3), wall()),
        );
        assert!(
            effects.contains(&Effect::Fence {
                key: key(),
                uids: vec![uid()],
                deadline: at(4),
            }),
            "{effects:?}"
        );
    }

    /// Verifies: REQ-REPLICATION-15. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_lease_gone_from_the_list_is_kept_while_held_and_let_go_after() {
        let mut holder = holding();
        let _ = holder.leases(Ok(Vec::new()), (at(11), wall()));
        assert_eq!(holder.holds().len(), 1);
        let _ = holder.tick(at(12), wall());
        assert_eq!(holder.holds().len(), 1);
        // Its belief ends: fenced, nothing of it running here; let go.
        let _ = holder.tick(at(30), wall());
        let left = &holder.holds();
        assert!(left.is_empty(), "{left:?}");
        let effects = holder.tick(at(31), wall());
        assert!(effects.contains(&Effect::Ping));
        assert_eq!(
            holder.next(at(31)),
            at(31).later_by(Duration::from_millis(500))
        );
    }

    /// Verifies: REQ-REPLICATION-17. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_pod_not_there_yet_is_fenced_again_at_every_tick_until_the_api_says_it_is_gone() {
        let mut holder = holding();
        let _ = holder.pod(&key(), Ok(Some(pod(&json!([]), None, true))));
        // Another holds the record: fenced, and the fence found no group.
        let effects = holder.leases(
            Ok(vec![lease(Some("node2"), 2, "9", "node1,node2")]),
            (at(12), wall()),
        );
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::Fence { .. })),
            "{effects:?}"
        );
        // Beside it, a pod of the workload's that ran here unrecorded.
        let other = Uid::read("00000000-0000-0000-0000-000000000003").expect("a uid");
        let effects = holder.fenced(
            &key(),
            vec![uid(), other.clone()],
            Ok(Reply::Absent),
            (at(12), wall()),
        );
        // Kept recorded -- never unguarded, the unrecorded one recorded --
        // and said; the agent stopped, asking for the seal.
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, Effect::Unguard(_))),
            "{effects:?}"
        );
        assert!(effects.contains(&Effect::Guard {
            uid: other.clone(),
            path: POD_PATH.to_owned()
        }));
        assert!(!effects.iter().any(|effect| matches!(effect,
            Effect::Guard { uid: guarded, .. } if *guarded == uid())));
        assert!(effects.iter().any(|effect| matches!(effect,
            Effect::Say(Priority::Warning, text) if text.contains("is not there yet"))));
        // At every tick, fenced again within the holder's margin.
        for second in [13, 14] {
            let effects = holder.tick(at(second), wall());
            assert!(
                effects.contains(&Effect::Refence {
                    uids: vec![other.clone(), uid()],
                    deadline: at(second + 1),
                }),
                "{effects:?}"
            );
        }
        // At each list, its pod read where it was.
        let effects = holder.leases(
            Ok(vec![lease(Some("node2"), 2, "9", "node1,node2")]),
            (at(15), wall()),
        );
        assert!(effects.contains(&Effect::Ask(Ask::Lingering {
            uid: uid(),
            path: POD_PATH.to_owned(),
        })));
        // Still there, not bound, or bound here, or unread: still fenced.
        for read in [
            Ok(Some(pod(&json!([]), None, true))),
            Ok(Some(pod(&json!([]), Some("node1"), false))),
            Err("the API server did not answer".to_owned()),
        ] {
            let unread = read.is_err();
            let effects = holder.lingered(&uid(), read);
            assert_eq!(effects.len(), usize::from(unread), "{effects:?}");
        }
        // A fence of it not confirmed: said, and no ping until one is.
        let effects = holder.refenced(Ok(Reply::Unconfirmed));
        assert!(matches!(&effects[..], [Effect::Say(Priority::Critical, _)]));
        assert!(!holder.tick(at(16), wall()).contains(&Effect::Ping));
        assert_eq!(
            holder
                .refenced(Err(crate::fence::Unanswered::Late(Duration::from_secs(1))))
                .len(),
            1
        );
        assert_eq!(holder.refenced(Ok(Reply::Absent)), []);
        assert!(holder.tick(at(17), wall()).contains(&Effect::Ping));
        // Bound to another machine: fenced no more, its record taken away.
        let effects = holder.lingered(&uid(), Ok(Some(pod(&json!([]), Some("node2"), false))));
        assert_eq!(effects[0], Effect::Unguard(uid()));
        assert_eq!(holder.lingered(&other, Ok(None))[0], Effect::Unguard(other));
        assert!(
            !holder
                .tick(at(18), wall())
                .iter()
                .any(|effect| matches!(effect, Effect::Refence { .. }))
        );
        // Read again: nothing more.
        assert_eq!(holder.lingered(&uid(), Ok(None)), []);
    }

    /// Verifies: REQ-REPLICATION-17. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_pod_recorded_by_a_run_before_is_fenced_until_gone_or_guarded_again() {
        // Recorded before, and gone from the API: fenced no more.
        let mut holder = Holder::new("node1", Timing::STANDARD);
        holder.linger(uid(), POD_PATH.to_owned());
        let effects = holder.tick(at(1), wall());
        assert!(effects.contains(&Effect::Refence {
            uids: vec![uid()],
            deadline: at(2),
        }));
        assert_eq!(holder.lingered(&uid(), Ok(None))[0], Effect::Unguard(uid()));
        // Another pod by its name now: gone too.
        holder.linger(uid(), POD_PATH.to_owned());
        let mut other = pod(&json!([]), None, true);
        other.uid = Uid::read("00000000-0000-0000-0000-000000000009").expect("a uid");
        assert_eq!(
            holder.lingered(&uid(), Ok(Some(other)))[0],
            Effect::Unguard(uid())
        );
        // Recorded before, and held here again: guarded by its workload,
        // fenced no more, thawed and released.
        let mut holder = holding();
        holder.linger(uid(), POD_PATH.to_owned());
        let effects = holder.pod(&key(), Ok(Some(pod(&json!([]), None, true))));
        assert_eq!(
            effects[0],
            Effect::Guard {
                uid: uid(),
                path: POD_PATH.to_owned()
            }
        );
        assert!(
            !holder
                .tick(at(11), wall())
                .iter()
                .any(|effect| matches!(effect, Effect::Refence { .. }))
        );
    }

    /// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification.
    #[test]
    fn each_other_holder_s_node_is_asked_for_once_a_list_and_after_the_leases() {
        let mut holder = Holder::new("node1", Timing::STANDARD);
        let named = |name: &str, holder: &str| {
            let mut lease = lease(Some(holder), 1, "5", "node1,node2,node3");
            lease.name = name.to_owned();
            lease.uid = Some(format!("uid-of-{name}"));
            lease
        };
        let effects = holder.leases(
            Ok(vec![
                named("a", "node2"),
                named("b", "node2"),
                named("c", "node3"),
                named("d", "node1"),
            ]),
            (at(2), wall()),
        );
        let nodes: Vec<&Ask> = asks(&effects)
            .into_iter()
            .filter(|ask| matches!(ask, Ask::Node { .. }))
            .collect();
        assert_eq!(
            nodes,
            [
                &Ask::Node {
                    name: "node2".to_owned()
                },
                &Ask::Node {
                    name: "node3".to_owned()
                }
            ]
        );
        assert!(matches!(
            effects.last(),
            Some(Effect::Ask(Ask::Node { .. }))
        ));
    }

    /// Verifies: REQ-REPLICATION-19. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_lease_made_again_under_its_name_is_another_with_an_agent_of_its_own() {
        let mut holder = holding();
        let mut again = lease(None, 0, "40", "node1,node2");
        again.uid = Some("5e0d0000-0000-0000-0000-000000000002".to_owned());
        let _ = holder.leases(Ok(vec![again]), (at(11), wall()));
        // The one before, still held, is kept beside the new one's agent.
        assert_eq!(holder.holds(), [(key(), 1)]);
        assert_eq!(holder.workloads.len(), 2);
    }

    /// Verifies: REQ-REPLICATION-15. Technique: boundary. Oracle: specification.
    #[test]
    fn a_certificate_that_ends_within_a_month_is_warned_of_once_a_day() {
        let mut holder = Holder::new("node1", Timing::STANDARD);
        let day = 86_400;
        let at_second = |second: i64| jiff::Timestamp::from_second(second).expect("a moment");
        let warned = |effects: &[Effect]| {
            effects
                .iter()
                .filter(|effect| {
                    matches!(effect, Effect::Say(Priority::Warning, text)
                    if text.contains("the holder's certificate ends"))
                })
                .count()
        };
        // Unknown: never warned of.
        assert_eq!(warned(&holder.tick(at(1), at_second(0))), 0);
        holder.certified_until(Some(at_second(40 * day)));
        // More than a month left: nothing; a month: warned, once a day.
        assert_eq!(warned(&holder.tick(at(2), at_second(9 * day))), 0);
        let effects = holder.tick(at(3), at_second(10 * day));
        assert_eq!(warned(&effects), 1);
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::Say(_, text)
            if text.contains("in 30 days") && text.contains("M5.241")))
        );
        assert_eq!(warned(&holder.tick(at(4), at_second(11 * day - 1))), 0);
        assert_eq!(warned(&holder.tick(at(5), at_second(11 * day))), 1);
        // Past its end: still said, as no days left.
        let effects = holder.tick(at(6), at_second(45 * day));
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::Say(_, text)
            if text.contains("in 0 days")))
        );
    }
}
