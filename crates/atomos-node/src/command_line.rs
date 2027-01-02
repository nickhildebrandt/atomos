// SPDX-License-Identifier: Apache-2.0

//! The agent's command line, `atomos-node COMMAND`, read by its tree in
//! `atomos-arguments`' model before anything starts (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other word is
//! refused in GNU's words with the usage status:
//!
//! - `ship-journal`, `ship-security`, `ship-metrics`: the journal, the
//!   security events and the metrics shipped, each as its unit runs it
//!   ([`crate::program`], [`crate::sampling`]);
//! - `serve-status`: the machine's status served on the socket systemd
//!   hands it ([`crate::status`]);
//! - `observe-isolation`: the networks kept apart watched for a device
//!   that reaches the machine directly ([`crate::isolation::program`]);
//! - `observe-overlap`: the ways out whose address a lease hands them
//!   watched for a network that overlaps what a tunnel of the project
//!   carries ([`crate::overlap::program`]);
//! - `cluster-authorities`, `cluster-join founder|member [ADDRESS]...`,
//!   `cluster-founded`, `cluster-pods RANGE SECONDS`: what a member of a
//!   site's cluster does around k3s's start ([`crate::cluster`],
//!   [`crate::pods`]);
//! - `cluster-tasks GROUP LOGS`: the pods of a member watched for one
//!   that reaches its bound of tasks ([`crate::pod_tasks`]);
//! - `sites-member anchor|start|promote`, `sites-member found MACHINE
//!   VOTER...`, `sites-member replace MEMBER LEARNER planned|unplanned`:
//!   what a seat of the sites' agreement group does around etcd's start
//!   and to take a seat ([`crate::sites`]).
//!
//! [`role`] reads an invocation of the tree as the [`Role`] the program
//! runs.

use std::ffi::OsStr;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, FromArgument, Invocation, Kind, Operand,
    Program, SUCCESS, USAGE, Unreadable,
};

use crate::cluster::Told;
use crate::pods::Network;
use crate::selection::Selection;
use crate::sites::loss::Loss;

/// The agent's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// Every status the program ends with.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "The agent every machine runs: it ships the machine's journal, its security \
                  events and the metrics of atomos's own programs, and on a member of a site's \
                  cluster lays the cluster's authorities down, says how k3s joins, tells its \
                  pool's record that etcd is up, says the addresses its pods send from, says \
                  each pod that reaches its bound of tasks, and on a seat of the sites' \
                  agreement group holds its member's state to the TPM and starts, founds and \
                  changes the group. Its units start each command; what it says goes to the \
                  journal.",
    commands: &[
        &SHIP_JOURNAL,
        &SHIP_SECURITY,
        &SHIP_METRICS,
        &SERVE_STATUS,
        &OBSERVE_ISOLATION,
        &OBSERVE_OVERLAP,
        &CLUSTER_AUTHORITIES,
        &CLUSTER_JOIN,
        &CLUSTER_FOUNDED,
        &CLUSTER_PODS,
        &CLUSTER_TASKS,
        &SITES_MEMBER,
    ],
    exits: &EXITS,
    ..Command::named("atomos-node", "Ship the machine's journal and metrics")
};

/// `ship-journal`.
pub static SHIP_JOURNAL: Command = Command {
    description: "Reads the machine's journal from journald's own files and ships it to the \
                  receiver the build names, keeping its cursor beside it.",
    exits: &EXITS,
    ..Command::named("ship-journal", "Ship the machine's journal")
};

/// `ship-security`.
pub static SHIP_SECURITY: Command = Command {
    description: "Reads the security events of the machine's journal from journald's own files \
                  and ships them, classed by OCSF, to the security receiver the build names, \
                  keeping a cursor of its own beside the journal's.",
    exits: &EXITS,
    ..Command::named("ship-security", "Ship the machine's security events")
};

/// `ship-metrics`.
pub static SHIP_METRICS: Command = Command {
    description: "Reads every provider's metric families by io.systemd.Metrics every minute and \
                  ships them, or keeps them until the receiver takes them.",
    exits: &EXITS,
    ..Command::named("ship-metrics", "Ship the metrics of atomos's own programs")
};

/// `serve-status`.
pub static SERVE_STATUS: Command = Command {
    description: "Serves the machine's status, judged on the machine, on the socket systemd \
                  hands it as its standard input (atomos-node-status.socket), for as long as \
                  the socket's unit runs it.",
    exits: &EXITS,
    ..Command::named("serve-status", "Serve the machine's status")
};

/// `observe-isolation`.
pub static OBSERVE_ISOLATION: Command = Command {
    description: "Watches the networks the build names, whose provider keeps their clients \
                  apart, for a device that reaches the machine directly, for as long as the \
                  machine runs, and says each finding raised and cleared.",
    exits: &EXITS,
    ..Command::named(
        "observe-isolation",
        "Watch the networks kept apart for a direct reach",
    )
};

/// `observe-overlap`.
pub static OBSERVE_OVERLAP: Command = Command {
    description: "Watches the ways out the build names, whose address a lease hands them, for a \
                  network that overlaps what a tunnel of the project carries, for as long as \
                  the machine runs, and says each overlap raised and cleared.",
    exits: &EXITS,
    ..Command::named(
        "observe-overlap",
        "Watch the ways out for a network a tunnel carries",
    )
};

/// `cluster-authorities`.
pub static CLUSTER_AUTHORITIES: Command = Command {
    description: "Lays the cluster's authorities down where k3s finds them, from the credential \
                  the keyring gave the unit.",
    exits: &EXITS,
    ..Command::named("cluster-authorities", "Lay the cluster's authorities down")
};

/// Whether a member founds the cluster where nobody answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It founds the cluster where no other member's API server answers.
    Founder,
    /// It joins a member that answers, and waits for one.
    Member,
}

/// The standings by their words.
impl Choice for Standing {
    const NAMES: &'static [&'static [&'static str]] = &[&["founder"], &["member"]];
    const VALUES: &'static [Self] = &[Self::Founder, Self::Member];
}

/// An IPv4 address, as `cluster-join` takes another member's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address(pub Ipv4Addr);

impl FromArgument for Address {
    const KIND: Kind = Kind::Host;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        String::from_argument(word)?
            .parse()
            .map(Self)
            .map_err(|_| Unreadable::because("not an IPv4 address"))
    }
}

/// `cluster-join STANDING [ADDRESS]...`.
pub static CLUSTER_JOIN: Command = Command {
    description: "Says how k3s joins the cluster, as a drop-in of its configuration: from \
                  etcd's data it holds, by joining another member whose API server answers, \
                  or, a founder, by founding it where none does.",
    operands: &[
        Operand::new(
            Argument::choice::<Standing>("STANDING"),
            Arity::One,
            "founder: founds the cluster where nobody answers; member: joins one that does",
        ),
        Operand::new(
            Argument::new("ADDRESS", Kind::Host).read_as::<Address>(),
            Arity::Any,
            "another member's IPv4 address, in the project's order",
        ),
    ],
    exits: &EXITS,
    ..Command::named("cluster-join", "Say how k3s joins the cluster")
};

/// `cluster-founded`.
pub static CLUSTER_FOUNDED: Command = Command {
    description: "Tells the record of this member's pool, by the pools' act on its founding \
                  socket, that k3s's etcd is up, once k3s's start has ended: the cluster's \
                  founding kept once, so that etcd's data lost are never founded anew.",
    exits: &EXITS,
    ..Command::named("cluster-founded", "Tell the pool's record that etcd is up")
};

impl FromArgument for Network {
    const KIND: Kind = Kind::Text;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        Self::read(&String::from_argument(word)?)
            .ok_or_else(|| Unreadable::because("not an IPv4 network, ADDRESS/LENGTH"))
    }
}

/// `cluster-pods RANGE SECONDS`.
pub static CLUSTER_PODS: Command = Command {
    description: "Writes the addresses this member's pods send from, of the pods' range, where \
                  the ruleset includes them, once flannel says them, waiting the seconds at \
                  most.",
    operands: &[
        Operand::new(
            Argument::new("RANGE", Kind::Text).read_as::<Network>(),
            Arity::One,
            "the cluster's pods' range, ADDRESS/LENGTH",
        ),
        Operand::new(
            Argument::new("SECONDS", Kind::Duration),
            Arity::One,
            "how long flannel is waited for to say the member's subnet: seconds, or a \
             number and its unit (2min)",
        ),
    ],
    exits: &EXITS,
    ..Command::named(
        "cluster-pods",
        "Write the addresses this member's pods send from",
    )
};

/// `cluster-tasks GROUP LOGS`.
pub static CLUSTER_TASKS: Command = Command {
    description: "Watches the pods' group of this member's kubelet for a pod refused a task at \
                  its bound, and says each such pod, by its name where the kubelet's \
                  directory of logs names it, for as long as the machine runs.",
    operands: &[
        Operand::new(
            Argument::new("GROUP", Kind::Directory),
            Arity::One,
            "the pods' control group, as a path under /sys/fs/cgroup",
        ),
        Operand::new(
            Argument::new("LOGS", Kind::Directory),
            Arity::One,
            "the kubelet's directory of the pods' logs",
        ),
    ],
    exits: &EXITS,
    ..Command::named(
        "cluster-tasks",
        "Say each pod that reaches its bound of tasks",
    )
};

/// `sites-member`.
pub static SITES_MEMBER: Command = Command {
    description: "What a seat of the sites' agreement group does: holds its member's state to \
                  its TPM counter, decides how its etcd starts, founds the group, and takes a \
                  seat by changes of the voter set.",
    commands: &[
        &SITES_ANCHOR,
        &SITES_START,
        &SITES_FOUND,
        &SITES_PROMOTE,
        &SITES_REPLACE,
    ],
    exits: &EXITS,
    ..Command::named(
        "sites-member",
        "Hold, start and change a seat of the sites' group",
    )
};

/// `sites-member anchor`.
pub static SITES_ANCHOR: Command = Command {
    description: "Holds the member's etcd state to its counter in the TPM: begins the counter \
                  on a first start, raises it past the state kept, and refuses a state behind \
                  it.",
    exits: &EXITS,
    ..Command::named("anchor", "Hold the member's state to its TPM counter")
};

/// `sites-member start`.
pub static SITES_START: Command = Command {
    description: "Decides how the member's etcd starts -- on the data it keeps, founding the \
                  group, or joining it -- and lays that where etcd's unit reads it.",
    exits: &EXITS,
    ..Command::named("start", "Decide and lay how the member's etcd starts")
};

/// `sites-member found MACHINE VOTER...`.
pub static SITES_FOUND: Command = Command {
    description: "Founds the group anew on the machine named, with the voters named, where no \
                  other seat answers.",
    operands: &[
        Operand::new(
            Argument::new("MACHINE", Kind::Text),
            Arity::One,
            "the machine the group is founded on",
        ),
        Operand::new(
            Argument::new("VOTER", Kind::Text),
            Arity::Some,
            "a machine that votes in the founded group",
        ),
    ],
    exits: &EXITS,
    ..Command::named("found", "Found the sites' group anew")
};

/// `sites-member promote`.
pub static SITES_PROMOTE: Command = Command {
    description: "Promotes this seat's learner to its site's voter once it has caught up.",
    exits: &EXITS,
    ..Command::named("promote", "Promote this seat's learner to a voter")
};

/// How a member was lost, by its words.
impl Choice for Loss {
    const NAMES: &'static [&'static [&'static str]] = &[&["planned"], &["unplanned"]];
    const VALUES: &'static [Self] = &[Self::Planned, Self::Unplanned];
}

/// `sites-member replace MEMBER LEARNER LOSS`.
pub static SITES_REPLACE: Command = Command {
    description: "Gives a lost member's seat to its site's learner, by changes of the voter set \
                  made one at a time.",
    operands: &[
        Operand::new(
            Argument::new("MEMBER", Kind::Text),
            Arity::One,
            "the member whose seat is taken",
        ),
        Operand::new(
            Argument::new("LEARNER", Kind::Text),
            Arity::One,
            "the learner that takes it",
        ),
        Operand::new(
            Argument::choice::<Loss>("LOSS"),
            Arity::One,
            "planned: the member still answers; unplanned: it was lost without warning",
        ),
    ],
    exits: &EXITS,
    ..Command::named("replace", "Give a lost member's seat to its learner")
};

/// What the program runs, as its command line says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// `ship-journal`, `ship-security`: what is shipped.
    Ship(Selection),
    /// `ship-metrics`.
    ShipMetrics,
    /// `serve-status`.
    ServeStatus,
    /// `observe-isolation`.
    ObserveIsolation,
    /// `observe-overlap`.
    ObserveOverlap,
    /// `cluster-authorities`.
    ClusterAuthorities,
    /// `cluster-join`: what it is told.
    ClusterJoin(Told),
    /// `cluster-founded`.
    ClusterFounded,
    /// `cluster-pods`: the pods' range, and how long flannel is waited for.
    ClusterPods(Network, Duration),
    /// `cluster-tasks`: the pods' group, and the kubelet's directory of
    /// their logs.
    ClusterTasks(PathBuf, PathBuf),
    /// `sites-member anchor`.
    SitesAnchor,
    /// `sites-member start`, `found`, `promote` or `replace`: its words,
    /// as [`crate::sites::step`] reads them.
    SitesStep(Vec<String>),
}

/// The role `invocation` asks for; none where it names no command of the
/// tree's or its operands do not read as the tree declares them, which the
/// tree's reading never gives.
#[must_use]
pub fn role(invocation: &Invocation) -> Option<Role> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const SHIP_JOURNAL) {
        Some(Role::Ship(Selection::Journal))
    } else if std::ptr::eq(command, &raw const SHIP_SECURITY) {
        Some(Role::Ship(Selection::Security))
    } else if std::ptr::eq(command, &raw const SHIP_METRICS) {
        Some(Role::ShipMetrics)
    } else if std::ptr::eq(command, &raw const SERVE_STATUS) {
        Some(Role::ServeStatus)
    } else if std::ptr::eq(command, &raw const OBSERVE_ISOLATION) {
        Some(Role::ObserveIsolation)
    } else if std::ptr::eq(command, &raw const OBSERVE_OVERLAP) {
        Some(Role::ObserveOverlap)
    } else if std::ptr::eq(command, &raw const CLUSTER_AUTHORITIES) {
        Some(Role::ClusterAuthorities)
    } else if std::ptr::eq(command, &raw const CLUSTER_JOIN) {
        let standing = invocation.operand::<Standing>(0).ok()?.into_iter().next()?;
        Some(Role::ClusterJoin(Told {
            founder: standing == Standing::Founder,
            others: invocation.operand::<String>(1).ok()?,
        }))
    } else if std::ptr::eq(command, &raw const CLUSTER_FOUNDED) {
        Some(Role::ClusterFounded)
    } else if std::ptr::eq(command, &raw const CLUSTER_PODS) {
        let range = invocation.operand::<Network>(0).ok()?.into_iter().next()?;
        let within = invocation.operand::<Duration>(1).ok()?.into_iter().next()?;
        Some(Role::ClusterPods(range, within))
    } else if std::ptr::eq(command, &raw const CLUSTER_TASKS) {
        let group = invocation.operand::<String>(0).ok()?.into_iter().next()?;
        let logs = invocation.operand::<String>(1).ok()?.into_iter().next()?;
        Some(Role::ClusterTasks(
            PathBuf::from(group),
            PathBuf::from(logs),
        ))
    } else if std::ptr::eq(command, &raw const SITES_ANCHOR) {
        Some(Role::SitesAnchor)
    } else if std::ptr::eq(command, &raw const SITES_START) {
        Some(Role::SitesStep(vec!["start".to_owned()]))
    } else if std::ptr::eq(command, &raw const SITES_PROMOTE) {
        Some(Role::SitesStep(vec!["promote".to_owned()]))
    } else if std::ptr::eq(command, &raw const SITES_FOUND) {
        let on = invocation.operand::<String>(0).ok()?.into_iter().next()?;
        let voters = invocation.operand::<String>(1).ok()?;
        Some(Role::SitesStep(
            ["found".to_owned(), on].into_iter().chain(voters).collect(),
        ))
    } else if std::ptr::eq(command, &raw const SITES_REPLACE) {
        let member = invocation.operand::<String>(0).ok()?.into_iter().next()?;
        let learner = invocation.operand::<String>(1).ok()?.into_iter().next()?;
        let loss = match invocation.operand::<Loss>(2).ok()?.into_iter().next()? {
            Loss::Planned => "planned",
            Loss::Unplanned => "unplanned",
        };
        Some(Role::SitesStep(vec![
            "replace".to_owned(),
            member,
            learner,
            loss.to_owned(),
        ]))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_arguments::{Invocation, faults};
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, Role, role};
    use crate::cluster::Told;
    use crate::pods::Network;
    use crate::selection::Selection;

    /// The role `words` start, or why they start none.
    fn played(words: &[&str]) -> Result<Option<Role>, String> {
        started(&COMMAND_LINE, words)
            .map(|invocation| role(&invocation))
            .map_err(|why| why.to_string())
    }

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition, boundary -- each
    /// command; a founder with two others and a member with none; a range
    /// given as a network and as an address in it, a wait in minutes and 0
    /// seconds; each step of a seat, a founding with two voters and a
    /// takeover unplanned. Oracle: specification (decision 0148's join; a
    /// range is the network its address is in; the words `sites::step`
    /// reads).
    #[test]
    fn every_command_is_reached_with_its_operands() {
        let others = |words: &[&str]| words.iter().map(|word| (*word).to_owned()).collect();
        let range = |text| Network::read(text).unwrap_or_else(|| panic!("{text}"));
        let cases: [(&[&str], Role); 18] = [
            (&["ship-journal"], Role::Ship(Selection::Journal)),
            (&["ship-security"], Role::Ship(Selection::Security)),
            (&["ship-metrics"], Role::ShipMetrics),
            (&["serve-status"], Role::ServeStatus),
            (&["observe-isolation"], Role::ObserveIsolation),
            (&["observe-overlap"], Role::ObserveOverlap),
            (&["cluster-authorities"], Role::ClusterAuthorities),
            (
                &["cluster-join", "founder", "10.0.0.12", "10.0.0.13"],
                Role::ClusterJoin(Told {
                    founder: true,
                    others: others(&["10.0.0.12", "10.0.0.13"]),
                }),
            ),
            (
                &["cluster-join", "member"],
                Role::ClusterJoin(Told {
                    founder: false,
                    others: Vec::new(),
                }),
            ),
            (&["cluster-founded"], Role::ClusterFounded),
            (
                &["cluster-pods", "10.42.0.0/16", "120"],
                Role::ClusterPods(range("10.42.0.0/16"), Duration::from_secs(120)),
            ),
            (
                &["cluster-pods", "10.42.0.0/16", "2min"],
                Role::ClusterPods(range("10.42.0.0/16"), Duration::from_secs(120)),
            ),
            (
                &["cluster-pods", "10.42.1.5/16", "0"],
                Role::ClusterPods(range("10.42.0.0/16"), Duration::ZERO),
            ),
            (
                &["cluster-tasks", "kubepods.slice", "/var/log/pods"],
                Role::ClusterTasks(
                    std::path::PathBuf::from("kubepods.slice"),
                    std::path::PathBuf::from("/var/log/pods"),
                ),
            ),
            (&["sites-member", "anchor"], Role::SitesAnchor),
            (
                &["sites-member", "start"],
                Role::SitesStep(others(&["start"])),
            ),
            (
                &["sites-member", "promote"],
                Role::SitesStep(others(&["promote"])),
            ),
            (
                &[
                    "sites-member",
                    "found",
                    "gw-berlin",
                    "gw-berlin",
                    "gw-hamburg",
                ],
                Role::SitesStep(others(&["found", "gw-berlin", "gw-berlin", "gw-hamburg"])),
            ),
            (
                &[
                    "sites-member",
                    "replace",
                    "gw-berlin",
                    "srv-berlin",
                    "unplanned",
                ],
                Role::SitesStep(others(&["replace", "gw-berlin", "srv-berlin", "unplanned"])),
            ),
        ];
        for (words, expected) in cases {
            assert_eq!(played(words), Ok(Some(expected)), "{words:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no command, an unknown
    /// one near none and one near another, a word more, an operand missing,
    /// a standing of no word, an address that is none, a range without its
    /// length, seconds that are none and seconds with a sign, a loss of no
    /// word. Oracle: specification (GNU's refusals, as `atomos-arguments`
    /// words them).
    #[test]
    fn every_wrong_command_line_is_refused_in_gnu_s_words() {
        let cases: [(&[&str], &str); 21] = [
            (&[], "missing command"),
            (&["upload"], "unknown command 'upload'"),
            (
                &["ship-jounral"],
                "unknown command 'ship-jounral'\nThe nearest command is 'ship-journal'.",
            ),
            (&["ship"], "unknown command 'ship'"),
            (&["ship-journal", "now"], "extra operand 'now'"),
            (&["ship-security", "now"], "extra operand 'now'"),
            (&["observe-isolation", "now"], "extra operand 'now'"),
            (&["observe-overlap", "now"], "extra operand 'now'"),
            (&["cluster-authorities", "now"], "extra operand 'now'"),
            (&["cluster-founded", "now"], "extra operand 'now'"),
            (&["cluster-join"], "missing standing operand"),
            (
                &["cluster-join", "leader"],
                "invalid standing 'leader'\nValid arguments are:\n  - \
                 'founder'\n  - 'member'",
            ),
            (
                &["cluster-join", "member", "nowhere"],
                "invalid address 'nowhere': not an IPv4 address",
            ),
            (&["cluster-pods", "10.42.0.0/16"], "missing seconds operand"),
            (
                &["cluster-pods", "10.42.0.0", "0"],
                "invalid range '10.42.0.0': not an IPv4 network, ADDRESS/LENGTH",
            ),
            (
                &["cluster-pods", "10.42.0.0/16", "soon"],
                "invalid seconds 'soon': write a duration, such as 61 or 61s",
            ),
            (
                &["cluster-pods", "10.42.0.0/16", "+5"],
                "invalid seconds '+5': write a duration, such as 61 or 61s",
            ),
            (&["cluster-tasks", "kubepods.slice"], "missing logs operand"),
            (
                &["cluster-tasks", "kubepods.slice", "/var/log/pods", "now"],
                "extra operand 'now'",
            ),
            (&["sites-member", "anchor", "now"], "extra operand 'now'"),
            (
                &[
                    "sites-member",
                    "replace",
                    "gw-berlin",
                    "srv-berlin",
                    "sideways",
                ],
                "invalid loss 'sideways'\nValid arguments are:\n  - \
                 'planned'\n  - 'unplanned'",
            ),
        ];
        for (words, why) in cases {
            let refused = played(words).err();
            let said = refused
                .as_deref()
                .and_then(|refused| refused.split_once("is refused by its tree: "))
                .map(|(_, why)| why);
            assert_eq!(said, Some(why), "{words:?}: {refused:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of the
    /// root, and of `cluster-join`, `cluster-pods`, `sites-member found` and
    /// `sites-member replace` with no operand,
    /// which only a hand-made invocation is. Oracle: specification (no
    /// role: the program ends with the usage status).
    #[test]
    fn an_invocation_the_tree_never_gives_plays_no_role() {
        let of = |path| Invocation {
            path,
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(role(&of(vec![COMMAND_LINE.root])), None);
        assert_eq!(
            role(&of(vec![COMMAND_LINE.root, &super::CLUSTER_JOIN])),
            None
        );
        assert_eq!(
            role(&of(vec![COMMAND_LINE.root, &super::CLUSTER_PODS])),
            None
        );
        assert_eq!(
            role(&of(vec![COMMAND_LINE.root, &super::CLUSTER_TASKS])),
            None
        );
        for command in [&super::SITES_FOUND, &super::SITES_REPLACE] {
            assert_eq!(
                role(&of(vec![COMMAND_LINE.root, &super::SITES_MEMBER, command])),
                None
            );
        }
        let ranged = Invocation {
            operands: vec!["10.42.0.0/16".into()],
            assigned: vec![0],
            ..of(vec![COMMAND_LINE.root, &super::CLUSTER_PODS])
        };
        assert_eq!(role(&ranged), None);
    }
}
