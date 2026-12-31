// SPDX-License-Identifier: Apache-2.0

//! Why a map is refused, as the service's reply names it: each error the
//! interface declares, written as the reply the service sends and read
//! from the reply the client receives -- by one definition, so that the two
//! sides cannot name a refusal two ways -- and the faults of one extent
//! ([`ExtentFault`]) and of a map as a whole ([`MapFault`]), which the
//! service's judgement finds.

use std::fmt;

use atomos_json::{Map, Value, json};
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::{Ids, MOST_EXTENTS};
use atomos_varlink::message::Reply;

use crate::INTERFACE;
use crate::request::{ids, word};

/// The longest text of a map the kernel reads, in bytes: one less than a
/// page (`map_write` refuses a write of `PAGE_SIZE` or more; 4096 on
/// x86-64).
pub const LONGEST_MAP: usize = 4095;

/// Why one extent of a map is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtentFault {
    /// It maps no id: its count is nought.
    Empty,
    /// It reaches past the ids a namespace has: an id of `-1`, which the
    /// kernel keeps for "no id" (`(u32) -1`), or a first id and a count
    /// whose sum passes 2^32 - 1.
    Unrepresentable,
    /// Its outside ids hold the machine's root, id nought, which no map of
    /// the service's ever names.
    Root,
    /// Its outside ids are neither the caller's own id, alone, nor within
    /// the range recorded for them.
    Unowned,
    /// Its inside ids overlap another extent's.
    OverlapsInside,
    /// Its outside ids overlap another extent's.
    OverlapsOutside,
}

impl ExtentFault {
    /// Every fault, in the order they are declared.
    pub const ALL: [Self; 6] = [
        Self::Empty,
        Self::Unrepresentable,
        Self::Root,
        Self::Unowned,
        Self::OverlapsInside,
        Self::OverlapsOutside,
    ];

    /// The word the reply names it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Unrepresentable => "unrepresentable",
            Self::Root => "root",
            Self::Unowned => "unowned",
            Self::OverlapsInside => "overlaps-inside",
            Self::OverlapsOutside => "overlaps-outside",
        }
    }
}

impl fmt::Display for ExtentFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "it maps no id",
            Self::Unrepresentable => "it reaches past the ids a namespace has",
            Self::Root => "it maps the machine's root",
            Self::Unowned => "its outside ids are neither the caller's own nor in their range",
            Self::OverlapsInside => "its inside ids overlap an earlier extent's",
            Self::OverlapsOutside => "its outside ids overlap an earlier extent's",
        })
    }
}

/// Why a map as a whole is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MapFault {
    /// It has no extent.
    Empty,
    /// It has more extents than the kernel takes, [`MOST_EXTENTS`].
    TooMany,
    /// Its text is longer than the kernel reads, [`LONGEST_MAP`].
    TooLong,
}

impl MapFault {
    /// Every fault, in the order they are declared.
    pub const ALL: [Self; 3] = [Self::Empty, Self::TooMany, Self::TooLong];

    /// The word the reply names it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::TooMany => "too-many",
            Self::TooLong => "too-long",
        }
    }
}

impl fmt::Display for MapFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("it has no extent"),
            Self::TooMany => write!(
                formatter,
                "it has more extents than the kernel takes, {MOST_EXTENTS}"
            ),
            Self::TooLong => write!(
                formatter,
                "its text is longer than the kernel reads, {LONGEST_MAP} bytes"
            ),
        }
    }
}

/// A step of the service's own that the kernel can refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// The process's directory under `/proc` opened.
    OpenProcess,
    /// A file of it read: its status, its namespace, its map.
    Read,
    /// Its user namespace's owner asked (`NS_GET_OWNER_UID`).
    Owner,
    /// Its user namespace's parent asked (`NS_GET_PARENT`).
    Parent,
    /// The caller's effective ids taken (`setresuid`, `setresgid`).
    TakeIds,
    /// `deny` written to its `setgroups`.
    DenySetgroups,
    /// The map written.
    Write,
}

impl Step {
    /// Every step, in the order they are declared.
    pub const ALL: [Self; 7] = [
        Self::OpenProcess,
        Self::Read,
        Self::Owner,
        Self::Parent,
        Self::TakeIds,
        Self::DenySetgroups,
        Self::Write,
    ];

    /// The word the reply names it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::OpenProcess => "open-process",
            Self::Read => "read",
            Self::Owner => "owner",
            Self::Parent => "parent",
            Self::TakeIds => "take-ids",
            Self::DenySetgroups => "deny-setgroups",
            Self::Write => "write",
        }
    }
}

/// Why the map was refused, as the service's reply names it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The caller is the machine's root, whose namespaces need no service.
    #[error("the caller is the machine's root, whose maps need no service")]
    Administrator,
    /// The caller has no range of that kind recorded where the service
    /// reads it.
    #[error("the caller has no range recorded in {place}")]
    Unrecorded {
        /// Where the service looked, or the source it does not ask: the
        /// interface's parameter `source`.
        place: String,
    },
    /// The call passed no descriptor, or more than one.
    #[error("the call passed {passed} descriptors, and one process is asked for")]
    NoProcess {
        /// How many it passed.
        passed: usize,
    },
    /// What was passed is no pidfd.
    #[error("what was passed is no process's descriptor")]
    NotAProcess,
    /// The process ended before its map was written.
    #[error("the process ended before its map was written")]
    Gone,
    /// The process runs, but the caller may not see it: it runs as another
    /// user, or hides itself from its own user (it is not dumpable).
    #[error("the process is no process the caller may see: another's, or one hidden from them")]
    Unseen,
    /// The process runs, in one of its ids of the kind, as another than the
    /// caller.
    #[error(
        "the process runs as {real}, {effective} and {saved} of the {}, not as the caller alone",
        word(*ids)
    )]
    Stranger {
        /// The kind of ids.
        ids: Ids,
        /// Its real id.
        real: u32,
        /// Its effective id.
        effective: u32,
        /// Its saved id.
        saved: u32,
    },
    /// The process's user namespace is owned by another user.
    #[error("the process's user namespace is owned by user {owner}, not by the caller")]
    Foreign {
        /// Who owns it.
        owner: u32,
    },
    /// The process's user namespace is no direct child of the machine's
    /// first.
    #[error("the process's user namespace is no direct child of the machine's first")]
    Nested,
    /// The process's user namespace has a map of that kind already.
    #[error("the process's user namespace has its map already")]
    Mapped,
    /// An extent of the map is refused.
    #[error("extent {index} is refused: {fault}")]
    Extent {
        /// Its index in the map, from nought.
        index: usize,
        /// Why.
        fault: ExtentFault,
    },
    /// The map as a whole is refused.
    #[error("the map is refused: {0}")]
    Map(MapFault),
    /// The kernel refused the service a step of its own.
    #[error("the kernel refused the step {}", step.word())]
    Kernel {
        /// The step.
        step: Step,
        /// What it answered.
        #[source]
        errno: Errno,
    },
    /// An error the service answered that this side does not name: one of
    /// the Varlink service interface's, as a rule.
    #[error("the service answered {error}")]
    Other {
        /// The error's name.
        error: String,
    },
}

impl atomos_error::Sided for Refusal {
    /// The service's own where the kernel refused it a step; the peer's --
    /// the caller's, as the service sees it -- for everything else: what it
    /// asked, passed or is may not be mapped. As the client sees it, an
    /// error of the service's that this side does not name is the
    /// service's, its peer.
    fn side(&self) -> atomos_error::Side {
        match self {
            Self::Kernel { .. } => atomos_error::Side::Own,
            Self::Administrator
            | Self::Unrecorded { .. }
            | Self::NoProcess { .. }
            | Self::NotAProcess
            | Self::Gone
            | Self::Unseen
            | Self::Stranger { .. }
            | Self::Foreign { .. }
            | Self::Nested
            | Self::Mapped
            | Self::Extent { .. }
            | Self::Map(_)
            | Self::Other { .. } => atomos_error::Side::Peer,
        }
    }
}

impl Refusal {
    /// The error's name, as the interface declares it.
    #[must_use]
    pub fn word(&self) -> String {
        let name = match self {
            Self::Administrator => "Administrator",
            Self::Unrecorded { .. } => "Unrecorded",
            Self::NoProcess { .. } => "NoProcess",
            Self::NotAProcess => "NotAProcess",
            Self::Gone => "Gone",
            Self::Unseen => "Unseen",
            Self::Stranger { .. } => "Stranger",
            Self::Foreign { .. } => "Foreign",
            Self::Nested => "Nested",
            Self::Mapped => "Mapped",
            Self::Extent { .. } => "ExtentRefused",
            Self::Map(_) => "MapRefused",
            Self::Kernel { .. } => "Kernel",
            Self::Other { error } => return error.clone(),
        };
        format!("{INTERFACE}.{name}")
    }

    /// The refusal as the service's reply.
    #[must_use]
    pub fn reply(&self) -> Reply {
        let parameters: Vec<(&str, Value)> = match self {
            Self::Unrecorded { place } => vec![("source", json!(place))],
            Self::NoProcess { passed } => vec![("passed", json!(passed))],
            Self::Stranger {
                ids,
                real,
                effective,
                saved,
            } => vec![
                ("ids", json!(word(*ids))),
                ("real", json!(real)),
                ("effective", json!(effective)),
                ("saved", json!(saved)),
            ],
            Self::Foreign { owner } => vec![("owner", json!(owner))],
            Self::Extent { index, fault } => {
                vec![("index", json!(index)), ("fault", json!(fault.word()))]
            }
            Self::Map(fault) => vec![("fault", json!(fault.word()))],
            Self::Kernel { step, errno } => vec![
                ("step", json!(step.word())),
                ("errno", json!(errno.raw_os_error())),
            ],
            Self::Administrator
            | Self::NotAProcess
            | Self::Gone
            | Self::Unseen
            | Self::Nested
            | Self::Mapped
            | Self::Other { .. } => Vec::new(),
        };
        let parameters: Map<String, Value> = parameters
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect();
        Reply::failed(&self.word(), parameters)
    }

    /// The refusal a reply that failed says: one this side names, with
    /// what it names, or [`Refusal::Other`] -- a name it does not know, or
    /// one whose parameters are not as the interface declares them.
    #[must_use]
    pub fn of(reply: &Reply) -> Self {
        let error = reply.error.clone().unwrap_or_default();
        let other = || Self::Other {
            error: error.clone(),
        };
        let number = |key: &str| {
            reply
                .parameters
                .get(key)
                .and_then(Value::as_u64)
                .and_then(|number| u32::try_from(number).ok())
        };
        let text = |key: &str| reply.parameters.get(key).and_then(Value::as_str);
        let Some(name) = error
            .strip_prefix(INTERFACE)
            .and_then(|name| name.strip_prefix('.'))
        else {
            return other();
        };
        let refusal = match name {
            "Administrator" => Some(Self::Administrator),
            "Unrecorded" => text("source").map(|place| Self::Unrecorded {
                place: place.to_owned(),
            }),
            "NoProcess" => number("passed")
                .and_then(|passed| usize::try_from(passed).ok())
                .map(|passed| Self::NoProcess { passed }),
            "NotAProcess" => Some(Self::NotAProcess),
            "Gone" => Some(Self::Gone),
            "Unseen" => Some(Self::Unseen),
            "Stranger" => text("ids").and_then(ids).and_then(|kind| {
                Some(Self::Stranger {
                    ids: kind,
                    real: number("real")?,
                    effective: number("effective")?,
                    saved: number("saved")?,
                })
            }),
            "Foreign" => number("owner").map(|owner| Self::Foreign { owner }),
            "Nested" => Some(Self::Nested),
            "Mapped" => Some(Self::Mapped),
            "ExtentRefused" => number("index")
                .and_then(|index| usize::try_from(index).ok())
                .zip(text("fault"))
                .and_then(|(index, fault)| {
                    ExtentFault::ALL
                        .into_iter()
                        .find(|known| known.word() == fault)
                        .map(|fault| Self::Extent { index, fault })
                }),
            "MapRefused" => text("fault").and_then(|fault| {
                MapFault::ALL
                    .into_iter()
                    .find(|known| known.word() == fault)
                    .map(Self::Map)
            }),
            "Kernel" => text("step")
                .and_then(|step| Step::ALL.into_iter().find(|known| known.word() == step))
                .zip(
                    reply
                        .parameters
                        .get("errno")
                        .and_then(Value::as_i64)
                        .and_then(|errno| i32::try_from(errno).ok())
                        .and_then(Errno::new),
                )
                .map(|(step, errno)| Self::Kernel { step, errno }),
            _ => None,
        };
        refusal.unwrap_or_else(other)
    }
}

#[cfg(test)]
mod tests {
    use atomos_error::{Side, Sided as _};
    use atomos_json::{Map, json};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::thread::Ids;
    use atomos_varlink::message::Reply;

    use super::{ExtentFault, MapFault, Refusal, Step};

    /// One refusal of each kind, every parameter at a value of its own.
    fn every() -> Vec<Refusal> {
        let mut every = vec![
            Refusal::Administrator,
            Refusal::Unrecorded {
                place: "/etc/subuid".to_owned(),
            },
            Refusal::NoProcess { passed: 2 },
            Refusal::NotAProcess,
            Refusal::Gone,
            Refusal::Unseen,
            Refusal::Stranger {
                ids: Ids::Groups,
                real: 1000,
                effective: 0,
                saved: 1000,
            },
            Refusal::Foreign { owner: 1001 },
            Refusal::Nested,
            Refusal::Mapped,
        ];
        every.extend(ExtentFault::ALL.map(|fault| Refusal::Extent { index: 3, fault }));
        every.extend(MapFault::ALL.map(Refusal::Map));
        every.extend(Step::ALL.map(|step| Refusal::Kernel {
            step,
            errno: Errno::PERM,
        }));
        every
    }

    /// Verifies: REQ-ENV-30. Technique: exhaustive. Oracle: relation.
    ///
    /// The service and its client name a refusal one way (§5d rule 4):
    /// every refusal, every fault and every step, written and read back.
    #[test]
    fn every_refusal_written_as_a_reply_is_read_back_as_itself() {
        for refusal in every() {
            let reply = refusal.reply();
            assert_eq!(reply.error.as_deref(), Some(refusal.word().as_str()));
            assert_eq!(Refusal::of(&reply), refusal);
        }
    }

    /// Verifies: REQ-ENV-30. Technique: partition. Oracle: specification.
    ///
    /// An error this side does not name, or one whose parameters are not
    /// the interface's, is said as the error it is, by its name kept:
    /// another interface's, an unknown name of this one, each named error
    /// with a parameter missing or of another kind, a fault and a step of
    /// no known word.
    #[test]
    fn an_error_not_as_the_interface_declares_it_is_kept_by_its_name() {
        let interface = super::INTERFACE;
        for (error, parameters) in [
            ("org.varlink.service.PermissionDenied", json!({})),
            (&*format!("{interface}.Unheard"), json!({})),
            (&*format!("{interface}.Unrecorded"), json!({})),
            (&*format!("{interface}.NoProcess"), json!({"passed": "two"})),
            (
                &*format!("{interface}.Stranger"),
                json!({"ids": "persons", "real": 1, "effective": 1, "saved": 1}),
            ),
            (
                &*format!("{interface}.Stranger"),
                json!({"ids": "users", "real": 1, "effective": 1}),
            ),
            (&*format!("{interface}.Foreign"), json!({"owner": -1})),
            (
                &*format!("{interface}.Extent"),
                json!({"index": 1, "fault": "wide"}),
            ),
            (&*format!("{interface}.Map"), json!({"fault": "wide"})),
            (
                &*format!("{interface}.Kernel"),
                json!({"step": "fly", "errno": 1}),
            ),
            (
                &*format!("{interface}.Kernel"),
                json!({"step": "write", "errno": "EPERM"}),
            ),
        ] {
            let parameters = parameters.as_object().expect("an object").clone();
            let reply = Reply::failed(error, parameters);
            assert_eq!(
                Refusal::of(&reply),
                Refusal::Other {
                    error: error.to_owned()
                }
            );
        }
        assert_eq!(
            Refusal::of(&Reply::new(Map::new())),
            Refusal::Other {
                error: String::new()
            }
        );
    }

    /// Verifies: REQ-ENV-30. Technique: exhaustive. Oracle: specification.
    ///
    /// A refusal is the caller's to mend but where the kernel refused the
    /// service a step of its own (§5d rule 39): every refusal, held to the
    /// rule that only `Kernel` is the service's.
    #[test]
    fn only_the_kernel_s_refusal_of_a_step_is_the_service_s_own() {
        for refusal in every() {
            let own = matches!(refusal, Refusal::Kernel { .. });
            assert_eq!(refusal.side() == Side::Own, own, "{refusal:?}");
        }
        assert_eq!(
            Refusal::Other {
                error: "x".to_owned()
            }
            .side(),
            Side::Peer
        );
    }

    /// Verifies: REQ-ENV-30. Technique: partition. Oracle: specification.
    ///
    /// Each refusal says what was refused and why, in the words a person
    /// reads after `newuidmap: `: one case per kind of sentence.
    #[test]
    fn each_refusal_says_what_was_refused_and_why() {
        for (refusal, said) in [
            (
                Refusal::Extent {
                    index: 1,
                    fault: ExtentFault::Unowned,
                },
                "extent 1 is refused: its outside ids are neither the caller's own nor in their range",
            ),
            (
                Refusal::Map(MapFault::TooMany),
                "the map is refused: it has more extents than the kernel takes, 340",
            ),
            (
                Refusal::Stranger {
                    ids: Ids::Users,
                    real: 1000,
                    effective: 0,
                    saved: 0,
                },
                "the process runs as 1000, 0 and 0 of the users, not as the caller alone",
            ),
            (
                Refusal::Kernel {
                    step: Step::Write,
                    errno: Errno::PERM,
                },
                "the kernel refused the step write",
            ),
        ] {
            assert_eq!(refusal.to_string(), said);
        }
        for fault in ExtentFault::ALL {
            assert_ne!(fault.to_string(), "");
        }
        for fault in MapFault::ALL {
            assert_ne!(fault.to_string(), "");
        }
    }

    /// Verifies: REQ-ENV-41. Technique: example. Oracle: specification.
    ///
    /// An error the interface does not declare keeps the name the service
    /// gave it: no name of the interface is put in its place.
    #[test]
    fn an_undeclared_error_is_named_as_the_service_named_it() {
        let other = Refusal::Other {
            error: "org.varlink.service.MethodNotFound".to_owned(),
        };
        assert_eq!(other.word(), "org.varlink.service.MethodNotFound");
        assert_eq!(other.side(), Side::Peer);
    }
}
