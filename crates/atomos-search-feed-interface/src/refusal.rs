// SPDX-License-Identifier: Apache-2.0

//! Why a feed is refused, as the service's reply names it: each error the
//! interface declares, written as the reply the service sends and read
//! from the reply the person's service receives -- by one definition, so
//! that the two sides cannot name a refusal two ways.

use std::path::PathBuf;

use atomos_json::{Map, Value, json};
use atomos_syscall_process::Errno;
use atomos_varlink::message::Reply;

use crate::INTERFACE;

atomos_error::error! {
    /// Why the feed was refused, as the service's reply names it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// The call passed no descriptor, or more than one.
        #[error("the call passed {passed} descriptors, and one home is asked for")]
        NoHome {
            /// How many it passed.
            passed: usize,
        },
        /// The call did not ask to upgrade the connection to the feed.
        #[error("the call did not ask to upgrade the connection to the feed")]
        ExpectedUpgrade,
        /// What was passed is no directory.
        #[error("what was passed is no directory")]
        NoDirectory,
        /// The directory is another's.
        #[error("the directory belongs to user {owner}, not to user {peer}, who asked")]
        Foreign {
            /// Who owns it.
            owner: u32,
            /// Who asked.
            peer: u32,
        },
        /// The directory is no mount's root: its file system holds more.
        #[error("the directory is no mount's root, so its file system holds more than the home")]
        NoMountRoot,
        /// No mount of the service's table shows the directory's file system.
        #[error("no mount of the service's shows the directory's file system, device {device}")]
        Unmounted {
            /// The file system's device numbers, `major:minor`, as the mount
            /// table writes them.
            device: String,
        },
        /// The mount shows a part of a file system, which holds more.
        #[error("the mount shows {} of its file system, which holds more than the home", root.display())]
        Part {
            /// The part it shows.
            root: PathBuf,
        },
        /// The mount is no home dataset atomos made: another file system than
        /// ZFS, or a dataset not named as a person's home. The directory is
        /// the caller's, but its file system may hold what is not.
        #[error("the mount is {kind:?} from {origin:?}, no home dataset atomos made")]
        NotAHome {
            /// Its file system's type.
            kind: String,
            /// Its source, as the mount table names it, any byte that is no
            /// text replaced.
            origin: String,
        },
        /// The mount's place in the table is another directory than the one
        /// passed: something is mounted over it, or the table was not the
        /// home's.
        #[error("the mount's place {} is another directory than the one passed", point.display())]
        Elsewhere {
            /// The place the table names.
            point: PathBuf,
        },
        /// The kernel would not tell what was passed: its file system refused
        /// to say -- one of the caller's own (FUSE) may refuse every other
        /// user, or be gone.
        #[error("the kernel would not tell what was passed")]
        Unexamined(#[source] Errno),
        /// The service could not read its mount table.
        #[error("the service could not read its mount table")]
        MountsUnreadable,
        /// The kernel refused the service a step of its own: to open a mount's
        /// place, or to make or mark the group.
        #[error("the kernel refused it")]
        Kernel(#[from] Errno),
        /// An error the service answered that this side does not name: one of
        /// the Varlink service interface's, as a rule.
        #[error("the service answered {error}")]
        Other {
            /// The error's name.
            error: String,
        },
    }
}

impl atomos_error::Sided for Refusal {
    /// The peer's where what it passed or asked is no home of its own to
    /// feed (decision 0205 point 6) -- any person may ask it -- or where
    /// the kernel would not tell what it passed, which its own file system
    /// decides; the service's own where it could not read its mount table
    /// or the kernel refused it a step of its own, the mark among them. As
    /// the feed's service sees it: an error of the service's that this
    /// side does not name is the service's, its peer.
    fn side(&self) -> atomos_error::Side {
        match self {
            Self::MountsUnreadable | Self::Kernel(_) => atomos_error::Side::Own,
            Self::NoHome { .. }
            | Self::ExpectedUpgrade
            | Self::NoDirectory
            | Self::Foreign { .. }
            | Self::NoMountRoot
            | Self::Unmounted { .. }
            | Self::Part { .. }
            | Self::NotAHome { .. }
            | Self::Elsewhere { .. }
            | Self::Unexamined(_)
            | Self::Other { .. } => atomos_error::Side::Peer,
        }
    }
}

impl Refusal {
    /// The error's name, as the interface declares it.
    #[must_use]
    pub fn word(&self) -> String {
        let name = match self {
            Self::NoHome { .. } => "NoHome",
            Self::ExpectedUpgrade => "ExpectedUpgrade",
            Self::NoDirectory => "NoDirectory",
            Self::Foreign { .. } => "Foreign",
            Self::NoMountRoot => "NoMountRoot",
            Self::Unmounted { .. } => "Unmounted",
            Self::Part { .. } => "Part",
            Self::NotAHome { .. } => "NotAHome",
            Self::Elsewhere { .. } => "Elsewhere",
            Self::Unexamined(_) => "Unexamined",
            Self::MountsUnreadable => "MountsUnreadable",
            Self::Kernel(_) => "Kernel",
            Self::Other { error } => return error.clone(),
        };
        format!("{INTERFACE}.{name}")
    }

    /// The refusal as the service's reply.
    #[must_use]
    pub fn reply(&self) -> Reply {
        let parameters: Vec<(&str, Value)> = match self {
            Self::NoHome { passed } => vec![("passed", json!(passed))],
            Self::Foreign { owner, peer } => vec![("owner", json!(owner)), ("peer", json!(peer))],
            Self::Unmounted { device } => vec![("device", json!(device))],
            Self::Part { root } => vec![("root", json!(root.to_string_lossy()))],
            Self::NotAHome { kind, origin } => {
                vec![("kind", json!(kind)), ("origin", json!(origin))]
            }
            Self::Elsewhere { point } => vec![("point", json!(point.to_string_lossy()))],
            Self::Unexamined(errno) | Self::Kernel(errno) => {
                vec![("errno", json!(errno.raw_os_error()))]
            }
            Self::ExpectedUpgrade
            | Self::NoDirectory
            | Self::NoMountRoot
            | Self::MountsUnreadable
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
        let number = |key: &str| reply.parameters.get(key).and_then(Value::as_u64);
        let text = |key: &str| reply.parameters.get(key).and_then(Value::as_str);
        let Some(name) = error
            .strip_prefix(INTERFACE)
            .and_then(|name| name.strip_prefix('.'))
        else {
            return other();
        };
        let refusal = match name {
            "NoHome" => number("passed")
                .and_then(|passed| usize::try_from(passed).ok())
                .map(|passed| Self::NoHome { passed }),
            "ExpectedUpgrade" => Some(Self::ExpectedUpgrade),
            "NoDirectory" => Some(Self::NoDirectory),
            "Foreign" => number("owner")
                .and_then(|owner| u32::try_from(owner).ok())
                .zip(number("peer").and_then(|peer| u32::try_from(peer).ok()))
                .map(|(owner, peer)| Self::Foreign { owner, peer }),
            "NoMountRoot" => Some(Self::NoMountRoot),
            "Unmounted" => text("device").map(|device| Self::Unmounted {
                device: device.to_owned(),
            }),
            "Part" => text("root").map(|root| Self::Part { root: root.into() }),
            "NotAHome" => text("kind")
                .zip(text("origin"))
                .map(|(kind, origin)| Self::NotAHome {
                    kind: kind.to_owned(),
                    origin: origin.to_owned(),
                }),
            "Elsewhere" => text("point").map(|point| Self::Elsewhere {
                point: point.into(),
            }),
            "MountsUnreadable" => Some(Self::MountsUnreadable),
            "Unexamined" => number("errno")
                .and_then(|errno| i32::try_from(errno).ok())
                .and_then(Errno::new)
                .map(Self::Unexamined),
            "Kernel" => number("errno")
                .and_then(|errno| i32::try_from(errno).ok())
                .and_then(Errno::new)
                .map(Self::Kernel),
            _ => None,
        };
        refusal.unwrap_or_else(other)
    }
}

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value};
    use atomos_varlink::message::Reply;
    use proptest::prelude::{any, proptest};

    use super::Refusal;
    use crate::INTERFACE;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERM-71, REQ-PERM-72. Technique: property, any
        /// error reply of the interface's or another's name with any
        /// parameter. Oracle: specification, round trip: every reply is
        /// read as one typed refusal, which is written back as a reply
        /// read as the same refusal.
        #[test]
        fn any_reply_is_read_as_a_refusal_that_is_written_as_it(
            name in "[A-Za-z]{0,12}",
            key in "(passed|owner|peer|id|root|kind|origin|point|errno)",
            number in any::<i64>(),
            text in ".{0,8}",
            as_text in any::<bool>(),
        ) {
            let value = if as_text {
                Value::String(text)
            } else {
                Value::from(number)
            };
            let mut parameters = Map::new();
            parameters.insert(key, value);
            let reply = Reply::failed(&format!("{INTERFACE}.{name}"), parameters);
            let refusal = Refusal::of(&reply);
            assert_eq!(Refusal::of(&refusal.reply()), refusal);
        }
    }
}
