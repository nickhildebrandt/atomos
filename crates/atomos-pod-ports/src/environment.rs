// SPDX-License-Identifier: Apache-2.0

//! What the runtime tells the plugin in its environment (CNI 1.1.0,
//! "Parameters"): the command (`CNI_COMMAND`), and for a command of one
//! attachment -- `ADD`, `DEL`, `CHECK` -- the container and its interface
//! (`CNI_CONTAINERID`, `CNI_IFNAME`), each checked as a name of a file
//! ([`crate::attachment`]). The network namespace and the plugins' path
//! are not read: the plugin holds the port on the host's side and starts
//! no other plugin.

use std::ffi::OsString;
use std::str::FromStr;

use crate::attachment::{self, Attachment};

/// `CNI_COMMAND`.
pub const COMMAND: &str = "CNI_COMMAND";

/// `CNI_CONTAINERID`.
pub const CONTAINER: &str = "CNI_CONTAINERID";

/// `CNI_IFNAME`.
pub const INTERFACE: &str = "CNI_IFNAME";

/// What the runtime asks of the plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Command {
    /// `ADD`: a container's interface attached.
    Add,
    /// `DEL`: an attachment taken away, idempotently.
    Delete,
    /// `CHECK`: whether an attachment holds what its `ADD` gave it.
    Check,
    /// `GC`: everything of the attachments the runtime no longer holds
    /// taken away.
    Collect,
    /// `STATUS`: whether the plugin is ready for an `ADD`.
    Status,
    /// `VERSION`: the versions of CNI the plugin speaks.
    Version,
}

impl Command {
    /// Every command, in the order they are declared.
    pub const ALL: [Self; 6] = [
        Self::Add,
        Self::Delete,
        Self::Check,
        Self::Collect,
        Self::Status,
        Self::Version,
    ];

    /// Its word, as `CNI_COMMAND` says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Add => "ADD",
            Self::Delete => "DEL",
            Self::Check => "CHECK",
            Self::Collect => "GC",
            Self::Status => "STATUS",
            Self::Version => "VERSION",
        }
    }

    /// Whether it is of one attachment, named by the container and its
    /// interface.
    #[must_use]
    pub fn of_one_attachment(self) -> bool {
        matches!(self, Self::Add | Self::Delete | Self::Check)
    }
}

/// A word that is no command of CNI's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no command of CNI 1.1.0")]
pub struct Unknown;

impl FromStr for Command {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Unknown> {
        Self::ALL
            .into_iter()
            .find(|command| command.word() == word)
            .ok_or(Unknown)
    }
}

/// Why the environment tells the plugin nothing it can do.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A variable the command needs is not set.
    #[error("the environment variable {0} is not set")]
    Missing(&'static str),
    /// A variable says no value it may: a command CNI does not have, or a
    /// name that is no attachment's.
    #[error("the environment variable {variable} is invalid")]
    Invalid {
        /// The variable.
        variable: &'static str,
        /// Why its value is none.
        #[source]
        why: Why,
    },
}

/// Why a variable's value is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// It is not UTF-8.
    #[error("its value is not UTF-8")]
    Text,
    /// It is no command.
    #[error(transparent)]
    Command(#[from] Unknown),
    /// It is no name of an attachment.
    #[error(transparent)]
    Name(#[from] attachment::Refusal),
}

/// The environment the runtime runs the plugin in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// The command asked.
    pub command: Command,
    /// The attachment, for a command of one.
    pub attachment: Option<Attachment>,
}

impl Environment {
    /// The environment `variable` says, each variable by its name.
    ///
    /// # Errors
    ///
    /// [`Error`] for a variable the command needs missing, or one that is
    /// invalid: `CNI_COMMAND` before the others.
    pub fn of(variable: impl Fn(&str) -> Option<OsString>) -> Result<Self, Error> {
        let text = |name: &'static str| -> Result<String, Error> {
            variable(name)
                .ok_or(Error::Missing(name))?
                .into_string()
                .map_err(|_| Error::Invalid {
                    variable: name,
                    why: Why::Text,
                })
        };
        let command = text(COMMAND)?
            .parse::<Command>()
            .map_err(|unknown| Error::Invalid {
                variable: COMMAND,
                why: unknown.into(),
            })?;
        let attachment = if command.of_one_attachment() {
            let container = text(CONTAINER)?;
            let interface = text(INTERFACE)?;
            Some(
                Attachment::new(&container, &interface).map_err(|refusal| Error::Invalid {
                    variable: match refusal {
                        attachment::Refusal::Container => CONTAINER,
                        attachment::Refusal::Interface => INTERFACE,
                    },
                    why: refusal.into(),
                })?,
            )
        } else {
            None
        };
        Ok(Self {
            command,
            attachment,
        })
    }

    /// The environment of this process.
    ///
    /// # Errors
    ///
    /// As [`Environment::of`].
    pub fn of_the_process() -> Result<Self, Error> {
        Self::of(|name| std::env::var_os(name))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;

    use super::{COMMAND, CONTAINER, Command, Environment, Error, INTERFACE, Unknown, Why};
    use crate::attachment::{Attachment, Refusal};

    /// The environment of `variables`.
    fn of(variables: &[(&str, &str)]) -> Result<Environment, Error> {
        let variables = variables
            .iter()
            .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
            .collect::<BTreeMap<_, _>>();
        Environment::of(|name| variables.get(name).cloned())
    }

    /// Verifies: REQ-FIREWALL-234. Technique: partition. Oracle: specification.
    /// Decided by: CNI 1.1.0's "Parameters". Each command is read by its word;
    /// a command of one attachment reads the container and its interface, the
    /// others read neither.
    #[test]
    fn each_command_is_read_by_its_word_with_the_attachment_it_needs() {
        let words = Command::ALL.map(Command::word);
        assert_eq!(words, ["ADD", "DEL", "CHECK", "GC", "STATUS", "VERSION"]);
        for command in Command::ALL {
            assert_eq!(command.word().parse(), Ok(command));
            let read = of(&[
                (COMMAND, command.word()),
                (CONTAINER, "pod-a"),
                (INTERFACE, "eth0"),
            ])
            .expect("an environment");
            assert_eq!(read.command, command);
            assert_eq!(
                read.attachment,
                command
                    .of_one_attachment()
                    .then(|| Attachment::new("pod-a", "eth0").expect("an attachment"))
            );
        }
        assert_eq!("add".parse::<Command>(), Err(Unknown));
        let status = of(&[(COMMAND, "STATUS")]).expect("no attachment needed");
        assert_eq!(status.attachment, None);
    }

    /// Verifies: REQ-FIREWALL-234. Technique: partition. Oracle: specification.
    /// Decided by: CNI 1.1.0's error code 4, which names the variable. A
    /// variable missing, one of no command, one not UTF-8 and a name that is no
    /// attachment's are each refused, naming the variable.
    #[test]
    fn a_variable_missing_or_invalid_is_refused_by_its_name() {
        assert_eq!(of(&[]), Err(Error::Missing(COMMAND)));
        assert_eq!(
            of(&[(COMMAND, "ATTACH")]),
            Err(Error::Invalid {
                variable: COMMAND,
                why: Why::Command(Unknown)
            })
        );
        assert_eq!(
            of(&[(COMMAND, "ADD"), (INTERFACE, "eth0")]),
            Err(Error::Missing(CONTAINER))
        );
        assert_eq!(
            of(&[(COMMAND, "DEL"), (CONTAINER, "pod")]),
            Err(Error::Missing(INTERFACE))
        );
        assert_eq!(
            of(&[
                (COMMAND, "CHECK"),
                (CONTAINER, "../pod"),
                (INTERFACE, "eth0")
            ]),
            Err(Error::Invalid {
                variable: CONTAINER,
                why: Why::Name(Refusal::Container)
            })
        );
        assert_eq!(
            of(&[(COMMAND, "ADD"), (CONTAINER, "pod"), (INTERFACE, "e/0")]),
            Err(Error::Invalid {
                variable: INTERFACE,
                why: Why::Name(Refusal::Interface)
            })
        );
        let unreadable =
            Environment::of(|name| (name == COMMAND).then(|| OsString::from_vec(vec![0xff, b'A'])));
        assert_eq!(
            unreadable,
            Err(Error::Invalid {
                variable: COMMAND,
                why: Why::Text
            })
        );
        for error in [
            Error::Missing(COMMAND),
            Error::Invalid {
                variable: CONTAINER,
                why: Why::Text,
            },
        ] {
            let said = atomos_error::said(&error);
            assert!(said.contains("CNI_"), "{said}");
        }
    }
}
