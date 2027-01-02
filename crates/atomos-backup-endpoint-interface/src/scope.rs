// SPDX-License-Identifier: Apache-2.0

//! What a key the backup's endpoint admits may ask ([`Scope`]), as the
//! endpoint's settings admit it, and which requests each scope lets be
//! asked ([`Scope::admits`]).

use atomos_replication::interval;

use crate::list::Sender;
use crate::names::{Machine, Volume};
use crate::request::{Request, Unrequested};
use crate::words::{asked_word, is_spaced, printable};

/// What a key that reaches the backup's endpoint may ask, as the endpoint's
/// settings admit it ([`crate::settings::Admitted`]): `own`, `returned
/// <machine>`, `copy <volume> [other-site]` or `hub <volume>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// `own`: the machine's own datasets, for its hub.
    Own,
    /// `returned <machine>`: what the hub received of the machine, for the
    /// machine.
    Returned(Machine),
    /// `copy <volume>`, or `copy <volume> other-site`: a replicated volume
    /// the machine holds, for a copy of it -- at another site where it says
    /// so, the one path a cut send is resumed on
    /// ([`atomos_replication::resumption`]).
    Copy {
        /// The volume.
        volume: Volume,
        /// Where the client is, against the home's site.
        path: interval::Scope,
    },
    /// `hub <volume>`: a replicated volume the machine holds, for a hub's
    /// backup of it, at its site or another -- which resumes no send
    /// (roadmap M10.24 as changed 2026-12-20): the hub pulls the newest
    /// alone, and a pull cut short is pulled again.
    Hub(Volume),
}

/// The word a scope's copy at another site ends with.
const OTHER_SITE: &str = "other-site";

/// Why a scope is none the endpoint has.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unscoped {
    /// Words not one space apart, or a space before the first or after the
    /// last.
    #[error("its words are not one space apart, with none before or after")]
    Spaced,
    /// No scope's word, or the wrong number of words after it.
    #[error("{} is no scope it has", asked_word(.0))]
    Unknown(String),
    /// A machine that is none.
    #[error("{} is no machine", printable(.0))]
    NoMachine(String),
    /// A volume that is none.
    #[error("{} is no volume", printable(.0))]
    NoVolume(String),
}

impl Scope {
    /// The scope `text` says, or why it is none.
    ///
    /// # Errors
    ///
    /// [`Unscoped`], the first fault in the order the words come.
    pub fn read(text: &str) -> Result<Self, Unscoped> {
        if is_spaced(text) {
            return Err(Unscoped::Spaced);
        }
        let words: Vec<&str> = text.split(' ').collect();
        match words[..] {
            ["own"] => Ok(Self::Own),
            ["returned", machine] => machine
                .parse()
                .map(Self::Returned)
                .map_err(|_| Unscoped::NoMachine(machine.to_owned())),
            ["copy", volume] => Self::copy(volume, interval::Scope::Site),
            ["copy", volume, OTHER_SITE] => Self::copy(volume, interval::Scope::OtherSite),
            ["hub", volume] => volume
                .parse()
                .map(Self::Hub)
                .map_err(|_| Unscoped::NoVolume(volume.to_owned())),
            _ => Err(Unscoped::Unknown(text.to_owned())),
        }
    }

    /// The scope of a copy of `volume` on `path`.
    fn copy(volume: &str, path: interval::Scope) -> Result<Self, Unscoped> {
        Ok(Self::Copy {
            volume: volume
                .parse()
                .map_err(|_| Unscoped::NoVolume(volume.to_owned()))?,
            path,
        })
    }

    /// The scope's words, as [`Scope::read`] reads them back.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Own => "own".to_owned(),
            Self::Returned(machine) => format!("returned {machine}"),
            Self::Copy {
                volume,
                path: interval::Scope::Site,
            } => format!("copy {volume}"),
            Self::Copy {
                volume,
                path: interval::Scope::OtherSite,
            } => format!("copy {volume} {OTHER_SITE}"),
            Self::Hub(volume) => format!("hub {volume}"),
        }
    }

    /// Whose list an endpoint in this scope answers.
    #[must_use]
    pub fn sender(&self) -> Sender {
        match self {
            Self::Own => Sender::Machine,
            Self::Returned(_) => Sender::Hub,
            Self::Copy { volume, .. } | Self::Hub(volume) => Sender::Home(volume.clone()),
        }
    }

    /// Whether the scope lets `request` be asked: a dataset only of a
    /// machine's own or what the hub returns, the scope's volume only of a
    /// copy's or the hub's scope of it, and a resumption only for a copy at
    /// another site.
    ///
    /// A resumption admitted here is admitted by its scope alone: whether
    /// the remainder it asks stays within the dataset the home serves -- a
    /// snapshot of it of the GUID it has, from a bookmark of it -- is the
    /// sender's to judge before the kernel is asked
    /// (`atomos_zfs::Zfs::send_resumed`).
    ///
    /// # Errors
    ///
    /// [`Unrequested`], in the words the endpoint refuses with.
    pub fn admits(&self, request: &Request) -> Result<(), Unrequested> {
        match (self, request) {
            (_, Request::List)
            | (Self::Own | Self::Returned(_), Request::Send { .. })
            | (
                Self::Copy {
                    path: interval::Scope::OtherSite,
                    ..
                },
                Request::Resume(_),
            ) => Ok(()),
            (
                Self::Copy { volume, .. } | Self::Hub(volume),
                Request::SendVolume { volume: asked, .. },
            ) if asked == volume => Ok(()),
            (Self::Own | Self::Returned(_), Request::SendVolume { volume, .. }) => {
                Err(Unrequested::NoDataset(volume.to_string()))
            }
            (Self::Copy { .. } | Self::Hub(_), Request::SendVolume { volume, .. }) => {
                Err(Unrequested::NoVolume(volume.to_string()))
            }
            (Self::Copy { .. } | Self::Hub(_), Request::Send { dataset, .. }) => {
                Err(Unrequested::NoVolume(dataset.to_string()))
            }
            (_, Request::Resume(_)) => Err(Unrequested::InSite),
        }
    }
}
