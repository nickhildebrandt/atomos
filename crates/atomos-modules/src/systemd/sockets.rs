// SPDX-License-Identifier: Apache-2.0

//! The `.socket` unit systemd listens by for a service, written beside it:
//! a socket on a path ([`Service::listening`]), the connections
//! it accepts ([`Service::accepting`], whose unit [`super::accepting`]
//! writes), or sockets on the network ([`Service::serving`], whose unit
//! [`super::serving`] writes).

use super::{Ordering, Service};

/// A socket systemd listens on for a service ([`Service::listening`]),
/// bound to a path, each connection the client's: how it frames what it
/// carries is its [`Framing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listening {
    /// Where, an absolute path under `/run`.
    pub path: String,
    /// Who may connect, as a file's mode says it: `0o666` for everyone,
    /// where the service judges each connection itself.
    pub mode: u32,
    /// The account the socket's file belongs to, and its group
    /// (`SocketUser=`, `SocketGroup=`): for a socket one service account
    /// alone may connect to, `0o600` -- the time service's steerer, which
    /// answers its synchronising process alone (decision 0207). Root's
    /// where none is named.
    pub owner: Option<String>,
    /// How what it carries is framed: what the service's protocol is
    /// spoken over.
    pub framing: Framing,
}

/// How a socket a service listens on frames what it carries
/// ([`Listening::framing`]): a closed list, each the socket type of
/// unix(7) a protocol is spoken over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Records (`SOCK_SEQPACKET`, `ListenSequentialPacket=`): each record
    /// kept whole, as it was sent -- for a protocol of fixed records, the
    /// broker that wakes the machine's (decision 0138), and the time
    /// service's steerer (decision 0207).
    Records,
    /// A stream of bytes (`SOCK_STREAM`, `ListenStream=`), in order and
    /// with no boundary the socket keeps -- for a protocol that frames its
    /// own messages: Varlink's, each ended by a NUL (decision 0136).
    Stream,
}

impl Framing {
    /// The directive of a socket unit that listens so (systemd.socket(5)).
    fn directive(self) -> &'static str {
        match self {
            Self::Records => "ListenSequentialPacket",
            Self::Stream => "ListenStream",
        }
    }
}

/// A `.socket` unit of a service's: its name, its text, and what starts
/// it -- `sockets.target`, which wants it, or the device of the one
/// interface it is bound to, which upholds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SocketUnit {
    /// Its name: `<service>.socket`, or `<service>@<interface>.socket`
    /// for one bound to an interface.
    pub(super) name: String,
    /// What it says.
    pub(super) contents: String,
    /// The unit of the device whose interface it is bound to, which
    /// upholds it; none where `sockets.target` wants it.
    pub(super) upheld_by: Option<String>,
}

impl Service {
    /// Its `.socket` units, where systemd listens for it: on a path
    /// ([`Service::listening`]), accepting connections
    /// ([`Service::accepting`]) -- at a port, one on each interface -- or
    /// on the network ([`Service::serving`]).
    pub(super) fn socket_units(&self) -> Vec<SocketUnit> {
        let of = |contents| {
            vec![SocketUnit {
                name: format!("{}.socket", self.program.name),
                contents,
                upheld_by: None,
            }]
        };
        if let Some(listening) = &self.listening {
            of(socket_unit(self, listening))
        } else if let Some(accepting) = &self.accepting {
            accepting.units(&self.program.name, &self.program.description)
        } else {
            self.serving.as_ref().map_or_else(Vec::new, |serving| {
                of(super::serving::served_unit(self, serving))
            })
        }
    }
}

/// The `.socket` unit of a service [`Service::listening`] on `listening`:
/// one socket, framed as `listening` says, its directory everyone's to
/// enter, the socket handed whole to the one process it starts. A service
/// [`Ordering::Early`] has its socket listening before `sysinit.target`,
/// without systemd's default dependencies, which would order it after.
fn socket_unit(service: &Service, listening: &Listening) -> String {
    let owned = listening.owner.as_ref().map_or_else(String::new, |owner| {
        format!("SocketUser={owner}\nSocketGroup={owner}\n")
    });
    let early = if service.ordering == Ordering::Early {
        "DefaultDependencies=no\nBefore=sysinit.target sockets.target\n"
    } else {
        ""
    };
    format!(
        "[Unit]\n\
         Description=The socket of: {}\n\
         {early}\
         \n\
         [Socket]\n\
         {}={}\n\
         SocketMode={:04o}\n\
         {owned}\
         DirectoryMode=0755\n\
         Accept=no\n\
         \n\
         [Install]\n\
         WantedBy={}\n",
        service.program.description.replace('%', "%%"),
        listening.framing.directive(),
        listening.path,
        listening.mode,
        super::socket_target(service)
    )
}
