// SPDX-License-Identifier: Apache-2.0

//! The `.socket` unit systemd listens by for a service, written beside it:
//! a socket on a path ([`Service::listening`]), the connections
//! it accepts ([`Service::accepting`], whose unit [`super::accepting`]
//! writes), or sockets on the network ([`Service::serving`], whose unit
//! [`super::serving`] writes).

use super::Service;

/// How what a socket carries is framed ([`Listening::framing`]): the
/// socket's type, and the directive of systemd.socket(5) that says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Records, each kept whole (`SOCK_SEQPACKET`, `ListenSequentialPacket=`):
    /// for a protocol of its own whose every message is one record.
    Records,
    /// A stream of bytes (`SOCK_STREAM`, `ListenStream=`), the protocol
    /// framing its messages itself: Varlink's, each ended by a NUL byte
    /// (decision 0136).
    Stream,
}

impl Framing {
    /// The directive of systemd.socket(5) that listens on a path in it.
    const fn directive(self) -> &'static str {
        match self {
            Self::Records => "ListenSequentialPacket",
            Self::Stream => "ListenStream",
        }
    }
}

/// A socket systemd listens on for a service ([`Service::listening`]),
/// bound to a path, the connection the client's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listening {
    /// Where, an absolute path under `/run`.
    pub path: String,
    /// How what it carries is framed.
    pub framing: Framing,
    /// Who may connect, as a file's mode says it: `0o666` for everyone,
    /// where the service judges each connection itself.
    pub mode: u32,
    /// The account the socket's file belongs to, and its group
    /// (`SocketUser=`, `SocketGroup=`): for a socket one service account
    /// alone may connect to, `0o600` -- the time service's steerer, which
    /// answers its synchronising process alone (decision 0207). Root's
    /// where none is named.
    pub owner: Option<String>,
}

impl Service {
    /// Its `.socket` unit, where systemd listens for it: on a path
    /// ([`Service::listening`]), accepting connections
    /// ([`Service::accepting`]) or on the network ([`Service::serving`]).
    pub(super) fn socket_unit(&self) -> Option<String> {
        if let Some(listening) = &self.listening {
            Some(socket_unit(self, listening))
        } else if let Some(accepting) = &self.accepting {
            Some(accepting.unit(&self.description))
        } else {
            self.serving
                .as_ref()
                .map(|serving| super::serving::served_unit(self, serving))
        }
    }
}

/// The `.socket` unit of a service [`Service::listening`] on `listening`:
/// one socket, its directory everyone's to enter, the socket handed whole
/// to the one process it starts.
fn socket_unit(service: &Service, listening: &Listening) -> String {
    let owned = listening.owner.as_ref().map_or_else(String::new, |owner| {
        format!("SocketUser={owner}\nSocketGroup={owner}\n")
    });
    format!(
        "[Unit]\n\
         Description=The socket of: {}\n\
         \n\
         [Socket]\n\
         {}={}\n\
         SocketMode={:04o}\n\
         {owned}\
         DirectoryMode=0755\n\
         Accept=no\n\
         \n\
         [Install]\n\
         WantedBy=sockets.target\n",
        service.description.replace('%', "%%"),
        listening.framing.directive(),
        listening.path,
        listening.mode
    )
}
