// SPDX-License-Identifier: Apache-2.0

//! The `.socket` unit systemd listens by for a service, written beside it:
//! a socket of records on a path ([`Service::listening`]), the connections
//! it accepts ([`Service::accepting`], whose unit [`super::accepting`]
//! writes), or sockets on the network ([`Service::serving`], whose unit
//! [`super::serving`] writes).

use super::Service;

/// A socket of records systemd listens on for a service
/// ([`Service::listening`]): `SOCK_SEQPACKET`, each record kept whole and
/// the connection the client's, bound to a path.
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
}

impl Service {
    /// Its `.socket` unit, where systemd listens for it: of records
    /// ([`Service::listening`]), accepting connections
    /// ([`Service::accepting`]) or on the network ([`Service::serving`]).
    pub(super) fn socket_unit(&self) -> Option<String> {
        if let Some(listening) = &self.listening {
            Some(socket_unit(self, listening))
        } else if let Some(accepting) = &self.accepting {
            Some(accepting.unit(&self.program.description))
        } else {
            self.serving
                .as_ref()
                .map(|serving| super::serving::served_unit(self, serving))
        }
    }
}

/// The `.socket` unit of a service [`Service::listening`] on `listening`:
/// one socket of records, its directory everyone's to enter, the socket
/// handed whole to the one process it starts. A service [`Service::early`]
/// has its socket listening before `sysinit.target`, without systemd's
/// default dependencies, which would order it after.
fn socket_unit(service: &Service, listening: &Listening) -> String {
    let owned = listening.owner.as_ref().map_or_else(String::new, |owner| {
        format!("SocketUser={owner}\nSocketGroup={owner}\n")
    });
    let early = if service.early {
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
         ListenSequentialPacket={}\n\
         SocketMode={:04o}\n\
         {owned}\
         DirectoryMode=0755\n\
         Accept=no\n\
         \n\
         [Install]\n\
         WantedBy={}\n",
        service.program.description.replace('%', "%%"),
        listening.path,
        listening.mode,
        super::socket_target(service)
    )
}
