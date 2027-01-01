// SPDX-License-Identifier: Apache-2.0

//! The `.socket` unit systemd listens by for a service, written beside it:
//! a socket on a path ([`Service::listening`]), the connections
//! it accepts ([`Service::accepting`], whose unit [`super::accepting`]
//! writes), or sockets on the network ([`Service::serving`], whose unit
//! [`super::serving`] writes).

use atomos_program_manifest::facts;
use atomos_unit_file::written::{Part, Unit, literal};

use super::Service;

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
    pub(super) contents: Unit,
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
/// started early ([`super::Ordering::listens_early`]) has its socket listening
/// before `sysinit.target`, without systemd's default dependencies, which
/// would order it after; one whose profile is enforced has it listening
/// once the one loader of the enforced profiles ran, and wants it.
fn socket_unit(service: &Service, listening: &Listening) -> Unit {
    let mut what = Part::new("Unit");
    what.directive(
        "Description",
        format!("The socket of: {}", literal(&service.program.description)),
    );
    if service.ordering.listens_early() {
        what.directive("DefaultDependencies", "no")
            .directive("Before", "sysinit.target sockets.target");
    }
    if service.program.enforced() {
        // A service whose profile is enforced: its socket listens once the
        // one loader of the enforced profiles ran, so that the kernel holds
        // the profile from the machine's start on, as every profile a unit
        // names (decision 0323, amended 2026-12-29, its first condition),
        // whether or not a connection started the service yet. Wanted, as
        // the service wants it: a profile the parser refuses leaves the
        // others loaded, and systemd refuses the service's start, naming
        // it, so that it never runs unconfined.
        let loader = format!("{}.service", facts::PROFILES_LOADER);
        what.directive("Wants", &loader).directive("After", loader);
    }
    let mut socket = Part::new("Socket");
    socket
        .directive(listening.framing.directive(), &listening.path)
        .directive("SocketMode", format!("{:04o}", listening.mode));
    if let Some(owner) = &listening.owner {
        socket
            .directive("SocketUser", owner)
            .directive("SocketGroup", owner);
    }
    socket
        .directive("DirectoryMode", "0755")
        .directive("Accept", "no");
    let mut install = Part::new("Install");
    install.directive("WantedBy", super::socket_target(service));
    let mut unit = Unit::new();
    unit.push(what).push(socket).push(install);
    unit
}

#[cfg(test)]
mod tests {
    use atomos_program_manifest::{Enforcement, ProgramManifest};

    use super::{Framing, Listening, Service, socket_unit};

    /// A service listening on a socket, its profile `enforced` or laid.
    fn listening(apparmor: Enforcement) -> Service {
        Service::declared(ProgramManifest {
            apparmor,
            ..ProgramManifest::new("atomos-thing", "A thing").running(&["/usr/bin/thing"])
        })
    }

    /// Verifies: STD-SEC-77, M4.9. Technique: partition over the
    /// enforcement. Oracle: decision 0323 as amended 2026-12-29 (every
    /// profile a unit names loaded), systemd.unit(5)'s `Wants=` and
    /// `After=`.
    ///
    /// The socket of a service whose profile is enforced wants the one
    /// loader of the enforced profiles and listens after it; a socket whose
    /// service's profile is laid alone names no loader.
    #[test]
    fn a_socket_listens_once_its_service_s_enforced_profile_is_loaded() {
        let at = Listening {
            path: "/run/atomos-thing/socket".to_owned(),
            mode: 0o666,
            owner: None,
            framing: Framing::Stream,
        };
        let enforced = socket_unit(&listening(Enforcement::Enforced), &at)
            .text()
            .expect("it says itself");
        for line in [
            "Wants=atomos-apparmor-profiles.service",
            "After=atomos-apparmor-profiles.service",
        ] {
            assert!(
                enforced.lines().any(|said| said == line),
                "{line}: {enforced}"
            );
        }
        let laid = socket_unit(&listening(Enforcement::Laid), &at)
            .text()
            .expect("it says itself");
        assert!(!laid.contains("atomos-apparmor-profiles"), "{laid}");
    }
}
