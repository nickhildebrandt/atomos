// SPDX-License-Identifier: Apache-2.0

//! The process: what systemd hands it, and a thread for each socket.
//!
//! - **Its sockets are systemd's** (`LISTEN_FDS`), never bound here: the
//!   stream sockets of RADIUS/TLS's port, 2083, one for each address the
//!   server is reached at ([`handed`]). Each is told by its own type,
//!   family and protocol, and a socket of another kind is refused: [`Listeners`] holds
//!   TCP sockets alone, so no datagram of RADIUS over UDP is ever
//!   read (decision 0390).
//! - **Its certificate, its key and the two authorities are systemd's
//!   credentials** ([`CERTIFICATE`], [`KEY`], [`ROOT`],
//!   [`AUTHENTICATORS`]), each read by the one reader of a credential, the
//!   key into a box that wipes it ([`credentialed`]): the server reads no
//!   file of the machine's.
//! - **One thread for each socket** accepts its connections
//!   ([`crate::serving::listening`]); the first that ends ends the process
//!   with a failure, for systemd to start it again ([`run`]).

use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc;

use atomos_cryptography::certificate::Certificate;
use atomos_cryptography::tls::{self, RadiusServer};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_secret::credential;
use atomos_serving::Census;
use atomos_syscall::io::Inheritance;
use atomos_syscall::net::{AddressFamily, SocketType, ipproto, sockopt};
use atomos_syscall_process::Errno;

use crate::answering::Authentication;
use crate::journal::Journal;
use crate::serving::{CAPS, Shared, listening, on_a_thread};

/// The server's certificate among systemd's credentials: its own first,
/// then the chain above it, PEM.
pub const CERTIFICATE: &str = "radius.pem";

/// The server's key among systemd's credentials, PEM.
pub const KEY: &str = "radius.key";

/// The project's root among systemd's credentials, PEM: the one anchor a
/// client's chain is verified to.
pub const ROOT: &str = "root.pem";

/// The project's authority for authenticators among systemd's
/// credentials, PEM: the one that issues a client the server admits.
pub const AUTHENTICATORS: &str = "authenticators.pem";

/// The exit status of a server that ended: systemd starts it again.
pub const FAILED: u8 = 1;

/// Why the server could not start.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// systemd handed this process nothing.
    #[error("it is started by its sockets alone, and systemd handed it none")]
    Unhanded,
    /// What systemd handed could not be taken.
    #[error("the sockets systemd handed could not be taken")]
    Untaken(#[source] Inheritance),
    /// The kernel would not say what a socket is.
    #[error("a socket systemd handed could not be told")]
    Socket(#[source] Errno),
    /// A descriptor that is no TCP socket: a datagram socket, a
    /// local one, a file.
    #[error(
        "systemd handed it a descriptor that is no TCP socket, where it serves \
         RADIUS/TLS alone and never RADIUS over UDP (decision 0390)"
    )]
    Kind,
    /// A credential could not be read.
    #[error(transparent)]
    Credential(#[from] credential::Error),
    /// An authority's certificate is none.
    #[error("the credential {name} holds no certificate")]
    Certificate {
        /// The credential.
        name: &'static str,
        /// What the cryptography said.
        source: atomos_cryptography::Refused,
    },
    /// The TLS server could not be made.
    #[error(transparent)]
    Tls(#[from] tls::Error),
}

/// The sockets the server accepts its connections on: TCP sockets of
/// either IP family, and nothing else.
#[derive(Debug, Default)]
pub struct Listeners(Vec<TcpListener>);

impl Listeners {
    /// The sockets, each told by its own type and family.
    ///
    /// # Errors
    ///
    /// [`Error::Kind`] for a descriptor that is no TCP socket,
    /// [`Error::Socket`] for what the kernel said of one.
    pub fn sorted(handed: Vec<OwnedFd>) -> Result<Self, Error> {
        let mut listeners = Vec::with_capacity(handed.len());
        for socket in handed {
            let kind = sockopt::socket_type(&socket).map_err(Error::Socket)?;
            let family = sockopt::socket_domain(&socket).map_err(Error::Socket)?;
            let protocol = sockopt::socket_protocol(&socket).map_err(Error::Socket)?;
            let internet = family == AddressFamily::INET || family == AddressFamily::INET6;
            let tcp = kind == SocketType::STREAM && protocol == Some(ipproto::TCP);
            if !(internet && tcp) {
                return Err(Error::Kind);
            }
            listeners.push(TcpListener::from(socket));
        }
        Ok(Self(listeners))
    }

    /// The sockets.
    #[must_use]
    pub fn into_inner(self) -> Vec<TcpListener> {
        self.0
    }
}

/// The sockets systemd handed the process, taken by the one reader of what
/// a process inherits (`atomos_syscall::io::take_inherited`, which holds
/// `LISTEN_PID` to this process and `LISTEN_FDS` to open descriptors) before
/// the process opens any of its own, each told by its type.
///
/// # Errors
///
/// [`Error::Untaken`] where what was handed could not be taken,
/// [`Error::Unhanded`] where nothing was handed to this process, and as
/// [`Listeners::sorted`].
pub fn handed() -> Result<Listeners, Error> {
    let mut inherited = atomos_syscall::io::take_inherited(&[]).map_err(Error::Untaken)?;
    let sockets: Vec<OwnedFd> = inherited
        .listening()
        .into_iter()
        .map(|(_, socket)| socket)
        .collect();
    if sockets.is_empty() {
        return Err(Error::Unhanded);
    }
    Listeners::sorted(sockets)
}

/// The TLS server of the certificate, key and authorities among the
/// credentials in `directory` (`CREDENTIALS_DIRECTORY`).
///
/// # Errors
///
/// [`Error::Credential`], [`Error::Certificate`] or [`Error::Tls`].
pub fn credentialed(directory: Option<&Path>) -> Result<RadiusServer, Error> {
    let certificate = credential::bytes(directory, CERTIFICATE)?;
    let key = credential::bytes(directory, KEY)?;
    let authority = |name: &'static str| -> Result<Certificate, Error> {
        let pem = credential::bytes(directory, name)?;
        Certificate::read_pem(pem.expose_secret())
            .map_err(|source| Error::Certificate { name, source })
    };
    Ok(RadiusServer::new(
        certificate.expose_secret(),
        key.expose_secret(),
        &authority(ROOT)?,
        &authority(AUTHENTICATORS)?,
    )?)
}

/// The server: the sockets `handed`, served under the credentials in
/// `credentials` with `authentication`, a thread for each, until one ends
/// -- the exit status, [`FAILED`], for systemd to start it again. What
/// cannot start is said, and ends it alike.
#[must_use]
pub fn run(
    handed: Result<Listeners, Error>,
    credentials: Option<&Path>,
    authentication: Arc<dyn Authentication>,
    journal: &Journal,
) -> u8 {
    let started = handed.and_then(|listeners| Ok((listeners, credentialed(credentials)?)));
    let (listeners, radius) = match started {
        Ok(started) => started,
        Err(error) => {
            journal.say(
                Priority::Error,
                format_args!("it cannot start: {}", said(&error)),
            );
            return FAILED;
        }
    };
    let shared = Shared {
        server: Arc::new(radius),
        authentication,
        journal: journal.clone(),
        census: Census::new(CAPS),
    };
    let (ended, first) = mpsc::channel();
    for listener in listeners.into_inner() {
        let (shared, ended) = (shared.clone(), ended.clone());
        std::thread::spawn(move || {
            let why = listening(&mut || listener.accept(), &on_a_thread, &shared);
            let _ = ended.send(why);
        });
    }
    drop(ended);
    match first.recv() {
        Ok(why) => journal.say(Priority::Error, format_args!("it ends: {}", said(&why))),
        Err(_) => journal.say(Priority::Error, "it ends: systemd handed it no socket"),
    }
    FAILED
}
