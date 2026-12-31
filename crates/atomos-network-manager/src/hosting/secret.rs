// SPDX-License-Identifier: Apache-2.0

//! A line's secret, asked of the keyring for each engine that dials it
//! (roadmap M21.25, REQ-VAULT-138; decision 0032 as amended 2026-12-31):
//! the reconciler asks, by the line's network, over Varlink
//! (`de.ts13.atomos.Keyring.NetworkSecret`, decision 0136), and the
//! keyring answers that network's secret alone -- by the network plan, the
//! one answer of which network's secret is which
//! ([`atomos_network_plan::Plan::secret`]) -- in a sealed memory file beside
//! its reply, which the reconciler hands its next engine at the slot
//! `secret` unread ([`crate::engine::slot::Slot::Secret`]).
//!
//! The reconciler, not the engine, asks: the keyring tells who asks by the
//! pidfd of the process on the other end and the unit it runs in, and an
//! engine is an instance of a template started for each connection
//! (`Accept=yes`), which no unit's name ties to a network -- an engine that
//! asked would be believed of whichever network it named. The reconciler's
//! unit is one, and it asks for the networks of the plan it acts on.
//!
//! **The dial waits for it.** No engine of a line is started until its
//! secret is answered: where the keyring's socket is not there yet, or
//! nothing listens on it, the reconciler waits for it by the one watch of
//! the file system ([`KeyringWatch`]: atomos-event-loop's `FileWatch`,
//! decision 0149) among its loop's other sources, and asks on its change;
//! where the keyring holds the call while it opens the vault -- a
//! passphrase a person types takes what it takes --, the reconciler waits
//! for its answer on the connection. No clock: the event or the answer ends
//! each wait, and the keyring bounds each connection it took on its side.
//!
//! **Where the socket's directory is not there.** The watch watches the
//! socket's file through its directory, the keyring's networks' directory
//! (`atomos_config::schema::vault::NETWORKS_DIRECTORY`), which systemd's
//! tmpfiles makes at every start before either program runs. Where that
//! directory is not there, or not in the reconciler's view of `/run` --
//! its unit's grant of it comes with the switch (roadmap M21.27) -- the
//! watch cannot be made, and that ends the line's engine as a refusal for
//! now does: said once, and asked again after its wait, on the line's
//! clock (1 s doubling to 30 s), until the directory is there. Unlike the
//! wait of a synchronous client (`atomos_syscall::net::listening`), the
//! loop's watch follows no directory above it that is not there yet.
//!
//! **Refusals.** A secret the keyring refuses for now -- its entry cannot
//! be had, as where the device vault's pool is not there yet, or the device
//! vault is held -- and a connection that ends or fails before its answer
//! are an end of the line's engine: said once, and asked again after its
//! wait. A refusal that stands for as long as the keyring runs -- the plan
//! names no secret, or the vault is shut at its start -- holds the line,
//! said once: it is asked again only once the keyring's socket changes, as
//! a keyring started anew changes it, never on a clock. A secret answered
//! is held only until the engine it was asked for is started: once handed
//! over, the reconciler holds no copy of it.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use atomos_event_loop::{EventLoop, FileWatch};
use atomos_json::{Map, Value};
use atomos_network_plan::{InterfaceName, Secret};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message};

/// Where the keyring answers a network's secret:
/// `atomos_keyring::networks::SOCKET`, held equal by atomos-modules'
/// `tests/network_engines.rs`.
pub const KEYRING: &str = "/run/atomos-keyring-networks/networks";

/// The method asked: `atomos_keyring::networks::METHOD`.
pub const METHOD: &str = atomos_namespace::reverse_domain!("Keyring", "NetworkSecret");

/// The keyring's refusal of a network the plan names no secret for:
/// `atomos_keyring::networks::NO_SECRET` -- final while the keyring runs,
/// which reads its plan once.
pub const NO_SECRET: &str = atomos_namespace::reverse_domain!("Keyring", "NoSecret");

/// The keyring's refusal while its vault is shut at its start:
/// `atomos_keyring::networks::VAULT_SHUT` -- final until it starts anew
/// (Q-499).
pub const VAULT_SHUT: &str = atomos_namespace::reverse_domain!("Keyring", "VaultShut");

/// The longest answer read of the keyring: an error's reason, far below.
pub const LONGEST_ANSWER: usize = 16 * 1024;

/// Where a line's secret stands for its next engine.
#[derive(Debug, Default)]
pub enum Asked {
    /// Not asked yet.
    #[default]
    Unasked,
    /// The keyring's socket does not listen yet, or stands refusing for
    /// as long as its keyring runs: this watch is told when its file
    /// changes, and it is asked again then.
    Waiting(Box<dyn Watch>),
    /// Asked on this connection; its answer not come yet.
    Asking(Connection),
    /// Answered: the memory file of the secret, for the next engine.
    Answered(OwnedFd),
}

/// What came of a look at where the secret stands.
#[derive(Debug)]
pub enum Looked {
    /// Nothing new.
    Still,
    /// It may be asked now: the keyring's socket's way changed.
    Again,
    /// Answered.
    Answered(OwnedFd),
    /// Refused by the keyring, for this reason: for now -- its entry not
    /// had yet, as where the device vault's pool is not there yet.
    Refused(String),
    /// Refused by the keyring, for this reason, for as long as it runs:
    /// the plan names no secret ([`NO_SECRET`]), or the vault is shut at
    /// its start ([`VAULT_SHUT`]).
    Withheld(String),
    /// The connection failed or ended before its answer.
    Failed(atomos_varlink::connection::Error),
}

/// The call that asks for `network`'s secret, as the wire carries it.
#[must_use]
pub fn call(network: &InterfaceName) -> Vec<u8> {
    let mut parameters = Map::new();
    parameters.insert(
        "network".to_owned(),
        Value::String(network.word().to_owned()),
    );
    Call::new(METHOD, parameters).json()
}

/// A connection `stream` to the keyring, `network`'s secret asked on it:
/// the call sent whole at once, which a fresh connection's socket always
/// takes, so that what is left is to wait for the answer.
///
/// # Errors
///
/// [`atomos_varlink::connection::Error::Socket`]: the keyring's end gone,
/// or the call not taken whole (`EAGAIN`).
pub fn asked(
    stream: std::os::unix::net::UnixStream,
    network: &InterfaceName,
) -> Result<Connection, atomos_varlink::connection::Error> {
    let mut connection = Connection::new(stream, LONGEST_ANSWER, Descriptors::Taken);
    connection.send(&call(network), Vec::new());
    let whole = connection.flush()?;
    whole
        .then_some(connection)
        .ok_or(atomos_varlink::connection::Error::Socket(Errno::AGAIN))
}

/// Why the keyring's socket could not be watched: what the loop of its
/// watch was refused ([`KeyringWatch::new`]).
pub type Unwatched = atomos_event_loop::Error;

/// What a line waits on while its secret waits on the keyring's socket:
/// a descriptor the reconciler's loop polls among its other sources, and
/// whether what that descriptor was told is the change waited for.
pub trait Watch: AsFd + std::fmt::Debug {
    /// Whether the change waited for came since the watch was made: once
    /// it says so, the line asks again, and the watch is let go.
    fn told(&mut self) -> bool;
}

/// A descriptor told by being readable: any of it is the change.
impl Watch for OwnedFd {
    fn told(&mut self) -> bool {
        readable(self.as_fd())
    }
}

/// The keyring's socket's file watched by the one watch of the file
/// system (atomos-event-loop's `FileWatch`, decision 0149), through its
/// directory (`atomos_config::schema::vault::NETWORKS_DIRECTORY` on the
/// machine), in a loop of its own whose epoll descriptor the reconciler's
/// loop polls: a socket bound there, removed or bound anew -- a keyring
/// started, or started anew -- is a change. The loop is dispatched only
/// when its descriptor is ready, and tells nothing but whether this file
/// changed: what the thread's one inotify instance read for another watch
/// is that one's.
#[derive(Debug)]
pub struct KeyringWatch(EventLoop<bool>);

impl KeyringWatch {
    /// The socket at `path` watched.
    ///
    /// # Errors
    ///
    /// [`Unwatched`]: the loop or the watch refused -- its directory not
    /// there or not readable, or the user's inotify instances or watches
    /// all taken.
    pub fn new(path: &Path) -> Result<Self, Unwatched> {
        let event_loop = EventLoop::new()?;
        event_loop
            .handle()
            .insert_source(FileWatch::file(path)?, |_, told: &mut bool| *told = true)?;
        Ok(Self(event_loop))
    }
}

impl AsFd for KeyringWatch {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// Told where the socket's file changed, or where the loop's dispatch
/// failed -- the line asks again then, and its next wait is watched anew.
impl Watch for KeyringWatch {
    fn told(&mut self) -> bool {
        let mut told = false;
        let dispatched = self.0.dispatch(Some(Duration::ZERO), &mut told);
        told || dispatched.is_err()
    }
}

/// Whether `errno`, what a connection to the keyring failed with, says
/// only that its socket does not listen yet
/// ([`atomos_syscall::net::listening::not_listening`]).
#[must_use]
pub fn not_listening(error: &std::io::Error) -> bool {
    Errno::from_io_error(error).is_some_and(atomos_syscall::net::listening::not_listening)
}

/// A look at `asked`, `wanted` the secret a line's engine takes: a watch
/// told, an answer read -- one that carries exactly one descriptor and
/// says the secret is the one wanted -- or a refusal, or the connection's
/// end.
pub fn look(asked: &mut Asked, wanted: Secret) -> Looked {
    match asked {
        Asked::Waiting(watch) => {
            if watch.told() {
                Looked::Again
            } else {
                Looked::Still
            }
        }
        Asked::Asking(connection) => answered(connection, wanted),
        Asked::Unasked | Asked::Answered(_) => Looked::Still,
    }
}

/// Whether `watch` was told something: it does not wait.
fn readable(watch: BorrowedFd<'_>) -> bool {
    let mut polled = [PollFd::new(&watch, PollFlags::IN)];
    atomos_syscall::event::poll(
        &mut polled,
        Some(&Timespec::from(std::time::Duration::ZERO)),
    )
    .is_ok_and(|ready| ready > 0)
}

/// What `connection` holds of the keyring's answer, read as far as it
/// came.
fn answered(connection: &mut Connection, wanted: Secret) -> Looked {
    loop {
        match connection.received() {
            Err(failed) => return Looked::Failed(failed),
            Ok(Some(received)) => {
                let Message::Reply(reply) = received.message else {
                    return Looked::Refused("the keyring sent a call, where it answers".to_owned());
                };
                if let Some(why) = reply.error {
                    let told = reply
                        .parameters
                        .values()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(": ");
                    let reason = if told.is_empty() {
                        why.clone()
                    } else {
                        format!("{why}: {told}")
                    };
                    return if why == NO_SECRET || why == VAULT_SHUT {
                        Looked::Withheld(reason)
                    } else {
                        Looked::Refused(reason)
                    };
                }
                let said = reply.parameters.get("secret").and_then(Value::as_str);
                return match (<[OwnedFd; 1]>::try_from(received.descriptors), said) {
                    (Ok([memory]), Some(said)) if said == wanted.word() => Looked::Answered(memory),
                    _ => Looked::Refused(format!(
                        "the keyring answered no {} in one memory file",
                        wanted.word()
                    )),
                };
            }
            Ok(None) => match connection.fill() {
                Ok(Filled::Read) => {}
                Ok(Filled::Waiting) => return Looked::Still,
                ended => {
                    return Looked::Failed(
                        ended
                            .err()
                            .unwrap_or(atomos_varlink::connection::Error::Ended),
                    );
                }
            },
        }
    }
}

/// What `asked` waits on: a watch for its event, a connection for its
/// answer -- its call was sent whole as it was asked ([`asked`]).
#[must_use]
pub fn watched(asked: &Asked) -> Option<BorrowedFd<'_>> {
    match asked {
        Asked::Waiting(watch) => Some(watch.as_fd()),
        Asked::Asking(connection) => Some(connection.as_fd()),
        Asked::Unasked | Asked::Answered(_) => None,
    }
}
