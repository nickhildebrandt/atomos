// SPDX-License-Identifier: Apache-2.0

//! The broker's program, `atomos-bus`, supervised by its launcher
//! (`atomos-bus-launch`, roadmap M22.37) over the controller
//! ([`crate::controller`]).
//!
//! **Started with one descriptor, reading nothing else.** The launcher
//! starts the broker with the broker's end of a socket pair at
//! [`CONTROLLER`] -- the first number systemd's protocol hands a service
//! -- named by [`CONTROLLER_VARIABLE`], the one variable it is given
//! ([`environment`]), as `atomos_syscall::io::take_inherited` takes only a
//! descriptor its environment names; and the journal's stream as standard
//! error, and nothing more: no argument, no file. The broker confines itself before it
//! reads a byte of it (`atomos_confinement::layers`, decision 0139:
//! limits, no new privileges, Landlock with no path, its own seccomp list),
//! authenticates to the launcher, and is told the bus to serve: its
//! listening socket, its GUID, the machine's ID and its policy
//! ([`Command::Start`]).
//!
//! **Each connection judged before it is greeted.** A connection accepted
//! is handed to the launcher with its process's pidfd
//! ([`Report::Connected`]); its `Hello` waits until the launcher's verdict
//! comes ([`Command::Identified`], [`Command::Unidentified`]), or is
//! refused once [`IDENTIFICATION`] has passed without one
//! ([`Unidentified::Late`]). A connection whose process the kernel cannot
//! name is refused at once ([`Unidentified::Unnamed`]): alone, never the
//! bus. At most [`crate::event_loop::AWAITING`] connections wait for their
//! verdict at once, and one call to compile the policy again is with the
//! launcher at a time: neither end of the controller ever fills the
//! other's socket, so neither ever waits to write while the other does.
//!
//! **One life.** The broker ends once its launcher's end of the controller
//! closes -- the launcher ended -- and the thread that started it ends it
//! by `SIGKILL` besides (`atomos_confinement::layers::limit_resources`);
//! the launcher ends once the broker has. A message on the controller
//! that is none of the set ends the broker too: the two are one program.
//!
//! **Its names started by its launcher.** A name the bus may start that
//! something waits for is handed to the launcher once
//! ([`Report::ActivationAsked`]), which starts it; its owner, once it
//! comes, is handed what waited. The launcher answers every start: one
//! that ran to its end ([`Command::ActivationStarted`]) leaves what waits
//! to wait on for the owner, and one that failed
//! ([`Command::ActivationFailed`]) refuses it all; a name is not asked
//! again before its start is answered.
//!
//! **What it says.** Each connection the bus ends, with why, each it lets
//! go -- every close but a client's own hang-up
//! ([`crate::event_loop::Departure`]) --, with how, and each call it
//! refuses for access go to the journal, each naming the
//! connection's unit as the launcher's verdict named it: a refusal before
//! the connection's end, also where both come in one round, so that the
//! line still has its unit, and before the bus's answer is written, so
//! that a client told `AccessDenied` finds the line said; and each
//! connection it refuses as it is accepted, naming its user. Each line is a
//! message of the journal's catalogue (`atomos_journal::message::bus`), one
//! write to the stream the broker shares with its launcher: a
//! [`Journal`] on a stream writes an entry's priority, text and end
//! together, so that no line of the other's comes between its parts.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_confinement::layers::{self, Confinement, Limits};
use atomos_confinement::system_calls::{AllowList, Restriction};
use atomos_dbus::connection::Error as ConnectionError;
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_journal::message::bus::{
    BUS_CALL_REFUSED, BUS_CONNECTION_CLOSED, BUS_CONNECTION_ENDED, BUS_CONNECTION_REFUSED,
    BUS_CONTROLLER_FAILED, BUS_LOOP_FAILED, BUS_NOT_STARTED, BUS_STOPPED,
};
use atomos_journal::{Journal, Priority, Said};
use atomos_syscall_process::limit::{Resource, getrlimit};

use crate::broker::{Broker, Ending, Instance, PeerId, Unadmitted};
use crate::controller::{Command, Report};
use crate::event_loop::{self, Departure, EventLoop, Supervisor, Waiting};
use crate::identity::Unidentified;

/// The descriptor the broker is handed its end of the controller at:
/// systemd's `SD_LISTEN_FDS_START`, the first after the standard streams.
pub const CONTROLLER: i32 = atomos_syscall::io::INHERITED_START;

/// The variable that names [`CONTROLLER`] to the broker: the number of the
/// socket it takes as what it was handed at its start (SC-20).
pub const CONTROLLER_VARIABLE: &str = "ATOMOS_BUS_CONTROLLER";

/// The broker's environment: a helper's ([`atomos_confinement::launch::environment`])
/// and [`CONTROLLER_VARIABLE`], naming [`CONTROLLER`].
#[must_use]
pub fn environment() -> Vec<std::ffi::OsString> {
    let mut environment = atomos_confinement::launch::environment();
    environment.push(format!("{CONTROLLER_VARIABLE}={CONTROLLER}").into());
    environment
}

/// How long the broker waits for its launcher: to authenticate, to be
/// told the bus, and for a message to the launcher to be taken.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// How long a connection waits for the launcher's verdict on who it is
/// before it is refused: well below the 25 s a client waits for its
/// `Hello`'s reply, so that a client is told no rather than left to time
/// out.
pub const IDENTIFICATION: Duration = Duration::from_secs(10);

/// The status the broker ends with once its launcher ended: none to
/// answer to.
pub const RELEASED: u8 = 0;

/// The status the broker ends with where its launcher never told it the
/// bus, or broke the controller's set: `EX_PROTOCOL` of sysexits(3).
pub const FAULT: u8 = 76;

/// The status the broker ends with where its listening socket was shut
/// by another holder of it, or its loop failed: `EX_OSERR` of
/// sysexits(3).
pub const BROKEN: u8 = 71;

/// The broker's list of system calls, compiled in: the trace of its
/// reference work (`tests/program.rs`'s
/// `the_broker_s_list_is_the_trace_of_its_work` makes it again with
/// `ATOMOS_BLESS=1`).
pub const SYSTEM_CALLS: &str = include_str!("../data/system-calls");

/// The bound of the broker's address space: virtual memory, far above
/// what any bus's connections and their outboxes hold (decision 0240's
/// budgets), so that a broker that grows without bound ends rather than
/// the machine's memory.
pub const ADDRESS_SPACE: u64 = 16 << 30;

/// The descriptors a broker may hold where its unit says no bound: two
/// per connection and what their outboxes carry.
pub const DESCRIPTORS: u64 = 1 << 16;

/// The descriptors this process may hold now -- its soft limit of open
/// files (`RLIMIT_NOFILE`), at most [`DESCRIPTORS`] --: what a bus served
/// inside another process, a test's or the testkit's, is told it may hold
/// ([`crate::broker::Broker::new`]), so that its share of descriptors is
/// the process's own and not a number it cannot reach.
#[must_use]
pub fn descriptor_limit() -> u64 {
    getrlimit(Resource::Nofile)
        .ok()
        .and_then(|limit| limit.current)
        .map_or(DESCRIPTORS, |current| current.min(DESCRIPTORS))
}

/// The broker's list: [`SYSTEM_CALLS`] read, and `fcntl` on it restricted
/// to the one command it is listed for, `F_GETFD` -- the standard library's
/// check that a descriptor it closes is open --, so that a socket's status
/// flags read or changed, or a descriptor copied, end the broker: every
/// socket it reads comes to it not blocking (decision 0139). The
/// restriction is laid here, in the broker's code
/// ([`Restriction::descriptor_flags_read`]). A list not made holds why,
/// and the broker's start ends with it ([`AllowList::made`]).
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::made(SYSTEM_CALLS, [Restriction::descriptor_flags_read()])
}

/// The broker's limits: its address space bounded; the files it grows
/// -- its journal alone, where its unit makes that a file
/// (`StandardError=file:`), no other being open to it -- as its unit lets
/// them (`LimitFSIZE=`), so that a journal in a file never ends the bus;
/// its descriptors those its unit gives it (`LimitNOFILE=`, at most
/// [`DESCRIPTORS`] where it gives none); and no bound of processor time a
/// bus could reach in its life.
#[must_use]
pub fn limits() -> Limits {
    let unbounded = i64::MAX.cast_unsigned();
    let descriptors = getrlimit(Resource::Nofile)
        .ok()
        .and_then(|limit| limit.maximum)
        .map_or(DESCRIPTORS, |maximum| maximum.min(DESCRIPTORS));
    let file_size = getrlimit(Resource::FileSize)
        .ok()
        .and_then(|limit| limit.maximum)
        .map_or(unbounded, |maximum| maximum.min(unbounded));
    Limits {
        address_space: ADDRESS_SPACE,
        file_size,
        descriptors,
        processor_seconds: unbounded,
    }
}

/// The broker confined for good, before it reads a byte of its controller
/// (decision 0139): its limits, no new privileges and no dump, Landlock
/// with no path, and its own list of system calls. Returns only confined,
/// with the descriptors it may now hold: read here, before the list it is
/// confined to refuses the call that reads them.
#[must_use]
pub fn confine() -> u64 {
    let limits = limits();
    layers::confine(&Confinement {
        limits,
        system_calls: &system_calls(),
        beneath: &[],
    });
    limits.descriptors
}

/// What the broker makes of its controller before it confines itself,
/// which its list of system calls refuses it after (decision 0139): the
/// controller's socket, a copy of it for the bus's loop to wait on beside
/// the connection that reads it, and the loop's wait.
#[derive(Debug)]
pub struct Prepared {
    controller: OwnedFd,
    watched: OwnedFd,
    waiting: Waiting,
}

impl Prepared {
    /// What the broker makes of `controller`, the end of its launcher's
    /// socket pair, before it confines itself.
    ///
    /// # Errors
    ///
    /// [`Error::Copied`] where the socket cannot be copied, [`Error::Loop`]
    /// where the loop's wait cannot be made: each said once the broker is
    /// confined, as it serves ([`serve`]).
    pub fn of(controller: OwnedFd) -> Result<Self, Error> {
        let watched = controller.try_clone().map_err(Error::Copied)?;
        let waiting = Waiting::new().map_err(Error::Loop)?;
        Ok(Self {
            controller,
            watched,
            waiting,
        })
    }
}

/// The broker's work on what it `prepared` of its controller, its process
/// able to hold `descriptors` -- which its users share, less the bus's
/// reserve ([`crate::broker::RESERVED_DESCRIPTORS`]) --, its journal
/// written to `journal`: the status it ends with. A preparation that
/// failed is said, and the broker ends.
pub fn serve(prepared: Result<Prepared, Error>, descriptors: u64, journal: &mut dyn Journal) -> u8 {
    let (connection, watched, mut event_loop) =
        match prepared.and_then(|prepared| started(prepared, descriptors)) {
            Ok(started) => started,
            Err(why) => {
                journal.say(
                    Priority::Error,
                    &BUS_NOT_STARTED,
                    format_args!("the bus could not be started: {}", atomos_error::said(&why)),
                );
                return FAULT;
            }
        };
    let mut supervisor = Controlled::new(connection, watched, journal);
    match event_loop.run(&mut supervisor) {
        Ok(()) => supervisor.status,
        Err(error) => {
            supervisor.journal.say(
                Priority::Error,
                &BUS_LOOP_FAILED,
                atomos_error::said(&error),
            );
            BROKEN
        }
    }
}

/// What failed between the broker and its launcher: before the bus was
/// told, or a report to it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The controller failed before the bus was told.
    #[error("the controller failed")]
    Controller(#[source] ConnectionError),
    /// The launcher said nothing within [`PATIENCE`].
    #[error("the launcher said nothing in time")]
    Silent,
    /// The launcher's first message is none of the controller's set.
    #[error("the launcher's first message is none of the controller's")]
    Foreign(#[source] crate::controller::Error),
    /// The launcher's first message is a command of the set, not `Start`.
    #[error("the launcher's first message is not Start")]
    Unstarted,
    /// A report could not be written.
    #[error("a report could not be written")]
    Report(#[source] crate::controller::Error),
    /// The controller's socket could not be copied for the bus's loop to
    /// wait on.
    #[error("the controller's socket could not be copied for the bus's loop")]
    Copied(#[source] std::io::Error),
    /// The bus's loop could not be made: its wait, or on the socket the
    /// launcher handed it.
    #[error("the bus's loop could not be made")]
    Loop(#[source] event_loop::Error),
}

/// The launcher at the other end of the controller `prepared`
/// authenticated, and the bus it says to serve made: the connection to
/// the launcher, the copy of its socket the loop waits on, and the bus's
/// loop.
fn started(
    prepared: Prepared,
    descriptors: u64,
) -> Result<(PeerConnection, OwnedFd, EventLoop), Error> {
    let Prepared {
        controller,
        watched,
        waiting,
    } = prepared;
    let mut connection = PeerConnection::client(controller, PATIENCE).map_err(Error::Controller)?;
    let first = connection
        .receive(PATIENCE)
        .map_err(Error::Controller)?
        .ok_or(Error::Silent)?;
    let Command::Start {
        listener,
        guid,
        machine_id,
        configuration,
    } = Command::read(first).map_err(Error::Foreign)?
    else {
        return Err(Error::Unstarted);
    };
    let options = configuration.options(Instance {
        guid,
        machine_id,
        own_uid: atomos_syscall::process::getuid().as_raw(),
        own_pid: std::process::id(),
    });
    let event_loop =
        EventLoop::on(waiting, listener, Broker::new(options, descriptors)).map_err(Error::Loop)?;
    Ok((connection, watched, event_loop))
}

/// What the broker knows of a connection beyond the broker's own: whom
/// the journal names, and how long its verdict is waited for.
#[derive(Debug)]
struct Known {
    /// Its user, as its socket said.
    uid: u32,
    /// Its unit as the journal names it, once the launcher's verdict named
    /// one ([`crate::identity::Identity::unit_name`]); `-` until then.
    unit: String,
    /// Until when its verdict is waited for; `None` once it came.
    deadline: Option<Instant>,
}

/// The broker's supervisor: its launcher, at the other end of the
/// controller.
struct Controlled<'a> {
    connection: PeerConnection,
    /// A copy of the connection's socket, which the loop waits on.
    watched: Rc<OwnedFd>,
    journal: &'a mut dyn Journal,
    known: BTreeMap<PeerId, Known>,
    /// The status the broker ends with, once the loop is told to stop.
    status: u8,
    /// Whether the controller failed: the loop stops at the end of the
    /// round.
    failed: bool,
    /// Whether the launcher was asked to compile the policy again and has
    /// not handed it yet: it is asked once until it has.
    reloading: bool,
}

impl<'a> Controlled<'a> {
    /// The supervisor at the other end of `connection`, the loop waiting
    /// on `watched`, a copy of its socket, saying what the bus does to
    /// `journal`.
    fn new(connection: PeerConnection, watched: OwnedFd, journal: &'a mut dyn Journal) -> Self {
        Self {
            connection,
            watched: Rc::new(watched),
            journal,
            known: BTreeMap::new(),
            status: RELEASED,
            failed: false,
            reloading: false,
        }
    }

    /// `report` sent to the launcher; a controller that does not take it
    /// stops the bus.
    fn report(&mut self, report: &Report) {
        if let Err(why) = self.sent(report) {
            self.journal.say(
                Priority::Error,
                &BUS_CONTROLLER_FAILED,
                format_args!(
                    "the launcher could not be told: {}",
                    atomos_error::said(&why)
                ),
            );
            self.fault();
        }
    }

    /// `report` written and sent to the launcher.
    fn sent(&mut self, report: &Report) -> Result<(), Error> {
        let message = report.message().map_err(Error::Report)?;
        self.connection
            .send_lending(&message, &report.fds(), PATIENCE)
            .map_err(Error::Controller)?;
        Ok(())
    }

    /// The controller failed: the bus stops.
    fn fault(&mut self) {
        self.failed = true;
        self.status = FAULT;
    }

    /// `command` from the launcher handed to `broker`: whether the bus
    /// goes on.
    fn command(&mut self, broker: &mut Broker, command: Command) -> ControlFlow<()> {
        match command {
            Command::Configure(configuration) => {
                self.reloading = false;
                let options = configuration.applied(broker.options().clone());
                broker.configure(options);
            }
            Command::Unconfigured(why) => {
                self.reloading = false;
                broker.unconfigured(&why);
            }
            Command::Identified { peer, identity } => {
                if let Some(known) = self.known.get_mut(&peer) {
                    known.deadline = None;
                    identity.unit_name().clone_into(&mut known.unit);
                }
                broker.identify(peer, Ok(identity));
            }
            Command::Unidentified { peer, why } => {
                if let Some(known) = self.known.get_mut(&peer) {
                    known.deadline = None;
                }
                broker.identify(peer, Err(Unidentified::Refused(why)));
            }
            Command::ActivationStarted { name } => broker.activation_started(&name),
            Command::ActivationFailed { name, error, text } => {
                broker.activation_failed(&name, &error, &text);
            }
            Command::Start { .. } => {
                self.journal.say(
                    Priority::Error,
                    &BUS_CONTROLLER_FAILED,
                    "the launcher said Start a second time",
                );
                self.fault();
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    /// How the journal names `peer`: its unique name, its unit and its
    /// user.
    fn named(&self, peer: PeerId) -> String {
        let known = self.known.get(&peer);
        let unit = known.map_or("-", |known| known.unit.as_str());
        let user = known.map_or_else(|| "-".to_owned(), |known| known.uid.to_string());
        format!("{} (unit {unit}, user {user})", peer.unique_name())
    }
}

impl Supervisor for Controlled<'_> {
    fn descriptor(&self) -> Rc<OwnedFd> {
        Rc::clone(&self.watched)
    }

    fn pending(&self) -> bool {
        self.connection.pending()
    }

    fn readable(&mut self, broker: &mut Broker) -> ControlFlow<()> {
        loop {
            match self.connection.receive(Duration::ZERO) {
                Ok(Some(message)) => match Command::read(message) {
                    Ok(command) => self.command(broker, command)?,
                    Err(error) => {
                        let why = atomos_error::said(&error);
                        self.journal.say(
                            Priority::Error,
                            &BUS_CONTROLLER_FAILED,
                            format_args!("the launcher sent {why}"),
                        );
                        self.fault();
                        return ControlFlow::Break(());
                    }
                },
                Ok(None) => return ControlFlow::Continue(()),
                Err(ConnectionError::Closed) => {
                    self.journal.say(
                        Priority::Info,
                        &BUS_STOPPED,
                        "the launcher ended, and the bus with it",
                    );
                    return ControlFlow::Break(());
                }
                Err(error) => {
                    let why = atomos_error::said(&error);
                    self.journal.say(
                        Priority::Error,
                        &BUS_CONTROLLER_FAILED,
                        format_args!("the controller failed: {why}"),
                    );
                    self.fault();
                    return ControlFlow::Break(());
                }
            }
        }
    }

    fn connected(&mut self, broker: &mut Broker, peer: PeerId) {
        // Every connection the loop hands over is the broker's; one it did
        // not know would be judged as one whose process has no name.
        let (uid, pidfd) = broker
            .credentials_of(peer)
            .map_or((0, None), |credentials| {
                // Shared with the report, never copied: the broker's
                // filter refuses the `fcntl` a copy takes (decision 0139).
                (credentials.uid, credentials.pidfd.clone())
            });
        self.known.insert(
            peer,
            Known {
                uid,
                unit: "-".to_owned(),
                deadline: Instant::now().checked_add(IDENTIFICATION),
            },
        );
        match pidfd {
            Some(pidfd) => self.report(&Report::Connected { peer, uid, pidfd }),
            None => broker.identify(peer, Err(Unidentified::Unnamed)),
        }
    }

    fn refused(&mut self, peer: PeerId, why: &str) {
        let named = self.named(peer);
        self.journal.say(
            Priority::Notice,
            &BUS_CALL_REFUSED,
            format_args!("the bus refused {named}: {why}"),
        );
    }

    fn ended(&mut self, peer: PeerId, why: &Ending) {
        let named = self.named(peer);
        self.known.remove(&peer);
        self.journal.say(
            Priority::Notice,
            &BUS_CONNECTION_ENDED,
            format_args!(
                "the bus ended the connection {named}: {}",
                atomos_error::said(why)
            ),
        );
    }

    // A hang-up is the client's own end, and said by nobody; every other
    // close is the bus letting a connection go, and said with why.
    fn left(&mut self, peer: PeerId, how: &Departure) {
        if *how != Departure::HungUp {
            let named = self.named(peer);
            self.journal.say(
                Priority::Notice,
                &BUS_CONNECTION_CLOSED,
                format_args!(
                    "the bus closed the connection {named}: {}",
                    atomos_error::said(how)
                ),
            );
        }
        self.known.remove(&peer);
    }

    fn unadmitted(&mut self, why: &Unadmitted) {
        self.journal.say(
            Priority::Notice,
            &BUS_CONNECTION_REFUSED,
            format_args!("the bus refused a connection: {}", atomos_error::said(why)),
        );
    }

    fn accepting(&mut self, (priority, message, line): &Said) {
        self.journal.say(*priority, message, line);
    }

    fn handled(&mut self, broker: &mut Broker, now: Instant) -> ControlFlow<(), Option<Duration>> {
        if broker.reload_asked() && !self.reloading {
            self.reloading = true;
            self.report(&Report::ReloadAsked);
        }
        for name in broker.activations_asked() {
            self.report(&Report::ActivationAsked { name });
        }
        let late: Vec<PeerId> = self
            .known
            .iter()
            .filter(|(_, known)| known.deadline.is_some_and(|deadline| deadline <= now))
            .map(|(peer, _)| *peer)
            .collect();
        for peer in late {
            broker.identify(peer, Err(Unidentified::Late));
        }
        if self.failed {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(
            self.known
                .values()
                .filter_map(|known| known.deadline)
                .min()
                .map(|deadline| deadline.saturating_duration_since(now)),
        )
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::bus::{BUS_CALL_REFUSED, BUS_CONTROLLER_FAILED};
    use atomos_journal::{Journal, Priority};

    /// A stream that keeps each write it is handed apart, as a stream two
    /// processes write keeps each `write(2)`: what comes between two of one
    /// writer's is the other's.
    #[derive(Debug, Default)]
    struct Writes(Vec<Vec<u8>>);

    impl std::io::Write for Writes {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.push(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Writes {
        /// Each write, as text.
        fn texts(&self) -> Vec<String> {
            self.0
                .iter()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                .collect()
        }
    }

    /// Verifies: REQ-PERM-268. Technique: partition -- an entry of one line
    /// and one of two. Oracle: specification -- sd-daemon(3)'s line, its
    /// priority `<N>` before each line's text, the message's name before the
    /// first (decision 0256).
    ///
    /// An entry is one write, its priority, its text and its end together,
    /// so that no line of the launcher's, which writes the same stream,
    /// comes between its parts: journald would read the priority of one and
    /// the text of the other as one line.
    #[test]
    fn an_entry_is_written_whole_in_one_write() {
        let mut writes = Writes::default();
        let journal: &mut dyn Journal = &mut writes;
        journal.say(
            Priority::Notice,
            &BUS_CALL_REFUSED,
            "the bus refused :1.1 (unit a.service, user 1000): not this",
        );
        journal.say(Priority::Error, &BUS_CONTROLLER_FAILED, "one\ntwo");
        assert_eq!(
            writes.texts(),
            [
                "<5>[bus-call-refused] the bus refused :1.1 (unit a.service, user 1000): not \
                 this\n",
                "<3>[bus-controller-failed] one\n<3>two\n",
            ]
        );
    }
}
