// SPDX-License-Identifier: Apache-2.0

//! systemd's manager played on a system bus of the test's own -- atomos's
//! own broker, as the images run it ([`atomos_testkit::bus`]) --, holding
//! its name as systemd does: each call kept with its object, interface,
//! member and arguments -- routed to it by its destination, the name it
//! holds -- and answered as the test says: a job, another job, a refusal,
//! or an answer of another shape. And a system bus held silent
//! ([`Silent`]): a socket where the bus's is, that takes each connection
//! and answers nothing, as a broker that hangs, until the test lets the
//! bus answer on it.

use std::cell::Cell;
use std::os::unix::net::{UnixListener, UnixStream};

use atomos_dbus::address::Address;
use atomos_dbus::message::Message;
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_testkit::bus::{self, Bus, Configuration, Service};
use atomos_testkit::timeout::Timeout;

/// The job the played manager names.
pub(crate) const JOB: &str = "/org/freedesktop/systemd1/job/42";

/// The job the played manager names for [`Answer::Next`]: the one after
/// [`JOB`].
pub(crate) const NEXT: &str = "/org/freedesktop/systemd1/job/43";

/// The error a refusal is, as systemd names one.
pub(crate) const REFUSAL: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.systemd1.TransactionIsDestructive",
);

/// The name systemd's manager holds on the system bus.
const SYSTEMD: &str = "org.freedesktop.systemd1";

/// How the played manager answers a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// With [`JOB`].
    Job,
    /// With [`NEXT`].
    Next,
    /// With the error [`REFUSAL`].
    Refused,
    /// With a string, where a job's path belongs.
    Garbled,
}

/// A call the played manager was made.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Called {
    /// Its object.
    pub(crate) path: String,
    /// Its interface.
    pub(crate) interface: String,
    /// Its member.
    pub(crate) member: String,
    /// Its arguments.
    pub(crate) arguments: Vec<Value>,
}

/// systemd's manager, played on a system bus of its own.
///
/// The fields are dropped in their order: the manager leaves the bus
/// before the bus ends.
pub(crate) struct Manager {
    service: Service,
    bus: Bus,
    /// How many of its calls the test has read.
    read: Cell<usize>,
    /// The connections a [`Silent`] bus took before it answered, held open
    /// and unanswered for as long as the manager is there: each the client
    /// gave up on by its own bound, never by an end of the bus's.
    _held: Vec<UnixStream>,
}

/// The system bus's configuration: its policy lets the test alone own
/// systemd's name, as an image's lets systemd.
fn system() -> Configuration {
    Configuration::system().owning(SYSTEMD)
}

impl Manager {
    /// The manager on a bus of its own, answering its calls by `answers`
    /// in turn and by the last once they are used up.
    pub(crate) fn start(answers: &[Answer]) -> Self {
        Self::on(Bus::configured("manager", system()), answers, Vec::new())
    }

    /// The manager on `bus`, answering as [`Manager::start`] says, `held`
    /// held.
    fn on(bus: Bus, answers: &[Answer], held: Vec<UnixStream>) -> Self {
        let answers = answers.to_vec();
        let mut made = 0_usize;
        let service = Service::start(
            &bus,
            &[ReverseDomainName::standard(Standard::FreeDesktop, SYSTEMD)],
            move |call| {
                let answer = answers
                    .get(made)
                    .or_else(|| answers.last())
                    .copied()
                    .expect("an answer");
                made += 1;
                vec![answered(call, answer)]
            },
        );
        Self {
            service,
            bus,
            read: Cell::new(0),
            _held: held,
        }
    }

    /// Where its bus is, as a D-Bus address.
    pub(crate) fn address(&self) -> String {
        self.bus.address().to_owned()
    }

    /// The next call it was made, within a test's wait for an answer.
    pub(crate) fn called(&self) -> Called {
        let index = self.read.get();
        self.service.changed().awaited(
            &format!("call {} of systemd's manager", index + 1),
            Timeout::Answer.duration(),
            || self.service.calls().len() > index,
        );
        self.read.set(index + 1);
        let call = self
            .service
            .calls()
            .into_iter()
            .nth(index)
            .expect("the call waited for");
        Called {
            path: call.path,
            interface: call.interface.unwrap_or_default(),
            member: call.member,
            arguments: call.body,
        }
    }
}

/// `call` answered by `answer`.
fn answered(call: &Message, answer: Answer) -> Message {
    let job = |job: &str| {
        bus::answer(
            call,
            vec![Value::ObjectPath(
                ObjectPath::read(job).expect("a job's path"),
            )],
        )
    };
    match answer {
        Answer::Job => job(JOB),
        Answer::Next => job(NEXT),
        Answer::Refused => bus::refusal(call, REFUSAL, "refused by the test"),
        Answer::Garbled => bus::answer(call, vec![Value::from("no job")]),
    }
}

/// The system bus held silent: a socket listening where a bus's is, which
/// takes each connection the test asks it to and answers nothing -- no
/// authentication, no greeting --, as a broker that hangs.
pub(crate) struct Silent {
    /// The directory its socket is in, which the bus takes over.
    directory: atomos_syscall_process::temporary::TemporaryDirectory,
    /// Its socket.
    listener: UnixListener,
    /// The connections it took, held open and unanswered.
    held: Vec<UnixStream>,
}

impl Silent {
    /// A socket listening, answering nothing.
    pub(crate) fn start() -> Self {
        let (directory, listener) = bus::listening("silent");
        Self {
            directory,
            listener,
            held: Vec::new(),
        }
    }

    /// Where it is, as a D-Bus address.
    pub(crate) fn address(&self) -> String {
        let socket = self
            .listener
            .local_addr()
            .expect("its address")
            .as_pathname()
            .expect("a path")
            .to_owned();
        Address::of_socket(&socket).to_string()
    }

    /// The next connection a client made, taken and held unanswered, once
    /// it came within a test's wait for a start: how many it took so far.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(crate) fn hold(&mut self) -> usize {
        assert!(
            atomos_testkit::peers::waiting(&self.listener),
            "no connection came within {:?}",
            Timeout::Start.duration()
        );
        let (connection, _) = self.listener.accept().expect("a connection");
        self.held.push(connection);
        self.held.len()
    }

    /// The bus answering on its socket from now on, systemd's manager on it
    /// answering by `answers`: a connection queued meanwhile is the bus's,
    /// and those held stay unanswered.
    pub(crate) fn answering(self, answers: &[Answer]) -> Manager {
        let Self {
            directory,
            listener,
            held,
        } = self;
        Manager::on(
            Bus::serving(directory, listener.into(), system()),
            answers,
            held,
        )
    }
}
