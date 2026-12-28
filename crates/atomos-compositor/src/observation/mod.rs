// SPDX-License-Identifier: GPL-3.0-or-later

//! The observation (the session road, D-20261227-1526-4; roadmap M22.709):
//! what the person's session shows, as the compositor sees it, told to the
//! test agent alone, so that the agent drives the session as a person
//! drives it -- typing through the kernel -- and knows what came of it
//! without looking at a picture or asking twice.
//!
//! The interface is `de.ts13.atomos.Compositor.Observation`, Varlink
//! (decision 0136): its one method, `Observe`, called with `more`, is
//! answered with the session as it is, then with each change, an event a
//! reply (`atomos_compositor_interface::observation`, the one definition
//! the agent's driver reads). It is **read-only**: no call on it changes
//! the session or starts a program; the service interface
//! (`org.varlink.service`) says what it is, and any other method is
//! refused.
//!
//! **Served only where declared, only to the agent** ([`admission`]): a
//! desktop's compositor binds its socket in its own runtime directory only
//! where the machine's test fitting lays the road's marker, and admits
//! root in the unit it names alone; every other connection is closed
//! unread.
//!
//! **What it tells is what the compositor holds at the end of each turn**
//! ([`Seen`]), compared with what it told last ([`Seen::changes_from`]):
//! the windows of the applications placed on the screen, each with its
//! application's id, its client's unit and its place on each output; the
//! configure each last acknowledged; what has the keyboard; whether the
//! session is locked; the overview, open or not, and whether its search
//! has the keyboard -- the overview's component gives its search entry the
//! keys from the moment it shows (`atomos-shell`'s overview); and whether
//! the compositor is idle: no configure waits for its client, nothing
//! moves, and no frame is wanted or on its way to the screen. A window's
//! first frame is the one event no turn's state holds: each frame carries
//! the windows it draws, and as it is presented the first that drew each
//! is said, with the time the display began to show it
//! ([`Observation::presented`]). An input device the session took is the
//! other: said by its event node alone, once logind answered the
//! compositor's `TakeDevice` for it, to the observers observing then, so
//! that the agent types on a device of its own only once its keys reach
//! the session ([`Observation::attached`]).
//!
//! **Bounded:** each message at `LIMIT` bytes, at most [`OBSERVERS_MOST`]
//! observers at once, and at most [`QUEUED_MOST`] bytes queued for one: an
//! observer that reads too little is given up, so that what waits for it
//! stays bounded, and the session never waits for anybody.

pub mod admission;

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use atomos_compositor_interface::observation::{
    self as wire, Acknowledgement, Event, Focus, LIMIT, MONOTONIC, Overview, Presentation, Window,
};
use atomos_journal::Priority;
use atomos_journal::message::compositor::{
    COMPOSITOR_OBSERVER_GIVEN_UP, COMPOSITOR_OBSERVER_GONE, COMPOSITOR_OBSERVER_NOT_ACCEPTED,
    COMPOSITOR_OBSERVER_REFUSED,
};
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Message, Reply};
use atomos_varlink::service::{Failure, Info, Interface};

use admission::Agent;

/// The interface, declared by its description, which is checked as the
/// compositor is compiled to declare the name it is served by.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Compositor", "Observation"),
    wire::DESCRIPTION,
);

/// The most observers served at once: the agent's driver keeps one, and a
/// test that looks while it drives a second.
pub const OBSERVERS_MOST: usize = 4;

/// The most bytes queued for an observer that it has not read: more
/// events than a session changes in seconds.
pub const QUEUED_MOST: usize = 64 * LIMIT;

/// The calls an observer is answered in one turn of the loop at most.
pub const ANSWERED_MOST: usize = 16;

/// The session as the compositor holds it at the end of a turn: what an
/// observer is told, and told again where it changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The applications' windows placed on the screen, by their numbers.
    pub windows: BTreeMap<u32, Window>,
    /// The configure each window's client last acknowledged, by the
    /// window's number.
    pub acknowledged: BTreeMap<u32, Acknowledgement>,
    /// What has the keyboard.
    pub focus: Focus,
    /// Whether the session is locked.
    pub locked: bool,
    /// The overview.
    pub overview: Overview,
    /// Whether the compositor is idle.
    pub idle: bool,
}

impl Default for Seen {
    /// Nothing: no window, nothing focused, unlocked, the overview shut,
    /// and busy -- what an observer is told first replaces it.
    fn default() -> Self {
        Self {
            windows: BTreeMap::new(),
            acknowledged: BTreeMap::new(),
            focus: Focus::Nothing,
            locked: false,
            overview: Overview {
                open: false,
                search_focused: false,
            },
            idle: false,
        }
    }
}

impl Seen {
    /// What an observer that knows nothing yet is told of it: each window
    /// mapped, by its number, and the configure each last acknowledged,
    /// then the focus, the lock, the overview and whether the compositor is
    /// idle.
    #[must_use]
    pub fn told_whole(&self) -> Vec<Event> {
        self.windows
            .values()
            .cloned()
            .map(Event::Mapped)
            .chain(self.acknowledged.values().copied().map(Event::Acknowledged))
            .chain([
                Event::Focus(self.focus.clone()),
                Event::Locked(self.locked),
                Event::Overview(self.overview),
                Event::Idle(self.idle),
            ])
            .collect()
    }

    /// What takes an observer told `before` to this: each window gone
    /// unmapped; the lock and the overview where they changed, which cover
    /// the windows and give way to them, before the windows they uncover;
    /// each new window mapped, each whose place, application or unit
    /// changed placed anew, each configure acknowledged since; the focus
    /// where it changed, and whether the compositor is idle last, which
    /// follows from the rest.
    #[must_use]
    pub fn changes_from(&self, before: &Self) -> Vec<Event> {
        let mut events: Vec<Event> = before
            .windows
            .keys()
            .filter(|number| !self.windows.contains_key(number))
            .map(|number| Event::Unmapped(*number))
            .collect();
        if self.locked != before.locked {
            events.push(Event::Locked(self.locked));
        }
        if self.overview != before.overview {
            events.push(Event::Overview(self.overview));
        }
        for (number, window) in &self.windows {
            match before.windows.get(number) {
                None => events.push(Event::Mapped(window.clone())),
                Some(was) if was != window => events.push(Event::Placed(window.clone())),
                Some(_) => {}
            }
        }
        events.extend(
            self.acknowledged
                .iter()
                .filter(|(number, acknowledged)| {
                    before.acknowledged.get(number) != Some(acknowledged)
                })
                .map(|(_, acknowledged)| Event::Acknowledged(*acknowledged)),
        );
        if self.focus != before.focus {
            events.push(Event::Focus(self.focus.clone()));
        }
        if self.idle != before.idle {
            events.push(Event::Idle(self.idle));
        }
        events
    }
}

/// What came of reading or telling an observer: an entry for the journal,
/// a message of the compositor's catalogue, where there is one.
pub type Said = Option<atomos_journal::Said>;

/// One observer's connection.
#[derive(Debug)]
struct Observer {
    /// Its number, by which the loop reads it.
    number: u64,
    connection: Connection,
    /// Whether it asked `Observe`, and is told each change.
    observing: bool,
    /// Its process, as the admission numbered it: for the journal.
    pid: u32,
}

/// The observation a desktop's compositor serves where the road is
/// declared: its listening socket, its observers, what it told them last,
/// and the windows whose first frame was drawn or is to be said.
#[derive(Debug)]
pub struct Observation {
    listener: UnixListener,
    /// Where it is bound, removed as it goes.
    path: PathBuf,
    /// The one unit that may observe.
    agent: Agent,
    observers: Vec<Observer>,
    /// The number the next observer is given.
    next: u64,
    /// What every observer was told last.
    seen: Seen,
    /// The windows whose first frame was presented: never said again.
    drawn: BTreeSet<u32>,
    /// The unit of each window's client, by the window's number, read
    /// once it is told.
    units: BTreeMap<u32, String>,
    /// The first frames presented since the last turn's telling.
    presented: Vec<Presentation>,
    /// The event nodes of the input devices the session took since the
    /// last turn's telling.
    attached: Vec<String>,
}

/// Why the observation could not be served.
#[derive(Debug, thiserror::Error)]
#[error("the observation's socket could not be bound at {}", path.display())]
pub struct Unbound {
    /// Where.
    path: PathBuf,
    /// Why not.
    #[source]
    source: std::io::Error,
}

impl Observation {
    /// Serves the observation to `agent` in `directory`, the compositor's
    /// runtime directory: its socket bound there by the interface's name,
    /// one a compositor before it left there taken away first -- the
    /// directory is the compositor's own.
    ///
    /// # Errors
    ///
    /// [`Unbound`] where the socket cannot be bound.
    pub fn listen(directory: &Path, agent: Agent) -> Result<Self, Unbound> {
        let path = directory.join(wire::INTERFACE);
        let unbound = |source| Unbound {
            path: path.clone(),
            source,
        };
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(unbound(error)),
        }
        let listener = UnixListener::bind(&path).map_err(unbound)?;
        listener.set_nonblocking(true).map_err(unbound)?;
        Ok(Self {
            listener,
            path,
            agent,
            observers: Vec::new(),
            next: 0,
            seen: Seen::default(),
            drawn: BTreeSet::new(),
            units: BTreeMap::new(),
            presented: Vec::new(),
            attached: Vec::new(),
        })
    }

    /// Where it listens.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The one unit that may observe.
    #[must_use]
    pub const fn agent(&self) -> &Agent {
        &self.agent
    }

    /// A duplicate of the listening socket, for the loop to watch.
    ///
    /// # Errors
    ///
    /// When it cannot be duplicated.
    pub fn listening(&self) -> Result<OwnedFd, std::io::Error> {
        self.listener.as_fd().try_clone_to_owned()
    }

    /// Takes every connection waiting: each judged by `judged` before a
    /// byte of it is read -- on a machine [`admission::admitted`] of
    /// [`Observation::agent`] --, and served or closed unread. Each served
    /// is returned by its number, for the loop to watch
    /// ([`Observation::descriptor`], [`Observation::read`]); each refused
    /// said.
    pub fn accept(
        &mut self,
        judged: impl Fn(&UnixStream) -> Result<u32, admission::Refused>,
    ) -> (Vec<u64>, Vec<atomos_journal::Said>) {
        let mut served = Vec::new();
        let mut said = Vec::new();
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => match self.admit(stream, &judged) {
                    Ok(watched) => served.push(watched),
                    Err(line) => said.push(line),
                },
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    said.push((
                        Priority::Warning,
                        &COMPOSITOR_OBSERVER_NOT_ACCEPTED,
                        format!(
                            "an observer's connection was not accepted: {}",
                            atomos_error::said(&error)
                        ),
                    ));
                    break;
                }
            }
        }
        (served, said)
    }

    /// `stream` judged, and served where it may observe and there is room.
    fn admit(
        &mut self,
        stream: UnixStream,
        judged: impl Fn(&UnixStream) -> Result<u32, admission::Refused>,
    ) -> Result<u64, atomos_journal::Said> {
        let refused = |why: String| {
            (
                Priority::Notice,
                &COMPOSITOR_OBSERVER_REFUSED,
                format!("an observer is refused, its connection closed unread: {why}"),
            )
        };
        let pid = judged(&stream).map_err(|refusal| refused(atomos_error::said(&refusal)))?;
        if self.observers.len() == OBSERVERS_MOST {
            return Err(refused(format!(
                "process {pid} of the test agent's unit would be one more than the \
                 {OBSERVERS_MOST} served at once"
            )));
        }
        let number = self.next;
        self.next = self.next.wrapping_add(1);
        self.observers.push(Observer {
            number,
            connection: Connection::new(stream, LIMIT, Descriptors::Refused),
            observing: false,
            pid,
        });
        Ok(number)
    }

    /// A duplicate of the socket of the observer numbered `number`, for
    /// the loop to watch: none where it is not served.
    ///
    /// # Errors
    ///
    /// When it cannot be duplicated.
    #[must_use]
    pub fn descriptor(&self, number: u64) -> Option<Result<OwnedFd, std::io::Error>> {
        self.observers
            .iter()
            .find(|observer| observer.number == number)
            .map(|observer| observer.connection.as_fd().try_clone_to_owned())
    }

    /// Whether the observer numbered `number` is still served.
    #[must_use]
    pub fn serves(&self, number: u64) -> bool {
        self.observers
            .iter()
            .any(|observer| observer.number == number)
    }

    /// How many observers are served.
    #[must_use]
    pub fn observers(&self) -> usize {
        self.observers.len()
    }

    /// Reads what the observer numbered `number` asked, and answers it:
    /// `Observe` with `more` by the session as it is, the service
    /// interface by what the service is, anything else refused. An
    /// observer whose connection ended or failed, that said what is no
    /// call, or that reads too little, is given up and said.
    pub fn read(&mut self, number: u64) -> Said {
        let index = self
            .observers
            .iter()
            .position(|observer| observer.number == number)?;
        let observer = &mut self.observers[index];
        let mut answered = 0;
        let ended = loop {
            // An observer that asks faster than it is answered holds up no
            // turn: what it asked beyond its share waits for the next.
            if answered == ANSWERED_MOST {
                break flushed(observer);
            }
            match observer.connection.received() {
                Ok(Some(received)) => {
                    answer(observer, received.message, &self.seen);
                    answered += 1;
                }
                Ok(None) => match observer.connection.fill() {
                    Ok(Filled::Read) => {}
                    Ok(Filled::Waiting) => break flushed(observer),
                    Ok(Filled::Ended) => break Some("it ended its connection".to_owned()),
                    Err(error) => break Some(atomos_error::said(&error)),
                },
                Err(error) => break Some(atomos_error::said(&error)),
            }
        };
        let why = ended?;
        let gone = self.observers.remove(index);
        ended_with(&gone);
        Some((
            Priority::Info,
            &COMPOSITOR_OBSERVER_GONE,
            format!("the observer, process {}, is gone: {why}", gone.pid),
        ))
    }

    /// The observer numbered `number` given up because of `why`: its
    /// connection ended, and said. Nothing where it is not served.
    pub fn give_up(&mut self, number: u64, why: &str) -> Said {
        let index = self
            .observers
            .iter()
            .position(|observer| observer.number == number)?;
        let gone = self.observers.remove(index);
        ended_with(&gone);
        Some((
            Priority::Warning,
            &COMPOSITOR_OBSERVER_GIVEN_UP,
            format!("the observer, process {}, is given up: {why}", gone.pid),
        ))
    }

    /// The windows `drawn`, by their numbers, drawn in a frame presented
    /// at `at_us`, in microseconds of the monotonic clock: those drawn for
    /// the first time said with the next turn's changes, after their
    /// mapping, and never again.
    pub fn presented(&mut self, drawn: impl IntoIterator<Item = u32>, at_us: i64) {
        let nanoseconds_at = u64::try_from(at_us).unwrap_or(0).saturating_mul(1000);
        let first: Vec<u32> = drawn
            .into_iter()
            .filter(|number| self.drawn.insert(*number))
            .collect();
        self.presented
            .extend(first.into_iter().map(|number| Presentation {
                number,
                seconds: nanoseconds_at / 1_000_000_000,
                nanoseconds: u32::try_from(nanoseconds_at % 1_000_000_000).unwrap_or(0),
                clock: MONOTONIC,
            }));
    }

    /// The input device of the event node `node` (`event5`) taken by the
    /// session -- logind answered the compositor's `TakeDevice` for it --:
    /// said with the next turn's changes to the observers observing then,
    /// and to nobody else -- never to one admitted later, nor in the
    /// session as it is. Named by its node alone, nothing of what is typed
    /// on it; a name over the interface's bound is never said.
    pub fn attached(&mut self, node: String) {
        if wire::bounded(&node) {
            self.attached.push(node);
        }
    }

    /// The unit of the client of the window numbered `number`: the one
    /// `told` names the first time it names one, and the same after, for
    /// as long as the window is there -- a client's process keeps its
    /// unit; asked again while it named none.
    pub fn unit(&mut self, number: u32, told: impl FnOnce() -> Option<String>) -> Option<String> {
        if let Some(unit) = self.units.get(&number) {
            return Some(unit.clone());
        }
        let unit = told()?;
        self.units.insert(number, unit.clone());
        Some(unit)
    }

    /// Tells every observer what changed since it was told last -- the
    /// session as `seen` now holds it, then the first frames presented
    /// since, then the input devices taken since -- and sends what is
    /// queued; gives up each observer that
    /// reads too little or whose connection failed, said.
    pub fn tell(&mut self, seen: Seen) -> Vec<atomos_journal::Said> {
        // A window gone is forgotten as drawn: its number is never given
        // again within the session, and its memory stays bounded by the
        // windows there are.
        self.drawn
            .retain(|number| seen.windows.contains_key(number));
        self.units
            .retain(|number, _| seen.windows.contains_key(number));
        let mut events = seen.changes_from(&self.seen);
        events.extend(
            std::mem::take(&mut self.presented)
                .into_iter()
                .filter(|presented| seen.windows.contains_key(&presented.number))
                .map(Event::Presented),
        );
        events.extend(
            std::mem::take(&mut self.attached)
                .into_iter()
                .map(Event::Attached),
        );
        self.seen = seen;
        let mut said = Vec::new();
        let mut index = 0;
        while index < self.observers.len() {
            let observer = &mut self.observers[index];
            if observer.observing {
                for event in &events {
                    send(&mut observer.connection, event);
                }
            }
            match flushed(observer) {
                None => index += 1,
                Some(why) => {
                    let gone = self.observers.remove(index);
                    ended_with(&gone);
                    said.push((
                        Priority::Warning,
                        &COMPOSITOR_OBSERVER_GIVEN_UP,
                        format!("the observer, process {}, is given up: {why}", gone.pid),
                    ));
                }
            }
        }
        said
    }
}

impl Drop for Observation {
    /// Its socket's name taken away with it: nothing is served there any
    /// more.
    fn drop(&mut self) {
        let _gone = std::fs::remove_file(&self.path);
    }
}

/// `gone`'s connection ended both ways, so that its peer reads the end at
/// once and the loop's copy of its socket is read as ended -- though the
/// copy keeps the socket open. A socket the kernel will not shut down is
/// closed with its last copy all the same.
fn ended_with(gone: &Observer) {
    let _closed_anyway =
        atomos_syscall::net::shutdown(gone.connection.as_fd(), atomos_syscall::net::Shutdown::Both);
}

/// `event` sent on `connection`, a reply that continues.
fn send(connection: &mut Connection, event: &Event) {
    let reply = Reply {
        parameters: event.parameters(),
        continues: true,
        error: None,
    };
    connection.send(&reply.json(), Vec::new());
}

/// What `observer` is answered for `message`, `seen` the session as it was
/// told last: queued.
fn answer(observer: &mut Observer, message: Message, seen: &Seen) {
    let Message::Call(call) = message else {
        // A reply where only calls come: answered by nothing, and the
        // observer reads on.
        return;
    };
    let info = Info {
        vendor: "atomos".to_owned(),
        product: "atomos-compositor".to_owned(),
        version: atomos_version::STATED.to_owned(),
        url: env!("CARGO_PKG_REPOSITORY").to_owned(),
        interfaces: vec![DEFINITION],
    };
    let reply = if call.method == wire::OBSERVE {
        if !call.more {
            Some(Failure::ExpectedMore.reply())
        } else if observer.observing {
            // Asked twice: it is told already, and goes on being told.
            None
        } else {
            observer.observing = true;
            for event in seen.told_whole() {
                send(&mut observer.connection, &event);
            }
            None
        }
    } else {
        Some(
            info.answer(&call)
                .unwrap_or_else(|| Failure::MethodNotFound(call.method.clone()).reply()),
        )
    };
    if let Some(reply) = reply.filter(|_| !call.oneway) {
        observer.connection.send(&reply.json(), Vec::new());
    }
}

/// Sends what is queued for `observer` as far as its socket takes it: why
/// it is to be given up, where it is -- its socket failed, or more than
/// [`QUEUED_MOST`] bytes wait still.
fn flushed(observer: &mut Observer) -> Option<String> {
    if let Err(error) = observer.connection.flush() {
        return Some(atomos_error::said(&error));
    }
    let queued = observer.connection.queued();
    (queued > QUEUED_MOST)
        .then(|| format!("it left {queued} bytes unread, more than {QUEUED_MOST}"))
}

#[cfg(test)]
mod tests;
