// SPDX-License-Identifier: GPL-3.0-or-later

//! How long the person has been away, as the compositor counts it
//! (decision 0215): the standard `ext-idle-notify-v1` protocol, one
//! notification per phase ([`crate::idle`]), each asked for with the
//! phase's delay and answered `idled` when the seat had no input for that
//! long, and `resumed` at the next.
//!
//! - **The standard, not a private interface.** GNOME asks Mutter's
//!   `org.gnome.Mutter.IdleMonitor` on D-Bus; `ext-idle-notify-v1` is the
//!   staging protocol of wayland-protocols that every compositor beside
//!   it serves, and the compositor serves it to the settings daemon alone
//!   (roadmap M22.71, rulebook R22.34).
//! - **The window's inhibitors are the compositor's.** A notification
//!   asked by `get_idle_notification` never goes idle while a visible
//!   surface holds `zwp_idle_inhibitor_v1` -- a playing video in a
//!   browser -- so those need nothing of the daemon; logind's inhibitors,
//!   which the compositor does not know, are the policy's.
//! - **Nothing polls.** The daemon waits on the connection's descriptor
//!   with everything else; while the person types, nothing reaches it.
//! - **Every wait is bounded**: the first round trip, which finds the seat
//!   and the notifier, waits [`FIRST_ANSWER`] at most -- a compositor that
//!   does not answer is reported, never waited for without end.

use std::collections::BTreeMap;
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_lookup::Members;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_wayland_protocols::ext_idle_notify::client::ext_idle_notification_v1::{
    self, ExtIdleNotificationV1,
};
use atomos_wayland_protocols::ext_idle_notify::client::ext_idle_notifier_v1::ExtIdleNotifierV1;
use wayland_client::backend::{ObjectId, ReadEventsGuard};
use wayland_client::protocol::{wl_callback, wl_registry, wl_seat};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle};

use crate::idle::{Delays, Phase};

/// How long the compositor's first answer is waited for.
pub const FIRST_ANSWER: Duration = Duration::from_secs(5);

atomos_error::error! {
    /// Why the compositor's count could not be had.
    #[derive(Debug)]
    pub enum Error {
        /// The connection handed could not be taken up.
        #[error("the compositor's connection could not be taken up")]
        Connect(#[from] wayland_client::ConnectError),
        /// The connection failed.
        #[error("the connection to the compositor failed")]
        Wayland(#[from] wayland_client::backend::WaylandError),
        /// What the compositor sent could not be dispatched.
        #[error("what the compositor sent could not be dispatched")]
        Dispatch(#[from] wayland_client::DispatchError),
        /// The compositor did not answer in time.
        #[error("the compositor did not answer within {0:?}")]
        TimedOut(Duration),
        /// The wait on its socket failed.
        #[error("the wait on the compositor's socket failed")]
        Wait(#[from] atomos_syscall_process::Errno),
        /// The compositor offers no seat, or no idle notifier.
        #[error("the compositor offers no {0}")]
        Missing(&'static str),
    }
}

/// What the compositor said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// The phase's delay passed with no input.
    Idled(Phase),
    /// Input came again after a phase had gone idle.
    Resumed,
}

/// What the event queue gathers.
#[derive(Default)]
struct Gathered {
    heard: Vec<Heard>,
    /// The notifications gone idle and not yet resumed: a set asked, never
    /// walked, since an object's identifier has no order.
    idle: Members<ObjectId>,
    seat: Option<(u32, u32)>,
    notifier: Option<(u32, u32)>,
    synced: bool,
}

/// The notifications gone idle written by their count alone: their
/// identifiers have no order to be written in.
impl fmt::Debug for Gathered {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Gathered")
            .field("heard", &self.heard)
            .field("idle", &self.idle.len())
            .field("seat", &self.seat)
            .field("notifier", &self.notifier)
            .field("synced", &self.synced)
            .finish()
    }
}

/// The compositor's count, one notification per phase due.
#[derive(Debug)]
pub struct Idling {
    connection: Connection,
    queue: EventQueue<Gathered>,
    gathered: Gathered,
    seat: wl_seat::WlSeat,
    notifier: ExtIdleNotifierV1,
    asked: BTreeMap<Phase, (Duration, ExtIdleNotificationV1)>,
    /// Notifications let go of while idle, kept until they resume: the
    /// protocol says `resumed` only to a notification that went idle, so
    /// that the person's return would otherwise be heard by none.
    parked: Vec<ExtIdleNotificationV1>,
}

impl Idling {
    /// The count of the compositor at the other end of `stream`: the
    /// connection it made for the daemon and handed it (R22.34), never the
    /// public display.
    ///
    /// # Errors
    ///
    /// [`Error`] for what failed first.
    pub fn over(stream: UnixStream) -> Result<Self, Error> {
        Self::on(Connection::from_socket(stream)?)
    }

    /// The count on `connection`: its seat and notifier found within
    /// [`FIRST_ANSWER`].
    fn on(connection: Connection) -> Result<Self, Error> {
        let mut queue = connection.new_event_queue();
        let handle = queue.handle();
        let display = connection.display();
        let registry = display.get_registry(&handle, ());
        display.sync(&handle, ());
        let mut gathered = Gathered::default();
        let deadline = Instant::now() + FIRST_ANSWER;
        while !gathered.synced {
            Self::pump(&connection, &mut queue, &mut gathered, Some(deadline))?;
        }
        let (name, version) = gathered.seat.ok_or(Error::Missing("seat"))?;
        let seat = registry.bind::<wl_seat::WlSeat, _, _>(name, version.min(1), &handle, Silent);
        let (name, version) = gathered
            .notifier
            .ok_or(Error::Missing("ext_idle_notifier_v1"))?;
        let notifier =
            registry.bind::<ExtIdleNotifierV1, _, _>(name, version.min(1), &handle, Silent);
        connection.flush()?;
        Ok(Self {
            connection,
            queue,
            gathered,
            seat,
            notifier,
            asked: BTreeMap::new(),
            parked: Vec::new(),
        })
    }

    /// Reads what is there -- waiting until `deadline` for something where
    /// it is set -- and dispatches it.
    fn pump(
        connection: &Connection,
        queue: &mut EventQueue<Gathered>,
        gathered: &mut Gathered,
        deadline: Option<Instant>,
    ) -> Result<(), Error> {
        connection.flush()?;
        // The pure-Rust backend always lets a read be prepared; libwayland
        // does not while events another thread read wait in a queue, which
        // the dispatch below empties.
        queue
            .prepare_read()
            .map_or(Ok(()), |guard| Self::read(guard, deadline))?;
        queue.dispatch_pending(gathered)?;
        Ok(())
    }

    /// Reads what is on the socket into the queues, waiting until
    /// `deadline` for something where it is set.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn read(guard: ReadEventsGuard, deadline: Option<Instant>) -> Result<(), Error> {
        if let Some(deadline) = deadline {
            let timeout = Timespec::from(deadline.saturating_duration_since(Instant::now()));
            let ready = atomos_syscall::event::poll(
                &mut [PollFd::new(&guard.connection_fd(), PollFlags::IN)],
                Some(&timeout),
            )?;
            if ready == 0 {
                return Err(Error::TimedOut(FIRST_ANSWER));
            }
        }
        match guard.read() {
            Ok(_) => Ok(()),
            Err(wayland_client::backend::WaylandError::Io(error))
                if error.kind() == std::io::ErrorKind::WouldBlock =>
            {
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    /// The notifications asked for anew where `delays` differ from those
    /// asked: a phase no longer due let go, a new one or one whose delay
    /// moved asked for now -- and counting from now -- and the rest left
    /// counting as they were.
    ///
    /// # Errors
    ///
    /// [`Error::Wayland`] where the requests could not be sent.
    pub fn ask(&mut self, delays: &Delays) -> Result<(), Error> {
        let handle: QueueHandle<Gathered> = self.queue.handle();
        for phase in Phase::ALL {
            let wanted = delays.of(phase);
            let had = self.asked.get(&phase).map(|(delay, _)| *delay);
            if wanted == had {
                continue;
            }
            if let Some((_, notification)) = self.asked.remove(&phase) {
                if self.gathered.idle.contains(&notification.id()) {
                    self.parked.push(notification);
                } else {
                    notification.destroy();
                }
            }
            if let Some(delay) = wanted {
                let milliseconds = u32::try_from(delay.as_millis()).unwrap_or(u32::MAX);
                let notification =
                    self.notifier
                        .get_idle_notification(milliseconds, &self.seat, &handle, phase);
                self.asked.insert(phase, (delay, notification));
            }
        }
        self.connection.flush()?;
        Ok(())
    }

    /// Every notification let go of and asked for anew with `delays`,
    /// counting from now: after a sleep, whatever went idle before it.
    ///
    /// # Errors
    ///
    /// As [`Idling::ask`].
    pub fn restart(&mut self, delays: &Delays) -> Result<(), Error> {
        for (_, (_, notification)) in std::mem::take(&mut self.asked) {
            notification.destroy();
        }
        for notification in self.parked.drain(..) {
            notification.destroy();
        }
        self.gathered.idle.clear();
        self.ask(delays)
    }

    /// What the compositor said since last asked, read without waiting.
    ///
    /// # Errors
    ///
    /// [`Error`] where the connection failed: the compositor is gone.
    pub fn heard(&mut self) -> Result<Vec<Heard>, Error> {
        Self::pump(&self.connection, &mut self.queue, &mut self.gathered, None)?;
        let idle = &self.gathered.idle;
        self.parked.retain(|notification| {
            let waiting = idle.contains(&notification.id());
            if !waiting {
                notification.destroy();
            }
            waiting
        });
        self.connection.flush()?;
        Ok(std::mem::take(&mut self.gathered.heard))
    }

    /// The delays the notifications were asked with, by phase.
    #[must_use]
    pub fn asked(&self) -> Vec<(Phase, Duration)> {
        self.asked
            .iter()
            .map(|(phase, (delay, _))| (*phase, *delay))
            .collect()
    }
}

impl AsFd for Idling {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.connection.as_fd()
    }
}

impl Dispatch<wl_registry::WlRegistry, ()> for Gathered {
    fn event(
        gathered: &mut Self,
        _: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            match interface.as_str() {
                "wl_seat" if gathered.seat.is_none() => gathered.seat = Some((name, version)),
                "ext_idle_notifier_v1" => gathered.notifier = Some((name, version)),
                _ => {}
            }
        }
    }
}

impl Dispatch<wl_callback::WlCallback, ()> for Gathered {
    fn event(
        gathered: &mut Self,
        _: &wl_callback::WlCallback,
        _: wl_callback::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        gathered.synced = true;
    }
}

/// The data of an object whose events the daemon does not follow: the
/// seat, whose capabilities and name the compositor counts by, and the
/// notifier, which has no events.
#[derive(Debug, Clone, Copy)]
struct Silent;

impl<I: Proxy> Dispatch<I, Silent> for Gathered {
    fn event(_: &mut Self, _: &I, _: I::Event, _: &Silent, _: &Connection, _: &QueueHandle<Self>) {}
}

impl Dispatch<ExtIdleNotificationV1, Phase> for Gathered {
    fn event(
        gathered: &mut Self,
        notification: &ExtIdleNotificationV1,
        event: ext_idle_notification_v1::Event,
        phase: &Phase,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        // Version 1, as bound, has two events: idled, and resumed.
        if matches!(event, ext_idle_notification_v1::Event::Idled) {
            gathered.idle.insert(notification.id());
            gathered.heard.push(Heard::Idled(*phase));
        } else {
            gathered.idle.remove(&notification.id());
            gathered.heard.push(Heard::Resumed);
        }
    }
}
