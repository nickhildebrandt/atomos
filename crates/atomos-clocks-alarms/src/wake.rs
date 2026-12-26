// SPDX-License-Identifier: GPL-3.0-or-later

//! The wake the service asks the system for (decision 0138): the one
//! instant of the boot clock its schedule needs the machine awake at,
//! asked of the broker `atomos-wake`, which alone may set the kernel's
//! alarm timer that wakes a suspended machine.
//!
//! The broker's protocol, as the decision gives it: over a `SOCK_SEQPACKET`
//! connection to `/run/atomos-wake/socket`, one message of eight bytes, a
//! little-endian `u64` of nanoseconds of `CLOCK_BOOTTIME` -- nought for no
//! wake -- answered by one byte, nought where it was taken. A wake is held
//! for as long as the connection is. The service connects when it first
//! needs a wake and keeps the connection for as long as it runs, asking
//! for no wake by nought, so that a burst of changes makes no burst of
//! connections; it sends at most one message every [`GAP`], the latest
//! wake wanted, within the broker's bound of 60 a minute. A broker that
//! ends the connection -- restarted, or refusing -- is asked again
//! [`RETRY`] later, for the wake wanted then; one that is not there at all
//! -- a machine without it -- is said to the journal once, and alarms then
//! ring only while the machine is awake.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::message::clocks_alarms::ALARMS_WAKE_NOT_HELD;
use gio::prelude::*;

/// Where the broker listens.
pub const SOCKET: &str = "/run/atomos-wake/socket";

/// How long after the broker ended a connection the wake is asked again:
/// a broker restarted is back by then, and one that ends every connection
/// -- for a person asking too often -- is asked a dozen times a minute at
/// most, within its own bound.
pub const RETRY: Duration = Duration::from_secs(5);

/// The least time between two messages: 60 a minute at most, the broker's
/// bound on a connection.
pub const GAP: Duration = Duration::from_secs(1);

/// The longest wait between two tries to reach a broker that is not
/// there: the wait starts at [`RETRY`] and doubles with each try that
/// fails, up to this -- a broker restarted is reached within seconds, and
/// a machine without one is not woken every few seconds to look.
pub const RETRY_LIMIT: Duration = Duration::from_secs(320);

/// What the broker answers where it took the message.
const TAKEN: u8 = 0;

/// The message asking for a wake at `at`, or for none.
#[must_use]
pub fn message(at: Option<Duration>) -> [u8; 8] {
    let nanoseconds = at.map_or(0, |at| {
        u64::try_from(at.as_nanos()).unwrap_or(u64::MAX).max(1)
    });
    nanoseconds.to_le_bytes()
}

/// The connection and what was last asked over it.
#[derive(Debug)]
struct Connected {
    /// The socket.
    socket: gio::Socket,
    /// The watch on its answers and its end.
    watch: glib::Source,
    /// The wake the connection holds: the last one asked over it.
    held: Option<Duration>,
}

impl Drop for Connected {
    fn drop(&mut self) {
        self.watch.destroy();
        let _ = self.socket.close();
    }
}

/// The service's asking for a wake.
#[derive(Debug)]
pub struct Waker {
    /// Where the broker listens.
    socket: PathBuf,
    /// The connection, once a wake was needed.
    connected: RefCell<Option<Connected>>,
    /// The wake the schedule wants: what the next message asks.
    wanted: Cell<Option<Duration>>,
    /// The instant before which no message goes: [`GAP`] after the last
    /// one, [`RETRY`] after the broker ended a connection.
    quiet_until: Cell<Option<Instant>>,
    /// Whether a later sending is arranged already.
    arranged: Cell<bool>,
    /// Whether the broker's absence was said already.
    absence_said: Cell<bool>,
    /// How long after the next try that fails to reach the broker it is
    /// tried again: [`RETRY`], doubled with each such try up to
    /// [`RETRY_LIMIT`].
    backoff: Cell<Duration>,
    /// The answers the broker gave, the latest last: what a test reads.
    answers: RefCell<Vec<u8>>,
}

impl Waker {
    /// A waker that asks the broker at `socket`.
    #[must_use]
    pub fn new(socket: &Path) -> Rc<Self> {
        Rc::new(Self {
            socket: socket.to_owned(),
            connected: RefCell::new(None),
            wanted: Cell::new(None),
            quiet_until: Cell::new(None),
            arranged: Cell::new(false),
            absence_said: Cell::new(false),
            backoff: Cell::new(RETRY),
            answers: RefCell::new(Vec::new()),
        })
    }

    /// Asks for a wake at `at`, or for none: now, or where a message went
    /// out less than [`GAP`] ago -- or the broker ended a connection less
    /// than [`RETRY`] ago -- once that time passed, whatever is wanted
    /// then. The wake held already is not asked again.
    pub fn ask(self: &Rc<Self>, at: Option<Duration>) {
        self.wanted.set(at);
        self.send();
    }

    /// Whether a connection is held.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.borrow().is_some()
    }

    /// The answers the broker gave.
    #[must_use]
    pub fn answers(&self) -> Vec<u8> {
        self.answers.borrow().clone()
    }

    /// Sends the wake wanted where it is not held, connecting where there
    /// is no connection and a wake is wanted -- unless the quiet time
    /// runs, after which it is sent.
    fn send(self: &Rc<Self>) {
        if self.arranged.get() {
            return;
        }
        let at = self.wanted.get();
        let held = self
            .connected
            .borrow()
            .as_ref()
            .map(|connected| connected.held);
        if held.map_or(at.is_none(), |held| held == at) {
            return;
        }
        let now = Instant::now();
        if let Some(until) = self.quiet_until.get()
            && until > now
        {
            self.arrange(until.duration_since(now));
            return;
        }
        self.quiet_until.set(now.checked_add(GAP));
        if held.is_none() {
            match connect(&self.socket) {
                Ok(socket) => {
                    let watch = self.watched(&socket);
                    self.connected.replace(Some(Connected {
                        socket,
                        watch,
                        held: None,
                    }));
                    self.absence_said.set(false);
                    self.backoff.set(RETRY);
                }
                Err(error) => {
                    if !self.absence_said.replace(true) {
                        atomos_journal::say(
                            Priority::Notice,
                            &ALARMS_WAKE_NOT_HELD,
                            format_args!(
                                "the wake broker could not be reached: {}",
                                atomos_error::said(&error)
                            ),
                        );
                    }
                    self.unreached(now);
                    return;
                }
            }
        }
        let sent = self.connected.borrow_mut().as_mut().map(|connected| {
            connected.held = at;
            connected.socket.send(message(at), gio::Cancellable::NONE)
        });
        if let Some(Err(error)) = sent {
            atomos_journal::say(
                Priority::Warning,
                &ALARMS_WAKE_NOT_HELD,
                format_args!(
                    "the wake could not be asked for: {}",
                    atomos_error::said(&error)
                ),
            );
            self.lost();
        }
    }

    /// The broker could not be reached `now`: it is tried again after the
    /// backoff, which doubles.
    fn unreached(self: &Rc<Self>, now: Instant) {
        let after = self.backed_off();
        self.quiet_until.set(now.checked_add(after));
        self.arrange(after);
    }

    /// The backoff as it is, doubled for the next time up to
    /// [`RETRY_LIMIT`].
    fn backed_off(&self) -> Duration {
        let after = self.backoff.get();
        self.backoff.set(after.saturating_mul(2).min(RETRY_LIMIT));
        after
    }

    /// Sends what is wanted `after` this long.
    fn arrange(self: &Rc<Self>, after: Duration) {
        self.arranged.set(true);
        let waker = self;
        glib::timeout_add_local_once(
            after,
            glib::clone!(
                #[weak]
                waker,
                move || {
                    waker.arranged.set(false);
                    waker.send();
                }
            ),
        );
    }

    /// The connection is lost: it is dropped -- later, outside the watch's
    /// own dispatch -- and the wake wanted is asked again [`RETRY`] later.
    fn lost(self: &Rc<Self>) {
        let gone = self.connected.take();
        glib::idle_add_local_once(move || drop(gone));
        self.quiet_until.set(Instant::now().checked_add(RETRY));
        self.send();
    }

    /// The watch on a connection's answers and its end.
    fn watched(self: &Rc<Self>, socket: &gio::Socket) -> glib::Source {
        let weak: Weak<Self> = Rc::downgrade(self);
        let source = gio::prelude::SocketExtManual::create_source(
            socket,
            glib::IOCondition::IN | glib::IOCondition::HUP | glib::IOCondition::ERR,
            gio::Cancellable::NONE,
            None,
            glib::Priority::DEFAULT,
            move |socket, _| {
                weak.upgrade()
                    .map_or(glib::ControlFlow::Break, |waker| waker.heard(socket))
            },
        );
        source.attach(None);
        source
    }

    /// The broker answered, or ended the connection: an answer is kept,
    /// and one that refused is said; a connection ended takes the wake and
    /// the watch with it, and the wake wanted is asked again [`RETRY`]
    /// later.
    fn heard(self: &Rc<Self>, socket: &gio::Socket) -> glib::ControlFlow {
        // Whatever woke the watch, the socket says it: an answer, its end
        // (nought bytes), or its error.
        let mut answer = [0_u8; 1];
        let received = socket.receive(&mut answer, gio::Cancellable::NONE).ok();
        if received == Some(1) {
            self.answers.borrow_mut().push(answer[0]);
            if answer[0] != TAKEN {
                atomos_journal::say(
                    Priority::Warning,
                    &ALARMS_WAKE_NOT_HELD,
                    format_args!(
                        "the wake broker refused the wake asked for, answering {}",
                        answer[0]
                    ),
                );
            }
            return glib::ControlFlow::Continue;
        }
        atomos_journal::say(
            Priority::Notice,
            &ALARMS_WAKE_NOT_HELD,
            "the wake broker ended the connection; the wake is asked again shortly",
        );
        self.lost();
        // The watch ends with the connection it watched.
        glib::ControlFlow::Break
    }
}

/// A connection to the broker at `path`.
fn connect(path: &Path) -> Result<gio::Socket, glib::Error> {
    let socket = gio::Socket::new(
        gio::SocketFamily::Unix,
        gio::SocketType::Seqpacket,
        gio::SocketProtocol::Default,
    )?;
    gio::prelude::SocketExt::connect(
        &socket,
        &gio::UnixSocketAddress::new(path),
        gio::Cancellable::NONE,
    )?;
    socket.set_blocking(false);
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::{RETRY, RETRY_LIMIT, Waker, message};

    #[test]
    fn a_broker_not_there_is_tried_again_ever_later_up_to_the_limit() {
        let waker = Waker::new(Path::new("/nonexistent/socket"));
        let waits: Vec<Duration> = std::iter::repeat_with(|| waker.backed_off())
            .take(8)
            .collect();
        assert_eq!(
            waits,
            [1, 2, 4, 8, 16, 32, 64, 64].map(|times| RETRY * times),
            "doubled from the retry up to the limit"
        );
        assert_eq!(RETRY * 64, RETRY_LIMIT);
    }

    #[test]
    fn a_wake_is_its_nanoseconds_little_endian_and_none_is_nought() {
        assert_eq!(message(None), [0; 8]);
        // The broker's own vectors (atomos-wake's protocol tests).
        assert_eq!(
            message(Some(Duration::new(3, 7))),
            3_000_000_007_u64.to_le_bytes()
        );
        assert_eq!(
            message(Some(Duration::new(1, 2))),
            1_000_000_002_u64.to_le_bytes()
        );
        assert_eq!(
            message(Some(Duration::ZERO)),
            1_u64.to_le_bytes(),
            "nought is no wake"
        );
        assert_eq!(message(Some(Duration::MAX)), u64::MAX.to_le_bytes());
    }
}
