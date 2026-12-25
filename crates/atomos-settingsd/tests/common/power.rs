// SPDX-License-Identifier: GPL-3.0-or-later

//! The machine's power service played on a socket of the test's own:
//! `org.atomos.Power.Subscribe` answered with the states the test hands
//! it, each a reply that continues, as the service answers a subscriber --
//! and what no service sends, a message cut short or a connection ended,
//! where the test has it. Every state and every reply is written by the
//! power service's own code (`atomos_power::interface`, decision 0202): no
//! copy of its schema is kept here. Each subscriber it takes, each order
//! it does and its end are said as changes a test may wait for
//! (`super::changed`); between them it waits on a subscriber, an order or
//! its end, whichever the kernel says first.

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;

use atomos_power::critical::{AGAIN, Critical, HOLD, Moment};
use atomos_power::interface::{State, refusal};
use atomos_power::policy::{Policy, Refused};
use atomos_power::profile::Profile;
use atomos_power::supply::{Battery, Supply};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall_process::Errno;
use atomos_varlink::message::Reply;
use serde_json::Value;

/// What the test has the service do.
pub(crate) enum Order {
    /// Send this state to the subscriber.
    State(Value),
    /// Send this, as it is, to the subscriber.
    Raw(Vec<u8>),
    /// End the subscriber's connection.
    End,
}

/// The power service played.
pub(crate) struct Power {
    orders: mpsc::Sender<Order>,
    /// How many subscribers it has had.
    pub(crate) subscribed: Arc<AtomicUsize>,
    /// The calls it was made, as their text.
    pub(crate) calls: Arc<Mutex<Vec<String>>>,
    /// The test's end of a pair the service's thread polls beside its
    /// listener: a byte written with each order, and the end closed as the
    /// service is dropped.
    bell: Option<UnixStream>,
    thread: Option<JoinHandle<()>>,
}

/// A laptop's state, as the power service writes it: on mains or not, at
/// `percent`, charging or not, every profile offered and balanced chosen --
/// power-saver placed for a low battery by the service's own policy.
pub(crate) fn laptop(mains: bool, percent: u8, charging: bool) -> Value {
    stated(Profile::Balanced, mains, percent, charging)
}

/// The same laptop on its battery at `percent`, the person having chosen
/// power-saver.
pub(crate) fn saving(percent: u8) -> Value {
    stated(Profile::PowerSaver, false, percent, false)
}

/// The state the power service writes of a laptop whose person chose
/// `chosen`.
fn stated(chosen: Profile, mains: bool, percent: u8, charging: bool) -> Value {
    let supply = Supply {
        mains,
        battery: Some(Battery {
            percent: Some(percent),
            charging,
        }),
    };
    // Whether it powers the machine off, as the service's own action
    // decides it from the same reading.
    let mut critical = Critical::new(HOLD, AGAIN);
    critical.read(supply, Moment::BOOT);
    State::of(
        &Policy::new(chosen, Profile::ALL.to_vec(), supply),
        &[],
        &[],
        false,
        critical.powering_off(),
    )
    .0
}

/// `reply` as the wire carries it, with its NUL.
pub(crate) fn wired(reply: &Reply) -> Vec<u8> {
    let mut bytes = reply.json();
    bytes.push(0);
    bytes
}

/// `state` as the service's reply to a subscriber: the last where it does
/// not continue.
pub(crate) fn replied(state: Value, continues: bool) -> Vec<u8> {
    let mut reply = State(state).wire();
    reply.continues = continues;
    wired(&reply)
}

/// An error the service answers, as it writes it: a profile it does not
/// offer.
pub(crate) fn answered_an_error() -> Vec<u8> {
    wired(&refusal(Refused::NotOffered(Profile::Performance)))
}

impl Power {
    /// The service, listening at `path` once this returns.
    pub(crate) fn start(path: &Path) -> Self {
        let listener = UnixListener::bind(path).expect("the power service's socket");
        listener.set_nonblocking(true).expect("not waiting");
        let (orders, received) = mpsc::channel();
        let subscribed = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (bell, rung) = UnixStream::pair().expect("a socket pair");
        let thread = {
            let subscribed = Arc::clone(&subscribed);
            let calls = Arc::clone(&calls);
            std::thread::spawn(move || {
                serve(&listener, &received, &subscribed, &calls, &rung);
                super::changed();
            })
        };
        Self {
            orders,
            subscribed,
            calls,
            bell: Some(bell),
            thread: Some(thread),
        }
    }

    /// Has the service do `order`: handed over, then its byte rung.
    pub(crate) fn order(&self, order: Order) {
        self.orders.send(order).expect("the service runs");
        if let Some(mut bell) = self.bell.as_ref() {
            bell.write_all(&[1]).expect("the service runs");
        }
    }
}

/// The service's loop: its newest subscriber answered with the states
/// ordered -- each order's byte rung on `rung` -- until `rung`'s other end
/// is closed.
fn serve(
    listener: &UnixListener,
    orders: &mpsc::Receiver<Order>,
    subscribed: &AtomicUsize,
    calls: &Mutex<Vec<String>>,
    rung: &UnixStream,
) {
    let mut newest: Option<UnixStream> = None;
    loop {
        // A subscriber that comes takes the place of the last, which the
        // daemon has then let go.
        if let Ok((mut stream, _)) = listener.accept() {
            stream.set_nonblocking(false).expect("waiting");
            let mut call = Vec::new();
            let mut byte = [0_u8];
            while stream.read_exact(&mut byte).is_ok() && byte[0] != 0 {
                call.push(byte[0]);
            }
            calls
                .lock()
                .expect("the calls")
                .push(String::from_utf8_lossy(&call).into_owned());
            subscribed.fetch_add(1, Ordering::Relaxed);
            newest = Some(stream);
        }
        while let Ok(order) = orders.try_recv() {
            match order {
                Order::State(state) => {
                    let bytes = replied(state, true);
                    if let Some(stream) = &mut newest {
                        let _ = stream.write_all(&bytes);
                    }
                }
                Order::Raw(bytes) => {
                    if let Some(stream) = &mut newest {
                        let _ = stream.write_all(&bytes);
                    }
                }
                Order::End => newest = None,
            }
        }
        super::changed();
        // A subscriber, an order, or the end: whichever the kernel says
        // first, for as long as the service is kept.
        let mut ready = [
            PollFd::new(listener, PollFlags::IN),
            PollFd::new(rung, PollFlags::IN),
        ];
        match poll(&mut ready, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => panic!("the power service's poll: {}", atomos_error::said(&error)),
        }
        if !ready[1].revents().is_empty() {
            // The orders' bytes read, their orders taken next round; the
            // end of the file is the service dropped.
            let mut bytes = [0_u8; 64];
            if !matches!((&*rung).read(&mut bytes), Ok(1..)) {
                return;
            }
        }
    }
}

impl Drop for Power {
    fn drop(&mut self) {
        drop(self.bell.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
