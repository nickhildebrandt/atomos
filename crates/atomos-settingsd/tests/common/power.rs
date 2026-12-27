// SPDX-License-Identifier: GPL-3.0-or-later

//! The machine's power service played on a socket of the test's own:
//! `de.ts13.atomos.Power.Subscribe` answered with the states the test hands
//! it, each a reply that continues, as the service answers a subscriber --
//! and what no service sends, a message cut short or a connection ended,
//! where the test has it. It is started on a socket it binds, or on one
//! the test bound before it, as systemd hands the service the socket it
//! held. Every state and every reply is written by the power service's own
//! code (`atomos_power::interface`, decision 0202): no copy of its schema
//! is kept here.

use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;

use atomos_power::critical::{AGAIN, Critical, HOLD, Moment};
use atomos_power::interface::{State, refusal};
use atomos_power::policy::{Policy, Refused};
use atomos_power::profile::Profile;
use atomos_power::supply::{Battery, Supply};
use atomos_testkit::timeout::Timeout;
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
    /// Say how many subscribers it has had, every connection waiting on
    /// its socket taken first.
    Count(mpsc::Sender<usize>),
}

/// The power service played.
pub(crate) struct Power {
    orders: mpsc::Sender<Order>,
    /// How many subscribers it has had.
    pub(crate) subscribed: Arc<AtomicUsize>,
    /// The calls it was made, as their text.
    pub(crate) calls: Arc<Mutex<Vec<String>>>,
    stopped: Arc<AtomicBool>,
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
        Self::over(UnixListener::bind(path).expect("the power service's socket"))
    }

    /// The service started on `listener`, a socket bound and listening
    /// before it, as systemd hands one: a connection made meanwhile waits
    /// in its queue and is taken first.
    pub(crate) fn over(listener: UnixListener) -> Self {
        listener.set_nonblocking(true).expect("not waiting");
        let (orders, received) = mpsc::channel();
        let subscribed = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let thread = {
            let subscribed = Arc::clone(&subscribed);
            let calls = Arc::clone(&calls);
            let stopped = Arc::clone(&stopped);
            std::thread::spawn(move || serve(&listener, &received, &subscribed, &calls, &stopped))
        };
        Self {
            orders,
            subscribed,
            calls,
            stopped,
            thread: Some(thread),
        }
    }

    /// Has the service do `order`.
    pub(crate) fn order(&self, order: Order) {
        self.orders.send(order).expect("the service runs");
    }

    /// How many subscribers it has had, every connection waiting on its
    /// socket taken first: one the daemon made before this is asked is
    /// counted, whether the service's loop had come round to it or not.
    pub(crate) fn connections(&self) -> usize {
        let (sender, count) = mpsc::channel();
        self.order(Order::Count(sender));
        count
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("the service's count: {}", atomos_error::said(&error)))
    }
}

/// Every connection waiting on `listener` taken, its call read: the
/// newest subscriber, in `newest`, takes the place of the last, which the
/// daemon has then let go.
fn accepted(
    listener: &UnixListener,
    subscribed: &AtomicUsize,
    calls: &Mutex<Vec<String>>,
    newest: &mut Option<UnixStream>,
) {
    while let Ok((mut stream, _)) = listener.accept() {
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
        *newest = Some(stream);
    }
}

/// The service's loop: its newest subscriber answered with the states
/// ordered.
fn serve(
    listener: &UnixListener,
    orders: &mpsc::Receiver<Order>,
    subscribed: &AtomicUsize,
    calls: &Mutex<Vec<String>>,
    stopped: &AtomicBool,
) {
    let mut newest: Option<UnixStream> = None;
    // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the thread ends
    // and reads nothing the test wrote before setting it.
    while !stopped.load(Ordering::Relaxed) {
<<<<<<< 0f483eae02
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
            subscribed.fetch_add(1, Ordering::SeqCst);
            newest = Some(stream);
        }
||||||| 9cf6fc58702b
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
=======
        accepted(listener, subscribed, calls, &mut newest);
>>>>>>> caa90019f4
        match orders.try_recv() {
            Ok(Order::State(state)) => {
                let bytes = replied(state, true);
                if let Some(stream) = &mut newest {
                    let _ = stream.write_all(&bytes);
                }
            }
            Ok(Order::Raw(bytes)) => {
                if let Some(stream) = &mut newest {
                    let _ = stream.write_all(&bytes);
                }
            }
            Ok(Order::End) => newest = None,
            Ok(Order::Count(sender)) => {
                accepted(listener, subscribed, calls, &mut newest);
                let _ = sender.send(subscribed.load(Ordering::Relaxed));
            }
            Err(_) => super::pause(),
        }
    }
}

impl Drop for Power {
    fn drop(&mut self) {
        // Ordering: Relaxed -- the stop flag publishes no data; the join below
        // synchronises.
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
