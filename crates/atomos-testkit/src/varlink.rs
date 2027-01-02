// SPDX-License-Identifier: Apache-2.0

//! A Varlink service a test stands in for, on a socket of the test's own:
//! its connections held by the one server form
//! ([`atomos_varlink::server`]) on the one framer, the service interface,
//! `org.varlink.service`, answered from the interfaces' descriptions as
//! every service of atomos's answers it, and every other call handed to
//! the test's answerer ([`Answerer`]) -- so that a client under test meets
//! the reading and the replies a service of atomos's makes, and no test
//! writes its own reading of a Varlink stream.
//!
//! **A socket of the test's own.** The stand-in listens in a directory of
//! the test's own ([`crate::shallow`]) before [`Service::start`] returns: a
//! client that connects then is held in the socket's queue until the
//! stand-in's thread takes it. Two stand-ins of one process share nothing
//! -- neither socket, nor thread, nor what they keep.
//!
//! **Waiting on events alone.** The stand-in's thread waits on one
//! `atomos-event-loop` loop: its socket's connections
//! ([`atomos_serving::Serving`]), each connection's stream, and a wakeup its
//! stop rings ([`atomos_event_loop::Ping`]); it wakes for nothing else, so
//! it neither spins nor delays.
//!
//! **Told as it happens.** Each call handed to the answerer is kept
//! ([`Service::calls`]), each connection that ended is kept with whether it
//! held a call open ([`Service::ended`]), and each line the socket says --
//! a connection past the stand-in's caps closed as it came -- is kept
//! ([`Service::said`]); each told to its [`Changed`], which a test waits on
//! for what the stand-in was asked ([`Service::changed`]), looked at again
//! as each change is told, never after a pause.
//!
//! ```
//! use atomos_namespace::name;
//! use atomos_testkit::timeout::Timeout;
//! use atomos_testkit::varlink::{Answer, Service};
//! use atomos_varlink::client::Client;
//! use atomos_varlink::message::{Call, Reply};
//! use atomos_varlink::service::Interface;
//!
//! const THING: Interface = Interface::new(name!("Thing"), "interface de.ts13.atomos.Thing\n");
//!
//! let service = Service::start("varlink-example", "a thing", &[THING], |_: &Call| {
//!     Answer::Reply(Reply::default())
//! });
//! let patience = Timeout::Answer.duration();
//! let mut client = Client::connect(service.path(), 1 << 16, patience).expect("connected");
//! let asked = Call::new("de.ts13.atomos.Thing.Ask", Default::default());
//! let answer = client.call(&asked, Vec::new(), patience).expect("answered");
//! assert_eq!(answer.reply.error, None);
//! assert_eq!(service.calls()[0].call, asked);
//! ```

use std::num::{NonZeroU32, NonZeroUsize};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_event_loop::{EventLoop, Ping};
use atomos_serving::{Caps, HighWater, Served, Serving};
use atomos_varlink::connection::Descriptors;
use atomos_varlink::message::{Call, Reply};
use atomos_varlink::server::{self, Bounds, Called, End, Handler, Server};
use atomos_varlink::service::{Info, Interface};

use crate::changed::Changed;
use crate::timeout::Timeout;

/// How the stand-in answers a call handed to it -- one of an interface it
/// serves, never the service interface's, which is answered for it.
///
/// ```
/// use atomos_testkit::varlink::{Answer, Answerer};
/// use atomos_varlink::message::{Call, Reply};
///
/// let mut answerer: Answerer = Box::new(|_: &Call| Answer::Reply(Reply::new(Default::default())));
/// let call = Call::new("de.ts13.atomos.Thing.Ask", Default::default());
/// assert_eq!(answerer(&call), Answer::Reply(Reply::new(Default::default())));
/// ```
pub type Answerer = Box<dyn FnMut(&Call) -> Answer + Send>;

/// How the test answers a call.
///
/// ```
/// use atomos_testkit::varlink::Answer;
/// use atomos_varlink::message::{Call, Reply};
///
/// // A call held open, every other answered by an interface's error.
/// let answer = |call: &Call| {
///     if call.method.ends_with(".Hold") {
///         Answer::Held
///     } else {
///         Answer::Reply(Reply::failed("de.ts13.atomos.Thing.NoSuchThing", Default::default()))
///     }
/// };
/// assert_eq!(answer(&Call::new("de.ts13.atomos.Thing.Hold", Default::default())), Answer::Held);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// With this reply: an interface's error among them
    /// ([`Reply::failed`], [`atomos_varlink::service::Failure::into_reply`]);
    /// never sent to a one-way call.
    Reply(Reply),
    /// Never: the call is held open, and its connection's next call not
    /// read, until the connection ends -- the service a client's deadline
    /// is held to, or a peer that leaves mid-call.
    Held,
}

/// A call handed to the answerer, as the test reads it back.
///
/// ```
/// use atomos_testkit::varlink::Asked;
/// use atomos_varlink::message::Call;
///
/// let call = Call::new("de.ts13.atomos.Thing.Ask", Default::default());
/// let asked = Asked { connection: 1, call };
/// assert_eq!(asked.call.method, "de.ts13.atomos.Thing.Ask");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The number of the connection it came on, the same for as long as
    /// the connection lasts and never another's.
    pub connection: u64,
    /// The call: its method, parameters, and whether it is one-way or
    /// asked for more.
    pub call: Call,
}

/// A connection that ended, as the test reads it back.
///
/// ```
/// use atomos_testkit::varlink::Ended;
///
/// // A peer that hung up while its call was held open.
/// let ended = Ended { connection: 1, holding: true, why: None };
/// assert!(ended.holding && ended.why.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// Its number ([`Asked::connection`]).
    pub connection: u64,
    /// Whether it held a call open -- one answered [`Answer::Held`] -- as
    /// it ended.
    pub holding: bool,
    /// Why the stand-in ended it, said whole; none where its peer hung up.
    pub why: Option<String>,
}

/// What a stand-in keeps for the test to read.
#[derive(Debug, Default)]
struct Kept {
    /// Every call handed to the answerer, in order.
    asked: Vec<Asked>,
    /// Every connection that ended, in order.
    ended: Vec<Ended>,
    /// Every line its socket said, and every connection it could not
    /// admit, in order.
    said: Vec<String>,
}

/// The bounds of a stand-in's connections: a message of up to 1 MiB, far
/// past any a test sends, so that the test's own calls are never cut; 16
/// calls of one connection read in a round, as many as its connections;
/// 1 MiB queued for a connection before it is read no further; and a
/// descriptor beside a call refused, which ends its connection -- no
/// stand-in takes one.
const BOUNDS: Bounds = Bounds {
    longest: 1 << 20,
    calls: 16,
    queue: HighWater::new(NonZeroUsize::new(1 << 20).expect("more than none")),
    descriptors: Descriptors::Refused,
};

/// The connections a stand-in holds at once: 16, all of them the test
/// process's user's; one past them is closed as it came, and said.
const CONNECTIONS: NonZeroU32 = NonZeroU32::new(16).expect("more than none");

/// The name of a stand-in's socket in its directory.
const SOCKET: &str = "varlink";

/// A Varlink service a test stands in for, its thread answering until it
/// is stopped.
///
/// ```
/// use atomos_testkit::varlink::{Answer, Service};
/// use atomos_varlink::message::Call;
///
/// let mut service = Service::start("varlink-service", "nothing", &[], |_: &Call| Answer::Held);
/// assert!(service.path().exists());
/// service.stop();
/// ```
pub struct Service {
    /// Its socket.
    path: PathBuf,
    /// What it keeps.
    kept: Arc<Mutex<Kept>>,
    /// Told each time it has kept something.
    changed: Changed,
    /// What ends its loop.
    stop: Ping,
    /// The thread.
    thread: Option<JoinHandle<()>>,
    /// The directory of its socket, removed as it is dropped, after the
    /// thread ended.
    _directory: crate::shallow::Directory,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Service")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Service {
    /// The service `product` that serves `interfaces`, on a socket of its
    /// own in a directory named after `topic`, each call of them answered
    /// by `answer`: listening once this returns.
    ///
    /// # Panics
    ///
    /// Where its directory or socket cannot be made, or its thread not
    /// started.
    ///
    /// ```
    /// use atomos_testkit::varlink::{Answer, Service};
    /// use atomos_varlink::message::Call;
    ///
    /// let service = Service::start("varlink-start", "nothing", &[], |_: &Call| Answer::Held);
    /// assert!(service.path().exists());
    /// ```
    #[must_use]
    pub fn start(
        topic: &str,
        product: &str,
        interfaces: &'static [Interface],
        answer: impl FnMut(&Call) -> Answer + Send + 'static,
    ) -> Self {
        Self::telling(topic, product, interfaces, &Changed::new(), answer)
    }

    /// [`Service::start`], each thing it kept told to `changed`, which the
    /// test waits on with whatever else tells it.
    ///
    /// # Panics
    ///
    /// As [`Service::start`].
    ///
    /// ```
    /// use atomos_testkit::changed::Changed;
    /// use atomos_testkit::varlink::{Answer, Service};
    /// use atomos_varlink::message::Call;
    ///
    /// let changed = Changed::new();
    /// let service = Service::telling("varlink-telling", "nothing", &[], &changed, |_: &Call| {
    ///     Answer::Held
    /// });
    /// assert!(service.calls().is_empty());
    /// ```
    #[must_use]
    pub fn telling(
        topic: &str,
        product: &str,
        interfaces: &'static [Interface],
        changed: &Changed,
        answer: impl FnMut(&Call) -> Answer + Send + 'static,
    ) -> Self {
        let directory = crate::shallow::directory(topic).expect("a directory of the test's own");
        let path = directory.path().join(SOCKET);
        let listener = UnixListener::bind(&path).expect("the stand-in's socket, listening");
        let kept = Arc::new(Mutex::new(Kept::default()));
        let stand_in = StandIn {
            answer: Box::new(answer),
            kept: Arc::clone(&kept),
            changed: changed.clone(),
        };
        let info = Info::of(product, interfaces);
        // The wakeup that stops the loop is made with the loop, on its
        // thread, and handed back once the loop holds the socket.
        let (ready, made) = mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("atomos-varlink-stand-in".to_owned())
            .spawn(move || served(listener, info, stand_in, &ready))
            .expect("the stand-in's thread");
        let (stop, thread) = handed(&made, thread, Timeout::Start.duration());
        Self {
            path,
            kept,
            changed: changed.clone(),
            stop,
            thread: Some(thread),
            _directory: directory,
        }
    }

    /// Its socket, which a client connects to.
    ///
    /// ```
    /// use atomos_testkit::varlink::{Answer, Service};
    /// use atomos_varlink::message::Call;
    ///
    /// let service = Service::start("varlink-path", "nothing", &[], |_: &Call| Answer::Held);
    /// assert!(service.path().ends_with("varlink"));
    /// ```
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where each thing it kept is told: a call handed to the answerer, a
    /// connection that ended, a line its socket said.
    ///
    /// ```
    /// use atomos_namespace::name;
    /// use atomos_testkit::timeout::Timeout;
    /// use atomos_testkit::varlink::{Answer, Service};
    /// use atomos_varlink::client::Client;
    /// use atomos_varlink::message::Call;
    /// use atomos_varlink::service::Interface;
    ///
    /// const THING: Interface = Interface::new(name!("Thing"), "interface de.ts13.atomos.Thing\n");
    ///
    /// let service = Service::start("varlink-changed", "a thing", &[THING], |_: &Call| Answer::Held);
    /// let patience = Timeout::Answer.duration();
    /// let mut client = Client::connect(service.path(), 1 << 16, patience).expect("connected");
    /// let asked = Call::new("de.ts13.atomos.Thing.Ask", Default::default());
    /// client.send(&asked, Vec::new(), patience).expect("sent");
    /// service.changed().awaited("the call", Timeout::Answer, || service.calls().len() == 1);
    /// drop(client);
    /// service.changed().awaited("the connection's end", Timeout::Answer, || {
    ///     !service.ended().is_empty()
    /// });
    /// assert!(service.ended()[0].holding);
    /// ```
    #[must_use]
    pub fn changed(&self) -> &Changed {
        &self.changed
    }

    /// Every call handed to the answerer so far, in order.
    ///
    /// ```
    /// use atomos_namespace::name;
    /// use atomos_testkit::timeout::Timeout;
    /// use atomos_testkit::varlink::{Answer, Service};
    /// use atomos_varlink::client::Client;
    /// use atomos_varlink::message::Call;
    /// use atomos_varlink::service::Interface;
    ///
    /// const THING: Interface = Interface::new(name!("Thing"), "interface de.ts13.atomos.Thing\n");
    ///
    /// let service = Service::start("varlink-calls", "a thing", &[THING], |_: &Call| Answer::Held);
    /// let patience = Timeout::Answer.duration();
    /// let mut client = Client::connect(service.path(), 1 << 16, patience).expect("connected");
    /// let asked = Call::new("de.ts13.atomos.Thing.Ask", Default::default());
    /// client.send(&asked, Vec::new(), patience).expect("sent");
    /// service.changed().awaited("the call", Timeout::Answer, || service.calls().len() == 1);
    /// assert_eq!(service.calls()[0].call, asked);
    /// ```
    #[must_use]
    pub fn calls(&self) -> Vec<Asked> {
        self.kept().asked.clone()
    }

    /// Every connection that ended so far, in order.
    ///
    /// ```
    /// use atomos_testkit::varlink::{Answer, Service};
    /// use atomos_varlink::message::Call;
    ///
    /// let service = Service::start("varlink-ended", "nothing", &[], |_: &Call| Answer::Held);
    /// assert!(service.ended().is_empty());
    /// ```
    #[must_use]
    pub fn ended(&self) -> Vec<Ended> {
        self.kept().ended.clone()
    }

    /// Every line its socket said so far -- a connection past its 16
    /// closed as it came -- and every connection it could not admit, said
    /// whole, in order.
    ///
    /// ```
    /// use atomos_testkit::varlink::{Answer, Service};
    /// use atomos_varlink::message::Call;
    ///
    /// let service = Service::start("varlink-said", "nothing", &[], |_: &Call| Answer::Held);
    /// assert!(service.said().is_empty());
    /// ```
    #[must_use]
    pub fn said(&self) -> Vec<String> {
        self.kept().said.clone()
    }

    /// What it keeps, locked.
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The service gone once this returns: its loop ended, and with it
    /// every connection it held, and its socket closed -- as a service
    /// that exits. The loop reads its stop between calls: an answerer that
    /// blocks -- waiting on the test rather than answering at once or
    /// holding the call ([`Answer::Held`]) -- holds the stop, and the test,
    /// until it returns.
    ///
    /// # Panics
    ///
    /// Where its thread panicked -- an answerer's failure -- with that
    /// panic, unless the test fails already.
    ///
    /// ```
    /// use atomos_testkit::timeout::Timeout;
    /// use atomos_testkit::varlink::{Answer, Service};
    /// use atomos_varlink::client::Client;
    /// use atomos_varlink::message::Call;
    ///
    /// let mut service = Service::start("varlink-stop", "nothing", &[], |_: &Call| Answer::Held);
    /// service.stop();
    /// let patience = Timeout::Answer.duration();
    /// assert!(Client::connect(service.path(), 1 << 16, patience).is_err());
    /// ```
    pub fn stop(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.stop.ping();
            if let Err(panic) = thread.join()
                && !std::thread::panicking()
            {
                std::panic::resume_unwind(panic);
            }
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop();
    }
}

/// What a stand-in's loop holds: the server form, and the stand-in it
/// hands each call.
struct World {
    server: Server<World, ()>,
    stand_in: StandIn,
}

/// The server form in the loop's data.
fn server(world: &mut World) -> &mut Server<World, ()> {
    &mut world.server
}

/// The stand-in's side of its server: how it answers, and what it keeps.
struct StandIn {
    answer: Answerer,
    kept: Arc<Mutex<Kept>>,
    changed: Changed,
}

impl StandIn {
    /// `change` made to what it keeps, and told.
    fn keep(&self, change: impl FnOnce(&mut Kept)) {
        change(&mut self.kept.lock().unwrap_or_else(PoisonError::into_inner));
        self.changed.tell();
    }

    /// `end`, a connection that ended, kept.
    fn end(&self, end: End<()>) {
        let ended = Ended {
            connection: end.id,
            holding: end.open.is_some(),
            why: end.why.map(|why| atomos_error::said(&why)),
        };
        self.keep(|kept| kept.ended.push(ended));
    }

    /// `admitted`, a connection's admission: one refused -- its
    /// descriptor not duplicated, its source refused by the loop, its
    /// caller not named by the kernel -- kept said whole with what its
    /// socket said, and told; one admitted, nothing.
    fn admitted(&self, admitted: Result<u64, server::Error>) {
        if let Err(refused) = admitted {
            let said = atomos_error::said(&refused);
            self.keep(|kept| kept.said.push(said));
        }
    }
}

impl Handler<()> for StandIn {
    fn called(&mut self, called: Called<'_>) -> server::Answer<()> {
        let answer = (self.answer)(&called.call);
        let asked = Asked {
            connection: called.id,
            call: called.call,
        };
        self.keep(|kept| kept.asked.push(asked));
        match answer {
            Answer::Reply(reply) => server::Answer::Reply(reply.into()),
            Answer::Held => server::Answer::Later(()),
        }
    }

    fn ends_round(&self) -> bool {
        false
    }

    fn ended(&mut self, end: End<()>) {
        self.end(end);
    }
}

/// What the loop's thread hands back once it holds the socket, within
/// `patience`, and the thread. A thread that ended first -- its wakeup,
/// its loop or its source refused -- has its own panic carried on, not
/// only that nothing came.
///
/// # Panics
///
/// Where nothing came: with the thread's panic, or because it took longer
/// than `patience`.
fn handed<T>(
    made: &mpsc::Receiver<T>,
    thread: JoinHandle<()>,
    patience: Duration,
) -> (T, JoinHandle<()>) {
    match made.recv_timeout(patience) {
        Ok(handed) => (handed, thread),
        Err(mpsc::RecvTimeoutError::Disconnected) => match thread.join() {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(()) => panic!("the stand-in's loop ended before it held its socket"),
        },
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!("the stand-in's loop did not hold its socket within {patience:?}")
        }
    }
}

/// The stand-in's thread: `listener`'s connections served as `info` says
/// and handed to `stand_in`, until the wakeup handed to `ready` -- once the
/// loop holds the socket -- is rung.
///
/// # Panics
///
/// Where the loop or a source of it cannot be made, or the loop fails:
/// the test's stop says it.
fn served(listener: UnixListener, info: Info, stand_in: StandIn, ready: &SyncSender<Ping>) {
    let (wakeup, stopped) = atomos_event_loop::make_ping().expect("the stand-in's wakeup");
    let mut event_loop = EventLoop::<World>::new().expect("the stand-in's loop");
    let handle = event_loop.handle();
    let socket = Serving::new(listener, SOCKET, Caps::new(CONNECTIONS, CONNECTIONS))
        .expect("the stand-in's socket, not waiting");
    handle
        .insert_source(socket, |served, world: &mut World| match served {
            Served::Connection(connection) => {
                let admitted = world.server.admit(connection, server);
                world.stand_in.admitted(admitted);
            }
            Served::Said((_, _, text)) => world.stand_in.keep(|kept| kept.said.push(text)),
        })
        .expect("the stand-in's socket in its loop");
    let stop = event_loop.stop();
    handle
        .insert_source(stopped, move |(), _: &mut World| stop.stop())
        .expect("the stand-in's wakeup in its loop");
    ready
        .send(wakeup)
        .expect("the test's thread waiting for its stand-in");
    let mut world = World {
        server: Server::new(handle, info, BOUNDS),
        stand_in,
    };
    event_loop
        .run(&mut world, turn)
        .expect("the stand-in's loop turned");
}

/// One turn of the stand-in's loop: every call that came answered, what
/// is queued sent, and the connections that ended kept; no wait before
/// the next dispatch where a call waits read whole.
///
/// # Panics
///
/// Where the loop refused a connection's source, which ends the stand-in.
fn turn(world: &mut World) -> Option<Duration> {
    let World { server, stand_in } = world;
    server.serve(stand_in);
    server
        .flush(|end| stand_in.end(end))
        .expect("the stand-in's connections' sources in its loop");
    server.ready().then_some(Duration::ZERO)
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use atomos_varlink::message::Call;
    use atomos_varlink::server;

    use super::{Answer, Kept, StandIn, handed};
    use crate::changed::Changed;
    use crate::timeout::Timeout;

    /// Verifies: REQ-TEST-912. Technique: fault injection (an admission
    /// refused as a process out of descriptors is refused, beside one
    /// admitted). Oracle: the refusal said whole, as a service's journal
    /// says it, among what the stand-in's socket said; the admitted one
    /// says nothing.
    #[test]
    fn a_connection_that_cannot_be_admitted_is_said_whole() {
        let kept = Arc::new(Mutex::new(Kept::default()));
        let stand_in = StandIn {
            answer: Box::new(|_: &Call| Answer::Held),
            kept: Arc::clone(&kept),
            changed: Changed::new(),
        };
        stand_in.admitted(Ok(1));
        let refused = std::io::Error::other("no descriptor left");
        stand_in.admitted(Err(server::Error::Watched(refused)));
        stand_in.admitted(Ok(2));
        let kept = kept.lock().expect("the stand-in's keeping");
        assert_eq!(
            kept.said,
            ["a connection could not be waited for: no descriptor left"]
        );
        assert!(kept.asked.is_empty() && kept.ended.is_empty(), "{kept:?}");
    }

    /// What a panic said, where it said text.
    fn said(panic: &(dyn std::any::Any + Send)) -> String {
        panic
            .downcast_ref::<&str>()
            .map(|said| (*said).to_owned())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_default()
    }

    /// Verifies: REQ-TEST-912. Technique: fault injection (a loop's thread
    /// that panics before it hands its wakeup back; one that ends without
    /// it). Oracle: the thread's own panic is the test's, not only that
    /// nothing came.
    #[test]
    fn a_loop_that_ends_before_it_holds_its_socket_says_why() {
        let (ready, made) = mpsc::sync_channel::<()>(1);
        let thread = std::thread::spawn(move || {
            let _ready = ready;
            panic!("the loop's own refusal");
        });
        let patience = Timeout::Start.duration();
        let panic = catch_unwind(AssertUnwindSafe(|| handed(&made, thread, patience)))
            .expect_err("the thread panicked");
        assert_eq!(said(&*panic), "the loop's own refusal");
        let (ready, made) = mpsc::sync_channel::<()>(1);
        let thread = std::thread::spawn(move || drop(ready));
        let panic = catch_unwind(AssertUnwindSafe(|| handed(&made, thread, patience)))
            .expect_err("nothing came");
        assert_eq!(
            said(&*panic),
            "the stand-in's loop ended before it held its socket"
        );
    }

    /// Verifies: REQ-TEST-912. Technique: boundary (no patience; the
    /// wakeup handed). Oracle: a loop slower than its patience is said, and
    /// one that hands its wakeup is held with its thread.
    #[test]
    fn a_loop_is_waited_for_within_its_patience_alone() {
        let (ready, made) = mpsc::sync_channel::<u8>(1);
        let (go, gone) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ready = ready;
            let _ = gone.recv_timeout(Timeout::Start.duration());
        });
        let panic = catch_unwind(AssertUnwindSafe(|| handed(&made, thread, Duration::ZERO)))
            .expect_err("nothing came in no time");
        assert_eq!(
            said(&*panic),
            "the stand-in's loop did not hold its socket within 0ns"
        );
        go.send(()).expect("the thread waits");
        let (ready, made) = mpsc::sync_channel::<u8>(1);
        let thread = std::thread::spawn(move || ready.send(7).expect("handed"));
        let (handed, thread) = handed(&made, thread, Timeout::Start.duration());
        assert_eq!(handed, 7);
        thread.join().expect("the thread ended");
    }
}
