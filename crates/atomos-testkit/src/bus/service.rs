// SPDX-License-Identifier: Apache-2.0

//! A service a test stands in for, on a bus of the test's own: one
//! connection that owns the service's names, answers each call as the
//! test's answerer says, hears the signals the bus routes to it, keeps
//! every call it was made for the test to read, and sends what it is
//! handed -- a signal, a name let go -- on a thread of its own.
//!
//! **Waiting on events alone.** The thread sleeps in `poll(2)` on two
//! descriptors, the connection's and a doorbell -- an `eventfd(2)`, one
//! descriptor, since a test's process runs many stand-ins at once under a
//! limit of 1024 -- rung with each word handed over ([`Outbox`]); it wakes
//! for a message or a word and for nothing else, so it neither spins nor
//! delays.
//!
//! **Told as it happens.** Each time the thread has done something -- a
//! call kept and answered, a signal heard, a word handed to it done -- it
//! tells its [`Changed`], which a test waits on for what the service was
//! asked or said ([`Service::changed`]): looked at again as each change is
//! told, never after a pause. A test that waits on several stand-ins, or a
//! stand-in and a journal, hands them one ([`Service::telling`]).
//!
//! **A name taken in turn.** Each name is asked for as a service asks for
//! it on a machine, ready to wait in the bus's queue: a stand-in started
//! while the last one still holds the name -- whose connection the bus has
//! yet to see closed -- is the name's owner once the bus has, told so by
//! the bus's `NameAcquired`. [`Service::start`] returns once every name is
//! the service's.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::thread::{JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags};

use super::Bus;
use crate::changed::Changed;
use crate::timeout::Timeout;

/// How a service answers a call, or what it does on a signal it hears:
/// the messages it sends for it, in order -- its answer, or its refusal,
/// and whatever it sends before them; none where it never answers.
pub type Answerer = Box<dyn FnMut(&Message) -> Vec<Message> + Send>;

/// The calls a service keeps ([`Service::record`]), read where the
/// service itself is not at hand: by something of the test's that is told
/// of a call after it was made.
#[derive(Debug, Clone)]
pub struct Record(Arc<Mutex<Vec<Call>>>);

impl Record {
    /// Every call made so far, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// A call a service was made, as the test reads it back.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    /// Who made it: the caller's unique name.
    pub sender: String,
    /// The object it was made on.
    pub path: String,
    /// The interface it named, where it named one.
    pub interface: Option<String>,
    /// The method.
    pub member: String,
    /// Its arguments.
    pub body: Vec<Value>,
}

impl Call {
    /// The call `message` is.
    fn of(message: &Message) -> Self {
        let text = |name: Option<&str>| name.map_or_default(ToOwned::to_owned);
        Self {
            sender: text(message.sender().map(AsRef::as_ref)),
            path: text(message.path().map(AsRef::as_ref)),
            interface: message.interface().map(ToString::to_string),
            member: text(message.member().map(AsRef::as_ref)),
            // A body that does not read is the bus's to refuse, and never
            // reaches a service: kept as none all the same.
            body: message.body().map_or_default(<[Value]>::to_vec),
        }
    }
}

/// The messages made when the service's thread comes to them.
type Made = Box<dyn FnOnce() -> Vec<Message> + Send>;

/// Where a service's thread says it has done a word: whether it went.
type Done = mpsc::SyncSender<bool>;

/// What a service's thread is handed.
enum Word {
    /// Messages to make and send: a signal, mostly.
    Send(Made, Done),
    /// A name to let go of, as a service that leaves the bus does.
    Release(String, Done),
    /// The end: the service leaves the bus.
    Stop,
}

/// Where a service's words go: to its thread, which does them in the
/// order they were handed -- from the test, or from another thread of the
/// stand-in's that saw something happen -- each done once the handing
/// returns.
///
/// **Said before the next call is answered.** A service of one thread --
/// logind, `sd-bus`'s every service -- says what happened before it
/// answers the next call: a caller that asks after it was said reads the
/// word before the answer, the bus keeping the order of one sender's
/// messages. A word handed here is done so: the handing returns once the
/// thread has sent it, so whatever the test makes happen after -- a call
/// of the program under test -- is answered after it.
#[derive(Debug, Clone)]
pub struct Outbox {
    /// The words.
    words: mpsc::Sender<Word>,
    /// The doorbell rung with each word.
    doorbell: Arc<File>,
    /// The service's thread, once it runs: a word handed on it would wait
    /// for itself.
    serving: Arc<OnceLock<ThreadId>>,
}

impl Outbox {
    /// `word` handed over, and the doorbell rung: whether the thread is
    /// there to take it.
    fn hand(&self, word: Word) -> bool {
        let handed = self.words.send(word).is_ok();
        let _ = (&*self.doorbell).write(&1_u64.to_ne_bytes());
        handed
    }

    /// The word `word` makes of where it is said done, handed over and
    /// waited for until the thread has done it: whether it went -- not
    /// where the thread ended before it came to it.
    ///
    /// # Panics
    ///
    /// Where it is handed on the service's own thread -- an answerer's,
    /// whose words go in its answer -- which would wait for itself; and
    /// where the thread does not come to it within [`PATIENCE`], as long as
    /// one answer may take to go: the thread is held by something else.
    fn done(&self, word: impl FnOnce(Done) -> Word) -> bool {
        let here = std::thread::current().id();
        assert!(
            self.serving.get() != Some(&here),
            "a word handed to a stand-in on its own thread would wait for itself"
        );
        let (done, finished) = mpsc::sync_channel(1);
        if !self.hand(word(done)) {
            return false;
        }
        let said = finished.recv_timeout(PATIENCE);
        // A thread that ended with the word untaken let it go with it.
        let ended = said == Err(mpsc::RecvTimeoutError::Disconnected);
        !ended && said.expect("the service's thread came to the word within an answer's time")
    }

    /// `message` sent from the service, after whatever was handed before,
    /// once this returns: whether it went.
    ///
    /// # Panics
    ///
    /// Where the service's thread does not come to it within the time an
    /// answer has to go.
    pub fn send(&self, message: Message) -> bool {
        self.send_made(move || vec![message])
    }

    /// The messages `make` makes when the service's thread comes to it,
    /// sent then, once this returns: what they say is as of that moment --
    /// after every call answered before, and before any made after this
    /// returns, as a program of one thread says it. A change of what the
    /// service keeps, made in `make`, is made and said in one step.
    /// Whether they went.
    ///
    /// # Panics
    ///
    /// As [`Outbox::send`]. Where `make` panics, the service's thread ends
    /// with it, its words on standard error, and this returns false.
    pub fn send_made(&self, make: impl FnOnce() -> Vec<Message> + Send + 'static) -> bool {
        self.done(|done| Word::Send(Box::new(make), done))
    }
}

/// A service on a bus, its thread answering until it is stopped.
pub struct Service {
    /// Every call made so far, in order.
    calls: Arc<Mutex<Vec<Call>>>,
    /// Where its words go.
    outbox: Outbox,
    /// Told each time its thread has done something.
    changed: Changed,
    /// The thread.
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Service")
            .field("calls", &self.calls)
            .finish_non_exhaustive()
    }
}

impl Service {
    /// The service owning `names` on `bus`, each call answered by
    /// `answer`: serving once this returns.
    ///
    /// # Panics
    ///
    /// Where a name is refused (the bus's policy lists another owner, or
    /// none), or not the service's within [`Timeout::Start`].
    #[must_use]
    pub fn start(
        bus: &Bus,
        names: &[ReverseDomainName],
        answer: impl FnMut(&Message) -> Vec<Message> + Send + 'static,
    ) -> Self {
        Self::hearing(bus, names, answer, |_: &Message| Vec::new())
    }

    /// [`Service::start`], each signal the bus routes to the service --
    /// one a match rule it asked for names -- handed to `hear`.
    ///
    /// # Panics
    ///
    /// As [`Service::start`].
    #[must_use]
    pub fn hearing(
        bus: &Bus,
        names: &[ReverseDomainName],
        answer: impl FnMut(&Message) -> Vec<Message> + Send + 'static,
        hear: impl FnMut(&Message) -> Vec<Message> + Send + 'static,
    ) -> Self {
        Self::telling(bus, names, &Changed::new(), answer, hear)
    }

    /// [`Service::hearing`], each thing its thread did told to `changed`,
    /// which the test waits on with whatever else tells it.
    ///
    /// # Panics
    ///
    /// As [`Service::start`].
    #[must_use]
    pub fn telling(
        bus: &Bus,
        names: &[ReverseDomainName],
        changed: &Changed,
        answer: impl FnMut(&Message) -> Vec<Message> + Send + 'static,
        hear: impl FnMut(&Message) -> Vec<Message> + Send + 'static,
    ) -> Self {
        let mut connection = bus.connect();
        let mut early = VecDeque::new();
        for name in names {
            owned(&mut connection, *name, &mut early);
        }
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (words, heard) = mpsc::channel();
        let doorbell = Arc::new(File::from(
            atomos_syscall::event::eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd"),
        ));
        let serving = Arc::new(OnceLock::new());
        let outbox = Outbox {
            words,
            doorbell: Arc::clone(&doorbell),
            serving: Arc::clone(&serving),
        };
        let thread = {
            let calls = Arc::clone(&calls);
            let changed = changed.clone();
            let (mut answer, mut hear): (Answerer, Answerer) = (Box::new(answer), Box::new(hear));
            std::thread::Builder::new()
                .name("atomos-stand-in".to_owned())
                .spawn(move || {
                    let _ = serving.set(std::thread::current().id());
                    let mut serving = Serving {
                        connection,
                        calls,
                        changed,
                        answer: &mut answer,
                        hear: &mut hear,
                    };
                    serving.serve(&early, &doorbell, &heard);
                })
                .expect("the service's thread")
        };
        Self {
            calls,
            outbox,
            changed: changed.clone(),
            thread: Some(thread),
        }
    }

    /// Where each thing its thread did is told: a call kept and answered,
    /// a signal heard, a word handed to it done.
    #[must_use]
    pub fn changed(&self) -> &Changed {
        &self.changed
    }

    /// Every call made so far, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<Call> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The calls it keeps, read where the service itself is not at hand:
    /// every call made so far, each time they are read.
    #[must_use]
    pub fn record(&self) -> Record {
        Record(Arc::clone(&self.calls))
    }

    /// The arguments of each call of `member` made so far, in order.
    #[must_use]
    pub fn bodies(&self, member: &str) -> Vec<Vec<Value>> {
        self.calls()
            .into_iter()
            .filter(|call| call.member == member)
            .map(|call| call.body)
            .collect()
    }

    /// Who made each call of `member` so far, by unique name, in order.
    #[must_use]
    pub fn callers(&self, member: &str) -> Vec<String> {
        self.calls()
            .into_iter()
            .filter(|call| call.member == member)
            .map(|call| call.sender)
            .collect()
    }

    /// Where the service's words go, for another thread to hand it one.
    #[must_use]
    pub fn outbox(&self) -> Outbox {
        self.outbox.clone()
    }

    /// Sends `message` -- a signal, mostly -- from the service, after
    /// whatever it was handed before: sent once this returns
    /// ([`Outbox`]).
    ///
    /// # Panics
    ///
    /// Where the service was stopped, or its thread ended: the bus went;
    /// and as [`Outbox::send`].
    pub fn send(&self, message: Message) {
        assert!(self.outbox.send(message), "the service has ended");
    }

    /// Lets `name` go, as a service that leaves the bus does: its owner
    /// gone, or the next in the bus's queue its owner, once this returns.
    ///
    /// # Panics
    ///
    /// As [`Service::send`].
    pub fn release(&self, name: &str) {
        assert!(
            self.outbox
                .done(|done| Word::Release(name.to_owned(), done)),
            "the service has ended"
        );
    }

    /// The service gone from the bus once this returns, after everything
    /// it was handed: its connection closed, and with it every name it
    /// held -- as a service that exits.
    ///
    /// # Panics
    ///
    /// Where its thread panicked -- an answerer's failure -- with that
    /// panic, unless the test fails already.
    pub fn stop(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.outbox.hand(Word::Stop);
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

/// `name` the service's on `connection`: asked for, and where another
/// holds it still, waited for in the bus's queue until the bus says it is
/// the service's (`NameAcquired`). What comes meanwhile, and that word
/// itself, goes into `early`, for the service to take first.
fn owned(connection: &mut Connection, name: ReverseDomainName, early: &mut VecDeque<Message>) {
    let patience = Timeout::Start.duration();
    let answered = connection
        .request_name(name, 0, patience)
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    // Asked with no flag, the name is the service's (1), queued for (2), or
    // the service's already (4).
    if answered != 2 {
        return;
    }
    let deadline = Instant::now() + patience;
    let waited = format!("{name} the service's within {patience:?}");
    let mut acquired = false;
    while !acquired {
        let left = deadline.saturating_duration_since(Instant::now());
        let message = connection.receive(left).expect(&waited).expect(&waited);
        acquired = message.kind() == Kind::Signal
            && message.sender().map(AsRef::as_ref) == Some(BUS.word())
            && message.path().map(AsRef::as_ref) == Some(BUS_PATH)
            && message.member().map(AsRef::as_ref) == Some("NameAcquired")
            && message.body().ok().and_then(|body| body.first()?.string()) == Some(name.word());
        early.push_back(message);
    }
}

/// A service's thread: its connection, what it keeps, and how it answers.
struct Serving<'a> {
    /// The connection that owns the names.
    connection: Connection,
    /// Every call made, in order.
    calls: Arc<Mutex<Vec<Call>>>,
    /// Told each time it has done something.
    changed: Changed,
    /// How each call is answered.
    answer: &'a mut Answerer,
    /// What each signal heard makes it send.
    hear: &'a mut Answerer,
}

impl Serving<'_> {
    /// Answers what comes and sends what it is handed, until the doorbell
    /// closes or the bus goes.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn serve(&mut self, early: &VecDeque<Message>, rung: &File, heard: &mpsc::Receiver<Word>) {
        // What came while the name was waited for taken first; then what
        // came -- read already while a call waited for its answer, or on
        // the socket -- answered, then waited for: the bus or the doorbell.
        let mut going = early.iter().all(|message| self.handle(message));
        while going && self.received() {
            let mut watched = [
                PollFd::new(&self.connection, PollFlags::IN),
                PollFd::new(rung, PollFlags::IN),
            ];
            atomos_syscall::event::poll(&mut watched, None).expect("waited");
            let doorbell = !watched[1].revents().is_empty();
            going = !doorbell || self.heard(rung, heard);
        }
    }

    /// The words handed since the doorbell last rang, each done in order:
    /// whether the service goes on -- not where it is stopped, or a word
    /// could not go.
    fn heard(&mut self, rung: &File, heard: &mpsc::Receiver<Word>) -> bool {
        // The count of rings, set back to nought: each word is in the
        // channel already.
        let mut rings = [0_u8; 8];
        let _ = (&*rung).read(&mut rings);
        heard.try_iter().all(|word| {
            let going = match word {
                Word::Send(make, done) => {
                    let went = make()
                        .iter()
                        .all(|message| self.connection.send(message, PATIENCE).is_ok());
                    let _ = done.send(went);
                    went
                }
                Word::Release(name, done) => {
                    let went = self.connection.call(&release(&name), PATIENCE).is_ok();
                    let _ = done.send(went);
                    went
                }
                Word::Stop => false,
            };
            self.changed.tell();
            going
        })
    }

    /// What the bus has now, each call answered: whether the service goes
    /// on -- not where the bus closed its connection, or an answer could
    /// not go.
    fn received(&mut self) -> bool {
        loop {
            match self.connection.receive(Duration::ZERO) {
                Ok(Some(message)) if self.handle(&message) => {}
                Ok(None) => return true,
                _ => return false,
            }
        }
    }

    /// `message` kept and answered, where it is a call, or heard, where it
    /// is a signal: whether what it made the service send went.
    fn handle(&mut self, message: &Message) -> bool {
        let sent = match message.kind() {
            Kind::MethodCall => {
                self.calls
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(Call::of(message));
                (self.answer)(message)
            }
            Kind::Signal => (self.hear)(message),
            _ => Vec::new(),
        };
        let going = sent
            .iter()
            .all(|sent| self.connection.send(sent, PATIENCE).is_ok());
        self.changed.tell();
        going
    }
}

/// How long a message the service sends may take to go.
const PATIENCE: Duration = Timeout::Answer.duration();

/// The bus's `ReleaseName` of `name`.
fn release(name: &str) -> Message {
    Message::method_call(BUS_PATH, "ReleaseName")
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .and_then(|call| call.with_body(vec![name.into()]))
        .expect("a call of the bus")
}

/// `call` answered with `body`.
///
/// # Panics
///
/// Where `call` is no call, or `body` no body a message carries.
#[must_use]
pub fn answer(call: &Message, body: Vec<Value>) -> Message {
    Message::method_return(call)
        .and_then(|answer| answer.with_body(body))
        .expect("an answer of the call")
}

/// `call` refused with the error `name`, saying `text`.
///
/// # Panics
///
/// Where `call` is no call, or `name` no error's name.
#[must_use]
pub fn refusal(call: &Message, name: ReverseDomainName, text: &str) -> Message {
    Message::error(call, name, text).expect("a refusal of the call")
}
