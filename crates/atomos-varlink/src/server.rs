// SPDX-License-Identifier: Apache-2.0

//! The one Varlink server form (decision 0136 point 2, the `serving`
//! feature): a service's connections held on atomos-serving's loop, their
//! calls read, the service interface answered, and every other call handed
//! to the service's [`Handler`] -- so that no service writes its own reading
//! of a connection's messages.
//!
//! **A connection.** Each connection atomos-serving's socket hands over
//! ([`atomos_serving::Served::Connection`]) is admitted ([`Server::admit`]):
//! its caller named by the kernel ([`atomos_peer::Caller`], decision 0216),
//! held as long as the connection so that a service may judge it at each
//! call, and its stream made a source of the loop
//! ([`atomos_serving::Conversation`]), waited for until it has something to
//! read, and room to write while something is queued for it.
//!
//! **Rounds.** The loop's sources only say what is ready; the calls are
//! read in the service's turn between two waits, by [`Server::serve`], the
//! one reading of a connection's messages: from the connection after the
//! one the last round ended at, around to the one before it, each that
//! said it is readable or holds a call read whole. A call of the service
//! interface, `org.varlink.service`, is answered from the service's
//! [`Info`] -- `GetInfo` lists its interfaces, `GetInterfaceDescription`
//! answers each description -- and a call of an interface the service does
//! not serve with `org.varlink.service.InterfaceNotFound`; every other call
//! is handed to the handler with its caller and its descriptors, and
//! answered as the handler says ([`Answer`]). A message that is no call
//! ends its connection. The handler ends a round ([`Handler::ends_round`])
//! -- a call that changed what later calls are answered with --: no
//! further call of any connection is read until the next round, which
//! begins with the next connection, so that no connection's calls keep
//! another's from being read.
//!
//! **One call at a time.** A connection's calls are answered in order. A
//! call answered by a stream -- one that asked for more, answered with
//! replies that continue -- or answered later is held open
//! ([`Answer::Stream`], [`Answer::Later`]), and the connection's next call
//! is not read until the service ends it ([`Server::last`]). A one-way call
//! is handed to the handler like any other, and its answer is never sent.
//!
//! **Bounds** ([`Bounds`], each the service's): a message at most
//! `longest` bytes long, at most `calls` calls of one connection read in a
//! round, descriptors beside a call taken or refused, and the queue's high
//! water: a connection with as many bytes queued is read no further until
//! they drain -- one that asks and never reads its answers holds no more
//! --, and a subscriber that a reply published would put past it is ended,
//! never waited for ([`Server::publish`]).
//!
//! **Ends.** A connection that ends -- its peer gone, a failure, a
//! subscriber too far behind -- is told with its caller, its open call's
//! stream and why ([`End`]): to the handler where a round ended it, to the
//! function [`Server::publish`] and [`Server::flush`] are handed otherwise,
//! so that what it held -- a hold, a subscription -- is let go.
//!
//! **A turn.** A service's turn reads with [`Server::serve`], sends what it
//! has to say -- [`Server::publish`], [`Server::last`] --, and ends with
//! [`Server::flush`], which sends what is queued and sets each source as its
//! connection now is; where [`Server::ready`] says a call waits read whole,
//! the next wait takes no time.
//!
//! **Shaped against** the servers that move onto it: power, which serves
//! on it (a person's choice that ends the round, a hold as long as its
//! call, subscribers published to and cut off when behind); the Network
//! Manager and Bluetooth (rounds of a bounded number of calls, streams,
//! answers made later by a transaction, callers judged at each call);
//! location (answers made later, streams to a person's connections, holds
//! let go at a connection's end); scand (replies with descriptors);
//! search-feed and the Network Manager's engines (descriptors taken beside
//! a call); forecasts and exchange-rates (one-way calls asked of nobody);
//! and metrics (`more` answered at once). What stays outside: an
//! `upgrade`, after which the connection is no longer Varlink's
//! (search-feed), and calls read into secret memory (the login daemon's),
//! each a protocol of its own process.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;

use atomos_event_loop::{LoopHandle, Readiness, RegistrationToken};
use atomos_serving::{Conversation, HighWater, Place, Queued, Turn};

use crate::connection::{self, Connection, Descriptors, Filled};
use crate::message::{Call, Message, Reply};
use crate::service::{Failure, Info};

/// A service's bounds of each of its connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The longest message read, NUL not counted; a longer one ends its
    /// connection.
    pub longest: usize,
    /// The most calls of one connection read in a round.
    pub calls: usize,
    /// The bytes queued for a connection at which it is read no further,
    /// and past which a subscriber is ended.
    pub queue: HighWater,
    /// Whether descriptors are taken beside a call.
    pub descriptors: Descriptors,
}

/// A reply to send, with the descriptors that go with it.
#[derive(Debug)]
pub struct Outgoing {
    /// The reply; whether it continues is the server's to say.
    pub reply: Reply,
    /// Its descriptors, closed here once sent.
    pub descriptors: Vec<OwnedFd>,
}

impl From<Reply> for Outgoing {
    /// `reply`, with no descriptor.
    fn from(reply: Reply) -> Self {
        Self {
            reply,
            descriptors: Vec::new(),
        }
    }
}

/// How a call is answered: the stream `S` is what the service calls a call
/// it holds open -- a subscription, a hold, a transaction under way.
#[derive(Debug)]
pub enum Answer<S> {
    /// With its one reply.
    Reply(Outgoing),
    /// With its first reply, the call held open as `S` until the service
    /// ends it ([`Server::last`]) -- where it asked for more; where it did
    /// not, the reply is its last and nothing is held.
    Stream(Outgoing, S),
    /// With nothing yet: the call held open as `S` until the service
    /// answers it ([`Server::last`]).
    Later(S),
}

/// A call handed to the service.
#[derive(Debug)]
pub struct Called<'a> {
    /// The connection's number, the same for as long as it lasts and never
    /// another's.
    pub id: u64,
    /// Who is at its other end, as the kernel named it.
    pub caller: &'a atomos_peer::Caller,
    /// The call.
    pub call: Call,
    /// The descriptors that came with it, where the service takes them.
    pub descriptors: Vec<OwnedFd>,
    /// Whether the kernel cut descriptors that came with it
    /// ([`Descriptors::Marked`]).
    pub cut: bool,
}

/// A connection that ended.
#[derive(Debug)]
pub struct End<S> {
    /// Its number.
    pub id: u64,
    /// Who was at its other end.
    pub caller: atomos_peer::Caller,
    /// The stream of the call it held open, where it held one.
    pub open: Option<S>,
    /// Why it was ended; none where its peer hung up between two messages.
    pub why: Option<Error>,
}

/// What a service does with the calls the server hands it.
pub trait Handler<S> {
    /// `called`, answered: with a reply, the first of a stream, or later.
    fn called(&mut self, called: Called<'_>) -> Answer<S>;

    /// Whether the round ends here: no further call, of any connection, is
    /// read until the next -- asked before each call is read.
    fn ends_round(&self) -> bool;

    /// `end`, a connection the round ended, told once its round has read
    /// every connection it reads.
    fn ended(&mut self, end: End<S>);
}

/// Why a connection could not be admitted, or was ended.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its descriptor could not be duplicated for its source.
    #[error("a connection could not be waited for")]
    Watched(#[source] std::io::Error),
    /// The loop refused its source.
    #[error("a connection could not be waited for")]
    Loop(#[from] atomos_event_loop::Error),
    /// The kernel could not say who connected.
    #[error(transparent)]
    Caller(#[from] atomos_peer::Refusal),
    /// The connection failed: its socket, or what its peer sent.
    #[error(transparent)]
    Connection(#[from] connection::Error),
    /// Its peer sent a reply where calls are answered.
    #[error("it sent a reply where calls are answered")]
    Reply,
    /// A reply published would have put its subscriber past the queue's
    /// bytes.
    #[error("its subscriber was more than {0} bytes behind")]
    Behind(usize),
}

/// A call held open.
#[derive(Debug)]
struct Open<S> {
    /// What the service calls it.
    stream: S,
    /// Whether its replies are sent: it is no one-way call.
    replied: bool,
    /// Whether it asked for more replies, each but the last continuing.
    more: bool,
}

/// A connection held.
#[derive(Debug)]
struct Held<S> {
    connection: Connection,
    caller: atomos_peer::Caller,
    /// Its call held open, where it holds one.
    open: Option<Open<S>>,
    /// Whether its source said it is readable since its last read found
    /// nothing more.
    readable: bool,
    /// What its source waits for room to send.
    queued: Queued,
    /// Its source's registration in the loop.
    token: RegistrationToken,
    /// Its place in the socket's census, given back with it.
    _place: Place,
}

impl<S> Held<S> {
    /// Whether its next call may be read: none held open, and fewer bytes
    /// queued than `queue`.
    fn idle(&self, queue: HighWater) -> bool {
        self.open.is_none() && self.connection.queued() < queue.bytes()
    }

    /// `outgoing` queued, the last reply to its call unless `continues`.
    fn send(&mut self, outgoing: Outgoing, continues: bool) {
        let Outgoing {
            mut reply,
            descriptors,
        } = outgoing;
        reply.continues = continues;
        self.connection.send(&reply.json(), descriptors);
    }
}

/// A service's connections on its loop, whose data is `Data`, each call it
/// holds open a stream `S`.
#[derive(Debug)]
pub struct Server<Data, S> {
    handle: LoopHandle<Data>,
    info: Info,
    bounds: Bounds,
    held: BTreeMap<u64, Held<S>>,
    /// The number of the last connection admitted.
    next: u64,
    /// The connection read first in the next round.
    first: u64,
    /// The sources of the connections ended, by their numbers, to leave the
    /// loop at the next flush.
    left: BTreeMap<u64, RegistrationToken>,
}

impl<Data: 'static, S: 'static> Server<Data, S> {
    /// A server of no connection yet on the loop of `handle`, which says
    /// `info` of itself and holds its connections to `bounds`.
    #[must_use]
    pub fn new(handle: LoopHandle<Data>, info: Info, bounds: Bounds) -> Self {
        Self {
            handle,
            info,
            bounds,
            held: BTreeMap::new(),
            next: 0,
            first: 0,
            left: BTreeMap::new(),
        }
    }

    /// `connection`, which the service's socket held, admitted: its caller
    /// named by the kernel and its stream a source of the loop, whose
    /// callback finds this server in the loop's data by `server`; its
    /// number.
    ///
    /// # Errors
    ///
    /// [`Error::Watched`], [`Error::Loop`] and [`Error::Caller`]: the
    /// connection is closed.
    pub fn admit(
        &mut self,
        connection: atomos_serving::Connection,
        server: fn(&mut Data) -> &mut Self,
    ) -> Result<u64, Error> {
        let atomos_serving::Connection { stream, place } = connection;
        let watched = stream.try_clone().map_err(Error::Watched)?;
        let connection = Connection::new(stream, self.bounds.longest, self.bounds.descriptors);
        let caller = atomos_peer::Caller::of(&connection)?;
        let queued = Queued::new(self.bounds.queue);
        let id = self.next + 1;
        let token = self.handle.insert_source(
            Conversation::new(watched, queued.clone()),
            move |readiness, data: &mut Data| server(data).told(id, readiness),
        )?;
        self.next = id;
        self.held.insert(
            id,
            Held {
                connection,
                caller,
                open: None,
                readable: false,
                queued,
                token,
                _place: place,
            },
        );
        Ok(id)
    }

    /// What the source of connection `id` says after a readiness: how much
    /// it has queued, or that it ended -- its source then leaves the loop
    /// itself.
    fn told(&mut self, id: u64, readiness: Readiness) -> Turn {
        let Some(held) = self.held.get_mut(&id) else {
            self.left.remove(&id);
            return Turn::Ended;
        };
        held.readable |= readiness.readable;
        Turn::Going {
            queued: held.connection.queued(),
        }
    }

    /// One round: every call that came read and answered, its connection's
    /// at most [`Bounds::calls`], until `handler` ends the round; the
    /// connections that ended told to it.
    pub fn serve(&mut self, handler: &mut impl Handler<S>) {
        let Self {
            info,
            bounds,
            held,
            first,
            ..
        } = self;
        let due: Vec<u64> = held
            .range(*first..)
            .chain(held.range(..*first))
            .filter(|(_, connection)| {
                connection.readable
                    || (connection.idle(bounds.queue) && connection.connection.holds_message())
            })
            .map(|(id, _)| *id)
            .collect();
        let mut gone = Vec::new();
        for id in due {
            if let Some(connection) = held.get_mut(&id) {
                match read(id, connection, handler, info, bounds) {
                    Ok(true) => {}
                    Ok(false) => gone.push((id, None)),
                    Err(error) => gone.push((id, Some(error))),
                }
            }
            if handler.ends_round() {
                *first = id + 1;
                break;
            }
        }
        for (id, why) in gone {
            if let Some(end) = self.end(id, why) {
                handler.ended(end);
            }
        }
    }

    /// `reply` sent, going on, to the open call of every connection `to`
    /// selects by its caller and its stream, where the call asked for more;
    /// a connection that it would put more than the queue's bytes behind is
    /// ended instead, and told to `ended`.
    pub fn publish(
        &mut self,
        reply: &Reply,
        to: impl Fn(&atomos_peer::Caller, &S) -> bool,
        mut ended: impl FnMut(End<S>),
    ) {
        let mut going = reply.clone();
        going.continues = true;
        let json = going.json();
        let queue = self.bounds.queue.bytes();
        let mut behind = Vec::new();
        for (id, held) in &mut self.held {
            let Some(open) = &held.open else {
                continue;
            };
            if !open.more || !to(&held.caller, &open.stream) {
                continue;
            }
            // The message and the NUL that ends it.
            if held.connection.queued() + json.len() + 1 > queue {
                behind.push(*id);
                continue;
            }
            held.connection.send(&json, Vec::new());
        }
        for id in behind {
            if let Some(end) = self.end(id, Some(Error::Behind(queue))) {
                ended(end);
            }
        }
    }

    /// `outgoing`, the last reply to the call connection `id` holds open --
    /// none where it is one-way --, and the call closed: the connection's
    /// next call is read; the closed call's stream, where it held one.
    pub fn last(&mut self, id: u64, outgoing: Outgoing) -> Option<S> {
        let held = self.held.get_mut(&id)?;
        let open = held.open.take()?;
        if open.replied {
            held.send(outgoing, false);
        }
        Some(open.stream)
    }

    /// Whether a connection may make a call it sent whole: the next round
    /// is then to be made without a wait.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.held
            .values()
            .any(|held| held.idle(self.bounds.queue) && held.connection.holds_message())
    }

    /// What is queued sent as far as each socket takes it -- a connection
    /// whose socket failed ended, and told to `ended` --, and the loop's
    /// sources set as the connections now are: those of connections ended
    /// taken out, those whose queue changed what they wait for registered
    /// again. A turn's last step: what is queued after it waits for the
    /// next turn's.
    ///
    /// # Errors
    ///
    /// What the loop refused, which ends the service.
    pub fn flush(&mut self, mut ended: impl FnMut(End<S>)) -> Result<(), atomos_event_loop::Error> {
        let failed: Vec<(u64, connection::Error)> = self
            .held
            .iter_mut()
            .filter_map(|(id, held)| held.connection.flush().err().map(|error| (*id, error)))
            .collect();
        for (id, error) in failed {
            if let Some(end) = self.end(id, Some(Error::Connection(error))) {
                ended(end);
            }
        }
        for token in std::mem::take(&mut self.left).into_values() {
            self.handle.remove(token)?;
        }
        for held in self.held.values() {
            if held.queued.set(held.connection.queued()) {
                self.handle.update(held.token)?;
            }
        }
        Ok(())
    }

    /// Connection `id` ended, with why where it has one: what waits for it
    /// sent as far as its socket takes it now -- a peer that sent its call
    /// and closed its side --, and its source to leave the loop.
    fn end(&mut self, id: u64, why: Option<Error>) -> Option<End<S>> {
        let mut held = self.held.remove(&id)?;
        let _ = held.connection.flush();
        self.left.insert(id, held.token);
        Some(End {
            id,
            caller: held.caller,
            open: held.open.map(|open| open.stream),
            why,
        })
    }
}

/// What came on connection `id`, read, and each call it may make now
/// answered; whether the connection is still open.
fn read<S>(
    id: u64,
    held: &mut Held<S>,
    handler: &mut impl Handler<S>,
    info: &Info,
    bounds: &Bounds,
) -> Result<bool, Error> {
    let mut calls = 0;
    loop {
        if calls == bounds.calls || handler.ends_round() {
            return Ok(true);
        }
        if held.idle(bounds.queue)
            && let Some(received) = held.connection.received()?
        {
            calls += 1;
            let Message::Call(call) = received.message else {
                return Err(Error::Reply);
            };
            answer(
                id,
                held,
                handler,
                info,
                call,
                received.descriptors,
                received.cut,
            );
            continue;
        }
        match held.connection.fill()? {
            Filled::Read => {}
            Filled::Waiting => {
                held.readable = false;
                return Ok(true);
            }
            Filled::Ended => return Ok(false),
        }
    }
}

/// `call` of connection `id`, with its `descriptors`, answered: by the
/// service interface, as an interface not served, or by `handler`.
fn answer<S>(
    id: u64,
    held: &mut Held<S>,
    handler: &mut impl Handler<S>,
    info: &Info,
    call: Call,
    descriptors: Vec<OwnedFd>,
    cut: bool,
) {
    let replied = !call.oneway;
    let more = call.more && replied;
    let answered = match info.answer(&call) {
        Some(reply) => Answer::Reply(reply.into()),
        None => match unserved(info, &call.method) {
            Some(failure) => Answer::Reply(failure.into_reply().into()),
            None => handler.called(Called {
                id,
                caller: &held.caller,
                call,
                descriptors,
                cut,
            }),
        },
    };
    match answered {
        Answer::Stream(outgoing, stream) if more => {
            held.send(outgoing, true);
            held.open = Some(Open {
                stream,
                replied: true,
                more: true,
            });
        }
        // A reply, or a stream's first to a call that asked for no more:
        // the last, never sent to a one-way call.
        Answer::Reply(outgoing) | Answer::Stream(outgoing, _) => {
            if replied {
                held.send(outgoing, false);
            }
        }
        Answer::Later(stream) => {
            held.open = Some(Open {
                stream,
                replied,
                more,
            });
        }
    }
}

/// The failure of a call of `method` where its interface is none of those
/// `info` names.
fn unserved(info: &Info, method: &str) -> Option<Failure> {
    let interface = method
        .rsplit_once('.')
        .map_or(method, |(interface, _)| interface);
    (!info
        .interfaces
        .iter()
        .any(|served| served.name() == interface))
    .then(|| Failure::InterfaceNotFound(interface.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Read as _, Seek as _, Write as _};
    use std::net::Shutdown;
    use std::num::{NonZeroU32, NonZeroUsize};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use atomos_event_loop::EventLoop;
    use atomos_json::{Map, Value, json};
    use atomos_namespace::name;
    use atomos_serving::{Caps, Census, HighWater};
    use atomos_testkit::timeout::Timeout;

    use super::{Answer, Bounds, Called, End, Handler, Outgoing, Server};
    use crate::client::Client;
    use crate::connection::Descriptors;
    use crate::message::{Call, Reply};
    use crate::service::{DESCRIPTION, Info, Interface};

    const THING: Interface = Interface::new(name!("Thing"), "interface de.ts13.atomos.Thing\n");

    /// What a test's service calls a call it holds open.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Kind {
        Watching,
        Waiting,
    }

    /// What the test's loop holds: the server, and the census its
    /// connections are counted in.
    struct World {
        server: Server<World, Kind>,
        census: Census<atomos_peer::User>,
    }

    /// The server in the loop's data.
    fn server(world: &mut World) -> &mut Server<World, Kind> {
        &mut world.server
    }

    fn info() -> Info {
        Info {
            vendor: "atomos".to_owned(),
            product: "a test".to_owned(),
            version: "0.1.0".to_owned(),
            url: "the url".to_owned(),
            interfaces: vec![THING],
        }
    }

    /// The bounds of the tests: `calls` a round, `queue` bytes queued at
    /// most, descriptors as `descriptors` says.
    fn bounds(calls: usize, queue: usize, descriptors: Descriptors) -> Bounds {
        Bounds {
            longest: 1 << 16,
            calls,
            queue: HighWater::new(NonZeroUsize::new(queue).expect("more than none")),
            descriptors,
        }
    }

    /// The tests' everyday bounds: 16 calls a round, 64 KiB queued, no
    /// descriptor.
    fn everyday() -> Bounds {
        bounds(16, 64 * 1024, Descriptors::Refused)
    }

    /// A server on a loop of its own, held to `bounds`.
    fn world(bounds: Bounds) -> (EventLoop<World>, World) {
        let event_loop = EventLoop::new().expect("a loop");
        let caps = Caps::new(
            NonZeroU32::new(8).expect("8"),
            NonZeroU32::new(8).expect("8"),
        );
        let world = World {
            server: Server::new(event_loop.handle(), info(), bounds),
            census: Census::new(caps).expect("a census"),
        };
        (event_loop, world)
    }

    /// A client of `world`'s server, the server's end admitted: its number,
    /// and the client.
    fn connected(world: &mut World) -> (u64, Client) {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        (admitted(world, theirs), Client::over(ours, 1 << 20))
    }

    /// `theirs`, the server's end of a connection, admitted; its number.
    fn admitted(world: &mut World, theirs: UnixStream) -> u64 {
        let user = atomos_peer::User::of(&theirs).expect("a user");
        let place = world.census.admit(&user, || false).expect("a place");
        world
            .server
            .admit(
                atomos_serving::Connection {
                    stream: theirs,
                    place,
                },
                server,
            )
            .expect("admitted")
    }

    /// An object of `value`.
    fn object(value: Value) -> Map<String, Value> {
        let Value::Object(object) = value else {
            panic!("an object");
        };
        object
    }

    /// A call of `method` without parameters.
    fn call(method: &str) -> Call {
        Call::new(method, Map::new())
    }

    /// An end as the tests keep it: the connection, its open stream, and
    /// why, said.
    type Told = (u64, Option<Kind>, Option<String>);

    fn told(end: End<Kind>) -> Told {
        (
            end.id,
            end.open,
            end.why.map(|why| atomos_error::said(&why)),
        )
    }

    /// A handler that answers as the member called says, and keeps what it
    /// was handed: `Watch` a stream, `Wait` later, `Change` a reply that
    /// ends the round, `Pass` its descriptors handed back, anything else a
    /// reply; each with the caller's uid and how many calls came before.
    #[derive(Default)]
    struct Answering {
        /// Each call handed: its connection and its method.
        called: Vec<(u64, String)>,
        /// Each connection that ended.
        ended: Vec<Told>,
        /// Whether a call ended the round.
        stop: bool,
    }

    impl Handler<Kind> for Answering {
        fn called(&mut self, called: Called<'_>) -> Answer<Kind> {
            let Called {
                id,
                caller,
                call,
                descriptors,
                cut,
            } = called;
            self.called.push((id, call.method.clone()));
            let reply = Reply::new(object(json!({
                "uid": caller.user().uid(),
                "count": self.called.len(),
                "cut": cut,
            })));
            match call.method.rsplit_once('.').map(|(_, member)| member) {
                Some("Watch") => Answer::Stream(reply.into(), Kind::Watching),
                Some("Wait") => Answer::Later(Kind::Waiting),
                Some("Change") => {
                    self.stop = true;
                    Answer::Reply(reply.into())
                }
                Some("Pass") => Answer::Reply(Outgoing { reply, descriptors }),
                _ => Answer::Reply(reply.into()),
            }
        }

        fn ends_round(&self) -> bool {
            self.stop
        }

        fn ended(&mut self, end: End<Kind>) {
            self.ended.push(told(end));
        }
    }

    /// One turn of the service: what is ready told, a round served with
    /// `handler`, and what is queued sent -- a connection the flush ended
    /// kept in `handler` too.
    fn turned(event_loop: &mut EventLoop<World>, world: &mut World, handler: &mut Answering) {
        event_loop
            .dispatch(Some(Duration::ZERO), world)
            .expect("dispatched");
        handler.stop = false;
        world.server.serve(handler);
        world
            .server
            .flush(|end| handler.ended.push(told(end)))
            .expect("flushed");
    }

    /// The next reply `client` receives.
    fn received(client: &mut Client) -> Reply {
        client
            .receive(Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .reply
    }

    /// `call` sent by `client`.
    fn sent(client: &mut Client, call: &Call) {
        client
            .send(call, Vec::new(), Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Verifies: REQ-NAMESPACE-4, REQ-BUS-169. Technique: partition, the service
    /// interface's methods, an interface served and one not. Oracle:
    /// specification, the Varlink specification's service interface.
    #[test]
    fn the_service_interface_is_answered_from_the_description_and_nothing_else_is_handed_on() {
        let (mut event_loop, mut world) = world(everyday());
        let (_, mut client) = connected(&mut world);
        let mut handler = Answering::default();
        let described = |interface: &str| {
            Call::new(
                "org.varlink.service.GetInterfaceDescription",
                object(json!({ "interface": interface })),
            )
        };
        for asked in [
            call("org.varlink.service.GetInfo"),
            described("org.varlink.service"),
            described("de.ts13.atomos.Thing"),
            described("org.example.Other"),
            call("org.varlink.service.Other"),
            call("org.example.Other.Get"),
        ] {
            sent(&mut client, &asked);
        }
        turned(&mut event_loop, &mut world, &mut handler);
        let info = received(&mut client);
        assert_eq!(
            info.parameters["interfaces"],
            json!(["org.varlink.service", "de.ts13.atomos.Thing"])
        );
        assert_eq!(received(&mut client).parameters["description"], DESCRIPTION);
        assert_eq!(
            received(&mut client).parameters["description"],
            "interface de.ts13.atomos.Thing\n"
        );
        let missing = received(&mut client);
        assert_eq!(
            missing.error.as_deref(),
            Some("org.varlink.service.InterfaceNotFound")
        );
        assert_eq!(missing.parameters["interface"], "org.example.Other");
        let unknown = received(&mut client);
        assert_eq!(
            unknown.error.as_deref(),
            Some("org.varlink.service.MethodNotFound")
        );
        assert_eq!(unknown.parameters["method"], "org.varlink.service.Other");
        let unserved = received(&mut client);
        assert_eq!(
            unserved.error.as_deref(),
            Some("org.varlink.service.InterfaceNotFound")
        );
        assert_eq!(unserved.parameters["interface"], "org.example.Other");
        assert_eq!(handler.called, []);
    }

    /// Verifies: REQ-SERVING-4. Technique: partition, a call answered and
    /// a one-way one. Oracle: specification, Varlink's `oneway`.
    #[test]
    fn a_call_is_handed_on_with_its_caller_and_a_one_way_call_is_answered_by_nothing() {
        let (mut event_loop, mut world) = world(everyday());
        let (id, mut client) = connected(&mut world);
        let mut handler = Answering::default();
        let mut oneway = call("de.ts13.atomos.Thing.Get");
        oneway.oneway = true;
        sent(&mut client, &oneway);
        sent(&mut client, &call("de.ts13.atomos.Thing.Get"));
        turned(&mut event_loop, &mut world, &mut handler);
        let reply = received(&mut client);
        // The second call's reply is the first that came.
        assert_eq!(reply.parameters["count"], 2);
        assert_eq!(reply.parameters["cut"], false);
        assert!(!reply.continues);
        let ours = atomos_peer::User::of(&world.server.held[&id].connection)
            .expect("a user")
            .uid();
        assert_eq!(reply.parameters["uid"], ours);
        assert_eq!(
            handler.called,
            [
                (id, "de.ts13.atomos.Thing.Get".to_owned()),
                (id, "de.ts13.atomos.Thing.Get".to_owned())
            ]
        );
        assert!(!world.server.ready());
    }

    /// Verifies: REQ-SERVING-4. Technique: state-transition, a stream
    /// opened, published to and ended. Oracle: specification, Varlink's
    /// `more` and `continues`.
    #[test]
    fn a_stream_is_held_open_and_its_connection_s_next_call_waits_for_its_last_reply() {
        let (mut event_loop, mut world) = world(everyday());
        let (id, mut client) = connected(&mut world);
        let (_, mut other) = connected(&mut world);
        let mut handler = Answering::default();
        // Without more, a stream is one reply.
        sent(&mut other, &call("de.ts13.atomos.Thing.Watch"));
        let mut watch = call("de.ts13.atomos.Thing.Watch");
        watch.more = true;
        sent(&mut client, &watch);
        sent(&mut client, &call("de.ts13.atomos.Thing.Get"));
        turned(&mut event_loop, &mut world, &mut handler);
        assert!(!received(&mut other).continues);
        assert!(received(&mut client).continues);
        assert_eq!(handler.called.len(), 2, "{:?}", handler.called);
        // The call read whole waits for the stream's end.
        assert!(!world.server.ready());
        let state = Reply::new(object(json!({ "state": 1 })));
        world.server.publish(
            &state,
            |_, stream| *stream == Kind::Watching,
            |end| panic!("{:?} ended", told(end)),
        );
        turned(&mut event_loop, &mut world, &mut handler);
        let published = received(&mut client);
        assert_eq!(published.parameters["state"], 1);
        assert!(published.continues);
        assert_eq!(
            world.server.last(id, Reply::new(Map::new()).into()),
            Some(Kind::Watching)
        );
        assert_eq!(world.server.last(id, Reply::new(Map::new()).into()), None);
        assert!(world.server.ready());
        turned(&mut event_loop, &mut world, &mut handler);
        assert!(!received(&mut client).continues);
        assert_eq!(received(&mut client).parameters["count"], 3);
        // A connection that holds no call is published nothing.
        world
            .server
            .publish(&state, |_, _| true, |end| panic!("{:?} ended", told(end)));
        assert_eq!(world.server.last(0, Reply::new(Map::new()).into()), None);
    }

    /// Technique: state-transition, a call answered later, one-way and
    /// not. Oracle: specification, Varlink's `oneway`.
    #[test]
    fn a_call_answered_later_is_held_until_the_service_answers_it() {
        let (mut event_loop, mut world) = world(everyday());
        let (id, mut client) = connected(&mut world);
        let mut handler = Answering::default();
        let mut oneway = call("de.ts13.atomos.Thing.Wait");
        oneway.oneway = true;
        sent(&mut client, &oneway);
        sent(&mut client, &call("de.ts13.atomos.Thing.Wait"));
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(handler.called.len(), 1);
        // The one-way call is closed with nothing sent; the next is read.
        assert_eq!(
            world
                .server
                .last(id, Reply::new(object(json!({ "said": 0 }))).into()),
            Some(Kind::Waiting)
        );
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(handler.called.len(), 2);
        // Published to nobody: a call answered later asked for no more.
        world.server.publish(
            &Reply::new(Map::new()),
            |_, _| true,
            |end| panic!("{:?} ended", told(end)),
        );
        assert_eq!(
            world
                .server
                .last(id, Reply::new(object(json!({ "said": 1 }))).into()),
            Some(Kind::Waiting)
        );
        turned(&mut event_loop, &mut world, &mut handler);
        let answer = received(&mut client);
        assert_eq!(answer.parameters["said"], 1);
        assert!(!answer.continues);
    }

    /// Verifies: REQ-SERVING-4. Technique: scenario, two connections whose
    /// calls change what the next is answered with. Oracle: specification,
    /// the module's rounds.
    #[test]
    fn a_change_ends_the_round_and_the_next_begins_with_the_connection_after() {
        let (mut event_loop, mut world) = world(everyday());
        let (first, mut one) = connected(&mut world);
        let (second, mut two) = connected(&mut world);
        let mut handler = Answering::default();
        for client in [&mut one, &mut two] {
            sent(client, &call("de.ts13.atomos.Thing.Change"));
            sent(client, &call("de.ts13.atomos.Thing.Get"));
        }
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(
            handler.called,
            [(first, "de.ts13.atomos.Thing.Change".to_owned())]
        );
        // The calls read whole make the next round at once.
        assert!(world.server.ready());
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(
            handler.called[1..],
            [(second, "de.ts13.atomos.Thing.Change".to_owned())]
        );
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(
            handler.called[2..],
            [
                (first, "de.ts13.atomos.Thing.Get".to_owned()),
                (second, "de.ts13.atomos.Thing.Get".to_owned())
            ]
        );
        for client in [&mut one, &mut two] {
            assert!(received(client).error.is_none());
            assert!(received(client).error.is_none());
        }
    }

    /// Verifies: REQ-SERVING-4. Technique: boundary, one call past a
    /// round's. Oracle: specification, `Bounds::calls`.
    #[test]
    fn a_connection_s_calls_past_a_round_s_bound_wait_for_the_next() {
        let (mut event_loop, mut world) = world(bounds(2, 64 * 1024, Descriptors::Refused));
        let (_, mut client) = connected(&mut world);
        let mut handler = Answering::default();
        for _ in 0..3 {
            sent(&mut client, &call("de.ts13.atomos.Thing.Get"));
        }
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(handler.called.len(), 2);
        assert!(world.server.ready());
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(handler.called.len(), 3);
        for count in 1..=3 {
            assert_eq!(received(&mut client).parameters["count"], count);
        }
    }

    /// Verifies: REQ-POWER-11. Technique: partition, a reply where calls
    /// are answered, a hang-up with a stream open, and what is no message.
    /// Oracle: specification, the module's ends.
    #[test]
    fn a_peer_that_sends_no_call_or_hangs_up_is_ended_and_told() {
        let (mut event_loop, mut world) = world(everyday());
        let (replying, theirs) = UnixStream::pair().expect("a socket pair");
        let first = admitted(&mut world, theirs);
        let (second, mut watching) = connected(&mut world);
        let (unreadable, theirs) = UnixStream::pair().expect("a socket pair");
        let third = admitted(&mut world, theirs);
        let mut handler = Answering::default();
        (&replying)
            .write_all(b"{\"parameters\":{}}\0")
            .expect("written");
        (&unreadable).write_all(b"profile\0").expect("written");
        let mut watch = call("de.ts13.atomos.Thing.Watch");
        watch.more = true;
        sent(&mut watching, &watch);
        turned(&mut event_loop, &mut world, &mut handler);
        assert!(received(&mut watching).continues);
        drop(watching);
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(handler.ended.len(), 3, "{:?}", handler.ended);
        assert_eq!(
            handler.ended[0],
            (
                first,
                None,
                Some("it sent a reply where calls are answered".to_owned())
            )
        );
        assert!(
            handler.ended[1]
                .2
                .as_deref()
                .is_some_and(|why| why.starts_with("a message could not be read")),
            "{:?}",
            handler.ended
        );
        assert_eq!(handler.ended[1].0, third);
        assert_eq!(handler.ended[2], (second, Some(Kind::Watching), None));
        // Their sources left the loop: nothing more is told of them.
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(handler.ended.len(), 3);
        let mut ended = Vec::new();
        assert!((&replying).read_to_end(&mut ended).is_ok());
    }

    /// Verifies: REQ-SERVING-1. Technique: boundary, a subscriber one
    /// reply past the queue's bytes, gone before its source is told.
    /// Oracle: specification, the module's bounds.
    #[test]
    fn a_subscriber_a_reply_would_put_past_the_queue_is_ended_not_waited_for() {
        let (mut event_loop, mut world) = world(bounds(16, 256, Descriptors::Refused));
        let (id, mut client) = connected(&mut world);
        let mut handler = Answering::default();
        let mut watch = call("de.ts13.atomos.Thing.Watch");
        watch.more = true;
        sent(&mut client, &watch);
        turned(&mut event_loop, &mut world, &mut handler);
        assert!(received(&mut client).continues);
        drop(client);
        let long = Reply::new(object(json!({ "state": "x".repeat(256) })));
        let mut ended = Vec::new();
        world
            .server
            .publish(&long, |_, _| true, |end| ended.push(told(end)));
        assert_eq!(
            ended,
            [(
                id,
                Some(Kind::Watching),
                Some("its subscriber was more than 256 bytes behind".to_owned())
            )]
        );
        // Its source is told of the hang-up first, and leaves by itself.
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(handler.ended, []);
    }

    /// Verifies: REQ-SERVING-1. Technique: scenario, a subscriber that
    /// reads only after a backlog. Oracle: specification, the module's
    /// turn and `atomos_serving::Conversation`.
    #[test]
    fn what_a_socket_did_not_take_is_sent_as_its_peer_reads() {
        let (mut event_loop, mut world) = world(bounds(16, 16 << 20, Descriptors::Refused));
        let (_, mut client) = connected(&mut world);
        let mut handler = Answering::default();
        let mut watch = call("de.ts13.atomos.Thing.Watch");
        watch.more = true;
        sent(&mut client, &watch);
        turned(&mut event_loop, &mut world, &mut handler);
        let long = Reply::new(object(json!({ "state": "x".repeat(60 * 1024) })));
        let mut published = 0;
        // Published until the socket takes no more of it at once.
        while world
            .server
            .held
            .values()
            .all(|held| held.connection.queued() == 0)
        {
            world
                .server
                .publish(&long, |_, _| true, |end| panic!("{:?} ended", told(end)));
            world
                .server
                .flush(|end| panic!("{:?} ended", told(end)))
                .expect("flushed");
            published += 1;
        }
        assert!(received(&mut client).continues);
        for _ in 0..published {
            assert!(received(&mut client).continues);
            turned(&mut event_loop, &mut world, &mut handler);
        }
        assert!(
            world
                .server
                .held
                .values()
                .all(|held| held.connection.queued() == 0)
        );
    }

    /// Verifies: REQ-SERVING-4. Technique: fault-injection, a peer that
    /// shut its side for reading. Oracle: the kernel's `EPIPE`.
    #[test]
    fn a_connection_whose_socket_fails_as_it_is_sent_to_is_ended_and_told() {
        let (mut event_loop, mut world) = world(everyday());
        let (id, client) = connected(&mut world);
        let mut handler = Answering::default();
        let (mut stream, _) = client.upgraded();
        stream.shutdown(Shutdown::Read).expect("shut");
        stream
            .write_all(&[call("de.ts13.atomos.Thing.Get").json(), vec![0]].concat())
            .expect("written");
        turned(&mut event_loop, &mut world, &mut handler);
        assert_eq!(
            handler.ended,
            [(
                id,
                None,
                Some("the connection's socket failed: Broken pipe (os error 32)".to_owned())
            )]
        );
    }

    /// Technique: partition, descriptors taken with a call and sent with
    /// its reply. Oracle: the file's content read back through them.
    #[test]
    fn descriptors_come_with_a_call_and_go_with_its_reply() {
        let directory = tempfile::tempdir().expect("a directory");
        // Opened to be read too: the reply's descriptor is the same file.
        let mut file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.path().join("passed"))
            .expect("a file");
        file.write_all(b"passed").expect("written");
        let (mut event_loop, mut world) = world(bounds(16, 64 * 1024, Descriptors::Taken));
        let (_, mut client) = connected(&mut world);
        let mut handler = Answering::default();
        client
            .send(
                &call("de.ts13.atomos.Thing.Pass"),
                vec![OwnedFd::from(file)],
                Timeout::Answer.duration(),
            )
            .expect("sent");
        turned(&mut event_loop, &mut world, &mut handler);
        let answer = client
            .receive(Timeout::Answer.duration())
            .expect("answered");
        let mut back = File::from(answer.descriptors.into_iter().next().expect("one"));
        back.rewind().expect("rewound");
        let mut content = String::new();
        back.read_to_string(&mut content).expect("read");
        assert_eq!(content, "passed");
    }

    /// Technique: fault-injection, a loop that ended. Oracle: the loop's
    /// own refusal.
    #[test]
    fn a_connection_the_loop_refuses_is_not_admitted() {
        let (event_loop, mut world) = world(everyday());
        drop(event_loop);
        let (_ours, theirs) = UnixStream::pair().expect("a socket pair");
        let user = atomos_peer::User::of(&theirs).expect("a user");
        let place = world.census.admit(&user, || false).expect("a place");
        let refused = world.server.admit(
            atomos_serving::Connection {
                stream: theirs,
                place,
            },
            server,
        );
        assert_eq!(
            refused.map_err(|error| atomos_error::said(&error)),
            Err("a connection could not be waited for: the event loop has ended".to_owned())
        );
    }
}
