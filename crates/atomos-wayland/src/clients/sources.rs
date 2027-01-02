// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Each client's socket a source of the program's one loop (decision 0149;
//! coretech-r23 F-2, F-3): the loop's one wait names the clients ready,
//! and no other set of descriptors is kept beside it.
//!
//! A client's socket is one [`Generic`] of the loop from its insertion to
//! its end, level-triggered, whose callback tells [`Named`] which client
//! woke: watched for something to read always -- a hang-up and the shut
//! that ends a client among it --, and for room to write too while the
//! client is awaited for room ([`super::Clients::await_room`]), changed at
//! once by its holder's end ([`Watching`]), so that the loop wakes as the
//! peer reads and the next piece of what it is told goes. What waits for a
//! client's reading -- the descriptors passed it ([`super::passing`]) --
//! is seen by its reading: room to write told anew each time the peer reads
//! what it was sent, which only a watch by its edges tells once a read
//! ([`Generic::edge`]), since a socket has room most of the time. That is a
//! second source, of a second descriptor of the same socket -- epoll keeps
//! one watch of each descriptor, and a level one and an edge one cannot be
//! one --, in the loop while something waits for the reading alone.
//!
//! The clients' sources are the loop's whatever the data its dispatch is
//! handed: their callbacks tell [`Named`] alone, which the clients share,
//! and the clients reach the loop by the [`Sources`] it is to them. A
//! client served before the clients are given a loop -- a test's, which
//! makes its loop after its session -- is watched from then on, and one
//! of a loop before is moved to the loop given last
//! ([`Sockets::serve_on`]): the clients are sources of one loop at a
//! time.

use std::cell::{Cell, OnceCell, RefCell};
use std::convert::Infallible;
use std::fmt;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::Arc;

use atomos_event_loop::{
    Error, Generic, Interest, LoopHandle, PostAction, Readiness, RegistrationToken, Watching,
};
use atomos_wayland_server::ClientId;

/// A client's socket as the loop watches it.
type Socket = Generic<Arc<UnixStream>, Infallible>;

/// What the loop named of the clients since the last dispatch took it.
#[derive(Debug, Default)]
pub(super) struct Named {
    /// The clients whose sockets were named readable -- something to read,
    /// hung up, or shut as the display ended them --, in the order their
    /// sources were told.
    readable: RefCell<Vec<ClientId>>,
    /// Whether any source woke: a socket readable, room on one awaited, or
    /// a peer's reading.
    woken: Cell<bool>,
}

impl Named {
    /// What a source of `told` was found ready for, `readiness`, taken in.
    fn tell(&self, told: &Told, readiness: Readiness) {
        self.woken.set(true);
        if let Told::Client(id) = told
            && readiness.readable
            && let Some(id) = id.get()
        {
            self.readable.borrow_mut().push(id.clone());
        }
    }
}

/// Which client a source tells of.
#[derive(Debug, Clone)]
pub(super) enum Told {
    /// A client's socket, by the client's id: set once the display served
    /// it, which is after its source was made -- none can be told before,
    /// as the loop dispatches nothing in between.
    Client(Rc<OnceCell<ClientId>>),
    /// A socket watched for its peer's reading.
    Reading,
}

/// The loop the clients' sockets are sources of, whatever the data its
/// dispatch hands on.
pub(super) trait Sources: fmt::Debug {
    /// `socket` a source of the loop, telling `named` of `told`.
    ///
    /// # Errors
    ///
    /// What the loop refused: its registration, or the loop ended.
    fn insert_socket(
        &self,
        socket: Socket,
        told: Told,
        named: Rc<Named>,
    ) -> Result<RegistrationToken, Error>;

    /// The source `token` out of the loop, and dropped with its
    /// descriptor. A loop that ended has dropped it already, and one the
    /// kernel refused to take it out of keeps nothing of it but its watch,
    /// which goes as the socket's last descriptor closes, and names a
    /// token no source holds until then.
    fn remove_socket(&self, token: RegistrationToken);
}

impl<D: 'static> Sources for LoopHandle<D> {
    fn insert_socket(
        &self,
        socket: Socket,
        told: Told,
        named: Rc<Named>,
    ) -> Result<RegistrationToken, Error> {
        self.insert_source(socket, move |readiness, _: &mut D| {
            named.tell(&told, readiness);
            Ok(PostAction::Continue)
        })
    }

    fn remove_socket(&self, token: RegistrationToken) {
        let _gone = self.remove(token);
    }
}

/// A client's socket as a source of the loop: its holder's end, which
/// changes what it is watched for, and its place.
#[derive(Debug)]
pub(super) struct Source {
    watching: Watching<Arc<UnixStream>>,
    /// The id its source tells, once set.
    id: Rc<OnceCell<ClientId>>,
    /// Its place in the loop: none while the clients have no loop, nor
    /// where the loop they were given refused it -- made a source at the
    /// next loop they are given ([`Sockets::serve_on`]).
    token: Option<RegistrationToken>,
}

impl Source {
    /// The client it tells of named `id`, as the display served it.
    pub(super) fn name(&self, id: ClientId) {
        let _first = self.id.set(id);
    }

    /// Watched for room to write too while `awaited`, for something to
    /// read alone otherwise -- at once where it is in the loop: whether it
    /// is so watched now. A change the kernel did not take is asked again
    /// at the next turn.
    pub(super) fn await_room(&self, awaited: bool) -> bool {
        self.watching.watch(interest(awaited)).is_ok()
    }
}

/// What a client's socket is watched for: room to write too while it is
/// `awaited`, something to read alone otherwise.
const fn interest(awaited: bool) -> Interest {
    if awaited {
        Interest::BOTH
    } else {
        Interest::READ
    }
}

/// The clients' sockets as sources of the loop, and what the loop named
/// of them.
#[derive(Debug, Default)]
pub(super) struct Sockets {
    /// The loop, once the clients were given one.
    sources: Option<Box<dyn Sources>>,
    named: Rc<Named>,
}

impl Sockets {
    /// `socket`, a client's, watched for something to read from now on --
    /// in the loop where there is one, once it is given one otherwise.
    ///
    /// # Errors
    ///
    /// What the loop refused: no memory, or the user's watches used up.
    pub(super) fn watch(&self, socket: &Arc<UnixStream>) -> Result<Source, Error> {
        let source = Socket::new(Arc::clone(socket));
        let watching = source.watching();
        let id = Rc::new(OnceCell::new());
        let told = Told::Client(Rc::clone(&id));
        let token = match &self.sources {
            Some(sources) => Some(sources.insert_socket(source, told, Rc::clone(&self.named))?),
            None => None,
        };
        Ok(Source {
            watching,
            id,
            token,
        })
    }

    /// `watch` out of the loop, its descriptor closed with it.
    pub(super) fn forget(&self, watch: &Source) {
        if let (Some(sources), Some(token)) = (&self.sources, watch.token) {
            sources.remove_socket(token);
        }
    }

    /// The clients' sockets sources of `sources` from now on, each of
    /// `served` -- a source, its socket, and whether it is awaited for
    /// room -- made one at once: taken out of the loop it was a source of
    /// before, where it was one, and watched as it was there. The watches
    /// of a peer's reading are the caller's to take out first
    /// ([`Self::unwatch_reading`]), and to make anew on this loop.
    ///
    /// # Errors
    ///
    /// What the loop refused of one of them, which is left out of it: the
    /// clients cannot be served on that loop. Those after it wait, out of
    /// every loop, as a client served before any loop waits, until the
    /// clients are given a loop again.
    pub(super) fn serve_on<'a>(
        &mut self,
        sources: Box<dyn Sources>,
        served: impl IntoIterator<Item = (&'a mut Source, &'a Arc<UnixStream>, bool)>,
    ) -> Result<(), Error> {
        let before = self.sources.take();
        let mut served: Vec<_> = served.into_iter().collect();
        // Every one out of the loop it was a source of first, so that none
        // keeps a place of a loop it is no source of where the new loop
        // refuses one before it.
        for (watch, _, _) in &mut served {
            if let (Some(before), Some(token)) = (&before, watch.token.take()) {
                before.remove_socket(token);
            }
        }
        let sources = &**self.sources.insert(sources);
        for (watch, socket, awaited) in served {
            let source = Socket::with_interest(Arc::clone(socket), interest(awaited));
            watch.watching = source.watching();
            let told = Told::Client(Rc::clone(&watch.id));
            watch.token = Some(sources.insert_socket(source, told, Rc::clone(&self.named))?);
        }
        Ok(())
    }

    /// `socket` watched for its peer's reading, by its edges, as a source
    /// of a second descriptor of it: its place in the loop, or none where
    /// there is no loop yet, no descriptor could be made or the loop
    /// refused it -- asked again at the next turn.
    pub(super) fn watch_reading(&self, socket: &UnixStream) -> Option<RegistrationToken> {
        let sources = self.sources.as_ref()?;
        let second = Arc::new(socket.try_clone().ok()?);
        let source = Socket::with_interest(second, Interest::WRITE).edge();
        sources
            .insert_socket(source, Told::Reading, Rc::clone(&self.named))
            .ok()
    }

    /// The watch of a peer's reading `token` out of the loop.
    pub(super) fn unwatch_reading(&self, token: RegistrationToken) {
        // Made in the clients' loop alone, and taken out before another
        // is given them: it is in the one they have.
        self.sources
            .iter()
            .for_each(|sources| sources.remove_socket(token));
    }

    /// The clients named readable since the last take, in the order they
    /// were named, and the wake forgotten.
    pub(super) fn take_readable(&self) -> Vec<ClientId> {
        self.named.woken.set(false);
        std::mem::take(&mut *self.named.readable.borrow_mut())
    }

    /// Whether a client's source woke since the last take: something to
    /// read, room on a connection awaited, or a peer's reading.
    pub(super) fn woken(&self) -> bool {
        self.named.woken.get()
    }

    /// Whether a client was named readable since the last take.
    pub(super) fn readable(&self) -> bool {
        !self.named.readable.borrow().is_empty()
    }
}
