// SPDX-License-Identifier: Apache-2.0

//! The [`Server`] on a thread of its own, for an owner with no loop of its
//! own to wait in -- atomos-testd's keeper of its world's clock, a test's
//! time service: what the owner publishes is handed to the thread, which
//! a ping wakes. The thread waits in an event loop of its own (decision
//! 0149): on the ping, on the server's descriptors -- each a source of the
//! loop for what the server watches it for, inserted again at every turn
//! as the set changes -- and on no timer but the serving core's own pause
//! after a failure to accept ([`Server::within`]).

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_error::said;
use atomos_event_loop::{
    EventLoop, Generic, Interest, Ping, PingSource, PostAction, RegistrationToken, make_ping,
};
use atomos_journal::message::time::TIME_INTERFACE_UNSERVED;
use atomos_journal::{Priority, Said};
use atomos_syscall::event::PollFlags;

use crate::Synchronisation;
use crate::server::{Product, Server};

/// What the owner hands the thread.
#[derive(Debug)]
enum Told {
    /// A synchronisation to publish.
    Published(Synchronisation),
    /// The word to stop.
    Stop,
}

/// Where the thread says what the server has to say, each line with its
/// message: a connection refused or ended, or why it could serve no more.
pub type Say = Box<dyn FnMut(Said) + Send>;

/// A server on a thread of its own, stopped as it is dropped.
#[derive(Debug)]
pub struct Serving {
    tell: Sender<Told>,
    /// What wakes the thread, pinged once for each thing told.
    wake: Ping,
    thread: Option<JoinHandle<()>>,
}

/// Why the server's descriptors could not be waited on: one could not be
/// held for the wait, or the event loop failed.
#[derive(Debug, thiserror::Error)]
pub enum Unwaited {
    /// A descriptor of the server's could not be copied for the loop to
    /// hold while it waits.
    #[error("a descriptor of the interface's could not be held for the wait")]
    Held(#[source] io::Error),
    /// The event loop failed: a source's registration, or the wait.
    #[error("the interface's event loop failed")]
    Loop(#[source] atomos_event_loop::Error),
}

impl Serving {
    /// The interface served on `listener` for `product` from a thread of
    /// its own, answering with `now` until another is published; what the
    /// server has to say said by `say`.
    ///
    /// # Errors
    ///
    /// Where the socket cannot be made not to wait or put in the serving
    /// core's loop, no ping can be made, or no thread started.
    pub fn started(
        listener: UnixListener,
        product: Product,
        now: Synchronisation,
        say: Say,
    ) -> Result<Self, io::Error> {
        let (tell, told) = channel();
        // The server and the ping's source are made on the thread, whose
        // loop holds them: the ping's end, or why they could not be made,
        // is handed back once, and the thread ends where they were not.
        let (made, making) = sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("time interface".to_owned())
            .spawn(move || {
                let (wake, woken) = match make_ping() {
                    Ok(pinged) => pinged,
                    Err(error) => {
                        let _ = made.send(Err(io::Error::other(error)));
                        return;
                    }
                };
                match Server::listening(listener, product, now) {
                    Ok(server) => {
                        let _ = made.send(Ok(wake));
                        served(server, (woken, told), say);
                    }
                    Err(error) => {
                        let _ = made.send(Err(error));
                    }
                }
            })?;
        // The thread sends once before it serves, or ends: either ends the
        // wait.
        match making.recv() {
            Ok(Ok(wake)) => Ok(Self {
                tell,
                wake,
                thread: Some(thread),
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err(io::Error::other(
                    "the interface's thread ended as it started",
                ))
            }
        }
    }

    /// `now` published: sent to every watcher where it differs from the
    /// synchronisation last published, and what a call is answered with
    /// from then on.
    pub fn publish(&self, now: Synchronisation) {
        self.told(Told::Published(now));
    }

    /// `told` handed to the thread, and the thread woken. A thread that
    /// ended is told nothing: it said why as it ended.
    fn told(&self, told: Told) {
        if self.tell.send(told).is_ok() {
            self.wake.ping();
        }
    }
}

impl Drop for Serving {
    /// The thread stopped, and waited for: its connections end with it.
    fn drop(&mut self) {
        self.told(Told::Stop);
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// The thread's work: `server`'s descriptors and `woken` waited on in an
/// event loop of the thread's own, the server served as they are ready,
/// and what comes over `told` done -- until the word to stop, or the owner
/// is gone. What fails is said, and ends the thread.
fn served(mut server: Server, (woken, told): (PingSource, Receiver<Told>), mut say: Say) {
    let mut event_loop = match EventLoop::<bool>::new() {
        Ok(event_loop) => event_loop,
        Err(error) => {
            say(unwaited(&Unwaited::Loop(error)));
            return;
        }
    };
    if let Err(error) = event_loop
        .handle()
        .insert_source(woken, |(), woke: &mut bool| *woke = true)
    {
        say(unwaited(&Unwaited::Loop(error)));
        return;
    }
    loop {
        let mut woke = false;
        let within = server.within();
        if let Err(error) = waited_in(&mut event_loop, &server, within, &mut woke) {
            say(unwaited(&error));
            return;
        }
        if woke {
            loop {
                match told.try_recv() {
                    Ok(Told::Published(now)) => server.publish(now),
                    Ok(Told::Stop) | Err(TryRecvError::Disconnected) => return,
                    Err(TryRecvError::Empty) => break,
                }
            }
        }
        server.served();
        for note in server.notes() {
            say(note);
        }
    }
}

/// One wait of `event_loop` -- for its own sources, handed `data` -- and
/// of `server`'s descriptors beside them, `within` at most (none: until a
/// source has events): each descriptor a source of the loop for what the
/// server watches it for -- to read, and to write where it holds bytes to
/// send -- inserted for this wait and taken out once it ended, as the
/// server's set changes from one wait to the next. The loop holds a copy
/// of each for the wait alone, so that a connection the server lets go
/// after it is closed with it. That one is ready is told by the server's
/// own reading, not here: it serves them all.
///
/// # Errors
///
/// [`Unwaited`], where a descriptor could not be copied, a source could
/// not be inserted, or the wait failed. The sources inserted are taken out
/// all the same.
pub(crate) fn waited_in<Data: 'static>(
    event_loop: &mut EventLoop<Data>,
    server: &Server,
    within: Option<Duration>,
    data: &mut Data,
) -> Result<(), Unwaited> {
    let handle = event_loop.handle();
    let mut inserted: Vec<RegistrationToken> = Vec::new();
    let mut waited = server
        .watched()
        .into_iter()
        .try_for_each(|(descriptor, events)| {
            let held = descriptor.try_clone_to_owned().map_err(Unwaited::Held)?;
            let interest = if events.contains(PollFlags::OUT) {
                Interest::BOTH
            } else {
                Interest::READ
            };
            let source: Generic<OwnedFd, io::Error> = Generic::with_interest(held, interest);
            let token = handle
                .insert_source(source, |_, _: &mut Data| Ok(PostAction::Continue))
                .map_err(Unwaited::Loop)?;
            inserted.push(token);
            Ok(())
        });
    if waited.is_ok() {
        waited = event_loop.dispatch(within, data).map_err(Unwaited::Loop);
    }
    for token in inserted {
        let taken = handle.remove(token).map_err(Unwaited::Loop);
        waited = waited.and(taken);
    }
    waited
}

/// What a wait that failed says, which ends the thread.
fn unwaited(error: &Unwaited) -> Said {
    unserved(format_args!(
        "the interface's sockets could not be waited on: {}",
        said(error)
    ))
}

/// What the interface not served says, `why`, an error: the one place
/// TIME_INTERFACE_UNSERVED is said, for this thread and for the
/// synchronising process that could not begin to serve it (C-WARNINGS-2).
pub fn unserved(why: impl std::fmt::Display) -> Said {
    (Priority::Error, &TIME_INTERFACE_UNSERVED, why.to_string())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, Mutex};

    use atomos_testkit::timeout::Timeout;

    use super::{Serving, Unwaited, unwaited};
    use crate::client::Client;
    use crate::server::Product;
    use crate::{INTERFACE, Standing, Synchronisation};

    #[test]
    fn what_the_owner_publishes_is_answered_and_watched_until_it_drops_it() {
        let directory = atomos_testkit::shallow::directory("time-interface").expect("a directory");
        let path = directory.path().join(INTERFACE);
        let said = Arc::new(Mutex::new(Vec::new()));
        let heard = Arc::clone(&said);
        let serving = Serving::started(
            UnixListener::bind(&path).expect("bound"),
            Product {
                name: "a test",
                version: "0",
            },
            Synchronisation::default(),
            Box::new(move |note| heard.lock().expect("held").push(note)),
        )
        .expect("started");
        let within = Timeout::Answer.duration();
        let mut watching = Client::connect(&path)
            .expect("connected")
            .watch(within)
            .expect("watched");
        assert_eq!(
            watching.next(within).expect("now").standing,
            Standing::Unset
        );
        let synchronised = Synchronisation {
            standing: Standing::Synchronised,
            stratum: 1,
            ..Synchronisation::default()
        };
        serving.publish(synchronised.clone());
        assert_eq!(watching.next(within).expect("changed"), synchronised);
        assert_eq!(
            Client::connect(&path)
                .expect("connected")
                .status(within)
                .expect("asked"),
            synchronised
        );
        // A caller that sends a reply, which no caller may: ended, and
        // that said.
        let mut replying = UnixStream::connect(&path).expect("connected");
        replying.write_all(b"{\"parameters\":{}}\0").expect("sent");
        replying.read_to_end(&mut Vec::new()).expect("ended");
        // Dropped: the thread stops, and the watch ends with it.
        drop(serving);
        assert!(watching.next(within).is_err());
        let notes = said.lock().expect("held").clone();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].2.contains("was ended"), "{notes:?}");
    }

    #[test]
    fn a_wait_that_failed_is_said_as_the_interface_unserved() {
        let note = unwaited(&Unwaited::Loop(atomos_event_loop::Error::Ended));
        assert!(
            matches!(note.0, atomos_journal::Priority::Error),
            "{note:?}"
        );
        assert!(
            note.2
                .starts_with("the interface's sockets could not be waited on: "),
            "{note:?}"
        );
        assert!(note.2.contains("the event loop has ended"), "{note:?}");
    }
}
