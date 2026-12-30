// SPDX-License-Identifier: Apache-2.0

//! The [`Server`] on a thread of its own, for an owner with no loop of its
//! own to wait in -- atomos-testd's keeper of its world's clock, a test's
//! time service: what the owner publishes is handed to the thread, which
//! an eventfd wakes; the thread waits on nothing else but the server's
//! descriptors, and on no timer but the serving core's own pause after a
//! failure to accept ([`Server::within`]).

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel, sync_channel};
use std::thread::JoinHandle;

use atomos_error::said;
use atomos_journal::message::time::TIME_INTERFACE_UNSERVED;
use atomos_journal::{Priority, Said};
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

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
    /// The eventfd that wakes the thread, written once for each thing told.
    wake: File,
    thread: Option<JoinHandle<()>>,
}

impl Serving {
    /// The interface served on `listener` for `product` from a thread of
    /// its own, answering with `now` until another is published; what the
    /// server has to say said by `say`.
    ///
    /// # Errors
    ///
    /// Where the socket cannot be made not to wait or put in the serving
    /// core's loop, no eventfd can be made, or no thread started.
    pub fn started(
        listener: UnixListener,
        product: Product,
        now: Synchronisation,
        say: Say,
    ) -> Result<Self, io::Error> {
        let wake = File::from(eventfd(0, EventfdFlags::NONBLOCK)?);
        let woken = wake.try_clone()?;
        let (tell, told) = channel();
        // The server is made on its thread, whose loop it is: whether it
        // could be is handed back once, and the thread ends where not.
        let (made, making) = sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("time interface".to_owned())
            .spawn(move || match Server::listening(listener, product, now) {
                Ok(server) => {
                    let _ = made.send(Ok(()));
                    served(server, (woken, told), say);
                }
                Err(error) => {
                    let _ = made.send(Err(error));
                }
            })?;
        // The thread sends once before it serves, or ends: either ends the
        // wait.
        match making.recv() {
            Ok(Ok(())) => Ok(Self {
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
        let _ = self
            .tell
            .send(told)
            .map(|()| (&self.wake).write_all(&1_u64.to_ne_bytes()));
    }
}

impl Drop for Serving {
    /// The thread stopped, and waited for: its connections end with it.
    fn drop(&mut self) {
        self.told(Told::Stop);
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// The thread's work: `server`'s descriptors and `woken` waited on, the
/// server served as they are ready, and what comes over `told` done --
/// until the word to stop, or the owner is gone. What fails is said, and
/// ends the thread.
fn served(mut server: Server, (mut woken, told): (File, Receiver<Told>), mut say: Say) {
    while let Some(wake) = waited(&server, &woken, &mut say) {
        if wake {
            // The counter read back to nought; what it counted is in the
            // channel.
            let _ = woken.read(&mut [0; 8]);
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

/// `server`'s descriptors and `woken` waited on -- not at all where a call
/// is pending, and no longer than the serving core's pause -- and whether
/// `woken` is ready ([`woke`]).
fn waited(server: &Server, woken: &File, say: &mut Say) -> Option<bool> {
    let watched = server.watched();
    let mut descriptors = vec![PollFd::new(woken, PollFlags::IN)];
    descriptors.extend(
        watched
            .iter()
            .map(|(descriptor, events)| PollFd::new(descriptor, *events)),
    );
    let within = server.within().map(Timespec::from);
    let ready =
        poll(&mut descriptors, within.as_ref()).map(|_| !descriptors[0].revents().is_empty());
    woke(ready, say)
}

/// Whether the wait `ready` came to says the owner woke the thread: not
/// where a signal cut it short, the server served all the same; nothing
/// where it failed otherwise, which is said, and ends the thread.
fn woke(ready: Result<bool, Errno>, say: &mut Say) -> Option<bool> {
    match ready {
        Ok(wake) => Some(wake),
        Err(Errno::INTR) => Some(false),
        Err(error) => {
            say((
                Priority::Error,
                &TIME_INTERFACE_UNSERVED,
                format!(
                    "the interface's sockets could not be waited on: {}",
                    said(&error)
                ),
            ));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, Mutex};

    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{Say, Serving, woke};
    use crate::client::Client;
    use crate::server::Product;
    use crate::{INTERFACE, Standing, Synchronisation};

    #[test]
    fn what_the_owner_publishes_is_answered_and_watched_until_it_drops_it() {
        let directory = tempfile::tempdir().expect("a directory");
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
    fn a_wait_a_signal_cut_short_serves_on_and_one_that_failed_ends_the_thread_said() {
        let said = Arc::new(Mutex::new(Vec::new()));
        let heard = Arc::clone(&said);
        let mut say: Say = Box::new(move |note| heard.lock().expect("held").push(note));
        assert_eq!(woke(Ok(true), &mut say), Some(true));
        assert_eq!(woke(Err(Errno::INTR), &mut say), Some(false));
        assert_eq!(woke(Err(Errno::NOMEM), &mut say), None);
        let notes = said.lock().expect("held").clone();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0]
                .2
                .starts_with("the interface's sockets could not be waited on: ")
        );
    }
}
