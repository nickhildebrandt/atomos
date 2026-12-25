// SPDX-License-Identifier: Apache-2.0

//! A socket of the keyring's answered on a thread of its own until it is let
//! go: the one that gives and the one that keeps (decision 0033).
//!
//! Its loop ends once its stop is set and its `accept(2)` woken. What wakes
//! it is the socket's reading shut down (`shutdown(2)`, `SHUT_RD`): a
//! listening Unix socket whose reading is shut down accepts no more, and
//! answers every `accept(2)`, the one waiting among them, `EINVAL`. The
//! loop asks the stop before it answers what it accepted, so the
//! connection that came with the stop, or the refusal, is let go unanswered.

use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

/// A socket answered on a thread of its own: stopped, and its thread waited
/// for, when this is let go.
#[derive(Debug)]
pub struct Serving {
    /// The socket, shared with its thread.
    listener: Arc<UnixListener>,
    /// Set once the socket is to be answered no more.
    stop: Arc<AtomicBool>,
    /// The thread that answers it: there until this is let go.
    thread: Option<JoinHandle<()>>,
}

impl Serving {
    /// `listener` answered by `serve` on a thread of its own, `serve` handed
    /// the stop it is to end at once it is set, as [`crate::give::serve`]
    /// and [`crate::keep::serve`] do.
    pub fn on(
        listener: UnixListener,
        serve: impl FnOnce(&UnixListener, &AtomicBool) + Send + 'static,
    ) -> Self {
        let listener = Arc::new(listener);
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (listener, stop) = (Arc::clone(&listener), Arc::clone(&stop));
            std::thread::spawn(move || serve(&listener, &stop))
        };
        Self {
            listener,
            stop,
            thread: Some(thread),
        }
    }
}

/// Whether the loop is to accept again: not once `stop` is set, whatever it
/// accepted with it.
#[must_use]
pub fn going_on(stop: &AtomicBool) -> bool {
    // Ordering: Acquire -- pairs with the Release store as the server is dropped; the flag
    // publishes no data of its own, and on seeing it the loop only stops accepting.
    !stop.load(Ordering::Acquire)
}

impl Drop for Serving {
    /// Stops the answering and waits for its thread. A socket whose reading
    /// the kernel would not shut down -- only a descriptor that is no socket
    /// is refused that -- cannot be woken: its thread is left to end with the
    /// process rather than waited for. A thread that panicked has said so on
    /// standard error as it ended.
    fn drop(&mut self) {
        // Ordering: Release -- pairs with the Acquire load in `going_on`; the flag publishes
        // no data of its own.
        self.stop.store(true, Ordering::Release);
        let woken = atomos_syscall::net::shutdown_reading(&*self.listener).is_ok();
        let _ = self.thread.take().filter(|_| woken).map(JoinHandle::join);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::mpsc;

    use atomos_testkit::timeout::Timeout;

    use super::{Serving, going_on};

    #[test]
    fn a_socket_answered_until_it_is_let_go_then_ends_its_thread_and_answers_no_more() {
        // A state transition: answering, then let go. Oracles: the thread's
        // own end, said as it ends, and the kernel's refusal of a
        // connection to a socket nobody holds (ECONNREFUSED, unix(7)).
        let at = atomos_testkit::shallow::directory("keyring-serving").expect("a directory");
        let socket = at.path().join("socket");
        let (accepted, accepting) = mpsc::channel();
        let (ended, ending) = mpsc::channel();
        let serving = Serving::on(
            UnixListener::bind(&socket).expect("bound"),
            move |listener, stop| {
                for connection in listener.incoming().take_while(|_| going_on(stop)) {
                    accepted.send(connection.is_ok()).expect("the test listens");
                }
                ended.send(()).expect("the test listens");
            },
        );
        let _first = UnixStream::connect(&socket).expect("answered");
        assert_eq!(
            atomos_testkit::waited::received(&accepting, Timeout::Answer),
            Ok(true)
        );
        let (dropped, dropping) = mpsc::channel();
        std::thread::spawn(move || {
            drop(serving);
            dropped.send(()).expect("the test listens");
        });
        assert_eq!(
            atomos_testkit::waited::received(&dropping, Timeout::Answer),
            Ok(())
        );
        assert_eq!(ending.try_recv(), Ok(()));
        // Woken by the stop, nothing more was answered.
        assert!(accepting.try_recv().is_err());
        assert_eq!(
            UnixStream::connect(&socket)
                .map(drop)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::ConnectionRefused)
        );
    }
}
