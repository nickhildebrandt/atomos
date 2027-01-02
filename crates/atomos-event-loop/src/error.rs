// SPDX-License-Identifier: Apache-2.0

//! Follows `calloop`: `src/error.rs`; its kinds atomos's own.
//!
//! What the event loop fails with.

use std::io;
use std::path::PathBuf;

use atomos_syscall_process::Errno;

atomos_error::error! {
    /// Why the event loop, or a source in it, failed.
    #[derive(Debug)]
    pub enum Error {
        /// The kernel refused one of the loop's calls: its epoll instance made,
        /// a descriptor watched, a wait, the signal mask or a signalfd.
        #[error("the kernel refused the event loop's {call}")]
        Kernel {
            /// The call, as its manual page names it.
            call: &'static str,
            /// What the kernel answered.
            #[source]
            errno: Errno,
        },
        /// A source failed while it processed its events, its callback or
        /// what it read: the source's own error
        /// ([`EventSource::Error`](crate::EventSource::Error)) is the cause, of
        /// its own type, for a caller to inspect by `downcast_ref`.
        #[error("an event source failed")]
        Source(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
        /// Every token is taken: the loop holds as many sources as a token can
        /// number, or a source has asked for as many tokens in one
        /// registration.
        #[error("the event loop has no token left for another {what}")]
        Exhausted {
            /// What wanted one: a source, or a part of one.
            what: &'static str,
        },
        /// The registration token names no source the loop holds: it was
        /// removed, and its place may hold another.
        #[error("the event loop holds no source of this registration token")]
        Stale,
        /// The source is processing its events: its own callback asked the
        /// loop to take it out, which only the
        /// [`PostAction`](crate::PostAction) it returns can.
        #[error("the source is processing its events")]
        Busy,
        /// The loop has ended: a dispatch of it failed or was abandoned by a
        /// panic -- after which the timers that were due in it are lost -- or
        /// the loop itself is gone, and this is one of its handles.
        #[error("the event loop has ended")]
        Ended,
        /// Signals were to be blocked while the process runs more than its one
        /// thread: a signal sent to the process would go to a thread that does
        /// not block it, and take its default action there.
        #[error(
            "the signals cannot be blocked in every thread: the process runs {running} threads, and \
         a source of signals is made before any other thread starts"
        )]
        Threads {
            /// How many threads the process runs, its own counted.
            running: usize,
        },
        /// The process's threads could not be counted, so whether a source of
        /// signals may be made is not known.
        #[error("the process's threads could not be counted in {path}")]
        Uncounted {
            /// The directory of the process's threads that was read.
            path: &'static str,
            /// Why it could not be read.
            #[source]
            error: io::Error,
        },
        /// Signals were to be held for a scope in a thread that holds a scope
        /// already: the second would find the first's block, and put it back
        /// with its own when it went.
        #[error("the thread holds a scope of signals already, and a scope is not taken inside another")]
        Nested,
        /// Signals were to be held for a scope while another thread of the
        /// process does not block one of them: sent to the process, it would go
        /// to that thread and take its default action there.
        #[error(
            "thread {thread} of the process does not block {signal}: sent to the process, it would \
         take its default action there; start the process's other threads with it blocked"
        )]
        Unblocked {
            /// The thread's ID.
            thread: i32,
            /// The signal it does not block.
            signal: atomos_syscall_process::process::Signal,
        },
        /// A thread's mask could not be read, so whether every other thread
        /// blocks the signals of a scope is not known.
        #[error("a thread's signal mask could not be read in {}", path.display())]
        MaskUnread {
            /// The thread's status file, or the directory of the threads.
            path: PathBuf,
            /// Why it could not be read.
            #[source]
            error: io::Error,
        },
        /// A file asked to be watched by a path that names no file in a
        /// directory: the root, `.`, an empty path, or one that ends in `..`.
        #[error("{} names no file in a directory to watch", path.display())]
        Unnamed {
            /// The path.
            path: PathBuf,
        },
    }
}

impl Error {
    /// The error of `call`, refused with `errno`: for `map_err`.
    pub(crate) fn kernel(call: &'static str) -> impl FnOnce(Errno) -> Self {
        move |errno| Self::Kernel { call, errno }
    }

    /// The error of a source that failed with `error`: for `map_err`.
    pub(crate) fn source<E: std::error::Error + Send + Sync + 'static>(error: E) -> Self {
        Self::Source(Box::new(error))
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use atomos_syscall_process::Errno;

    use super::Error;

    /// Verifies: decision 0149 §4 ("every failure is returned").
    /// Technique: partition, one representative of each kind. Oracle:
    /// specification, CONTRIBUTING §6 (a cause is said once, as `source()`).
    #[test]
    fn each_error_says_what_failed_and_a_source_s_own_error_is_its_cause() {
        let said = [
            Error::kernel("epoll_ctl")(Errno::PERM),
            Error::source(io::Error::other("unreadable")),
            Error::Exhausted { what: "source" },
            Error::Stale,
            Error::Busy,
            Error::Ended,
            Error::Threads { running: 2 },
            Error::Uncounted {
                path: "/proc/self/task",
                error: io::Error::from(io::ErrorKind::NotFound),
            },
            Error::Unnamed {
                path: PathBuf::from("/srv/.."),
            },
            Error::Nested,
            Error::Unblocked {
                thread: 4242,
                signal: atomos_syscall_process::process::Signal::INT,
            },
            Error::MaskUnread {
                path: PathBuf::from("/proc/self/task/4242/status"),
                error: io::Error::from(io::ErrorKind::PermissionDenied),
            },
        ]
        .map(|error| error.to_string());
        assert_eq!(
            said,
            [
                "the kernel refused the event loop's epoll_ctl",
                "an event source failed",
                "the event loop has no token left for another source",
                "the event loop holds no source of this registration token",
                "the source is processing its events",
                "the event loop has ended",
                "the signals cannot be blocked in every thread: the process runs 2 threads, and a \
                 source of signals is made before any other thread starts",
                "the process's threads could not be counted in /proc/self/task",
                "/srv/.. names no file in a directory to watch",
                "the thread holds a scope of signals already, and a scope is not taken inside \
                 another",
                "thread 4242 of the process does not block SIGINT: sent to the process, it would \
                 take its default action there; start the process's other threads with it blocked",
                "a thread's signal mask could not be read in /proc/self/task/4242/status",
            ]
        );
        let error = Error::kernel("epoll_ctl")(Errno::PERM);
        let cause = std::error::Error::source(&error).map(ToString::to_string);
        assert_eq!(cause, Some(Errno::PERM.to_string()));
        // A source's own error is the cause, of its own type.
        let error = Error::source(Errno::INVAL);
        let cause = std::error::Error::source(&error)
            .and_then(|cause| cause.downcast_ref::<Errno>())
            .copied();
        assert_eq!(cause, Some(Errno::INVAL));
    }
}
