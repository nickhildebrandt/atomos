// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5's `error` by Elinor Berger and the calloop
// contributors, under the MIT licence (ATTRIBUTION.md); its kinds atomos's
// own.

//! What the event loop fails with.

use std::io;
use std::path::PathBuf;

use atomos_syscall_process::Errno;

/// Why the event loop, or a source in it, failed.
#[derive(Debug, thiserror::Error)]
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
    /// A source failed while it processed its events: its callback, or what
    /// it read.
    #[error("an event source failed")]
    Source(#[source] io::Error),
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
    /// The source is processing its events: a callback asked the loop to
    /// take out or put back its own source, which only the
    /// [`PostAction`](crate::PostAction) it returns can.
    #[error("the source is processing its events")]
    Busy,
    /// A file asked to be watched by a path that names no file in a
    /// directory: the root, `.`, an empty path, or one that ends in `..`.
    #[error("{} names no file in a directory to watch", path.display())]
    Unnamed {
        /// The path.
        path: PathBuf,
    },
}

impl Error {
    /// The error of `call`, refused with `errno`: for `map_err`.
    pub(crate) fn kernel(call: &'static str) -> impl FnOnce(Errno) -> Self {
        move |errno| Self::Kernel { call, errno }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use atomos_syscall_process::Errno;

    use super::Error;

    #[test]
    fn each_error_says_what_failed() {
        let said = [
            Error::kernel("epoll_ctl")(Errno::PERM),
            Error::Source(io::Error::other("unreadable")),
            Error::Exhausted { what: "source" },
            Error::Stale,
            Error::Busy,
            Error::Unnamed {
                path: PathBuf::from("/srv/.."),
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
                "/srv/.. names no file in a directory to watch",
            ]
        );
        let error = Error::kernel("epoll_ctl")(Errno::PERM);
        let cause = std::error::Error::source(&error).map(ToString::to_string);
        assert_eq!(cause, Some(Errno::PERM.to_string()));
    }
}
