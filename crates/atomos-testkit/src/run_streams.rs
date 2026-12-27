// SPDX-License-Identifier: Apache-2.0

//! The threads a [`Run`](crate::run::Run) of a program keeps beside the
//! runner that follows it (`atomos_syscall_process::supervision`): one types
//! its input, and one reads its standard error where a hearer hears it as
//! it grows ([`Hearing`]).

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::process::ChildStdin;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::run::{Bound, Overrun};

/// How much of standard error is read at once.
const CHUNK: usize = 64 * 1024;

/// `input` written to standard input by a thread of its own, and then what
/// comes from `more` until its sender is dropped; standard input closed
/// then. A write that fails is the program's not reading -- a pipe's write
/// fails only where nobody can read it any more -- and what the program did
/// instead its status and its output say, so it is no failure here, and
/// nothing is written after it.
pub(crate) fn typed(
    mut typing: ChildStdin,
    input: Vec<u8>,
    more: Receiver<Vec<u8>>,
) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .spawn(move || {
            let _ = std::iter::once(input)
                .chain(more)
                .try_for_each(|bytes| typing.write_all(&bytes));
        })
        .map(drop)
}

/// A program's standard error read by a thread of its own to its end, its
/// hearer told all of it so far each time it grew ([`heard`]).
#[derive(Debug)]
pub(crate) struct Hearing {
    /// Told once the thread is done -- disconnected without a word where
    /// its hearer panicked.
    done: Receiver<()>,
    /// The thread: what it read, or why it could not.
    reading: JoinHandle<std::io::Result<Vec<u8>>>,
}

/// `errors` read by a thread of its own as the program writes it, `hearer`
/// told all of it so far each time it grew there -- on that thread, while
/// the program runs.
pub(crate) fn heard(
    mut errors: File,
    mut hearer: Box<dyn FnMut(&str) + Send>,
) -> Result<Hearing, std::io::Error> {
    let (told, done) = mpsc::channel();
    let reading = std::thread::Builder::new().spawn(move || {
        let mut said = Vec::new();
        let mut chunk = vec![0; CHUNK];
        let read = loop {
            match errors.read(&mut chunk) {
                Ok(0) => break Ok(said),
                Ok(read) => {
                    said.extend_from_slice(chunk.get(..read).unwrap_or_default());
                    hearer(&String::from_utf8_lossy(&said));
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => break Err(error),
            }
        };
        // Nobody told any more is a run given up: what it read is nobody's.
        let _ = told.send(());
        read
    })?;
    Ok(Hearing { done, reading })
}

impl Hearing {
    /// Whether its thread is done within `within` by the clock: standard
    /// error at its end, or its hearer panicked.
    pub(crate) fn done_within(&self, within: Duration) -> bool {
        !matches!(
            self.done.recv_timeout(within),
            Err(RecvTimeoutError::Timeout)
        )
    }

    /// What it read, its thread joined: at once, once it is done
    /// ([`Hearing::done_within`]). A hearer that panicked passes its panic
    /// on.
    pub(crate) fn read(self) -> std::io::Result<Vec<u8>> {
        self.reading
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    /// What it read of standard error to its end, waited for within what is
    /// left of `bound`: a process of the program's group that holds it open
    /// past the bound overruns it, as one that holds its output does.
    pub(crate) fn within(self, bound: &mut Bound) -> Result<std::io::Result<Vec<u8>>, Overrun> {
        loop {
            if self.done_within(bound.rest()?) {
                return Ok(self.read());
            }
        }
    }
}
