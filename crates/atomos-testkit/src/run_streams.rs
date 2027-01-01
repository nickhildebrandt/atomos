// SPDX-License-Identifier: Apache-2.0

//! The threads a [`Run`](crate::run::Run) of a program keeps beside it: one
//! types its input, one forwards each of its streams as it is read, and one
//! waits for its end -- each telling the one that follows the run what it
//! heard ([`Heard`]).

use std::io::{Read, Write};
use std::sync::mpsc::{Receiver, Sender};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, WaitId, WaitIdOptions};

/// One of the streams a program says something on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stream {
    /// Standard output, and standard error too where they are merged.
    StandardOutput,
    /// Standard error, where it is apart.
    StandardError,
}

/// What a run's threads tell the one that waits for its end.
#[derive(Debug)]
pub(crate) enum Heard {
    /// Bytes a stream carried, in the order they were read.
    Said(Stream, Vec<u8>),
    /// A stream at its end: every process that held it closed it.
    Closed(std::io::Result<()>),
    /// The program ended, and is not reaped yet.
    Ended(std::io::Result<()>),
}

/// `input` written to `typing` -- the pipe, or the terminal's controlling
/// side, that is the program's standard input -- by a thread of its own,
/// and then what comes from `more` until its sender is dropped, and `end`
/// last; `typing` closed then. A write that fails is the program's not
/// reading -- a pipe's write fails only where nobody can read it any more
/// -- and what the program did instead its status and its output say, so
/// it is no failure here, and nothing is written after it.
pub(crate) fn typed(
    mut typing: impl Write + Send + 'static,
    (input, more): (Vec<u8>, Receiver<Vec<u8>>),
    end: &'static [u8],
) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .spawn(move || {
            let _ = std::iter::once(input)
                .chain(more)
                .chain(std::iter::once(end.to_vec()))
                .try_for_each(|bytes| typing.write_all(&bytes));
        })
        .map(drop)
}

/// The end of input a terminal's line discipline takes, typed at the start
/// of a line: `Ctrl-D`, the `VEOF` character every terminal has unless it is
/// set otherwise.
pub(crate) const END_OF_FILE: &[u8] = b"\x04";

/// A pseudo-terminal's controlling side, read to its end: `EIO`, as Linux
/// answers a read there once no process holds the terminal side.
pub(crate) struct Controlling(pub(crate) std::fs::File);

impl Read for Controlling {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        match self.0.read(buffer) {
            Err(error) if error.raw_os_error() == Some(Errno::IO.raw_os_error()) => Ok(0),
            read => read,
        }
    }
}

/// Every byte of `pipe` -- a pipe, or a terminal's [`Controlling`] side --
/// told to `to` as `stream` by a thread of its own as it is read, and then
/// that the pipe is at its end.
pub(crate) fn forwarded(
    stream: Stream,
    mut pipe: impl Read + Send + 'static,
    to: Sender<Heard>,
) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .spawn(move || {
            let mut forwarding = Forwarding { stream, to };
            let copied = std::io::copy(&mut pipe, &mut forwarding).and_then(|_| forwarding.flush());
            let _ = forwarding.to.send(Heard::Closed(copied));
        })
        .map(drop)
}

/// The end of the program whose process id `pid` tells once it is started,
/// waited for by a thread of its own and told to `to` -- and the program
/// left unreaped, a zombie: its process id, which is its group's, is no
/// other process's until [`run`](crate::run)'s following reaps it, so that a
/// `SIGKILL` to the group reaches the group and nothing else. A program that
/// never started is no end to tell.
pub(crate) fn waited(pid: Receiver<Option<Pid>>, to: Sender<Heard>) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .spawn(move || {
            if let Ok(Some(pid)) = pid.recv() {
                let waited = atomos_syscall_process::process::waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
                );
                let _ = to.send(Heard::Ended(waited.map(drop).map_err(std::io::Error::from)));
            }
        })
        .map(drop)
}

/// A writer that tells what is written to it as a stream's bytes.
struct Forwarding {
    /// The stream it is.
    stream: Stream,
    /// Who is told.
    to: Sender<Heard>,
}

impl Write for Forwarding {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // Nobody told any more is a run cut short: what is said after it is
        // nobody's, and the pipe is read on to its end.
        let _ = self.to.send(Heard::Said(self.stream, bytes.to_vec()));
        Ok(bytes.len())
    }

    /// Nothing is held back: each write is told at once.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
