// SPDX-License-Identifier: GPL-3.0-or-later

//! A program's lines followed as it writes them: a thread of the test's own
//! reads one of its streams line by line into a channel, and a test waits
//! for the line it needs by the channel's `recv_timeout` -- woken by the
//! line itself, never looking again after a while (CONTRIBUTING.md §5d
//! rule 44). A program that ends, or closes the stream, ends the wait at
//! once. The program is ended with its follower, and the follower's
//! thread with it.
//!
//! What a program says on a pipe is its word on what it did: `PipeWire`'s
//! daemon that it listens, `pw-link --monitor` each port its registry
//! announces. A construction every test that starts such a program could
//! use, in the test kit's place (`atomos_testkit::told` hears a word on a
//! named pipe the program is told of; this one hears what the program
//! writes anyway).

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::Stdio;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::JoinHandle;

use atomos_syscall_process::supervision::Started;
use atomos_testkit::own_time::Within;
use atomos_testkit::run::Command;
use atomos_testkit::timeout::Timeout;

/// Which of a program's streams is followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stream {
    /// Its standard output.
    Output,
    /// Its standard error, where a daemon writes its log.
    Error,
}

/// A program started, one of its streams followed.
pub(crate) struct Followed {
    /// The program.
    child: Started,
    /// Its lines, as the follower read them, while a test may still wait
    /// for one ([`Followed::unheeded`] ends it).
    lines: Option<mpsc::Receiver<String>>,
    /// The follower's thread, which reads to the stream's end.
    reader: Option<JoinHandle<()>>,
}

impl Followed {
    /// `command` started -- `program`, which it runs -- its `stream`
    /// followed, each line written to `kept` too where there is one: the
    /// program's log, read where a wait fails.
    pub(crate) fn started(
        mut command: Command,
        program: &str,
        stream: Stream,
        kept: Option<File>,
    ) -> Self {
        match stream {
            Stream::Output => command.stdout(Stdio::piped()),
            Stream::Error => command.stderr(Stdio::piped()),
        };
        let mut child = command.spawn().unwrap_or_else(|error| {
            panic!(
                "{program}, which ci/host-setup.sh installs: {}",
                atomos_error::said(&error)
            )
        });
        let piped: Option<Box<dyn Read + Send>> = match stream {
            Stream::Output => child
                .take_output()
                .map(|out| Box::new(out) as Box<dyn Read + Send>),
            Stream::Error => child
                .take_errors()
                .map(|out| Box::new(out) as Box<dyn Read + Send>),
        };
        let piped = piped.unwrap_or_else(|| panic!("the followed stream is piped"));
        let (said, lines) = mpsc::channel();
        // Read to the stream's end, whoever listens: a program whose pipe
        // is full stops at its next write. Once nobody waits, a line is
        // queued for nobody: its send fails, and it goes to the log alone.
        let reader = std::thread::spawn(move || {
            let mut kept = kept;
            let mut reader = BufReader::new(piped);
            let mut line = Vec::new();
            while reader
                .read_until(b'\n', &mut line)
                .is_ok_and(|read| read > 0)
            {
                let text = String::from_utf8_lossy(&line).trim_end().to_owned();
                if let Some(file) = kept.as_mut() {
                    let _ = writeln!(file, "{text}");
                }
                let _ = said.send(text);
                line.clear();
            }
        });
        Self {
            child,
            lines: Some(lines),
            reader: Some(reader),
        }
    }

    /// No line is waited for any more: those the program says from now on
    /// go to its kept log alone, never queued -- a daemon's informational
    /// messages, for as long as it runs.
    pub(crate) fn unheeded(&mut self) {
        self.lines = None;
    }

    /// The first line not taken yet -- the follower keeps what the program
    /// said before it was asked -- that `wanted` takes, an answer's bound
    /// at most; else every line read meanwhile, the program having ended,
    /// or closed the stream, or said nothing wanted in time.
    pub(crate) fn line(&self, wanted: impl Fn(&str) -> bool) -> Result<String, Vec<String>> {
        // Bounded on the process's own time, which a loaded machine's run
        // queue does not spend (§5d rule 44): each receive waits at most
        // the bound, and the bound is looked at after each.
        let within = Within::new(Timeout::Answer.duration());
        let mut read = Vec::new();
        let Some(lines) = &self.lines else {
            return Err(read);
        };
        loop {
            match atomos_testkit::waited::received(lines, Timeout::Answer) {
                Ok(line) if wanted(&line) => return Ok(line),
                Ok(line) => read.push(line),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(read),
            }
            if within.passed() {
                return Err(read);
            }
        }
    }
}

impl Drop for Followed {
    /// The program ended, and then its follower, which reads the stream to
    /// the end the program's end makes.
    fn drop(&mut self) {
        self.child.kill();
        let _ =
            atomos_testkit::run::reaped(&mut self.child, atomos_testkit::timeout::Timeout::Answer);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
