// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon on the one serving core: the terminal's controlling side a
//! source of the serving loop, read at every turn it has something, one
//! slice a turn, and written while answers wait; at the program's end the
//! last screen held for [`HOLD`], and the daemon's end after it.
//!
//! **Slices.** One read of the controlling side takes at most [`SLICE`]
//! bytes, and each is fed to the emulator before the loop turns: the loop
//! then serves every other source that is ready -- the answers written
//! back, and from 06-terminald2 on a view's input and its attach -- before
//! the next slice is read, as the controlling side is waited for
//! level-triggered and is told again while it has more. A flood a program
//! writes never holds the program's input behind it for longer than one
//! slice (codequality-r21-3).
//!
//! **The end.** The kernel answers a read of the controlling side with
//! `EIO` once every process has closed the terminal side -- the program and
//! whatever it started --, after what they wrote is read (Linux's
//! `n_tty_read`: what waits first, then the end); not before the terminal
//! side was first opened, so a daemon started before its program waits
//! for it. The daemon takes the end, or a failure of the terminal said in
//! the journal, as the program's: it closes the controlling side, which
//! lets the terminal go -- nothing opens its terminal side again, and
//! nothing written to it waits on a daemon that reads no more --, lets the
//! answers owed go, keeps the screen, and ends [`HOLD`] later, on the
//! loop's monotonic clock, which a suspend of the machine stops.

use std::fs::File;
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::Duration;

use atomos_event_loop::{
    Generic, Interest, LoopHandle, PostAction, Readiness, Stop, TimeoutAction, Timer, Watching,
};
use atomos_journal::message::terminald::{TERMINALD_ANSWERS_DROPPED, TERMINALD_TERMINAL_FAILED};
use atomos_journal::{Journal, Priority};
use atomos_serving::Service;
use atomos_syscall::fs::OFlags;
use atomos_syscall_process::Errno;

use crate::keeper::Keeper;

/// The most bytes of what a program wrote read and fed to the emulator at
/// one turn of the loop: 4 KiB, the line discipline's room on the
/// controlling side (`N_TTY_BUF_SIZE`, Linux's `include/linux/tty.h`), which
/// one read of it returns at most; counted in bytes until the emulator
/// counts its work (06-termwork, codequality-r21-3: a byte of `ESC # 8`
/// writes a whole screen), which the slices then count in its place.
pub const SLICE: usize = 4096;

/// How long a finished program's last screen is kept: a day (the study
/// rustterminal, section 3.3: "at most 24 h"), reckoned from its end.
pub const HOLD: Duration = Duration::from_hours(24);

/// The name systemd hands the controlling side under (`LISTEN_FDNAMES`):
/// `ExtraFileDescriptors=` of the daemon's unit, and its file descriptor
/// store after a restart (06-terminald3).
pub const HANDED_AS: &str = "controller";

/// Where a terminal's program stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Life {
    /// It runs, or has not opened its terminal yet: what it writes is read.
    Running,
    /// It ended: its last screen is kept until the hold's end, when the
    /// daemon ends.
    Held,
}

/// Why the daemon failed: its loop, or a source of it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The serving loop, or a source of it, failed.
    #[error("the daemon's loop failed")]
    Serving(#[from] atomos_serving::Error),
    /// The loop refused a source, or its end's timer.
    #[error("the daemon's loop refused a source")]
    Loop(#[from] atomos_event_loop::Error),
    /// The controlling side could not be made to be read without a wait.
    #[error("the terminal could not be read without a wait")]
    Unwaited(#[source] Errno),
}

/// A terminal's daemon: its keeper and where its program stands; the data
/// of its [`Service`], whose loop holds the controlling side, in its
/// source and in that source's callback alone, so that the side is closed
/// as the source leaves the loop.
#[derive(Debug)]
pub struct Daemon<J: Journal + 'static> {
    /// The emulator and the answers owed.
    keeper: Keeper,
    /// The bytes read of what the program wrote.
    read: u64,
    /// Where the bytes of one read land.
    slice: Box<[u8; SLICE]>,
    /// Where the program stands.
    life: Life,
    /// The loop, for the hold's timer.
    handle: LoopHandle<Self>,
    /// What ends the daemon once the hold is over.
    stop: Stop,
    /// Where it says what the journal is to hear.
    journal: J,
}

impl<J: Journal + 'static> Daemon<J> {
    /// The daemon of the terminal whose controlling side is `controller`,
    /// its source inserted into `service`'s loop, saying what it says to
    /// `journal`; the program running.
    ///
    /// # Errors
    ///
    /// [`Error::Unwaited`] where `controller` cannot be made to be read
    /// without a wait, and [`Error::Loop`] where the loop refuses it.
    pub fn serving(
        service: &Service<Self>,
        controller: OwnedFd,
        journal: J,
    ) -> Result<Self, Error> {
        atomos_syscall::fs::fcntl_setfl(&controller, OFlags::NONBLOCK).map_err(Error::Unwaited)?;
        let source = Generic::new(Rc::new(File::from(controller)));
        let controller = source.watching();
        service
            .handle()
            .insert_source(source, move |ready, daemon: &mut Self| {
                daemon.turned(&controller, ready)
            })?;
        Ok(Self {
            keeper: Keeper::new(),
            read: 0,
            slice: Box::new([0; SLICE]),
            life: Life::Running,
            handle: service.handle(),
            stop: service.stop(),
            journal,
        })
    }

    /// The emulator and the answers owed.
    #[must_use]
    pub const fn keeper(&self) -> &Keeper {
        &self.keeper
    }

    /// Where the program stands.
    #[must_use]
    pub const fn life(&self) -> Life {
        self.life
    }

    /// How many bytes of what the program wrote were read.
    #[must_use]
    pub const fn read(&self) -> u64 {
        self.read
    }

    /// What it said to the journal.
    #[must_use]
    pub const fn journal(&self) -> &J {
        &self.journal
    }

    /// One turn of the controlling side, `controller`, as ready as `ready`
    /// says: the answers owed written as far as the terminal takes them,
    /// then one slice read and fed; waited for to write as well while
    /// answers wait.
    fn turned(
        &mut self,
        controller: &Watching<Rc<File>>,
        ready: Readiness,
    ) -> Result<PostAction, Error> {
        let mut file: &File = controller.get_ref();
        if ready.writable && !self.keeper.answers().is_empty() {
            match file.write(self.keeper.answers()) {
                Ok(written) => self.keeper.written(written),
                // No room: written at a later turn. The end: told by the
                // read.
                Err(error) if error.kind() == ErrorKind::WouldBlock || ended(&error) => {}
                Err(error) => return self.end(Some(&error)),
            }
        }
        if ready.readable {
            match file.read(&mut self.slice[..]) {
                // An end of file: what read(2) says of a descriptor at its
                // end, which a terminal's controlling side says by `EIO`.
                Ok(0) => return self.end(None),
                Ok(read) => {
                    self.read = self
                        .read
                        .saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
                    if let Some(dropped) = self.keeper.fed(&self.slice[..read]) {
                        let journal: &mut dyn Journal = &mut self.journal;
                        journal.say(
                            Priority::Info,
                            &TERMINALD_ANSWERS_DROPPED,
                            format_args!("{dropped} bytes of answers dropped, and every answer after them until the program has read those waiting"),
                        );
                    }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                Err(error) if ended(&error) => return self.end(None),
                Err(error) => return self.end(Some(&error)),
            }
        }
        let interest = if self.keeper.answers().is_empty() {
            Interest::READ
        } else {
            Interest::BOTH
        };
        controller.watch(interest)?;
        Ok(PostAction::Continue)
    }

    /// The program's end, or the terminal's `failure` said: the
    /// controlling side's source out of the loop, and with it the side
    /// closed, the answers owed let go, the screen held, and the daemon's
    /// end set for [`HOLD`] from now.
    fn end(&mut self, failure: Option<&std::io::Error>) -> Result<PostAction, Error> {
        if let Some(failure) = failure {
            let journal: &mut dyn Journal = &mut self.journal;
            journal.say(
                Priority::Warning,
                &TERMINALD_TERMINAL_FAILED,
                atomos_error::said(failure),
            );
        }
        self.keeper.ended();
        self.life = Life::Held;
        let stop = self.stop.clone();
        self.handle
            .insert_source(Timer::from_duration(HOLD), move |_, _: &mut Self| {
                stop.stop();
                TimeoutAction::Drop
            })?;
        Ok(PostAction::Remove)
    }
}

/// Whether `error` is the terminal's end: `EIO`, the kernel's answer to a
/// read once every process closed its terminal side (`n_tty_read`), and to
/// a write once it is hung up.
fn ended(error: &std::io::Error) -> bool {
    Errno::from_io_error(error) == Some(Errno::IO)
}

#[cfg(test)]
mod tests;
