// SPDX-License-Identifier: Apache-2.0

//! The run's one job server (roadmap M15.122; basebuildplan §2.1 as
//! amended 2026-12-24; cioneworld §4.3 item 5): every program of every
//! recipe's build takes its jobs from it, so that a run's recipes together
//! run as many jobs as the machine has cores, and never a count of its own.
//!
//! **A client as cargo is.** The engine follows GNU make's protocol (its
//! manual, "Sharing Job Slots with GNU make"): where the run is handed a
//! jobserver ([`atomos_syscall_process::jobserver`]), it is that one's
//! client, so that no second admission stands beside the one that handed
//! it, and only where it is handed none it makes its own, of a token for
//! each core the machine gives the run, as the one function the CI's
//! allotment uses counts them
//! ([`atomos_syscall_process::machine::cores_here`]).
//!
//! **A named pipe, at one path.** The pool is a named pipe (make 4.4's
//! `fifo:` form): a recipe's build finds it at
//! [`atomos_recipe_runner::JOBSERVER`], where the sandbox binds it
//! ([`Pool::path`]), and every tool reads one `MAKEFLAGS`
//! ([`atomos_recipe_runner::makeflags`]) -- make, ninja from 1.13, cargo
//! and rustc. A pipe handed by its two descriptors has no path to bind
//! and is refused by name ([`Error::Piped`]). The engine holds the pipe
//! open for reading and writing, as make 4.4's own clients do: a server
//! that ends leaves the tokens in the pipe to the clients that hold it,
//! and a wait for one ends when one of them gives one back.
//!
//! **The token a client keeps.** Every client runs one job without a
//! token: the engine's own is the first recipe's, and it takes a token
//! for each further recipe it starts, holding it until the recipe ends
//! ([`Token`]); a recipe's make, ninja or cargo then runs its first job on
//! that token and takes the rest from the pool. So the pool's own server is
//! made with one token fewer than it counts, and a run of `count` tokens
//! runs `count` jobs at most, its recipes' first jobs among them.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use atomos_syscall::fs::{CWD, FileType, Mode, OFlags};
use atomos_syscall_process::Errno;
use atomos_syscall_process::jobserver::Named;
use atomos_syscall_process::locked::{self, Locked};
use atomos_syscall_process::machine::Uncounted;
use atomos_syscall_process::temporary::TemporaryDirectory;

/// The byte a token of the pool's own server is: any byte is one, and a
/// client gives back the byte it took.
const TOKEN: u8 = b'+';

/// The name of the pool's own named pipe, in a directory of its own.
const FIFO: &str = "jobserver";

/// Who may read and write the pool's own named pipe: its owner alone.
const OWNER: Mode = Mode::RUSR.union(Mode::WUSR);

atomos_error::error! {
    /// Why the run has no job server, or a token could not be had.
    #[derive(Debug)]
    pub enum Error {
        /// The run is handed a jobserver by a pipe's two descriptors.
        #[error(
            "the job server this run is handed is a pipe by its descriptors ({read},{write}): a \
             recipe's build finds the job server by one path, which only a named pipe has -- run it \
             under a job server of GNU make 4.4's named form (--jobserver-style=fifo), or under none"
        )]
        Piped {
            /// The end tokens are read from.
            read: i32,
            /// The end they are given back to.
            write: i32,
        },
        /// What the run is handed by name is no named pipe.
        #[error("the job server this run is handed, {}, is no named pipe", path.display())]
        NoFifo {
            /// What it names.
            path: PathBuf,
        },
        /// The named pipe could not be opened.
        #[error("the job server's named pipe {} could not be opened", path.display())]
        Opened {
            /// The pipe.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: Errno,
        },
        /// The pool's own server's named pipe could not be made in its
        /// directory.
        #[error("the run's own job server's named pipe could not be made")]
        Fifo(#[source] Errno),
        /// The pool's own server could not be made.
        #[error("the run's own job server could not be made in {}", place.display())]
        Made {
            /// Where.
            place: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The cores the run is told are no count.
        #[error("the run's job server cannot be counted")]
        Uncounted(#[from] Uncounted),
        /// A token could not be read.
        #[error("no token could be read from the job server {}", path.display())]
        Read {
            /// The pipe.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// No wait for a token could be made, or the wait failed.
        #[error("the wait for a token of the job server failed")]
        Waited(#[source] Errno),
    }
}

/// The run's pool of tokens: a named pipe, the pool's own or the one the
/// run is handed.
#[derive(Debug)]
pub struct Pool {
    /// The named pipe, as this machine names it.
    path: PathBuf,
    /// The pipe, open for reading and writing without waiting: a token is
    /// a byte read from it and given back by writing it again. Opened for
    /// both, so that the pool's own pipe keeps its tokens while no client
    /// has it open.
    fifo: File,
    /// The tokens it counts, the engine's own among them.
    count: usize,
    /// The engine's own token -- the one a client runs a job on without
    /// taking one --: an eventfd that counts one while it is free, so that
    /// a wait for a token sees it come back as it sees a byte.
    implicit: File,
    /// The pool's own server's directory, removed with it, and the lock
    /// it is held by until it is gone; none for a pipe the run is handed.
    _own: Option<(TemporaryDirectory, Locked)>,
}

/// A token held: given back when it is dropped, on every way out of what
/// holds it.
#[derive(Debug)]
#[must_use = "a token is given back as soon as it is dropped"]
pub struct Token<'p> {
    /// The pool it is of.
    pool: &'p Pool,
    /// The byte read; none for the engine's own token.
    byte: Option<u8>,
}

impl Drop for Token<'_> {
    fn drop(&mut self) {
        // A pipe takes back every byte read from it, and the eventfd the
        // one it counted: their room is far past any count of tokens, and
        // the pool holds both open.
        let _ = match self.byte {
            None => (&self.pool.implicit).write_all(&1_u64.to_ne_bytes()),
            Some(byte) => (&self.pool.fifo).write_all(&[byte]),
        };
    }
}

/// What a wait for a token ended with.
#[derive(Debug)]
pub enum Taken<'p> {
    /// A token.
    Token(Token<'p>),
    /// The descriptor waited for beside the pool is ready: something else
    /// asks the waiter first.
    Woken,
}

impl Pool {
    /// The pool's own server: a named pipe of its own in a directory of its
    /// own under `parent`, `count` tokens, one of them the engine's own.
    ///
    /// **Held as a sandbox's directory is.** `parent` is the engine's work
    /// directory, the one its sandboxes' directories lie in, and a sandbox
    /// clears every directory there whose lock nobody holds
    /// ([`crate::sandbox::Sandbox::with_helper`]): so the pool's holds the
    /// lock a sandbox's does, `lock`, from before its pipe is made until
    /// it is removed, and is made under the lock beside them all, which a
    /// sandbox clears under, so that none sees it made and not yet held.
    /// A run that is killed leaves it unheld, and the next sandbox clears it
    /// with what a killed build left.
    ///
    /// # Errors
    ///
    /// [`Error::Made`]: the directory could not be made or held, or the
    /// tokens not written into the pipe; [`Error::Fifo`]: the pipe could not
    /// be made.
    pub fn own(parent: &Path, count: usize) -> Result<Self, Error> {
        let made = |source| Error::Made {
            place: parent.to_path_buf(),
            source,
        };
        let door = locked::opened(&parent.join(crate::sandbox::LOCK), true)
            .and_then(Locked::exclusive)
            .map_err(made)?;
        let directory = TemporaryDirectory::new_in(parent, ".jobserver-").map_err(made)?;
        let held = locked::opened(&directory.path().join(crate::sandbox::LOCK), true)
            .and_then(Locked::exclusive)
            .map_err(made)?;
        drop(door);
        let path = directory.path().join(FIFO);
        atomos_syscall::fs::mknodat(CWD, path.as_path(), FileType::Fifo, OWNER, 0)
            .map_err(Error::Fifo)?;
        let fifo = opened(&path)?;
        let count = count.max(1);
        (&fifo).write_all(&vec![TOKEN; count - 1]).map_err(made)?;
        Self::over(path, fifo, count, Some((directory, held)))
    }

    /// A client of the named pipe at `path`, counted as `count` tokens.
    ///
    /// # Errors
    ///
    /// [`Error::NoFifo`] for what is no named pipe, [`Error::Opened`] for
    /// one that cannot be opened.
    pub fn named(path: &Path, count: usize) -> Result<Self, Error> {
        let fifo = opened(path)?;
        let is_fifo = fifo.metadata().is_ok_and(|met| met.file_type().is_fifo());
        if !is_fifo {
            return Err(Error::NoFifo {
                path: path.to_path_buf(),
            });
        }
        Self::over(path.to_path_buf(), fifo, count.max(1), None)
    }

    /// The pool over the named pipe `fifo` at `path`, its own token free.
    fn over(
        path: PathBuf,
        fifo: File,
        count: usize,
        own: Option<(TemporaryDirectory, Locked)>,
    ) -> Result<Self, Error> {
        let implicit = eventfd(1, EventfdFlags::NONBLOCK).map_err(Error::Waited)?;
        Ok(Self {
            path,
            fifo,
            count,
            implicit: File::from(implicit),
            _own: own,
        })
    }

    /// The pool of a run `handed` a jobserver or none: that one's client,
    /// or else a server of its own in `parent`, each counted as `count`
    /// tokens -- what a client of a pool it did not make cannot ask, and
    /// what the machine gives the run.
    ///
    /// # Errors
    ///
    /// [`Error::Piped`] for a jobserver handed by its descriptors; those of
    /// [`Pool::named`] and [`Pool::own`].
    pub fn of(handed: Option<Named>, parent: &Path, count: usize) -> Result<Self, Error> {
        match handed {
            None => Self::own(parent, count),
            Some(Named::Fifo(path)) => Self::named(&path, count),
            Some(Named::Pipe { read, write }) => Err(Error::Piped { read, write }),
        }
    }

    /// The tokens it counts.
    #[must_use]
    pub fn count(&self) -> usize {
        self.count
    }

    /// The named pipe, as this machine names it: what the sandbox binds
    /// at [`atomos_recipe_runner::JOBSERVER`].
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A token where one is free now: the engine's own first, else a byte
    /// of the pipe; none where none is.
    ///
    /// # Errors
    ///
    /// [`Error::Read`] for a pipe that could not be read.
    pub fn try_take(&self) -> Result<Option<Token<'_>>, Error> {
        // The eventfd's one, read and so set to nought, where it is free.
        if (&self.implicit).read(&mut [0_u8; 8]).is_ok() {
            return Ok(Some(Token {
                pool: self,
                byte: None,
            }));
        }
        let mut byte = [0_u8; 1];
        match (&self.fifo).read(&mut byte) {
            Ok(1) => Ok(Some(Token {
                pool: self,
                byte: Some(byte[0]),
            })),
            Err(source) if !waits(&source) => Err(Error::Read {
                path: self.path.clone(),
                source,
            }),
            // None free now -- or, as no read of a pipe the pool holds open
            // for writing too can, nothing read.
            _ => Ok(None),
        }
    }

    /// A token, waited for until one is free.
    ///
    /// # Errors
    ///
    /// As [`Pool::try_take`]; [`Error::Waited`] for a wait that failed.
    pub fn take(&self) -> Result<Token<'_>, Error> {
        loop {
            if let Some(token) = self.try_take()? {
                return Ok(token);
            }
            // Nothing beside the pool to be woken by: only a token ends
            // the wait.
            self.waited(None)?;
        }
    }

    /// A token, waited for until one is free -- or until `woken` is ready
    /// to be read, which the waiter reads itself.
    ///
    /// # Errors
    ///
    /// As [`Pool::try_take`]; [`Error::Waited`] for a wait that failed.
    pub fn take_or_woken(&self, woken: &impl AsFd) -> Result<Taken<'_>, Error> {
        self.taken(Some(woken.as_fd()))
    }

    /// A token, or `woken` ready, waited for.
    fn taken(&self, woken: Option<BorrowedFd<'_>>) -> Result<Taken<'_>, Error> {
        loop {
            if let Some(token) = self.try_take()? {
                return Ok(Taken::Token(token));
            }
            if self.waited(woken)? {
                return Ok(Taken::Woken);
            }
        }
    }

    /// Wait until the pipe has a byte to read, the engine's own token is
    /// free, or `woken` is ready: whether `woken` is.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn waited(&self, woken: Option<BorrowedFd<'_>>) -> Result<bool, Error> {
        let mut waits = vec![
            PollFd::new(&self.fifo, PollFlags::IN),
            PollFd::new(&self.implicit, PollFlags::IN),
        ];
        waits.extend(
            woken
                .as_ref()
                .map(|woken| PollFd::new(woken, PollFlags::IN)),
        );
        poll(&mut waits, None).map_err(Error::Waited)?;
        Ok(waits
            .get(2)
            .is_some_and(|woken| !woken.revents().is_empty()))
    }
}

/// Whether a read that failed with `error` only found nothing yet: no byte
/// in the pipe, or a signal before one came.
fn waits(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

/// The named pipe at `path`, opened for reading and writing without
/// waiting.
fn opened(path: &Path) -> Result<File, Error> {
    atomos_syscall::fs::open(path, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty())
        .map(File::from)
        .map_err(|source| Error::Opened {
            path: path.to_path_buf(),
            source,
        })
}

/// The run's one pool: the jobserver this process is handed, or else one
/// of its own in `parent`, counted by the cores the machine gives the run
/// ([`atomos_syscall_process::machine::cores_here`]). `parent` is the
/// engine's work directory the caller's sandboxes lie in, where the pool
/// has a directory of its own, held as theirs are and bound into none of
/// them ([`Pool::own`]). Every recipe that builds while another holds the
/// pool shares it, whichever sandbox it builds in; once none holds it, it
/// is let go -- its own pipe and directory removed -- and the next recipe
/// opens the run's anew.
///
/// # Errors
///
/// Why the run has no pool ([`Pool::of`], [`Error::Uncounted`]).
pub fn of_the_run(parent: &Path) -> Result<Arc<Pool>, Error> {
    static RUN: Mutex<Weak<Pool>> = Mutex::new(Weak::new());
    shared(&RUN, || {
        let count = atomos_syscall_process::machine::cores_here()?;
        Pool::of(
            atomos_syscall_process::jobserver::inherited(),
            parent,
            count,
        )
    })
}

/// The pool `run` names while anything holds it, else the one `made`
/// makes, named in `run` from now on.
///
/// # Errors
///
/// Why `made` made none.
fn shared(
    run: &Mutex<Weak<Pool>>,
    made: impl FnOnce() -> Result<Pool, Error>,
) -> Result<Arc<Pool>, Error> {
    let mut run = run.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(pool) = run.upgrade() {
        return Ok(pool);
    }
    let pool = Arc::new(made()?);
    *run = Arc::downgrade(&pool);
    Ok(pool)
}

#[cfg(test)]
mod tests;
