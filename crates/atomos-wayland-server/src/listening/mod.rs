// SPDX-License-Identifier: Apache-2.0
//
// From wayland-server 0.31.14's `socket.rs` by Elinor Berger and the
// wayland-rs contributors, under the MIT licence (ATTRIBUTION.md); the lock
// taken through atomos-syscall-process's `Locked` guard, and its name
// appended as libwayland appends it, are atomos's own.

//! A listening socket clients connect to, at a path the server holds by a
//! lock beside it, as libwayland holds `wayland-N` by `wayland-N.lock`.
//!
//! The lock file is opened, locked without waiting and then compared with
//! the file at its path: a lock file another server unlinked between this
//! open and this lock is no lock, and is opened again (libbsd's `flopen`).
//! Holding the lock, the server removes a socket left by one that ended
//! without removing it, and binds its own. Both files are removed when the
//! socket is dropped.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use atomos_syscall_process::locked::Locked;

/// A socket clients connect to, its path held by its lock.
#[derive(Debug)]
pub struct ListeningSocket {
    listener: UnixListener,
    // Held for the lock it holds.
    _lock: Locked,
    path: PathBuf,
    lock_path: PathBuf,
}

/// Why a socket was not bound.
#[derive(Debug, thiserror::Error)]
pub enum Unheld {
    /// Its lock file could not be made: the directory cannot be written
    /// in, or is not there.
    #[error("the socket's lock file could not be made in its directory")]
    Unwritable(#[source] io::Error),
    /// Another server holds it -- its lock, or a socket at its path that
    /// cannot be removed -- or the kernel refused its lock, as the error
    /// under it says.
    #[error("another server holds the socket, or it could not be taken")]
    Taken(#[source] io::Error),
    /// The socket could not be bound or made not to wait.
    #[error("the socket could not be bound")]
    Io(#[source] io::Error),
}

impl ListeningSocket {
    /// The socket at `path`, its lock at `path` and `.lock` (libwayland's
    /// `wl_socket_lock`: appended, never an extension replaced).
    ///
    /// # Errors
    ///
    /// [`Unheld`] where the lock cannot be made or is held, or the
    /// socket cannot be bound.
    pub fn bind(path: &Path) -> Result<Self, Unheld> {
        let mut lock_path = path.as_os_str().to_owned();
        lock_path.push(".lock");
        let lock_path = PathBuf::from(lock_path);
        // Locked again until the lock is the file its path names: a search
        // with no end, so its want of a lock is never met.
        let never = Unheld::Taken(io::ErrorKind::NotFound.into());
        let lock = std::iter::repeat_with(|| Self::locked(&lock_path))
            .find_map(Result::transpose)
            .unwrap_or(Err(never))?;
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(Unheld::Taken(error)),
        }
        let listener = UnixListener::bind(path).map_err(Unheld::Io)?;
        listener.set_nonblocking(true).map_err(Unheld::Io)?;
        Ok(Self {
            listener,
            _lock: lock,
            path: path.to_owned(),
            lock_path,
        })
    }

    /// The lock file at `lock_path` opened and locked: none where another
    /// server unlinked or replaced it between the open and the lock, as
    /// one that ended and one that came do.
    #[expect(
        clippy::disallowed_methods,
        reason = "the display's lock file its group's to open, 0660, as libwayland makes it, the \
                  umask included: without the mode another server of the group could not open \
                  the lock to find the display taken, and would bind over a live one"
    )]
    fn locked(lock_path: &Path) -> Result<Option<Locked>, Unheld> {
        let lock = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .mode(0o660)
            .open(lock_path)
            .map_err(Unheld::Unwritable)?;
        // Held by another, said as `flock(2)` says it, or refused.
        let lock = Locked::try_exclusive(lock)
            .map_err(|untaken| Unheld::Taken(io::Error::from(untaken)))?;
        let held = lock.file().metadata().map_err(Unheld::Io)?;
        Ok(fs::metadata(lock_path)
            .ok()
            .filter(|there| there.dev() == held.dev() && there.ino() == held.ino())
            .map(|_| lock))
    }

    /// The next connection waiting; none where none waits.
    ///
    /// # Errors
    ///
    /// What `accept(2)` answered other than that nothing waits.
    pub fn accept(&self) -> Result<Option<UnixStream>, io::Error> {
        match self.listener.accept() {
            Ok((stream, _address)) => Ok(Some(stream)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl AsFd for ListeningSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

impl Drop for ListeningSocket {
    fn drop(&mut self) {
        // Files another removed are gone all the same.
        let _socket = fs::remove_file(&self.path);
        let _lock = fs::remove_file(&self.lock_path);
    }
}

#[cfg(test)]
mod tests;
