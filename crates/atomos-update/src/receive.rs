// SPDX-License-Identifier: Apache-2.0

//! The receiver (decision 0098): what an administrator's `atomos publish`
//! reaches a machine through, without a Management Server.
//!
//! systemd accepts each connection on the receiver's port and starts the
//! receiver for it, as an account of its own with no capability, in a
//! network namespace of its own: the connection it was handed is the one it
//! serves. It completes mutual TLS before it reads anything of the
//! connection's ([`atomos_cryptography::tls::Receiver`]): under the key the
//! project made for the machine, which the keyring gives it, and admitting
//! a certificate an administrator the image lists issued for one of the
//! machine's two principals alone -- `update:<machine>` to push a version,
//! `report:<machine>` to read the report. Then it hands the connection on,
//! and judges nothing of what it carries:
//!
//! - **a push**, to the free slot's socket, where systemd starts the slot's
//!   writer -- the writer of decision 0067, which asks for each file and
//!   holds each to the manifest and the manifest to its signature
//!   ([`crate::push`]). The receiver carries each question of
//!   the writer's on to the administrator and each file the administrator
//!   hands on to the writer, piece by piece, its reads bounded
//!   ([`crate::push::relayed`]);
//! - **a report**, to the report's socket, whose service says what the
//!   machine is ([`crate::report`]), carried back whole.
//!
//! **One publication at a time** (decision 0098, amended 2026-12-26). A
//! connection admitted -- a push or a report asked -- is carried only by
//! the receiver that holds the machine's one lock of a publication
//! ([`crate::machine::PUBLICATION`]), taken at once or not at all: a
//! second administrator's, admitted while one is under way, is refused at
//! once, told who began the one under way and that they may ask again --
//! the verdict `refused <why>`, the one line a refusal is said in to the
//! administrator's command ([`push::Verdict`]). A connection that is not
//! admitted never reaches the lock: what comes before a handshake, which a
//! stranger may hold, is bounded by the socket's connections alone, and
//! never keeps an administrator out. So the machine carries one
//! publication's receiver, writer and report at a time, which is what a
//! push's share of the memory counts (measurement 0240, amended
//! 2026-12-26).
//!
//! Every connection ends in success, said, however it ends for its client:
//! a stranger refused, a connection cut, a version the writer refused --
//! none of them is a fault of the machine's, and a failed unit is one the
//! boot's assessment counts. Only what is wrong with the machine itself --
//! its settings, its administrators or its key unread, its writer
//! unreached -- fails the run.

use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_cryptography::tls::admission::{Admission, Admitted};
use atomos_cryptography::tls::revocation::Checked;
use atomos_cryptography::tls::{Receiver, Stream, Uninterrupted};
use atomos_journal::message::update;
use atomos_journal::{Priority, say};
use atomos_syscall_process::bounded;
use atomos_syscall_process::locked::{Locked, Untaken};

use crate::machine::Machine;
use crate::program::RECEIVER_KEY;
use crate::push;

/// How long a client has for the whole handshake, from the moment the
/// receiver starts: a client of atomos's makes TLS 1.3's in one round trip,
/// milliseconds on a network of the project's own, and one that takes
/// longer -- a byte at a time, or nothing -- holds a connection of the few
/// the socket takes, from its address and from everybody's. Five seconds
/// leave a slow link a hundredfold margin, and free a held connection six
/// times as often as the half minute a stranger could hold one before.
pub const HANDSHAKE: Duration = Duration::from_secs(5);

atomos_error::error! {
    /// Why the receiver could not serve a connection for a fault of the
    /// machine's.
    #[derive(Debug)]
    pub enum Error {
        /// What the machine is, or whom it admits, could not be read.
        #[error(transparent)]
        Machine(#[from] crate::machine::Error),
        /// The receiver's key could not be read.
        #[error("the receiver's key, {path}", path = path.display())]
        Key {
            /// Where it was looked for.
            path: PathBuf,
            /// Why, as the one reader of a credential said it.
            #[source]
            source: atomos_secret::credential::Error,
        },
        /// The receiver could not be made of it.
        #[error("the receiver")]
        Unmade(#[source] atomos_cryptography::tls::Error),
        /// The machine's one lock of a publication could not be taken or asked
        /// after: its directory missing, which its unit makes, or the kernel's
        /// refusal.
        #[error("the lock of a publication, {path}", path = path.display())]
        Unlocked {
            /// The lock's file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The receiver's certificate could not be made over its key.
        #[error("the receiver's certificate")]
        Uncertified(#[source] atomos_pki::profile::Unissued),
        /// The free slot's writer, or the report, could not be reached.
        #[error("reaching {socket}", socket = socket.display())]
        Unreached {
            /// The socket.
            socket: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
    }
}

/// The administrators `machine` admits, as the receiver judges a
/// certificate by them: each one's key, and the last second of the day it
/// expires.
///
/// # Errors
///
/// [`Error::Machine`] where the image's list does not read.
pub fn admitted(machine: &Machine) -> Result<Vec<Admitted>, Error> {
    Ok(machine
        .administrators()?
        .into_iter()
        .map(|administrator| Admitted {
            key: *administrator.key.raw(),
            until: (administrator.expires.number() + 1) * 86_400 - 1,
            name: administrator.name,
        })
        .collect())
}

/// The connection `stream`, from `peer`, served by the receiver of
/// `machine`, its key the credential [`crate::program::RECEIVER_KEY`] among
/// `credentials`, the administrator's key judged as `checked` says -- the
/// program's revocation source, made once in its `main`: what was asked,
/// said in the journal.
/// 0 however the connection ended for its client; 1 for a fault of the
/// machine's.
#[must_use]
pub fn served<S: Read + Write + Bounded>(
    machine: &Machine,
    credentials: &Path,
    (stream, peer): (S, &str),
    checked: Checked,
) -> u8 {
    match serving(machine, credentials, (stream, peer), checked) {
        Ok(()) => 0,
        Err(error) => {
            crate::journal::receiver_failed(atomos_error::said(&error));
            1
        }
    }
}

/// A connection whose deadline is lifted once its handshake is made: what
/// [`connection`] hands over.
pub trait Bounded {
    /// No deadline from now on: each read and write waits its bound alone.
    fn unbounded(&mut self);
}

impl<S: atomos_cryptography::tls::Socket> Bounded for Uninterrupted<S> {
    fn unbounded(&mut self) {
        self.set_deadline(None);
    }
}

/// A connection whose first byte was read before anything was made for
/// it, and is read again first: what the handshake is made over.
struct Begun<S> {
    /// The byte, until it is read again.
    first: Option<u8>,
    /// The connection after it.
    stream: S,
}

impl<S: Read> Read for Begun<S> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match (self.first, buffer.first_mut()) {
            (Some(first), Some(into)) => {
                *into = first;
                self.first = None;
                Ok(1)
            }
            _ => self.stream.read(buffer),
        }
    }
}

impl<S: Write> Write for Begun<S> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

impl<S: Bounded> Bounded for Begun<S> {
    fn unbounded(&mut self) {
        self.stream.unbounded();
    }
}

/// `stream` once its client said its first byte -- the first of its
/// hello -- within the handshake's deadline; `None`, said, where it said
/// none. Nothing is read of the machine's, no key loaded and no receiver
/// made, for a connection that says nothing: what a stranger holding the
/// receiver's connections costs the machine is a process waiting.
fn begun<S: Read>(mut stream: S, peer: &str) -> Option<Begun<S>> {
    let mut first = [0_u8; 1];
    let silent = match stream.read(&mut first) {
        Ok(1) => {
            return Some(Begun {
                first: Some(first[0]),
                stream,
            });
        }
        Ok(_) => "it went without a word".to_owned(),
        Err(error) => format!("it said nothing: {}", atomos_error::said(&error)),
    };
    crate::journal::receiver_refused(format_args!("refused {peer}: {silent}"));
    None
}

/// Now, in seconds since 1970: the moment the receiver's certificate is
/// made at.
fn seconds_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// [`served`]'s work: a fault of the machine's, or none.
fn serving<S: Read + Write + Bounded>(
    machine: &Machine,
    credentials: &Path,
    (stream, peer): (S, &str),
    checked: Checked,
) -> Result<(), Error> {
    let Some(stream) = begun(stream, peer) else {
        return Ok(());
    };
    let name = machine.settings()?.machine;
    let pem =
        atomos_secret::credential::text(Some(credentials), RECEIVER_KEY).map_err(|source| {
            Error::Key {
                path: credentials.join(RECEIVER_KEY),
                source,
            }
        })?;
    let certificate =
        atomos_pki::profile::pinned(&name, pem.expose_secret().as_bytes(), seconds_now())
            .map_err(Error::Uncertified)?;
    let receiver = Receiver::new(
        &certificate,
        &pem,
        admitted(machine)?,
        vec![push::update_principal(&name), push::report_principal(&name)],
        checked,
    )
    .map_err(Error::Unmade)?;
    let (mut tls, admission) = match receiver.accept(stream) {
        Ok(accepted) => accepted,
        Err(refused) => {
            crate::journal::receiver_refused(format_args!(
                "refused {peer}: {}",
                atomos_error::said(&refused)
            ));
            return Ok(());
        }
    };
    tls.get_mut().unbounded();
    let Admission {
        administrator,
        principal,
    } = admission;
    // Carried only under the machine's one lock of a publication, held
    // until this ends; refused at once where another holds it.
    let _alone = match alone(machine, &administrator)? {
        Ok(alone) => alone,
        Err(began) => {
            let said = under_way(&name, began.as_deref());
            say(
                Priority::Notice,
                &update::PUSH_UNDER_WAY,
                format_args!("refused {administrator} at {peer}: {said}"),
            );
            // One record, closed as TLS closes a connection: a client that
            // went before it was written meets neither, and is told nothing
            // it could take for more than the refusal.
            let _ = tls
                .write_all(push::Verdict::Refused { said }.line().as_bytes())
                .and_then(|()| tls.flush());
            tls.close();
            return Ok(());
        }
    };
    if principal == push::report_principal(&name) {
        let socket = machine.path(crate::program::REPORTED_AT);
        let report = reported(&socket)?;
        report_written(tls, &report, &format!("{administrator} at {peer}"));
        return Ok(());
    }
    let free = machine.free_slot()?;
    let socket = machine.path(&format!("{}{free}", crate::program::PUSHED_AT));
    say(
        Priority::Notice,
        &update::PUSH_RECEIVED,
        format_args!(
            "{administrator} at {peer} pushes a version, handed to the writer of slot {free}"
        ),
    );
    let writer = UnixStream::connect(&socket).map_err(|source| Error::Unreached {
        socket: socket.clone(),
        source,
    })?;
    let writer = Uninterrupted::new(writer, push::WRITER_SILENT);
    // Closed as TLS closes a connection once the verdict is relayed, and
    // only then: a push the receiver gave up reads to the administrator as
    // cut short (decision 0261, amended 2026-12-23).
    match push::relayed(writer, &mut tls) {
        Ok(verdict) => {
            crate::journal::push_ended(format_args!(
                "the push of {administrator} at {peer} ended: {}",
                verdict.line().trim_end()
            ));
            tls.close();
        }
        Err(error) => crate::journal::push_ended(format_args!(
            "the push of {administrator} at {peer} ended before the writer said what it did: \
                 {}",
            atomos_error::said(&error)
        )),
    }
    Ok(())
}

/// Writes `report` over `tls` to `who`, the administrator who asked for it,
/// and closes the connection as TLS closes one once the whole report is
/// written, and only then: a report cut short reads to the administrator as
/// one (decision 0261, amended 2026-12-23).
fn report_written<S: Read + Write>(mut tls: Stream<S>, report: &[u8], who: &str) {
    match tls.write_all(report).and_then(|()| tls.flush()) {
        Ok(()) => tls.close(),
        Err(error) => say(
            Priority::Notice,
            &update::REPORT_CUT_SHORT,
            format_args!(
                "{who} asked for the report, and went: {}",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// The longest name of an administrator read back from the lock: a name the
/// image lists is a few dozen bytes.
const LONGEST_NAME: u64 = 256;

/// The machine's one publication, carried by this receiver until this is
/// dropped: the lock on [`crate::machine::PUBLICATION`] and the name of the
/// administrator who began it written in its file, emptied as it is let
/// go, so that a name read there is always the holder's or none.
#[derive(Debug)]
pub struct Alone(Locked);

impl Drop for Alone {
    fn drop(&mut self) {
        // Emptied before the lock is let go; where it cannot be, the next
        // holder writes its own over it, and a refusal meanwhile names
        // the one before.
        let _ = self.0.file().set_len(0);
    }
}

/// The machine's one publication taken for `administrator` at once, or,
/// where another receiver holds it, who began the one under way: the name
/// its file holds, `None` where it holds none yet.
///
/// # Errors
///
/// [`Error::Unlocked`] where the lock's file cannot be opened, locked,
/// written or read: its directory is missing, which the receiver's unit
/// makes and keeps.
pub fn alone(
    machine: &Machine,
    administrator: &str,
) -> Result<Result<Alone, Option<String>>, Error> {
    let path = machine.path(crate::machine::PUBLICATION);
    let unlocked = |source| Error::Unlocked {
        path: path.clone(),
        source,
    };
    let file = atomos_syscall_process::locked::opened(&path, true).map_err(unlocked)?;
    let locked = match Locked::try_exclusive(file) {
        Err(Untaken::Held(file)) => return Ok(Err(began(file, &path).map_err(unlocked)?)),
        tried => tried.map_err(std::io::Error::from).map_err(unlocked)?,
    };
    let mut written: &File = locked.file();
    written
        .set_len(0)
        .and_then(|()| written.write_all(format!("{administrator}\n").as_bytes()))
        .map_err(unlocked)?;
    Ok(Ok(Alone(locked)))
}

/// Who began the publication whose lock's file is `file`, held by another:
/// its first line, `None` where it holds none yet. Read whole through the
/// one bounded read (`atomos_syscall_process::bounded`): a file longer than
/// [`LONGEST_NAME`], which no receiver writes, is refused.
fn began(file: File, path: &Path) -> Result<Option<String>, std::io::Error> {
    let said = bounded::read_text(file, LONGEST_NAME).map_err(|error| error.at(path))?;
    Ok(said
        .lines()
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_owned))
}

/// What a second administrator is told where a publication `began` began
/// is under way on `machine`: who began it -- another administrator, where
/// its holder has not written its name yet -- and that they may ask again.
#[must_use]
pub fn under_way(machine: &str, began: Option<&str>) -> String {
    format!(
        "a publication {} began is under way on {machine}, which takes one at a time: ask \
         again once it has ended",
        began.unwrap_or("another administrator")
    )
}

/// What the report's service says on `socket`, read through the one
/// bounded read (`atomos_syscall_process::bounded`): refused, never cut,
/// where it says more than [`crate::report::LARGEST`] bytes.
fn reported(socket: &Path) -> Result<Vec<u8>, Error> {
    let unreached = |source| Error::Unreached {
        socket: socket.to_path_buf(),
        source,
    };
    let stream = UnixStream::connect(socket).map_err(unreached)?;
    bounded::read(
        Uninterrupted::new(stream, push::WRITER_SILENT),
        crate::report::LARGEST,
    )
    .map_err(std::io::Error::from)
    .map_err(unreached)
}

/// The process's standard input as the connection it is -- a socket
/// systemd accepted -- each read and write waiting [`crate::source::IDLE`]
/// at most, and the whole handshake [`HANDSHAKE`]; and the address it came
/// from.
///
/// # Errors
///
/// What the system said where it is no socket it can hold.
pub fn connection() -> Result<(Uninterrupted<TcpStream>, String), std::io::Error> {
    use std::os::fd::AsFd as _;
    let stream: TcpStream = std::io::stdin().as_fd().try_clone_to_owned()?.into();
    let peer = stream
        .peer_addr()
        .map_or_else(|_| "an address unknown".to_owned(), |peer| peer.to_string());
    let mut stream = Uninterrupted::new(stream, crate::source::IDLE);
    stream.set_deadline(Some(std::time::Instant::now() + HANDSHAKE));
    Ok((stream, peer))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_lock_s_file_past_a_name_is_refused_naming_it() {
        // Requirement: roadmap M3.403 -- a bounded read's refusal says the
        // bound and the file. Technique: a lock's file one byte past
        // `LONGEST_NAME`. Oracle: the refusal names the file and the bound.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("publication");
        let longest = usize::try_from(super::LONGEST_NAME).expect("a size");
        std::fs::write(&path, vec![b'a'; longest + 1]).expect("written");
        let file = std::fs::File::open(&path).expect("opened");
        let refused = super::began(file, &path).expect_err("past a name");
        assert_eq!(
            refused.to_string(),
            format!(
                "{} holds more than the {} bytes it is read to",
                path.display(),
                super::LONGEST_NAME
            )
        );
        let file = std::fs::File::open(&path).expect("opened");
        std::fs::write(&path, b"administrator\n").expect("written");
        assert_eq!(
            super::began(file, &path).expect("read"),
            Some("administrator".to_owned())
        );
    }
}
