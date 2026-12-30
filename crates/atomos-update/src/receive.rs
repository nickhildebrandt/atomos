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
//! machine's three principals alone -- `update:<machine>` to push a
//! version, `report:<machine>` to read the report, `vault:<machine>` to ask
//! after the device vault. Then it hands the connection on, and judges
//! nothing of what it carries:
//!
//! - **a push**, to the free slot's socket, where systemd starts the slot's
//!   writer -- the writer of decision 0067, which asks for each file and
//!   holds each to the manifest and the manifest to its signature
//!   ([`crate::push`]). The receiver carries each question of
//!   the writer's on to the administrator and each file the administrator
//!   hands on to the writer, piece by piece, its reads bounded
//!   ([`crate::push::relayed`]);
//! - **a report**, to the report's socket, whose service says what the
//!   machine is ([`crate::report`]), carried back whole;
//! - **a question of the device vault** (decision 0033 as amended
//!   2026-12-28, the coordinator's word of 2026-12-29): what the
//!   administrator asks -- what giving the device vault up loses, or giving
//!   it up by a request signed with their key -- carried with the name of
//!   the administrator it admitted, never one the connection says, to the
//!   socket whose unit asks the keyring ([`crate::program::GIVEN_UP_AT`]),
//!   and its answer carried back whole ([`device_vault`]). A give-up is
//!   carried only where the key that signed it is the one the receiver
//!   admitted and it names this machine; the keyring holds it to the device
//!   vault's id. A machine that keeps no device vault on a pool has no such
//!   socket, and says so.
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
use std::time::{Duration, Instant};

use atomos_cryptography::tls::admission::{Admission, Admitted};
use atomos_cryptography::tls::{Receiver, Stream, Uninterrupted};
use atomos_journal::message::update;
use atomos_journal::{Priority, say};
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

/// Why the receiver could not serve a connection for a fault of the
/// machine's.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// What the machine is, or whom it admits, could not be read.
    #[error(transparent)]
    Machine(#[from] crate::machine::Error),
    /// The receiver's key could not be read.
    #[error("the receiver's key, {path}")]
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
    #[error("the lock of a publication, {path}")]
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
    #[error("reaching {socket}")]
    Unreached {
        /// The socket.
        socket: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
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
/// `credentials`: what was asked, said in the journal.
/// 0 however the connection ended for its client; 1 for a fault of the
/// machine's.
#[must_use]
pub fn served<S: Read + Write + Bounded>(
    machine: &Machine,
    credentials: &Path,
    (stream, peer): (S, &str),
) -> u8 {
    match serving(machine, credentials, (stream, peer)) {
        Ok(()) => 0,
        Err(error) => {
            say(
                Priority::Error,
                &update::RECEIVER_FAILED,
                atomos_error::said(&error),
            );
            1
        }
    }
}

/// A connection whose deadline is lifted once its handshake is made: what
/// [`connection`] hands over.
pub trait Bounded {
    /// No deadline from now on: each read and write waits its bound alone.
    fn unbounded(&mut self);

    /// Every read and write ends by `until`: a connection that carries one
    /// question and its answer.
    fn bounded(&mut self, until: std::time::Instant);
}

impl<S: atomos_cryptography::tls::Socket> Bounded for Uninterrupted<S> {
    fn unbounded(&mut self) {
        self.set_deadline(None);
    }

    fn bounded(&mut self, until: std::time::Instant) {
        self.set_deadline(Some(until));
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

    fn bounded(&mut self, until: std::time::Instant) {
        self.stream.bounded(until);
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
    say(
        Priority::Warning,
        &update::RECEIVER_REFUSED,
        format_args!("refused {peer}: {silent}"),
    );
    None
}

/// What `name`'s machine answers a connection as: its certificate, pinned
/// to the key in `credentials`, and the administrators its image admits,
/// for its three principals -- its updates, its report and its vault.
fn receiver_of(machine: &Machine, credentials: &Path, name: &str) -> Result<Receiver, Error> {
    let pem =
        atomos_secret::credential::text(Some(credentials), RECEIVER_KEY).map_err(|source| {
            Error::Key {
                path: credentials.join(RECEIVER_KEY),
                source,
            }
        })?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    let certificate = atomos_pki::profile::pinned(name, pem.expose_secret().as_bytes(), now)
        .map_err(Error::Uncertified)?;
    Receiver::new(
        &certificate,
        &pem,
        admitted(machine)?,
        vec![
            push::update_principal(name),
            push::report_principal(name),
            push::vault_principal(name),
        ],
    )
    .map_err(Error::Unmade)
}

/// [`served`]'s work: a fault of the machine's, or none.
fn serving<S: Read + Write + Bounded>(
    machine: &Machine,
    credentials: &Path,
    (stream, peer): (S, &str),
) -> Result<(), Error> {
    let Some(stream) = begun(stream, peer) else {
        return Ok(());
    };
    let name = machine.settings()?.machine;
    let receiver = receiver_of(machine, credentials, &name)?;
    let (mut tls, admission) = match receiver.accept(stream) {
        Ok(accepted) => accepted,
        Err(refused) => {
            say(
                Priority::Warning,
                &update::RECEIVER_REFUSED,
                format_args!("refused {peer}: {}", atomos_error::said(&refused)),
            );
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
    if principal == push::vault_principal(&name) {
        return device_vault_carried(machine, tls, (&administrator, &name, peer));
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
            say(
                Priority::Notice,
                &update::PUSH_ENDED,
                format_args!(
                    "the push of {administrator} at {peer} ended: {}",
                    verdict.line().trim_end()
                ),
            );
            tls.close();
        }
        Err(error) => say(
            Priority::Notice,
            &update::PUSH_ENDED,
            format_args!(
                "the push of {administrator} at {peer} ended before the writer said what it did: \
                 {}",
                atomos_error::said(&error)
            ),
        ),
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

/// Who asks after the device vault: the administrator the receiver
/// admitted, by the name the image lists, the key it lists for them, and
/// the machine the receiver is.
#[derive(Debug, Clone, Copy)]
pub struct Asker<'a> {
    /// The administrator's name.
    pub administrator: &'a str,
    /// Their key, as the image lists it: none where it lists none by that
    /// name.
    pub key: Option<&'a atomos_vault::administrator::PublicKey>,
    /// This machine's name.
    pub machine: &'a str,
}

/// `asker`'s question of the device vault, from `peer`, carried on `tls`
/// to the carrier at `socket` ([`device_vault`]), and said.
fn device_vault_said(
    tls: &mut (impl Read + Write),
    socket: &Path,
    (asker, peer): (&Asker<'_>, &str),
) {
    let answered = device_vault(tls, socket, asker);
    say(
        Priority::Notice,
        &update::DEVICE_VAULT_ASKED,
        asked_line(asker.administrator, peer, &answered),
    );
}

/// What the journal says of `administrator`'s question of the device
/// vault from `peer`: the first line of what it `answered`, or why they
/// went before it was.
fn asked_line(
    administrator: &str,
    peer: &str,
    answered: &Result<String, std::io::Error>,
) -> String {
    match answered {
        Ok(answered) => format!(
            "{administrator} at {peer} asked after the device vault, which answered: {answered}"
        ),
        Err(error) => format!(
            "{administrator} at {peer} asked after the device vault, and went before it was \
             answered: {}",
            atomos_error::said(error)
        ),
    }
}

/// The question of the device vault `administrator` asks on `tls`, the
/// machine `name`'s publication's lock held, carried and answered
/// ([`device_vault_said`]), with the key the image lists for them: within
/// the carrier's own time and room, so that an administrator's client that
/// stalls holds the lock no longer.
///
/// # Errors
///
/// The machine's administrators, where they cannot be read.
fn device_vault_carried<S: Read + Write + Bounded>(
    machine: &Machine,
    mut tls: Stream<S>,
    (administrator, name, peer): (&str, &str, &str),
) -> Result<(), Error> {
    tls.get_mut().bounded(Instant::now() + DEVICE_VAULT_WITHIN);
    let key = machine
        .administrators()?
        .into_iter()
        .find(|listed| listed.name == administrator)
        .map(|listed| listed.key);
    let asker = Asker {
        administrator,
        key: key.as_ref(),
        machine: name,
    };
    device_vault_said(
        &mut tls,
        &machine.path(crate::program::GIVEN_UP_AT),
        (&asker, peer),
    );
    tls.close();
    Ok(())
}

/// How long a question of the device vault may take, asked and answered:
/// the carrier's minute to make the device vault anew, and a minute's room.
const DEVICE_VAULT_WITHIN: Duration = Duration::from_secs(120);

/// An administrator's question of the device vault, carried (decision 0033
/// as amended 2026-12-28, the coordinator's word of 2026-12-29): what
/// `asker` asks on `tls` -- read no further than the question says, and
/// never past [`atomos_vault::given_up::LONGEST_REQUEST`] bytes --, a
/// give-up only where its request is signed by the key the image lists for
/// them and names this machine, asked with their name of the unit
/// listening at `socket`, which asks the keyring, and what it answered
/// written back on `tls` whole. What is no question, a request not theirs
/// or not this machine's, and a machine with no such socket -- one that
/// keeps no device vault on a pool --, are answered as refusals. The first
/// line of the answer, for the journal.
///
/// # Errors
///
/// What `tls` said, where it could not be read or written.
pub fn device_vault(
    tls: &mut (impl Read + Write),
    socket: &Path,
    asker: &Asker<'_>,
) -> Result<String, std::io::Error> {
    use atomos_vault::given_up::{Asked, Request, taken};
    let question = taken(tls)?;
    let answer = match Asked::read(&question) {
        Ok(what) => match vouched(&what, asker) {
            Ok(()) => asked_at(
                socket,
                &Request {
                    asked: what,
                    administrator: asker.administrator.to_owned(),
                },
            ),
            Err(unvouched) => format!("refused: {}\n", atomos_error::said(&unvouched)),
        },
        Err(unread) => format!("refused: {}\n", atomos_error::said(&unread)),
    };
    tls.write_all(answer.as_bytes())?;
    tls.flush()?;
    Ok(answer.lines().next().unwrap_or_default().to_owned())
}

/// Why a give-up is not carried for the administrator who asks.
#[derive(Debug, thiserror::Error)]
enum Unvouched {
    /// The request names another machine.
    #[error(
        "the request gives up the device vault of {named}, and this machine is {this}: a \
         request gives up the one machine it names"
    )]
    OtherMachine {
        /// The machine the request names.
        named: String,
        /// This machine.
        this: String,
    },
    /// Another key signed it than the one the image lists for them.
    #[error(
        "the request is signed by the key {fingerprint}, which is not the one this machine \
         lists for {administrator}, who asks: a device vault is given up by the request of \
         the administrator who asks, signed by their own key"
    )]
    OtherKey {
        /// The signer's fingerprint.
        fingerprint: String,
        /// The administrator who asks.
        administrator: String,
    },
}

/// Whether `what` is carried for `asker`: a give-up only where its request
/// is signed by the key the image lists for them and names this machine.
///
/// # Errors
///
/// [`Unvouched`], where it is not.
fn vouched(what: &atomos_vault::given_up::Asked, asker: &Asker<'_>) -> Result<(), Unvouched> {
    let atomos_vault::given_up::Asked::GiveUp(signed) = what else {
        return Ok(());
    };
    if signed.forfeit.machine != asker.machine {
        return Err(Unvouched::OtherMachine {
            named: signed.forfeit.machine.clone(),
            this: asker.machine.to_owned(),
        });
    }
    if asker.key != Some(signed.signer()) {
        return Err(Unvouched::OtherKey {
            fingerprint: signed.signer().fingerprint(),
            administrator: asker.administrator.to_owned(),
        });
    }
    Ok(())
}

/// What the unit at `socket` answers `request`, whole: a refusal where it
/// is not there or does not answer.
fn asked_at(socket: &Path, request: &atomos_vault::given_up::Request) -> String {
    let answered = UnixStream::connect(socket).and_then(|stream| {
        let mut stream = Uninterrupted::new(stream, push::WRITER_SILENT);
        stream.write_all(request.written().as_bytes())?;
        stream.get_ref().shutdown(std::net::Shutdown::Write)?;
        let mut answer = String::new();
        stream
            .take(LONGEST_ANSWER)
            .read_to_string(&mut answer)
            .map(|_| answer)
    });
    match answered {
        Ok(answer) if !answer.is_empty() => answer,
        Ok(_) => "refused: the keyring's unit for the device vault said nothing\n".to_owned(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            "refused: this machine keeps no device vault on a pool, which alone is ever given up\n"
                .to_owned()
        }
        Err(error) => format!(
            "refused: the keyring's unit for the device vault at {} did not answer: {}\n",
            socket.display(),
            atomos_error::said(&error)
        ),
    }
}

/// The longest answer of the device vault's unit: a statement of what a
/// give-up loses, and its line ends.
const LONGEST_ANSWER: u64 = atomos_vault::given_up::LONGEST_STATEMENT as u64 + 2;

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
        Err(Untaken::Held(file)) => return Ok(Err(began(file).map_err(unlocked)?)),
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
/// its first line, `None` where it holds none yet.
fn began(file: File) -> Result<Option<String>, std::io::Error> {
    let mut said = String::new();
    file.take(LONGEST_NAME).read_to_string(&mut said)?;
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

/// What the report's service says on `socket`, at most
/// [`crate::report::LARGEST`] bytes of it.
fn reported(socket: &Path) -> Result<Vec<u8>, Error> {
    let unreached = |source| Error::Unreached {
        socket: socket.to_path_buf(),
        source,
    };
    let stream = UnixStream::connect(socket).map_err(unreached)?;
    let mut said = Vec::new();
    Uninterrupted::new(stream, push::WRITER_SILENT)
        .take(crate::report::LARGEST)
        .read_to_end(&mut said)
        .map_err(unreached)?;
    Ok(said)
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
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;

    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::given_up::{Asked, Forfeit, Id, LONGEST_REQUEST, Request};

    use super::{Asker, asked_line, device_vault};

    /// An administrator's side of a connection already admitted: what they
    /// say, read as it is, and what the receiver writes back.
    struct Said {
        /// What the administrator says.
        said: std::io::Cursor<Vec<u8>>,
        /// What the receiver writes back.
        back: Vec<u8>,
    }

    impl Said {
        fn new(said: &[u8]) -> Self {
            Self {
                said: std::io::Cursor::new(said.to_vec()),
                back: Vec::new(),
            }
        }
    }

    impl std::io::Read for Said {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.said.read(buffer)
        }
    }

    impl std::io::Write for Said {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.back.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A carrier at `socket` that answers `answer` to one request: what it
    /// was asked, once it is.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn carrier(socket: &std::path::Path, answer: &'static str) -> std::thread::JoinHandle<String> {
        let listener = UnixListener::bind(socket).expect("the carrier's socket");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            let mut asked = String::new();
            stream.read_to_string(&mut asked).expect("the request");
            stream.write_all(answer.as_bytes()).expect("the answer");
            asked
        })
    }

    /// Verifies: decision 0033 as amended 2026-12-28 and the coordinator's word of
    /// 2026-12-29, REQ-VAULT-348, REQ-VAULT-358. Technique: state transition
    /// over the two questions carried: the statement read to its line's end,
    /// the give-up to its signature's, each written to the carrier's socket
    /// with the admitted name and its end shut, the carrier's answer written
    /// back whole. Oracle: the protocol of `atomos_vault::given_up`, the
    /// administrator's name the one the receiver admitted.
    #[test]
    fn a_question_of_the_device_vault_is_carried_with_the_admitted_name_and_answered_whole() {
        let at = tempfile::tempdir().expect("a directory");
        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("public");
        let asker = Asker {
            administrator: "ada",
            key: Some(&public),
            machine: "gw",
        };
        let socket = at.path().join("statement");
        let answer = "lost /var/lib/atomos-keyring/vault/vault\nvault 00\nissued peer_gw\n";
        let carried = carrier(&socket, answer);
        let mut said = Said::new(b"statement\nmore\n");
        let first = device_vault(&mut said, &socket, &asker).expect("carried");
        assert_eq!(carried.join().expect("the carrier"), "statement ada\n");
        assert_eq!(String::from_utf8(said.back).expect("text"), answer);
        assert_eq!(first, "lost /var/lib/atomos-keyring/vault/vault");
        assert_eq!(said.said.position(), "statement\n".len() as u64);

        let signed = Forfeit {
            machine: "gw".to_owned(),
            vault: Id::drawn().expect("an id"),
        }
        .signed(&key)
        .expect("signed");
        let socket = at.path().join("give-up");
        let carried = carrier(&socket, "given-up\n");
        let give_up = Asked::GiveUp(signed);
        let mut said = Said::new(give_up.written().as_bytes());
        assert_eq!(
            device_vault(&mut said, &socket, &asker).expect("carried"),
            "given-up"
        );
        assert_eq!(
            carried.join().expect("the carrier"),
            Request {
                asked: give_up,
                administrator: "ada".to_owned()
            }
            .written()
        );
    }

    /// Verifies: decision 0033 as amended 2026-12-28 and the coordinator's word of
    /// 2026-12-29, REQ-VAULT-348, REQ-VAULT-358. Technique: equivalence
    /// partitioning over what an admitted administrator says that is not
    /// carried -- a word not asked by, a name of their own after it, a
    /// give-up signed by another key than theirs, one for another machine,
    /// one unsigned, words past the longest question -- and a machine with
    /// no carrier's socket, a carrier's socket nobody listens on, and a
    /// carrier that says nothing. Oracle: the protocol and the coordinator's
    /// word: each answered as a refusal, nothing carried, and no more read
    /// than the longest question.
    #[test]
    fn what_is_no_question_of_theirs_and_a_machine_without_a_carrier_are_refused() {
        let at = tempfile::tempdir().expect("a directory");
        let socket = at.path().join("device-vault");
        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("public");
        let asker = Asker {
            administrator: "ada",
            key: Some(&public),
            machine: "gw",
        };
        let stranger = PrivateKey::generate().expect("a key");
        let give_up = |machine: &str, key: &PrivateKey| {
            Asked::GiveUp(
                Forfeit {
                    machine: machine.to_owned(),
                    vault: Id::drawn().expect("an id"),
                }
                .signed(key)
                .expect("signed"),
            )
            .written()
        };
        for (said, refusal) in [
            (
                "forget\n".to_owned(),
                "\"forget\" is nothing a device vault is asked".to_owned(),
            ),
            (
                "give-up mallory\n".to_owned(),
                "\"give-up mallory\" is nothing a device vault is asked".to_owned(),
            ),
            (
                "give-up\n".to_owned(),
                "is no forfeit of a device vault".to_owned(),
            ),
            (
                give_up("gw", &stranger),
                format!(
                    "the request is signed by the key {}, which is not the one this machine lists \
                     for ada",
                    stranger.public().expect("public").fingerprint()
                ),
            ),
            (
                give_up("gw02", &key),
                "the request gives up the device vault of gw02, and this machine is gw".to_owned(),
            ),
            (
                "statement\n".to_owned(),
                "this machine keeps no device vault on a pool".to_owned(),
            ),
        ] {
            let mut connection = Said::new(said.as_bytes());
            device_vault(&mut connection, &socket, &asker).expect("answered");
            let back = String::from_utf8(connection.back).expect("text");
            assert!(
                back.starts_with("refused: ") && back.contains(&refusal),
                "{said:?}: {back}"
            );
        }
        // An administrator the image no longer lists by that name signs nothing.
        let unlisted = Asker { key: None, ..asker };
        let mut connection = Said::new(give_up("gw", &key).as_bytes());
        device_vault(&mut connection, &socket, &unlisted).expect("answered");
        assert!(
            connection
                .back
                .starts_with(b"refused: the request is signed by the key")
        );
        let long = format!("give-up\n{}", "a".repeat(4 * LONGEST_REQUEST));
        let mut connection = Said::new(long.as_bytes());
        device_vault(&mut connection, &socket, &asker).expect("answered");
        assert_eq!(connection.said.position(), LONGEST_REQUEST as u64);
        assert!(connection.back.starts_with(b"refused: "));
        // The carrier's socket there, and nobody listening on it; a carrier
        // that answers nothing.
        drop(UnixListener::bind(&socket).expect("a socket left"));
        let mut connection = Said::new(b"statement\n");
        device_vault(&mut connection, &socket, &asker).expect("answered");
        let back = String::from_utf8(connection.back).expect("text");
        assert!(
            back.starts_with(&format!(
                "refused: the keyring's unit for the device vault at {} did not answer: ",
                socket.display()
            )),
            "{back}"
        );
        let silent = at.path().join("silent");
        let carried = carrier(&silent, "");
        let mut connection = Said::new(b"statement\n");
        device_vault(&mut connection, &silent, &asker).expect("answered");
        assert_eq!(carried.join().expect("the carrier"), "statement ada\n");
        assert_eq!(
            connection.back,
            b"refused: the keyring's unit for the device vault said nothing\n"
        );
    }

    /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-358.
    /// Technique: equivalence partitioning over how a question of the
    /// device vault ends: answered, and the administrator gone before it
    /// was. Oracle: specification -- the journal says who asked, from where,
    /// and the answer's first line or why there was none.
    #[test]
    fn who_asked_after_the_device_vault_is_said_with_its_answer_or_why_none() {
        assert_eq!(
            asked_line("ada", "192.0.2.7", &Ok("given-up".to_owned())),
            "ada at 192.0.2.7 asked after the device vault, which answered: given-up"
        );
        let gone = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(
            asked_line("ada", "192.0.2.7", &Err(gone)),
            format!(
                "ada at 192.0.2.7 asked after the device vault, and went before it was \
                 answered: {}",
                atomos_error::said(&std::io::Error::from(std::io::ErrorKind::ConnectionReset))
            )
        );
    }
}
