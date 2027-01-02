// SPDX-License-Identifier: Apache-2.0

//! A client of the backup's endpoint (`ask`): the one way a program of
//! the backup's reaches another machine's endpoint.
//!
//! It takes the endpoint by the key the image names for it alone
//! ([`atomos_cryptography::tls::Pinned`]) and shows a certificate the
//! machine's own key issues for this one connection, for the principal of
//! the machine it asks ([`atomos_pki::profile::admitted`]), valid for
//! minutes -- as an administrator's `atomos publish` reaches a receiver
//! (decision 0098). It writes the request's one line, reads the answer's
//! ([`Answer`]), and writes what it is given to `out`, read in frames by
//! the interface's one reader
//! ([`atomos_backup_endpoint_interface::frame::Taking`],
//! D-20270101-1455-7): a snapshot's stream as it arrives, whole at its
//! frame of none and TLS's close after it, and cut short otherwise, which
//! is a failure however much arrived; a list only once it was read to its
//! frame of none and the backup's one reader took it whole
//! ([`List::read`]), so that the program that asked never reads a line of
//! another machine's no reader took (archreview-r35), nor a list cut at a
//! line's end as a shorter one.

use std::io::{BufRead as _, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use atomos_backup_endpoint_interface::frame::Taking;
use atomos_backup_endpoint_interface::settings::{Reaching, Served};
use atomos_backup_endpoint_interface::{
    Answer, LONGEST_LINE, List, REACHING, Request, SERVED, Sender, principal,
};
use atomos_cryptography::tls::admission;
use atomos_cryptography::tls::revocation::Checked;
use atomos_cryptography::tls::{Pin, Pinned, Uninterrupted};
use atomos_syscall_process::bounded;

use crate::{Failed, KEY};

/// How long a connection to an endpoint may take to be made.
pub const CONNECTING: Duration = Duration::from_secs(10);

/// How far back of now the certificate a connection is made under is valid
/// from, in seconds: the other machine's clock may be behind, as
/// `atomos publish`'s are taken (decision 0098).
pub const BEFORE: i64 = 5 * 60;

/// How far ahead of now it is valid until, in seconds: a handshake made
/// within minutes, the other machine's clock ahead.
pub const AFTER: i64 = 10 * 60;

/// The longest list `ask` reads of an endpoint, in bytes: a line of a
/// snapshot is under 200 bytes but for its signature, and a hub's list of
/// one machine a few thousand lines -- a list longer than this is refused
/// unread past it, by the one bounded read of a stream
/// ([`atomos_syscall_process::bounded::read`]).
pub const LONGEST_LIST: u64 = 64 << 20;

/// How `ask` ended where nothing failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answered {
    /// The endpoint gave what was asked, whole.
    Given,
    /// It refused, in these words.
    Refused(String),
}

/// `request` asked of `machine`'s endpoint, which answers on `port` --
/// [`atomos_backup_endpoint_interface::PORT`] -- by the machine whose files are below
/// `root`, its key the credential [`KEY`] in `credentials`, the endpoint's
/// key judged as `checked` says (decision 0415), what it gives written to
/// `out`.
///
/// # Errors
///
/// [`Failed`]: no settings or key of its own, no endpoint of `machine`
/// among them, no connection, a handshake refused, an answer that is none,
/// one cut short, or a list the backup's reader does not take.
pub fn asked(
    root: &Path,
    credentials: Option<&Path>,
    (machine, port, request): (&str, u16, &Request),
    checked: Checked,
    out: &mut dyn Write,
) -> Result<Answered, Failed> {
    let reaching = crate::settings(root, REACHING, Reaching::read)?;
    let reached = reaching.of(machine).ok_or_else(|| {
        Failed::new(format!(
            "{machine} is no machine whose backup's endpoint {} reaches",
            reaching.machine
        ))
    })?;
    let pin = Pin::of_spki(&reached.spki).map_err(|error| {
        Failed::new(format!(
            "the key {machine}'s endpoint answers with: {}",
            atomos_error::said(&error)
        ))
    })?;
    let credential = credential(credentials, &reaching.machine, machine)?;
    let failed = |what: &str, error: &dyn std::error::Error| {
        Failed::new(format!(
            "{what} {machine} at {}: {}",
            reached.address,
            atomos_error::said(error)
        ))
    };
    let client =
        Pinned::new(&pin, &credential, checked).map_err(|error| failed("reaching", &error))?;
    let address = SocketAddr::new(reached.address, port);
    let socket = TcpStream::connect_timeout(&address, CONNECTING)
        .map_err(|error| failed("connecting to", &error))?;
    let mut stream = Uninterrupted::new(socket, crate::serve::IDLE);
    stream.set_deadline(Some(std::time::Instant::now() + crate::serve::HANDSHAKE));
    let mut tls = client
        .connect(machine, stream)
        .map_err(|error| failed("the handshake with", &error))?;
    tls.get_mut().set_deadline(None);
    // The request written and the answer's line read as one: an endpoint
    // that refuses the certificate does so at either, as TLS 1.3 has it.
    let mut reader = BufReader::new(tls);
    let mut line = Vec::new();
    reader
        .get_mut()
        .write_all(format!("{}\n", request.line()).as_bytes())
        .and_then(|()| reader.get_mut().flush())
        .and_then(|()| {
            reader
                .by_ref()
                .take(LONGEST_LINE as u64)
                .read_until(b'\n', &mut line)
        })
        .map_err(|error| failed("asking", &error))?;
    let Some(answered) = line.strip_suffix(b"\n") else {
        return Err(Failed::new(format!(
            "{machine} at {} answered no line of {LONGEST_LINE} bytes or fewer",
            reached.address
        )));
    };
    let answer = Answer::read(&String::from_utf8_lossy(answered))
        .map_err(|error| failed("the answer of", &error))?;
    match (answer, request) {
        (Answer::Refused(why), _) => Ok(Answered::Refused(why.as_str().to_owned())),
        (Answer::Given, Request::List) => {
            let sender = sender(root)?;
            // Read to its frame of none, or refused one byte past the
            // longest list.
            let mut given = Taking::new(&mut reader);
            let read = bounded::read(&mut given, LONGEST_LIST);
            let ended = given.ended();
            let text = read
                .map_err(std::io::Error::from)
                .and_then(|text| {
                    if ended {
                        closed(&mut reader)?;
                    }
                    Ok(text)
                })
                .map_err(|error| failed("what was given by", &error))?;
            let list = read_list(&text, &sender).map_err(|why| {
                Failed::new(format!(
                    "{machine} at {}: {}",
                    reached.address,
                    atomos_error::said(&why)
                ))
            })?;
            out.write_all(list.text().as_bytes())
                .and_then(|()| out.flush())
                .map_err(|error| failed("writing what was given by", &error))?;
            Ok(Answered::Given)
        }
        (Answer::Given, Request::Send { .. } | Request::SendVolume { .. } | Request::Resume(_)) => {
            let copied = std::io::copy(&mut Taking::new(&mut reader), out);
            copied
                .and_then(|_| out.flush())
                .and_then(|()| closed(&mut reader))
                .map_err(|error| failed("what was given by", &error))?;
            Ok(Answered::Given)
        }
    }
}

/// The connection past an answer's frame of none: nothing more, and
/// TLS's close -- which proves the run's end, never one answer whole
/// (D-20261223-1551).
///
/// # Errors
///
/// Where more follows, or the connection ends other than as TLS ends one.
fn closed(connection: &mut impl Read) -> Result<(), std::io::Error> {
    let mut more = [0_u8; 1];
    match connection.read(&mut more)? {
        0 => Ok(()),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "more followed its answer's frame of none",
        )),
    }
}

/// The certificate `own`, the machine asking, connects to `machine` with,
/// issued by its key, the credential [`KEY`] in `credentials`.
///
/// # Errors
///
/// [`Failed`] where the key is not there, or none of the form it issues
/// with.
fn credential(
    credentials: Option<&Path>,
    own: &str,
    machine: &str,
) -> Result<admission::Credential, Failed> {
    let pem = atomos_secret::credential::text(credentials, KEY).map_err(|error| {
        Failed::new(format!(
            "the key {own} issues its certificates with, the credential {KEY}: {}",
            atomos_error::said(&error)
        ))
    })?;
    let now = crate::now();
    let asked = admission::Asked {
        administrator: own,
        principal: &principal(machine),
        from: now - BEFORE,
        until: now + AFTER,
    };
    // Issued by the key the PKI reads and lets go, a key of another kind
    // than Ed25519, whose certificate no endpoint would admit, refused
    // before anything is reached.
    atomos_pki::profile::admitted_by(pem.expose_secret().as_bytes(), &asked).map_err(|error| {
        // A key of the SSH endpoint's days reads as none: the same public
        // half, its private half of OpenSSH's form.
        Failed::new(format!(
            "the key {own} issues its certificates with, the credential {KEY}: {}; a key of \
             the backup's in another form is made anew by `atomos key rotate backup`",
            atomos_error::said(&error)
        ))
    })
}

/// Whose endpoint the client of the machine whose files are below `root`
/// reaches: a hub's client asks its machines, a machine's its hub -- and
/// the machine's own endpoint's settings say which it is, a hub's naming
/// the pool it holds what it received in.
///
/// # Errors
///
/// [`Failed`] where those settings cannot be read.
fn sender(root: &Path) -> Result<Sender, Failed> {
    let served = crate::settings(root, SERVED, Served::read)?;
    Ok(if served.holding.is_some() {
        Sender::Machine
    } else {
        Sender::Hub
    })
}

/// Why what an endpoint gave for a list is none.
#[derive(Debug, thiserror::Error)]
pub enum NoList {
    /// No UTF-8, from the byte it holds on: its index alone, never the
    /// bytes.
    #[error("it listed what is no text from its byte {0} on")]
    NoText(usize),
    /// A list the backup's one reader does not take.
    #[error("it listed what no backup's list is")]
    Mislisted(#[source] atomos_backup_endpoint_interface::Mislisted),
}

/// The list `text` is, as `sender`'s endpoint gives it.
///
/// # Errors
///
/// [`NoList`], what about it is no list.
pub fn read_list(text: &[u8], sender: &Sender) -> Result<List, NoList> {
    let text = std::str::from_utf8(text).map_err(|error| NoList::NoText(error.valid_up_to()))?;
    List::read(text, sender).map_err(NoList::Mislisted)
}
