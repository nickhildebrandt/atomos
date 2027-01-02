// SPDX-License-Identifier: Apache-2.0

//! The endpoint (`serve`): one connection systemd accepted, served.
//!
//! It completes mutual TLS before it reads anything of the connection's
//! ([`atomos_cryptography::tls::Receiver`]), under the key the project made
//! for the endpoint, which the keyring gives it, and admitting a
//! certificate one of the keys its settings admit issued for this
//! machine's principal alone ([`atomos_backup_endpoint_interface::principal`]) -- on a
//! machine its hub's, on a hub each machine's own -- from the one address
//! that key is admitted from, within the machine's own share of the
//! connections ([`crate::share`]). Then it reads one line, the request, by
//! the backup's one reader ([`Request::read`]), and answers it in the scope
//! the key is admitted for ([`crate::scope`]) -- what was asked in frames
//! ended by the frame of none ([`atomos_backup_endpoint_interface::frame`],
//! D-20270101-1455-7), then TLS's close -- or refuses it in the grammar's
//! words, a scope or a request of the grammar this endpoint does not serve
//! in words of their own.
//!
//! Every connection ends in success, said, however it ends for its client:
//! a stranger refused, a request refused, a send cut short -- none is a
//! fault of the machine's, and a failed unit is one the boot's assessment
//! counts. Only what is wrong with the machine itself -- its settings or
//! its key unread, ZFS not answering a list -- fails the run.

use std::io::{BufRead as _, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_backup_endpoint_interface::frame::Giving;
use atomos_backup_endpoint_interface::settings::{Admitted as Kept, Served};
use atomos_backup_endpoint_interface::{
    Answer, LONGEST_LINE, RECEIVED, Request, SERVED, SHARE, Scope, principal,
};
use atomos_cryptography::tls::admission::Admitted;
use atomos_cryptography::tls::revocation::Checked;
use atomos_cryptography::tls::{Receiver, Stream, Uninterrupted};
use atomos_journal::entry::Entry;
use atomos_journal::message::backup_endpoint::{REQUEST_ANSWERED, SEND_CUT_SHORT};
use atomos_journal::{Priority, record};

use crate::journal;
use crate::scope::{self, Asked, Reach};
use crate::store::{Store, Unsent};
use crate::{Failed, KEY, asked_field, refusal_fields};

/// How long a client has for the whole handshake, from the moment the
/// endpoint starts: a client of atomos's makes TLS 1.3's in one round trip,
/// milliseconds on a network of the project's own -- the receiver's bound
/// (decision 0098).
pub const HANDSHAKE: Duration = Duration::from_secs(5);

/// How long one read or write of the connection may wait: longer than a
/// hub's receive takes to take the next part of a stream from a disk that
/// is busy, shorter than anybody waits for a pull that stopped.
pub const IDLE: Duration = Duration::from_secs(300);

/// `accepted` -- the process's standard input, the socket systemd
/// accepted -- as the connection it is, each read and write waiting
/// [`IDLE`] at most, and the whole handshake [`HANDSHAKE`]; and the address
/// it came from.
///
/// # Errors
///
/// What the system said where it cannot hold it.
pub fn connection(
    accepted: BorrowedFd<'_>,
) -> Result<(Uninterrupted<TcpStream>, Option<IpAddr>), std::io::Error> {
    let stream: TcpStream = accepted.try_clone_to_owned()?.into();
    let peer = stream.peer_addr().ok().map(|peer| peer.ip().to_canonical());
    let mut stream = Uninterrupted::new(stream, IDLE);
    stream.set_deadline(Some(std::time::Instant::now() + HANDSHAKE));
    Ok((stream, peer))
}

/// The keys `served` admits, as the handshake judges a certificate by them:
/// each with no last day -- a key of the backup's lasts until the project
/// rotates it, and the image names the one that stands.
fn admitted(served: &Served) -> Vec<Admitted> {
    served
        .admitted
        .iter()
        .map(|kept| Admitted {
            name: kept.name.clone(),
            key: kept.key,
            until: i64::MAX,
        })
        .collect()
}

/// `peer` as the journal says it.
fn said_peer(peer: Option<IpAddr>) -> String {
    peer.map_or_else(|| "an address unknown".to_owned(), |peer| peer.to_string())
}

/// The connection `stream` from `peer` served, of the machine whose files
/// are below `root`, its key the credential [`KEY`] in `credentials`, the
/// client's issuer judged as `checked` says (decision 0415), ZFS
/// asked through what `opened` opens -- once a request of an admitted key
/// is read, so that a stranger or a line of no request reaches nothing of
/// ZFS's.
///
/// # Errors
///
/// [`Failed`]: a fault of the machine's own.
pub fn served<S: Store>(
    root: &Path,
    credentials: Option<&Path>,
    checked: Checked,
    opened: impl FnOnce() -> Result<S, Failed>,
    (stream, peer): (Uninterrupted<TcpStream>, Option<IpAddr>),
) -> Result<(), Failed> {
    let began = Instant::now();
    let (served, receiver) = receiving(root, credentials, checked)?;
    let (mut tls, admission) = match receiver.accept(stream) {
        Ok(accepted) => accepted,
        Err(refused) => {
            journal::connection_refused(format_args!(
                "refused {}: {}",
                said_peer(peer),
                atomos_error::said(&refused)
            ));
            return Ok(());
        }
    };
    // An issuer the settings admit, from the one address they admit it
    // from: the handshake admits no other issuer, and the address is the
    // connection's own.
    let issuer = admission.administrator;
    let from = served
        .admitting(&issuer)
        .filter(|kept| peer == Some(kept.address));
    let Some(kept) = from else {
        journal::connection_refused(format_args!(
            "refused {issuer} at {}: its key is admitted from its own address alone",
            said_peer(peer)
        ));
        refuse(
            tls,
            &format!("{issuer} is admitted from its own address alone"),
        );
        return Ok(());
    };
    let who = format!("{} at {}", kept.name, said_peer(peer));
    // Its own share, held until the connection is served: one machine never
    // holds another's.
    let taken = match crate::share::taken(root, &kept.name) {
        Ok(taken) => taken,
        Err(failed) => return Err(refused_failing(tls, failed)),
    };
    let Some(_place) = taken else {
        journal::connection_refused(format_args!(
            "refused {who}: its share of {SHARE} connections at once is held"
        ));
        refuse(
            tls,
            &format!("{} is served {SHARE} connections at once", kept.name),
        );
        return Ok(());
    };
    // The request's line within the handshake's bound as well: a client
    // of atomos's writes it at once.
    tls.get_mut().set_deadline(Some(Instant::now() + HANDSHAKE));
    let Some(line) = request_line(&mut tls, &who) else {
        return Ok(());
    };
    tls.get_mut().set_deadline(None);
    let request = match Request::read(&line) {
        Ok(request) => request,
        Err(unrequested) => {
            let why = unrequested.to_string();
            let text = format!("refused {who}: a line of no request");
            journal::request_refused(&text, &refusal_fields(&line, &why));
            refuse(tls, &why);
            return Ok(());
        }
    };
    if let Err(unrequested) = kept.scope.admits(&request) {
        refuse_request(tls, &who, &line, &unrequested.to_string());
        return Ok(());
    }
    let (reach, asked) = match (reach_of(&served, kept), &request) {
        (Err(failed), _) => return Err(refused_failing(tls, failed)),
        (Ok(Some(reach)), Request::List) => (reach, Asked::List),
        (
            Ok(Some(reach)),
            Request::Send {
                dataset,
                moment,
                from,
            },
        ) => (reach, Asked::Send(dataset, moment, *from)),
        // A copy's scope or the hub's of a volume -- a volume's send, or a
        // resumption at another site: the grammar's, served by no endpoint
        // of the backup's yet (`admits` refuses each in `own` and
        // `returned`).
        _ => {
            let why = format!(
                "the scope {} is served by no endpoint of the backup's",
                kept.scope.line()
            );
            refuse_request(tls, &who, &line, &why);
            return Ok(());
        }
    };
    let store = match opened() {
        Ok(store) => store,
        Err(failed) => return Err(refused_failing(tls, failed)),
    };
    answered(tls, &store, (&reach, &asked, &line), (&who, began))
}

/// The settings of the machine whose files are below `root`, and the
/// receiver of mutual TLS they and its key, the credential [`KEY`] in
/// `credentials`, make, judging a client's issuer as `checked` says.
///
/// # Errors
///
/// [`Failed`] where the settings or the key do not read, or make no
/// receiver.
fn receiving(
    root: &Path,
    credentials: Option<&Path>,
    checked: Checked,
) -> Result<(Served, Receiver), Failed> {
    let served = crate::settings(root, SERVED, Served::read)?;
    let pem = atomos_secret::credential::text(credentials, KEY).map_err(|error| {
        Failed::new(format!(
            "the endpoint's key, the credential {KEY}: {}",
            atomos_error::said(&error)
        ))
    })?;
    // The certificate the pinned profile makes over the key (decision
    // 0346): a client takes the key, never the certificate.
    let receiver = (|| -> Result<Receiver, Box<dyn std::error::Error>> {
        let shown = atomos_pki::profile::pinned(
            &served.machine,
            pem.expose_secret().as_bytes(),
            crate::now(),
        )?;
        Ok(Receiver::new(
            &shown,
            &pem,
            admitted(&served),
            vec![principal(&served.machine)],
            checked,
        )?)
    })()
    .map_err(|error| Failed::new(format!("the endpoint: {}", atomos_error::said(&*error))))?;
    Ok((served, receiver))
}

/// `tls` refused `why` for the request `line` of `who`, said with the
/// line and the words in the entry's fields.
fn refuse_request<S: Read + Write>(tls: Stream<S>, who: &str, line: &str, why: &str) {
    let text = format!("refused {who}: a request it does not answer in its scope");
    journal::request_refused(&text, &refusal_fields(line, why));
    refuse(tls, why);
}

/// What `kept` reaches on the machine `served` describes: `None` for a
/// scope of the grammar's this endpoint does not serve.
///
/// # Errors
///
/// [`Failed`] where a key is admitted to what a hub received, and the
/// machine holds nothing received: settings no build writes.
fn reach_of<'a>(served: &'a Served, kept: &Kept) -> Result<Option<Reach<'a>>, Failed> {
    match &kept.scope {
        Scope::Own => Ok(Some(Reach::Own(&served.sent))),
        Scope::Copy { .. } | Scope::Hub(_) => Ok(None),
        Scope::Returned(machine) => {
            let holding = served.holding.as_ref().ok_or_else(|| {
                Failed::new(format!(
                    "{} is admitted to what this hub received of it, and its settings name \
                     no pool that holds it",
                    kept.name
                ))
            })?;
            Ok(Some(Reach::Returned {
                below: format!("{holding}/{RECEIVED}/{machine}"),
            }))
        }
    }
}

/// The request's line of `tls`, its line feed taken off, [`LONGEST_LINE`]
/// bytes at most; `None`, said, where the client sent none.
fn request_line<S: Read + Write>(tls: &mut Stream<S>, who: &str) -> Option<String> {
    let mut line = Vec::new();
    let read =
        BufReader::new(Read::by_ref(tls).take(LONGEST_LINE as u64)).read_until(b'\n', &mut line);
    let unasked = match read {
        Ok(_) if line.last() == Some(&b'\n') => {
            line.pop();
            return Some(String::from_utf8_lossy(&line).into_owned());
        }
        Ok(_) => format!("it asked nothing in a line of {LONGEST_LINE} bytes or fewer"),
        Err(error) => format!("it asked nothing: {}", atomos_error::said(&error)),
    };
    journal::request_refused(&format!("refused {who}: {unasked}"), &[]);
    None
}

/// `tls` answered with a refusal for `why`, and closed as TLS closes a
/// connection: a client that went before it was written meets neither.
fn refuse<S: Read + Write>(mut tls: Stream<S>, why: &str) {
    let _ = tls
        .write_all(Answer::refused(why).line().as_bytes())
        .and_then(|()| tls.flush())
        .map(|()| tls.close());
}

/// `failed`, a fault of the machine's own, said to the client over `tls`
/// before the run fails with it: a client told the machine could not
/// answer waits for nothing more.
fn refused_failing<S: Read + Write>(tls: Stream<S>, failed: Failed) -> Failed {
    refuse(
        tls,
        &format!(
            "this machine could not answer: {}",
            atomos_error::said(&failed)
        ),
    );
    failed
}

/// `request` of `who` answered over `tls` in `reach`, the run begun at
/// `began`: said with how long the answer took to begin, and to end --
/// what a connection costs a machine whose endpoint runs for it alone.
///
/// # Errors
///
/// [`Failed`] where ZFS did not answer what the request asks.
fn answered(
    mut tls: Stream<Uninterrupted<TcpStream>>,
    store: &dyn Store,
    (reach, request, asked): (&Reach<'_>, &Asked<'_>, &str),
    (who, began): (&str, Instant),
) -> Result<(), Failed> {
    let mut timed = Timed {
        inner: &mut tls,
        began,
        first: None,
    };
    let written: Result<(), std::io::Error> = match request {
        Asked::List => {
            let list = scope::listed(reach, store).map_err(|unanswered| {
                refuse_unanswered(timed.inner, &unanswered);
                Failed::new(format!(
                    "listing for {who}: {}",
                    atomos_error::said(&unanswered)
                ))
            })?;
            let mut giving = Giving::new(&mut timed);
            giving
                .write_all(list.text().as_bytes())
                .and_then(|()| giving.end())
                .map(|_| ())
        }
        Asked::Send(dataset, moment, from) => {
            let resolved =
                scope::sent(reach, store, (dataset, moment, *from)).map_err(|unanswered| {
                    refuse_unanswered(timed.inner, &unanswered);
                    Failed::new(format!(
                        "finding what {who} asked to be sent: {}",
                        atomos_error::said(&unanswered)
                    ))
                })?;
            match resolved {
                // `given` at the stream's first byte, the snapshot held by
                // then: a hold ZFS refuses is refused, the machine's fault,
                // before a byte is given.
                Ok(sent) => {
                    let mut giving = Giving::new(&mut timed);
                    match store.send(&sent, &mut giving) {
                        Ok(()) => giving.end().map(|_| ()),
                        Err(Unsent::Cut(why)) => Err(std::io::Error::other(why)),
                        // ZFS failed after the client was told it is given: the
                        // answer ends with no frame of none, which the client
                        // takes for nothing, and the run fails, the machine's
                        // fault.
                        Err(Unsent::Failed(why)) => {
                            return Err(Failed::new(format!(
                                "sending {} for {who}: {why}",
                                sent.snapshot()
                            )));
                        }
                        Err(Unsent::Unbegun(unanswered)) => {
                            refuse_unanswered(timed.inner, &unanswered);
                            return Err(Failed::new(format!(
                                "sending {} for {who}: {}",
                                sent.snapshot(),
                                atomos_error::said(&unanswered)
                            )));
                        }
                    }
                }
                Err(refused) => {
                    let why = atomos_error::said(&refused);
                    let text = format!("refused {who}: {}", refused.kind());
                    journal::request_refused(&text, &refusal_fields(asked, &why));
                    refuse(tls, &why);
                    return Ok(());
                }
            }
        }
    };
    let first = timed.first;
    match written.and_then(|()| tls.flush()) {
        Ok(()) => {
            tls.close();
            let text = format!(
                "gave {who} what it asked: its answer began {} ms and ended {} ms after the \
                 endpoint started",
                first.unwrap_or_default().as_millis(),
                began.elapsed().as_millis()
            );
            record(&Entry::new(Priority::Info, &REQUEST_ANSWERED, &text).with(&asked_field(asked)));
        }
        Err(error) => {
            let text = format!(
                "what {who} asked ended before it was whole: {}",
                atomos_error::said(&error)
            );
            record(&Entry::new(Priority::Notice, &SEND_CUT_SHORT, &text).with(&asked_field(asked)));
        }
    }
    Ok(())
}

/// A connection written through, which notes how long after `began` its
/// first byte was written: when the answer began.
struct Timed<'a, W> {
    /// The connection.
    inner: &'a mut W,
    /// When the endpoint started.
    began: Instant,
    /// When the first byte was written, after `began`.
    first: Option<Duration>,
}

impl<W: Write> Write for Timed<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(bytes)?;
        if self.first.is_none() {
            self.first = Some(self.began.elapsed());
        }
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `tls` told that what it asked could not be found, ZFS not answering: a
/// fault of the machine's, said where it fails the run.
fn refuse_unanswered<S: Read + Write>(tls: &mut Stream<S>, unanswered: &crate::store::Unanswered) {
    let _ = tls
        .write_all(
            Answer::refused(&format!(
                "this machine could not answer: {}",
                atomos_error::said(unanswered)
            ))
            .line()
            .as_bytes(),
        )
        .and_then(|()| tls.flush());
}
