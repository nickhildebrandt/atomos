// SPDX-License-Identifier: GPL-3.0-or-later

//! The client of the scan service (decision 0224), in place of upstream's
//! SANE thread (`src/scanner.vala`): the scanners listed, one's
//! capabilities, a key a person confirmed, and a scan.
//!
//! Every call opens a connection of its own, so that a scan -- whose
//! connection the service watches, and ends the scan when it closes -- is
//! never held up by another call. Every wait is bounded: a listing by the
//! browse's second and a half and more, a scanner's answer by the
//! service's own bound on a request, and a page by the service's bound on
//! a page. A scan's page is read from the pipe the service hands over to
//! its end before the reply that says it is whole is waited for: the
//! service fills the pipe as the scanner sends, and only a reader that
//! keeps reading lets it finish. A page is held to [`MAXIMUM_PAGE_BYTES`],
//! and to the length the service says it had.
//!
//! A scan is stopped from another thread by its [`Stopper`]: the
//! connection is shut down, the service sees the app gone, tells the
//! scanner to stop and closes the page's pipe, and the scan's thread,
//! whether it reads a page or waits for a reply, ends with
//! [`Refusal::Cancelled`].

use std::fs::File;
use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use atomos_document_scanner_model::advice::{self, Advice};
use atomos_document_scanner_model::scanner::{Capabilities, Progress, Refusal, Request, Scanner};
use atomos_json::{Map, Value};
use atomos_syscall_process::bounded;
use atomos_varlink::client::{Answer, Client};
use atomos_varlink::connection;
use atomos_varlink::message::Call;

use crate::reply;

/// Where the scan service listens (decision 0224, roadmap M22.96).
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-scand", "Scanner");

/// The longest reply taken: a listing of the service's 64 scanners and a
/// scanner's capabilities are far shorter.
pub const MAXIMUM_REPLY_BYTES: usize = 1 << 20;

/// The largest page taken: an A4 page at 600 dpi in 48-bit colour as PNG
/// is about 200 MiB, and the app keeps every page of a document.
pub const MAXIMUM_PAGE_BYTES: u64 = 512 << 20;

/// How long a listing is waited for: the service's browse takes a second
/// and a half.
pub const LISTING: Duration = Duration::from_secs(10);

/// How long a scanner's answer is waited for: the service bounds each of
/// its requests by 30 s, and may retry a busy scanner.
pub const ANSWER: Duration = Duration::from_secs(60);

/// How long the next page, or the scan's end, is waited for: the service
/// bounds a page by ten minutes.
pub const PAGE: Duration = Duration::from_mins(11);

atomos_error::error! {
    /// What a call to the service failed with.
    #[derive(Debug)]
    pub enum Error {
        /// The service's socket could not be connected to.
        #[error("the scan service's socket could not be connected to")]
        Socket(#[source] io::Error),
        /// The connection failed.
        #[error("the scan service could not be spoken to")]
        Connection(#[source] connection::Error),
        /// The service answered with a refusal or a reply the app cannot take.
        #[error("the scan service's answer was not taken")]
        Answer(#[source] reply::Error),
        /// A page's descriptor could not be read.
        #[error("a page could not be read from the scan service")]
        Page(#[source] io::Error),
        /// A page was longer than the app takes, or than the service said.
        #[error("a page was longer than {limit} bytes")]
        TooLong {
            /// The bound.
            limit: u64,
        },
        /// A page was shorter than the service said.
        #[error("a page ended after {read} of {said} bytes")]
        Truncated {
            /// The bytes read.
            read: u64,
            /// The bytes the service said.
            said: u64,
        },
        /// The service broke the order of a scan's replies.
        #[error("the scan service's replies came out of order")]
        OutOfOrder,
    }
}

impl Error {
    /// The service's refusal, where this is one.
    #[must_use]
    pub fn refusal(&self) -> Option<&Refusal> {
        match self {
            Self::Answer(reply::Error::Refused(refusal)) => Some(refusal),
            _ => None,
        }
    }

    /// What to do after the call failed so; none for a scan the person
    /// stopped.
    #[must_use]
    pub fn advice(&self) -> Option<Advice> {
        match self {
            Self::Socket(_) => Some(Advice::of(
                advice::UNABLE_TO_CONNECT,
                advice::SERVICE_MISSING,
            )),
            Self::Connection(_)
            | Self::OutOfOrder
            | Self::Answer(reply::Error::Malformed { .. }) => Some(Advice::of(
                advice::ERROR_COMMUNICATING,
                advice::SERVICE_FAILED,
            )),
            Self::Answer(reply::Error::Refused(refusal)) => advice::of_refusal(refusal),
            Self::Page(_) | Self::TooLong { .. } | Self::Truncated { .. } => {
                Some(Advice::of(advice::FAILED_TO_SCAN, advice::PAGE_LOST))
            }
        }
    }
}

impl From<reply::Error> for Error {
    fn from(error: reply::Error) -> Self {
        Self::Answer(error)
    }
}

/// The scan service at a socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    socket: PathBuf,
}

impl Service {
    /// The service at `socket`; [`SOCKET`] on a machine.
    #[must_use]
    pub fn at(socket: &Path) -> Self {
        Self {
            socket: socket.to_owned(),
        }
    }

    /// A connection to the service.
    fn connect(&self) -> Result<UnixStream, Error> {
        UnixStream::connect(&self.socket).map_err(Error::Socket)
    }

    /// `call`'s one reply, `within` at most.
    fn ask(&self, call: &Call, within: Duration) -> Result<Answer, Error> {
        let mut client = Client::over(self.connect()?, MAXIMUM_REPLY_BYTES);
        client
            .call(call, Vec::new(), within)
            .map_err(Error::Connection)
    }

    /// The scanners found now.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`], [`Error::Connection`] and [`Error::Answer`].
    pub fn scanners(&self) -> Result<Vec<Scanner>, Error> {
        let answer = self.ask(
            &Call::new(&reply::method("ListScanners"), Map::new()),
            LISTING,
        )?;
        Ok(reply::scanners(&answer.reply)?)
    }

    /// What the scanner `id` can do.
    ///
    /// # Errors
    ///
    /// As [`Service::scanners`].
    pub fn capabilities(&self, id: &str) -> Result<Capabilities, Error> {
        let answer = self.ask(
            &Call::new(
                &reply::method("GetCapabilities"),
                parameters(&[("scanner", id)]),
            ),
            ANSWER,
        )?;
        Ok(reply::capabilities(&answer.reply)?)
    }

    /// That a person confirmed `fingerprint` as the scanner `id`'s key.
    ///
    /// # Errors
    ///
    /// As [`Service::scanners`].
    pub fn confirm_key(&self, id: &str, fingerprint: &str) -> Result<(), Error> {
        let answer = self.ask(
            &Call::new(
                &reply::method("ConfirmKey"),
                parameters(&[("scanner", id), ("fingerprint", fingerprint)]),
            ),
            ANSWER,
        )?;
        Ok(reply::confirmed(&answer.reply)?)
    }

    /// A scan as `request` asks, begun.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] and [`Error::Connection`] where it cannot be
    /// asked.
    pub fn scan(&self, request: &Request) -> Result<Scan, Error> {
        let stream = self.connect()?;
        let stopper = Stopper {
            stream: stream.try_clone().map_err(Error::Socket)?,
            stopped: Arc::new(AtomicBool::new(false)),
        };
        let mut client = Client::over(stream, MAXIMUM_REPLY_BYTES);
        client
            .send(&reply::scan(request), Vec::new(), ANSWER)
            .map_err(Error::Connection)?;
        Ok(Scan {
            client,
            stopper,
            finished: false,
        })
    }
}

/// A call's parameters, each a string.
fn parameters(pairs: &[(&str, &str)]) -> Map<String, Value> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), Value::from(*value)))
        .collect()
}

/// A page scanned whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scanned {
    /// The page, counted from one within the scan.
    pub page: u32,
    /// Its media type.
    pub format: String,
    /// Its bytes.
    pub bytes: Vec<u8>,
}

/// What ends a scan from another thread.
#[derive(Debug)]
pub struct Stopper {
    stream: UnixStream,
    stopped: Arc<AtomicBool>,
}

impl Stopper {
    /// Ends the scan: the service tells the scanner to stop, and the scan
    /// ends with [`Refusal::Cancelled`].
    pub fn stop(&self) {
        // Ordering: Release -- pairs with the Acquire load in `Stopper::stopped`; only the
        // flag's own value is read there, it publishes no other data.
        self.stopped.store(true, Ordering::Release);
        // A connection already shut down, or ended by the service, has
        // nothing more to stop.
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    /// Whether the scan was stopped.
    #[must_use]
    pub fn stopped(&self) -> bool {
        // Ordering: Acquire -- pairs with the Release store in `Stopper::stop`; only the
        // flag's own value is read, it publishes no other data.
        self.stopped.load(Ordering::Acquire)
    }
}

/// A scan under way.
#[derive(Debug)]
pub struct Scan {
    client: Client,
    stopper: Stopper,
    finished: bool,
}

impl Scan {
    /// What stops the scan from another thread.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where the connection cannot be shared.
    pub fn stopper(&self) -> Result<Stopper, Error> {
        Ok(Stopper {
            stream: self.stopper.stream.try_clone().map_err(Error::Socket)?,
            stopped: Arc::clone(&self.stopper.stopped),
        })
    }

    /// The next page, whole; `None` once the scan finished.
    ///
    /// # Errors
    ///
    /// The service's refusal -- [`Refusal::Cancelled`] once the scan was
    /// stopped -- and what [`Error`] names. A page whose end did not come
    /// is to be thrown away.
    pub fn next_page(&mut self) -> Result<Option<Scanned>, Error> {
        if self.finished {
            return Ok(None);
        }
        let answer = self.receive()?;
        match reply::progress(&answer.reply)? {
            Progress::Finished { .. } => {
                self.finished = true;
                Ok(None)
            }
            Progress::Ended { .. } => Err(Error::OutOfOrder),
            Progress::Began { page, descriptor } => {
                let pipe = answer
                    .descriptors
                    .into_iter()
                    .nth(descriptor)
                    .ok_or(Error::OutOfOrder)?;
                let bytes = self.read_page(File::from(pipe))?;
                let answer = self.receive()?;
                match reply::progress(&answer.reply)? {
                    Progress::Ended {
                        page: ended,
                        format,
                        bytes: said,
                    } if ended == page => {
                        let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                        if read < said {
                            return Err(Error::Truncated { read, said });
                        }
                        if read > said {
                            return Err(Error::TooLong { limit: said });
                        }
                        Ok(Some(Scanned {
                            page,
                            format,
                            bytes,
                        }))
                    }
                    _ => Err(Error::OutOfOrder),
                }
            }
        }
    }

    /// The scan's next reply; a connection ended after the scan was
    /// stopped is the scan cancelled.
    fn receive(&mut self) -> Result<Answer, Error> {
        self.client.receive(PAGE).map_err(|error| {
            if self.stopper.stopped() {
                Error::Answer(reply::Error::Refused(Refusal::Cancelled))
            } else {
                Error::Connection(error)
            }
        })
    }

    /// A page's bytes, read from `pipe` to its end through the one bounded
    /// read (`atomos_syscall_process::bounded`), refused past
    /// [`MAXIMUM_PAGE_BYTES`].
    fn read_page(&self, pipe: File) -> Result<Vec<u8>, Error> {
        let bytes = bounded::read(pipe, MAXIMUM_PAGE_BYTES).map_err(|error| match error {
            bounded::Error::Longer { .. } => Error::TooLong {
                limit: MAXIMUM_PAGE_BYTES,
            },
            error @ bounded::Error::Unread { .. } => Error::Page(error.into()),
        })?;
        if self.stopper.stopped() {
            return Err(Error::Answer(reply::Error::Refused(Refusal::Cancelled)));
        }
        Ok(bytes)
    }
}
