// SPDX-License-Identifier: Apache-2.0

//! HTTP over links a device offers one exchange at a time -- the
//! interfaces of IPP over USB (decision 0305, roadmap M22.95) -- as one
//! more connector of the one client: `ureq` reads and writes HTTP, and
//! each request goes over a link taken from the device's [`Links`] for it
//! alone, given back once its response has been read to its end.
//!
//! - **One exchange a link, a request a free link.** As ipp-usb maps each
//!   request to a free interface: while a page is read over one, a cancel
//!   goes over another. A request waits for a free link as long as its time
//!   to connect allows.
//! - **A link given back is ready, or made ready.** A response abandoned
//!   half-read -- an app that went in the middle of a page -- leaves its
//!   bytes coming: the link is given back with where its response stands
//!   ([`crate::framing`]), and before it carries another request what is
//!   left of that response is read and thrown away -- for
//!   [`DRAINED_WITHIN`] at most -- and where it has not ended by then, the
//!   link is reset ([`Link::reset`]: IPP over USB's soft reset) within what
//!   is left of [`MADE_READY_WITHIN`], SC-8's two seconds for a device to
//!   be usable again: the drain and the reset share them. A link whose
//!   exchange failed -- its time ran out, its bytes framed no response --
//!   is reset at once, as nothing says what its device still sends. A free
//!   link that is ready is taken before one that is not; those still to be
//!   made ready when the links go are made ready then, side by side, within
//!   the one [`MADE_READY_WITHIN`].
//! - **A device gone is gone.** A link that says its device went
//!   ([`std::io::ErrorKind::NotConnected`]) is never given back; once none
//!   is left, a request fails at once rather than waiting, and the error
//!   says it ([`device_gone`]) -- never as a time run out (SC-7).
//! - **No more asked than is certain to come.** usbfs throws away what a
//!   transfer from the device received where its time runs out, and a
//!   transfer ends only when full or at a short packet: one that asked past
//!   a response's end, which fell at a packet's end, would wait for bytes
//!   that never come and lose the response's last. So each receive asks
//!   what is certain to come of the response ([`Framing::certain`]).
//! - **The `Connection` header** of every request is the one its device
//!   needs ([`Links::new`]): none, by default, as ipp-usb sends none.
//!
//! An address names the device's own HTTP server: `http://localhost`, as
//! IPP over USB writes it. Another host or `https` is refused before a
//! link is taken: a link reaches its device and nothing else, and carries
//! no TLS.

use std::fmt;
use std::io::ErrorKind;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport,
};

use crate::framing::{Framing, MOST_HEAD};
use crate::tcp::deadline;
use crate::{Configuration, finished};

/// How long a link given back is made ready for another exchange at most
/// -- what is left of its response read, or the link reset: SC-8's two
/// seconds for a device to be usable again after a cancel.
pub const MADE_READY_WITHIN: Duration = Duration::from_secs(2);

/// How long what is left of an abandoned response is read before its link
/// is reset instead: half of [`MADE_READY_WITHIN`], the rest the reset's.
pub const DRAINED_WITHIN: Duration = Duration::from_secs(1);

/// How much is received at once.
const RECEIVED: usize = 16 * 1024;

/// The one host a link's address names.
const HOST: &str = "localhost";

/// A link to a device, which carries one HTTP exchange at a time and is
/// never closed: one interface of IPP over USB.
pub trait Link: Send + Sync + 'static {
    /// `bytes`, all of them, sent by `deadline`, or with no bound where it
    /// names none.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotConnected`] where the device went,
    /// [`ErrorKind::TimedOut`] where it took them too slowly, any other
    /// error as it is.
    fn send(&mut self, bytes: &[u8], deadline: Option<Instant>) -> Result<(), std::io::Error>;

    /// At least one byte the device sent, into `buffer` and at most its
    /// length, by `deadline`.
    ///
    /// # Errors
    ///
    /// As [`Link::send`]: [`ErrorKind::TimedOut`] where nothing came.
    fn receive(
        &mut self,
        buffer: &mut [u8],
        deadline: Option<Instant>,
    ) -> Result<usize, std::io::Error>;

    /// The device's end of the link made ready for a new exchange by
    /// `deadline`, whatever it was in.
    ///
    /// # Errors
    ///
    /// As [`Link::send`].
    fn reset(&mut self, deadline: Option<Instant>) -> Result<(), std::io::Error>;
}

/// Where a link given back stands.
#[derive(Debug)]
enum Left {
    /// Ready for another exchange.
    Ready,
    /// Its response abandoned before its end, where it stands: read on to
    /// its end before the link carries another.
    Abandoned(Framing),
    /// Its exchange failed -- a time run out, bytes that frame no response,
    /// a link that failed otherwise: the link reset before it carries
    /// another, as nothing says what its device is still sending.
    Failed,
}

/// A free link, and where it stands.
struct Held {
    link: Box<dyn Link>,
    left: Left,
}

/// What the links share with the exchanges over them.
struct Pool {
    free: Vec<Held>,
    /// How many are carrying an exchange now.
    out: usize,
}

/// A device's links, each carrying one exchange at a time.
pub struct Links {
    pool: Mutex<Pool>,
    freed: Condvar,
    connection: Option<&'static str>,
}

impl fmt::Debug for Links {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pool = self.locked();
        formatter
            .debug_struct("Links")
            .field("free", &pool.free.len())
            .field("out", &pool.out)
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

/// An error that says the device went.
fn gone() -> std::io::Error {
    std::io::Error::new(ErrorKind::NotConnected, "the device is no longer attached")
}

impl Links {
    /// A device's `links`, each request over them carrying `connection` as
    /// its `Connection` header -- none where none is given, whatever the
    /// client wrote.
    #[must_use]
    pub fn new(links: Vec<Box<dyn Link>>, connection: Option<&'static str>) -> Arc<Self> {
        Arc::new(Self {
            pool: Mutex::new(Pool {
                free: links
                    .into_iter()
                    .map(|link| Held {
                        link,
                        left: Left::Ready,
                    })
                    .collect(),
                out: 0,
            }),
            freed: Condvar::new(),
            connection,
        })
    }

    /// The pool, whoever held it last and panicked.
    fn locked(&self) -> MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A free link, ready for an exchange, by `deadline`: one that is
    /// ready taken before one that is first to be made so.
    #[expect(
        clippy::disallowed_methods,
        reason = "a free link is waited for until the exchange's own deadline, which its caller set, or without one"
    )]
    fn take(&self, deadline: Option<Instant>) -> Result<Box<dyn Link>, std::io::Error> {
        let mut pool = self.locked();
        let held = loop {
            if let Some(ready) = pool
                .free
                .iter()
                .position(|held| matches!(held.left, Left::Ready))
            {
                break pool.free.swap_remove(ready);
            }
            if let Some(held) = pool.free.pop() {
                break held;
            }
            if pool.out == 0 {
                return Err(gone());
            }
            let wait = match deadline {
                Some(deadline) => deadline.saturating_duration_since(Instant::now()),
                None => Duration::MAX,
            };
            if wait.is_zero() {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "no link of the device came free in time",
                ));
            }
            pool = self
                .freed
                .wait_timeout(pool, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        };
        pool.out += 1;
        drop(pool);
        let mut link = held.link;
        let until = Instant::now() + MADE_READY_WITHIN;
        if let Err(error) = made_ready(&mut *link, held.left, until) {
            // Still to be made ready, where its device is still there.
            let gone = error.kind() == ErrorKind::NotConnected;
            self.given_back(link, (!gone).then_some(Left::Failed));
            return Err(error);
        }
        Ok(link)
    }

    /// `link` given back after an exchange, standing where `left` says;
    /// dropped where it says nothing, its device gone.
    fn given_back(&self, link: Box<dyn Link>, left: Option<Left>) {
        let mut pool = self.locked();
        pool.out -= 1;
        if let Some(left) = left {
            pool.free.push(Held { link, left });
        }
        drop(pool);
        self.freed.notify_all();
    }
}

/// `link`, standing where `left` says, made ready for another exchange by
/// `until`.
fn made_ready(link: &mut dyn Link, left: Left, until: Instant) -> Result<(), std::io::Error> {
    match left {
        Left::Ready => Ok(()),
        Left::Abandoned(abandoned) => drained(link, abandoned, until),
        Left::Failed => link.reset(Some(until)),
    }
}

impl Drop for Links {
    /// What is left of each response abandoned read and thrown away, or
    /// its link reset, before the links go: the interfaces stay, and the
    /// next to claim them -- this service's next call -- finds them ready.
    fn drop(&mut self) {
        let pool = self.pool.get_mut().unwrap_or_else(PoisonError::into_inner);
        let until = Instant::now() + MADE_READY_WITHIN;
        std::thread::scope(|scope| {
            for held in pool.free.drain(..) {
                scope.spawn(move || {
                    let mut link = held.link;
                    // A device gone, or one that cannot be made ready:
                    // nothing more to do for it.
                    let _ = made_ready(&mut *link, held.left, until);
                });
            }
        });
    }
}

/// What is left of the response `abandoned` stands in, read from `link`
/// and thrown away within [`DRAINED_WITHIN`]; `link` reset by `until`
/// where it did not end by then, or where its end cannot be known.
fn drained(
    link: &mut dyn Link,
    mut abandoned: Framing,
    until: Instant,
) -> Result<(), std::io::Error> {
    let drained_by = Instant::now() + DRAINED_WITHIN;
    let mut received = vec![0; RECEIVED];
    let mut thrown = Vec::new();
    while !abandoned.ended() {
        let wanted = wanted(&abandoned);
        let came = match link.receive(&mut received[..wanted], Some(drained_by)) {
            Ok(came) => came,
            Err(error) if error.kind() == ErrorKind::TimedOut => break,
            Err(error) => return Err(error),
        };
        thrown.clear();
        if abandoned.take(&received[..came], &mut thrown).is_err() {
            break;
        }
    }
    if abandoned.ended() {
        return Ok(());
    }
    link.reset(Some(until))
}

/// How much a link is asked for at once in the response `framing`
/// follows: what is certain to come of it ([`Framing::certain`]), so that
/// no transfer outlasts the response -- [`RECEIVED`] at most, one byte at
/// least.
fn wanted(framing: &Framing) -> usize {
    usize::try_from(framing.certain())
        .unwrap_or(RECEIVED)
        .clamp(1, RECEIVED)
}

/// Whether `error` says the device the request went to is no longer
/// attached: a link's [`ErrorKind::NotConnected`], never a time run out.
#[must_use]
pub fn device_gone(error: &ureq::Error) -> bool {
    matches!(error, ureq::Error::Io(error) if error.kind() == ErrorKind::NotConnected)
}

/// An agent with `config` whose requests go over `links`, one exchange a
/// link: `http://localhost` its one address.
#[must_use]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
)]
pub fn agent_over(config: Configuration, links: Arc<Links>) -> ureq::Agent {
    // A link is given back after each exchange, never kept idle by
    // `ureq`: another request may need it.
    ureq::Agent::with_parts(
        finished(config.max_idle_connections(0)),
        LinkConnector { links },
        Local,
    )
}

/// The resolver of an agent over links: a link's address names no host to
/// look up.
#[derive(Debug)]
struct Local;

impl Resolver for Local {
    #[expect(
        clippy::disallowed_types,
        reason = "atomos-https makes every ureq agent, over its own TCP step and with no proxy (CONTRIBUTING.md §5d rule 38)"
    )]
    fn resolve(
        &self,
        _: &ureq::http::Uri,
        _: &ureq::config::Config,
        _: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let mut addresses = self.empty();
        addresses.push(std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
        Ok(addresses)
    }
}

/// The connector of an agent over links: each connection a link taken.
struct LinkConnector {
    links: Arc<Links>,
}

impl fmt::Debug for LinkConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LinkConnector")
            .field("links", &self.links)
            .finish()
    }
}

impl Connector for LinkConnector {
    type Out = Exchange;

    fn connect(
        &self,
        details: &ConnectionDetails,
        _: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        if details.needs_tls() || details.uri.host() != Some(HOST) {
            return Err(ureq::Error::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                "a link reaches its device's http://localhost alone",
            )));
        }
        let ends = deadline(crate::reckoned(details.now), details.timeout);
        let link = self
            .links
            .take(ends)
            .map_err(|error| timed(error, details.timeout))?;
        Ok(Some(Exchange {
            links: Arc::clone(&self.links),
            link: Some(link),
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            request: Vec::new(),
            framing: None,
            pending: Vec::new(),
            received: vec![0; RECEIVED],
            failed: None,
        }))
    }
}

/// What a failure of a link is said as: a time run out as the timeout
/// `ureq` named, any other as it is.
fn timed(error: std::io::Error, timeout: NextTimeout) -> ureq::Error {
    if error.kind() == ErrorKind::TimedOut {
        ureq::Error::Timeout(timeout.reason)
    } else {
        ureq::Error::Io(error)
    }
}

/// `head`, a request's head whole, with its `Connection` field taken out
/// and `connection` written in its place where it names one.
fn rewritten(head: &[u8], connection: Option<&str>) -> Vec<u8> {
    let mut lines: Vec<&[u8]> = head
        .split_inclusive(|byte| *byte == b'\n')
        .filter(|line| {
            let name = line.split(|byte| *byte == b':').next().unwrap_or_default();
            !(line.contains(&b':') && name.eq_ignore_ascii_case(b"connection"))
        })
        .collect();
    let field = connection.map(|value| format!("Connection: {value}\r\n"));
    if let Some(field) = &field {
        // Before the empty line that ends the head.
        let at = lines.len().saturating_sub(1);
        lines.insert(at, field.as_bytes());
    }
    lines.concat()
}

/// One exchange over a link taken for it.
pub(crate) struct Exchange {
    links: Arc<Links>,
    link: Option<Box<dyn Link>>,
    buffers: LazyBuffers,
    /// The request's head, held until whole.
    request: Vec<u8>,
    /// Where its response stands, from when its request was sent.
    framing: Option<Framing>,
    /// The response's bytes not yet in `ureq`'s buffer.
    pending: Vec<u8>,
    received: Vec<u8>,
    failed: Option<ErrorKind>,
}

impl fmt::Debug for Exchange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Exchange")
            .field("framing", &self.framing)
            .finish_non_exhaustive()
    }
}

impl Exchange {
    /// Its link, or the error it failed with.
    fn link(&mut self) -> Result<&mut Box<dyn Link>, ureq::Error> {
        match (&mut self.link, self.failed) {
            (Some(link), None) => Ok(link),
            (_, failed) => Err(ureq::Error::Io(std::io::Error::new(
                failed.unwrap_or(ErrorKind::NotConnected),
                "the link failed in this exchange",
            ))),
        }
    }

    /// Its link given back, where it still holds it: a response not read
    /// to its end drained before the link carries another, a link whose
    /// exchange failed reset, one whose device went dropped.
    fn release(&mut self) {
        if let Some(link) = self.link.take() {
            let left = match (self.failed, &self.framing) {
                (Some(ErrorKind::NotConnected), _) => None,
                (Some(_), _) => Some(Left::Failed),
                (None, Some(framing)) if !framing.ended() => Some(Left::Abandoned(framing.clone())),
                (None, _) => Some(Left::Ready),
            };
            self.links.given_back(link, left);
        }
    }

    /// `error` of its link, kept: the exchange is over.
    fn failing(&mut self, error: std::io::Error, timeout: NextTimeout) -> ureq::Error {
        self.failed = Some(error.kind());
        timed(error, timeout)
    }

    /// `bytes` sent, by `ends`.
    fn sent(
        &mut self,
        bytes: &[u8],
        ends: Option<Instant>,
        timeout: NextTimeout,
    ) -> Result<(), ureq::Error> {
        match self.link()?.send(bytes, ends) {
            Ok(()) => Ok(()),
            Err(error) => Err(self.failing(error, timeout)),
        }
    }
}

impl Transport for Exchange {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let ends = deadline(Instant::now(), timeout);
        let output = self.buffers.output()[..amount].to_vec();
        if self.framing.is_some() {
            // The rest of a request whose head went: its body.
            return self.sent(&output, ends, timeout);
        }
        self.request.extend_from_slice(&output);
        let Some(end) = self
            .request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        else {
            if self.request.len() > MOST_HEAD {
                return Err(ureq::Error::Io(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "a request's head longer than a link carries",
                )));
            }
            return Ok(());
        };
        let request = std::mem::take(&mut self.request);
        let (head, body) = request.split_at(end + 4);
        self.framing = Some(Framing::new(head.starts_with(b"HEAD ")));
        let head = rewritten(head, self.links.connection);
        self.sent(&head, ends, timeout)?;
        if body.is_empty() {
            return Ok(());
        }
        self.sent(body, ends, timeout)
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let ends = deadline(Instant::now(), timeout);
        while self.pending.is_empty() {
            let Some(framing) = &self.framing else {
                return Err(ureq::Error::Io(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "an answer awaited before a request was sent",
                )));
            };
            if framing.ended() {
                return Ok(false);
            }
            let wanted = wanted(framing);
            let mut received = std::mem::take(&mut self.received);
            let came = self.link()?.receive(&mut received[..wanted], ends);
            let came = match came {
                Ok(came) => came,
                Err(error) => {
                    self.received = received;
                    return Err(self.failing(error, timeout));
                }
            };
            let taken = self
                .framing
                .as_mut()
                .map(|framing| framing.take(&received[..came], &mut self.pending));
            self.received = received;
            if let Some(Err(unframed)) = taken {
                self.failed = Some(ErrorKind::InvalidData);
                return Err(ureq::Error::Io(std::io::Error::new(
                    ErrorKind::InvalidData,
                    unframed,
                )));
            }
            if self.framing.as_ref().is_some_and(Framing::ended) {
                // Read to its end: the link is ready for another, now.
                self.release();
            }
        }
        let input = self.buffers.input_append_buf();
        let amount = input.len().min(self.pending.len());
        input[..amount].copy_from_slice(&self.pending[..amount]);
        self.pending.drain(..amount);
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.failed.is_none() && self.link.is_some()
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::ErrorKind;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use ureq::unversioned::transport::{Buffers, LazyBuffers, NextTimeout, Transport, time};

    use super::{
        DRAINED_WITHIN, Exchange, Left, Link, LinkConnector, Links, MADE_READY_WITHIN, MOST_HEAD,
        RECEIVED, drained,
    };
    use crate::framing::Framing;

    /// What a scripted link was asked: what it was sent, and the deadline
    /// of each receive and each reset.
    #[derive(Debug, Default)]
    struct Asked {
        sent: Vec<u8>,
        resets: usize,
        received_by: Vec<Option<Instant>>,
        reset_by: Vec<Option<Instant>>,
    }

    /// A link whose device answers as scripted: each receive the next
    /// answer -- its bytes, as many as the buffer holds, or its error --
    /// and a time run out once none is left: at once, or, where it is
    /// `silent`, at the receive's deadline, as a device that sends nothing.
    struct Scripted {
        answers: VecDeque<Result<Vec<u8>, ErrorKind>>,
        sending: Option<ErrorKind>,
        silent: bool,
        asked: Arc<Mutex<Asked>>,
    }

    impl Link for Scripted {
        fn send(&mut self, bytes: &[u8], _: Option<Instant>) -> std::io::Result<()> {
            if let Some(kind) = self.sending {
                return Err(kind.into());
            }
            self.asked
                .lock()
                .expect("asked")
                .sent
                .extend_from_slice(bytes);
            Ok(())
        }

        fn receive(
            &mut self,
            buffer: &mut [u8],
            deadline: Option<Instant>,
        ) -> std::io::Result<usize> {
            self.asked.lock().expect("asked").received_by.push(deadline);
            match self.answers.pop_front() {
                None => {
                    if let (true, Some(deadline)) = (self.silent, deadline) {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "a silent device: the fake answers nothing until the caller's deadline, the test's subject"
                        )]
                        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    }
                    Err(ErrorKind::TimedOut.into())
                }
                Some(Err(kind)) => Err(kind.into()),
                Some(Ok(bytes)) => {
                    let came = bytes.len().min(buffer.len());
                    buffer[..came].copy_from_slice(&bytes[..came]);
                    if came < bytes.len() {
                        self.answers.push_front(Ok(bytes[came..].to_vec()));
                    }
                    Ok(came)
                }
            }
        }

        fn reset(&mut self, deadline: Option<Instant>) -> std::io::Result<()> {
            let mut asked = self.asked.lock().expect("asked");
            asked.resets += 1;
            asked.reset_by.push(deadline);
            Ok(())
        }
    }

    fn scripted(answers: Vec<Result<Vec<u8>, ErrorKind>>) -> (Scripted, Arc<Mutex<Asked>>) {
        let asked = Arc::new(Mutex::new(Asked::default()));
        let link = Scripted {
            answers: answers.into(),
            sending: None,
            silent: false,
            asked: Arc::clone(&asked),
        };
        (link, asked)
    }

    fn unbounded() -> NextTimeout {
        NextTimeout {
            after: time::Duration::NotHappening,
            reason: ureq::Timeout::Global,
        }
    }

    /// An exchange over a link of `links`.
    fn exchange(links: &Arc<Links>) -> Exchange {
        Exchange {
            links: Arc::clone(links),
            link: Some(links.take(None).expect("a link")),
            buffers: LazyBuffers::new(1024, 1024),
            request: Vec::new(),
            framing: None,
            pending: Vec::new(),
            received: vec![0; RECEIVED],
            failed: None,
        }
    }

    /// `bytes` handed to `exchange` as `ureq` hands it its output.
    fn transmitted(exchange: &mut Exchange, bytes: &[u8]) -> Result<(), ureq::Error> {
        exchange.buffers.output()[..bytes.len()].copy_from_slice(bytes);
        exchange.transmit_output(bytes.len(), unbounded())
    }

    /// Whether `error` is an I/O error of `kind`.
    fn of_kind(error: &ureq::Error, kind: ErrorKind) -> bool {
        matches!(error, ureq::Error::Io(error) if error.kind() == kind)
    }

    // Requirement: what an abandoned response leaves on a link is read and
    // thrown away, or the link reset where it does not end -- bytes that
    // frame no response, or a time run out -- and a device gone is said as
    // gone, never reset (SC-7, SC-8). Technique: partition of what the
    // device does after a response was abandoned. Oracle: specification,
    // the resets made and the error said.
    #[test]
    fn an_abandoned_response_is_drained_reset_or_said_gone_as_its_device_does() {
        let in_chunks = || {
            let mut framing = Framing::new(false);
            framing
                .take(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                    &mut Vec::new(),
                )
                .expect("a head");
            framing
        };
        let until = || Instant::now() + MADE_READY_WITHIN;
        let (mut ended, asked) = scripted(vec![Ok(b"3\r\nabc\r\n0\r\n\r\n".to_vec())]);
        assert!(drained(&mut ended, in_chunks(), until()).is_ok());
        assert_eq!(asked.lock().expect("asked").resets, 0);
        let (mut unframed, asked) = scripted(vec![Ok(b"zz\r\n".to_vec())]);
        assert!(drained(&mut unframed, in_chunks(), until()).is_ok());
        assert_eq!(asked.lock().expect("asked").resets, 1);
        // Silent: read for the drain's own bound, then reset by the one
        // deadline the drain and the reset share (SC-8).
        let (mut silent, asked) = scripted(Vec::new());
        let began = Instant::now();
        let deadline = began + MADE_READY_WITHIN;
        assert!(drained(&mut silent, in_chunks(), deadline).is_ok());
        let asked = asked.lock().expect("asked");
        assert_eq!(asked.reset_by, [Some(deadline)]);
        let read_by = asked.received_by[0].expect("bounded");
        assert!(
            read_by >= began + DRAINED_WITHIN && read_by < deadline,
            "{:?} after its start",
            read_by - began
        );
        drop(asked);
        let (mut gone, asked) = scripted(vec![Err(ErrorKind::NotConnected)]);
        assert_eq!(
            drained(&mut gone, in_chunks(), until()).map_err(|error| error.kind()),
            Err(ErrorKind::NotConnected)
        );
        assert_eq!(asked.lock().expect("asked").resets, 0);
    }

    // Requirement: SC-8 -- links that hold abandoned responses when the
    // links go are made ready side by side, within the one bound a device
    // has to be usable again: two links of silent devices take one drain's
    // bound, not two. Technique: a scenario that fails made one after
    // another. Oracle: the time the links took to go, and the deadline each
    // reset was handed.
    #[test]
    fn links_going_are_made_ready_side_by_side_within_sc_8_s_bound() {
        let abandoned = || {
            let mut framing = Framing::new(false);
            framing
                .take(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
                    &mut Vec::new(),
                )
                .expect("a head");
            framing
        };
        let (mut first, first_asked) = scripted(Vec::new());
        let (mut second, second_asked) = scripted(Vec::new());
        first.silent = true;
        second.silent = true;
        let links = Links::new(vec![Box::new(first), Box::new(second)], None);
        let taken = [
            links.take(None).expect("a link"),
            links.take(None).expect("another"),
        ];
        for link in taken {
            links.given_back(link, Some(Left::Abandoned(abandoned())));
        }
        let links = Arc::into_inner(links).expect("held nowhere else");
        let began = Instant::now();
        drop(links);
        let took = began.elapsed();
        assert!(
            took >= DRAINED_WITHIN && took < MADE_READY_WITHIN,
            "SC-8: {took:?}"
        );
        // One deadline for both, set as the links went.
        let reset_by = [first_asked, second_asked]
            .map(|asked| asked.lock().expect("asked").reset_by[0].expect("bounded"));
        assert_eq!(reset_by[0], reset_by[1]);
        assert!(
            reset_by[0] >= began + MADE_READY_WITHIN
                && reset_by[0] <= began + took + MADE_READY_WITHIN,
            "{:?} after the links began to go",
            reset_by[0] - began
        );
    }

    // Requirement: SC-7 -- a link whose device went while it held an
    // abandoned response is dropped as it is made ready, and once no link
    // is left and none is out, a request fails at once as gone; one that
    // waits for a link with no bound named takes it once it comes free.
    // Technique: state transition of the pool. Oracle: specification, the
    // errors' kinds and the link taken.
    #[test]
    fn a_pool_drops_a_link_its_device_left_and_waits_unbounded_where_asked() {
        let (link, _) = scripted(vec![Err(ErrorKind::NotConnected)]);
        let links = Links::new(vec![Box::new(link)], None);
        let taken = links.take(None).expect("a link");
        let mut abandoned = Framing::new(false);
        abandoned
            .take(
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
                &mut Vec::new(),
            )
            .expect("a head");
        links.given_back(taken, Some(Left::Abandoned(abandoned)));
        let made_ready = links.take(None).map(drop).map_err(|error| error.kind());
        assert_eq!(made_ready, Err(ErrorKind::NotConnected));
        let none_left = links.take(None).map(drop).map_err(|error| error.kind());
        assert_eq!(none_left, Err(ErrorKind::NotConnected));
        // Unbounded: the second request waits until the first gives its
        // link back.
        let (link, _) = scripted(Vec::new());
        let links = Links::new(vec![Box::new(link)], None);
        let first = links.take(None).expect("a link");
        let waiting = {
            let links = Arc::clone(&links);
            std::thread::spawn(move || links.take(None).map(drop).is_ok())
        };
        #[expect(
            clippy::disallowed_methods,
            reason = "the time the waiting take is given to end wrongly: a wait that holds says nothing, so it is read after a span"
        )]
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiting.is_finished());
        links.given_back(first, Some(Left::Ready));
        assert!(waiting.join().expect("the waiter"));
    }

    // Requirement: the transport carries what `ureq` writes whatever its
    // pieces -- a head held until whole, a body with it or after it -- and
    // refuses what no exchange may do: a head past the bound, an answer
    // awaited before a request, a link used after it failed. Technique:
    // partition of the transport's calls, the ones `ureq` never makes
    // among them. Oracle: specification, the bytes the link was sent and
    // the errors' kinds.
    #[test]
    fn the_transport_holds_a_head_until_whole_and_refuses_what_no_exchange_does() {
        let (link, asked) = scripted(vec![Ok(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec())]);
        let links = Links::new(vec![Box::new(link)], Some("close"));
        let mut over = exchange(&links);
        let early = over.await_input(unbounded()).expect_err("no request yet");
        assert!(
            of_kind(&early, ErrorKind::InvalidInput),
            "{}",
            atomos_error::said(&early)
        );
        transmitted(&mut over, b"POST /eSCL/ScanJobs HTTP/1.1\r\n").expect("a part");
        assert!(asked.lock().expect("asked").sent.is_empty(), "held");
        transmitted(&mut over, b"Connection: keep-alive\r\n\r\nbody").expect("the rest");
        assert_eq!(
            asked.lock().expect("asked").sent,
            b"POST /eSCL/ScanJobs HTTP/1.1\r\nConnection: close\r\n\r\nbody"
        );
        assert_eq!(over.await_input(unbounded()).ok(), Some(true));
        let input = over.buffers().input().to_vec();
        assert_eq!(input, b"HTTP/1.1 204 No Content\r\n\r\n");
        assert_eq!(over.await_input(unbounded()).ok(), Some(false), "ended");
        // Read to its end, its link went back at once.
        assert!(!over.is_open());
        assert_eq!(links.locked().free.len(), 1);
        drop(over);
        // A head past the bound, never ended.
        let mut over = exchange(&links);
        let long = vec![b'a'; MOST_HEAD + 1];
        let refused = transmitted(&mut over, &long[..1000]).and_then(|()| {
            over.request.extend_from_slice(&long[1000..]);
            transmitted(&mut over, b"x")
        });
        assert!(
            refused
                .as_ref()
                .is_err_and(|error| of_kind(error, ErrorKind::InvalidInput)),
            "{refused:?}"
        );
        drop(over);
        // A link that failed is used no more, and says how it failed.
        let (mut link, asked) = scripted(Vec::new());
        link.sending = Some(ErrorKind::BrokenPipe);
        let links = Links::new(vec![Box::new(link)], None);
        let mut over = exchange(&links);
        let failed = transmitted(&mut over, b"GET / HTTP/1.1\r\n\r\n").expect_err("failed");
        assert!(
            of_kind(&failed, ErrorKind::BrokenPipe),
            "{}",
            atomos_error::said(&failed)
        );
        assert!(!over.is_open());
        let after = over.await_input(unbounded()).expect_err("failed before");
        assert!(
            of_kind(&after, ErrorKind::BrokenPipe),
            "{}",
            atomos_error::said(&after)
        );
        // Given back, it is reset before it carries another.
        drop(over);
        let again = links.take(None).expect("made ready");
        assert_eq!(asked.lock().expect("asked").resets, 1);
        links.given_back(again, Some(Left::Ready));
        // An answer that frames no response fails the exchange as data
        // that does not read, and its link is reset.
        let (link, asked) = scripted(vec![Ok(b"HTTP/1.1 999999 Odd\r\n\r\n".to_vec())]);
        let links = Links::new(vec![Box::new(link)], None);
        let mut over = exchange(&links);
        transmitted(&mut over, b"GET / HTTP/1.1\r\n\r\n").expect("sent");
        let unframed = over.await_input(unbounded()).expect_err("unframed");
        assert!(
            of_kind(&unframed, ErrorKind::InvalidData),
            "{}",
            atomos_error::said(&unframed)
        );
        drop(over);
        drop(links.take(None).expect("made ready"));
        assert_eq!(asked.lock().expect("asked").resets, 1);
    }

    // Requirement: every part of the transport says what it holds when
    // debugged (§5d: every type is Debug), never a link's bytes.
    // Technique: partition of the types and the framing's states. Oracle:
    // specification.
    #[test]
    fn the_transport_s_parts_say_what_they_hold() {
        let (link, _) = scripted(Vec::new());
        let links = Links::new(vec![Box::new(link)], Some("close"));
        assert_eq!(
            format!("{links:?}"),
            "Links { free: 1, out: 0, connection: Some(\"close\"), .. }"
        );
        let connector = LinkConnector {
            links: Arc::clone(&links),
        };
        assert!(format!("{connector:?}").starts_with("LinkConnector { links: Links {"));
        let over = exchange(&links);
        assert_eq!(format!("{over:?}"), "Exchange { framing: None, .. }");
        let mut framing = Framing::new(false);
        let states = [
            (b"".as_slice(), "Head { started: false }"),
            (b"HTTP/1.1 200 OK\r\n", "Head { started: true }"),
            (b"Content-Length: 3\r\n\r\n", "Length(3)"),
            (b"abc", "Ended"),
        ];
        for (bytes, state) in states {
            framing.take(bytes, &mut Vec::new()).expect("taken");
            assert!(format!("{framing:?}").contains(state), "{framing:?}");
        }
        let mut chunked = Framing::new(false);
        chunked
            .take(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\na",
                &mut Vec::new(),
            )
            .expect("taken");
        assert!(format!("{chunked:?}").contains("Chunked(Data(1))"));
    }
}
