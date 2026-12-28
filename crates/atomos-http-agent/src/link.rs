// SPDX-License-Identifier: Apache-2.0

//! HTTP over links a device offers one exchange at a time -- the
//! interfaces of IPP over USB (decision 0305, roadmap M22.95) -- as one
//! more way of the one client: atomos-http's client machine reads and
//! writes HTTP over them as over a connection, without TLS, and each
//! request goes over a link taken from the device's [`Links`] for it
//! alone, given back once its answer has been read to its end.
//!
//! - **One exchange a link, a request a free link.** As ipp-usb maps each
//!   request to a free interface: while a page is read over one, a cancel
//!   goes over another. A request waits for a free link as long as its time
//!   to connect allows.
//! - **A link given back is ready, or made ready.** An answer abandoned
//!   half-read -- an app that went in the middle of a page -- leaves its
//!   bytes coming: the link is given back with where its answer stands --
//!   the machine reading it -- and before it carries another request what
//!   is left of that answer is read and thrown away -- for
//!   [`DRAINED_WITHIN`] at most -- and where it has not ended by then, the
//!   link is reset ([`Link::reset`]: IPP over USB's soft reset) within what
//!   is left of [`MADE_READY_WITHIN`], SC-8's two seconds for a device to
//!   be usable again: the drain and the reset share them. A link whose
//!   exchange failed -- its time ran out, its bytes framed no answer -- is
//!   reset at once, as nothing says what its device still sends. A free
//!   link that is ready is taken before one that is not; those still to be
//!   made ready when the links go are made ready then, side by side, within
//!   the one [`MADE_READY_WITHIN`].
//! - **A device gone is gone.** A link that says its device went
//!   ([`std::io::ErrorKind::NotConnected`]) is never given back; once none
//!   is left, a request fails at once rather than waiting, and the error
//!   says it ([`crate::Failure::device_gone`]) -- never as a time run out
//!   (SC-7).
//! - **No more asked than is certain to come.** usbfs throws away what a
//!   transfer from the device received where its time runs out, and a
//!   transfer ends only when full or at a short packet: one that asked past
//!   an answer's end, which fell at a packet's end, would wait for bytes
//!   that never come and lose the answer's last. So each receive asks what
//!   is certain to come of the answer
//!   ([`atomos_http::client::Downloading::certain`]); within a head, one
//!   byte.
//! - **What a device sends around an answer is passed over:** bytes before
//!   a status line -- the owner's `LiDE 400` sends stray bytes on an
//!   interface after an answer it ended (scan.md section 9) -- up to 64
//!   KiB, and bytes after an answer's end.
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

use atomos_http::client::Downloading;

/// How long a link given back is made ready for another exchange at most
/// -- what is left of its answer read, or the link reset: SC-8's two
/// seconds for a device to be usable again after a cancel.
pub const MADE_READY_WITHIN: Duration = Duration::from_secs(2);

/// How long what is left of an abandoned answer is read before its link
/// is reset instead: half of [`MADE_READY_WITHIN`], the rest the reset's.
pub const DRAINED_WITHIN: Duration = Duration::from_secs(1);

/// How much is received at once.
const RECEIVED: usize = 16 * 1024;

/// The one host a link's address names.
pub(crate) const HOST: &str = "localhost";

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
pub(crate) enum Left {
    /// Ready for another exchange.
    Ready,
    /// Its answer abandoned before its end: the machine reading it, and
    /// what came of it that was not read yet -- read on to its end before
    /// the link carries another.
    Abandoned(Box<Downloading>, Vec<u8>),
    /// Its exchange failed -- a time run out, bytes that frame no answer,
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

    /// The `Connection` header every request over them carries, where
    /// they carry one.
    pub(crate) fn connection(&self) -> Option<&'static str> {
        self.connection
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
        Left::Abandoned(abandoned, held) => drained(link, *abandoned, held, until),
        Left::Failed => link.reset(Some(until)),
    }
}

impl Drop for Links {
    /// What is left of each answer abandoned read and thrown away, or its
    /// link reset, before the links go: the interfaces stay, and the next
    /// to claim them -- this service's next call -- finds them ready.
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

/// What is left of the answer `abandoned` reads, `held` of it come
/// already, read from `link` and thrown away within [`DRAINED_WITHIN`];
/// `link` reset by `until` where it did not end by then, or where its end
/// cannot be known.
fn drained(
    link: &mut dyn Link,
    mut abandoned: Downloading,
    mut held: Vec<u8>,
    until: Instant,
) -> Result<(), std::io::Error> {
    let drained_by = Instant::now() + DRAINED_WITHIN;
    let mut received = vec![0; RECEIVED];
    loop {
        if abandoned.ended() {
            return Ok(());
        }
        if !held.is_empty() {
            let Ok(piece) = abandoned.read(&held) else {
                break;
            };
            held.drain(..piece.taken);
            if piece.taken > 0 {
                continue;
            }
        }
        let wanted = wanted(abandoned.certain());
        match link.receive(&mut received[..wanted], Some(drained_by)) {
            Ok(came) => held.extend_from_slice(&received[..came]),
            Err(error) if error.kind() == ErrorKind::TimedOut => break,
            Err(error) => return Err(error),
        }
    }
    link.reset(Some(until))
}

/// How much a link is asked for at once where `certain` bytes are certain
/// to come of its answer: no more, so that no transfer outlasts the answer
/// -- [`RECEIVED`] at most, one byte at least.
fn wanted(certain: u64) -> usize {
    usize::try_from(certain)
        .unwrap_or(RECEIVED)
        .clamp(1, RECEIVED)
}

/// `head`, a request's head whole, with its `Connection` field taken out
/// and `connection` written in its place where it names one.
pub(crate) fn rewritten(head: &[u8], connection: Option<&str>) -> Vec<u8> {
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

/// A link taken for one exchange: given back as its exchange leaves it
/// ([`Linked::release`]), reset where it was given back no other way.
pub(crate) struct Linked {
    links: Arc<Links>,
    link: Option<Box<dyn Link>>,
    deadline: Option<Instant>,
    /// Whether its device went: the link is never given back.
    gone: bool,
}

impl Linked {
    /// A free link of `links`, by `deadline`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::TimedOut`] where none came free in time,
    /// [`ErrorKind::NotConnected`] where the device went.
    pub(crate) fn taken(links: &Arc<Links>, deadline: Instant) -> Result<Self, std::io::Error> {
        let link = links.take(Some(deadline))?;
        Ok(Self {
            links: Arc::clone(links),
            link: Some(link),
            deadline: Some(deadline),
            gone: false,
        })
    }

    /// Each send and receive from now on ending by `deadline`.
    pub(crate) fn until(&mut self, deadline: Instant) {
        self.deadline = Some(deadline);
    }

    /// Its link, or the error that said its device went.
    fn link(&mut self) -> Result<&mut Box<dyn Link>, std::io::Error> {
        self.link.as_mut().ok_or_else(gone)
    }

    /// `error`, noted where it says the device went.
    fn noted(&mut self, error: std::io::Error) -> std::io::Error {
        self.gone |= error.kind() == ErrorKind::NotConnected;
        error
    }

    /// `bytes` sent.
    pub(crate) fn send(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        let deadline = self.deadline;
        let sent = self.link()?.send(bytes, deadline);
        sent.map_err(|error| self.noted(error))
    }

    /// At least one byte received into `buffer`.
    pub(crate) fn receive(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        let deadline = self.deadline;
        let received = self.link()?.receive(buffer, deadline);
        received.map_err(|error| self.noted(error))
    }

    /// Its link given back, standing where `left` says -- dropped where its
    /// device went, whatever `left` says.
    pub(crate) fn release(mut self, left: Option<Left>) {
        self.give_back(left);
    }

    /// Its link given back once, as [`Linked::release`] says: nothing where
    /// it was given back already.
    fn give_back(&mut self, left: Option<Left>) {
        if let Some(link) = self.link.take() {
            let left = if self.gone { None } else { left };
            self.links.given_back(link, left);
        }
    }
}

impl Drop for Linked {
    /// A link its exchange gave back no other way failed in it: reset
    /// before it carries another.
    fn drop(&mut self) {
        self.give_back(Some(Left::Failed));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::ErrorKind;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use atomos_http::client::{Downloaded, Downloading, Heard, Idle, Sent};
    use atomos_http::{Framing, Request, RequestLine};

    use super::{
        DRAINED_WITHIN, Left, Link, Linked, Links, MADE_READY_WITHIN, RECEIVED, drained, rewritten,
        wanted,
    };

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

    /// The machine reading the answer whose head is `head`, abandoned
    /// before its body was read.
    fn abandoned(head: &[u8]) -> Box<Downloading> {
        let line = RequestLine::new("GET", "/").expect("a line");
        let request = Request::new(line)
            .with("Host", "localhost")
            .expect("a host");
        #[expect(
            clippy::disallowed_methods,
            reason = "the one client's machine, as the driver makes it: decision 0405"
        )]
        let requesting = Idle::new(crate::agent::LIMITS)
            .request(request, Framing::Empty)
            .expect("a request");
        let Sent::Receiving(receiving) = requesting.send(&mut Vec::new()) else {
            unreachable!("a request without a body is answered next")
        };
        match receiving.read(head) {
            Ok(Heard::Final {
                next: Downloaded::Content(downloading),
                ..
            }) => Box::new(downloading),
            other => unreachable!("{other:?}"),
        }
    }

    // Requirement: what an abandoned response leaves on a link is read and
    // thrown away, or the link reset where it does not end -- bytes that
    // frame no response, or a time run out -- and a device gone is said as
    // gone, never reset (SC-7, SC-8). Technique: partition of what the
    // device does after a response was abandoned. Oracle: specification,
    // the resets made and the error said.
    #[test]
    fn an_abandoned_response_is_drained_reset_or_said_gone_as_its_device_does() {
        let in_chunks = || *abandoned(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        let until = || Instant::now() + MADE_READY_WITHIN;
        let (mut ended, asked) = scripted(vec![Ok(b"3\r\nabc\r\n0\r\n\r\n".to_vec())]);
        assert!(drained(&mut ended, in_chunks(), Vec::new(), until()).is_ok());
        assert_eq!(asked.lock().expect("asked").resets, 0);
        let (mut unframed, asked) = scripted(vec![Ok(b"zz\r\n".to_vec())]);
        assert!(drained(&mut unframed, in_chunks(), Vec::new(), until()).is_ok());
        assert_eq!(asked.lock().expect("asked").resets, 1);
        // Silent: read for the drain's own bound, then reset by the one
        // deadline the drain and the reset share (SC-8).
        let (mut silent, asked) = scripted(Vec::new());
        let began = Instant::now();
        let deadline = began + MADE_READY_WITHIN;
        assert!(drained(&mut silent, in_chunks(), Vec::new(), deadline).is_ok());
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
            drained(&mut gone, in_chunks(), Vec::new(), until()).map_err(|error| error.kind()),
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
        let nine = || abandoned(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n");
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
            links.given_back(link, Some(Left::Abandoned(nine(), Vec::new())));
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
        let nine = abandoned(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n");
        links.given_back(taken, Some(Left::Abandoned(nine, Vec::new())));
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

    // Requirement: what came of an abandoned answer with its head is read
    // first, and the link is asked for no more than is certain to come of
    // the answer -- never a byte of the next one (SC-8). Technique:
    // boundary values of what is held and certain. Oracle: the sizes each
    // receive was asked for, and the resets made.
    #[test]
    fn a_drain_reads_what_it_holds_first_and_asks_no_more_than_is_certain() {
        let chunked = || *abandoned(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        // All of it held: the link is asked nothing.
        let (mut quiet, asked) = scripted(Vec::new());
        let held = b"3\r\nabc\r\n0\r\n\r\n".to_vec();
        let until = Instant::now() + MADE_READY_WITHIN;
        assert!(drained(&mut quiet, chunked(), held, until).is_ok());
        let asked = asked.lock().expect("asked");
        assert!(
            asked.received_by.is_empty() && asked.resets == 0,
            "{asked:?}"
        );
        drop(asked);
        assert_eq!(wanted(0), 1);
        assert_eq!(wanted(7), 7);
        assert_eq!(wanted(u64::MAX), RECEIVED);
    }

    // Requirement: a request's `Connection` field over a link is the
    // device's -- the caller's taken out, the links' own written before
    // the head's end, or none. Technique: partition of the fields given.
    // Oracle: specification.
    #[test]
    fn a_request_over_a_link_carries_the_links_own_connection_field() {
        let head =
            b"POST /eSCL/ScanJobs HTTP/1.1\r\nconnection: keep-alive\r\nHost: localhost\r\n\r\n";
        assert_eq!(
            rewritten(head, Some("close")),
            b"POST /eSCL/ScanJobs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            rewritten(head, None),
            b"POST /eSCL/ScanJobs HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
    }

    // Requirement: a link taken for an exchange goes back as the exchange
    // leaves it: ready, reset before its next exchange where it was given
    // back no other way, dropped where its device went. Technique: state
    // transition of a taken link. Oracle: the resets made and the links
    // left free.
    #[test]
    fn a_taken_link_goes_back_ready_reset_or_not_at_all_as_its_exchange_left_it() {
        let (link, asked) = scripted(vec![Ok(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec())]);
        let links = Links::new(vec![Box::new(link)], Some("close"));
        assert_eq!(
            format!("{links:?}"),
            "Links { free: 1, out: 0, connection: Some(\"close\"), .. }"
        );
        let soon = || Instant::now() + MADE_READY_WITHIN;
        let mut linked = Linked::taken(&links, soon()).expect("a link");
        linked.send(b"GET / HTTP/1.1\r\n\r\n").expect("sent");
        let mut received = [0; 64];
        assert_eq!(linked.receive(&mut received).expect("an answer"), 27);
        linked.release(Some(Left::Ready));
        drop(Linked::taken(&links, soon()).expect("ready"));
        assert_eq!(asked.lock().expect("asked").resets, 0);
        // Dropped without a word: reset as it is taken again.
        drop(Linked::taken(&links, soon()).expect("reset"));
        assert_eq!(asked.lock().expect("asked").resets, 1);
        assert_eq!(asked.lock().expect("asked").sent, b"GET / HTTP/1.1\r\n\r\n");
        // Its device gone: never given back, the links empty.
        let (mut link, _) = scripted(Vec::new());
        link.sending = Some(ErrorKind::NotConnected);
        let links = Links::new(vec![Box::new(link)], None);
        let mut linked = Linked::taken(&links, soon()).expect("a link");
        let gone = linked
            .send(b"GET / HTTP/1.1\r\n\r\n")
            .map_err(|error| error.kind());
        assert_eq!(gone, Err(ErrorKind::NotConnected));
        linked.release(Some(Left::Ready));
        let none = Linked::taken(&links, soon())
            .map(drop)
            .map_err(|error| error.kind());
        assert_eq!(none, Err(ErrorKind::NotConnected));
        // A link is never kept as a connection is, to be asked over again:
        // each exchange takes one anew.
        let (link, _) = scripted(Vec::new());
        let links = Links::new(vec![Box::new(link)], None);
        let mut wire = crate::agent::Wire::Linked(Linked::taken(&links, soon()).expect("a link"));
        assert!(!wire.reusable());
    }

    // Requirement: an answer over a link whose end cannot be known is
    // refused at its head, never read until a close a link never makes
    // (RFC 9112 section 6.3, rule 8; the deleted framing test's
    // `Unbounded`, decision 0405) -- with the device's `Connection: close`
    // written too, which no client's close may hide -- its link reset; one
    // its length frames is read. Technique: breaker and its pair, each with
    // and without the links' own field. Oracle: the failure, the body, the
    // resets the link was asked for.
    #[test]
    fn an_answer_over_a_link_that_ends_with_the_close_alone_is_refused_at_its_head() {
        let unbounded = b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n\r\nxxxx".to_vec();
        let closing = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nxxxx".to_vec();
        for connection in [None, Some("close")] {
            for answer in [&unbounded, &closing] {
                let (link, asked) = scripted(vec![Ok(answer.clone())]);
                let links = Links::new(vec![Box::new(link)], connection);
                let failed = crate::Client::over(crate::policy::LINKED_SCANNER, Arc::clone(&links))
                    .get("http://localhost/eSCL/NextDocument")
                    .call(crate::tests::bound())
                    .expect_err("refused");
                assert!(
                    matches!(failed, crate::Failure::Unbounded),
                    "{connection:?}: {failed:?}"
                );
                // Taken again, it was reset first.
                let again = Linked::taken(&links, Instant::now() + MADE_READY_WITHIN)
                    .expect("the link again");
                assert_eq!(asked.lock().expect("asked").resets, 1, "{connection:?}");
                again.release(Some(Left::Ready));
            }
            let (link, _) = scripted(vec![Ok(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
            )]);
            let links = Links::new(vec![Box::new(link)], connection);
            let answer = crate::Client::over(crate::policy::LINKED_SCANNER, links)
                .get("http://localhost/eSCL/NextDocument")
                .call(crate::tests::bound())
                .expect("answered");
            assert_eq!(answer.read().expect("its body"), b"ok");
        }
    }
}
