// SPDX-License-Identifier: Apache-2.0

//! What the service answers (decision 0224): the scanners found, what one
//! can do, a scan streamed page by page, and a key confirmed -- each call
//! of `de.ts13.atomos.Scanner` made into the eSCL a scanner speaks, and each
//! failure into the error the interface names for it.
//!
//! - **One owner** (SC-19): a scanner scans for one connection at a time.
//!   Another that asks while it does is told `Busy`, with the user whose
//!   app holds it; nothing is queued behind a scan whose end nobody knows.
//! - **Only over TLS, and only to a confirmed key** (SC-14, DQ-14): a
//!   scanner that speaks only plain eSCL is listed and refused
//!   (`Unencrypted`); one whose key nobody confirmed is not spoken to, and
//!   the fingerprint it showed is said (`KeyUnconfirmed`) for a person to
//!   compare with the scanner's own and confirm (`ConfirmKey`).
//! - **The device's state first**: a scan begins only after the scanner's
//!   status shows nothing that stops it -- a feeder empty, a jam, a cover
//!   open -- and that is said as the condition it is, for the app to say
//!   what to do (SC-21).
//! - **Each page a descriptor** (SC-5, SC-10): a pipe, made when the
//!   page's first byte comes, its reading end handed to the app beside a
//!   reply, its writing end fed 4,096 bytes (`PIPE_BUF`) at a time as the
//!   scanner sends; no page is held whole, and the app reads at its own
//!   pace.
//! - **A scanner on USB** speaks eSCL over IPP over USB ([`crate::usb`]):
//!   found as sysfs lists it, asked once a plug whether it scans -- a
//!   printer carries IPP over USB too -- and reached over its interfaces,
//!   claimed while calls use them and shared by the calls at once, a
//!   request a free interface. It shows no key and needs none: a cable
//!   to this machine has nobody on the way. Unplugged in the middle of a
//!   call, it is said as gone (`Disconnected`), at once and never as a
//!   time run out (SC-7).
//! - **Cancel is the app's going** (SC-8): a connection closed ends the
//!   scan at once, and the scanner is told to stop its job (`DELETE`); a
//!   page's descriptor closed ends it so when the scanner sends that page's
//!   next bytes; an app that stops reading for longer than the reader's
//!   patience ([`READER_PATIENCE`]) is ended so too. A job is stopped on a
//!   thread of its own, so that neither the app's answer nor the scan's
//!   end waits on a scanner that may not answer -- one whose network is
//!   gone, which the connection's probes notice within ten seconds (SC-7).
//!   The thread holds the scanner's claim until the scanner was told, so
//!   that another scan of it is `Busy` meanwhile. Such threads are
//!   counted, [`MOST_STOPPING`] at most -- a claim is a scanner's of a
//!   browse that may since have been replaced, so the scanners held do not
//!   bound them -- and a stop past them is made on the thread that asks
//!   for it, which then waits for the scanner: the service's threads stay
//!   within `serving::MOST_THREADS` however the browses change.
//! - **A scanner that moved is found again** (roadmap M22.96): one that
//!   cannot be reached where the last browse found it is looked for by a
//!   browse at once, and asked again where it was found at another
//!   address, before the call is refused (`Unreachable`) -- a scanner keeps
//!   its id, its device's UUID, wherever the network puts it.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
// The telling's atomic is loom's where its model runs (CONTRIBUTING §7a
// rule 13), the standard library's everywhere else.
#[cfg(not(all(test, loom)))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use atomos_cryptography::tls::{self, Fingerprint};
use atomos_error::said;
use atomos_escl::capabilities::{Capabilities, Input, Source};
use atomos_escl::choice::{self, Request as Chosen};
use atomos_escl::client::{self, Patience};
use atomos_http_agent::Unread;
use atomos_journal::Priority;
use atomos_json::{Map, Value, json};
use atomos_mdns::browse::Instance;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_varlink::message::Reply;
#[cfg(all(test, loom))]
use loom::sync::atomic::AtomicBool;

use crate::found::{self, Scanner};
use crate::interface::{self, Asked};
use crate::keys;
use crate::usb::{self, Attached, Attachment};
use crate::usb_scanners::{Journal, Probe, UsbScanners};

/// How long a page waits for the app to read on before the scan is ended.
pub const READER_PATIENCE: Duration = Duration::from_secs(60);

/// How much of a page goes into its pipe at once: what a pipe takes
/// whole whenever it says it takes anything (`PIPE_BUF`).
const PIECE: usize = 4096;

/// How many threads stop jobs at once at most: one for each scanner a
/// browse keeps ([`atomos_mdns::browse::INSTANCES_KEPT`]), as many as one
/// browse can have scanning.
pub const MOST_STOPPING: usize = atomos_mdns::browse::INSTANCES_KEPT;

/// How the service finds scanners: a DNS-SD browse of the local network on
/// a machine, the instances a test hands it in a test.
pub trait Discovery: Send + Sync {
    /// The instances of `_uscans._tcp` and `_uscan._tcp` that answer now.
    ///
    /// # Errors
    ///
    /// Why nothing could be asked.
    fn found(&self) -> Result<Vec<Instance>, atomos_mdns::browse::Unasked>;

    /// Whether a scanner at `address` is one to speak to: as
    /// `atomos-mdns` admits an address for every service that reaches what
    /// a browse found ([`atomos_mdns::admission::admits`], roadmap M12.75)
    /// -- the local network's, never this machine's own, which anybody
    /// answering a browse could name to reach its local services.
    fn admits(&self, address: IpAddr) -> bool {
        atomos_mdns::admission::admits(address)
    }
}

/// The local network, asked by DNS-SD over multicast DNS: one browse of
/// [`atomos_mdns::browse::WINDOW`], from a port of its own, with nothing
/// left listening after it (SC-2, SC-15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    destination: SocketAddr,
    window: Duration,
}

impl Network {
    /// The local network, asked at the multicast DNS group.
    #[must_use]
    pub const fn multicast() -> Self {
        Self {
            destination: atomos_mdns::browse::MULTICAST,
            window: atomos_mdns::browse::WINDOW,
        }
    }

    /// The network asked at `destination` instead, for `window` -- a
    /// responder of a test.
    #[must_use]
    pub const fn at(destination: SocketAddr, window: Duration) -> Self {
        Self {
            destination,
            window,
        }
    }
}

impl Discovery for Network {
    fn found(&self) -> Result<Vec<Instance>, atomos_mdns::browse::Unasked> {
        let services = [found::SECURE, found::PLAIN]
            .into_iter()
            .filter_map(|service| service.parse::<atomos_dns::name::Name>().ok())
            .collect();
        atomos_mdns::browse::Browse::new(services, self.window)
            .to(self.destination)
            .run()
            .map(|found| found.instances)
    }
}

/// A scanner found: on the network, or on USB.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Known {
    /// Found by a DNS-SD browse.
    Network(Scanner),
    /// Attached, and its make and model as its capabilities say it.
    Usb(Attached, String),
}

/// Which scanner scans for whom, shared with the threads that stop jobs:
/// a scanner whose job is being stopped is still held.
type Owners = Arc<Mutex<BTreeMap<String, u32>>>;

/// The threads that stop jobs, counted while each runs.
#[derive(Debug, Default)]
struct Stopping(Arc<AtomicUsize>);

/// A thread that stops a job, counted until it is dropped.
#[derive(Debug)]
struct Stopper(Arc<AtomicUsize>);

impl Drop for Stopper {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Stopping {
    /// One more thread that stops a job, counted -- none where
    /// [`MOST_STOPPING`] run already.
    fn admitted(&self) -> Option<Stopper> {
        self.0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |running| {
                (running < MOST_STOPPING).then_some(running + 1)
            })
            .ok()
            .map(|_| Stopper(Arc::clone(&self.0)))
    }

    /// `stop` made on a thread of its own, counted while it runs -- or, where
    /// [`MOST_STOPPING`] run already, on the calling thread, which waits for
    /// it: no more threads stop jobs than that, whatever asks.
    fn run(&self, stop: impl FnOnce() + Send + 'static) {
        match self.admitted() {
            // A thread the machine cannot make is a panic, and the
            // service's end, as a connection's is (`serving`).
            Some(stopper) => {
                std::thread::spawn(move || {
                    let _stopper = stopper;
                    stop();
                });
            }
            None => stop(),
        }
    }
}

/// The service: how it finds scanners on the network, what it knows of
/// those on USB, where it keeps their keys, the scanners found last, which
/// scanners scan for whom, and its journal.
pub struct Service<D> {
    discovery: D,
    usb: Arc<UsbScanners>,
    keys: keys::Store,
    patience: Duration,
    scanners: Mutex<BTreeMap<String, Known>>,
    owners: Owners,
    stopping: Stopping,
    journal: Journal,
}

impl<D> std::fmt::Debug for Service<D> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Service")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// A lock taken, whatever a thread that panicked holding it left.
pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why a call failed, as the interface names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `NoSuchScanner`.
    NoSuchScanner(String),
    /// `Busy`: the scanner, and the user whose app holds it.
    Busy(String, u32),
    /// `KeyUnconfirmed`: the scanner, and the key it showed.
    KeyUnconfirmed(String, Shown),
    /// `KeyChanged`: the scanner, the key it showed, and the fingerprint
    /// of the one confirmed.
    KeyChanged(String, Shown, String),
    /// `Unencrypted`.
    Unencrypted(String),
    /// `Unreachable`.
    Unreachable(String),
    /// `DeviceFailed`.
    DeviceFailed(String),
    /// `Disconnected`: a scanner on USB unplugged.
    Disconnected(String),
    /// `Unsupported`: the setting.
    Unsupported(&'static str),
    /// `Condition`: the scanner, and the condition's word.
    Condition(String, &'static str),
    /// `Cancelled`.
    Cancelled,
    /// `ReaderStalled`.
    ReaderStalled,
    /// `KeysUnavailable`: the keys confirmed could not be read or written.
    KeysUnavailable(String),
}

/// The key a scanner showed, in each form a person meets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// Its fingerprint as the service writes it, which `ConfirmKey` takes.
    pub fingerprint: String,
    /// Its SHA-256 in colon-separated hex: a certificate's public key, as
    /// Chrome shows it.
    pub key: String,
    /// The whole certificate's SHA-256 in colon-separated hex, as Firefox
    /// and the scanner's own web page show it.
    pub certificate: String,
}

impl Shown {
    /// What a scanner `presented`, written in each form.
    fn of(presented: &tls::Presented) -> Self {
        Self {
            fingerprint: presented.key.to_string(),
            key: presented.key.hex(),
            certificate: presented.certificate_hex(),
        }
    }

    /// The fields of the interface's errors that name it.
    fn fields(&self) -> [(&'static str, &str); 3] {
        [
            ("fingerprint", &self.fingerprint),
            ("keySha256", &self.key),
            ("certificateSha256", &self.certificate),
        ]
    }
}

impl Refusal {
    /// The refusal as the interface's error reply.
    #[must_use]
    pub fn reply(&self) -> Reply {
        let (name, parameters) = match self {
            Self::NoSuchScanner(scanner) => ("NoSuchScanner", json!({ "scanner": scanner })),
            Self::Busy(scanner, user) => ("Busy", json!({ "scanner": scanner, "user": user })),
            Self::KeyUnconfirmed(scanner, shown) => {
                let mut fields = json!({ "scanner": scanner });
                for (name, value) in shown.fields() {
                    fields[name] = json!(value);
                }
                ("KeyUnconfirmed", fields)
            }
            Self::KeyChanged(scanner, shown, confirmed) => {
                let mut fields = json!({ "scanner": scanner, "confirmed": confirmed });
                for (name, value) in shown.fields() {
                    fields[name] = json!(value);
                }
                ("KeyChanged", fields)
            }
            Self::Unencrypted(scanner) => ("Unencrypted", json!({ "scanner": scanner })),
            Self::Unreachable(scanner) => ("Unreachable", json!({ "scanner": scanner })),
            Self::DeviceFailed(scanner) => ("DeviceFailed", json!({ "scanner": scanner })),
            Self::Disconnected(scanner) => ("Disconnected", json!({ "scanner": scanner })),
            Self::Unsupported(setting) => ("Unsupported", json!({ "setting": setting })),
            Self::Condition(scanner, condition) => (
                "Condition",
                json!({ "scanner": scanner, "condition": condition }),
            ),
            Self::Cancelled => ("Cancelled", json!({})),
            Self::ReaderStalled => ("ReaderStalled", json!({})),
            Self::KeysUnavailable(scanner) => ("KeysUnavailable", json!({ "scanner": scanner })),
        };
        Reply::failed(
            &format!("{}.{name}", interface::INTERFACE),
            object(parameters),
        )
    }
}

/// `value`'s fields, where it is an object.
fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(object) => object,
        _ => Map::new(),
    }
}

/// `reply`, with another to follow it.
fn continuing(mut reply: Reply) -> Reply {
    reply.continues = true;
    reply
}

/// Where a scan is answered: the replies it sends, each with its
/// descriptors, as far as the app takes them; and whether the app is still
/// there.
pub trait Answering {
    /// Sends `reply` with `descriptors`, waiting as long as the app takes.
    ///
    /// # Errors
    ///
    /// Where the app is gone, or took nothing for too long.
    fn send(&mut self, reply: &Reply, descriptors: Vec<OwnedFd>) -> Result<(), std::io::Error>;

    /// The connection, to wait on for the app's going.
    fn watched(&self) -> BorrowedFd<'_>;
}

/// `waited` polled for `within` at most: how many are ready.
fn polled(waited: &mut [PollFd<'_>], within: Duration) -> Result<usize, std::io::Error> {
    crate::serving::polled(waited, within).map_err(std::io::Error::from)
}

/// Whether the app at `connection` hung up: waits `within` for it at most.
fn hung_up(connection: BorrowedFd<'_>, within: Duration) -> bool {
    // No event is asked for: a hang-up is said unasked, and what the app
    // sends meanwhile -- read once the scan ends -- wakes nothing.
    let mut waited = [PollFd::new(&connection, PollFlags::empty())];
    polled(&mut waited, within).is_ok_and(|ready| ready > 0)
        && waited[0]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERROR)
}

/// A scan's patience: each pause the eSCL retries need, ended at once when
/// the app goes.
struct Watching<'a> {
    connection: BorrowedFd<'a>,
}

impl Patience for Watching<'_> {
    fn wait(&self, pause: Duration) -> bool {
        !hung_up(self.connection, pause)
    }
}

/// A scan's pages as the scanner sends them: each into a pipe of its own,
/// its reading end handed to the app with the page's first byte.
///
/// A page the app closed and a write that failed reach the eSCL client as
/// [`client::Error::Sink`], which ends the scan as `Cancelled`
/// ([`Service::refusal`]) -- one way, whichever of the poll and the write
/// saw it first. An app gone is seen by the watch on its connection as
/// well, which most often stops the job first (`job.stopped` in
/// `streamed`): `Cancelled` too. Only a reader that took nothing for the
/// service's patience is told apart (`stalled`): `ReaderStalled`.
struct Pages<'a, A: Answering> {
    answering: &'a mut A,
    page: u64,
    open: Option<std::io::PipeWriter>,
    stalled: bool,
    patience: Duration,
}

impl<A: Answering> Pages<'_, A> {
    /// The page begun: its pipe made and its reading end handed over. The
    /// writing end never waits: the app holds the pipe, and can shrink it
    /// (`F_SETPIPE_SZ`) between the wait and the write, which then fails
    /// rather than hold the scan.
    fn begun(&mut self) -> Result<(), std::io::Error> {
        let (reader, writer) = std::io::pipe()?;
        atomos_syscall::fs::fcntl_setfl(&writer, atomos_syscall::fs::OFlags::NONBLOCK)?;
        let reply = continuing(Reply::new(object(
            json!({ "page": self.page, "descriptor": 0 }),
        )));
        self.answering.send(&reply, vec![OwnedFd::from(reader)])?;
        self.open = Some(writer);
        Ok(())
    }

    /// `piece` into the page's pipe, once the app takes it.
    fn put(&mut self, piece: &[u8]) -> Result<(), std::io::Error> {
        let Some(writer) = self.open.as_mut() else {
            return Err(std::io::Error::other("no page is open"));
        };
        let connection = self.answering.watched();
        let mut waited = [
            PollFd::new(&*writer, PollFlags::OUT),
            PollFd::new(&connection, PollFlags::empty()),
        ];
        let ready = polled(&mut waited, self.patience)?;
        let gone = PollFlags::HUP | PollFlags::ERROR;
        if waited[1].revents().intersects(gone) || waited[0].revents().intersects(gone) {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        if ready == 0 {
            self.stalled = true;
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        // A write that fails here -- the page closed after the poll (EPIPE),
        // or shrunk (EAGAIN) -- is the same end.
        writer.write_all(piece)
    }
}

impl<A: Answering> Write for Pages<'_, A> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.open.is_none() {
            self.begun()?;
        }
        let piece = &bytes[..bytes.len().min(PIECE)];
        self.put(piece)?;
        Ok(piece.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A job on a scanner, whether it was told to stop, and the claim on the
/// scanner -- which the thread that stops it takes along.
struct Job<'a> {
    device: &'a client::Scanner,
    posted: &'a client::Job,
    scanner: &'a str,
    stopped: Told,
    claim: Mutex<Option<Claim>>,
}

/// Whether a job was told to stop: told by the first of those that tell
/// it, and stopped by that one alone, however many tell it at once.
///
/// The swap alone makes one telling the first. The flag publishes nothing
/// but itself: the reader of pages learns of a stop through the scanner,
/// whose connection the stop ends, and its model passes with both of the
/// flag's orderings made `Relaxed` (decision 0435).
#[derive(Debug)]
struct Told(AtomicBool);

impl Told {
    /// A job not told yet.
    fn not_yet() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Tells the job to stop: whether this is the first telling.
    fn first(&self) -> bool {
        // Ordering: AcqRel -- the swap is atomic, so the scanner is told once; it pairs
        // with the Acquire load in `is`, and the flag publishes no other data.
        !self.0.swap(true, Ordering::AcqRel)
    }

    /// Whether the job was told to stop.
    fn is(&self) -> bool {
        // Ordering: Acquire -- pairs with the AcqRel swap in `first`; only the flag's own
        // value is read, it publishes no other data.
        self.0.load(Ordering::Acquire)
    }
}

/// A claim on a scanner, let go when it is dropped: by the scan, or by the
/// thread that stops its job, once the scanner was told.
struct Claim {
    owners: Owners,
    scanner: String,
}

impl Drop for Claim {
    fn drop(&mut self) {
        locked(&self.owners).remove(&self.scanner);
    }
}

impl<D: Discovery> Service<D> {
    /// The service, finding scanners by `discovery`, keeping their keys in
    /// `keys`, saying what it must on `journal`.
    pub fn new(
        discovery: D,
        keys: keys::Store,
        journal: Box<dyn atomos_journal::Journal + Send>,
    ) -> Self {
        let journal: Journal = Arc::new(Mutex::new(journal));
        Self {
            discovery,
            usb: UsbScanners::new(Box::new(usb::Nothing), Arc::clone(&journal)),
            keys,
            patience: READER_PATIENCE,
            scanners: Mutex::default(),
            owners: Arc::default(),
            stopping: Stopping::default(),
            journal,
        }
    }

    /// The service, finding scanners on USB by `usb` too.
    #[must_use]
    pub fn with_usb(mut self, usb: impl Attachment + 'static) -> Self {
        self.usb = UsbScanners::new(Box::new(usb), Arc::clone(&self.journal));
        self
    }

    /// The machine's USB announced a change: each device plugged that was
    /// not asked yet whether it scans asked at once, on a thread of its
    /// own (SC-1), so that the next list knows it.
    pub fn usb_changed(&self) {
        drop(self.usb.heard());
    }

    /// The service, waiting `patience` for an app to read a page rather
    /// than [`READER_PATIENCE`].
    #[must_use]
    pub fn with_patience(mut self, patience: Duration) -> Self {
        self.patience = patience;
        self
    }

    /// How long the service waits for an app to take what it sends: a
    /// page's bytes, or a reply.
    #[must_use]
    pub fn patience(&self) -> Duration {
        self.patience
    }

    /// `text` said on the journal at `priority`, from the line that calls it.
    #[track_caller]
    pub fn say(&self, priority: Priority, text: impl std::fmt::Display) {
        crate::serving::say(&mut **locked(&self.journal), priority, text);
    }

    /// The keys of the scanner `id` that cannot be read or written: said,
    /// and refused.
    fn unkept(&self, id: &str, error: &keys::Error) -> Refusal {
        self.say(
            Priority::Error,
            format_args!(
                "the keys could not be read or kept for the scanner {id}: {}",
                said(error)
            ),
        );
        Refusal::KeysUnavailable(id.to_owned())
    }

    /// The network's scanners found now.
    fn browse_network(&self) -> BTreeMap<String, Scanner> {
        let instances = self.discovery.found().unwrap_or_else(|error| {
            self.say(
                Priority::Warning,
                format_args!(
                    "the local network could not be asked for scanners: {}",
                    said(&error)
                ),
            );
            Vec::new()
        });
        found::scanners(&instances, &|address| self.discovery.admits(address))
    }

    /// The network browsed now: its scanners, kept as the scanners found
    /// last on the network -- those on USB kept as they were.
    fn browse(&self) -> BTreeMap<String, Scanner> {
        let network = self.browse_network();
        let mut kept = locked(&self.scanners);
        kept.retain(|_, known| matches!(known, Known::Usb(..)));
        kept.extend(
            network
                .iter()
                .map(|(id, scanner)| (id.clone(), Known::Network(scanner.clone()))),
        );
        network
    }

    /// The scanner on USB `id` as it is plugged now, kept for the calls
    /// that name it.
    fn plugged(&self, id: &str) -> Result<Known, Refusal> {
        let (attached, model) = self.usb.plugged(id)?;
        let known = Known::Usb(attached, model);
        locked(&self.scanners).insert(id.to_owned(), known.clone());
        Ok(known)
    }

    /// The scanner `id`: on the network as found last, on USB as plugged
    /// now, or found anew where it was not found before -- on the network,
    /// else on USB -- and whether the network was browsed for it just now.
    fn scanner(&self, id: &str) -> Result<(Known, bool), Refusal> {
        let found = locked(&self.scanners).get(id).cloned();
        match found {
            Some(Known::Network(scanner)) => Ok((Known::Network(scanner), false)),
            Some(Known::Usb(..)) => self.plugged(id).map(|known| (known, false)),
            None => {
                if let Some(scanner) = self.browse().remove(id) {
                    return Ok((Known::Network(scanner), true));
                }
                // Not attached either: a scanner nobody found.
                self.plugged(id)
                    .map(|known| (known, true))
                    .map_err(|refusal| match refusal {
                        Refusal::Disconnected(id) => Refusal::NoSuchScanner(id),
                        other => other,
                    })
            }
        }
    }

    /// What `ask` makes of the scanner `id`, found where the last browse
    /// found it or plugged as it is now; where a scanner of the network
    /// cannot be reached there, the network is browsed again, and a scanner
    /// of that id found at another address -- or under the other service --
    /// is asked there before the call is refused. A scanner a browse just
    /// found is not browsed for again: where it was found is where the
    /// network says it is. A scanner on USB is where its cable is, and is
    /// never browsed for.
    fn reached<T>(
        &self,
        id: &str,
        ask: impl Fn(&Known) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let (known, browsed) = self.scanner(id)?;
        let answered = ask(&known);
        let Known::Network(last) = &known else {
            return answered;
        };
        let unreached = match answered {
            Err(Refusal::Unreachable(unreached)) if !browsed => unreached,
            answered => return answered,
        };
        match self.browse().remove(id) {
            Some(moved) if moved.base() != last.base() => {
                self.say(
                    Priority::Info,
                    format_args!(
                        "the scanner {id} could not be reached at {}, and was found again at {}",
                        last.address, moved.address
                    ),
                );
                ask(&Known::Network(moved))
            }
            _ => Err(Refusal::Unreachable(unreached)),
        }
    }

    /// `ListScanners`: the network's scanners found now, the machine's USB
    /// as known now -- its devices still being asked named as such, never
    /// waited for (SC-1).
    #[must_use]
    pub fn list(&self) -> Reply {
        // A list is shown whatever the keys: where they cannot be read, none
        // is shown confirmed, and a call on a scanner says why.
        let keys = self.keys.keys().unwrap_or_else(|error| {
            self.say(
                Priority::Error,
                format_args!("the keys confirmed could not be read: {}", said(&error)),
            );
            keys::Keys::default()
        });
        let mut found: BTreeMap<String, Known> = self
            .browse_network()
            .into_iter()
            .map(|(id, scanner)| (id, Known::Network(scanner)))
            .collect();
        let mut pending = Vec::new();
        for (attached, probe) in self.usb.heard() {
            match probe {
                Probe::Scans(model) => {
                    found.insert(attached.id.clone(), Known::Usb(attached, model));
                }
                Probe::Asking => pending.push(json!({
                    "name": attached.name,
                    "address": format!("usb:{}", attached.port),
                })),
                Probe::Not => {}
            }
        }
        locked(&self.scanners).clone_from(&found);
        let scanners: Vec<Value> = found
            .values()
            .map(|known| match known {
                Known::Network(scanner) => json!({
                    "id": scanner.id,
                    "name": scanner.name,
                    "address": scanner.address.ip().to_string(),
                    "secure": scanner.secure,
                    "keyConfirmed": keys.of(&scanner.id).is_some(),
                }),
                // Over a cable to this machine, nobody on the way: as
                // secure as a key confirmed, and no key to confirm.
                Known::Usb(attached, model) => json!({
                    "id": attached.id,
                    "name": found::printable(model),
                    "address": format!("usb:{}", attached.port),
                    "secure": true,
                    "keyConfirmed": true,
                }),
            })
            .collect();
        Reply::new(object(json!({ "scanners": scanners, "pending": pending })))
    }

    /// The eSCL client of `known`: a network scanner's taking it by the
    /// key confirmed for it, a USB scanner's over its interfaces, claimed
    /// while the client lives -- its quirks, eSCL's, those of `model`.
    fn device(&self, known: &Known) -> Result<client::Scanner, Refusal> {
        let scanner = match known {
            Known::Network(scanner) => scanner,
            Known::Usb(attached, model) => {
                return self.usb.device(attached, Some(model), false);
            }
        };
        if !scanner.secure {
            return Err(Refusal::Unencrypted(scanner.id.clone()));
        }
        let keys = self.keys.keys();
        let keys = keys.map_err(|error| self.unkept(&scanner.id, &error))?;
        Ok(by_key(scanner, keys.of(&scanner.id)))
    }

    /// `error` of the scanner `id`, as the interface names it -- and said
    /// on the journal where it is the device's failure.
    fn refusal(&self, id: &str, error: &client::Error) -> Refusal {
        match error {
            client::Error::Unreachable(source) | client::Error::Unread(Unread::Broken(source))
                if source.device_gone() =>
            {
                Refusal::Disconnected(id.to_owned())
            }
            client::Error::Unreachable(source) => match atomos_https::device_refusal(source) {
                Some(tls::Error::Unconfirmed { presented, .. }) => {
                    Refusal::KeyUnconfirmed(id.to_owned(), Shown::of(presented))
                }
                Some(tls::Error::Changed {
                    presented,
                    confirmed,
                    ..
                }) => Refusal::KeyChanged(id.to_owned(), Shown::of(presented), confirmed.clone()),
                _ => self.unreached(id, error),
            },
            client::Error::Condition(condition) => {
                Refusal::Condition(id.to_owned(), condition.word())
            }
            client::Error::Cancelled | client::Error::Sink(_) => Refusal::Cancelled,
            client::Error::Answered { .. }
            | client::Error::Malformed(_)
            | client::Error::Unread(Unread::Oversized { .. }) => {
                self.say(
                    Priority::Warning,
                    format_args!(
                        "the scanner {id} answered as no eSCL scanner does: {}",
                        said(error)
                    ),
                );
                Refusal::DeviceFailed(id.to_owned())
            }
            client::Error::Unread(_) => self.unreached(id, error),
        }
    }

    /// The scanner `id` not reached, for `error`: said on the journal with
    /// its cause -- a connection refused, one that died with its network
    /// (`Connection timed out`), a page cut off -- and refused.
    fn unreached(&self, id: &str, error: &client::Error) -> Refusal {
        self.say(
            Priority::Info,
            format_args!("scanner {id}: {}", said(error)),
        );
        Refusal::Unreachable(id.to_owned())
    }

    /// The capabilities of the scanner `id`, and its client: its retries'
    /// pauses waited with `patience`.
    fn capabilities(
        &self,
        id: &str,
        patience: &dyn Patience,
    ) -> Result<(client::Scanner, Capabilities), Refusal> {
        self.reached(id, |known| {
            let device = self.device(known)?;
            let capabilities = device
                .capabilities(patience)
                .map_err(|error| self.refusal(id, &error))?;
            let quirks = atomos_escl::quirks::of(&capabilities.make_and_model);
            Ok((device.with_quirks(quirks), capabilities))
        })
    }

    /// `GetCapabilities`.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] the interface names.
    pub fn described(&self, id: &str, answering: &impl Answering) -> Result<Reply, Refusal> {
        let watching = Watching {
            connection: answering.watched(),
        };
        let (_, capabilities) = self.capabilities(id, &watching)?;
        let sources: Vec<Value> = capabilities.sources.iter().map(source).collect();
        Ok(Reply::new(object(json!({
            "makeAndModel": capabilities.make_and_model,
            "sources": sources,
        }))))
    }

    /// `ConfirmKey`, of `user`: kept only where the scanner shows that key
    /// now -- asked for its capabilities by it -- so that no call pins a
    /// key no device at the scanner's address holds.
    ///
    /// # Errors
    ///
    /// [`Refusal::NoSuchScanner`] for a scanner not found,
    /// [`Refusal::Unencrypted`] for one without TLS, the refusal of a
    /// scanner that shows another key or cannot be asked, and
    /// [`Refusal::KeysUnavailable`] where the key cannot be written down.
    pub fn confirm(
        &self,
        id: &str,
        fingerprint: Fingerprint,
        user: u32,
        answering: &impl Answering,
    ) -> Result<Reply, Refusal> {
        let watching = Watching {
            connection: answering.watched(),
        };
        self.reached(id, |known| {
            let scanner = match known {
                Known::Network(scanner) => scanner,
                // A scanner on USB shows no key.
                Known::Usb(..) => return Err(Refusal::Unsupported("key")),
            };
            if !scanner.secure {
                return Err(Refusal::Unencrypted(scanner.id.clone()));
            }
            by_key(scanner, Some(fingerprint))
                .capabilities(&watching)
                .map_err(|error| self.refusal(id, &error))
        })?;
        self.keys
            .confirm(id, fingerprint)
            .map_err(|error| self.unkept(id, &error))?;
        self.say(
            Priority::Notice,
            format_args!(
                "the key {fingerprint} is confirmed for the scanner {id} by the user {user}"
            ),
        );
        Ok(Reply::new(Map::new()))
    }

    /// The scanner `id` claimed for `user`.
    fn claimed(&self, id: &str, user: u32) -> Result<Claim, Refusal> {
        let mut owners = locked(&self.owners);
        if let Some(holder) = owners.get(id) {
            return Err(Refusal::Busy(id.to_owned(), *holder));
        }
        owners.insert(id.to_owned(), user);
        Ok(Claim {
            owners: Arc::clone(&self.owners),
            scanner: id.to_owned(),
        })
    }

    /// `Scan`, for `user`, its replies sent through `answering`: every page
    /// as it comes, then the last reply -- or the refusal, where one ends
    /// it, which the caller sends. A scan the scanner was claimed for says
    /// its end on the journal, with how it ended, once the scanner is free
    /// again: whoever learns of the end there finds the scanner free.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] the interface names.
    pub fn scan(
        &self,
        asked: &Asked,
        user: u32,
        answering: &mut impl Answering,
    ) -> Result<Reply, Refusal> {
        let claim = self.claimed(&asked.scanner, user)?;
        // The claim goes with the scan's job, and is let go by the time the
        // scan returns.
        let scanned = self.scanned(asked, answering, claim);
        let how = match &scanned {
            Ok(_) => "every page sent".to_owned(),
            Err(refusal) => refusal.reply().error.unwrap_or_default(),
        };
        self.say(
            Priority::Info,
            format_args!(
                "the scan of the user {user} on the scanner {} ended: {how}",
                asked.scanner
            ),
        );
        scanned
    }

    /// The scan `asked` of a scanner `claim`ed for it, its replies sent
    /// through `answering`, as [`Service::scan`] says.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn scanned(
        &self,
        asked: &Asked,
        answering: &mut impl Answering,
        claim: Claim,
    ) -> Result<Reply, Refusal> {
        let connection = answering.watched().try_clone_to_owned();
        let connection = connection.map_err(|error| self.unwatched(&error))?;
        let watching = Watching {
            connection: connection.as_fd(),
        };
        let (device, capabilities) = self.capabilities(&asked.scanner, &watching)?;
        let input = match (asked.input, asked.duplex) {
            (Input::Platen, true) => return Err(Refusal::Unsupported("duplex")),
            (_, true) => Input::FeederDuplex,
            (input, false) => input,
        };
        // A feeder without the duplex source asked for lacks duplex.
        let named = |unsupported| match (unsupported, asked.duplex) {
            (choice::Unsupported::Input, true) => "duplex",
            (unsupported, _) => setting(unsupported),
        };
        let chosen = choice::chosen(
            &capabilities,
            &Chosen {
                input,
                mode: asked.mode,
                resolution: asked.resolution,
                region: asked.region,
            },
        )
        .map_err(|unsupported| Refusal::Unsupported(named(unsupported)))?;
        let status = device
            .status(&watching)
            .map_err(|error| self.refusal(&asked.scanner, &error))?;
        if let Some(condition) = atomos_escl::condition::of(&status, input) {
            return Err(Refusal::Condition(asked.scanner.clone(), condition.word()));
        }
        // Made before the job, so that nothing fails between the job's
        // start and the watch that stops it.
        let (ended, ending) = std::io::pipe().map_err(|error| self.unwatched(&error))?;
        let job = device
            .start(&chosen.settings, &watching)
            .map_err(|error| self.refusal(&asked.scanner, &error))?;
        let job = Job {
            device: &device,
            posted: &job,
            scanner: &asked.scanner,
            stopped: Told::not_yet(),
            claim: Mutex::new(Some(claim)),
        };
        // The app's going is watched beside the pages: a scanner that holds
        // a page back is told to stop at once, which ends the page it
        // holds, rather than when it sends again.
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut waited = [
                    PollFd::new(&connection, PollFlags::empty()),
                    PollFd::new(&ended, PollFlags::IN),
                ];
                let gone = atomos_syscall::event::poll(&mut waited, None).is_ok()
                    && waited[0]
                        .revents()
                        .intersects(PollFlags::HUP | PollFlags::ERROR);
                if gone {
                    self.stop(&job);
                }
            });
            let streamed = self.streamed(&job, &watching, answering, chosen.lossy);
            drop(ending);
            streamed
        })
    }

    /// The pages of `job`, each handed over as it comes, and the last
    /// reply -- or the refusal that ended them, the job stopped.
    fn streamed(
        &self,
        job: &Job<'_>,
        watching: &Watching<'_>,
        answering: &mut impl Answering,
        lossy: bool,
    ) -> Result<Reply, Refusal> {
        let mut page = 0_u64;
        loop {
            page += 1;
            let mut pages = Pages {
                answering: &mut *answering,
                page,
                open: None,
                stalled: false,
                patience: self.patience,
            };
            let next = job.device.next(job.posted, &mut pages, watching);
            let (stalled, open) = (pages.stalled, pages.open.is_some());
            let refusal = match next {
                Ok(Some(done)) => {
                    // A page of no bytes: its pipe, empty, all the same.
                    let begun = if open { Ok(()) } else { pages.begun() };
                    drop(pages.open.take());
                    let whole = continuing(Reply::new(object(json!({
                        "page": page,
                        "format": done.format,
                        "bytes": done.bytes,
                    }))));
                    match begun.and_then(|()| answering.send(&whole, Vec::new())) {
                        Ok(()) => continue,
                        Err(error) => self.sent(&error),
                    }
                }
                Ok(None) => {
                    return Ok(Reply::new(object(json!({
                        "pages": page - 1,
                        "lossy": lossy,
                    }))));
                }
                Err(_) if job.stopped.is() => Refusal::Cancelled,
                Err(_) if stalled => Refusal::ReaderStalled,
                Err(error) => self.refusal(job.scanner, &error),
            };
            self.stop(job);
            return Err(refusal);
        }
    }

    /// `job` stopped on the scanner, once, as far as it still answers:
    /// holding the scanner's claim until the scanner was told, so that
    /// another scan of it is `Busy` meanwhile, and saying so once the claim
    /// is let go -- told or not -- so that what reads the journal finds the
    /// scanner free; on a thread of its own,
    /// which the call that started the job does not wait for -- or, where
    /// [`MOST_STOPPING`] such threads run already, on the calling thread,
    /// which then waits, so that the service's threads stay within
    /// `serving::MOST_THREADS`.
    fn stop(&self, job: &Job<'_>) {
        if !job.stopped.first() {
            return;
        }
        let claim = locked(&job.claim).take();
        let (device, posted) = (job.device.clone(), job.posted.clone());
        let (scanner, journal) = (job.scanner.to_owned(), Arc::clone(&self.journal));
        self.stopping.run(move || {
            let stopped = device.cancel(&posted);
            drop(claim);
            let journal = &mut **locked(&journal);
            match stopped {
                Ok(()) => crate::serving::say(
                    journal,
                    Priority::Info,
                    format_args!("the scanner {scanner} was told to stop its job"),
                ),
                Err(error) => crate::serving::say(
                    journal,
                    Priority::Info,
                    format_args!(
                        "the scanner {scanner} could not be told to stop its job: {}",
                        said(&error)
                    ),
                ),
            }
        });
    }

    /// A scan whose app could not be watched, for want of a descriptor:
    /// ended as though the app went.
    fn unwatched(&self, error: &std::io::Error) -> Refusal {
        self.say(
            Priority::Error,
            format_args!("a scan's app could not be watched: {}", said(error)),
        );
        Refusal::Cancelled
    }

    /// A reply that could not be sent: the app is gone.
    fn sent(&self, error: &std::io::Error) -> Refusal {
        self.say(
            Priority::Info,
            format_args!("a scan's app went before its reply: {}", said(error)),
        );
        Refusal::Cancelled
    }
}

/// The eSCL client of `scanner`, taking it by `key`.
fn by_key(scanner: &Scanner, key: Option<Fingerprint>) -> client::Scanner {
    let client = atomos_https::Client::for_device(atomos_http_agent::policy::SCANNER, key);
    client::Scanner::new(client, &scanner.base())
}

/// The setting `unsupported` names, as the interface writes it.
fn setting(unsupported: choice::Unsupported) -> &'static str {
    match unsupported {
        choice::Unsupported::Input => "input",
        choice::Unsupported::Mode => "mode",
        choice::Unsupported::Resolution => "resolution",
        choice::Unsupported::Region => "region",
        choice::Unsupported::Format => "format",
    }
}

/// `source` as the interface writes it.
fn source(source: &Source) -> Value {
    let (input, duplex) = match source.input {
        Input::Platen => ("platen", false),
        Input::Feeder => ("feeder", false),
        Input::FeederDuplex => ("feeder", true),
    };
    let modes: Vec<&str> = source
        .modes
        .iter()
        .map(|mode| interface::mode_word(*mode))
        .collect();
    json!({
        "input": input,
        "duplex": duplex,
        "modes": modes,
        "resolutions": source.resolutions,
        "minWidth": source.min_width,
        "maxWidth": source.max_width,
        "minHeight": source.min_height,
        "maxHeight": source.max_height,
        "formats": source.formats,
        "lossless": choice::lossless(source),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use atomos_escl::client::Patience as _;
    use atomos_json::json;
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::message::Reply;

    use super::{Answering, MOST_STOPPING, Pages, Refusal, Stopper, Stopping, Watching, hung_up};

    /// An app's connection, its replies kept, and the app's end of it.
    struct Kept {
        ours: UnixStream,
        replies: Vec<(Reply, Vec<OwnedFd>)>,
        refuse: bool,
    }

    impl Answering for Kept {
        fn send(&mut self, reply: &Reply, descriptors: Vec<OwnedFd>) -> std::io::Result<()> {
            if self.refuse {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.replies.push((reply.clone(), descriptors));
            Ok(())
        }

        fn watched(&self) -> BorrowedFd<'_> {
            self.ours.as_fd()
        }
    }

    /// A connection kept, and the app's end of it.
    fn connected() -> (Kept, UnixStream) {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        (
            Kept {
                ours,
                replies: Vec::new(),
                refuse: false,
            },
            theirs,
        )
    }

    // The app's patience, made short: the test's subject is the wait's end.
    const SHORT: Duration = Duration::from_millis(200);

    #[test]
    fn a_page_is_handed_over_at_its_first_byte_and_streamed_in_pieces() {
        let (mut kept, _app) = connected();
        let mut pages = Pages {
            answering: &mut kept,
            page: 3,
            open: None,
            stalled: false,
            patience: SHORT,
        };
        assert_eq!(pages.write(&[]).expect("nothing"), 0);
        assert!(pages.open.is_none(), "no page before its first byte");
        let page = vec![7_u8; 10_000];
        assert_eq!(pages.write(&page[..1]).expect("the first byte"), 1);
        let writer = pages.open.as_ref().expect("a page begun");
        assert!(
            atomos_syscall::fs::fcntl_getfl(writer)
                .expect("its flags")
                .contains(atomos_syscall::fs::OFlags::NONBLOCK),
            "the writing end never waits"
        );
        let mut written = 1;
        while written < page.len() {
            let taken = pages.write(&page[written..]).expect("taken");
            assert!(taken <= super::PIECE, "{taken}");
            written += taken;
        }
        pages.flush().expect("flushed");
        drop(pages.open.take());
        let (reply, mut descriptors) = kept.replies.remove(0);
        assert!(reply.continues);
        assert_eq!(
            atomos_json::Value::Object(reply.parameters),
            json!({ "page": 3, "descriptor": 0 })
        );
        let mut read = Vec::new();
        std::fs::File::from(descriptors.remove(0))
            .read_to_end(&mut read)
            .expect("the page");
        assert_eq!(read, page);
    }

    #[test]
    fn a_page_the_app_closed_or_stopped_reading_ends_the_scan() {
        // Closed: its reading end dropped.
        let (mut kept, _app) = connected();
        let mut pages = Pages {
            answering: &mut kept,
            page: 1,
            open: None,
            stalled: false,
            patience: SHORT,
        };
        pages.write_all(b"first").expect("begun");
        drop(pages.answering.replies.remove(0));
        // The poll sees it (POLLERR), as the write would (EPIPE): the same
        // error, which the client hands on as the sink's -- `Cancelled`.
        assert_eq!(
            pages.write(b"more").expect_err("closed").kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert!(!pages.stalled);
        // Stalled: its reading end kept, nothing read.
        let (mut kept, _app) = connected();
        let mut pages = Pages {
            answering: &mut kept,
            page: 1,
            open: None,
            stalled: false,
            patience: SHORT,
        };
        let full = vec![0_u8; super::PIECE];
        let failed = loop {
            if let Err(error) = pages.write(&full) {
                break error;
            }
        };
        assert_eq!(failed.kind(), std::io::ErrorKind::TimedOut);
        assert!(pages.stalled);
    }

    #[test]
    fn a_page_whose_app_hung_up_or_refused_its_reply_ends_the_scan() {
        let (mut kept, app) = connected();
        let mut pages = Pages {
            answering: &mut kept,
            page: 1,
            open: None,
            stalled: false,
            patience: SHORT,
        };
        pages.write_all(b"first").expect("begun");
        drop(app);
        assert_eq!(
            pages.write(b"more").expect_err("gone").kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert!(!pages.stalled);
        let (mut kept, _app) = connected();
        kept.refuse = true;
        let mut pages = Pages {
            answering: &mut kept,
            page: 1,
            open: None,
            stalled: false,
            patience: SHORT,
        };
        assert_eq!(
            pages.write(b"first").expect_err("refused").kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert!(pages.open.is_none(), "no page begun");
        assert!(!pages.stalled);
        assert!(pages.put(b"nothing open").is_err());
    }

    #[test]
    fn a_pause_ends_at_once_when_the_app_hangs_up() {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let watching = Watching {
            connection: ours.as_fd(),
        };
        assert!(watching.wait(SHORT), "the app is there");
        // What the app sends wakes nothing.
        let mut theirs = theirs;
        theirs.write_all(b"{}\0").expect("sent");
        assert!(!hung_up(ours.as_fd(), SHORT));
        drop(theirs);
        assert!(!watching.wait(Timeout::Answer.duration()), "the app went");
    }

    /// A key shown, in its three forms.
    fn shown() -> super::Shown {
        super::Shown {
            fingerprint: "f".to_owned(),
            key: "AB:CD".to_owned(),
            certificate: "EF:01".to_owned(),
        }
    }

    #[test]
    fn every_refusal_is_the_interface_s_error_with_its_parameters() {
        let description = super::super::interface::DEFINITION.description();
        for (refusal, name, parameters) in [
            (
                Refusal::NoSuchScanner("s".to_owned()),
                "NoSuchScanner",
                json!({ "scanner": "s" }),
            ),
            (
                Refusal::Busy("s".to_owned(), 1000),
                "Busy",
                json!({ "scanner": "s", "user": 1000 }),
            ),
            (
                Refusal::KeyUnconfirmed("s".to_owned(), shown()),
                "KeyUnconfirmed",
                json!({ "scanner": "s", "fingerprint": "f",
                        "keySha256": "AB:CD", "certificateSha256": "EF:01" }),
            ),
            (
                Refusal::KeyChanged("s".to_owned(), shown(), "c".to_owned()),
                "KeyChanged",
                json!({ "scanner": "s", "fingerprint": "f", "confirmed": "c",
                        "keySha256": "AB:CD", "certificateSha256": "EF:01" }),
            ),
            (
                Refusal::Unencrypted("s".to_owned()),
                "Unencrypted",
                json!({ "scanner": "s" }),
            ),
            (
                Refusal::Unreachable("s".to_owned()),
                "Unreachable",
                json!({ "scanner": "s" }),
            ),
            (
                Refusal::DeviceFailed("s".to_owned()),
                "DeviceFailed",
                json!({ "scanner": "s" }),
            ),
            (
                Refusal::Unsupported("mode"),
                "Unsupported",
                json!({ "setting": "mode" }),
            ),
            (
                Refusal::Condition("s".to_owned(), "feederEmpty"),
                "Condition",
                json!({ "scanner": "s", "condition": "feederEmpty" }),
            ),
            (Refusal::Cancelled, "Cancelled", json!({})),
            (Refusal::ReaderStalled, "ReaderStalled", json!({})),
            (
                Refusal::KeysUnavailable("s".to_owned()),
                "KeysUnavailable",
                json!({ "scanner": "s" }),
            ),
        ] {
            let reply = refusal.reply();
            assert_eq!(
                reply.error.as_deref(),
                Some(format!("de.ts13.atomos.Scanner.{name}").as_str())
            );
            assert_eq!(atomos_json::Value::Object(reply.parameters), parameters);
            // Every error is the interface's own.
            assert!(description.contains(&format!("error {name} (")), "{name}");
        }
    }

    /// A discovery that finds nothing.
    struct Nothing;

    impl super::Discovery for Nothing {
        fn found(
            &self,
        ) -> Result<Vec<atomos_mdns::browse::Instance>, atomos_mdns::browse::Unasked> {
            Ok(Vec::new())
        }
    }

    /// What a test's journal is written to.
    #[derive(Clone, Default)]
    struct Journal(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Journal {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("the journal").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Journal {
        fn said(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("the journal")).into_owned()
        }
    }

    /// A service finding nothing, its journal kept.
    fn service() -> (super::Service<Nothing>, Journal) {
        let journal = Journal::default();
        let service = super::Service::new(
            Nothing,
            crate::keys::Store::at(std::path::Path::new("/nonexistent/keys")),
            Box::new(journal.clone()),
        );
        (service, journal)
    }

    #[test]
    fn every_failure_of_a_device_is_the_refusal_the_interface_names() {
        use atomos_escl::client::Error;
        use atomos_escl::condition::Condition;
        use atomos_http_agent::Unread;
        let (service, journal) = service();
        assert_eq!(
            format!("{service:?}"),
            format!("Service {{ keys: {:?}, .. }}", service.keys)
        );
        // Nothing found: the discovery asked, and nothing said.
        assert_eq!(
            atomos_json::Value::Object(service.list().parameters),
            json!({ "scanners": [], "pending": [] })
        );
        std::io::Write::flush(&mut journal.clone()).expect("flushed");
        let id = "uuid:s";
        for (error, refusal) in [
            (
                Error::Unreachable(atomos_http_agent::Failure::Unconnected {
                    at: "192.0.2.1:443".to_owned(),
                    cause: std::io::ErrorKind::ConnectionRefused.into(),
                }),
                Refusal::Unreachable(id.to_owned()),
            ),
            (
                Error::Unread(Unread::CutShort {
                    at: "192.0.2.1:443".to_owned(),
                    came: atomos_http_agent::Came {
                        bytes: 2,
                        of: Some(4),
                    },
                }),
                Refusal::Unreachable(id.to_owned()),
            ),
            (
                Error::Unread(Unread::Broken(atomos_http_agent::Failure::Connection {
                    at: "192.0.2.1:443".to_owned(),
                    cause: std::io::ErrorKind::NotConnected.into(),
                })),
                Refusal::Disconnected(id.to_owned()),
            ),
            (
                Error::Condition(Condition::FeederJammed),
                Refusal::Condition(id.to_owned(), "feederJammed"),
            ),
            (Error::Cancelled, Refusal::Cancelled),
            (
                Error::Sink(std::io::ErrorKind::BrokenPipe.into()),
                Refusal::Cancelled,
            ),
        ] {
            assert_eq!(service.refusal(id, &error), refusal);
        }
        // None is the device's failure; a scanner not reached is said with
        // its cause, so that a network lost is told from a refusal.
        assert_eq!(
            journal.said(),
            "<6>atomos-scand: scanner uuid:s: the scanner could not be reached: no connection to \
             192.0.2.1:443 could be made: connection refused\n\
             <6>atomos-scand: scanner uuid:s: the scanner's answer could not be read whole \
             within its bound: the answer of 192.0.2.1:443 was cut short: 2 bytes of 4 came\n"
        );
        let unreached = journal.said().len();
        for error in [
            Error::Answered { status: 500 },
            Error::Malformed(atomos_escl::Malformed::Location),
            Error::Unread(Unread::Oversized {
                at: "192.0.2.1:443".to_owned(),
                most: 1,
            }),
        ] {
            assert_eq!(
                service.refusal(id, &error),
                Refusal::DeviceFailed(id.to_owned())
            );
        }
        let failed = &journal.said()[unreached..];
        assert_eq!(failed.lines().count(), 3, "each said: {failed}");
        assert!(failed.starts_with(
            "<4>atomos-scand: the scanner uuid:s answered as no eSCL scanner does: the scanner answered with status 500"
        ));
    }

    /// Verifies: REQ-FORMAT-73. Technique: the login page of the round's capture. Oracle: the line as the round wrote a person should see it.
    /// After clarity round 43, N43-2: a scanner's answer that is no XML -- a login
    /// page in place of its capabilities -- is said once, framed by the service
    /// alone: whose answer, then the reader's place and reason, never a second
    /// frame of the client's or the reader's.
    #[test]
    fn an_answer_that_is_no_xml_is_said_once_with_its_place() {
        use atomos_escl::client::Error;
        let (service, journal) = service();
        let page = atomos_escl::capabilities::read(b"<html><body>Login<br></body></html>")
            .expect_err("no capabilities");
        assert_eq!(
            service.refusal("uuid:s", &Error::Malformed(page)),
            Refusal::DeviceFailed("uuid:s".to_owned())
        );
        assert_eq!(
            journal.said(),
            "<4>atomos-scand: the scanner uuid:s answered as no eSCL scanner does: line 1, \
             column 22: the end tag of \"body\" stands where that of \"br\" is expected\n"
        );
    }

    #[test]
    fn the_network_admits_the_local_network_and_never_this_machine() {
        use super::Discovery as _;
        let network = super::Network::multicast();
        for (address, admitted) in [
            ("172.31.254.253", true),
            ("fd00::5", true),
            ("127.0.0.1", false),
            ("::1", false),
            ("8.8.8.8", false),
        ] {
            assert_eq!(
                network.admits(address.parse().expect("an address")),
                admitted,
                "{address}"
            );
        }
        // The address this machine sends from, which a browse answer can
        // name as well as any scanner's: never admitted, local as it is.
        let probe = std::net::UdpSocket::bind(("0.0.0.0", 0)).expect("a socket");
        probe.connect(("192.0.2.1", 9)).expect("a route out");
        let own = probe.local_addr().expect("its address").ip();
        assert!(!network.admits(own), "{own}");
    }

    // Requirement: no more threads stop jobs at once than one for each
    // scanner a browse keeps, so that the service's threads stay within
    // `serving::MOST_THREADS` however the browses change (decision 0224,
    // amended 2026-12-23). Technique: boundary -- a stop asked with one
    // below the bound running, with the bound running, and one more
    // counted past it; then one let go. Oracle: the thread each stop ran
    // on, by its id -- its own below the bound, the caller's at it -- and
    // the count, which never passes the bound.
    #[test]
    fn a_stop_past_the_bound_on_its_threads_is_made_on_the_calling_thread() {
        let stopping = Stopping::default();
        let mut held: Vec<Stopper> = (1..MOST_STOPPING)
            .map(|_| stopping.admitted().expect("below the bound"))
            .collect();
        let here = std::thread::current().id();
        // One below the bound running: the stop gets a thread of its own,
        // which runs on until it is let go.
        let (told, ran) = std::sync::mpsc::channel();
        let (letting, gate) = std::sync::mpsc::channel::<()>();
        stopping.run(move || {
            told.send(std::thread::current().id()).expect("told");
            let _ = gate.recv_timeout(Timeout::Answer.duration());
        });
        let own = ran
            .recv_timeout(Timeout::Answer.duration())
            .expect("it ran");
        assert_ne!(own, here, "a thread of its own");
        assert_eq!(
            stopping.0.load(std::sync::atomic::Ordering::SeqCst),
            MOST_STOPPING
        );
        // At the bound: the next is made on the calling thread, at once.
        let (told, ran) = std::sync::mpsc::channel();
        stopping.run(move || told.send(std::thread::current().id()).expect("told"));
        assert_eq!(ran.try_recv(), Ok(here), "made by the caller");
        assert_eq!(
            stopping.0.load(std::sync::atomic::Ordering::SeqCst),
            MOST_STOPPING
        );
        assert!(stopping.admitted().is_none(), "none past the bound");
        // One let go makes room for one more thread.
        drop(held.pop());
        let again = stopping.admitted();
        assert!(again.is_some(), "room again");
        letting.send(()).expect("let go");
        drop((held, again));
    }

    #[test]
    fn a_value_that_is_no_object_has_no_fields() {
        assert_eq!(super::object(json!(1)), atomos_json::Map::new());
    }

    #[test]
    fn a_scan_that_cannot_be_watched_is_said_and_ends_as_cancelled() {
        let (service, journal) = service();
        let error = std::io::Error::from_raw_os_error(24);
        assert_eq!(service.unwatched(&error), Refusal::Cancelled);
        assert_eq!(
            journal.said(),
            "<3>atomos-scand: a scan's app could not be watched: Too many open files (os error 24)\n"
        );
    }

    #[test]
    fn every_condition_is_written_as_the_interface_names_it() {
        use atomos_escl::condition::Condition;
        let description = super::super::interface::DEFINITION.description();
        for (condition, word) in [
            (Condition::Busy, "busy"),
            (Condition::FeederEmpty, "feederEmpty"),
            (Condition::FeederJammed, "feederJammed"),
            (Condition::FeederOpen, "feederOpen"),
            (Condition::FeederMispick, "feederMispick"),
            (Condition::Calibrating, "calibrating"),
            (Condition::Stopped, "stopped"),
            (Condition::Down, "down"),
        ] {
            assert_eq!(condition.word(), word);
            assert!(description.contains(word), "{word}");
        }
    }

    #[test]
    fn every_unsupported_setting_is_named_as_the_interface_names_it() {
        use atomos_escl::choice::Unsupported;
        for (unsupported, word) in [
            (Unsupported::Input, "input"),
            (Unsupported::Mode, "mode"),
            (Unsupported::Resolution, "resolution"),
            (Unsupported::Region, "region"),
            (Unsupported::Format, "format"),
        ] {
            assert_eq!(super::setting(unsupported), word);
        }
    }

    /// A job's telling to stop under every interleaving loom explores of
    /// two threads that tell it -- the app's going and a page that failed
    /// -- and the reader of pages, which the first teller ends by stopping
    /// the scanner (CONTRIBUTING §7a rule 13): compiled with `--cfg loom`
    /// alone, and run by the `loom` jobs of the `affected` and `mechanism`
    /// stages. The scanner is a loom mutex, standing in for the order its
    /// connection keeps through the kernel: it, not the telling's
    /// orderings, lets the reader see the telling.
    #[cfg(loom)]
    mod interleavings {
        use std::sync::PoisonError;

        use loom::sync::{Arc, Mutex};

        use super::super::Told;

        /// Verifies: REQ-PRINT-16. Technique: exhaustive. Oracle: invariant.
        #[test]
        fn a_job_told_twice_at_once_is_stopped_once_and_its_reader_says_cancelled() {
            loom::model(|| {
                let told = Arc::new(Told::not_yet());
                // The scanner, which the first teller stops: what ends the
                // reader's page.
                let stopped = Arc::new(Mutex::new(false));
                let tellers: Vec<_> = (0..2)
                    .map(|_| {
                        let (told, stopped) = (Arc::clone(&told), Arc::clone(&stopped));
                        loom::thread::spawn(move || {
                            let first = told.first();
                            if first {
                                *stopped.lock().unwrap_or_else(PoisonError::into_inner) = true;
                            }
                            usize::from(first)
                        })
                    })
                    .collect();
                let reader = {
                    let (told, stopped) = (Arc::clone(&told), Arc::clone(&stopped));
                    loom::thread::spawn(move || {
                        let ended = *stopped.lock().unwrap_or_else(PoisonError::into_inner);
                        // A page the stop ended is answered `Cancelled`.
                        assert!(
                            !ended || told.is(),
                            "a page the stop ended was not seen told"
                        );
                    })
                };
                let stops: usize = tellers
                    .into_iter()
                    .map(|teller| {
                        teller
                            .join()
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    })
                    .sum();
                reader
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                assert_eq!(stops, 1, "the scanner was stopped {stops} times");
                assert!(told.is(), "a job told twice is not told");
            });
        }
    }
}
