// SPDX-License-Identifier: Apache-2.0

//! An eSCL scanner a test stands up in its own process: a [`Device`] --
//! the capabilities it says, the pages it scans, its state and its
//! feeder's -- served over HTTP/1.1 on a port of the loopback, plainly or
//! over TLS, or over the interfaces of IPP over USB ([`crate::ippusb`]), with the [`Faults`] real devices show switched on as a test
//! asks: answers of 503 before a document, a job or a page, 404 before a
//! job's first page, a job left pending until the status is read, every
//! request but the capabilities' refused unless it names the `Host` the
//! device demands, a page
//! asked for before the feeder settled after the last, a page cut off or
//! held in flight, a `Location` naming another host, a scanner busy with
//! another's job, one that refuses a cancel, one that takes a connection and
//! never says a word.
//!
//! The scanner is a configuration of the harness's one server
//! ([`crate::http`]), which binds port 0 itself and reads the port it got
//! (§5d rule 37). Each connection is served by a thread of its own, eight
//! at once at most -- a page held in flight ([`Faults::page_pause`]) must
//! not keep the cancel a client sends on another connection waiting --
//! kept open while its client keeps it, closed where the client asks, its
//! answers said with their length or in chunks as the device is set to;
//! every request is answered under one lock, in the order the requests
//! came. TLS is atomos-cryptography's [`Server`], under a certificate of
//! its own for the name the test gives, which
//! [`Scanner::presenting_another`] changes for one the client never saw --
//! an impostor at the scanner's address. Every request is heard, the
//! `Host` it names among it, and every job's settings kept as posted; a
//! request naming two is answered 400, as HTTP has it (RFC 9112, 3.2), so
//! that a test proves one is sent. A page is sent once the device took the
//! time it scans in ([`Device::scanning`]), outside the lock, so that its
//! wait holds no other request.
//!
//! The paths are a device's: `/eSCL/ScannerCapabilities`,
//! `/eSCL/ScannerStatus`, `/eSCL/ScanJobs`, and below it each job's, `/1`
//! for the first, with its `NextDocument`. It stops when it is dropped.

use std::fmt::Write as _;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::{Fingerprint, Server};

use crate::http::{self, Answer, Asked, Cut, Greeting, Origin};
use crate::timeout::Timeout;

/// The capabilities of the owner's Canon `LiDE 400`, as it answered them
/// through ipp-usb, its serial number redacted.
const LIDE_400: &[u8] = include_bytes!("../data/escl/lide400-capabilities.xml");

/// A JPEG of 16 by 16 pixels: `data/escl/make-fixtures.sh` says how it
/// was made.
const PAGE: &[u8] = include_bytes!("../data/escl/page.jpg");

/// The scanner's namespace.
const SCAN: &str = "http://schemas.hp.com/imaging/escl/2011/05/03";

/// The Printer Working Group's semantic model.
const PWG: &str = "http://www.pwg.org/schemas/2010/12/sm";

/// Connections kept while their clients keep them, eight served at once;
/// a body is a job's settings, a page of XML.
const SETTINGS: http::Settings = http::Settings {
    name: "the scanner",
    idle: Timeout::Answer,
    at_once: 8,
    persistent: true,
    largest_body: 1 << 20,
};

/// A scanner as it behaves when nothing is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    capabilities: Vec<u8>,
    pages: Vec<(String, Vec<u8>)>,
    state: String,
    feeder: Option<String>,
    chunked: bool,
    scanning: Duration,
}

impl Device {
    /// The owner's Canon `LiDE 400`: its recorded capabilities, a page of
    /// one small JPEG to each job, idle, and no feeder.
    #[must_use]
    pub fn lide_400() -> Self {
        Self {
            capabilities: LIDE_400.to_vec(),
            pages: vec![("image/jpeg".to_owned(), PAGE.to_vec())],
            state: "Idle".to_owned(),
            feeder: None,
            chunked: false,
            scanning: Duration::ZERO,
        }
    }

    /// What it says as its capabilities.
    #[must_use]
    pub fn capabilities(&self) -> &[u8] {
        &self.capabilities
    }

    /// The device, saying `xml` as its capabilities.
    #[must_use]
    pub fn with_capabilities(self, xml: &[u8]) -> Self {
        Self {
            capabilities: xml.to_vec(),
            ..self
        }
    }

    /// The device, scanning `count` pages of `bytes` to each job, each
    /// said to be of the media type `format`.
    #[must_use]
    pub fn with_pages(self, count: usize, bytes: &[u8], format: &str) -> Self {
        Self {
            pages: vec![(format.to_owned(), bytes.to_vec()); count],
            ..self
        }
    }

    /// The device, saying `state` as its state, `pwg:State`.
    #[must_use]
    pub fn with_state(self, state: &str) -> Self {
        Self {
            state: state.to_owned(),
            ..self
        }
    }

    /// The device, with a feeder saying `state`, `scan:AdfState`
    /// (`ScannerAdfLoaded`, `ScannerAdfEmpty`, ...).
    #[must_use]
    pub fn with_feeder(self, state: &str) -> Self {
        Self {
            feeder: Some(state.to_owned()),
            ..self
        }
    }

    /// The device, sending each answer's body in chunks rather than after
    /// its length.
    #[must_use]
    pub fn chunked(self) -> Self {
        Self {
            chunked: true,
            ..self
        }
    }

    /// The device, taking `each` to scan a page: each page's answer sent
    /// after so long, as a device answers once its scan is through.
    #[must_use]
    pub fn scanning(self, each: Duration) -> Self {
        Self {
            scanning: each,
            ..self
        }
    }
}

/// What goes wrong, as real devices show it: nothing, by default.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a fault of its own a test switches on, none a state of another's"
)]
pub struct Faults {
    /// How many times a new job is answered 503 before it is taken.
    pub unavailable_before_job: u32,
    /// How many times each page is answered 503 before it is sent.
    pub unavailable_before_page: u32,
    /// How many times a job's first page is answered 404 before it is sent:
    /// what the Xerox B205 and B215 do (sane-airscan's
    /// `quirk_retry_on_404`).
    pub missing_first_page: u32,
    /// Whether every request for a page is answered 503 unless the status
    /// was read since the last: what Ricoh's devices do (sane-airscan's
    /// `quirk_status_before_load`).
    pub pending_until_status: bool,
    /// After how many bytes of its body each page is cut off, the
    /// connection closed.
    pub cut_page_after: Option<usize>,
    /// The `Location` a new job is answered with, as sent: the job is
    /// still the next number below `/eSCL/ScanJobs`.
    pub location: Option<String>,
    /// Whether the scanner is busy with another's job: its state is
    /// `Processing`, and every new job is answered 503.
    pub busy: bool,
    /// After how many bytes of its body each page is held in flight: the
    /// rest never sent, the connection kept until its job is cancelled,
    /// the client goes or the scanner is dropped -- [`Timeout::Answer`] at
    /// the most -- so that a test can cancel a job in the middle of a page,
    /// as a scanner stops sending a page whose job is cancelled.
    pub page_pause: Option<usize>,
    /// The status every page is answered with in its place -- 500, as a
    /// device whose scan failed answers.
    pub failing_page: Option<u16>,
    /// How many times a document -- capabilities, status -- is answered
    /// 503 before it is sent, counted across both.
    pub unavailable_before_document: u32,
    /// Whether a cancel is refused: a job's DELETE answered 500, the job
    /// going on as if it had not been asked -- a scanner that could not be
    /// told to stop.
    pub refuse_delete: bool,
    /// Whether the scanner takes each connection and never says a word:
    /// no TLS handshake answered, no request -- the connection kept until
    /// the client goes or the scanner is dropped, [`Timeout::Answer`] at
    /// the most.
    pub silent: bool,
    /// The `Host` every request but the capabilities' must name -- a job
    /// posted, its pages, its cancel, the status: one naming another, or
    /// none, answered 409. HP's enterprise devices demand `localhost` and
    /// answer so (sane-airscan's `quirk_localhost`, its issue 116); Epson's
    /// demand the port written (`quirk_port_in_host`), what they answer
    /// without it not known here, 409 standing for it.
    pub demanded_host: Option<String>,
    /// How long the feeder takes to settle after each page is sent, counted
    /// from the moment it is sent, however long it took to scan: a page
    /// asked for sooner answered 404, as if the feeder were empty -- what
    /// Brother's devices do (sane-airscan's `quirk_next_load_delay`, its
    /// issue 39).
    pub settling_after_page: Option<Duration>,
}

/// A running scanner, until it is dropped.
#[derive(Debug)]
pub struct Scanner {
    port: u16,
    scheme: &'static str,
    name: String,
    pem: String,
    fingerprint: Option<Fingerprint>,
    serving: Serving,
}

/// What serves a scanner: the harness's server on a port of the loopback,
/// or the same serving over the interfaces of IPP over USB.
#[derive(Debug)]
enum Serving {
    /// On a port of the loopback.
    Listening(http::Server<Simulated>),
    /// Over a simulated bus's interfaces.
    OverUsb(OverUsb),
}

/// A scanner served over IPP over USB: what its interfaces' threads serve,
/// its bus, and the threads, until it is dropped.
#[derive(Debug)]
struct OverUsb {
    serving: Arc<http::Serving<Simulated>>,
    bus: Arc<crate::ippusb::Bus>,
    threads: Vec<JoinHandle<()>>,
}

impl Drop for OverUsb {
    /// Every read on the device's side ended, and each interface's thread
    /// waited for.
    fn drop(&mut self) {
        self.bus.stop();
        for thread in std::mem::take(&mut self.threads) {
            let _ = thread.join();
        }
    }
}

/// The scanner as its server answers from it: what its connections' threads
/// and the test share, and how its change is told to whoever waits for one.
#[derive(Debug)]
struct Simulated {
    shared: Mutex<Shared>,
    changed: Condvar,
}

/// What the scanner's threads and the test share.
#[derive(Debug)]
struct Shared {
    device: Device,
    faults: Faults,
    tls: Option<Arc<Server>>,
    jobs: Vec<Job>,
    requests: Vec<String>,
    hosts: Vec<String>,
    connection_fields: Vec<String>,
    posted: Vec<Vec<u8>>,
    deleted: usize,
    status_read: bool,
}

/// A job the scanner took.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Job {
    held: Option<u64>,
    sent: usize,
    missing: u32,
    unavailable: u32,
    cancelled: bool,
    settled: Option<Instant>,
}

impl Scanner {
    /// `device` served over plain HTTP, `faults` switched on.
    ///
    /// # Panics
    ///
    /// If no port of the loopback can be had.
    #[must_use]
    pub fn start(device: Device, faults: Faults) -> Self {
        Self::serving(device, faults, None, "")
    }

    /// `device` served over TLS under a certificate of its own for `name`,
    /// `faults` switched on.
    ///
    /// # Panics
    ///
    /// If no port of the loopback, key or certificate can be had.
    #[must_use]
    pub fn start_tls(device: Device, faults: Faults, name: &str) -> Self {
        let server = Server::self_certified(name).expect("a server of the policy's");
        Self::serving(device, faults, Some(server), name)
    }

    /// `device` served, over TLS where `server` is given.
    fn serving(device: Device, faults: Faults, server: Option<Server>, name: &str) -> Self {
        let pem = server
            .as_ref()
            .map_or_else(String::new, |server| server.certificate().to_owned());
        let fingerprint = server.as_ref().map(Server::fingerprint);
        let scheme = if server.is_some() { "https" } else { "http" };
        let server = http::Server::start(
            Simulated::new(device, faults, server.map(Arc::new)),
            SETTINGS,
        );
        Self {
            port: server.address().port(),
            scheme,
            name: name.to_owned(),
            pem,
            fingerprint,
            serving: Serving::Listening(server),
        }
    }

    /// `device` served over IPP over USB: `faults` switched on, its
    /// interfaces on `bus`, each by a thread of its own, but those `bus`
    /// says never answer.
    pub(crate) fn over_usb(device: Device, faults: Faults, bus: &Arc<crate::ippusb::Bus>) -> Self {
        let serving = Arc::new(http::Serving::new(
            Simulated::new(device, faults, None),
            SETTINGS,
        ));
        let threads = (0..bus.answering())
            .map(|index| {
                let (serving, bus) = (Arc::clone(&serving), Arc::clone(bus));
                std::thread::spawn(move || crate::ippusb::served(&bus, index, &serving))
            })
            .collect();
        Self {
            port: 0,
            scheme: "http",
            name: String::new(),
            pem: String::new(),
            fingerprint: None,
            serving: Serving::OverUsb(OverUsb {
                serving,
                bus: Arc::clone(bus),
                threads,
            }),
        }
    }

    /// What it answers from.
    fn simulated(&self) -> &Simulated {
        match &self.serving {
            Serving::Listening(server) => server.origin(),
            Serving::OverUsb(usb) => usb.serving.origin(),
        }
    }

    /// Where its eSCL is: `<scheme>://localhost:<port>/eSCL`, and over IPP
    /// over USB `http://localhost/eSCL`.
    #[must_use]
    pub fn base(&self) -> String {
        if matches!(self.serving, Serving::OverUsb(_)) {
            return "http://localhost/eSCL".to_owned();
        }
        format!("{}://localhost:{}/eSCL", self.scheme, self.port)
    }

    /// The `Connection` field each request heard so far named, in the
    /// order of [`Scanner::requests`]; empty where it named none.
    #[must_use]
    pub fn connection_fields(&self) -> Vec<String> {
        locked(&self.simulated().shared).connection_fields.clone()
    }

    /// The certificate it presents, as PEM -- the one root a client of it
    /// is to trust -- or nothing, over plain HTTP.
    #[must_use]
    pub fn certificate(&self) -> &str {
        &self.pem
    }

    /// The fingerprint of the key it presents, as a person would have
    /// confirmed it; none over plain HTTP.
    #[must_use]
    pub fn fingerprint(&self) -> Option<Fingerprint> {
        self.fingerprint
    }

    /// The scanner, presenting another certificate from now on, for the
    /// same name, which no client was given: an impostor at its address.
    ///
    /// # Panics
    ///
    /// If no key or certificate can be had.
    pub fn presenting_another(&mut self) {
        let server = Server::self_certified(&self.name).expect("a server of the policy's");
        server.certificate().clone_into(&mut self.pem);
        self.fingerprint = Some(server.fingerprint());
        locked(&self.simulated().shared).tls = Some(Arc::new(server));
    }

    /// Every request heard so far, in the order it was, each as its method
    /// and path: `GET /eSCL/ScannerStatus`.
    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        locked(&self.simulated().shared).requests.clone()
    }

    /// The `Host` each request heard so far named, in the order of
    /// [`Scanner::requests`]; empty where it named none, and each joined by
    /// `, ` where it named more.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        locked(&self.simulated().shared).hosts.clone()
    }

    /// How many times a job not cancelled yet was asked to be: each
    /// cancel of a job, and each refused ([`Faults::refuse_delete`]).
    #[must_use]
    pub fn deleted(&self) -> usize {
        locked(&self.simulated().shared).deleted
    }

    /// Whether [`Scanner::deleted`] came to `count` within `within`: the
    /// test waits for the scanner's word, never in a loop of its own.
    #[must_use]
    pub fn wait_deleted(&self, count: usize, within: Timeout) -> bool {
        let simulated = self.simulated();
        let (held, _) = simulated
            .changed
            .wait_timeout_while(locked(&simulated.shared), within.duration(), |held| {
                held.deleted < count
            })
            .unwrap_or_else(PoisonError::into_inner);
        held.deleted >= count
    }

    /// The settings of each job posted, as posted, the first first: those
    /// refused among them.
    #[must_use]
    pub fn settings_posted(&self) -> Vec<Vec<u8>> {
        locked(&self.simulated().shared).posted.clone()
    }
}

impl Simulated {
    /// A scanner of `device`, `faults` switched on, over TLS where `tls` is
    /// given, before its first request.
    fn new(device: Device, faults: Faults, tls: Option<Arc<Server>>) -> Self {
        Self {
            shared: Mutex::new(Shared {
                device,
                faults,
                tls,
                jobs: Vec::new(),
                requests: Vec::new(),
                hosts: Vec::new(),
                connection_fields: Vec::new(),
                posted: Vec::new(),
                deleted: 0,
                status_read: false,
            }),
            changed: Condvar::new(),
        }
    }
}

/// The shared state, whoever held it last and panicked.
fn locked(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Origin for Simulated {
    /// Over TLS where the scanner speaks it, and not a word where it is
    /// silent.
    fn greeting(&self) -> Greeting {
        let held = locked(&self.shared);
        if held.faults.silent {
            return Greeting::Silent;
        }
        held.tls.clone().map_or(Greeting::Plain, Greeting::Tls)
    }

    /// The request heard, the `Host` it names among it, and answered, under
    /// the one lock; whoever waits for a change told of it.
    fn answer(&self, asked: &Asked<'_>) -> Answer {
        let answer = {
            let mut held = locked(&self.shared);
            let request = asked.request();
            held.requests
                .push(format!("{} {}", request.method(), request.target()));
            held.hosts.push(hosts(asked).join(", "));
            held.connection_fields.push(
                request
                    .fields()
                    .text("Connection")
                    .unwrap_or_default()
                    .to_owned(),
            );
            let answer = answered(&mut held, asked);
            if held.device.chunked {
                answer.chunked()
            } else {
                answer
            }
        };
        self.changed.notify_all();
        answer
    }
}

/// Each `Host` `asked` names, in order.
fn hosts(asked: &Asked<'_>) -> Vec<String> {
    asked
        .request()
        .fields()
        .all("Host")
        .map(|host| String::from_utf8_lossy(host).into_owned())
        .collect()
}

/// An answer of 200 with `body` of `format`.
fn document(format: &str, body: Vec<u8>) -> Answer {
    Answer::new(200)
        .with("Content-Type", format)
        .with_body(body)
}

/// What `asked` is answered with by the scanner `held` is, which it changes
/// as a device's state changes.
fn answered(held: &mut Shared, asked: &Asked<'_>) -> Answer {
    let request = asked.request();
    let (method, path, hosts) = (request.method(), request.target(), hosts(asked));
    let job = path
        .strip_prefix("/eSCL/ScanJobs/")
        .map(|rest| rest.split_once('/').unwrap_or((rest, "")))
        .and_then(|(number, below)| Some((number.parse::<usize>().ok()?.checked_sub(1)?, below)));
    // Two hosts: which one is meant is no device's guess.
    if hosts.len() > 1 {
        return Answer::new(400);
    }
    if (method, path) == ("POST", "/eSCL/ScanJobs") {
        held.posted.push(asked.body().to_vec());
    }
    if path != "/eSCL/ScannerCapabilities"
        && held
            .faults
            .demanded_host
            .as_ref()
            .is_some_and(|host| hosts != [host.as_str()])
    {
        return Answer::new(409);
    }
    match (method, path, job) {
        ("GET", "/eSCL/ScannerCapabilities" | "/eSCL/ScannerStatus", _)
            if held.faults.unavailable_before_document > 0 =>
        {
            held.faults.unavailable_before_document -= 1;
            Answer::new(503)
        }
        ("GET", "/eSCL/ScannerCapabilities", _) => {
            document("text/xml", held.device.capabilities.clone())
        }
        ("GET", "/eSCL/ScannerStatus", _) => {
            held.status_read = true;
            document("text/xml", status(held))
        }
        ("POST", "/eSCL/ScanJobs", _) => {
            if held.faults.busy {
                return Answer::new(503);
            }
            if held.faults.unavailable_before_job > 0 {
                held.faults.unavailable_before_job -= 1;
                return Answer::new(503);
            }
            held.jobs.push(Job {
                held: None,
                sent: 0,
                missing: held.faults.missing_first_page,
                unavailable: held.faults.unavailable_before_page,
                cancelled: false,
                settled: None,
            });
            let location = held
                .faults
                .location
                .clone()
                .unwrap_or_else(|| format!("/eSCL/ScanJobs/{}", held.jobs.len()));
            Answer::new(201).with("Location", location)
        }
        ("GET", _, Some((number, "NextDocument"))) if number < held.jobs.len() => {
            next_document(held, number, asked.connection())
        }
        ("DELETE", _, Some((number, ""))) if number < held.jobs.len() => {
            if held.jobs[number].cancelled {
                return Answer::new(404);
            }
            held.deleted += 1;
            if held.faults.refuse_delete {
                return Answer::new(500);
            }
            held.jobs[number].cancelled = true;
            // The page held in flight is let go, its connection ended.
            if let Some(paused) = held.jobs[number].held.take() {
                asked.end(paused);
            }
            Answer::new(200)
        }
        (_, "/eSCL/ScannerCapabilities" | "/eSCL/ScannerStatus" | "/eSCL/ScanJobs", _) => {
            Answer::new(405)
        }
        _ => Answer::new(404),
    }
}

/// What a request for the next page of the job numbered `number` (from
/// zero) is answered with, on the connection numbered `connection`.
fn next_document(held: &mut Shared, number: usize, connection: u64) -> Answer {
    let status_read = std::mem::take(&mut held.status_read);
    let pages = held.device.pages.len();
    let pause = held.faults.page_pause;
    let pending = held.faults.pending_until_status && !status_read;
    let (scanning, settling) = (held.device.scanning, held.faults.settling_after_page);
    let now = Instant::now();
    let job = &mut held.jobs[number];
    if job.cancelled || job.sent == pages {
        return Answer::new(404);
    }
    if job.settled.is_some_and(|settled| now < settled) {
        return Answer::new(404);
    }
    if pending {
        return Answer::new(503);
    }
    if job.sent == 0 && job.missing > 0 {
        job.missing -= 1;
        return Answer::new(404);
    }
    if job.unavailable > 0 {
        job.unavailable -= 1;
        return Answer::new(503);
    }
    if let Some(status) = held.faults.failing_page {
        return Answer::new(status);
    }
    let (format, body) = held.device.pages[job.sent].clone();
    job.sent += 1;
    job.unavailable = held.faults.unavailable_before_page;
    job.held = pause.map(|_| connection);
    // Settled once the page is scanned and sent, and the feeder's time
    // after it gone.
    job.settled = settling.map(|settling| now + scanning + settling);
    let page = document(&format, body).delayed(scanning);
    match (pause, held.faults.cut_page_after) {
        (Some(pause), _) => page.cut_after(pause, Cut::Held),
        (None, Some(cut)) => page.cut_after(cut, Cut::Closed),
        (None, None) => page,
    }
}

/// The scanner's status, as `held` says it: its state -- `Processing`
/// where it is busy with another's job -- its feeder's, and each job, done
/// where every page was sent.
fn status(held: &Shared) -> Vec<u8> {
    let state = if held.faults.busy {
        "Processing"
    } else {
        held.device.state.as_str()
    };
    let mut text = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<scan:ScannerStatus xmlns:scan=\"{SCAN}\" \
         xmlns:pwg=\"{PWG}\"><pwg:Version>2.63</pwg:Version><pwg:State>{state}</pwg:State>"
    );
    if let Some(feeder) = &held.device.feeder {
        let _ = write!(text, "<scan:AdfState>{feeder}</scan:AdfState>");
    }
    text.push_str("<scan:Jobs>");
    for (index, job) in held.jobs.iter().enumerate() {
        let (state, reason) = match (job.cancelled, job.sent == held.device.pages.len()) {
            (true, _) => ("Canceled", "JobCanceledByUser"),
            (false, true) => ("Completed", "JobCompletedSuccessfully"),
            (false, false) => ("Processing", "JobScanning"),
        };
        let _ = write!(
            text,
            "<scan:JobInfo><pwg:JobUri>/eSCL/ScanJobs/{number}</pwg:JobUri><pwg:JobUuid>\
             00000000-0000-1000-8000-{number:012}</pwg:JobUuid><pwg:JobState>{state}\
             </pwg:JobState><pwg:JobStateReasons><pwg:JobStateReason>{reason}\
             </pwg:JobStateReason></pwg:JobStateReasons></scan:JobInfo>",
            number = index + 1,
        );
    }
    text.push_str("</scan:Jobs></scan:ScannerStatus>\n");
    text.into_bytes()
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    use std::time::Duration;

    use atomos_cryptography::tls::{Client, Uninterrupted};
    use atomos_http::{Head as _, Limits, Response};

    use super::{Device, Faults, PAGE, Scanner, Serving};
    use crate::timeout::Timeout;

    /// An answer as a test reads it: its status, its head and its body as
    /// sent, chunks and all.
    struct Heard {
        status: u16,
        head: String,
        body: Vec<u8>,
    }

    /// `requests`, written at once to a new connection to `scanner`, and
    /// everything it answers until it closes the connection.
    fn exchanged(scanner: &Scanner, requests: &str) -> Vec<u8> {
        let stream = TcpStream::connect(("127.0.0.1", scanner.port)).expect("a connection");
        let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
        stream.write_all(requests.as_bytes()).expect("written");
        let mut answers = Vec::new();
        stream.read_to_end(&mut answers).expect("read");
        answers
    }

    /// `method` asked of `path` on a connection of its own, closed after
    /// it.
    fn asked(scanner: &Scanner, method: &str, path: &str) -> Heard {
        heard(&exchanged(
            scanner,
            &format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        ))
    }

    /// The one answer `answer` holds, its head read by the one reader of
    /// heads (decision 0336): its status as that reads it, its lines as
    /// text without the empty line that ends them, and the rest its body.
    fn heard(answer: &[u8]) -> Heard {
        let whole = Response::read(answer, &Limits::STANDARD)
            .expect("an answer whose head reads")
            .expect("its head whole");
        let lines = whole.length - b"\r\n\r\n".len();
        Heard {
            status: whole.head.status(),
            head: String::from_utf8_lossy(&answer[..lines]).into_owned(),
            body: answer[whole.length..].to_vec(),
        }
    }

    /// A job posted, with `settings`, and its answer.
    fn posted(scanner: &Scanner, settings: &str) -> Heard {
        heard(&exchanged(
            scanner,
            &format!(
                "POST /eSCL/ScanJobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{settings}",
                settings.len()
            ),
        ))
    }

    #[test]
    fn a_job_is_taken_and_its_pages_sent_until_there_are_none() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default());
        assert_eq!(
            scanner.base(),
            format!("http://localhost:{}/eSCL", scanner.port)
        );
        assert_eq!(scanner.certificate(), "");
        assert_eq!(scanner.fingerprint(), None);
        let capabilities = asked(&scanner, "GET", "/eSCL/ScannerCapabilities");
        assert_eq!(capabilities.status, 200);
        assert!(capabilities.head.contains("Content-Type: text/xml\r\n"));
        assert!(capabilities.head.contains("Connection: close\r\n"));
        assert!(String::from_utf8_lossy(&capabilities.body).contains("Canon LiDE 400"));
        let created = posted(&scanner, "<settings/>");
        assert_eq!(created.status, 201);
        assert!(created.head.contains("Location: /eSCL/ScanJobs/1\r\n"));
        let page = asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument");
        assert_eq!(page.status, 200);
        assert!(page.head.contains("Content-Type: image/jpeg\r\n"));
        assert!(
            page.head
                .contains(&format!("Content-Length: {}", PAGE.len()))
        );
        assert_eq!(page.body, PAGE);
        assert_eq!(page.body[..2], [0xff, 0xd8], "a JPEG's start of image");
        assert_eq!(
            asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument").status,
            404
        );
        let status = asked(&scanner, "GET", "/eSCL/ScannerStatus");
        let status = String::from_utf8_lossy(&status.body).into_owned();
        assert!(status.contains("<pwg:State>Idle</pwg:State>"), "{status}");
        assert!(!status.contains("AdfState"), "{status}");
        assert!(
            status.contains(
                "<pwg:JobUri>/eSCL/ScanJobs/1</pwg:JobUri><pwg:JobUuid>\
                 00000000-0000-1000-8000-000000000001</pwg:JobUuid><pwg:JobState>Completed"
            ),
            "{status}"
        );
        assert_eq!(asked(&scanner, "DELETE", "/eSCL/ScanJobs/1").status, 200);
        assert_eq!(asked(&scanner, "DELETE", "/eSCL/ScanJobs/1").status, 404);
        assert_eq!(
            asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument").status,
            404
        );
        let status = asked(&scanner, "GET", "/eSCL/ScannerStatus");
        assert!(String::from_utf8_lossy(&status.body).contains("JobCanceledByUser"));
        for (method, path) in [
            ("GET", "/eSCL/ScanJobs/2/NextDocument"),
            ("GET", "/eSCL/ScanJobs/0/NextDocument"),
            ("GET", "/eSCL/ScanJobs/x/NextDocument"),
            ("DELETE", "/eSCL/ScanJobs/1/NextDocument"),
            ("GET", "/elsewhere"),
        ] {
            assert_eq!(asked(&scanner, method, path).status, 404, "{method} {path}");
        }
        assert_eq!(scanner.deleted(), 1);
        assert_eq!(scanner.settings_posted(), [b"<settings/>".to_vec()]);
        assert_eq!(
            scanner.requests()[..4],
            [
                "GET /eSCL/ScannerCapabilities",
                "POST /eSCL/ScanJobs",
                "GET /eSCL/ScanJobs/1/NextDocument",
                "GET /eSCL/ScanJobs/1/NextDocument",
            ]
        );
    }

    #[test]
    fn a_kept_connection_is_answered_request_after_request() {
        let scanner = Scanner::start(
            Device::lide_400()
                .with_pages(2, b"page", "image/png")
                .with_state("Testing")
                .with_feeder("ScannerAdfEmpty"),
            Faults::default(),
        );
        let answers = exchanged(
            &scanner,
            "POST /eSCL/ScanJobs HTTP/1.1\r\nContent-Length: 0\r\n\r\n\
             GET /eSCL/ScanJobs/1/NextDocument HTTP/1.1\r\n\r\n\
             GET /eSCL/ScannerStatus HTTP/1.1\r\n\r\n\
             GET /eSCL/ScanJobs/1/NextDocument HTTP/1.0\r\n\r\n",
        );
        let text = String::from_utf8_lossy(&answers).into_owned();
        assert_eq!(text.matches("HTTP/1.1 ").count(), 4, "{text}");
        assert!(text.contains("Content-Type: image/png\r\n"), "{text}");
        assert!(text.contains("<pwg:State>Testing</pwg:State>"), "{text}");
        assert!(
            text.contains("<scan:AdfState>ScannerAdfEmpty</scan:AdfState>"),
            "{text}"
        );
        assert!(
            text.contains("<pwg:JobState>Processing</pwg:JobState>"),
            "{text}"
        );
        assert!(
            text.ends_with("Connection: close\r\nContent-Length: 4\r\n\r\npage"),
            "{text}"
        );
        assert_eq!(scanner.requests().len(), 4);
        // A connection with no request line, one with a line that is no
        // field, and one whose length is no number: closed unanswered.
        for unanswered in [
            "no request line\r\n\r\n",
            "POST /eSCL/ScanJobs HTTP/1.1\r\nno colon here\r\n\r\n",
            "POST /eSCL/ScanJobs HTTP/1.1\r\nContent-Length: x\r\n\r\n",
        ] {
            assert_eq!(exchanged(&scanner, unanswered), b"", "{unanswered:?}");
        }
        assert_eq!(scanner.requests().len(), 4);
    }

    #[test]
    fn a_chunked_answer_is_sent_in_chunks_and_ended() {
        let page = vec![7; 20 * 1024];
        let scanner = Scanner::start(
            Device::lide_400()
                .with_pages(1, &page, "image/jpeg")
                .chunked(),
            Faults::default(),
        );
        assert_eq!(posted(&scanner, "").status, 201);
        let answer = asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument");
        assert!(
            answer.head.contains("Transfer-Encoding: chunked"),
            "{}",
            answer.head
        );
        let mut expected = b"4000\r\n".to_vec();
        expected.extend_from_slice(&page[..16 * 1024]);
        expected.extend_from_slice(b"\r\n1000\r\n");
        expected.extend_from_slice(&page[16 * 1024..]);
        expected.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(answer.body, expected);
    }

    #[test]
    fn a_page_cut_off_is_sent_in_part_and_its_connection_closed() {
        for chunked in [false, true] {
            let device = Device::lide_400().with_pages(1, b"0123456789", "image/jpeg");
            let scanner = Scanner::start(
                if chunked { device.chunked() } else { device },
                Faults {
                    cut_page_after: Some(4),
                    ..Faults::default()
                },
            );
            assert_eq!(posted(&scanner, "").status, 201);
            // Kept alive, the connection is closed all the same.
            let answer = heard(&exchanged(
                &scanner,
                "GET /eSCL/ScanJobs/1/NextDocument HTTP/1.1\r\n\r\n",
            ));
            let expected: &[u8] = if chunked { b"4\r\n0123\r\n" } else { b"0123" };
            assert_eq!(answer.body, expected, "chunked: {chunked}");
            assert_eq!(
                answer.head.contains("Content-Length: 10"),
                !chunked,
                "{}",
                answer.head
            );
        }
    }

    #[test]
    fn faults_are_answered_as_the_devices_that_show_them_answer() {
        let scanner = Scanner::start(
            Device::lide_400(),
            Faults {
                unavailable_before_job: 1,
                unavailable_before_page: 1,
                missing_first_page: 1,
                location: Some("http://192.0.2.1/eSCL/ScanJobs/1".to_owned()),
                ..Faults::default()
            },
        );
        assert_eq!(posted(&scanner, "a").status, 503);
        let created = posted(&scanner, "b");
        assert_eq!(created.status, 201);
        assert!(
            created
                .head
                .contains("Location: http://192.0.2.1/eSCL/ScanJobs/1\r\n")
        );
        let next = || asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument").status;
        assert_eq!([next(), next(), next(), next()], [404, 503, 200, 404]);
        assert_eq!(scanner.settings_posted(), [b"a".to_vec(), b"b".to_vec()]);
        let pending = Scanner::start(
            Device::lide_400().with_pages(2, b"p", "image/jpeg"),
            Faults {
                pending_until_status: true,
                unavailable_before_page: 1,
                ..Faults::default()
            },
        );
        assert_eq!(posted(&pending, "").status, 201);
        let next = || asked(&pending, "GET", "/eSCL/ScanJobs/1/NextDocument").status;
        let status = || asked(&pending, "GET", "/eSCL/ScannerStatus").status;
        assert_eq!(next(), 503, "pending: no status read");
        assert_eq!(
            [status(), next(), next()],
            [200, 503, 503],
            "unavailable, then pending"
        );
        assert_eq!([status(), next(), status(), next()], [200, 200, 200, 503]);
        assert_eq!([status(), next()], [200, 200], "each page waits once");
        let busy = Scanner::start(
            Device::lide_400(),
            Faults {
                busy: true,
                ..Faults::default()
            },
        );
        assert_eq!(posted(&busy, "").status, 503);
        let status = asked(&busy, "GET", "/eSCL/ScannerStatus");
        assert!(
            String::from_utf8_lossy(&status.body).contains("<pwg:State>Processing</pwg:State>")
        );
    }

    #[test]
    fn a_request_naming_another_host_than_the_one_demanded_is_refused() {
        let scanner = Scanner::start(
            Device::lide_400(),
            Faults {
                demanded_host: Some("localhost:80".to_owned()),
                ..Faults::default()
            },
        );
        let named = |method: &str, path: &str, host: &str| {
            heard(&exchanged(
                &scanner,
                &format!("{method} {path} HTTP/1.1\r\n{host}Connection: close\r\n\r\n"),
            ))
            .status
        };
        assert_eq!(
            [
                named("POST", "/eSCL/ScanJobs", "Host: localhost\r\n"),
                named("POST", "/eSCL/ScanJobs", ""),
                named("POST", "/eSCL/ScanJobs", "Host:  localhost:80 \r\n"),
            ],
            [409, 409, 201]
        );
        // Every request after the capabilities is refused so -- the job's
        // page, its cancel, the status -- and answered where it names it.
        for (method, path, answered) in [
            ("GET", "/eSCL/ScannerStatus", 200),
            ("GET", "/eSCL/ScanJobs/1/NextDocument", 200),
            ("DELETE", "/eSCL/ScanJobs/1", 200),
        ] {
            assert_eq!(named(method, path, "Host: localhost\r\n"), 409, "{path}");
            assert_eq!(
                named(method, path, "Host: localhost:80\r\n"),
                answered,
                "{path}"
            );
        }
        // The capabilities are answered whatever the request names: the
        // quirks are known only from them.
        assert_eq!(
            asked(&scanner, "GET", "/eSCL/ScannerCapabilities").status,
            200
        );
        assert_eq!(scanner.hosts()[..3], ["localhost", "", "localhost:80"]);
        assert_eq!(
            scanner.hosts().last().map(String::as_str),
            Some("localhost")
        );
        assert_eq!(scanner.requests().len(), 10);
        assert_eq!(scanner.settings_posted().len(), 3, "the refused among them");
    }

    #[test]
    fn a_request_naming_two_hosts_is_a_bad_request() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default());
        for (method, path) in [
            ("GET", "/eSCL/ScannerCapabilities"),
            ("GET", "/eSCL/ScannerStatus"),
            ("POST", "/eSCL/ScanJobs"),
        ] {
            let answer = heard(&exchanged(
                &scanner,
                &format!(
                    "{method} {path} HTTP/1.1\r\nHost: localhost\r\nhost: 192.0.2.7:80\r\n\
                     Connection: close\r\n\r\n"
                ),
            ));
            assert_eq!(answer.status, 400, "{method} {path}");
        }
        assert_eq!(scanner.hosts(), ["localhost, 192.0.2.7:80"; 3]);
        assert_eq!(
            scanner.settings_posted(),
            [] as [Vec<u8>; 0],
            "no job taken"
        );
        // One host, the same request, is answered.
        assert_eq!(asked(&scanner, "GET", "/eSCL/ScannerStatus").status, 200);
    }

    #[test]
    fn a_page_asked_for_before_the_feeder_settled_is_missing() {
        // A feeder that never settles within the test: the second page is
        // asked for too soon.
        let unsettled = Scanner::start(
            Device::lide_400().with_pages(2, b"p", "image/jpeg"),
            Faults {
                settling_after_page: Some(Timeout::Answer.duration()),
                ..Faults::default()
            },
        );
        assert_eq!(posted(&unsettled, "").status, 201);
        let next = || asked(&unsettled, "GET", "/eSCL/ScanJobs/1/NextDocument").status;
        assert_eq!([next(), next(), next()], [200, 404, 404]);
        // One that settles at once, and scans at once, sends each page.
        let settled = Scanner::start(
            Device::lide_400()
                .with_pages(2, b"p", "image/jpeg")
                .scanning(Duration::ZERO),
            Faults {
                settling_after_page: Some(Duration::ZERO),
                ..Faults::default()
            },
        );
        assert_eq!(posted(&settled, "").status, 201);
        let next = || asked(&settled, "GET", "/eSCL/ScanJobs/1/NextDocument").status;
        assert_eq!([next(), next(), next()], [200, 200, 404]);
    }

    #[test]
    fn a_page_held_in_flight_is_let_go_by_its_jobs_cancel_or_its_client() {
        let scanner = Scanner::start(
            Device::lide_400().with_pages(1, b"0123456789", "image/jpeg"),
            Faults {
                page_pause: Some(3),
                ..Faults::default()
            },
        );
        // The page held, `held` a connection reading it.
        let held = |job: &str| {
            assert_eq!(posted(&scanner, "").status, 201);
            let stream = TcpStream::connect(("127.0.0.1", scanner.port)).expect("a connection");
            let mut held = Uninterrupted::new(stream, Timeout::Answer.duration());
            held.write_all(
                format!("GET /eSCL/ScanJobs/{job}/NextDocument HTTP/1.1\r\n\r\n").as_bytes(),
            )
            .expect("written");
            let mut answer = Vec::new();
            while !answer.ends_with(b"\r\n\r\n012") {
                let mut byte = [0];
                held.read_exact(&mut byte).expect("the page's start");
                answer.push(byte[0]);
            }
            assert!(String::from_utf8_lossy(&answer).contains("Content-Length: 10"));
            held
        };
        // Cancelled on another connection, the job's page is let go: its
        // connection ends, the rest never sent.
        let mut first = held("1");
        assert_eq!(asked(&scanner, "DELETE", "/eSCL/ScanJobs/1").status, 200);
        let mut rest = Vec::new();
        let _ = first.read_to_end(&mut rest);
        assert_eq!(rest, b"", "the rest of the page never sent");
        assert_eq!(scanner.deleted(), 1);
        // Its client gone, the page is let go too: a byte from the client
        // is no going; its half closed is.
        let mut second = held("2");
        second.write_all(b"x").expect("written");
        second
            .get_ref()
            .shutdown(std::net::Shutdown::Write)
            .expect("its half closed");
        let mut rest = Vec::new();
        second.read_to_end(&mut rest).expect("the end");
        assert_eq!(rest, b"", "the rest of the page never sent");
        // A job cancelled with no page held lets nothing go.
        assert_eq!(asked(&scanner, "DELETE", "/eSCL/ScanJobs/2").status, 200);
    }

    #[test]
    fn connections_beyond_those_served_at_once_wait_for_the_oldest() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default());
        let kept: Vec<_> = (0..8)
            .map(|_| {
                let stream = TcpStream::connect(("127.0.0.1", scanner.port)).expect("a connection");
                let mut kept = Uninterrupted::new(stream, Timeout::Answer.duration());
                kept.write_all(b"GET /eSCL/ScannerStatus HTTP/1.1\r\n\r\n")
                    .expect("written");
                let mut start = [0; 12];
                kept.read_exact(&mut start).expect("an answer's start");
                kept
            })
            .collect();
        // The ninth is served once the oldest is let go: let go once the
        // ninth waits for it.
        let ninth = std::thread::spawn({
            let port = scanner.port;
            move || {
                let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
                let mut ninth = Uninterrupted::new(stream, Timeout::Answer.duration());
                ninth
                    .write_all(b"GET /eSCL/ScannerStatus HTTP/1.1\r\nConnection: close\r\n\r\n")
                    .expect("written");
                let mut answer = Vec::new();
                ninth.read_to_end(&mut answer).expect("an answer");
                answer
            }
        });
        let Serving::Listening(server) = &scanner.serving else {
            unreachable!("a scanner started on a port");
        };
        let started = std::time::Instant::now();
        while !server.waiting() {
            assert!(
                started.elapsed() < Timeout::Answer.duration(),
                "the ninth never came"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a poll of the scanner's state until the ninth request waits; the event is a condition variable the scanner signals as a request starts waiting"
            )]
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(kept);
        let answer = ninth.join().expect("the ninth's answer");
        assert!(
            answer.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
    }

    #[test]
    fn a_document_unavailable_and_a_cancel_refused_are_answered_so() {
        let scanner = Scanner::start(
            Device::lide_400(),
            Faults {
                unavailable_before_document: 2,
                refuse_delete: true,
                ..Faults::default()
            },
        );
        let document = |path| asked(&scanner, "GET", path).status;
        assert_eq!(
            [
                document("/eSCL/ScannerStatus"),
                document("/eSCL/ScannerCapabilities"),
                document("/eSCL/ScannerCapabilities"),
                document("/eSCL/ScannerStatus"),
            ],
            [503, 503, 200, 200]
        );
        assert_eq!(posted(&scanner, "").status, 201);
        assert_eq!(asked(&scanner, "DELETE", "/eSCL/ScanJobs/1").status, 500);
        assert!(
            scanner.wait_deleted(1, Timeout::Answer),
            "the refused cancel counted"
        );
        // The job goes on, as if it had not been asked.
        assert_eq!(
            asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument").status,
            200
        );
        assert_eq!(asked(&scanner, "DELETE", "/eSCL/ScanJobs/1").status, 500);
        assert_eq!(scanner.deleted(), 2);
    }

    #[test]
    fn a_cancel_is_waited_for_on_the_scanners_word() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default());
        assert_eq!(posted(&scanner, "").status, 201);
        let port = scanner.port;
        let cancelling = std::thread::spawn(move || {
            let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
            let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
            stream
                .write_all(b"DELETE /eSCL/ScanJobs/1 HTTP/1.1\r\nConnection: close\r\n\r\n")
                .expect("written");
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).expect("an answer");
        });
        assert!(scanner.wait_deleted(1, Timeout::Answer));
        assert_eq!(scanner.deleted(), 1);
        cancelling.join().expect("the cancel's thread");
    }

    #[test]
    fn a_silent_scanner_takes_a_connection_and_never_says_a_word() {
        for tls in [false, true] {
            let silent = Faults {
                silent: true,
                ..Faults::default()
            };
            let scanner = if tls {
                Scanner::start_tls(Device::lide_400(), silent, "localhost")
            } else {
                Scanner::start(Device::lide_400(), silent)
            };
            let stream = TcpStream::connect(("127.0.0.1", scanner.port)).expect("a connection");
            let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
            stream
                .write_all(b"GET /eSCL/ScannerStatus HTTP/1.1\r\n\r\n")
                .expect("written");
            stream
                .get_ref()
                .shutdown(std::net::Shutdown::Write)
                .expect("its half closed");
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).expect("the end");
            assert_eq!(answer, b"", "not a word, over TLS: {tls}");
            assert_eq!(scanner.requests(), [] as [String; 0]);
        }
    }

    #[test]
    fn its_capabilities_are_what_the_test_gives_it() {
        let scanner = Scanner::start(
            Device::lide_400().with_capabilities(b"<other/>"),
            Faults::default(),
        );
        assert_eq!(
            asked(&scanner, "GET", "/eSCL/ScannerCapabilities").body,
            b"<other/>"
        );
        assert!(
            String::from_utf8_lossy(Device::lide_400().capabilities())
                .contains("<pwg:MakeAndModel>Canon LiDE 400</pwg:MakeAndModel>")
        );
    }

    #[test]
    fn a_known_path_asked_with_another_method_is_not_allowed() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default());
        for (method, path) in [
            ("PUT", "/eSCL/ScanJobs"),
            ("GET", "/eSCL/ScanJobs"),
            ("DELETE", "/eSCL/ScanJobs"),
            ("POST", "/eSCL/ScannerStatus"),
            ("DELETE", "/eSCL/ScannerCapabilities"),
        ] {
            assert_eq!(asked(&scanner, method, path).status, 405, "{method} {path}");
        }
    }

    #[test]
    fn a_failing_page_is_answered_with_its_status() {
        let scanner = Scanner::start(
            Device::lide_400(),
            Faults {
                failing_page: Some(500),
                ..Faults::default()
            },
        );
        assert_eq!(posted(&scanner, "").status, 201);
        assert_eq!(
            asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument").status,
            500
        );
    }

    #[test]
    fn over_tls_it_presents_its_certificate_and_then_an_impostors() {
        let mut scanner = Scanner::start_tls(Device::lide_400(), Faults::default(), "localhost");
        assert_eq!(
            scanner.base(),
            format!("https://localhost:{}/eSCL", scanner.port)
        );
        let trusted = scanner.certificate().to_owned();
        assert!(
            trusted.starts_with("-----BEGIN CERTIFICATE-----"),
            "{trusted}"
        );
        let fingerprint = scanner.fingerprint().expect("a key's");
        let client = Client::trusting_only(trusted.as_bytes()).expect("a client");
        let port = scanner.port;
        let connected = |client: &Client| {
            let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
            client.connect(
                "localhost",
                Uninterrupted::new(stream, Timeout::Answer.duration()),
            )
        };
        let mut tls = connected(&client).expect("a handshake");
        tls.write_all(b"GET /eSCL/ScannerStatus HTTP/1.1\r\nConnection: close\r\n\r\n")
            .expect("written");
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer);
        assert_eq!(heard(&answer).status, 200);
        scanner.presenting_another();
        assert_ne!(scanner.certificate(), trusted);
        assert_ne!(scanner.fingerprint(), Some(fingerprint));
        assert!(connected(&client).is_err(), "an impostor's certificate");
        let fresh = Client::trusting_only(scanner.certificate().as_bytes()).expect("a client");
        let mut tls = connected(&fresh).expect("a handshake");
        tls.write_all(b"GET /eSCL/ScannerStatus HTTP/1.1\r\nConnection: close\r\n\r\n")
            .expect("written");
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer);
        assert_eq!(heard(&answer).status, 200);
        assert_eq!(scanner.requests().len(), 2);
    }

    #[test]
    fn a_scanner_dropped_while_a_client_holds_a_connection_stops_at_once() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default());
        let stream = TcpStream::connect(("127.0.0.1", scanner.port)).expect("a connection");
        let mut held = Uninterrupted::new(stream, Timeout::Answer.duration());
        held.write_all(b"GET /eSCL/ScannerStatus HTTP/1.1\r\n\r\n")
            .expect("written");
        let mut first = [0; 12];
        held.read_exact(&mut first).expect("an answer's start");
        assert_eq!(&first, b"HTTP/1.1 200");
        let started = std::time::Instant::now();
        drop(scanner);
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "not its read's bound"
        );
        let mut rest = Vec::new();
        let _ = held.read_to_end(&mut rest);
    }
}
