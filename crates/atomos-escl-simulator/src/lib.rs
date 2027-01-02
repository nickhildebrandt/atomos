// SPDX-License-Identifier: Apache-2.0

//! An eSCL scanner simulated (decision 0224): a [`Device`] -- the
//! capabilities it says, the pages it scans, its state and its feeder's --
//! with the [`Faults`] real devices show switched on as a test asks:
//! answers of 503 before a document, a job or a page, 404 before a job's
//! first page, a job left pending until the status is read, every request
//! but the capabilities' refused unless it names the `Host` the device
//! demands, a page asked for before the feeder settled after the last, a
//! page cut off or held in flight, a `Location` naming another host, a
//! scanner busy with another's job, one that scans one job at a time and
//! is left busy by a job nobody cancelled, one that refuses a cancel, one
//! slow to answer a cancel it took, one that takes a connection and never
//! says a word.
//!
//! Test code, never shipped (CONTRIBUTING §7): the scan's tests stand a
//! scanner up in their own process on the loopback, or on IPP over USB's
//! in-memory interfaces, and the test daemon stands ten up in a test image,
//! each at an address of its own, as `atomos-testd serve-scanners` -- the
//! same scanner, so that what the service is tested against in-process is
//! what it meets in QEMU.
//!
//! It is served as every simulated device is, by the one device server
//! (`atomos-device-simulator`, [`DeviceServer`]): at the address it is
//! given, plainly or over TLS under a certificate of its own for the name
//! the test gives, which [`Scanner::presenting_another`] changes for one
//! the client never saw -- an impostor at the scanner's address -- or over
//! IPP over USB ([`Scanner::over_usb`]). It may be [`Scanner::moved_to`]
//! another address, as a device that took another lease is: its key, its
//! jobs and what it heard stay. A page held in flight
//! ([`Faults::page_pause`]) keeps no cancel a client sends on another
//! connection waiting. Every request is heard, the `Host` it names among
//! it ([`Scanner::hosts`]), and every job's settings kept as posted; a
//! request naming two is answered 400 by the server itself, as HTTP has it
//! (RFC 9112, 3.2), so that a test proves one is sent. A page is sent once
//! the device took the time it scans in ([`Device::scanning`]), outside the
//! lock, so that its wait holds no other request.
//!
//! The paths are a device's: `/eSCL/ScannerCapabilities`,
//! `/eSCL/ScannerStatus`, `/eSCL/ScanJobs`, and below it each job's, `/1`
//! for the first, with its `NextDocument`. It stops when it is dropped.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Fingerprint;
use atomos_device_simulator::port::Kept;
use atomos_device_simulator::usb::Bus;
use atomos_device_simulator::{
    Answer, DeviceServer, DeviceState, LOOPBACK, Manner, Request, Unheard, Unstarted,
};

/// The capabilities of the owner's Canon `LiDE 400`, as it answered them
/// through ipp-usb, its serial number redacted.
const LIDE_400: &[u8] = include_bytes!("../data/lide400-capabilities.xml");

/// A JPEG of 16 by 16 pixels: `data/make-fixtures.sh` says how it was
/// made.
const PAGE: &[u8] = include_bytes!("../data/page.jpg");

/// The scanner's namespace.
const SCAN: &str = "http://schemas.hp.com/imaging/escl/2011/05/03";

/// The Printer Working Group's semantic model.
const PWG: &str = "http://www.pwg.org/schemas/2010/12/sm";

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
    /// Whether the scanner scans one job at a time: a new job answered 503
    /// while another is unfinished -- neither every page of it sent nor it
    /// cancelled -- as a device left busy by a client that went without
    /// telling it to stop.
    pub one_job_at_a_time: bool,
    /// After how many bytes of its body each page is held in flight: the
    /// rest never sent, the connection kept until its job is cancelled,
    /// the client goes or the scanner is dropped or moved -- as long as a
    /// test waits for an answer at the most -- so that a test can cancel a
    /// job in the middle of a page, as a scanner stops sending a page whose
    /// job is cancelled, or lose the network under it.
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
    /// Whether a cancel's answer is held: a job's DELETE heard, counted
    /// and done at once, its answer sent only once the test lets it go
    /// ([`Scanner::let_go_of_cancels`]) or the scanner is dropped or moved,
    /// none held from then on -- as long as a test waits for an answer at
    /// the most -- so that a test sees what holds while a client waits for
    /// a scanner to say it stopped.
    pub held_delete: bool,
    /// Whether the scanner takes each connection and never says a word:
    /// no TLS handshake answered, no request -- the connection kept until
    /// the client goes or the scanner is dropped, as long as a test waits
    /// for an answer at the most.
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
    served: DeviceServer<Shared>,
}

/// What the scanner's answers and the test share.
#[derive(Debug)]
struct Shared {
    device: Device,
    faults: Faults,
    jobs: Vec<Job>,
    posted: Vec<Vec<u8>>,
    deleted: usize,
    status_read: bool,
}

impl Shared {
    /// The state of a scanner of `device`, `faults` switched on, before its
    /// first request, and how it is served.
    fn of(device: Device, faults: Faults) -> (Self, Manner) {
        let manner = Manner {
            chunked: device.chunked,
            silent: faults.silent,
        };
        let shared = Self {
            device,
            faults,
            jobs: Vec::new(),
            posted: Vec::new(),
            deleted: 0,
            status_read: false,
        };
        (shared, manner)
    }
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
    /// `device` served over plain HTTP on a port of the loopback, `faults`
    /// switched on.
    ///
    /// # Errors
    ///
    /// [`Unstarted::Unbound`] where no port of the loopback can be had.
    pub fn start(device: Device, faults: Faults) -> Result<Self, Unstarted> {
        Self::serving(LOOPBACK, device, faults, None)
    }

    /// `device` served over TLS on a port of the loopback, under a
    /// certificate of its own for `name`, `faults` switched on.
    ///
    /// # Errors
    ///
    /// [`Unstarted`] where no key or certificate, or no port of the
    /// loopback, can be had.
    pub fn start_tls(device: Device, faults: Faults, name: &str) -> Result<Self, Unstarted> {
        Self::serving(LOOPBACK, device, faults, Some(name))
    }

    /// `device` served over TLS at `address`, under a certificate of its own
    /// for `name`, `faults` switched on: a scanner on a network of a test's
    /// own. Port 0 is one the kernel picks, read back.
    ///
    /// # Errors
    ///
    /// [`Unstarted`] where no key or certificate can be had, or `address`
    /// cannot be listened on.
    pub fn start_tls_at(
        address: SocketAddr,
        device: Device,
        faults: Faults,
        name: &str,
    ) -> Result<Self, Unstarted> {
        Self::serving(address, device, faults, Some(name))
    }

    /// `device` served at `address`, over TLS for `name` where it is given.
    fn serving(
        address: SocketAddr,
        device: Device,
        faults: Faults,
        name: Option<&str>,
    ) -> Result<Self, Unstarted> {
        let (shared, manner) = Shared::of(device, faults);
        Ok(Self {
            served: DeviceServer::start(address, shared, name, manner, answered)?,
        })
    }

    /// `device` served over IPP over USB, `faults` switched on: its
    /// interfaces on `bus` (`atomos_device_simulator::usb::Bus::attached`),
    /// each by a thread of its own, but those `bus` says never answer.
    #[must_use]
    pub fn over_usb(device: Device, faults: Faults, bus: &Arc<Bus>) -> Self {
        let (shared, manner) = Shared::of(device, faults);
        Self {
            served: DeviceServer::over_usb(shared, manner, answered, bus),
        }
    }

    /// Where it listens: the address it was told, the port the kernel gave
    /// it; none over IPP over USB.
    #[must_use]
    pub fn address(&self) -> Option<SocketAddr> {
        self.served.address()
    }

    /// Where its eSCL is: `<scheme>://localhost:<port>/eSCL` on the
    /// loopback, `<scheme>://<address>/eSCL` elsewhere, and over IPP over
    /// USB `http://localhost/eSCL`.
    #[must_use]
    pub fn base(&self) -> String {
        let scheme = if self.served.is_tls() {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{}/eSCL", self.served.authority())
    }

    /// The scanner, at `address` from now on, as a device that took another
    /// lease: its key, its jobs and what it heard kept, every connection it
    /// had ended, every cancel held answered, and the address it was at
    /// answering no more. Port 0 is one the kernel picks.
    ///
    /// # Errors
    ///
    /// [`Unstarted::Unbound`] where `address` cannot be listened on, and
    /// [`Unstarted::OverUsb`] over IPP over USB: the scanner then stays
    /// where it was.
    pub fn moved_to(&mut self, address: SocketAddr) -> Result<(), Unstarted> {
        self.served.moved_to(address)
    }

    /// The scanner gone from its network, as one switched off: stopped, its
    /// port kept so that nobody answers where it was -- the kernel refuses
    /// a connection there -- and no other server is given it, for as long
    /// as what is returned is held (`atomos_device_simulator::port`).
    ///
    /// # Errors
    ///
    /// [`Unstarted::Unkept`] where its port could not be kept, and
    /// [`Unstarted::Portless`] over IPP over USB: the scanner is stopped
    /// all the same.
    pub fn gone(self) -> Result<Kept, Unstarted> {
        self.served.gone()
    }

    /// The certificate it presents, as PEM -- the one root a client of it
    /// is to trust -- or nothing, over plain HTTP.
    #[must_use]
    pub fn certificate(&self) -> &str {
        self.served.certificate()
    }

    /// The fingerprint of the key it presents, as a person would have
    /// confirmed it; none over plain HTTP.
    #[must_use]
    pub fn fingerprint(&self) -> Option<Fingerprint> {
        self.served.fingerprint()
    }

    /// The scanner, presenting another certificate from now on, for the
    /// same name, which no client was given: an impostor at its address.
    ///
    /// # Errors
    ///
    /// [`Unstarted::Uncertified`] where no key or certificate can be had:
    /// the scanner then presents the one it did.
    pub fn presenting_another(&mut self) -> Result<(), Unstarted> {
        self.served.presenting_another()
    }

    /// Every request heard so far, in the order it was, each as its method
    /// and path: `GET /eSCL/ScannerStatus`.
    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.served.requests()
    }

    /// What the scanner hears, for whoever logs it on a thread of its own:
    /// read without the scanner, which a test may move meanwhile.
    #[must_use]
    pub fn log(&self) -> Log {
        Log(self.served.log())
    }

    /// The `Host` each request heard so far named, in the order of
    /// [`Scanner::requests`]; empty where it named none, and each joined by
    /// `, ` where it named more.
    #[must_use]
    pub fn hosts(&self) -> Vec<String> {
        self.served.hosts()
    }

    /// The `Connection` field each request heard so far named, in the
    /// order of [`Scanner::requests`]; empty where it named none.
    #[must_use]
    pub fn connection_fields(&self) -> Vec<String> {
        self.served.connection_fields()
    }

    /// How many times a job not cancelled yet was asked to be: each
    /// cancel of a job, and each refused ([`Faults::refuse_delete`]).
    #[must_use]
    pub fn deleted(&self) -> usize {
        self.served.locked().state.deleted
    }

    /// Whether [`Scanner::deleted`] came to `count` within `within`: the
    /// test waits for the scanner's word, never in a loop of its own.
    #[must_use]
    pub fn wait_deleted(&self, count: usize, within: Duration) -> bool {
        self.served
            .wait_until(within, |held| held.state.deleted >= count)
    }

    /// The settings of each job posted, as posted, the first first: those
    /// refused among them.
    #[must_use]
    pub fn settings_posted(&self) -> Vec<Vec<u8>> {
        self.served.locked().state.posted.clone()
    }

    /// Every cancel whose answer is held ([`Faults::held_delete`]) answered,
    /// and none held from now on.
    pub fn let_go_of_cancels(&self) {
        self.served.let_go();
    }
}

/// What a scanner hears, read on a thread of its own: [`Scanner::log`].
#[derive(Debug, Clone)]
pub struct Log(atomos_device_simulator::Log<Shared>);

impl Log {
    /// The requests heard after the first `beyond`, as
    /// [`Scanner::requests`] says them, waited for until there is one --
    /// none once the scanner is dropped with nothing more heard: whoever
    /// logs what the scanner hears waits for its word, never in a loop of
    /// its own, never past the scanner, and never past `within`.
    ///
    /// # Errors
    ///
    /// [`Unheard`] where nothing more came within `within`: what was waited
    /// for, and every request heard or refused.
    pub fn after(&self, beyond: usize, within: Duration) -> Result<Option<Vec<String>>, Unheard> {
        self.0.after(beyond, within)
    }
}

/// What `request`, on the connection numbered `connection`, is answered
/// with by the scanner `held` is, which it changes as a device's state
/// changes.
fn answered(hosted: &mut DeviceState<Shared>, request: &Request, connection: u64) -> Answer {
    let held = &mut hosted.state;
    let path = request.path.as_str();
    let job = path
        .strip_prefix("/eSCL/ScanJobs/")
        .map(|rest| rest.split_once('/').unwrap_or((rest, "")))
        .and_then(|(number, below)| Some((number.parse::<usize>().ok()?.checked_sub(1)?, below)));
    if (request.method.as_str(), path) == ("POST", "/eSCL/ScanJobs") {
        held.posted.push(request.body.clone());
    }
    if path != "/eSCL/ScannerCapabilities"
        && held
            .faults
            .demanded_host
            .as_ref()
            .is_some_and(|host| request.hosts != [host.as_str()])
    {
        return Answer::bare(409);
    }
    match (request.method.as_str(), path, job) {
        ("GET", "/eSCL/ScannerCapabilities" | "/eSCL/ScannerStatus", _)
            if held.faults.unavailable_before_document > 0 =>
        {
            held.faults.unavailable_before_document -= 1;
            Answer::bare(503)
        }
        ("GET", "/eSCL/ScannerCapabilities", _) => {
            Answer::document("text/xml", held.device.capabilities.clone())
        }
        ("GET", "/eSCL/ScannerStatus", _) => {
            held.status_read = true;
            Answer::document("text/xml", status(held))
        }
        ("POST", "/eSCL/ScanJobs", _) => {
            let pages = held.device.pages.len();
            let unfinished = held
                .jobs
                .iter()
                .any(|job| !job.cancelled && job.sent < pages);
            if held.faults.busy || (held.faults.one_job_at_a_time && unfinished) {
                return Answer::bare(503);
            }
            if held.faults.unavailable_before_job > 0 {
                held.faults.unavailable_before_job -= 1;
                return Answer::bare(503);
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
            Answer {
                location: Some(location),
                ..Answer::bare(201)
            }
        }
        ("GET", _, Some((number, "NextDocument"))) if number < held.jobs.len() => {
            next_document(held, number, connection)
        }
        ("DELETE", _, Some((number, ""))) if number < held.jobs.len() => {
            if held.jobs[number].cancelled {
                return Answer::bare(404);
            }
            held.deleted += 1;
            if held.faults.refuse_delete {
                return Answer::bare(500);
            }
            held.jobs[number].cancelled = true;
            let withheld = held.faults.held_delete;
            // The page held in flight is let go, its connection ended.
            if let Some(paused) = held.jobs[number].held.take() {
                hosted.server.end(paused);
            }
            Answer {
                withheld,
                ..Answer::bare(200)
            }
        }
        (_, "/eSCL/ScannerCapabilities" | "/eSCL/ScannerStatus" | "/eSCL/ScanJobs", _) => {
            Answer::bare(405)
        }
        _ => Answer::bare(404),
    }
}

/// What a request for the next page of the job numbered `number` (from
/// zero) is answered with, on the connection numbered `connection`.
fn next_document(held: &mut Shared, number: usize, connection: u64) -> Answer {
    let status_read = std::mem::take(&mut held.status_read);
    let pages = held.device.pages.len();
    let pause = held.faults.page_pause;
    let cut = pause.or(held.faults.cut_page_after);
    let pending = held.faults.pending_until_status && !status_read;
    let (scanning, settling) = (held.device.scanning, held.faults.settling_after_page);
    let now = Instant::now();
    let job = &mut held.jobs[number];
    if job.cancelled || job.sent == pages {
        return Answer::bare(404);
    }
    if job.settled.is_some_and(|settled| now < settled) {
        return Answer::bare(404);
    }
    if pending {
        return Answer::bare(503);
    }
    if job.sent == 0 && job.missing > 0 {
        job.missing -= 1;
        return Answer::bare(404);
    }
    if job.unavailable > 0 {
        job.unavailable -= 1;
        return Answer::bare(503);
    }
    if let Some(status) = held.faults.failing_page {
        return Answer::bare(status);
    }
    let (format, body) = held.device.pages[job.sent].clone();
    job.sent += 1;
    job.unavailable = held.faults.unavailable_before_page;
    job.held = pause.map(|_| connection);
    // Settled once the page is scanned and sent, and the feeder's time
    // after it gone.
    job.settled = settling.map(|settling| now + scanning + settling);
    Answer {
        cut,
        paused: pause.is_some(),
        after: scanning,
        ..Answer::document(&format, body)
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

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_cryptography::tls::{Client, Uninterrupted};
    use atomos_device_simulator::usb::{Bus, UsbFaults};
    use atomos_device_simulator::{PATIENCE, Unstarted};
    use atomos_http::{Head as _, Limits, Request, RequestLine, Response};
    use atomos_testkit::timeout::Timeout;

    use super::{Device, Faults, PAGE, Scanner};

    /// An answer as a test reads it: its status, its head as the one
    /// reader of heads reads it, and its body as sent, chunks and all.
    struct Heard {
        status: u16,
        head: Response,
        body: Vec<u8>,
    }

    /// The request `method` of `target` as atomos-http writes it, with
    /// `fields`, and `body` after it.
    fn request(method: &str, target: &str, fields: &[(&str, &str)], body: &str) -> String {
        let head = fields.iter().fold(
            Request::new(RequestLine::new(method, target).expect("a request line"))
                .with("Host", "localhost"),
            |request, (name, value)| request.and_then(|request| request.with(name, value)),
        );
        let mut written =
            String::from_utf8(head.expect("a request's fields").written()).expect("a head of text");
        written.push_str(body);
        written
    }

    /// `requests`, written at once to a new connection to `scanner`, and
    /// everything it answers until it closes the connection.
    fn exchanged(scanner: &Scanner, requests: &str) -> Vec<u8> {
        let stream =
            TcpStream::connect(scanner.address().expect("an address")).expect("a connection");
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
            &request(method, path, &[("Connection", "close")], ""),
        ))
    }

    /// The one answer `answer` holds: its head read by the one reader of
    /// heads, and the bytes after it.
    fn heard(answer: &[u8]) -> Heard {
        let read = Response::read(answer, &Limits::STANDARD)
            .expect("a head that reads")
            .expect("a whole head");
        Heard {
            status: read.head.status(),
            body: answer[read.length..].to_vec(),
            head: read.head,
        }
    }

    /// A job posted, with `settings`, and its answer.
    fn posted(scanner: &Scanner, settings: &str) -> Heard {
        heard(&exchanged(
            scanner,
            &request(
                "POST",
                "/eSCL/ScanJobs",
                &[
                    ("Content-Length", &settings.len().to_string()),
                    ("Connection", "close"),
                ],
                settings,
            ),
        ))
    }

    #[test]
    fn a_job_is_taken_and_its_pages_sent_until_there_are_none() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
        assert_eq!(
            scanner.base(),
            format!(
                "http://localhost:{}/eSCL",
                scanner.address().expect("an address").port()
            )
        );
        assert_eq!(scanner.certificate(), "");
        assert_eq!(scanner.fingerprint(), None);
        let capabilities = asked(&scanner, "GET", "/eSCL/ScannerCapabilities");
        assert_eq!(capabilities.status, 200);
        assert_eq!(
            capabilities.head.fields().text("Content-Type"),
            Some("text/xml")
        );
        assert!(capabilities.head.fields().lists("Connection", "close"));
        assert!(String::from_utf8_lossy(&capabilities.body).contains("Canon LiDE 400"));
        let created = posted(&scanner, "<settings/>");
        assert_eq!(created.status, 201);
        assert_eq!(
            created.head.fields().text("Location"),
            Some("/eSCL/ScanJobs/1")
        );
        let page = asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument");
        assert_eq!(page.status, 200);
        assert_eq!(page.head.fields().text("Content-Type"), Some("image/jpeg"));
        assert_eq!(
            page.head.fields().text("Content-Length"),
            Some(PAGE.len().to_string().as_str())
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
        )
        .expect("a scanner");
        let answers = exchanged(
            &scanner,
            "POST /eSCL/ScanJobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n\
             GET /eSCL/ScanJobs/1/NextDocument HTTP/1.1\r\nHost: localhost\r\n\r\n\
             GET /eSCL/ScannerStatus HTTP/1.1\r\nHost: localhost\r\n\r\n\
             GET /eSCL/ScanJobs/1/NextDocument HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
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
            text.ends_with("Content-Length: 4\r\nConnection: close\r\n\r\npage"),
            "{text}"
        );
        assert_eq!(scanner.requests().len(), 4);
        // A request of HTTP/1.0 is answered 505, as every server of atomos
        // answers it (the owner, D-20261226-1648); a line that is no
        // request line, a field line without a colon and a length that is
        // no number are answered 400 -- each by the server's machine,
        // before the scanner hears it, and closed.
        for (refused, status) in [
            ("no request line\r\n\r\n", "400 Bad Request"),
            (
                "GET /eSCL/ScanJobs/1/NextDocument HTTP/1.0\r\nHost: localhost\r\n\r\n",
                "505 HTTP Version Not Supported",
            ),
            (
                "POST /eSCL/ScanJobs HTTP/1.1\r\nHost: localhost\r\nno colon here\r\n\r\n",
                "400 Bad Request",
            ),
            (
                "POST /eSCL/ScanJobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: x\r\n\r\n",
                "400 Bad Request",
            ),
        ] {
            let answer = String::from_utf8_lossy(&exchanged(&scanner, refused)).into_owned();
            assert_eq!(
                answer,
                format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
                "{refused:?}"
            );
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
        )
        .expect("a scanner");
        assert_eq!(posted(&scanner, "").status, 201);
        let answer = asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument");
        assert!(
            answer.head.fields().lists("Transfer-Encoding", "chunked"),
            "{:?}",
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
            )
            .expect("a scanner");
            assert_eq!(posted(&scanner, "").status, 201);
            // Kept alive, the connection is closed all the same.
            let answer = heard(&exchanged(
                &scanner,
                "GET /eSCL/ScanJobs/1/NextDocument HTTP/1.1\r\nHost: localhost\r\n\r\n",
            ));
            let expected: &[u8] = if chunked { b"4\r\n0123\r\n" } else { b"0123" };
            assert_eq!(answer.body, expected, "chunked: {chunked}");
            assert_eq!(
                answer.head.fields().text("Content-Length") == Some("10"),
                !chunked,
                "{:?}",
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
        )
        .expect("a scanner");
        assert_eq!(posted(&scanner, "a").status, 503);
        let created = posted(&scanner, "b");
        assert_eq!(created.status, 201);
        assert_eq!(
            created.head.fields().text("Location"),
            Some("http://192.0.2.1/eSCL/ScanJobs/1")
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
        )
        .expect("a scanner");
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
        )
        .expect("a scanner");
        assert_eq!(posted(&busy, "").status, 503);
        let status = asked(&busy, "GET", "/eSCL/ScannerStatus");
        assert!(
            String::from_utf8_lossy(&status.body).contains("<pwg:State>Processing</pwg:State>")
        );
    }

    #[test]
    fn a_scanner_of_one_job_at_a_time_takes_the_next_once_the_last_is_cancelled_or_done() {
        // Technique: state transition -- a job unfinished, cancelled, then
        // one scanned to its last page. Oracle: a device of one job at a
        // time refuses a second while the first is unfinished, as one left
        // busy by a client that never cancelled refuses it.
        let scanner = Scanner::start(
            Device::lide_400(),
            Faults {
                one_job_at_a_time: true,
                ..Faults::default()
            },
        )
        .expect("a scanner");
        assert_eq!(posted(&scanner, "").status, 201);
        assert_eq!(posted(&scanner, "").status, 503, "the first unfinished");
        assert_eq!(asked(&scanner, "DELETE", "/eSCL/ScanJobs/1").status, 200);
        assert_eq!(posted(&scanner, "").status, 201, "the first cancelled");
        assert_eq!(
            asked(&scanner, "GET", "/eSCL/ScanJobs/2/NextDocument").status,
            200
        );
        assert_eq!(posted(&scanner, "").status, 201, "the second done");
        assert_eq!(posted(&scanner, "").status, 503, "the third unfinished");
    }

    #[test]
    fn a_request_naming_another_host_than_the_one_demanded_is_refused() {
        let scanner = Scanner::start(
            Device::lide_400(),
            Faults {
                demanded_host: Some("localhost:80".to_owned()),
                ..Faults::default()
            },
        )
        .expect("a scanner");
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
            // No host at all is refused by the server's machine, before
            // the scanner hears it (RFC 9112 section 3.2).
            [409, 400, 201]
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
        assert_eq!(scanner.hosts()[..2], ["localhost", "localhost:80"]);
        assert_eq!(
            scanner.hosts().last().map(String::as_str),
            Some("localhost")
        );
        assert_eq!(scanner.requests().len(), 9);
        assert_eq!(scanner.settings_posted().len(), 2, "the refused among them");
    }

    #[test]
    fn a_request_naming_two_hosts_is_a_bad_request() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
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
        // Refused by the server's machine: the scanner heard none of them.
        assert_eq!(scanner.hosts(), [] as [String; 0]);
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
        )
        .expect("a scanner");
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
        )
        .expect("a scanner");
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
        )
        .expect("a scanner");
        // The page held, `held` a connection reading it.
        let held = |job: &str| {
            assert_eq!(posted(&scanner, "").status, 201);
            let stream =
                TcpStream::connect(scanner.address().expect("an address")).expect("a connection");
            let mut held = Uninterrupted::new(stream, Timeout::Answer.duration());
            held.write_all(
                format!(
                    "GET /eSCL/ScanJobs/{job}/NextDocument HTTP/1.1\r\nHost: localhost\r\n\r\n"
                )
                .as_bytes(),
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
    fn a_document_unavailable_and_a_cancel_refused_are_answered_so() {
        let scanner = Scanner::start(
            Device::lide_400(),
            Faults {
                unavailable_before_document: 2,
                refuse_delete: true,
                ..Faults::default()
            },
        )
        .expect("a scanner");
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
            scanner.wait_deleted(1, Timeout::Answer.duration()),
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
        let scanner = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
        assert_eq!(posted(&scanner, "").status, 201);
        let address = scanner.address().expect("an address");
        let cancelling = std::thread::spawn(move || {
            let stream = TcpStream::connect(address).expect("a connection");
            let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
            stream
                .write_all(b"DELETE /eSCL/ScanJobs/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .expect("written");
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).expect("an answer");
        });
        assert!(scanner.wait_deleted(1, Timeout::Answer.duration()));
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
                Scanner::start_tls(Device::lide_400(), silent, "localhost").expect("a scanner")
            } else {
                Scanner::start(Device::lide_400(), silent).expect("a scanner")
            };
            let stream =
                TcpStream::connect(scanner.address().expect("an address")).expect("a connection");
            let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
            stream
                .write_all(b"GET /eSCL/ScannerStatus HTTP/1.1\r\nHost: localhost\r\n\r\n")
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
        )
        .expect("a scanner");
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
        let scanner = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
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
        )
        .expect("a scanner");
        assert_eq!(posted(&scanner, "").status, 201);
        assert_eq!(
            asked(&scanner, "GET", "/eSCL/ScanJobs/1/NextDocument").status,
            500
        );
    }

    #[test]
    fn over_tls_it_presents_its_certificate_and_then_an_impostors() {
        let mut scanner = Scanner::start_tls(Device::lide_400(), Faults::default(), "localhost")
            .expect("a scanner");
        assert_eq!(
            scanner.base(),
            format!(
                "https://localhost:{}/eSCL",
                scanner.address().expect("an address").port()
            )
        );
        let trusted = scanner.certificate().to_owned();
        assert!(
            trusted.starts_with("-----BEGIN CERTIFICATE-----"),
            "{trusted}"
        );
        let fingerprint = scanner.fingerprint().expect("a key's");
        let client = Client::trusting_only(
            trusted.as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let address = scanner.address().expect("an address");
        let connected = |client: &Client| {
            let stream = TcpStream::connect(address).expect("a connection");
            client.connect(
                "localhost",
                Uninterrupted::new(stream, Timeout::Answer.duration()),
            )
        };
        let mut tls = connected(&client).expect("a handshake");
        tls.write_all(
            b"GET /eSCL/ScannerStatus HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .expect("written");
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer);
        assert_eq!(heard(&answer).status, 200);
        scanner.presenting_another().expect("another certificate");
        assert_ne!(scanner.certificate(), trusted);
        assert_ne!(scanner.fingerprint(), Some(fingerprint));
        assert!(connected(&client).is_err(), "an impostor's certificate");
        let fresh = Client::trusting_only(
            scanner.certificate().as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let mut tls = connected(&fresh).expect("a handshake");
        tls.write_all(
            b"GET /eSCL/ScannerStatus HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .expect("written");
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer);
        assert_eq!(heard(&answer).status, 200);
        assert_eq!(scanner.requests().len(), 2);
    }

    #[test]
    fn a_scanner_dropped_while_a_client_holds_a_connection_stops_at_once() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
        let stream =
            TcpStream::connect(scanner.address().expect("an address")).expect("a connection");
        let mut held = Uninterrupted::new(stream, Timeout::Answer.duration());
        held.write_all(b"GET /eSCL/ScannerStatus HTTP/1.1\r\nHost: localhost\r\n\r\n")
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

    /// Verifies: M0.454 (a scanner gone from the network is answered by nobody
    /// at its address while a test asks (M22.96's "gone altogether")).
    /// Technique: state transition -- answering, gone. Oracle: tcp(7): a port
    /// bound and listened on by nobody is answered with a reset
    /// (`ECONNREFUSED`), and the port kept is the scanner's.
    #[test]
    fn a_scanner_gone_is_refused_where_it_was_while_its_port_is_kept() {
        let scanner = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
        let at = scanner.address().expect("an address");
        let kept = scanner.gone().expect("its port kept");
        assert_eq!(kept.address(), at);
        assert_eq!(
            TcpStream::connect(at)
                .map(drop)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::ConnectionRefused)
        );
    }

    #[test]
    fn a_moved_scanner_keeps_its_key_and_its_jobs_and_answers_at_its_new_address_alone() {
        // Requirement: a scanner moved is the device that took another
        // lease -- its key, its jobs and what it heard kept, and its old
        // address no more its own (decision 0224, roadmap M22.96).
        // Technique: state transition -- served at one address, moved to
        // another. Oracle: the same certificate is presented there, the job
        // posted before the move is still the scanner's, and the scanner's
        // own log of what it heard: a request sent to the old address is
        // not among it -- whoever else may hold the port there now, a
        // listener of another test's on every address among them, never
        // answers as this scanner, whose key alone the client trusts.
        let mut scanner = Scanner::start_tls_at(
            "127.0.0.3:0".parse().expect("an address"),
            Device::lide_400(),
            Faults::default(),
            "localhost",
        )
        .expect("a scanner");
        let (before, trusted) = (
            scanner.address().expect("an address"),
            scanner.certificate().to_owned(),
        );
        let fingerprint = scanner.fingerprint();
        let client = Client::trusting_only(
            trusted.as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let asked = |address: std::net::SocketAddr, request: &str| {
            let stream = TcpStream::connect(address)?;
            let mut tls = client
                .connect(
                    "localhost",
                    Uninterrupted::new(stream, Timeout::Answer.duration()),
                )
                .map_err(std::io::Error::other)?;
            tls.write_all(request.as_bytes())?;
            let mut answer = Vec::new();
            let _ = tls.read_to_end(&mut answer);
            Ok::<_, std::io::Error>(heard(&answer).status)
        };
        let post = "POST /eSCL/ScanJobs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        assert_eq!(asked(before, post).expect("asked before the move"), 201);
        // A connection the client keeps is ended by the move.
        let kept = TcpStream::connect(before).expect("a connection kept");
        scanner
            .moved_to("127.0.0.2:0".parse().expect("an address"))
            .expect("moved");
        let after = scanner.address().expect("an address");
        assert_eq!(after.ip().to_string(), "127.0.0.2");
        assert_eq!(
            scanner.base(),
            format!("https://localhost:{}/eSCL", after.port())
        );
        assert_eq!(scanner.certificate(), trusted, "the same key");
        assert_eq!(scanner.fingerprint(), fingerprint);
        let next = "GET /eSCL/ScanJobs/1/NextDocument HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        assert_eq!(
            asked(after, next).expect("asked after the move"),
            200,
            "its job kept"
        );
        assert!(
            asked(before, post).is_err(),
            "nothing answers as this scanner at its old address"
        );
        // Ended or never taken: nothing comes on it, and it ends.
        let mut rest = Vec::new();
        let _ = Uninterrupted::new(kept, Timeout::Answer.duration()).read_to_end(&mut rest);
        assert_eq!(rest, b"");
        assert_eq!(
            scanner.requests(),
            ["POST /eSCL/ScanJobs", "GET /eSCL/ScanJobs/1/NextDocument"],
            "nothing heard at the old address"
        );
        assert_eq!(scanner.settings_posted().len(), 1, "no job posted there");
    }

    #[test]
    fn an_address_of_no_card_of_the_machine_s_is_no_place_for_a_scanner() {
        // Requirement: a scanner that cannot listen where it is told is
        // not stood up, and one that cannot move stays where it was,
        // answering there (decision 0224). Technique: fault injection --
        // an address no card holds, to start at and to move to. Oracle:
        // the kernel's refusal to bind it, said as `Unbound` with the
        // address, and the scanner still answering at its old one.
        // TEST-NET-1 (RFC 5737): no card of any machine's has it, so the
        // kernel refuses to bind it.
        let nowhere: std::net::SocketAddr = "192.0.2.1:0".parse().expect("an address");
        let refused = Scanner::start_tls_at(nowhere, Device::lide_400(), Faults::default(), "x");
        let Err(Unstarted::Unbound { address, .. }) = refused else {
            panic!("bound where no card is: {refused:?}");
        };
        assert_eq!(address, nowhere);
        assert_eq!(
            Unstarted::Unbound {
                address,
                source: std::io::Error::from(std::io::ErrorKind::AddrNotAvailable),
            }
            .to_string(),
            "192.0.2.1:0 could not be listened on"
        );
        // Moved there, it stays where it was.
        let mut scanner = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
        let before = scanner.address().expect("an address");
        assert!(matches!(
            scanner.moved_to(nowhere),
            Err(Unstarted::Unbound { .. })
        ));
        assert_eq!(scanner.address().expect("an address"), before);
        assert_eq!(asked(&scanner, "GET", "/eSCL/ScannerStatus").status, 200);
    }

    #[test]
    fn a_name_no_certificate_can_hold_stands_up_no_scanner() {
        // Requirement: a scanner over TLS is stood up, or given another
        // key, only under a certificate for its name, and otherwise says
        // why (decision 0224). Technique: boundary -- a name one
        // character past what a certificate's common name holds. Oracle:
        // RFC 5280's ub-common-name of 64 characters, which OpenSSL holds
        // a certificate's to: `Uncertified`, naming the name, and nothing
        // presented in its place.
        let long = format!("{}.test", "s".repeat(60));
        let refused = Scanner::start_tls(Device::lide_400(), Faults::default(), &long);
        let Err(refusal) = refused else {
            panic!("certified a name of 65 characters");
        };
        assert_eq!(
            refusal.to_string(),
            format!("no key or certificate could be made for {long}")
        );
        assert!(matches!(refusal, Unstarted::Uncertified { ref name, .. } if *name == long));
    }

    #[test]
    fn a_log_waits_for_the_requests_beyond_those_read_and_ends_with_the_scanner() {
        // Requirement: whoever logs what a scanner hears is told each
        // request as it is heard, waiting for the scanner's word alone,
        // and its wait ends with the scanner (the test daemon's log of
        // each scanner, roadmap M22.96). Technique: state transition --
        // a request heard before the wait, one heard during it, the
        // scanner dropped with one unread and with none. Oracle: the
        // requests the scanner's client sent, in its order.
        let scanner = Scanner::start(Device::lide_400(), Faults::default()).expect("a scanner");
        let log = scanner.log();
        assert_eq!(asked(&scanner, "GET", "/eSCL/ScannerStatus").status, 200);
        assert_eq!(
            log.after(0, PATIENCE),
            Ok(Some(vec!["GET /eSCL/ScannerStatus".to_owned()]))
        );
        // One more, heard on another thread while this one waits for it.
        let waiting = std::thread::spawn({
            let log = log.clone();
            move || log.after(1, PATIENCE)
        });
        assert_eq!(
            asked(&scanner, "GET", "/eSCL/ScannerCapabilities").status,
            200
        );
        assert_eq!(
            waiting.join().expect("the waiting thread"),
            Ok(Some(vec!["GET /eSCL/ScannerCapabilities".to_owned()]))
        );
        // Dropped: what was heard and not read yet is still told, and then
        // nothing is waited for.
        assert_eq!(asked(&scanner, "GET", "/eSCL/ScannerStatus").status, 200);
        let waiting = std::thread::spawn({
            let log = log.clone();
            move || log.after(3, PATIENCE)
        });
        drop(scanner);
        assert_eq!(
            log.after(2, PATIENCE),
            Ok(Some(vec!["GET /eSCL/ScannerStatus".to_owned()]))
        );
        assert_eq!(waiting.join().expect("the waiting thread"), Ok(None));
        assert_eq!(log.after(3, PATIENCE), Ok(None));
    }

    #[test]
    fn a_cancel_held_is_answered_once_the_test_lets_it_go() {
        // Requirement: a scanner slow to say it stopped a job is
        // simulated -- the cancel heard, counted and done at once, its
        // answer held for the test's word (decision 0224, amended
        // 2026-12-23: another scan is Busy meanwhile). Technique: state
        // transition -- a cancel held, then let go. Oracle: the scanner's
        // count of cancels, which says it heard it, the job's state in its
        // status, and the client's answer, which comes only after.
        let scanner = Scanner::start(
            Device::lide_400(),
            Faults {
                held_delete: true,
                ..Faults::default()
            },
        )
        .expect("a scanner");
        assert_eq!(posted(&scanner, "").status, 201);
        let (told, answer) = std::sync::mpsc::channel();
        let cancelling = std::thread::spawn({
            let address = scanner.address().expect("an address");
            move || {
                let stream = TcpStream::connect(address).expect("a connection");
                let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
                stream
                    .write_all(b"DELETE /eSCL/ScanJobs/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .expect("written");
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).expect("an answer");
                told.send(heard(&answer).status).expect("told");
            }
        });
        assert!(scanner.wait_deleted(1, Timeout::Answer.duration()));
        let status = asked(&scanner, "GET", "/eSCL/ScannerStatus");
        assert!(String::from_utf8_lossy(&status.body).contains("JobCanceledByUser"));
        assert_eq!(
            answer.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty),
            "the cancel's answer is held"
        );
        scanner.let_go_of_cancels();
        assert_eq!(answer.recv_timeout(Timeout::Answer.duration()), Ok(200));
        cancelling.join().expect("the cancel's thread");
        // None is held from then on.
        assert_eq!(posted(&scanner, "").status, 201);
        assert_eq!(asked(&scanner, "DELETE", "/eSCL/ScanJobs/2").status, 200);
        assert_eq!(scanner.deleted(), 2);
    }

    #[test]
    fn a_scanner_waits_as_long_as_a_test_waits_for_an_answer() {
        // Requirement: nothing a test still waits for is ended under it by
        // the scanner's own bound (the simulator's patience). Technique:
        // partition, the one value. Oracle: atomos-testkit's
        // `Timeout::Answer`, the harness's category of a test's wait.
        assert_eq!(
            atomos_device_simulator::PATIENCE,
            Timeout::Answer.duration()
        );
    }

    #[test]
    fn over_ipp_over_usb_its_escl_is_the_device_s_own_server() {
        // Requirement: a scanner on IPP over USB is named as IPP over USB
        // names the device's own server, and is at no address (roadmap
        // M22.95). Technique: partition -- the carrier with no address.
        // Oracle: IPP over USB's `localhost`, with no port.
        let (bus, _interfaces) = Bus::attached(1, UsbFaults::default());
        let mut scanner = Scanner::over_usb(Device::lide_400(), Faults::default(), &bus);
        assert_eq!(scanner.base(), "http://localhost/eSCL");
        assert_eq!(scanner.address(), None);
        assert!(matches!(
            scanner.moved_to("127.0.0.2:0".parse().expect("an address")),
            Err(Unstarted::OverUsb { .. })
        ));
    }
}
