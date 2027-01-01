// SPDX-License-Identifier: Apache-2.0

//! An IPP Everywhere printer simulated (decision 0249): a [`Device`] -- its
//! name, its UUID, the formats, media, sides and colour modes it takes, its
//! state and why, whether it takes jobs -- answering IPP over HTTP/1.1,
//! plainly or over TLS, with the [`Faults`] real printers show switched on
//! as a test asks: busy before a job, an HTTP status in place of every
//! answer, an answer to another request, an answer cut off or no IPP at
//! all, a job aborted after it was taken, attributes it ignored and said
//! so, a printer that takes a connection and never says a word, answers
//! filled to a length a test names, and one request of an operation lost at
//! a point of its exchange a test names ([`Interruption`]) -- before the
//! printer read it, within its document, before the answer, after the
//! answer's head, within its body, with the printer's power, which forgets
//! every job, or with its link, after which it hears nothing.
//!
//! Test code, never shipped (CONTRIBUTING §7): the print's tests stand a
//! printer up in their own process on the loopback, and the test daemon
//! stands printers up in a test image, each at an address of its own
//! ([`Printer::start_at`]) -- the same printer, so that what the service is
//! tested against in-process is what it meets in QEMU. It is served as
//! every simulated device is, by the one device server
//! (`atomos-device-simulator`, [`DeviceServer`]), under a certificate of
//! its own for the name the test gives, which
//! [`Printer::presenting_another`] changes for one the client never saw --
//! an impostor at the printer's address.
//!
//! It reads and writes IPP by a code of its own, written from RFC 8010 and
//! 8011 apart from `atomos-ipp`'s, so that the printer and the client a
//! test holds to it cannot share a mistake. It answers what PWG 5100.14
//! asks a printer to: Get-Printer-Attributes, for every attribute or those
//! asked, with `media-col-database` a collection; Validate-Job, Print-Job,
//! and Create-Job followed by Send-Document -- one document a job, the
//! last -- a job's format and attributes held to what it supports;
//! Get-Job-Attributes, Get-Jobs and Cancel-Job. A printer of the time
//! before IPP Everywhere takes jobs by Print-Job alone
//! ([`Device::printing_only`]). A request it cannot read is answered
//! `client-error-bad-request`, one of a version it does not speak
//! `server-error-version-not-supported`, one for an address other than its
//! own `client-error-not-found`, and an operation it does not support
//! `server-error-operation-not-supported`. A job is taken as processing --
//! one Create-Job made is held, `job-incoming`, until its document comes,
//! and processed from then -- printed by the time it is next asked after, and aborted with
//! `document-format-error` where a document said to be a PDF does not open
//! as one. Every job's attributes and document are kept as sent.
//!
//! The address is `/ipp/print`, as IPP Everywhere printers name it. It
//! stops when it is dropped.
//!
//! ```
//! use atomos_ipp_simulator::{Device, Faults, Printer, UUID};
//!
//! let device = Device::office();
//! assert_eq!(device.uuid(), UUID);
//! let printer = Printer::start(device, Faults::default())?;
//! let port = printer.address().expect("a port of the loopback").port();
//! assert_eq!(printer.uri(), format!("ipp://localhost:{port}/ipp/print"));
//! assert!(printer.certificate().is_empty(), "plain HTTP presents no certificate");
//! assert!(printer.fingerprint().is_none());
//! assert!(printer.jobs().is_empty(), "no job before one is sent");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Fingerprint;
use atomos_device_simulator::port::Kept;
use atomos_device_simulator::{
    Answer, Cut, DeviceServer, DeviceState, LOOPBACK, Manner, Request, Unheard, Unstarted,
};

/// The printer's path.
const PATH: &str = "/ipp/print";

/// PWG Raster's media type (PWG 5102.4).
pub const PWG_RASTER: &str = "image/pwg-raster";

/// Apple Raster's media type, as Apple's `AirPrint` names it.
pub const APPLE_RASTER: &str = "image/urf";

/// IPP's number of the unit dots per inch (RFC 8010 section 3.9).
const DOTS_PER_INCH: u8 = 3;

/// The UUID a printer answers as unless a test gives it another
/// ([`Device::with_uuid`]).
pub const UUID: &str = "4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c81";

/// A printer as it behaves when nothing is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a trait of a printer of its own a test chooses, none a state of another's"
)]
pub struct Device {
    name: String,
    uuid: String,
    formats: Vec<String>,
    pwg_types: Vec<String>,
    media: Vec<String>,
    state: i32,
    reasons: Vec<String>,
    accepting: bool,
    chunked: bool,
    creating: bool,
    streaming: bool,
}

impl Device {
    /// An office's laser printer: `Office`, its UUID [`UUID`], taking PDF,
    /// PWG raster and JPEG, A4 and letter, on one side or both, in colour
    /// or not, 1 to 99 copies; idle, and taking jobs.
    #[must_use]
    pub fn office() -> Self {
        Self {
            name: "Office".to_owned(),
            uuid: UUID.to_owned(),
            formats: ["application/pdf", PWG_RASTER, "image/jpeg"]
                .map(str::to_owned)
                .to_vec(),
            pwg_types: ["black_1", "sgray_8", "srgb_8"].map(str::to_owned).to_vec(),
            media: ["iso_a4_210x297mm", "na_letter_8.5x11in"]
                .map(str::to_owned)
                .to_vec(),
            state: 3,
            reasons: vec!["none".to_owned()],
            accepting: true,
            chunked: false,
            creating: true,
            streaming: false,
        }
    }

    /// The printer, answering as `uuid` (its `printer-uuid`, as
    /// `urn:uuid:<uuid>`): one printer told apart from another.
    #[must_use]
    pub fn with_uuid(self, uuid: &str) -> Self {
        Self {
            uuid: uuid.to_owned(),
            ..self
        }
    }

    /// The UUID it answers as.
    #[must_use]
    pub fn uuid(&self) -> &str {
        &self.uuid
    }

    /// The printer, taking `formats` alone.
    #[must_use]
    pub fn with_formats(self, formats: &[&str]) -> Self {
        Self {
            formats: formats.iter().map(|format| (*format).to_owned()).collect(),
            ..self
        }
    }

    /// The printer, stating `types` alone of the PWG Raster it takes
    /// (`pwg-raster-document-type-supported`), where it takes PWG Raster:
    /// one that states only types atomos does not write, say.
    #[must_use]
    pub fn with_pwg_types(self, types: &[&str]) -> Self {
        Self {
            pwg_types: types.iter().map(|kind| (*kind).to_owned()).collect(),
            ..self
        }
    }

    /// The printer, stopped for `reasons`, taking no jobs.
    #[must_use]
    pub fn stopped(self, reasons: &[&str]) -> Self {
        Self {
            state: 5,
            reasons: reasons.iter().map(|reason| (*reason).to_owned()).collect(),
            accepting: false,
            ..self
        }
    }

    /// The printer, its answers sent in chunks.
    #[must_use]
    pub fn chunked(self) -> Self {
        Self {
            chunked: true,
            ..self
        }
    }

    /// The printer, taking jobs by Print-Job alone: Create-Job and
    /// Send-Document neither listed nor answered, as by a printer before
    /// IPP Everywhere, which requires them (PWG 5100.14 section 5.2).
    #[must_use]
    pub fn printing_only(self) -> Self {
        Self {
            creating: false,
            ..self
        }
    }

    /// The printer, beginning to print a job as its document comes, before
    /// it has it whole: a job whose document is lost half way has begun to
    /// be printed.
    #[must_use]
    pub fn streaming(self) -> Self {
        Self {
            streaming: true,
            ..self
        }
    }
}

/// One request of an operation lost at a point of its exchange, as by a
/// printer whose link or power fails in the middle of it, or refused as by
/// a busy printer: the first request of the operation after it is
/// switched on, and none after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interruption {
    /// The operation's code.
    pub operation: u16,
    /// Where its exchange is lost.
    pub at: Point,
}

/// Where in an exchange a request is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// Before the printer read the request's attributes: it takes nothing,
    /// and answers nothing.
    Request,
    /// Within the request's document: the printer has the attributes and
    /// half the document, then loses the connection -- the job aborted,
    /// `submission-interrupted`, begun to be printed where the printer
    /// prints as a document comes ([`Device::streaming`]). A request of no
    /// document is lost as at [`Point::Request`].
    Document,
    /// After the request's last byte, before its answer: the printer acted
    /// on the request whole, and answers nothing.
    Answer,
    /// After its answer's head: the head sent, nothing of its body.
    Head,
    /// Within its answer's body: half of it sent.
    Body,
    /// After the request's last byte, the printer's power lost: it acted on
    /// the request whole, then forgets every job and starts anew, and
    /// answers nothing.
    Power,
    /// After the request's last byte, the printer's link lost: it acted on
    /// the request whole, and from then on hears nothing -- each
    /// connection taken closed unanswered, as by the network between.
    Link,
    /// Before the printer acted on the request: answered
    /// `server-error-busy`, nothing taken.
    Busy,
    /// After the request's last byte, before its answer: the printer acted
    /// on the request whole, then a person at it cancelled its job
    /// (`job-canceled-at-device`), and it answers nothing.
    Operator,
    /// Within the request's body, as it still comes: the printer reads
    /// [`SENDING_CUT`] bytes of it, then closes the connection unanswered,
    /// having heard nothing of it -- a client still writing a long document
    /// fails to. The first request of its operation the printer is sent,
    /// whatever the order given; one such at most.
    Sending,
}

/// How much of a request's body a printer reads before it loses the
/// request at [`Point::Sending`]: past its operation's code and its
/// number, short of any document.
pub const SENDING_CUT: usize = 64;

/// What goes wrong, as real printers show it: nothing, by default.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each a fault of its own a test switches on, none a state of another's"
)]
pub struct Faults {
    /// How many times Print-Job is answered `server-error-busy` before a
    /// job is taken.
    pub busy_before_job: u32,
    /// The HTTP status every request is answered with in place of IPP: 401
    /// for a printer that asks for a password, 500 for one that failed.
    pub status: Option<u16>,
    /// Whether every answer repeats another request's number.
    pub other_request: bool,
    /// Whether every answer is cut off half way, its connection closed.
    pub cut: bool,
    /// Whether every answer is a web page, not IPP.
    pub not_ipp: bool,
    /// Whether every job is aborted once taken.
    pub abort: bool,
    /// Whether every job stays printing, however often it is asked after:
    /// a printer that never says a job is over.
    pub printing: bool,
    /// Whether every job's attributes are ignored, and said so.
    pub ignore: bool,
    /// Whether the printer takes each connection and never says a word.
    pub silent: bool,
    /// The length in bytes every answer is filled to, where it is shorter,
    /// with bytes after its attributes -- the document an answer may carry
    /// (RFC 8010 section 3.1.1): an answer as long as a client reads, or
    /// one byte longer.
    pub filled_to: Option<usize>,
    /// The requests lost in their exchanges: each the first of its
    /// operation after it is switched on, in the order given -- but one
    /// lost at [`Point::Sending`], the first of its operation at all.
    pub interrupted: Vec<Interruption>,
}

/// A job the printer took, as it was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Its number.
    pub id: i32,
    /// Its operation attributes, each by its name with its values as text.
    pub operation: Vec<(String, Vec<String>)>,
    /// Its job attributes, likewise.
    pub attributes: Vec<(String, Vec<String>)>,
    /// Its document, as sent.
    pub document: Vec<u8>,
    /// Its state, as IPP numbers it.
    pub state: i32,
    /// The printer's up time when it took the job.
    pub taken: i32,
    /// The printer's up time when it began to process the job, where it
    /// did: at once for a job of Print-Job, once its document came for one
    /// of Create-Job, and as it came where the printer prints as a document
    /// comes.
    pub processing: Option<i32>,
    /// The printer's up time when the job ended, where it did.
    pub ended: Option<i32>,
    /// Whether its document was lost half way ([`Point::Document`]).
    pub interrupted: bool,
    /// Whether a person at the printer cancelled it ([`Printer::cancel`]).
    pub at_device: bool,
    /// Whether the printer forgot it, its power lost ([`Point::Power`]):
    /// it no longer says a word of it.
    pub forgotten: bool,
}

impl Job {
    /// The values of its operation or job attribute `name`, as text.
    #[must_use]
    pub fn values(&self, name: &str) -> Option<&[String]> {
        self.operation
            .iter()
            .chain(&self.attributes)
            .find(|(named, _)| named == name)
            .map(|(_, values)| values.as_slice())
    }
}

/// A running printer, until it is dropped.
#[derive(Debug)]
pub struct Printer {
    served: DeviceServer<Shared>,
}

/// What the printer's answers and the test share.
#[derive(Debug)]
struct Shared {
    device: Device,
    faults: Faults,
    uri: String,
    jobs: Vec<Job>,
    operations: Vec<u16>,
    /// When it started, which its up time counts from.
    started: Instant,
    /// Whether its link is lost ([`Point::Link`]).
    cut_off: bool,
}

impl Printer {
    /// `device` served over plain HTTP on a port of the loopback, `faults`
    /// switched on.
    ///
    /// # Errors
    ///
    /// [`Unstarted::Unbound`] where no port of the loopback can be had.
    pub fn start(device: Device, faults: Faults) -> Result<Self, Unstarted> {
        Self::start_at(LOOPBACK, device, faults, None)
    }

    /// `device` served over TLS on a port of the loopback, under a
    /// certificate of its own for `name`, `faults` switched on.
    ///
    /// # Errors
    ///
    /// [`Unstarted`] where no key or certificate, or no port of the
    /// loopback, can be had.
    pub fn start_tls(device: Device, faults: Faults, name: &str) -> Result<Self, Unstarted> {
        Self::start_at(LOOPBACK, device, faults, Some(name))
    }

    /// `device` served at `address` -- port 0 one the kernel picks, read
    /// back -- over TLS under a certificate of its own for `name` where one
    /// is given, over plain HTTP otherwise, `faults` switched on: a printer
    /// on a network of a test's own, or of the test daemon's.
    ///
    /// # Errors
    ///
    /// [`Unstarted`] where no key or certificate can be had, or `address`
    /// cannot be listened on.
    pub fn start_at(
        address: SocketAddr,
        device: Device,
        mut faults: Faults,
        name: Option<&str>,
    ) -> Result<Self, Unstarted> {
        // Lost as its body comes, by the server before the printer hears
        // it: the operation's code is the body's third and fourth bytes
        // (RFC 8010 section 3.1.1).
        let sending = faults
            .interrupted
            .iter()
            .position(|interruption| interruption.at == Point::Sending)
            .map(|at| faults.interrupted.remove(at).operation);
        let manner = Manner {
            chunked: device.chunked,
            silent: faults.silent,
        };
        let shared = Shared {
            device,
            faults,
            uri: String::new(),
            jobs: Vec::new(),
            operations: Vec::new(),
            started: Instant::now(),
            cut_off: false,
        };
        let printer = Self {
            served: DeviceServer::start(address, shared, name, manner, answered)?,
        };
        let uri = printer.uri();
        let mut served = printer.served.locked();
        served.state.uri = uri;
        if let Some(operation) = sending {
            served.server.cutting(Cut {
                at: 2,
                bytes: operation.to_be_bytes().to_vec(),
                after: SENDING_CUT,
            });
        }
        drop(served);
        Ok(printer)
    }

    /// Where it listens: the address it was told, the port the kernel gave
    /// it.
    #[must_use]
    pub fn address(&self) -> Option<SocketAddr> {
        self.served.address()
    }

    /// The UUID it answers as ([`Device::with_uuid`]).
    #[must_use]
    pub fn uuid(&self) -> String {
        self.served.locked().state.device.uuid.clone()
    }

    /// Its IPP address: `ipps://localhost:<port>/ipp/print` on the
    /// loopback, `ipps://<address>/ipp/print` elsewhere, over TLS; `ipp://`
    /// otherwise.
    #[must_use]
    pub fn uri(&self) -> String {
        let scheme = if self.served.is_tls() { "ipps" } else { "ipp" };
        format!("{scheme}://{}{PATH}", self.served.authority())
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

    /// The printer, presenting another certificate from now on, for the
    /// same name, which no client was given: an impostor at its address.
    ///
    /// # Errors
    ///
    /// [`Unstarted::Plain`] over plain HTTP, and [`Unstarted::Uncertified`]
    /// where no key or certificate can be had: the printer then presents
    /// the one it did.
    pub fn presenting_another(&mut self) -> Result<(), Unstarted> {
        self.served.presenting_another()
    }

    /// The printer gone from its network, as one switched off: stopped,
    /// its port kept so that nobody answers where it was -- the kernel
    /// refuses a connection there -- and no other server is given it, for
    /// as long as what is returned is held
    /// (`atomos_device_simulator::port`).
    ///
    /// # Errors
    ///
    /// [`Unstarted::Unkept`] where its port could not be kept: the printer
    /// is stopped all the same.
    pub fn gone(self) -> Result<Kept, Unstarted> {
        self.served.gone()
    }

    /// The code of every operation asked so far, in the order it was.
    #[must_use]
    pub fn operations(&self) -> Vec<u16> {
        self.served.locked().state.operations.clone()
    }

    /// Every HTTP request heard so far, as its method and path.
    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.served.requests()
    }

    /// What the printer hears and the jobs it took, for whoever logs them
    /// on a thread of its own: read without the printer, and past it.
    #[must_use]
    pub fn log(&self) -> Log {
        Log(self.served.log())
    }

    /// Every job taken so far, the first first.
    #[must_use]
    pub fn jobs(&self) -> Vec<Job> {
        self.served.locked().state.jobs.clone()
    }

    /// The job `id` cancelled at the printer, as a person at it cancels
    /// one: `job-canceled-at-device` (RFC 8011 section 5.3.8).
    pub fn cancel(&self, id: i32) {
        let mut served = self.served.locked();
        let ended = up_time(&served.state);
        for job in served.state.jobs.iter_mut().filter(|job| job.id == id) {
            job.state = 7;
            job.ended = Some(ended);
            job.at_device = true;
        }
    }

    /// Whether `count` jobs were taken within `within`: the test waits for
    /// the printer's word, never in a loop of its own.
    #[must_use]
    pub fn wait_jobs(&self, count: usize, within: Duration) -> bool {
        self.served
            .wait_until(within, |held| held.state.jobs.len() >= count)
    }
}

/// What a printer hears, read on a thread of its own: [`Printer::log`].
#[derive(Debug, Clone)]
pub struct Log(atomos_device_simulator::Log<Shared>);

impl Log {
    /// The requests heard after the first `beyond`, as
    /// [`Printer::requests`] says them, waited for until there is one --
    /// none once the printer is dropped with nothing more heard: whoever
    /// logs what the printer hears waits for its word, never in a loop of
    /// its own, never past the printer, and never past `within`.
    ///
    /// # Errors
    ///
    /// [`Unheard`] where no request beyond the first `beyond` came within
    /// `within` and the printer stands: what was waited for, and what came.
    pub fn after(&self, beyond: usize, within: Duration) -> Result<Option<Vec<String>>, Unheard> {
        self.0.after(beyond, within)
    }

    /// Every job taken so far, the first first: a request is heard and
    /// answered under one lock, so that the job of a Print-Job that
    /// [`Log::after`] gave is among them.
    #[must_use]
    pub fn jobs(&self) -> Vec<Job> {
        self.0.locked().state.jobs.clone()
    }
}

/// The tags this printer reads and writes, from RFC 8010 section 3.5.
mod tag {
    /// `operation-attributes-tag`: the operation group opened.
    pub(super) const OPERATION: u8 = 0x01;
    /// `job-attributes-tag`: the job group opened.
    pub(super) const JOB: u8 = 0x02;
    /// `end-of-attributes-tag`: the attributes ended.
    pub(super) const END: u8 = 0x03;
    /// `printer-attributes-tag`: the printer group opened.
    pub(super) const PRINTER: u8 = 0x04;
    /// `unsupported-attributes-tag`: the unsupported group opened.
    pub(super) const UNSUPPORTED: u8 = 0x05;
    /// `no-value`: an out-of-band value, no octets.
    pub(super) const NO_VALUE: u8 = 0x13;
    /// `integer`: four octets, signed.
    pub(super) const INTEGER: u8 = 0x21;
    /// `boolean`: one octet, 0 or 1.
    pub(super) const BOOLEAN: u8 = 0x22;
    /// `enum`: four octets, signed.
    pub(super) const ENUM: u8 = 0x23;
    /// `resolution`: dots across, dots along, and the unit.
    pub(super) const RESOLUTION: u8 = 0x32;
    /// `rangeOfInteger`: a lower and an upper integer.
    pub(super) const RANGE: u8 = 0x33;
    /// `begCollection`: a collection opened.
    pub(super) const BEGIN: u8 = 0x34;
    /// `endCollection`: a collection closed.
    pub(super) const END_COLLECTION: u8 = 0x37;
    /// `textWithoutLanguage`: UTF-8 text.
    pub(super) const TEXT: u8 = 0x41;
    /// `nameWithoutLanguage`: a UTF-8 name.
    pub(super) const NAME: u8 = 0x42;
    /// `keyword`: printable ASCII.
    pub(super) const KEYWORD: u8 = 0x44;
    /// `uri`: printable ASCII.
    pub(super) const URI: u8 = 0x45;
    /// `charset`: printable ASCII.
    pub(super) const CHARSET: u8 = 0x47;
    /// `naturalLanguage`: printable ASCII.
    pub(super) const LANGUAGE: u8 = 0x48;
    /// `mimeMediaType`: printable ASCII.
    pub(super) const MIME: u8 = 0x49;
    /// `memberAttrName`: a collection's member named.
    pub(super) const MEMBER: u8 = 0x4A;
}

/// A request's attribute as this printer reads it: its group, its name,
/// and each value as its tag and octets.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Heard {
    group: u8,
    name: String,
    values: Vec<(u8, Vec<u8>)>,
}

/// A request read: its version's major and minor numbers, operation, number,
/// attributes and document.
#[derive(Debug)]
struct Asked {
    major: u8,
    minor: u8,
    operation: u16,
    request: u32,
    attributes: Vec<Heard>,
    document: Vec<u8>,
}

impl Asked {
    /// The values of the operation attribute `name`, as text.
    fn operation_values(&self, name: &str) -> Option<Vec<String>> {
        self.attributes
            .iter()
            .find(|heard| heard.group == tag::OPERATION && heard.name == name)
            .map(said)
    }
}

/// A heard attribute's values as text: a number in decimal, a boolean as
/// `true` or `false`, a string as it is, a collection as `{}`.
fn said(heard: &Heard) -> Vec<String> {
    heard
        .values
        .iter()
        .map(|(tag, octets)| match (*tag, octets.len()) {
            (tag::INTEGER | tag::ENUM, 4) => {
                i32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]).to_string()
            }
            (tag::BOOLEAN, 1) => (octets[0] != 0).to_string(),
            (tag::BEGIN, _) => "{}".to_owned(),
            _ => String::from_utf8_lossy(octets).into_owned(),
        })
        .collect()
}

/// The request `body` holds; none where it does not read as IPP.
fn asked(body: &[u8]) -> Option<Asked> {
    let mut at = 8;
    let header = body.get(..8)?;
    let mut attributes: Vec<Heard> = Vec::new();
    let mut group = None;
    let mut depth = 0_usize;
    // Whether the group has an attribute an additional value can belong to.
    let mut named = false;
    loop {
        let tag = *body.get(at)?;
        at += 1;
        if tag < 0x10 {
            if depth > 0 {
                return None;
            }
            if tag == tag::END {
                break;
            }
            group = Some(tag);
            named = false;
            continue;
        }
        let mut field = || {
            let length = usize::from(u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]));
            let octets = body.get(at + 2..at + 2 + length)?.to_vec();
            at += 2 + length;
            Some(octets)
        };
        let name = field()?;
        let octets = field()?;
        match tag {
            // A collection's members are read past: no request this
            // printer answers needs one.
            tag::BEGIN if depth > 0 => depth += 1,
            tag::END_COLLECTION | tag::MEMBER if depth == 0 => return None,
            tag::END_COLLECTION => depth -= 1,
            _ if depth > 0 => {}
            _ => {
                if tag == tag::BEGIN {
                    depth = 1;
                }
                if name.is_empty() {
                    if !named {
                        return None;
                    }
                    attributes.last_mut()?.values.push((tag, octets));
                } else {
                    named = true;
                    attributes.push(Heard {
                        group: group?,
                        name: String::from_utf8(name).ok()?,
                        values: vec![(tag, octets)],
                    });
                }
            }
        }
    }
    Some(Asked {
        major: header[0],
        minor: header[1],
        operation: u16::from_be_bytes([header[2], header[3]]),
        request: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
        attributes,
        document: body[at..].to_vec(),
    })
}

/// An answer's attributes as this printer writes them.
struct Written {
    bytes: Vec<u8>,
}

impl Written {
    /// An answer of `status` to request `request`, its operation group
    /// opened with the charset and language every answer names.
    fn answer(status: u16, request: u32) -> Self {
        let mut written = Self { bytes: vec![2, 0] };
        written.bytes.extend_from_slice(&status.to_be_bytes());
        written.bytes.extend_from_slice(&request.to_be_bytes());
        written.group(tag::OPERATION);
        written.value(tag::CHARSET, "attributes-charset", b"utf-8");
        written.value(tag::LANGUAGE, "attributes-natural-language", b"en");
        written
    }

    /// A group of `tag` opened.
    fn group(&mut self, tag: u8) {
        self.bytes.push(tag);
    }

    /// A value of `tag`, under `name` -- an additional value under none.
    fn value(&mut self, tag: u8, name: &str, octets: &[u8]) {
        self.bytes.push(tag);
        for part in [name.as_bytes(), octets] {
            // A field is at most what two octets count (RFC 8010 section
            // 3.1.1); one longer is cut there, so that the answer reads.
            let length = u16::try_from(part.len()).unwrap_or(u16::MAX);
            self.bytes.extend_from_slice(&length.to_be_bytes());
            self.bytes.extend_from_slice(&part[..usize::from(length)]);
        }
    }

    /// `name`'s values of one `tag`, each a string.
    fn strings(&mut self, tag: u8, name: &str, values: &[&str]) {
        for (index, value) in values.iter().enumerate() {
            self.value(tag, if index == 0 { name } else { "" }, value.as_bytes());
        }
    }

    /// `name`'s values of one numeric `tag`.
    fn numbers(&mut self, tag: u8, name: &str, values: &[i32]) {
        for (index, value) in values.iter().enumerate() {
            self.value(
                tag,
                if index == 0 { name } else { "" },
                &value.to_be_bytes(),
            );
        }
    }

    /// The answer ended.
    fn ended(mut self) -> Vec<u8> {
        self.bytes.push(tag::END);
        self.bytes
    }
}

/// What `request` is answered with by the printer `hosted` holds, which it
/// changes as a printer's state changes.
fn answered(hosted: &mut DeviceState<Shared>, request: &Request, _connection: u64) -> Answer {
    let held = &mut hosted.state;
    if held.cut_off {
        return dropped();
    }
    if let Some(status) = held.faults.status {
        return Answer::bare(status);
    }
    if request.path != PATH {
        return Answer::bare(404);
    }
    if request.method != "POST" {
        return Answer::bare(405);
    }
    if held.faults.not_ipp {
        return Answer::document("text/html", b"<html>Printer</html>".to_vec());
    }
    let mut point = None;
    let mut body = if let Some(mut asked) = asked(&request.body) {
        held.operations.push(asked.operation);
        let request = if held.faults.other_request {
            asked.request.wrapping_add(1)
        } else {
            asked.request
        };
        point = held
            .faults
            .interrupted
            .iter()
            .position(|interruption| interruption.operation == asked.operation)
            .map(|at| held.faults.interrupted.remove(at).at);
        if let Some(lost) = before(point, &mut asked, request) {
            return lost;
        }
        let kept = held.jobs.len();
        let mut body = operated(held, &asked, request);
        // The job the request is of: the one it names, or the one it made.
        let job = match asked.operation {
            0x0006 => asked
                .operation_values("job-id")
                .and_then(|values| values.first()?.parse::<i32>().ok()),
            _ => held.jobs.get(kept).map(|job| job.id),
        };
        if let Some(lost) = after(held, point, job) {
            return lost;
        }
        // Answered in the version it was asked in, where it speaks that
        // (RFC 8011 section 4.1.8).
        if matches!(asked.major, 1 | 2) {
            body[0] = asked.major;
            body[1] = asked.minor;
        }
        body
    } else {
        let request = request.body.get(4..8).map_or(0, |bytes| {
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        });
        Written::answer(0x0400, request).ended()
    };
    if let Some(length) = held.faults.filled_to {
        body.resize(length.max(body.len()), b'%');
    }
    // Cut off, the length said is the whole answer's; the rest never
    // comes.
    let cut = match point {
        Some(Point::Head) => Some(0),
        Some(Point::Body) => Some(body.len() / 2),
        _ => held.faults.cut.then_some(body.len() / 2),
    };
    Answer {
        cut,
        ..Answer::document("application/ipp", body)
    }
}

/// What a request lost at `point` before the printer acted on it is
/// answered with, where it is lost there: nothing before the printer read
/// it, or a busy printer's refusal; a document lost half way leaves
/// `asked` the half the printer has.
fn before(point: Option<Point>, asked: &mut Asked, request: u32) -> Option<Answer> {
    match point {
        Some(Point::Request) => Some(dropped()),
        Some(Point::Busy) => Some(Answer::document(
            "application/ipp",
            Written::answer(0x0507, request).ended(),
        )),
        Some(Point::Document) if asked.document.is_empty() => Some(dropped()),
        Some(Point::Document) => {
            let half = asked.document.len() / 2;
            asked.document.truncate(half);
            None
        }
        _ => None,
    }
}

/// What a request of the job `job`, acted on, lost at `point` after it
/// was, is answered with, where it is lost there: nothing -- its job
/// aborted where its document was lost half way, cancelled where a person
/// at the printer cancelled it, every job forgotten where the printer's
/// power was, nothing heard from then on where its link was.
fn after(held: &mut Shared, point: Option<Point>, job: Option<i32>) -> Option<Answer> {
    match point {
        Some(Point::Document) => interrupted(held, job),
        Some(Point::Operator) => {
            let ended = up_time(held);
            for kept in held.jobs.iter_mut().filter(|kept| Some(kept.id) == job) {
                kept.state = 7;
                kept.ended = Some(ended);
                kept.at_device = true;
            }
        }
        Some(Point::Link) => held.cut_off = true,
        Some(Point::Power) => {
            for job in &mut held.jobs {
                job.forgotten = true;
            }
            held.started = Instant::now();
        }
        Some(Point::Answer) => {}
        _ => return None,
    }
    Some(dropped())
}

/// No answer: the connection closed in its place.
fn dropped() -> Answer {
    Answer {
        dropped: true,
        ..Answer::bare(200)
    }
}

/// The job `id` -- a Print-Job made it, or a Send-Document sent it the
/// half of a document -- its connection lost: aborted, its document not
/// whole (RFC 8011 section 5.3.8, `submission-interrupted`), begun to be
/// printed where the printer prints as a document comes. A request refused
/// made no job, and none is aborted.
fn interrupted(held: &mut Shared, id: Option<i32>) {
    let (streaming, now) = (held.device.streaming, up_time(held));
    for job in held
        .jobs
        .iter_mut()
        .filter(|job| Some(job.id) == id && !job.forgotten && job.state < 7)
    {
        job.state = 8;
        job.interrupted = true;
        job.processing = streaming.then_some(job.processing.unwrap_or(now));
        job.ended = Some(now);
    }
}

/// The answer to `asked`, which repeats `request`.
fn operated(held: &mut Shared, asked: &Asked, request: u32) -> Vec<u8> {
    if !matches!(asked.major, 1 | 2) {
        return Written::answer(0x0503, request).ended();
    }
    // A request is numbered from 1 to 2^31 - 1 (RFC 8011 section 4.1.1).
    if !(1..=0x7FFF_FFFF).contains(&asked.request) {
        return Written::answer(0x0400, request).ended();
    }
    let opened = asked
        .attributes
        .iter()
        .take(2)
        .map(|heard| (heard.group, heard.name.as_str(), heard.values[0].0))
        .eq([
            (tag::OPERATION, "attributes-charset", tag::CHARSET),
            (tag::OPERATION, "attributes-natural-language", tag::LANGUAGE),
        ]);
    // The target third, and a job's number fourth where the operation
    // is a job's (RFC 8011 section 4.1.5).
    let at = |index: usize, name: &str| {
        asked
            .attributes
            .get(index)
            .is_some_and(|heard| heard.group == tag::OPERATION && heard.name == name)
    };
    let targeted = at(2, "printer-uri")
        && (!matches!(asked.operation, 0x0006 | 0x0008 | 0x0009) || at(3, "job-id"));
    if !opened || !targeted {
        return Written::answer(0x0400, request).ended();
    }
    // Third, as `targeted` found it, and another printer's where it names
    // another resource: a printer is reached by any of its names and
    // addresses, and judges the path alone, as CUPS's ippeveprinter does --
    // the path of a URI with an authority, read by atomos-uri's one reader
    // of URI references.
    let resource = |uri: &String| {
        atomos_uri::Reference::read(uri)
            .ok()
            .filter(|reference| reference.authority().is_some())
            .map(|reference| reference.path().to_owned())
    };
    let named = asked
        .operation_values("printer-uri")
        .map(|uris| uris.iter().map(resource).collect::<Vec<_>>());
    if named != Some(vec![Some(PATH.to_owned())]) {
        return Written::answer(0x0406, request).ended();
    }
    let creating = held.device.creating;
    match asked.operation {
        0x000B => described(held, asked, request),
        0x0002 | 0x0004 => job_asked(held, asked, request),
        0x0005 if creating => job_asked(held, asked, request),
        0x0006 if creating => document_sent(held, asked, request),
        0x0009 | 0x0008 => job_followed(held, asked, request),
        0x000A => jobs_listed(held, asked, request),
        _ => Written::answer(0x0501, request).ended(),
    }
}

/// The answer to Get-Printer-Attributes: every attribute, or those asked.
fn described(held: &Shared, asked: &Asked, request: u32) -> Vec<u8> {
    let wanted = asked
        .operation_values("requested-attributes")
        .unwrap_or_else(|| vec!["all".to_owned()]);
    let is_wanted = |name: &str| {
        wanted
            .iter()
            .any(|wanted| wanted == "all" || wanted == name)
    };
    let mut written = Written::answer(0, request);
    written.group(tag::PRINTER);
    for (name, tag, values) in description(held) {
        if is_wanted(name) {
            for (index, octets) in values.iter().enumerate() {
                written.value(tag, if index == 0 { name } else { "" }, octets);
            }
        }
    }
    // A4 and US Letter, in hundredths of a millimetre (PWG 5100.7).
    let sizes = [(21000_i32, 29700_i32), (21590, 27940)];
    if is_wanted("media-col-default") {
        media_size(&mut written, "media-col-default", sizes[0]);
    }
    if is_wanted("media-col-database") {
        for (index, size) in sizes.into_iter().enumerate() {
            media_size(
                &mut written,
                if index == 0 { "media-col-database" } else { "" },
                size,
            );
        }
    }
    written.ended()
}

/// A `media-col` of the size `(x, y)` alone written under `name` -- an
/// additional value under none.
fn media_size(written: &mut Written, name: &str, (x, y): (i32, i32)) {
    written.value(tag::BEGIN, name, b"");
    written.value(tag::MEMBER, "", b"media-size");
    written.value(tag::BEGIN, "", b"");
    for (member, dimension) in [("x-dimension", x), ("y-dimension", y)] {
        written.value(tag::MEMBER, "", member.as_bytes());
        written.value(tag::INTEGER, "", &dimension.to_be_bytes());
    }
    written.value(tag::END_COLLECTION, "", b"");
    written.value(tag::END_COLLECTION, "", b"");
}

/// Each of `values`' octets.
fn strings<S: AsRef<str>>(values: &[S]) -> Vec<Vec<u8>> {
    values
        .iter()
        .map(|value| value.as_ref().as_bytes().to_vec())
        .collect()
}

/// The printer's attributes but its collections: each by its name, its
/// tag and its values' octets.
fn description(held: &Shared) -> Vec<(&'static str, u8, Vec<Vec<u8>>)> {
    let device = &held.device;
    let numbers = |values: &[i32]| -> Vec<Vec<u8>> {
        values
            .iter()
            .map(|value| value.to_be_bytes().to_vec())
            .collect()
    };
    let secure = if held.uri.starts_with("ipps:") {
        "tls"
    } else {
        "none"
    };
    let mut copies = 1_i32.to_be_bytes().to_vec();
    copies.extend_from_slice(&99_i32.to_be_bytes());
    let sides = ["one-sided", "two-sided-long-edge", "two-sided-short-edge"];
    let modes = ["auto", "color", "monochrome"];
    let honoured = ["copies", "media", "media-col", "print-color-mode", "sides"];
    let uuid = format!("urn:uuid:{}", device.uuid);
    let mut description = vec![
        (
            "printer-uri-supported",
            tag::URI,
            strings(std::slice::from_ref(&held.uri)),
        ),
        ("uri-security-supported", tag::KEYWORD, strings(&[secure])),
        (
            "uri-authentication-supported",
            tag::KEYWORD,
            strings(&["none"]),
        ),
        (
            "printer-name",
            tag::NAME,
            strings(std::slice::from_ref(&device.name)),
        ),
        (
            "printer-info",
            tag::TEXT,
            strings(&["The office's printer"]),
        ),
        ("printer-location", tag::TEXT, strings(&["Room 2.14"])),
        (
            "printer-make-and-model",
            tag::TEXT,
            strings(&["Simulated Laser 1"]),
        ),
        ("printer-uuid", tag::URI, strings(&[&uuid])),
        ("printer-state", tag::ENUM, numbers(&[device.state])),
        (
            "printer-state-reasons",
            tag::KEYWORD,
            strings(&device.reasons),
        ),
        (
            "printer-is-accepting-jobs",
            tag::BOOLEAN,
            vec![vec![u8::from(device.accepting)]],
        ),
        (
            "ipp-versions-supported",
            tag::KEYWORD,
            strings(&["1.1", "2.0"]),
        ),
        (
            "operations-supported",
            tag::ENUM,
            numbers(offered(device.creating)),
        ),
        ("charset-supported", tag::CHARSET, strings(&["utf-8"])),
        (
            "document-format-supported",
            tag::MIME,
            strings(&device.formats),
        ),
        ("media-supported", tag::KEYWORD, strings(&device.media)),
        ("media-default", tag::KEYWORD, strings(&device.media[..1])),
        ("sides-supported", tag::KEYWORD, strings(&sides)),
        ("sides-default", tag::KEYWORD, strings(&["one-sided"])),
        ("print-color-mode-supported", tag::KEYWORD, strings(&modes)),
        ("print-color-mode-default", tag::KEYWORD, strings(&["auto"])),
        ("copies-supported", tag::RANGE, vec![copies]),
        (
            "job-creation-attributes-supported",
            tag::KEYWORD,
            strings(&honoured),
        ),
        (
            "ipp-features-supported",
            tag::KEYWORD,
            strings(&["ipp-everywhere"]),
        ),
    ];
    description.extend(rasters(device));
    description.extend(configured(held));
    if device.creating {
        description.extend(creating());
    }
    description
}

/// The operations a printer offers: Print-Job, Validate-Job, Cancel-Job,
/// Get-Job-Attributes, Get-Jobs and Get-Printer-Attributes, and Create-Job
/// and Send-Document where it is `creating`.
fn offered(creating: bool) -> &'static [i32] {
    if creating {
        &[0x02, 0x04, 0x05, 0x06, 0x08, 0x09, 0x0A, 0x0B]
    } else {
        &[0x02, 0x04, 0x08, 0x09, 0x0A, 0x0B]
    }
}

/// What a printer of Create-Job must say besides: how long a job created
/// waits for its document, and what becomes of it then (RFC 8011 section
/// 5.4.31, PWG 5100.13 section 6.5.19) -- 60 seconds, then aborted -- and
/// that a job holds one document.
fn creating() -> [(&'static str, u8, Vec<Vec<u8>>); 3] {
    [
        (
            "multiple-operation-time-out",
            tag::INTEGER,
            vec![60_i32.to_be_bytes().to_vec()],
        ),
        (
            "multiple-operation-time-out-action",
            tag::KEYWORD,
            vec![b"abort-job".to_vec()],
        ),
        (
            "multiple-document-jobs-supported",
            tag::BOOLEAN,
            vec![vec![0]],
        ),
    ]
}

/// What `device` says of each raster among the formats it takes, as an IPP
/// Everywhere printer says it (PWG 5100.14 section 5.6): 300 dots per inch,
/// its types -- grey and colour of eight bits and black of one, unless it
/// is told others -- and the Apple Raster abilities `AirPrint` names.
fn rasters(device: &Device) -> Vec<(&'static str, u8, Vec<Vec<u8>>)> {
    let formats = &device.formats;
    let strings = |values: &[&str]| -> Vec<Vec<u8>> {
        values
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect()
    };
    let takes = |format: &str| formats.iter().any(|taken| taken == format);
    let mut said = Vec::new();
    if takes(PWG_RASTER) {
        let mut resolution = 300_i32.to_be_bytes().to_vec();
        resolution.extend_from_slice(&300_i32.to_be_bytes());
        resolution.push(DOTS_PER_INCH);
        said.extend([
            (
                "pwg-raster-document-type-supported",
                tag::KEYWORD,
                device
                    .pwg_types
                    .iter()
                    .map(|kind| kind.as_bytes().to_vec())
                    .collect(),
            ),
            (
                "pwg-raster-document-resolution-supported",
                tag::RESOLUTION,
                vec![resolution],
            ),
            (
                "pwg-raster-document-sheet-back",
                tag::KEYWORD,
                strings(&["normal"]),
            ),
        ]);
    }
    if takes(APPLE_RASTER) {
        said.push((
            "urf-supported",
            tag::KEYWORD,
            strings(&["CP1", "RS300", "SRGB24", "W8"]),
        ));
    }
    said
}

/// The printer's attributes RFC 8011 and CUPS's ipptool ask of every
/// printer besides: what it is configured for, its pages, its up time and
/// its queue.
fn configured(held: &Shared) -> Vec<(&'static str, u8, Vec<Vec<u8>>)> {
    let strings = |values: &[&str]| -> Vec<Vec<u8>> {
        values
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect()
    };
    let numbers = |value: i32| vec![value.to_be_bytes().to_vec()];
    let more_info = held
        .uri
        .strip_suffix(PATH)
        .map_or_else(String::new, |address| {
            format!("{}/", address.replacen("ipp", "http", 1))
        });
    let queued = held
        .jobs
        .iter()
        .filter(|job| job.state < 7 && !job.forgotten)
        .count();
    vec![
        ("charset-configured", tag::CHARSET, strings(&["utf-8"])),
        (
            "natural-language-configured",
            tag::LANGUAGE,
            strings(&["en"]),
        ),
        (
            "generated-natural-language-supported",
            tag::LANGUAGE,
            strings(&["en"]),
        ),
        ("compression-supported", tag::KEYWORD, strings(&["none"])),
        (
            "document-format-default",
            tag::MIME,
            strings(&["application/octet-stream"]),
        ),
        // Its own pages, on its own port, as a printer serves them.
        ("printer-more-info", tag::URI, strings(&[&more_info])),
        ("printer-up-time", tag::INTEGER, numbers(up_time(held))),
        (
            "queued-job-count",
            tag::INTEGER,
            numbers(i32::try_from(queued).unwrap_or(i32::MAX)),
        ),
        (
            "pdl-override-supported",
            tag::KEYWORD,
            strings(&["attempted"]),
        ),
    ]
}

/// The answer to Validate-Job, Print-Job or Create-Job: the job's format
/// -- Create-Job names none, its document's being Send-Document's -- and
/// attributes held to what the printer supports, and a job taken for
/// Print-Job, made to wait for its document for Create-Job.
fn job_asked(held: &mut Shared, asked: &Asked, request: u32) -> Vec<u8> {
    let format = asked
        .operation_values("document-format")
        .and_then(|values| values.into_iter().next())
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    if asked.operation != 0x0005 && !held.device.formats.contains(&format) {
        return Written::answer(0x040A, request).ended();
    }
    if !held.device.accepting {
        return Written::answer(0x0506, request).ended();
    }
    let job_attributes: Vec<&Heard> = asked
        .attributes
        .iter()
        .filter(|heard| heard.group == tag::JOB)
        .collect();
    let unsupported: Vec<&Heard> = job_attributes
        .iter()
        .copied()
        .filter(|heard| held.faults.ignore || !supported(&held.device, heard))
        .collect();
    let status = u16::from(!unsupported.is_empty());
    if matches!(asked.operation, 0x0002 | 0x0005) && held.faults.busy_before_job > 0 {
        held.faults.busy_before_job -= 1;
        return Written::answer(0x0507, request).ended();
    }
    let mut written = Written::answer(status, request);
    if !unsupported.is_empty() {
        written.group(tag::UNSUPPORTED);
        for heard in &unsupported {
            for (index, (tag, octets)) in heard.values.iter().enumerate() {
                let name = if index == 0 { heard.name.as_str() } else { "" };
                written.value(*tag, name, octets);
            }
        }
    }
    if asked.operation == 0x0004 {
        return written.ended();
    }
    let id = i32::try_from(held.jobs.len() + 1).unwrap_or(i32::MAX);
    let state = if asked.operation == 0x0005 {
        4
    } else if format == "application/pdf" && !asked.document.starts_with(b"%PDF-") {
        8
    } else {
        5
    };
    let taken = up_time(held);
    held.jobs.push(Job {
        id,
        operation: asked
            .attributes
            .iter()
            .filter(|heard| heard.group == tag::OPERATION)
            .map(|heard| (heard.name.clone(), said(heard)))
            .collect(),
        attributes: job_attributes
            .iter()
            .map(|heard| (heard.name.clone(), said(heard)))
            .collect(),
        document: asked.document.clone(),
        state,
        taken,
        processing: (state != 4).then_some(taken),
        ended: (state >= 7).then_some(taken),
        interrupted: false,
        at_device: false,
        forgotten: false,
    });
    job_group(&mut written, held, &held.jobs[held.jobs.len() - 1]);
    written.ended()
}

/// The answer to Send-Document: the document of a job Create-Job made, one
/// a job and the last (`multiple-document-jobs-supported` false), its
/// format held to what the printer takes; the job processed from then.
fn document_sent(held: &mut Shared, asked: &Asked, request: u32) -> Vec<u8> {
    let Some(index) = job_index(held, asked) else {
        return Written::answer(0x0406, request).ended();
    };
    if held.jobs[index].state != 4 {
        return Written::answer(0x0404, request).ended();
    }
    // RFC 8011 section 4.3.1: a Send-Document says whether its document is
    // the last; a job of the printer holds one, the last.
    match asked.operation_values("last-document").as_deref() {
        Some([last]) if last == "true" => {}
        None => return Written::answer(0x0400, request).ended(),
        Some(_) => return Written::answer(0x0509, request).ended(),
    }
    let format = asked
        .operation_values("document-format")
        .and_then(|values| values.into_iter().next())
        .unwrap_or_else(|| "application/octet-stream".to_owned());
    if !held.device.formats.contains(&format) {
        return Written::answer(0x040A, request).ended();
    }
    let now = up_time(held);
    let job = &mut held.jobs[index];
    job.document.clone_from(&asked.document);
    job.operation.extend(
        asked
            .attributes
            .iter()
            .filter(|heard| heard.group == tag::OPERATION && heard.name == "document-format")
            .map(|heard| (heard.name.clone(), said(heard))),
    );
    job.state = if format == "application/pdf" && !asked.document.starts_with(b"%PDF-") {
        job.ended = Some(now);
        8
    } else {
        5
    };
    job.processing = Some(now);
    let mut written = Written::answer(0, request);
    job_group(&mut written, held, &held.jobs[index]);
    written.ended()
}

/// The index of the job the request names by `job-id`, among those the
/// printer has not forgotten.
fn job_index(held: &Shared, asked: &Asked) -> Option<usize> {
    asked
        .operation_values("job-id")
        .and_then(|values| values.first()?.parse::<usize>().ok())
        .and_then(|id| id.checked_sub(1))
        .filter(|index| held.jobs.get(*index).is_some_and(|job| !job.forgotten))
}

/// Whether the printer supports the job attribute `heard` as sent.
fn supported(device: &Device, heard: &Heard) -> bool {
    let values = said(heard);
    match heard.name.as_str() {
        "copies" => values.iter().all(|copies| {
            copies
                .parse::<i32>()
                .is_ok_and(|copies| (1..=99).contains(&copies))
        }),
        "sides" => values.iter().all(|value| {
            ["one-sided", "two-sided-long-edge", "two-sided-short-edge"].contains(&value.as_str())
        }),
        "print-color-mode" => values
            .iter()
            .all(|value| ["auto", "color", "monochrome"].contains(&value.as_str())),
        "media" => values.iter().all(|value| device.media.contains(value)),
        _ => false,
    }
}

/// The answer to Get-Job-Attributes or Cancel-Job for the job the request
/// names: printed or aborted by the time it is next asked after, and
/// cancelled where it is not over yet.
fn job_followed(held: &mut Shared, asked: &Asked, request: u32) -> Vec<u8> {
    let Some(index) = job_index(held, asked) else {
        return Written::answer(0x0406, request).ended();
    };
    let (abort, printing) = (held.faults.abort, held.faults.printing);
    let up_time = up_time(held);
    let job = &mut held.jobs[index];
    if asked.operation == 0x0008 {
        if job.state >= 7 {
            return Written::answer(0x0404, request).ended();
        }
        job.state = 7;
        job.ended = Some(up_time);
        return Written::answer(0, request).ended();
    }
    if job.state == 5 && !printing {
        job.state = if abort { 8 } else { 9 };
        job.ended = Some(up_time);
    }
    let mut written = Written::answer(0, request);
    job_group(&mut written, held, &held.jobs[index]);
    written.ended()
}

/// The answer to Get-Jobs: the jobs not yet over, or those over where
/// `which-jobs` asks for the completed; each its number and URI alone where
/// the request names no attributes, all it says of a job where it names any
/// (RFC 8011 section 4.2.6).
fn jobs_listed(held: &Shared, asked: &Asked, request: u32) -> Vec<u8> {
    let completed = asked
        .operation_values("which-jobs")
        .is_some_and(|which| which.iter().any(|which| which == "completed"));
    let named = asked.operation_values("requested-attributes").is_some();
    // The jobs of the user the request names alone, where it asks for its
    // own.
    let user = asked
        .operation_values("my-jobs")
        .is_some_and(|mine| mine.iter().any(|mine| mine == "true"))
        .then(|| asked.operation_values("requesting-user-name"))
        .flatten();
    let mut written = Written::answer(0, request);
    for job in held
        .jobs
        .iter()
        .filter(|job| (job.state >= 7) == completed && !job.forgotten)
        .filter(|job| {
            user.as_deref()
                .is_none_or(|user| job.values("requesting-user-name") == Some(user))
        })
    {
        if named {
            job_group(&mut written, held, job);
        } else {
            written.group(tag::JOB);
            written.numbers(tag::INTEGER, "job-id", &[job.id]);
            written.strings(tag::URI, "job-uri", &[&format!("{}/{}", held.uri, job.id)]);
        }
    }
    written.ended()
}

/// `job`'s group, as the printer says it, at the printer of `uri`.
fn job_group(written: &mut Written, held: &Shared, job: &Job) {
    let uri = &held.uri;
    let reasons: &[&str] = match job.state {
        _ if job.interrupted => &["submission-interrupted"],
        4 => &["job-incoming", "job-data-insufficient"],
        5 => &["job-printing"],
        7 if job.at_device => &["job-canceled-at-device"],
        7 => &["job-canceled-by-user"],
        8 => &["document-format-error"],
        _ => &["job-completed-successfully"],
    };
    written.group(tag::JOB);
    written.numbers(tag::INTEGER, "job-id", &[job.id]);
    written.strings(tag::URI, "job-uri", &[&format!("{uri}/{}", job.id)]);
    written.numbers(tag::ENUM, "job-state", &[job.state]);
    written.strings(tag::KEYWORD, "job-state-reasons", reasons);
    // Its impressions known once it is done, `no-value` until then (RFC
    // 8010 section 3.5.2), as CUPS's ipptool holds a printer to.
    if job.state == 9 {
        written.numbers(tag::INTEGER, "job-impressions-completed", &[1]);
    } else {
        written.value(tag::NO_VALUE, "job-impressions-completed", b"");
    }
    let named = |name: &str, otherwise: &'static str| {
        job.values(name)
            .and_then(|values| values.first().cloned())
            .unwrap_or_else(|| otherwise.to_owned())
    };
    written.strings(tag::URI, "job-printer-uri", &[uri]);
    written.strings(tag::NAME, "job-name", &[&named("job-name", "Untitled")]);
    written.strings(
        tag::NAME,
        "job-originating-user-name",
        &[&named("requesting-user-name", "anonymous")],
    );
    // Its times in the printer's up time (RFC 8011 section 5.3.14).
    written.numbers(tag::INTEGER, "time-at-creation", &[job.taken]);
    match job.processing {
        Some(processing) => written.numbers(tag::INTEGER, "time-at-processing", &[processing]),
        None => written.value(tag::NO_VALUE, "time-at-processing", b""),
    }
    match job.ended {
        Some(ended) => written.numbers(tag::INTEGER, "time-at-completed", &[ended]),
        None => written.value(tag::NO_VALUE, "time-at-completed", b""),
    }
    written.numbers(tag::INTEGER, "job-printer-up-time", &[up_time(held)]);
}

/// The printer's up time: seconds since it started, one at least (RFC
/// 8011 section 5.4.29).
fn up_time(held: &Shared) -> i32 {
    i32::try_from(held.started.elapsed().as_secs())
        .unwrap_or(i32::MAX)
        .max(1)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_http::{Head as _, Limits, Request, RequestLine, Response};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Device, Faults, Interruption, Point, Printer, UUID, Unstarted, Written, asked, tag,
    };

    /// A request of `operation` for `uri`: its operation group opened as
    /// every request's is, `more` after it, and `document`.
    fn request(operation: u16, uri: &str, more: &[(u8, &str, &[u8])], document: &[u8]) -> Vec<u8> {
        let mut written = Written::answer(operation, 9);
        written.value(tag::URI, "printer-uri", uri.as_bytes());
        for (tag, name, octets) in more {
            if *tag < 0x10 {
                written.group(*tag);
            } else {
                written.value(*tag, name, octets);
            }
        }
        let mut bytes = written.ended();
        bytes.extend_from_slice(document);
        bytes
    }

    /// `body` posted to `path` of the plain `printer`, the request written
    /// by atomos-http: the answer's head, read by the one reader of heads,
    /// and its body.
    fn posted(
        printer: &Printer,
        path: &str,
        method: &str,
        body: &[u8],
    ) -> (Option<Response>, Vec<u8>) {
        let stream = TcpStream::connect(printer.served.address().expect("an address"))
            .expect("a connection");
        let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
        let mut sent = Request::new(RequestLine::new(method, path).expect("a request line"))
            .with("Host", "localhost")
            .and_then(|request| request.with("Content-Type", "application/ipp"))
            .and_then(|request| request.with("Content-Length", body.len().to_string()))
            .and_then(|request| request.with("Connection", "close"))
            .expect("a request's fields")
            .written();
        sent.extend_from_slice(body);
        stream.write_all(&sent).expect("written");
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        match Response::read(&answer, &Limits::STANDARD).expect("a head that reads") {
            Some(read) => (Some(read.head), answer[read.length..].to_vec()),
            None => (None, answer),
        }
    }

    /// The status and the reason phrase of the answer's head `head`, none
    /// where no whole head was answered.
    fn said(head: Option<&Response>) -> Option<(u16, &[u8])> {
        head.map(|head| (head.status(), head.line().reason()))
    }

    /// What [`said`] reads of the head the simulator answers a request it
    /// took with: 200 and its own reason phrase.
    const TAKEN: Option<(u16, &[u8])> = Some((200, b"Said"));

    /// The IPP status of `answer`.
    fn status(answer: &[u8]) -> u16 {
        u16::from_be_bytes([answer[2], answer[3]])
    }

    /// Verifies: M0.454 (a printer that stops answering is answered by nobody
    /// at its address while a test asks (M12.72)). Technique: state transition
    /// -- answering, gone. Oracle: tcp(7): a port bound and listened on by
    /// nobody is answered with a reset (`ECONNREFUSED`), and the port kept is
    /// the printer's, as its URI names it.
    #[test]
    fn a_printer_gone_is_refused_where_it_was_while_its_port_is_kept() {
        let printer = Printer::start(Device::office(), Faults::default()).expect("a printer");
        let uri = printer.uri();
        let kept = printer.gone().expect("its port kept");
        assert_eq!(
            uri,
            format!("ipp://localhost:{}/ipp/print", kept.address().port())
        );
        assert_eq!(
            TcpStream::connect(kept.address())
                .map(drop)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::ConnectionRefused)
        );
    }

    #[test]
    fn requests_it_cannot_take_are_answered_as_a_printer_answers_them() {
        let printer = Printer::start(Device::office(), Faults::default()).expect("a printer");
        let uri = printer.uri();
        let ipp = |body: &[u8]| posted(&printer, "/ipp/print", "POST", body).1;
        assert_eq!(
            status(&ipp(b"\x02\x00\x00\x0b\x00\x00\x00\x05\x01")),
            0x0400
        );
        assert_eq!(
            &ipp(b"\x02\x00\x00\x0b\x00\x00\x00\x05\x01")[4..8],
            [0, 0, 0, 5]
        );
        assert_eq!(status(&ipp(b"\x02")), 0x0400);
        let mut version = request(0x000B, &uri, &[], b"");
        version[0] = 3;
        assert_eq!(status(&ipp(&version)), 0x0503);
        // Another resource is another printer; another name or address of
        // this one's resource is this printer.
        assert_eq!(
            status(&ipp(&request(
                0x000B,
                "ipp://localhost/ipp/elsewhere",
                &[],
                b""
            ))),
            0x0406
        );
        assert_eq!(
            status(&ipp(&request(
                0x000B,
                "ipps://127.0.0.1:631/ipp/print",
                &[],
                b""
            ))),
            0x0000
        );
        // An IPv6 literal, read as one, is another address of it; a path
        // without an authority, or a URI that is none, names no printer.
        for (other, answered) in [
            ("ipps://[::1]:631/ipp/print", 0x0000),
            ("/ipp/print", 0x0406),
            ("ipps://[::1:631/ipp/print", 0x0406),
        ] {
            assert_eq!(
                status(&ipp(&request(0x000B, other, &[], b""))),
                answered,
                "{other}"
            );
        }
        assert_eq!(status(&ipp(&request(0x0010, &uri, &[], b""))), 0x0501);
        let mut unaddressed = Written::answer(0x000B, 9).ended();
        assert_eq!(status(&ipp(&unaddressed)), 0x0400);
        unaddressed = vec![2, 0, 0, 0x0B, 0, 0, 0, 9, tag::OPERATION];
        unaddressed.extend_from_slice(&request(0x000B, &uri, &[], b"")[9..]);
        unaddressed[9] = tag::KEYWORD;
        assert_eq!(status(&ipp(&unaddressed)), 0x0400);
        // Each refusal's status and the simulator's own reason phrase.
        for (path, method, refused) in [("/elsewhere", "POST", 404), ("/ipp/print", "GET", 405)] {
            let (head, _) = posted(&printer, path, method, b"");
            assert_eq!(
                said(head.as_ref()),
                Some((refused, &b"Said"[..])),
                "{method} {path}"
            );
        }
        assert_eq!(printer.requests().len(), 14);
        assert_eq!(
            printer.operations(),
            [
                0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x000B, 0x0010, 0x000B, 0x000B
            ]
        );
    }

    #[test]
    fn a_request_s_collections_are_read_past_and_broken_ones_refused() {
        let printer = Printer::start(Device::office(), Faults::default()).expect("a printer");
        let uri = printer.uri();
        let ipp = |body: &[u8]| posted(&printer, "/ipp/print", "POST", body).1;
        let collection: [(u8, &str, &[u8]); 9] = [
            (tag::JOB, "", b""),
            (tag::BEGIN, "media-col", b""),
            (tag::MEMBER, "", b"media-size"),
            (tag::BEGIN, "", b""),
            (tag::MEMBER, "", b"x-dimension"),
            (tag::INTEGER, "", &21000_i32.to_be_bytes()),
            (tag::END_COLLECTION, "", b""),
            (tag::END_COLLECTION, "", b""),
            (tag::KEYWORD, "sides", b"one-sided"),
        ];
        let mut more = collection.to_vec();
        more.insert(1, (tag::MIME, "document-format", b"application/pdf"));
        more.swap(0, 1);
        let answer = ipp(&request(0x0004, &uri, &more, b""));
        assert_eq!(
            status(&answer),
            0x0001,
            "media-col is no attribute it honours"
        );
        // A member outside a collection, an end without a beginning, and a
        // group begun inside a collection: no request.
        for broken in [
            vec![(tag::MEMBER, "", &b"m"[..])],
            vec![(tag::END_COLLECTION, "", &b""[..])],
            vec![(tag::BEGIN, "c", &b""[..]), (tag::JOB, "", &b""[..])],
            vec![(tag::JOB, "", &b""[..]), (tag::KEYWORD, "", &b"v"[..])],
        ] {
            let mut body = request(0x000B, &uri, &[], b"");
            body.pop();
            for (tag, name, octets) in broken {
                let mut written = Written { bytes: Vec::new() };
                if tag < 0x10 {
                    written.group(tag);
                } else {
                    written.value(tag, name, octets);
                }
                body.extend(written.bytes);
            }
            body.push(tag::END);
            assert_eq!(asked(&body).map(|asked| asked.operation), None);
        }
    }

    #[test]
    fn it_says_every_attribute_or_those_asked_and_jobs_by_their_numbers() {
        assert_ne!(Device::office().chunked(), Device::office());
        let printer = Printer::start(Device::office(), Faults::default()).expect("a printer");
        let uri = printer.uri();
        let ipp = |body: &[u8]| posted(&printer, "/ipp/print", "POST", body).1;
        let all = ipp(&request(0x000B, &uri, &[], b""));
        let text = String::from_utf8_lossy(&all);
        for name in [
            "printer-uri-supported",
            "media-col-database",
            "x-dimension",
            "copies-supported",
            "ipp-everywhere",
            "uri-security-supported",
        ] {
            assert!(text.contains(name), "{name}");
        }
        assert!(text.contains("none"), "plain IPP is no TLS");
        let asked = ipp(&request(
            0x000B,
            &uri,
            &[(tag::KEYWORD, "requested-attributes", b"printer-name")],
            b"",
        ));
        let text = String::from_utf8_lossy(&asked);
        assert!(text.contains("Office"));
        assert!(!text.contains("media-col-database"));
        for operation in [0x0009, 0x0008] {
            assert_eq!(
                status(&ipp(&request(
                    operation,
                    &uri,
                    &[(tag::INTEGER, "job-id", &1_i32.to_be_bytes())],
                    b"",
                ))),
                0x0406
            );
        }
        let pdf = (tag::MIME, "document-format", &b"application/pdf"[..]);
        let wrong: [(u8, &str, &[u8]); 6] = [
            pdf,
            (tag::JOB, "", b""),
            (tag::INTEGER, "copies", &100_i32.to_be_bytes()),
            (tag::KEYWORD, "sides", b"three-sided"),
            (tag::KEYWORD, "print-color-mode", b"sepia"),
            (tag::KEYWORD, "media", b"a0"),
        ];
        let answer = ipp(&request(0x0002, &uri, &wrong, b"%PDF-1.7"));
        assert_eq!(status(&answer), 0x0001);
        assert_eq!(
            printer.jobs()[0].values("copies"),
            Some(&["100".to_owned()][..])
        );
        assert_eq!(
            printer.jobs()[0].values("media"),
            Some(&["a0".to_owned()][..])
        );
        assert_eq!(printer.jobs()[0].values("job-name"), None);
        // No format named: application/octet-stream, which it does not take.
        assert_eq!(status(&ipp(&request(0x0002, &uri, &[], b""))), 0x040A);
        let cancel = |id: i32| {
            status(&ipp(&request(
                0x0008,
                &uri,
                &[(tag::INTEGER, "job-id", &id.to_be_bytes())],
                b"",
            )))
        };
        // A job's number elsewhere than fourth names no target.
        let misplaced = [
            (tag::NAME, "requesting-user-name", &b"person"[..]),
            (tag::INTEGER, "job-id", &1_i32.to_be_bytes()[..]),
        ];
        assert_eq!(
            status(&ipp(&request(0x0008, &uri, &misplaced, b""))),
            0x0400
        );
        assert_eq!(cancel(1), 0);
        assert_eq!(cancel(1), 0x0404);
        assert!(printer.wait_jobs(1, Timeout::Answer.duration()));
        assert_eq!(printer.jobs()[0].state, 7);
    }

    /// Verifies: RFC 8011 sections 4.1.1 and 4.2.6 (a request numbered 0
    /// refused; Get-Jobs listing the jobs not over or the completed, each
    /// by its number and URI where no attribute is named, and a user's own
    /// where it asks for them), and the fault of a printer that never says
    /// a job is over. Technique: equivalence partitioning. Oracle: the
    /// RFC's statuses and attributes.
    #[test]
    fn it_lists_its_jobs_and_refuses_a_request_numbered_zero() {
        let printer = Printer::start(
            Device::office(),
            Faults {
                printing: true,
                ..Faults::default()
            },
        )
        .expect("a printer");
        let uri = printer.uri();
        let ipp = |body: &[u8]| posted(&printer, "/ipp/print", "POST", body).1;
        let mut unnumbered = request(0x000B, &uri, &[], b"");
        unnumbered[4..8].copy_from_slice(&[0; 4]);
        assert_eq!(status(&ipp(&unnumbered)), 0x0400);
        let submitted = [
            (tag::MIME, "document-format", &b"application/pdf"[..]),
            (tag::NAME, "requesting-user-name", &b"person"[..]),
        ];
        assert_eq!(
            status(&ipp(&request(0x0002, &uri, &submitted, b"%PDF-1.7"))),
            0
        );
        let job = [(tag::INTEGER, "job-id", &1_i32.to_be_bytes()[..])];
        // Asked after, it stays printing.
        let asked = ipp(&request(0x0009, &uri, &job, b""));
        assert!(String::from_utf8_lossy(&asked).contains("job-printing"));
        assert_eq!(printer.jobs()[0].state, 5);
        assert_eq!(printer.jobs()[0].ended, None);
        let listed = |more: &[(u8, &str, &[u8])]| {
            String::from_utf8_lossy(&ipp(&request(0x000A, &uri, more, b""))).into_owned()
        };
        let pending = listed(&[]);
        assert!(pending.contains("job-uri"), "{pending}");
        assert!(!pending.contains("job-state"), "{pending}");
        let named = listed(&[(tag::KEYWORD, "requested-attributes", b"all")]);
        for name in [
            "job-state",
            "job-name",
            "Untitled",
            "person",
            "time-at-completed",
        ] {
            assert!(named.contains(name), "{name}: {named}");
        }
        let mine = |user: &[u8]| {
            listed(&[
                (tag::BOOLEAN, "my-jobs", &[1]),
                (tag::NAME, "requesting-user-name", user),
            ])
        };
        assert!(mine(b"person").contains("job-uri"));
        assert!(!mine(b"another").contains("job-uri"));
        let completed = [(tag::KEYWORD, "which-jobs", &b"completed"[..])];
        assert!(!listed(&completed).contains("job-uri"));
        // Cancelled, it is over, and listed among the completed.
        assert_eq!(status(&ipp(&request(0x0008, &uri, &job, b""))), 0);
        assert!(printer.jobs()[0].ended.is_some());
        assert!(listed(&completed).contains("job-uri"));
        assert!(!listed(&[]).contains("job-uri"));
    }

    /// The job group's state of `answer`, read past its attributes: the
    /// first `job-state` it holds.
    fn job_state(answer: &[u8]) -> Option<i32> {
        let at = answer
            .windows(9)
            .position(|window| window == b"job-state")?;
        let value = answer.get(at + 11..at + 15)?;
        Some(i32::from_be_bytes([value[0], value[1], value[2], value[3]]))
    }

    /// Verifies: RFC 8011 sections 4.2.4 and 4.3.1, PWG 5100.14 section
    /// 5.2 (a job created waits, `job-incoming`, for its one document,
    /// the last, of a format it takes, `application/octet-stream` where it
    /// says none -- a Send-Document that says not whether its document is
    /// the last refused as a bad request -- and is
    /// processed once it has it; a
    /// printer of Create-Job says how long it waits; one of Print-Job alone
    /// lists neither and answers neither). Technique: state transition,
    /// created -> processing, and each refusal of a document. Oracle: the
    /// RFC's statuses and states.
    #[test]
    fn a_job_created_waits_for_its_one_document_and_a_printer_of_print_job_alone_has_none() {
        let printer = Printer::start(Device::office(), Faults::default()).expect("a printer");
        let uri = printer.uri();
        let ipp = |body: &[u8]| posted(&printer, "/ipp/print", "POST", body).1;
        let described =
            String::from_utf8_lossy(&ipp(&request(0x000B, &uri, &[], b""))).into_owned();
        for name in [
            "multiple-operation-time-out",
            "abort-job",
            "multiple-document-jobs-supported",
        ] {
            assert!(described.contains(name), "{name}");
        }
        let created = ipp(&request(
            0x0005,
            &uri,
            &[(tag::NAME, "requesting-user-name", b"person")],
            b"",
        ));
        assert_eq!(status(&created), 0);
        assert_eq!(job_state(&created), Some(4));
        assert!(String::from_utf8_lossy(&created).contains("job-incoming"));
        assert_eq!(printer.jobs()[0].processing, None);
        let send = |last: &[u8], format: &[u8], document: &[u8], id: i32| {
            status(&ipp(&request(
                0x0006,
                &uri,
                &[
                    (tag::INTEGER, "job-id", &id.to_be_bytes()),
                    (tag::BOOLEAN, "last-document", last),
                    (tag::MIME, "document-format", format),
                ],
                document,
            )))
        };
        assert_eq!(send(&[0], b"application/pdf", b"%PDF-1.7", 1), 0x0509);
        let unsaid = request(
            0x0006,
            &uri,
            &[(tag::INTEGER, "job-id", &1_i32.to_be_bytes())],
            b"%PDF-1.7",
        );
        assert_eq!(status(&ipp(&unsaid)), 0x0400);
        assert_eq!(send(&[1], b"text/plain", b"%PDF-1.7", 1), 0x040A);
        assert_eq!(send(&[1], b"application/pdf", b"%PDF-1.7", 2), 0x0406);
        assert_eq!(send(&[1], b"application/pdf", b"%PDF-1.7", 1), 0);
        assert_eq!(printer.jobs()[0].document, b"%PDF-1.7");
        assert_eq!(printer.jobs()[0].state, 5);
        assert!(printer.jobs()[0].processing.is_some());
        assert_eq!(send(&[1], b"application/pdf", b"%PDF-1.7", 1), 0x0404);
        // A document said to be a PDF that is none: aborted.
        assert_eq!(status(&ipp(&request(0x0005, &uri, &[], b""))), 0);
        assert_eq!(send(&[1], b"application/pdf", b"plain", 2), 0);
        assert_eq!(printer.jobs()[1].state, 8);
        // A document whose format is not said is of
        // `application/octet-stream`, which the printer does not take.
        assert_eq!(status(&ipp(&request(0x0005, &uri, &[], b""))), 0);
        let unformatted = request(
            0x0006,
            &uri,
            &[
                (tag::INTEGER, "job-id", &3_i32.to_be_bytes()),
                (tag::BOOLEAN, "last-document", &[1]),
            ],
            b"%PDF-1.7",
        );
        assert_eq!(status(&ipp(&unformatted)), 0x040A);
        let plain =
            Printer::start(Device::office().printing_only(), Faults::default()).expect("a printer");
        let uri = plain.uri();
        let ipp = |body: &[u8]| posted(&plain, "/ipp/print", "POST", body).1;
        let described =
            String::from_utf8_lossy(&ipp(&request(0x000B, &uri, &[], b""))).into_owned();
        assert!(!described.contains("multiple-operation-time-out"));
        assert_eq!(status(&ipp(&request(0x0005, &uri, &[], b""))), 0x0501);
        assert_eq!(plain.jobs(), []);
    }

    /// Verifies: M12.122 (the simulator's lost exchanges): at each point
    /// of a Print-Job's exchange, what the printer took and what reached
    /// the client -- nothing before it read the request; a job aborted,
    /// `submission-interrupted`, half its document, begun where it prints
    /// as a document comes; the job whole and no answer, a head alone, half
    /// a body; every job forgotten with its power; nothing heard after its
    /// link; the job whole, cancelled by a person at the printer, and no
    /// answer; nothing heard of a request lost as its body came.
    /// Technique: fault injection, every point. Oracle: RFC 8011
    /// section 5.3.8, and the bytes the client read.
    #[test]
    fn a_request_is_lost_at_each_point_of_its_exchange_once() {
        let document = b"%PDF-1.7 and the rest of it";
        for (device, at) in [
            (Device::office(), Point::Request),
            (Device::office(), Point::Document),
            (Device::office().streaming(), Point::Document),
            (Device::office(), Point::Answer),
            (Device::office(), Point::Head),
            (Device::office(), Point::Body),
            (Device::office(), Point::Power),
            (Device::office(), Point::Link),
            (Device::office(), Point::Busy),
            (Device::office(), Point::Operator),
            (Device::office(), Point::Sending),
        ] {
            let printer = Printer::start(
                device.clone(),
                Faults {
                    interrupted: vec![Interruption {
                        operation: 0x0002,
                        at,
                    }],
                    ..Faults::default()
                },
            )
            .expect("a printer");
            let uri = printer.uri();
            let ipp = |body: &[u8]| posted(&printer, "/ipp/print", "POST", body);
            let pdf = [(tag::MIME, "document-format", &b"application/pdf"[..])];
            let (line, body) = ipp(&request(0x0002, &uri, &pdf, document));
            let jobs = printer.jobs();
            match at {
                Point::Request => {
                    assert!(line.is_none(), "{at:?}");
                    assert_eq!(jobs, []);
                }
                Point::Document => {
                    assert!(line.is_none(), "{at:?}");
                    assert_eq!(jobs[0].state, 8);
                    assert!(jobs[0].interrupted);
                    assert_eq!(jobs[0].document, document[..document.len() / 2]);
                    assert_eq!(
                        jobs[0].processing.is_some(),
                        device == Device::office().streaming()
                    );
                }
                Point::Answer | Point::Link => {
                    assert!(line.is_none(), "{at:?}");
                    assert_eq!(jobs[0].document, document);
                    assert_eq!(jobs[0].state, 5);
                }
                Point::Head => {
                    assert_eq!(said(line.as_ref()), TAKEN);
                    assert_eq!(body, b"");
                    assert_eq!(jobs[0].state, 5);
                }
                Point::Busy => {
                    assert_eq!(status(&body), 0x0507);
                    assert_eq!(jobs, []);
                }
                Point::Sending => {
                    assert!(line.is_none(), "{at:?}");
                    assert_eq!(jobs, []);
                    assert_eq!(printer.operations(), Vec::<u16>::new());
                }
                Point::Operator => {
                    assert!(line.is_none(), "{at:?}");
                    assert_eq!(jobs[0].document, document);
                    assert_eq!((jobs[0].state, jobs[0].at_device), (7, true));
                }
                Point::Body => {
                    assert_eq!(said(line.as_ref()), TAKEN);
                    // Half an answer: no whole message.
                    assert!(!body.is_empty(), "{at:?}");
                    assert!(asked(&body).is_none(), "{body:?}");
                    assert_eq!(jobs[0].state, 5);
                }
                Point::Power => {
                    assert!(line.is_none(), "{at:?}");
                    assert!(jobs[0].forgotten);
                    let job = [(tag::INTEGER, "job-id", &1_i32.to_be_bytes()[..])];
                    assert_eq!(status(&ipp(&request(0x0009, &uri, &job, b"")).1), 0x0406);
                    let listed = ipp(&request(
                        0x000A,
                        &uri,
                        &[(tag::KEYWORD, "which-jobs", b"completed")],
                        b"",
                    ))
                    .1;
                    assert!(!String::from_utf8_lossy(&listed).contains("job-uri"));
                }
            }
            // Lost once: the next is answered -- but by a printer whose link
            // is lost, which hears nothing more.
            let (line, _) = ipp(&request(0x000B, &uri, &[], b""));
            let answered = at != Point::Link;
            assert_eq!(said(line.as_ref()) == TAKEN, answered, "{at:?}: {line:?}");
            let (line, _) = ipp(&request(0x0002, &uri, &pdf, document));
            assert_eq!(said(line.as_ref()) == TAKEN, answered, "{at:?}: {line:?}");
        }
    }

    /// Verifies: M12.122 (the simulator's lost exchanges of a job
    /// created): a Create-Job lost within its document -- it has none --
    /// is lost before the printer read it; a Send-Document lost within its
    /// document leaves its job aborted with half of it; one refused as by a
    /// busy printer takes nothing; several lost in the order given, each
    /// once; a job a person at the printer cancels says so; and a Print-Job
    /// refused, lost within its document, aborts no job taken before.
    /// Technique:
    /// fault injection. Oracle: RFC 8011 sections 5.3.8 and 13.1.5.8, and
    /// the jobs kept.
    #[test]
    fn a_created_job_s_requests_are_lost_and_refused_as_switched_on() {
        let printer = Printer::start(
            Device::office(),
            Faults {
                interrupted: vec![
                    Interruption {
                        operation: 0x0005,
                        at: Point::Document,
                    },
                    Interruption {
                        operation: 0x0006,
                        at: Point::Busy,
                    },
                    Interruption {
                        operation: 0x0006,
                        at: Point::Document,
                    },
                    Interruption {
                        operation: 0x0006,
                        at: Point::Operator,
                    },
                    Interruption {
                        operation: 0x0002,
                        at: Point::Document,
                    },
                ],
                ..Faults::default()
            },
        )
        .expect("a printer");
        let uri = printer.uri();
        let ipp = |body: &[u8]| posted(&printer, "/ipp/print", "POST", body);
        let create = || ipp(&request(0x0005, &uri, &[], b""));
        assert!(create().0.is_none());
        assert_eq!(printer.jobs(), []);
        assert_eq!(status(&create().1), 0);
        let send_to = |id: i32| {
            ipp(&request(
                0x0006,
                &uri,
                &[
                    (tag::INTEGER, "job-id", &id.to_be_bytes()),
                    (tag::BOOLEAN, "last-document", &[1]),
                    (tag::MIME, "document-format", b"application/pdf"),
                ],
                b"%PDF-1.7 whole",
            ))
        };
        let send = || send_to(1);
        assert_eq!(status(&send().1), 0x0507);
        assert_eq!(printer.jobs()[0].state, 4);
        assert!(send().0.is_none());
        let job = &printer.jobs()[0];
        assert_eq!((job.state, job.interrupted), (8, true));
        assert_eq!(job.document, b"%PDF-1.");
        assert_eq!(job.processing, None);
        let asked = ipp(&request(
            0x0009,
            &uri,
            &[(tag::INTEGER, "job-id", &1_i32.to_be_bytes())],
            b"",
        ))
        .1;
        assert!(String::from_utf8_lossy(&asked).contains("submission-interrupted"));
        // Each lost once: the next is answered.
        assert_eq!(status(&create().1), 0);
        printer.cancel(2);
        let asked = ipp(&request(
            0x0009,
            &uri,
            &[(tag::INTEGER, "job-id", &2_i32.to_be_bytes())],
            b"",
        ))
        .1;
        assert!(String::from_utf8_lossy(&asked).contains("job-canceled-at-device"));
        assert!(printer.jobs()[1].at_device);
        // A document whose job a person at the printer cancels before the
        // answer: taken whole, the job cancelled there, nothing answered.
        assert_eq!(status(&create().1), 0);
        assert!(send_to(3).0.is_none());
        let job = &printer.jobs()[2];
        assert_eq!((job.state, job.at_device), (7, true));
        assert_eq!(job.document, b"%PDF-1.7 whole");
        // A Print-Job refused makes no job: lost within its document, it
        // aborts none of those taken before.
        let png = [(tag::MIME, "document-format", &b"image/png"[..])];
        assert!(ipp(&request(0x0002, &uri, &png, b"\x89PNG")).0.is_none());
        let states: Vec<i32> = printer.jobs().iter().map(|job| job.state).collect();
        assert_eq!(states, [8, 7, 7]);
    }

    /// Verifies: decision 0249 (a printer told apart by the UUID it
    /// answers as, stood up at the address it is told -- the test daemon's
    /// printers each at one of their own -- and its key changed for
    /// another over TLS alone). Technique: equivalence partitioning (plain,
    /// TLS). Oracle: the UUID given, the address told and the port the
    /// kernel gave, and the device server's refusal of a plain device's
    /// key.
    #[test]
    fn a_printer_answers_as_the_uuid_it_is_given_at_the_address_it_is_told() {
        let other = "00000000-0000-4000-8000-000000000002";
        assert_eq!(Device::office().uuid(), UUID);
        assert_eq!(Device::office().with_uuid(other).uuid(), other);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let mut plain = Printer::start_at(
            address,
            Device::office().with_uuid(other),
            Faults::default(),
            None,
        )
        .expect("a printer");
        let bound = plain.address().expect("an address");
        assert_eq!(bound.ip(), address.ip());
        assert_ne!(bound.port(), 0);
        assert_eq!(plain.uuid(), other);
        let uri = plain.uri();
        assert_eq!(uri, format!("ipp://localhost:{}/ipp/print", bound.port()));
        let asked = [(tag::KEYWORD, "requested-attributes", &b"printer-uuid"[..])];
        let answer = posted(
            &plain,
            "/ipp/print",
            "POST",
            &request(0x000B, &uri, &asked, b""),
        )
        .1;
        let text = String::from_utf8_lossy(&answer);
        assert!(text.contains(&format!("urn:uuid:{other}")), "{text}");
        assert!(!text.contains(UUID), "{text}");
        assert!(matches!(plain.presenting_another(), Err(Unstarted::Plain)));
        assert_eq!(plain.fingerprint(), None);

        let mut tls = Printer::start_at(
            address,
            Device::office(),
            Faults::default(),
            Some("localhost"),
        )
        .expect("a printer");
        assert!(tls.uri().starts_with("ipps://localhost:"), "{}", tls.uri());
        assert_eq!(tls.uuid(), UUID);
        let confirmed = tls.fingerprint().expect("a key");
        tls.presenting_another().expect("another key");
        assert_ne!(tls.fingerprint(), Some(confirmed));
        assert!(tls.fingerprint().is_some());
    }

    /// Verifies: decision 0249 (the test daemon logs what its printers hear
    /// on a thread of its own, waiting on the printer's word: a Print-Job
    /// the log gives has its job taken, and the log outlives the printer).
    /// Technique: state transition -- a request heard, the printer dropped.
    /// Oracle: the request's method and path, and the document as sent.
    #[test]
    fn a_log_gives_each_request_heard_and_the_job_a_print_job_left() {
        let printer = Printer::start(Device::office(), Faults::default()).expect("a printer");
        let log = printer.log();
        let watching = std::thread::spawn(move || {
            let heard = log.after(0, Timeout::Answer.duration());
            (heard, log.jobs())
        });
        let uri = printer.uri();
        let pdf = [(tag::MIME, "document-format", &b"application/pdf"[..])];
        let print_job = request(0x0002, &uri, &pdf, b"%PDF-1.7");
        assert_eq!(
            status(&posted(&printer, "/ipp/print", "POST", &print_job).1),
            0
        );
        let (heard, jobs) = watching.join().expect("the log's thread");
        assert_eq!(heard, Ok(Some(vec!["POST /ipp/print".to_owned()])));
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].document, b"%PDF-1.7");
        let log = printer.log();
        drop(printer);
        assert_eq!(log.after(1, Timeout::Answer.duration()), Ok(None));
        assert_eq!(log.jobs().len(), 1);
    }
}
