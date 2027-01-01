// SPDX-License-Identifier: Apache-2.0

//! `print PRINTER FILE`, `job PRINTER JOB` and `printers`, as their tree
//! reads them ([`atomos_testd::command_line`]): the file printed through
//! the machine's print service, as an app of the person's prints it, a job
//! of the service's asked after once, and the printers the service lists,
//! as an app's dialog lists them; each answer said as one JSON object on a
//! line, `at` beside it as [`crate::behind`] has it.
//!
//! `print` sends the file as a PDF (`application/pdf`) in one Print-Job to
//! the printer `PRINTER` of the service,
//! `ipp://localhost/printers/PRINTER`, at its socket [`SOCKET`], and says
//! the answer: it does not follow the job. `job` sends one
//! Get-Job-Attributes for the job `JOB` to the same printer and says the
//! answer. `printers` sends one CUPS-Get-Printers, as libcups lists a
//! machine's printers, to the service itself (`/`) and says each printer
//! the answer lists: its name, its state and whether it accepts jobs --
//! what the service lists to its caller. Each request is IPP over HTTP/1.1
//! (RFC 8010 section 4), a `POST` of its own connection: its head written
//! by atomos-http's writer of heads, its body by atomos-ipp's own writer of
//! messages. No `requesting-user-name` is sent: the service names its
//! caller by the kernel's word alone. A test that waits for a job's end
//! waits for the service's journal line of it and then asks once, with
//! `job`: no pause of the app's stands for the event.
//!
//! What is said of an answer: its status and status message, and the job
//! as the answer has it -- its number, state, reasons, message and
//! impressions -- and whether it was over. A refusal is said as any other
//! answer: what the request came to is the test's to judge, and the program
//! fails only where no conversation could be had -- no file, no service, an
//! answer that is no HTTP or no IPP, or none within [`PATIENCE`].

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_arguments::{Invocation, Unreadable};
use atomos_cryptography::tls::Uninterrupted;
use atomos_http::{Head as _, Limits, Request, RequestLine, Response};
use atomos_ipp::job::Job;
use atomos_ipp::message::{Attribute, Group, Message, Tag, Value};
use atomos_ipp::operation::Operation;
use atomos_ipp::status::Status;
use atomos_json::{Value as Json, json};
use atomos_testd::values::{JobId, Printer};

use crate::behind::{failed, monotonic, said_of, stamped};

/// The print service's socket.
pub(crate) const SOCKET: &str = "/run/atomos-printd/ipp";

/// How long an answer, or its next bytes, is waited for: longer than the
/// service takes to ask a printer that does not answer, so that what ends
/// a print is the service's word.
pub(crate) const PATIENCE: Duration = Duration::from_secs(120);

/// The longest head of an answer taken.
const LONGEST_HEAD: usize = 16 * 1024;

/// The format the file is sent as.
const PDF: &str = "application/pdf";

/// What one `print` asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    /// The printer, by its name in the service's directory.
    pub(crate) printer: String,
    /// The file to print.
    pub(crate) file: PathBuf,
}

impl Asked {
    /// What `invocation`, of `print`, asks.
    ///
    /// # Errors
    ///
    /// A value of a type the tree does not read it as.
    pub(crate) fn of(invocation: &Invocation) -> Result<Self, Unreadable> {
        use crate::program::one;

        let Printer(printer) = one(invocation, 0)?;
        Ok(Self {
            printer,
            file: one(invocation, 1)?,
        })
    }
}

/// What one `job` asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AskedAfter {
    /// The printer, by its name in the service's directory.
    pub(crate) printer: String,
    /// The job's number, as the service gave it (RFC 8011 section 5.3.2:
    /// 1 to 2^31 - 1).
    pub(crate) job: i32,
}

impl AskedAfter {
    /// What `invocation`, of `job`, asks.
    ///
    /// # Errors
    ///
    /// A value of a type the tree does not read it as.
    pub(crate) fn of(invocation: &Invocation) -> Result<Self, Unreadable> {
        use crate::program::one;

        let Printer(printer) = one(invocation, 0)?;
        let JobId(job) = one(invocation, 1)?;
        Ok(Self { printer, job })
    }
}

/// What a request came to: the answer the service gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// The printer.
    pub(crate) printer: String,
    /// The answer's status.
    pub(crate) status: Status,
    /// The answer's status message, where it said one.
    pub(crate) message: Option<String>,
    /// The job, as the answer says it, where it says one.
    pub(crate) job: Option<Job>,
}

impl Outcome {
    /// The line that says it.
    pub(crate) fn line(&self) -> Json {
        let job = self.job.as_ref();
        json!({
            "printer": self.printer,
            "status": self.status.word(),
            "code": format!("0x{:04x}", self.status.0),
            "statusMessage": self.message,
            "job": job.map(|job| job.id),
            "state": job.map(|job| job.state.word()),
            "reasons": job.map(|job| job.reasons.clone()),
            "jobMessage": job.and_then(|job| job.message.clone()),
            "impressions": job.and_then(|job| job.impressions),
            "over": job.is_some_and(|job| job.state.is_over()),
        })
    }
}

/// `print`: the file `asked` names printed to its printer through the
/// service at [`SOCKET`], and the answer said on `out`.
///
/// # Errors
///
/// What [`print_at`] fails with.
pub(crate) fn print(asked: &Asked, out: &mut impl Write) -> Result<(), String> {
    print_at(Path::new(SOCKET), asked, out)
}

/// [`print`], through the service at `socket`.
///
/// # Errors
///
/// A file that could not be read, what [`printed`] fails with, and an
/// outcome that could not be said.
fn print_at(socket: &Path, asked: &Asked, out: &mut impl Write) -> Result<(), String> {
    let document = std::fs::read(&asked.file).map_err(failed(asked.file.display()))?;
    let outcome = printed(
        &mut || UnixStream::connect(socket),
        &asked.printer,
        document,
    )
    .map_err(|why| format!("{}: {why}", socket.display()))?;
    said(&outcome, out)
}

/// `job`: the job `asked` names asked after once at its printer of the
/// service at [`SOCKET`], and the answer said on `out`.
///
/// # Errors
///
/// What [`job_at`] fails with.
pub(crate) fn job(asked: &AskedAfter, out: &mut impl Write) -> Result<(), String> {
    job_at(Path::new(SOCKET), asked, out)
}

/// [`job`], through the service at `socket`.
///
/// # Errors
///
/// What [`asked_after`] fails with, and an outcome that could not be said.
fn job_at(socket: &Path, asked: &AskedAfter, out: &mut impl Write) -> Result<(), String> {
    let outcome = asked_after(
        &mut || UnixStream::connect(socket),
        &asked.printer,
        asked.job,
    )
    .map_err(|why| format!("{}: {why}", socket.display()))?;
    said(&outcome, out)
}

/// CUPS-Get-Printers, CUPS's own operation, which libcups lists a
/// machine's printers by: atomos-ipp names the operations of a printer
/// alone.
const CUPS_GET_PRINTERS: u16 = 0x4002;

/// A printer as a listing says it: its name, its state as IPP numbers it
/// (RFC 8011 section 5.4.12), and whether it accepts jobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    /// Its name in the service's directory.
    pub(crate) printer: String,
    /// Its `printer-state`, where the listing says one.
    pub(crate) state: Option<i32>,
    /// Its `printer-is-accepting-jobs`, where the listing says it.
    pub(crate) accepting: Option<bool>,
}

/// What a listing came to: the answer's status and status message, and
/// every printer it lists, in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listing {
    /// The answer's status.
    pub(crate) status: Status,
    /// The answer's status message, where it said one.
    pub(crate) message: Option<String>,
    /// Each printer the answer lists.
    pub(crate) printers: Vec<Listed>,
}

impl Listing {
    /// The line that says it.
    pub(crate) fn line(&self) -> Json {
        json!({
            "status": self.status.word(),
            "code": format!("0x{:04x}", self.status.0),
            "statusMessage": self.message,
            "listed": self
                .printers
                .iter()
                .map(|listed| json!({
                    "printer": listed.printer,
                    "state": listed.state,
                    "accepting": listed.accepting,
                }))
                .collect::<Vec<Json>>(),
        })
    }
}

/// `printers`: the printers the service at [`SOCKET`] lists, said on `out`.
///
/// # Errors
///
/// What [`printers_at`] fails with.
pub(crate) fn printers(out: &mut impl Write) -> Result<(), String> {
    printers_at(Path::new(SOCKET), out)
}

/// [`printers`], through the service at `socket`.
///
/// # Errors
///
/// What [`listed`] fails with, and a listing that could not be said.
fn printers_at(socket: &Path, out: &mut impl Write) -> Result<(), String> {
    let listing = listed(&mut || UnixStream::connect(socket))
        .map_err(|why| format!("{}: {why}", socket.display()))?;
    writeln!(out, "{}", stamped(&listing.line(), monotonic()))
        .and_then(|()| out.flush())
        .map_err(failed("the listing"))
}

/// The printers the service lists, asked by one CUPS-Get-Printers, as
/// libcups asks it, at the service itself over a connection `connect`
/// makes: the answer, each printer group's name, state and acceptance.
///
/// # Errors
///
/// What [`answered`] fails with, and a successful answer whose printer
/// group names no printer.
fn listed(
    connect: &mut dyn FnMut() -> Result<UnixStream, std::io::Error>,
) -> Result<Listing, String> {
    let mut asking = Message::new(CUPS_GET_PRINTERS, 1);
    asking.groups.push(Group {
        tag: Tag::Operation,
        attributes: vec![
            Attribute::new(
                "attributes-charset",
                vec![Value::Charset("utf-8".to_owned())],
            ),
            Attribute::new(
                "attributes-natural-language",
                vec![Value::NaturalLanguage("en".to_owned())],
            ),
        ],
    });
    let (status, message, body) = answered(connect, "/", &asking)?;
    let answer = atomos_ipp::message::read(&body).map_err(failed("the answer"))?;
    let printers = answer
        .groups
        .iter()
        .filter(|group| group.tag == Tag::Printer)
        .map(|group| {
            let first = |name: &str| {
                group
                    .get(name)
                    .and_then(|attribute| attribute.values.first())
            };
            Ok(Listed {
                printer: first("printer-name")
                    .and_then(Value::string)
                    .map(str::to_owned)
                    .ok_or_else(|| "a printer listed without its printer-name".to_owned())?,
                state: first("printer-state").and_then(Value::number),
                accepting: first("printer-is-accepting-jobs").and_then(|value| match value {
                    Value::Boolean(accepting) => Some(*accepting),
                    _ => None,
                }),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(Listing {
        status,
        message,
        printers,
    })
}

/// `outcome` said on `out` as one line, its moment beside it.
///
/// # Errors
///
/// A line that could not be written.
fn said(outcome: &Outcome, out: &mut impl Write) -> Result<(), String> {
    writeln!(out, "{}", stamped(&outcome.line(), monotonic()))
        .and_then(|()| out.flush())
        .map_err(failed("the outcome"))
}

/// `document` printed to `printer` by one Print-Job over a connection
/// `connect` makes: the answer.
///
/// # Errors
///
/// What [`answered`] fails with, and a job the answer does not say whole.
fn printed(
    connect: &mut dyn FnMut() -> Result<UnixStream, std::io::Error>,
    printer: &str,
    document: Vec<u8>,
) -> Result<Outcome, String> {
    let uri = format!("ipp://localhost/printers/{printer}");
    let mut asking = request(Operation::PrintJob, &uri);
    asking.groups[0].attributes.extend([
        Attribute::new("job-name", vec![Value::name("atomos-testd")]),
        Attribute::new(
            "document-format",
            vec![Value::MimeMediaType(PDF.to_owned())],
        ),
    ]);
    asking.document = document;
    outcome(connect, printer, &asking, "Print-Job")
}

/// The job `job` asked after at `printer` by one Get-Job-Attributes over a
/// connection `connect` makes: the answer.
///
/// # Errors
///
/// What [`answered`] fails with, and a job the answer does not say whole.
fn asked_after(
    connect: &mut dyn FnMut() -> Result<UnixStream, std::io::Error>,
    printer: &str,
    job: i32,
) -> Result<Outcome, String> {
    let uri = format!("ipp://localhost/printers/{printer}");
    let mut asking = request(Operation::GetJobAttributes, &uri);
    asking.groups[0].attributes.extend([
        Attribute::new("job-id", vec![Value::Integer(job)]),
        Attribute::new(
            "requested-attributes",
            atomos_ipp::job::REQUESTED
                .iter()
                .map(|name| Value::keyword(name))
                .collect(),
        ),
    ]);
    outcome(connect, printer, &asking, "Get-Job-Attributes")
}

/// `request`, of the operation `operation` names, made to `printer` over a
/// connection `connect` makes: the answer, its job read where it is a
/// success.
///
/// # Errors
///
/// What [`answered`] fails with, and a job a successful answer does not say
/// whole.
fn outcome(
    connect: &mut dyn FnMut() -> Result<UnixStream, std::io::Error>,
    printer: &str,
    request: &Message,
    operation: &str,
) -> Result<Outcome, String> {
    let (status, message, body) = answered(connect, &format!("/printers/{printer}"), request)?;
    let job = if status.is_done() {
        Some(atomos_ipp::job::read(&body).map_err(failed(format!("the answer to {operation}")))?)
    } else {
        None
    };
    Ok(Outcome {
        printer: printer.to_owned(),
        status,
        message,
        job,
    })
}

/// A request of `operation` for the printer `uri`, the first of its
/// connection: its operation group's first attributes, as RFC 8011 section
/// 4.1.4 orders them.
fn request(operation: Operation, uri: &str) -> Message {
    let mut message = Message::new(operation.code(), 1);
    message.groups.push(Group {
        tag: Tag::Operation,
        attributes: vec![
            Attribute::new(
                "attributes-charset",
                vec![Value::Charset("utf-8".to_owned())],
            ),
            Attribute::new(
                "attributes-natural-language",
                vec![Value::NaturalLanguage("en".to_owned())],
            ),
            Attribute::new("printer-uri", vec![Value::Uri(uri.to_owned())]),
        ],
    });
    message
}

/// `request` made at the service's `path` over a connection `connect`
/// makes, and its answer: its status, its status message, and its bytes.
///
/// # Errors
///
/// A connection that could not be made, and what [`exchanged`] fails with.
fn answered(
    connect: &mut dyn FnMut() -> Result<UnixStream, std::io::Error>,
    path: &str,
    request: &Message,
) -> Result<(Status, Option<String>, Vec<u8>), String> {
    let stream = connect().map_err(failed("the connection"))?;
    let body = exchanged(Uninterrupted::new(stream, PATIENCE), path, request)?;
    let answer = atomos_ipp::message::read(&body).map_err(failed("the answer"))?;
    let message = answer
        .group(Tag::Operation)
        .and_then(|group| group.get("status-message"))
        .and_then(|attribute| attribute.values.first())
        .and_then(Value::string)
        .map(str::to_owned);
    Ok((Status(answer.code), message, body))
}

/// `request` posted at the service's `path` over `stream`, as IPP over
/// HTTP/1.1 posts it, and the body of the answer.
///
/// # Errors
///
/// A request that could not be written or sent, and an answer that did not
/// come whole: no HTTP, of a status other than 200, of no length or a body
/// longer than a message is, or cut short.
fn exchanged(
    mut stream: impl Read + Write,
    path: &str,
    request: &Message,
) -> Result<Vec<u8>, String> {
    let body = request.bytes().map_err(failed("the request"))?;
    let written = head(path, body.len()).map_err(failed("the request"))?;
    stream
        .write_all(&written)
        .and_then(|()| stream.write_all(&body))
        .and_then(|()| stream.flush())
        .map_err(failed("the request"))?;
    answer(&mut stream)
}

/// The head of an IPP request of `length` bytes posted at the service's
/// `path`, written by atomos-http's writer of heads: the local socket's
/// host, IPP's type, the body's length, and the connection closed after
/// its answer.
///
/// # Errors
///
/// A path no request target holds.
fn head(path: &str, length: usize) -> Result<Vec<u8>, atomos_http::Invalid> {
    Ok(Request::new(RequestLine::new("POST", path)?)
        .with("Host", "localhost")?
        .with("Content-Type", "application/ipp")?
        .with("Content-Length", length.to_string())?
        .with("Connection", "close")?
        .written())
}

/// The body of the answer `stream` brings: its head read to its end by the
/// one reader of HTTP heads, its status 200, its body as long as its
/// `Content-Length`.
///
/// # Errors
///
/// What is no HTTP answer, one of another status, one of no length or a
/// body longer than a message is, one cut short, or a read that failed.
fn answer(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    // No line of the head longer than the head may be.
    const HEAD: Limits = Limits {
        line: LONGEST_HEAD,
        head: LONGEST_HEAD,
        ..Limits::STANDARD
    };
    let mut read = Vec::new();
    let mut piece = [0; 4096];
    let answered = loop {
        if let Some(whole) = Response::read(&read, &HEAD)
            .map_err(|why| format!("no HTTP answer: {}", said_of(why)))?
        {
            break whole;
        }
        let got = stream.read(&mut piece).map_err(failed("the answer"))?;
        if got == 0 {
            return Err(format!(
                "the answer ended in its head after {} bytes",
                read.len()
            ));
        }
        read.extend_from_slice(&piece[..got]);
    };
    if answered.head.status() != 200 {
        return Err(format!("the service answered \"{}\"", answered.head.line()));
    }
    let length: usize = answered
        .head
        .fields()
        .text("content-length")
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(|| "the answer says no length".to_owned())?;
    if length > atomos_ipp::message::LONGEST {
        return Err(format!(
            "the answer's body is {length} bytes, longer than a message"
        ));
    }
    let mut body = read.split_off(answered.length);
    if body.len() < length {
        let mut rest = Vec::new();
        stream
            .take(u64::try_from(length - body.len()).unwrap_or(u64::MAX))
            .read_to_end(&mut rest)
            .map_err(failed("the answer"))?;
        body.extend(rest);
    }
    if body.len() < length {
        return Err(format!(
            "the answer's body ended after {} of its {length} bytes",
            body.len()
        ));
    }
    body.truncate(length);
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::thread::JoinHandle;

    use atomos_arguments::{FromArgument, Unreadable};
    use atomos_cryptography::tls::Uninterrupted;
    use atomos_http::{Head as _, Request, RequestLine};
    use atomos_ipp::message::{Attribute, Group, Message, Tag, Value};
    use atomos_ipp::status::Status;
    use atomos_json::json;
    use atomos_testd::command_line::COMMAND_LINE;
    use atomos_testd::values::{JobId, Printer};
    use atomos_testkit::command_line::started;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Asked, AskedAfter, Listed, Listing, Outcome, answer, asked_after, listed, printed,
    };

    /// How a request is made over the connections a closure makes.
    type Connect<'a> = &'a mut dyn FnMut() -> Result<UnixStream, std::io::Error>;

    /// What `print` with `words` asks, read by the tree.
    fn print_told(words: &[&str]) -> Asked {
        let mut line = vec!["print"];
        line.extend(words);
        let invocation = started(&COMMAND_LINE, &line).unwrap_or_else(|why| panic!("{why}"));
        Asked::of(&invocation).expect("told")
    }

    /// What `job` with `words` asks, read by the tree.
    fn job_told(words: &[&str]) -> AskedAfter {
        let mut line = vec!["job"];
        line.extend(words);
        let invocation = started(&COMMAND_LINE, &line).unwrap_or_else(|why| panic!("{why}"));
        AskedAfter::of(&invocation).expect("told")
    }

    /// A page of PDF, as small as one is.
    const PAGE: &[u8] = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
        2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
        3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]>>endobj\n\
        trailer<</Root 1 0 R>>\n%%EOF\n";

    /// An answer of `status`, its status message `said` where given, and a
    /// job group of `job` -- its number and state -- where given.
    fn answer_of(status: u16, said: Option<&str>, job: Option<(i32, i32)>) -> Message {
        let mut answer = Message::new(status, 1);
        let mut operation = vec![
            Attribute::new(
                "attributes-charset",
                vec![Value::Charset("utf-8".to_owned())],
            ),
            Attribute::new(
                "attributes-natural-language",
                vec![Value::NaturalLanguage("en".to_owned())],
            ),
        ];
        if let Some(said) = said {
            operation.push(Attribute::new("status-message", vec![Value::text(said)]));
        }
        answer.groups.push(Group {
            tag: Tag::Operation,
            attributes: operation,
        });
        if let Some((id, state)) = job {
            answer.groups.push(Group {
                tag: Tag::Job,
                attributes: vec![
                    Attribute::new("job-id", vec![Value::Integer(id)]),
                    Attribute::new("job-state", vec![Value::Enum(state)]),
                    Attribute::new(
                        "job-state-reasons",
                        vec![Value::keyword(if state == 9 {
                            "job-completed-successfully"
                        } else {
                            "job-printing"
                        })],
                    ),
                ],
            });
        }
        answer
    }

    /// What the service heard of one request: its path, and its message.
    type Heard = (String, Message);

    /// A service of the test's own at the other end of `theirs`, which
    /// reads one request -- its head to its end and its body by its length
    /// -- and answers `answer` over HTTP/1.1: what it heard. The head is
    /// held byte for byte to the one atomos-http's writer of heads writes
    /// for the same request (coretech-r120-4): a head written by hand, in
    /// another order or of other fields, is refused.
    fn service(theirs: UnixStream, answer: Message) -> JoinHandle<Heard> {
        std::thread::spawn(move || {
            let mut stream = Uninterrupted::new(theirs, Timeout::Answer.duration());
            let mut read = Vec::new();
            let mut byte = [0; 1];
            while !read.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).expect("the request's head");
                read.push(byte[0]);
            }
            let head = String::from_utf8(read).expect("a head of text");
            let path = head
                .split_whitespace()
                .nth(1)
                .expect("a request line")
                .to_owned();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .expect("a length")
                .parse()
                .expect("a number");
            let written = Request::new(RequestLine::new("POST", &path).expect("a request line"))
                .with("Host", "localhost")
                .and_then(|request| request.with("Content-Type", "application/ipp"))
                .and_then(|request| request.with("Content-Length", length.to_string()))
                .and_then(|request| request.with("Connection", "close"))
                .expect("a request's fields")
                .written();
            assert_eq!(
                head.as_bytes(),
                written.as_slice(),
                "the head atomos-http writes"
            );
            let mut body = vec![0; length];
            stream.read_exact(&mut body).expect("the request's body");
            let bytes = answer.bytes().expect("an answer written");
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            )
            .and_then(|()| stream.write_all(&bytes))
            .expect("answered");
            (
                path,
                atomos_ipp::message::read(&body).expect("an IPP request"),
            )
        })
    }

    /// What `asking` came to against a service that has `answers`, one a
    /// connection, and no more: its outcome, and every request the service
    /// heard -- a request beyond the answers fails the test.
    fn served<T>(
        answers: Vec<Message>,
        asking: impl FnOnce(Connect<'_>) -> Result<T, String>,
    ) -> (T, Vec<Heard>) {
        let mut answers = answers.into_iter();
        let mut serving = Vec::new();
        let outcome = asking(&mut || {
            let (mine, theirs) = UnixStream::pair()?;
            serving.push(service(theirs, answers.next().expect("an answer left")));
            Ok(mine)
        })
        .expect("a conversation");
        let heard = serving
            .into_iter()
            .map(|service| service.join().expect("the service"))
            .collect();
        (outcome, heard)
    }

    /// A print of `PAGE` to `office` against a service that has `answers`.
    fn printing(answers: Vec<Message>) -> (Outcome, Vec<Heard>) {
        served(answers, |connect| printed(connect, "office", PAGE.to_vec()))
    }

    /// The job `job` asked after at `office` against a service that has
    /// `answers`.
    fn asking_after(answers: Vec<Message>, job: i32) -> (Outcome, Vec<Heard>) {
        served(answers, |connect| asked_after(connect, "office", job))
    }

    /// The one string of `name` in `message`'s operation group.
    fn operation(message: &Message, name: &str) -> Option<String> {
        message
            .group(Tag::Operation)?
            .get(name)?
            .values
            .first()?
            .string()
            .map(str::to_owned)
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- a printer and a file
    /// as `print`'s tree reads them; a printer's name as the service's URI
    /// names it, a word of printable ASCII with no slash, and each invalid
    /// class: an empty name, one with a slash, one with a blank. Oracle:
    /// specification (`print`'s command line, roadmap M12.103).
    #[test]
    fn a_printer_and_a_file_are_told() {
        assert_eq!(
            print_told(&["office", "/home/ada/page.pdf"]),
            Asked {
                printer: "office".to_owned(),
                file: "/home/ada/page.pdf".into(),
            }
        );
        for word in ["", "of/fice", "off ice"] {
            assert_eq!(
                Printer::from_argument(std::ffi::OsStr::new(word)),
                Err(Unreadable::because(
                    "no printer's name, printable ASCII and no slash"
                )),
                "{word:?}"
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition and boundary -- a printer
    /// and a job's number as `job`'s tree reads them, the number a positive
    /// 32-bit integer, as RFC 8011 section 5.3.2 has `job-id`: the least
    /// (1) and the greatest (2^31 - 1); a number of 0, a negative one, one
    /// past the greatest, and a word. Oracle: specification (`job`'s command
    /// line, roadmap M12.103).
    #[test]
    fn a_printer_and_a_job_are_told() {
        for (number, job) in [("7", 7), ("1", 1), ("2147483647", i32::MAX)] {
            assert_eq!(
                job_told(&["office", number]),
                AskedAfter {
                    printer: "office".to_owned(),
                    job,
                },
                "{number}"
            );
        }
        for word in ["0", "-7", "2147483648", "seven"] {
            assert_eq!(
                JobId::from_argument(std::ffi::OsStr::new(word)),
                Err(Unreadable::because("no job's number, 1 to 2147483647")),
                "{word}"
            );
        }
    }

    // Requirement: a print is one Print-Job of the file as a PDF to the
    // service's printer of its name (RFC 8011 section 4.2.1, CUPS's URIs
    // on its local socket), posted over HTTP/1.1 at the printer's path
    // (RFC 8010 section 4), and its answer said -- the job as it was taken,
    // not followed. Technique: state -- a job taken as processing, the
    // service ready to answer no more than the one request. Oracle:
    // specification -- the request read back by the IPP reader, the
    // document byte for byte, and the line said field by field.
    #[test]
    fn a_print_is_one_print_job_and_its_answer_said() {
        let (outcome, heard) = printing(vec![answer_of(0x0000, None, Some((7, 5)))]);
        assert_eq!(heard.len(), 1, "exactly one request");
        let (path, job) = &heard[0];
        assert_eq!(path, "/printers/office");
        assert_eq!(job.code, 0x0002, "Print-Job");
        assert_eq!(job.request, 1);
        assert_eq!(
            operation(job, "printer-uri").as_deref(),
            Some("ipp://localhost/printers/office")
        );
        assert_eq!(
            operation(job, "document-format").as_deref(),
            Some("application/pdf")
        );
        assert_eq!(
            operation(job, "attributes-charset").as_deref(),
            Some("utf-8")
        );
        assert_eq!(
            operation(job, "requesting-user-name"),
            None,
            "the kernel names the caller"
        );
        assert_eq!(job.document, PAGE);
        assert_eq!(
            outcome.line(),
            json!({
                "printer": "office",
                "status": "successful-ok",
                "code": "0x0000",
                "statusMessage": null,
                "job": 7,
                "state": "processing",
                "reasons": ["job-printing"],
                "jobMessage": null,
                "impressions": null,
                "over": false,
            })
        );
    }

    // Requirement: a print the service refuses is said with its status and
    // its status message, no job, after the one request. Technique:
    // partition -- the refusal of a caller without the right
    // (client-error-forbidden) and of a printer that cannot take the job
    // (server-error-not-accepting-jobs). Oracle: specification, RFC 8011's
    // statuses and their names.
    #[test]
    fn a_refused_print_is_said_with_its_status_and_message() {
        for (code, word, why) in [
            (
                0x0401,
                "client-error-forbidden",
                "root has no right to print to office",
            ),
            (
                0x0506,
                "server-error-not-accepting-jobs",
                "the printer impostor shows the key SHA256:x, not the one confirmed for it",
            ),
        ] {
            let (outcome, heard) = printing(vec![answer_of(code, Some(why), None)]);
            assert_eq!(heard.len(), 1, "{word}");
            assert_eq!(outcome.status, Status(code));
            let line = outcome.line();
            assert_eq!(line["status"], json!(word));
            assert_eq!(line["code"], json!(format!("0x{code:04x}")));
            assert_eq!(line["statusMessage"], json!(why));
            assert_eq!(line["job"], json!(null));
            assert_eq!(line["state"], json!(null));
            assert_eq!(line["over"], json!(false));
        }
    }

    // Requirement: `job` is one Get-Job-Attributes (RFC 8011 section
    // 4.3.4) of the job's number at the service's printer of its name,
    // asking for the attributes the job's reader reads, posted at the
    // printer's path, and its answer said: the job's state, reasons and
    // whether it is over; a refusal said by its status and message, no
    // job. Technique: state -- a job completed; and partition -- a job the
    // service does not know (client-error-not-found); the service ready to
    // answer no more than the one request. Oracle: specification -- the
    // request read back by the IPP reader, the line said field by field.
    #[test]
    fn a_job_is_asked_after_once_and_its_state_said() {
        let (outcome, heard) = asking_after(vec![answer_of(0x0000, None, Some((7, 9)))], 7);
        assert_eq!(heard.len(), 1, "exactly one request");
        let (path, asked) = &heard[0];
        assert_eq!(path, "/printers/office");
        assert_eq!(asked.code, 0x0009, "Get-Job-Attributes");
        assert_eq!(asked.request, 1);
        assert_eq!(
            operation(asked, "printer-uri").as_deref(),
            Some("ipp://localhost/printers/office")
        );
        assert_eq!(
            operation(asked, "requesting-user-name"),
            None,
            "the kernel names the caller"
        );
        let group = asked.group(Tag::Operation).expect("its operation group");
        assert_eq!(
            group.get("job-id").map(|id| id.values.clone()),
            Some(vec![Value::Integer(7)])
        );
        let requested: Vec<&str> = group
            .get("requested-attributes")
            .expect("what it asks for")
            .values
            .iter()
            .filter_map(Value::string)
            .collect();
        assert_eq!(requested, atomos_ipp::job::REQUESTED);
        assert_eq!(asked.document, Vec::<u8>::new(), "no document");
        assert_eq!(
            outcome.line(),
            json!({
                "printer": "office",
                "status": "successful-ok",
                "code": "0x0000",
                "statusMessage": null,
                "job": 7,
                "state": "completed",
                "reasons": ["job-completed-successfully"],
                "jobMessage": null,
                "impressions": null,
                "over": true,
            })
        );
        let (outcome, heard) =
            asking_after(vec![answer_of(0x0406, Some("there is no job 3"), None)], 3);
        assert_eq!(heard.len(), 1);
        let line = outcome.line();
        assert_eq!(line["status"], json!("client-error-not-found"));
        assert_eq!(line["statusMessage"], json!("there is no job 3"));
        assert_eq!(line["job"], json!(null));
        assert_eq!(line["over"], json!(false));
    }

    // Requirement: an answer is taken only whole -- a head that ends, a
    // status of 200, a body of its `Content-Length` -- and anything else
    // ends the print, saying why. Technique: partition -- a whole answer
    // with bytes beyond its body; no HTTP; another status; no length; a
    // length longer than a message; a body cut short; a head that never
    // ends. Oracle: specification, RFC 9112 sections 4 and 6.
    #[test]
    fn an_answer_is_taken_whole_and_anything_else_said() {
        let whole = b"HTTP/1.1 200 OK\r\nContent-length: 3\r\n\r\nabcdef";
        assert_eq!(answer(&mut &whole[..]), Ok(b"abc".to_vec()));
        for (answered, expected) in [
            (&b"SSH-2.0-x\r\n\r\n"[..], "no HTTP answer"),
            (
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                "answered \"HTTP/1.1 404 Not Found\"",
            ),
            (b"HTTP/1.1 200 OK\r\n\r\nabc", "says no length"),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\n\r\n",
                "longer than a message",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc",
                "ended after 3 of its 9 bytes",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n",
                "ended in its head",
            ),
        ] {
            let why = answer(&mut &answered[..]).expect_err("refused");
            assert!(why.contains(expected), "{why}");
        }
        let endless = vec![b'x'; 20 * 1024];
        let why = answer(&mut &endless[..]).expect_err("refused");
        assert!(why.contains("longer than 16384 bytes"), "{why}");
    }

    /// A listing's answer of `status`: a printer group for each of
    /// `printers` -- its name, state and acceptance, its name left out
    /// where `None`.
    fn listing_of(status: u16, printers: &[(Option<&str>, i32, bool)]) -> Message {
        let mut answer = answer_of(status, None, None);
        for (name, state, accepting) in printers {
            let mut attributes = Vec::new();
            if let Some(name) = name {
                attributes.push(Attribute::new("printer-name", vec![Value::name(name)]));
            }
            attributes.extend([
                Attribute::new("printer-state", vec![Value::Enum(*state)]),
                Attribute::new(
                    "printer-is-accepting-jobs",
                    vec![Value::Boolean(*accepting)],
                ),
            ]);
            answer.groups.push(Group {
                tag: Tag::Printer,
                attributes,
            });
        }
        answer
    }

    // Requirement: `printers` asks the service itself (`/`) once, by
    // CUPS-Get-Printers as libcups asks it -- no printer named, no user
    // sent -- and says every printer the answer lists, in its order, each
    // its name, state and whether it accepts jobs; a refusal is said as
    // any other answer, listing none; a printer group that names no
    // printer fails the listing. Technique: partition -- two printers, one
    // stopped and not accepting; none; a refusal; a group without its
    // name. Oracle: specification -- RFC 8011 sections 5.4.12 and 5.4.23,
    // and CUPS's IPP extensions (CUPS-Get-Printers, 0x4002).
    #[test]
    fn a_listing_is_one_cups_get_printers_at_the_service_and_every_printer_said() {
        let (listing, heard) = served(
            vec![listing_of(
                0x0000,
                &[(Some("office"), 3, true), (Some("colour"), 5, false)],
            )],
            listed,
        );
        assert_eq!(
            listing,
            Listing {
                status: Status(0x0000),
                message: None,
                printers: vec![
                    Listed {
                        printer: "office".to_owned(),
                        state: Some(3),
                        accepting: Some(true),
                    },
                    Listed {
                        printer: "colour".to_owned(),
                        state: Some(5),
                        accepting: Some(false),
                    },
                ],
            }
        );
        assert_eq!(heard.len(), 1);
        let (path, request) = &heard[0];
        assert_eq!(path, "/");
        assert_eq!(request.code, 0x4002);
        assert_eq!(operation(request, "printer-uri"), None);
        assert_eq!(operation(request, "requesting-user-name"), None);
        assert_eq!(
            listing.line(),
            json!({
                "status": Status(0x0000).word(),
                "code": "0x0000",
                "statusMessage": null,
                "listed": [
                    {"printer": "office", "state": 3, "accepting": true},
                    {"printer": "colour", "state": 5, "accepting": false},
                ],
            })
        );
        let (none, _) = served(vec![listing_of(0x0000, &[])], listed);
        assert_eq!(none.printers, Vec::new());
        let (refused, _) = served(vec![answer_of(0x0401, Some("not yours"), None)], listed);
        assert_eq!(
            (
                refused.status,
                refused.message.as_deref(),
                refused.printers.len()
            ),
            (Status(0x0401), Some("not yours"), 0)
        );
        let mut answers = vec![listing_of(0x0000, &[(None, 3, true)])].into_iter();
        let mut serving = Vec::new();
        let why = listed(&mut || {
            let (mine, theirs) = UnixStream::pair()?;
            serving.push(service(theirs, answers.next().expect("an answer")));
            Ok(mine)
        })
        .expect_err("no printer's name");
        for service in serving {
            service.join().expect("the service");
        }
        assert_eq!(why, "a printer listed without its printer-name");
        // Whether it accepts jobs written as no boolean: said as unknown.
        let mut unsaid = listing_of(0x0000, &[(Some("office"), 3, true)]);
        unsaid.groups[1].attributes[2].values = vec![Value::Integer(1)];
        let (unsaid, _) = served(vec![unsaid], listed);
        assert_eq!(
            unsaid.printers,
            [Listed {
                printer: "office".to_owned(),
                state: Some(3),
                accepting: None,
            }]
        );
    }

    /// Where a print says its outcome: refused, as a standard output whose
    /// reader went.
    struct Refusing;

    impl Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // Requirement: `print` prints the file it is told through the service
    // at the socket's path and says one line of the answer, its moment
    // beside it; `job` asks after the job it is told there once and says
    // one line the same way, and `printers` lists the printers there once
    // and says one line; and each fails, naming what, where no conversation
    // could be had -- no such file, no service at the socket, an outcome
    // that could not be said. Technique: scenario -- a service of the
    // test's own listening at a path, as the print service listens at its
    // socket, taking the job as processing and, asked after it, saying it
    // completed; the program connects to the path it is told, so the
    // directory is the kit's (CONTRIBUTING §5d rule 31), whose path is
    // short wherever it lies; and error guessing -- each failure.
    // Oracle: the requests the service read, the one line each said.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_print_and_a_job_are_asked_at_the_socket_and_said_on_one_line_each() {
        let directory = atomos_testkit::shallow::directory("print").expect("a directory");
        let socket = directory.path().join("ipp");
        let file = directory.path().join("page.pdf");
        std::fs::write(&file, PAGE).expect("the page written");
        let told = print_told(&["office", &file.to_string_lossy()]);
        // No service listens at the socket yet.
        let why = super::print_at(&socket, &told, &mut Vec::new()).expect_err("no service");
        assert!(
            why.starts_with(&format!("{}: the connection: ", socket.display())),
            "{why}"
        );
        // No such file.
        let missing = directory.path().join("none.pdf");
        let why = super::print_at(
            &socket,
            &Asked {
                file: missing.clone(),
                ..told.clone()
            },
            &mut Vec::new(),
        )
        .expect_err("no file");
        assert!(
            why.starts_with(&missing.to_string_lossy().into_owned()),
            "{why}"
        );
        // No service for a job either.
        let asked = job_told(&["office", "4"]);
        let why = super::job_at(&socket, &asked, &mut Vec::new()).expect_err("no service");
        assert!(
            why.starts_with(&format!("{}: the connection: ", socket.display())),
            "{why}"
        );
        let why = super::printers_at(&socket, &mut Vec::new()).expect_err("no service");
        assert!(
            why.starts_with(&format!("{}: the connection: ", socket.display())),
            "{why}"
        );
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("listening");
        let served = std::thread::spawn(move || {
            let mut heard = Vec::new();
            for answer in [
                answer_of(0x0000, None, Some((4, 5))),
                answer_of(0x0000, None, Some((4, 9))),
                answer_of(0x0000, None, Some((5, 5))),
                listing_of(0x0000, &[(Some("office"), 3, true)]),
            ] {
                let (theirs, _) = listener.accept().expect("the client");
                heard.push(service(theirs, answer).join().expect("the service"));
            }
            heard
        });
        let one_line = |out: Vec<u8>| -> atomos_json::Value {
            let text = String::from_utf8(out).expect("text");
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 1, "{text}");
            let line: atomos_json::Value = atomos_json::from_str(lines[0]).expect("a JSON line");
            assert!(line["at"].is_u64(), "{line}");
            line
        };
        let mut out = Vec::new();
        super::print_at(&socket, &told, &mut out).expect("printed");
        let printed = one_line(out);
        assert_eq!(printed["job"], json!(4), "{printed}");
        assert_eq!(printed["state"], json!("processing"), "{printed}");
        let mut out = Vec::new();
        super::job_at(&socket, &asked, &mut out).expect("asked after");
        let after = one_line(out);
        assert_eq!(after["job"], json!(4), "{after}");
        assert_eq!(after["state"], json!("completed"), "{after}");
        assert_eq!(after["over"], json!(true), "{after}");
        // The outcome said where it cannot be: the print is made, and fails.
        let why = super::print_at(&socket, &told, &mut Refusing).expect_err("not said");
        assert!(why.starts_with("the outcome: "), "{why}");
        let mut out = Vec::new();
        super::printers_at(&socket, &mut out).expect("listed");
        let listing = one_line(out);
        assert_eq!(
            listing["listed"],
            json!([{"printer": "office", "state": 3, "accepting": true}]),
            "{listing}"
        );
        let heard = served.join().expect("the listener");
        let codes: Vec<u16> = heard.iter().map(|(_, message)| message.code).collect();
        assert_eq!(codes, [0x0002, 0x0009, 0x0002, 0x4002]);
        assert_eq!(heard[0].1.document, PAGE);
    }
}
