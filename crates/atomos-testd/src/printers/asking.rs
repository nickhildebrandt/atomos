// SPDX-License-Identifier: Apache-2.0

//! `print <printer> <file>` and `job <printer> <job-id>`: the file printed
//! through the machine's print service, as an app of the person's prints
//! it, and a job of the service's asked after once; each answer said as one
//! JSON object on a line, `at` beside it as [`crate::behind`] has it.
//!
//! `print` sends the file as a PDF (`application/pdf`) in one Print-Job to
//! the printer `<printer>` of the service,
//! `ipp://localhost/printers/<printer>`, at its socket [`SOCKET`], and says
//! the answer: it does not follow the job. `job` sends one
//! Get-Job-Attributes for the job `<job-id>` to the same printer and says
//! the answer. Each request is IPP over HTTP/1.1 (RFC 8010 section 4), a
//! `POST` of its own connection, written by atomos-ipp's own writer of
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

use atomos_cryptography::tls::Uninterrupted;
use atomos_ipp::job::Job;
use atomos_ipp::message::{Attribute, Group, Message, Tag, Value};
use atomos_ipp::operation::Operation;
use atomos_ipp::status::Status;
use serde_json::{Value as Json, json};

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
    /// What `arguments` ask.
    ///
    /// # Errors
    ///
    /// How the command is called, and why `arguments` are not that.
    pub(crate) fn read(arguments: &[String]) -> Result<Self, String> {
        let usage = |why: &str| format!("{why}: print <printer> <file>");
        let [printer, file] = arguments else {
            return Err(usage("no printer and file"));
        };
        if !is_printers_name(printer) {
            return Err(usage("no printer's name"));
        }
        Ok(Self {
            printer: printer.clone(),
            file: PathBuf::from(file),
        })
    }
}

/// Whether `name` is a printer's name as the service's URI names it: a
/// word of printable ASCII with no slash.
fn is_printers_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/')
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
    /// What `arguments` ask.
    ///
    /// # Errors
    ///
    /// How the command is called, and why `arguments` are not that.
    pub(crate) fn read(arguments: &[String]) -> Result<Self, String> {
        let usage = |why: &str| format!("{why}: job <printer> <job-id>");
        let [printer, job] = arguments else {
            return Err(usage("no printer and job"));
        };
        if !is_printers_name(printer) {
            return Err(usage("no printer's name"));
        }
        let job = job
            .parse::<i32>()
            .ok()
            .filter(|job| *job > 0)
            .ok_or_else(|| usage("no job's number"))?;
        Ok(Self {
            printer: printer.clone(),
            job,
        })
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

/// `print`: the file `arguments` name printed to their printer through
/// the service at [`SOCKET`], and the answer said on `out`.
///
/// # Errors
///
/// What [`print_at`] fails with.
pub(crate) fn print(arguments: &[String], out: &mut impl Write) -> Result<(), String> {
    print_at(Path::new(SOCKET), arguments, out)
}

/// [`print`], through the service at `socket`.
///
/// # Errors
///
/// Other arguments, a file that could not be read, what [`printed`] fails
/// with, and an outcome that could not be said.
fn print_at(socket: &Path, arguments: &[String], out: &mut impl Write) -> Result<(), String> {
    let asked = Asked::read(arguments)?;
    let document = std::fs::read(&asked.file).map_err(failed(asked.file.display()))?;
    let outcome = printed(
        &mut || UnixStream::connect(socket),
        &asked.printer,
        document,
    )
    .map_err(|why| format!("{}: {why}", socket.display()))?;
    said(&outcome, out)
}

/// `job`: the job `arguments` name asked after once at its printer of the
/// service at [`SOCKET`], and the answer said on `out`.
///
/// # Errors
///
/// What [`job_at`] fails with.
pub(crate) fn job(arguments: &[String], out: &mut impl Write) -> Result<(), String> {
    job_at(Path::new(SOCKET), arguments, out)
}

/// [`job`], through the service at `socket`.
///
/// # Errors
///
/// Other arguments, what [`asked_after`] fails with, and an outcome that
/// could not be said.
fn job_at(socket: &Path, arguments: &[String], out: &mut impl Write) -> Result<(), String> {
    let asked = AskedAfter::read(arguments)?;
    let outcome = asked_after(
        &mut || UnixStream::connect(socket),
        &asked.printer,
        asked.job,
    )
    .map_err(|why| format!("{}: {why}", socket.display()))?;
    said(&outcome, out)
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
    let (status, message, body) = answered(connect, printer, request)?;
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

/// `request` made to `printer` over a connection `connect` makes, and its
/// answer: its status, its status message, and its bytes.
///
/// # Errors
///
/// A connection that could not be made, and what [`exchanged`] fails with.
fn answered(
    connect: &mut dyn FnMut() -> Result<UnixStream, std::io::Error>,
    printer: &str,
    request: &Message,
) -> Result<(Status, Option<String>, Vec<u8>), String> {
    let stream = connect().map_err(failed("the connection"))?;
    let body = exchanged(Uninterrupted::new(stream, PATIENCE), printer, request)?;
    let answer = atomos_ipp::message::read(&body).map_err(failed("the answer"))?;
    let message = answer
        .group(Tag::Operation)
        .and_then(|group| group.get("status-message"))
        .and_then(|attribute| attribute.values.first())
        .and_then(Value::string)
        .map(str::to_owned);
    Ok((Status(answer.code), message, body))
}

/// `request` posted to `printer` over `stream`, as IPP over HTTP/1.1 posts
/// it, and the body of the answer.
///
/// # Errors
///
/// A request that could not be written or sent, and an answer that did not
/// come whole: no HTTP, of a status other than 200, of no length or a body
/// longer than a message is, or cut short.
fn exchanged(
    mut stream: impl Read + Write,
    printer: &str,
    request: &Message,
) -> Result<Vec<u8>, String> {
    let body = request.bytes().map_err(failed("the request"))?;
    let head = format!(
        "POST /printers/{printer} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(&body))
        .and_then(|()| stream.flush())
        .map_err(failed("the request"))?;
    answer(&mut stream)
}

/// The body of the answer `stream` brings: its head read to its end, its
/// status 200, its body as long as its `Content-Length`.
///
/// # Errors
///
/// What is no HTTP answer, one of another status, one of no length or a
/// body longer than a message is, one cut short, or a read that failed.
fn answer(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut read = Vec::new();
    let mut piece = [0; 4096];
    let end = loop {
        if let Some(end) = read.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        if read.len() > LONGEST_HEAD {
            return Err(format!(
                "the answer's head is longer than {LONGEST_HEAD} bytes"
            ));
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
    let head = atomos_testd::head::read(&read).map_err(said_of)?;
    let mut lines = head.lines();
    let status = lines.next().unwrap_or_default();
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(format!("the service answered {status:?}"));
    }
    let length: usize = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .ok_or_else(|| "the answer says no length".to_owned())?;
    if length > atomos_ipp::message::LONGEST {
        return Err(format!(
            "the answer's body is {length} bytes, longer than a message"
        ));
    }
    let mut body = read.split_off(end + 4);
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

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_ipp::message::{Attribute, Group, Message, Tag, Value};
    use atomos_ipp::status::Status;
    use atomos_testkit::timeout::Timeout;
    use serde_json::json;

    use super::{Asked, AskedAfter, Outcome, answer, asked_after, printed};

    /// How a request is made over the connections a closure makes.
    type Connect<'a> = &'a mut dyn FnMut() -> Result<UnixStream, std::io::Error>;

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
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
    /// -- and answers `answer` over HTTP/1.1: what it heard.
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
            assert!(head.starts_with("POST "), "{head}");
            assert!(head.contains("Content-Type: application/ipp\r\n"), "{head}");
            assert!(head.contains("Connection: close\r\n"), "{head}");
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .expect("a length")
                .parse()
                .expect("a number");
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
    fn served(
        answers: Vec<Message>,
        asking: impl FnOnce(Connect<'_>) -> Result<Outcome, String>,
    ) -> (Outcome, Vec<Heard>) {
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

    // Requirement: `print` is told a printer and a file, and says its
    // usage otherwise; a printer's name is a word of printable ASCII with
    // no slash, as the service's URI names it. Technique: partition -- a
    // printer and a file; nothing; one word; three; an empty name, one
    // with a slash, one with a blank. Oracle: specification, the usage.
    #[test]
    fn a_printer_and_a_file_are_told() {
        assert_eq!(
            Asked::read(&words(&["office", "/home/ada/page.pdf"])),
            Ok(Asked {
                printer: "office".to_owned(),
                file: "/home/ada/page.pdf".into(),
            })
        );
        for (not_told, why) in [
            (&[][..], "no printer and file"),
            (&["office"], "no printer and file"),
            (&["office", "a", "b"], "no printer and file"),
            (&["", "a"], "no printer's name"),
            (&["of/fice", "a"], "no printer's name"),
            (&["off ice", "a"], "no printer's name"),
        ] {
            assert_eq!(
                Asked::read(&words(not_told)),
                Err(format!("{why}: print <printer> <file>")),
                "{not_told:?}"
            );
        }
    }

    // Requirement: `job` is told a printer and a job's number, and says its
    // usage otherwise; the printer's name as `print` takes it, the number a
    // positive 32-bit integer, as RFC 8011 section 5.3.2 has `job-id`.
    // Technique: partition and boundary -- a printer and a number, the
    // least (1) and the greatest (2^31 - 1); nothing; one word; three; an
    // empty name, one with a slash; a number of 0, a negative one, one past
    // the greatest, and a word. Oracle: specification, the usage.
    #[test]
    fn a_printer_and_a_job_are_told() {
        for (number, job) in [("7", 7), ("1", 1), ("2147483647", i32::MAX)] {
            assert_eq!(
                AskedAfter::read(&words(&["office", number])),
                Ok(AskedAfter {
                    printer: "office".to_owned(),
                    job,
                }),
                "{number}"
            );
        }
        for (not_told, why) in [
            (&[][..], "no printer and job"),
            (&["office"], "no printer and job"),
            (&["office", "7", "8"], "no printer and job"),
            (&["", "7"], "no printer's name"),
            (&["of/fice", "7"], "no printer's name"),
            (&["office", "0"], "no job's number"),
            (&["office", "-7"], "no job's number"),
            (&["office", "2147483648"], "no job's number"),
            (&["office", "seven"], "no job's number"),
        ] {
            assert_eq!(
                AskedAfter::read(&words(not_told)),
                Err(format!("{why}: job <printer> <job-id>")),
                "{not_told:?}"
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
    // one line the same way; and each fails, naming what, where no
    // conversation could be had -- no such file, no service at the socket,
    // an outcome that could not be said -- or says its usage where it is
    // told nothing. Technique: scenario -- a service of the test's own
    // listening at a path, as the print service listens at its socket,
    // taking the job as processing and, asked after it, saying it
    // completed; the program connects to the path it is told, so the
    // directory is a shallow one, with room for the socket's name
    // (CONTRIBUTING §5d rule 31); and error guessing -- each failure.
    // Oracle: the requests the service read, the one line each said.
    #[test]
    fn a_print_and_a_job_are_asked_at_the_socket_and_said_on_one_line_each() {
        let directory = atomos_testkit::shallow::directory("print").expect("a directory");
        let socket = directory.path().join("ipp");
        let file = directory.path().join("page.pdf");
        std::fs::write(&file, PAGE).expect("the page written");
        let told = words(&["office", &file.to_string_lossy()]);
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
            &words(&["office", &missing.to_string_lossy()]),
            &mut Vec::new(),
        )
        .expect_err("no file");
        assert!(
            why.starts_with(&missing.to_string_lossy().into_owned()),
            "{why}"
        );
        // No service for a job either.
        let asked = words(&["office", "4"]);
        let why = super::job_at(&socket, &asked, &mut Vec::new()).expect_err("no service");
        assert!(
            why.starts_with(&format!("{}: the connection: ", socket.display())),
            "{why}"
        );
        // Nothing told: the usage, at the service's own socket.
        let why = super::print(&[], &mut Vec::new()).expect_err("nothing told");
        assert!(why.ends_with("print <printer> <file>"), "{why}");
        let why = super::job(&[], &mut Vec::new()).expect_err("nothing told");
        assert!(why.ends_with("job <printer> <job-id>"), "{why}");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("listening");
        let served = std::thread::spawn(move || {
            let mut heard = Vec::new();
            for answer in [
                answer_of(0x0000, None, Some((4, 5))),
                answer_of(0x0000, None, Some((4, 9))),
                answer_of(0x0000, None, Some((5, 5))),
            ] {
                let (theirs, _) = listener.accept().expect("the client");
                heard.push(service(theirs, answer).join().expect("the service"));
            }
            heard
        });
        let one_line = |out: Vec<u8>| -> serde_json::Value {
            let text = String::from_utf8(out).expect("text");
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 1, "{text}");
            let line: serde_json::Value = serde_json::from_str(lines[0]).expect("a JSON line");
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
        let heard = served.join().expect("the listener");
        let codes: Vec<u16> = heard.iter().map(|(_, message)| message.code).collect();
        assert_eq!(codes, [0x0002, 0x0009, 0x0002]);
        assert_eq!(heard[0].1.document, PAGE);
    }
}
