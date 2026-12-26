// SPDX-License-Identifier: Apache-2.0

//! A printer asked over IPPS through an agent of the one HTTPS client
//! (decision 0249): described, a job validated, printed with its document
//! streamed, followed and cancelled.
//!
//! **IPPS alone** (roadmap M12.2): a printer is named by an `ipps` URI
//! ([`Uri`]), which RFC 7472 maps to `https` at port 631 where it names
//! none; an `ipp` URI is refused before anything is sent, and so is any
//! other. It is asked at the URI's host, or at one address of it its
//! caller chose ([`Printer::at`]) -- the print service, which judges where
//! a name leads before a byte goes there. The agent decides whom TLS takes
//! the printer for -- the key a person confirmed
//! (`atomos_https::agent_for_device`), or the project's authority for the
//! print service -- and this module never reaches a printer past it.
//!
//! Each request is an HTTP POST of `application/ipp`, the message's
//! attributes and then, for Print-Job, the document copied from the
//! caller as it is read, never held whole: its body goes in chunks (RFC
//! 9112 section 7.1), which IPP asks every printer to take (RFC 8010
//! section 4). Each request follows no redirect, and each step is
//! bounded: the connection -- a TLS handshake among it -- and the request
//! sent by the answer's bound, 30 seconds unless set, a document sent by
//! its own, ten minutes, and the answer, its head and its body, by the
//! answer's bound again, its body read up to [`LONGEST_ANSWER`]. An answer
//! of another status than HTTP's 200 is said by it, and one that repeats
//! another request's number is refused.
//!
//! Whether a request is made again where the printer says it is busy is
//! its caller's to decide: the status says so ([`crate::status::Status::is_temporary`]).
//! So is holding a ticket to what the printer supports before it is sent
//! ([`Ticket::held_to`]), with the description the caller holds: the
//! printer judges what it is sent all the same.

use std::cell::RefCell;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::Unusable;
use crate::job::{self, Job};
use crate::message::{self, Attribute, Group, Message, Tag, Value};
use crate::operation::Operation;
use crate::printer::{self, Description};
use crate::ticket::Ticket;

/// How long a connection, a request sent and an answer are each waited
/// for, unless set.
const ANSWER: Duration = Duration::from_secs(30);

/// How long a document is waited on to be sent, unless set.
const DOCUMENT: Duration = Duration::from_mins(10);

/// The longest answer read.
pub const LONGEST_ANSWER: u64 = 4 * 1024 * 1024;

/// The port an `ipps` URI names where it names none (RFC 7472 section 4).
const PORT: u16 = 631;

/// A printer at one `ipps` address, asked through one agent.
#[derive(Debug)]
pub struct Printer {
    agent: ureq::Agent,
    uri: String,
    address: String,
    request: AtomicU32,
    answer: Duration,
    document: Duration,
}

/// Why a printer could not be asked, or its answer used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The printer's address is no `ipps` URI with a host.
    #[error("{uri:?} is no ipps address of a printer")]
    Address {
        /// The address given.
        uri: String,
    },
    /// The printer's address is an `ipp` URI, which IPPS alone refuses.
    #[error("{uri:?} is reached without TLS, which printing over IPPS alone refuses")]
    Unencrypted {
        /// The address given.
        uri: String,
    },
    /// No answer: the printer could not be connected to, the connection
    /// failed, or the agent refused the printer's key.
    #[error("the printer could not be reached")]
    Unreachable(#[source] ureq::Error),
    /// The document could not be read from the caller.
    #[error("the document could not be read")]
    Document(#[source] std::io::Error),
    /// An HTTP status other than 200.
    #[error("the printer answered with HTTP status {status}")]
    Answered {
        /// The status.
        status: u16,
    },
    /// An answer longer than an answer may be.
    #[error("the printer's answer is longer than 4 MiB")]
    Oversized,
    /// An answer whose body ended before the length it said, or whose
    /// chunks were cut off.
    #[error("the printer's answer ended early")]
    Truncated,
    /// An answer to another request than the one made.
    #[error("the printer answered request {answered}, where {asked} was made")]
    Mismatched {
        /// The request's number.
        asked: u32,
        /// The number the answer repeats.
        answered: u32,
    },
    /// A request that could not be written: a name or a value the
    /// encoding does not hold, from the caller.
    #[error("the request could not be written")]
    Unwritable(#[source] message::Malformed),
    /// An answer that could not be read, refused the request, or lacks
    /// what it must say.
    #[error("the printer's answer could not be used")]
    Unusable(#[from] Unusable),
}

impl Printer {
    /// The printer at `uri`, an `ipps` URI, asked through `agent`, which
    /// `atomos_https` made, at the URI's host.
    ///
    /// # Errors
    ///
    /// [`Error::Unencrypted`] for an `ipp` URI, [`Error::Address`] for any
    /// other that is no `ipps` URI with a host.
    pub fn new(agent: ureq::Agent, uri: &str) -> Result<Self, Error> {
        let read = Uri::read(uri)?;
        let address = read.https();
        Ok(Self::asked_at(agent, read, address))
    }

    /// The printer at `uri`, asked through `agent` at `address`, one its
    /// host is at, which the caller chose: the requests name `uri` as their
    /// printer, and go to `address` at the URI's port and path. The agent
    /// takes the printer by its key, so that the address it is reached at
    /// names it to nobody.
    #[must_use]
    pub fn at(agent: ureq::Agent, uri: &Uri, address: IpAddr) -> Self {
        let posted = uri.https_at(address);
        Self::asked_at(agent, uri.clone(), posted)
    }

    /// The printer at `uri`, its requests posted to `address`.
    fn asked_at(agent: ureq::Agent, uri: Uri, address: String) -> Self {
        Self {
            agent,
            uri: uri.text,
            address,
            request: AtomicU32::new(0),
            answer: ANSWER,
            document: DOCUMENT,
        }
    }

    /// The printer, its connections, requests and answers bounded by
    /// `answer` and its documents by `document`, in place of 30 seconds
    /// and ten minutes: a test's, which waits less.
    #[must_use]
    pub fn with_bounds(self, answer: Duration, document: Duration) -> Self {
        Self {
            answer,
            document,
            ..self
        }
    }

    /// Its `ipps` URI, as requests name it.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Its `https` address, which requests are posted to.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// What it says of itself, asked for `user`: Get-Printer-Attributes,
    /// for the attributes a [`Description`] is read from.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be reached or its answer used.
    pub fn describe(&self, user: &str) -> Result<Description, Error> {
        let mut operation = self.addressed(None, user);
        operation.push(Attribute::new(
            "requested-attributes",
            printer::REQUESTED
                .iter()
                .map(|name| Value::keyword(name))
                .collect(),
        ));
        let answer = self.asked(Operation::GetPrinterAttributes, operation, Vec::new(), None)?;
        Ok(printer::described(&answer)?)
    }

    /// Whether it would take `ticket`'s job: Validate-Job. The attributes
    /// it would not honour, where it took it all the same.
    ///
    /// # Errors
    ///
    /// [`Error`] where it could not be reached, refused the job, or its
    /// answer could not be used.
    pub fn validate(&self, ticket: &Ticket) -> Result<Vec<String>, Error> {
        let answer = self.asked(
            Operation::ValidateJob,
            self.ticketed(ticket),
            ticket.job_attributes(),
            None,
        )?;
        Ok(job::acknowledged(&answer)?)
    }

    /// `ticket`'s job printed: Print-Job, `document` copied into the
    /// request as it is read. The job, as the printer says it took it.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] where `document` could not be read, and
    /// [`Error`] where the printer could not be reached, refused the job,
    /// or its answer could not be used.
    pub fn print(&self, ticket: &Ticket, document: &mut dyn Read) -> Result<Job, Error> {
        let answer = self.asked(
            Operation::PrintJob,
            self.ticketed(ticket),
            ticket.job_attributes(),
            Some(document),
        )?;
        Ok(job::said(&answer)?)
    }

    /// The job numbered `id`, asked for `user`: Get-Job-Attributes.
    ///
    /// # Errors
    ///
    /// [`Error`] where the printer could not be reached, knows no such job,
    /// or its answer could not be used.
    pub fn job(&self, id: i32, user: &str) -> Result<Job, Error> {
        let mut operation = self.addressed(Some(id), user);
        operation.push(Attribute::new(
            "requested-attributes",
            job::REQUESTED
                .iter()
                .map(|name| Value::keyword(name))
                .collect(),
        ));
        let answer = self.asked(Operation::GetJobAttributes, operation, Vec::new(), None)?;
        Ok(job::said(&answer)?)
    }

    /// The job numbered `id` cancelled, for `user`: Cancel-Job.
    ///
    /// # Errors
    ///
    /// [`Error`] where the printer could not be reached, refused the
    /// cancel -- a job printed already, another's -- or its answer could
    /// not be used.
    pub fn cancel(&self, id: i32, user: &str) -> Result<(), Error> {
        let operation = self.addressed(Some(id), user);
        let answer = self.asked(Operation::CancelJob, operation, Vec::new(), None)?;
        job::acknowledged(&answer)?;
        Ok(())
    }

    /// The operation attributes every request opens with: the charset and
    /// language of its attributes (RFC 8011 section 4.1.4), its target --
    /// the printer's URI, and the job numbered `job` where it asks of one,
    /// third and fourth (section 4.1.5) -- and the person asking.
    fn addressed(&self, job: Option<i32>, user: &str) -> Vec<Attribute> {
        let mut operation = vec![
            Attribute::new(
                "attributes-charset",
                vec![Value::Charset("utf-8".to_owned())],
            ),
            Attribute::new(
                "attributes-natural-language",
                vec![Value::NaturalLanguage("en".to_owned())],
            ),
            Attribute::new("printer-uri", vec![Value::Uri(self.uri.clone())]),
        ];
        if let Some(id) = job {
            operation.push(Attribute::new("job-id", vec![Value::Integer(id)]));
        }
        operation.push(Attribute::new(
            "requesting-user-name",
            vec![Value::name(user)],
        ));
        operation
    }

    /// The operation attributes of a request for `ticket`'s job.
    fn ticketed(&self, ticket: &Ticket) -> Vec<Attribute> {
        let mut operation = self.addressed(None, &ticket.user);
        operation.extend(ticket.operation_attributes());
        operation
    }

    /// The answer to `operation` with its `operation` and `job`
    /// attributes, `document` after them where there is one.
    #[expect(
        clippy::disallowed_methods,
        reason = "configures one request of an agent atomos-https made; an agent's own configuration is atomos-https's (CONTRIBUTING.md §5d rule 38)"
    )]
    fn asked(
        &self,
        code: Operation,
        operation: Vec<Attribute>,
        job: Vec<Attribute>,
        document: Option<&mut dyn Read>,
    ) -> Result<Message, Error> {
        // Ordering: Relaxed -- a sequence that makes request ids unique; the read-modify-write
        // alone yields distinct values, and no other data is published through it.
        let request = numbered(self.request.fetch_add(1, Ordering::Relaxed));
        let mut message = Message::new(code.code(), request);
        message.groups.push(Group {
            tag: Tag::Operation,
            attributes: operation,
        });
        if !job.is_empty() {
            message.groups.push(Group {
                tag: Tag::Job,
                attributes: job,
            });
        }
        let head = message.bytes().map_err(Error::Unwritable)?;
        let failure = Rc::new(RefCell::new(None));
        let mut empty = std::io::empty();
        let document: &mut dyn Read = document.unwrap_or(&mut empty);
        let mut body = head.as_slice().chain(Watched {
            inner: document,
            failure: Rc::clone(&failure),
        });
        let sent = self
            .agent
            .post(&self.address)
            .config()
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_connect(Some(self.answer))
            .timeout_send_request(Some(self.answer))
            .timeout_send_body(Some(self.document))
            .timeout_recv_response(Some(self.answer))
            .timeout_recv_body(Some(self.answer))
            .build()
            .header("Content-Type", "application/ipp")
            .send(ureq::SendBody::from_reader(&mut body));
        if let Some(error) = failure.borrow_mut().take() {
            return Err(Error::Document(error));
        }
        let mut response = sent.map_err(Error::Unreachable)?;
        match response.status().as_u16() {
            200 => {}
            status => return Err(Error::Answered { status }),
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(LONGEST_ANSWER)
            .read_to_vec()
            .map_err(received)?;
        let answer = message::read(&bytes).map_err(Unusable::Malformed)?;
        if answer.request != request {
            return Err(Error::Mismatched {
                asked: request,
                answered: answer.request,
            });
        }
        Ok(answer)
    }
}

/// A caller's document, read through, its first failure kept for the
/// caller: told apart from the connection's, which the agent says too.
struct Watched<'a> {
    inner: &'a mut dyn Read,
    failure: Rc<RefCell<Option<std::io::Error>>>,
}

impl Read for Watched<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buffer).map_err(|error| {
            let said = std::io::Error::new(error.kind(), "the document could not be read");
            self.failure.borrow_mut().get_or_insert(error);
            said
        })
    }
}

/// The number of the request made `count`th: 1 to 2^31 - 1 and round
/// again, the numbers RFC 8010 section 3.1.1 allows.
fn numbered(count: u32) -> u32 {
    count % 0x7FFF_FFFF + 1
}

/// A printer's host, as its URI names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// A name, which a resolver turns into addresses.
    Name(String),
    /// An address: IPv4 as written, IPv6 written in brackets.
    Address(IpAddr),
}

/// A printer's `ipps` URI, read (RFC 7472 section 4): its host -- a name,
/// an IPv4 address or an IPv6 address in brackets -- its port, 631 where it
/// names none, and its path, `/` where it names none. A query or a
/// fragment, which no printer's address carries, user information and an
/// empty or a zero port are refused, so that the address posted to is the
/// one the URI names; and so is an `ipp` URI ([`Error::Unencrypted`]):
/// printing is over IPPS alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    text: String,
    host: Host,
    port: u16,
    path: String,
}

impl Uri {
    /// The URI `uri` says.
    ///
    /// # Errors
    ///
    /// [`Error::Unencrypted`] for an `ipp` URI, [`Error::Address`] for any
    /// other that is no `ipps` URI with a host.
    pub fn read(uri: &str) -> Result<Self, Error> {
        let refused = || Error::Address {
            uri: uri.to_owned(),
        };
        let Some((scheme, rest)) = uri.split_once("://") else {
            return Err(refused());
        };
        if scheme.eq_ignore_ascii_case("ipp") {
            return Err(Error::Unencrypted {
                uri: uri.to_owned(),
            });
        }
        let printable = rest.bytes().all(|byte| (0x21..=0x7E).contains(&byte));
        if !scheme.eq_ignore_ascii_case("ipps") || !printable || rest.contains(['?', '#', '@']) {
            return Err(refused());
        }
        let (authority, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (address, after) = bracketed.split_once(']').ok_or_else(refused)?;
            let address = address.parse::<Ipv6Addr>().map_err(|_| refused())?;
            let port = if after.is_empty() {
                None
            } else {
                Some(after.strip_prefix(':').ok_or_else(refused)?)
            };
            (Host::Address(IpAddr::V6(address)), port)
        } else {
            let (host, port) = match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            };
            let is_name = !host.is_empty()
                && host.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=".contains(&byte)
                });
            if !is_name {
                return Err(refused());
            }
            let host = host.parse().map_or_else(
                |_| Host::Name(host.to_owned()),
                |address| Host::Address(IpAddr::V4(address)),
            );
            (host, port)
        };
        let port = match port {
            None => PORT,
            Some(digits) => match digits.parse::<u16>() {
                Ok(number) if number != 0 && digits.bytes().all(|byte| byte.is_ascii_digit()) => {
                    number
                }
                _ => return Err(refused()),
            },
        };
        Ok(Self {
            text: uri.to_owned(),
            host,
            port,
            path: path.to_owned(),
        })
    }

    /// Its host.
    #[must_use]
    pub fn host(&self) -> &Host {
        &self.host
    }

    /// Its port: the one it names, 631 where it names none.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Its path: the one it names, `/` where it names none.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The URI as it was written, as a request names its printer.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The `https` address it is posted to at its host.
    #[must_use]
    pub fn https(&self) -> String {
        match &self.host {
            Host::Name(name) => format!("https://{name}:{}{}", self.port, self.path),
            Host::Address(address) => self.https_at(*address),
        }
    }

    /// The `https` address it is posted to at `address`.
    #[must_use]
    pub fn https_at(&self, address: IpAddr) -> String {
        match address {
            IpAddr::V4(address) => format!("https://{address}:{}{}", self.port, self.path),
            IpAddr::V6(address) => format!("https://[{address}]:{}{}", self.port, self.path),
        }
    }
}

impl std::fmt::Display for Uri {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl std::str::FromStr for Uri {
    type Err = Error;

    fn from_str(uri: &str) -> Result<Self, Error> {
        Self::read(uri)
    }
}

/// What a failure to read an answer's body is: one longer than its limit,
/// one cut short -- before the end its framing says, or, over TLS, by a
/// connection that ended without TLS's closure before it was whole
/// ([`atomos_https::cut_short`]) -- or a connection that failed.
fn received(error: ureq::Error) -> Error {
    match error {
        ureq::Error::BodyExceedsLimit(_) => Error::Oversized,
        error if atomos_https::cut_short(&error) => Error::Truncated,
        error => Error::Unreachable(error),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{Error, Host, Uri, numbered, received};

    /// The `https` address `uri` is posted to at its host, where it reads.
    fn address(uri: &str) -> Result<String, Error> {
        Uri::read(uri).map(|read| read.https())
    }

    #[test]
    fn an_ipps_address_is_posted_to_over_https_at_port_631_where_it_names_none() {
        assert_eq!(
            address("ipps://printer.local/ipp/print").ok(),
            Some("https://printer.local:631/ipp/print".to_owned())
        );
        assert_eq!(
            address("IPPS://192.168.1.20:8631/ipp/print").ok(),
            Some("https://192.168.1.20:8631/ipp/print".to_owned())
        );
        assert_eq!(
            address("ipps://[fd00::20]").ok(),
            Some("https://[fd00::20]:631/".to_owned())
        );
        assert_eq!(
            address("ipps://[fd00::20]:443/ipp").ok(),
            Some("https://[fd00::20]:443/ipp".to_owned())
        );
    }

    /// Verifies: RFC 7472 section 4 and decision 0249 (a printer named by
    /// an `ipps` URI, its host a name or an address, asked at an address
    /// its caller chose under the URI it names). Technique: equivalence
    /// partitioning -- a name, IPv4, IPv6. Oracle: RFC 3986's forms.
    #[test]
    fn a_uri_s_host_is_a_name_or_an_address_and_it_is_posted_to_where_it_is_told() {
        let named = Uri::read("ipps://printer.lan/ipp/print").expect("a URI");
        assert_eq!(named.host(), &Host::Name("printer.lan".to_owned()));
        assert_eq!((named.port(), named.path()), (631, "/ipp/print"));
        assert_eq!(named.as_str(), "ipps://printer.lan/ipp/print");
        assert_eq!(named.to_string(), named.as_str());
        let at = named.https_at(IpAddr::V4(Ipv4Addr::new(10, 231, 0, 20)));
        assert_eq!(at, "https://10.231.0.20:631/ipp/print");
        let v6 = named.https_at(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x20)));
        assert_eq!(v6, "https://[fd00::20]:631/ipp/print");
        let four: Uri = "ipps://10.231.0.20:8631".parse().expect("a URI");
        assert_eq!(
            four.host(),
            &Host::Address(IpAddr::V4(Ipv4Addr::new(10, 231, 0, 20)))
        );
        assert_eq!((four.port(), four.path()), (8631, "/"));
        let six = Uri::read("ipps://[fd00::20]/ipp").expect("a URI");
        assert_eq!(
            six.host(),
            &Host::Address(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x20)))
        );
        // Digits and dots that are no IPv4 address are a name, which the
        // resolver is asked.
        assert_eq!(
            Uri::read("ipps://10.1/").expect("a URI").host(),
            &Host::Name("10.1".to_owned())
        );
    }

    #[test]
    fn an_address_that_is_no_ipps_uri_with_a_host_is_refused() {
        assert!(matches!(
            address("ipp://printer.local/ipp/print"),
            Err(Error::Unencrypted { .. })
        ));
        for refused in [
            "https://printer.local/ipp/print",
            "printer.local/ipp/print",
            "ipps:///ipp/print",
            "ipps://user@printer.local/",
            "ipps://printer local/",
            "ipps://printer.local/a b",
            // Each would post to another port than the one it names.
            "ipps://printer.local:/ipp",
            "ipps://printer.local:0/ipp",
            "ipps://printer.local:+631/ipp",
            "ipps://printer.local:65536/ipp",
            "ipps://printer.local?x",
            "ipps://printer.local/ipp#x",
            // An IPv6 address is in brackets, closed, and an address.
            "ipps://fd00::20/ipp",
            "ipps://[fd00::20/ipp",
            "ipps://[fd00::20]x/ipp",
            "ipps://[printer]/ipp",
        ] {
            assert!(
                matches!(address(refused), Err(Error::Address { .. })),
                "{refused}"
            );
        }
    }

    #[test]
    fn requests_are_numbered_from_1_to_2_to_the_31_minus_1_and_round_again() {
        assert_eq!(numbered(0), 1);
        assert_eq!(numbered(1), 2);
        assert_eq!(numbered(0x7FFF_FFFE), 0x7FFF_FFFF);
        assert_eq!(numbered(0x7FFF_FFFF), 1);
        assert_eq!(numbered(u32::MAX), 2);
    }

    #[test]
    fn a_body_that_could_not_be_read_is_said_by_why() {
        assert!(matches!(
            received(ureq::Error::BodyExceedsLimit(1)),
            Error::Oversized
        ));
        let cut = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "cut");
        assert!(matches!(received(ureq::Error::Io(cut)), Error::Truncated));
        let incomplete = std::io::Error::other(atomos_https::Incomplete(
            std::io::ErrorKind::ConnectionReset.into(),
        ));
        assert!(matches!(
            received(ureq::Error::Io(incomplete)),
            Error::Truncated
        ));
        let reset = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        assert!(matches!(
            received(ureq::Error::Io(reset)),
            Error::Unreachable(_)
        ));
    }
}
