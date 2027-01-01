// SPDX-License-Identifier: Apache-2.0

//! A printer asked over IPPS through a client of the one HTTPS client's
//! (decision 0249): described, a job validated, printed with its document
//! streamed -- in one request, Print-Job, or created first and its
//! document sent after, Create-Job and Send-Document -- followed, listed
//! and cancelled.
//!
//! **IPPS alone** (roadmap M12.2): a printer is named by an `ipps` URI
//! ([`Uri`]), which RFC 7472 maps to `https` at port 631 where it names
//! none; an `ipp` URI is refused before anything is sent, and so is any
//! other. It is asked at the URI's host, or at one address of it its
//! caller chose ([`Printer::at`]) -- the print service, which judges where
//! a name leads before a byte goes there. The client decides whom TLS
//! takes the printer for -- the key a person confirmed
//! (`atomos_https::Client::for_device`), or the project's authority for
//! the print service -- and this module never reaches a printer past it.
//!
//! Each request is an HTTP POST of `application/ipp`, the message's
//! attributes and then, for Print-Job and Send-Document, the document copied from the
//! caller as it is read, never held whole: its body goes in chunks (RFC
//! 9112 section 7.1), which IPP asks every printer to take (RFC 8010
//! section 4). Each request follows no redirect -- its client's policy
//! follows none, and answers a redirect as any other status -- and each
//! step is bounded: the connection -- a TLS handshake among it -- and the
//! request sent by the answer's bound, 30 seconds unless set, a document
//! sent by its own, ten minutes, and the answer, its head and its body, by
//! the answer's bound again, its body read up to [`LONGEST_ANSWER`]; the
//! whole of a request by its steps and its body together. An answer of
//! another status than HTTP's 200 is said by it, and one that repeats
//! another request's number is refused.
//!
//! Whether a request is made again where the printer says it is busy is
//! its caller's to decide: the status says so ([`crate::status::Status::is_temporary`]).
//! So is whether a request whose answer did not come may have been taken:
//! [`Error::took_nothing`] says where it cannot have been.
//! So is holding a ticket to what the printer supports before it is sent
//! ([`Ticket::held_to`]), with the description the caller holds: the
//! printer judges what it is sent all the same.

use std::cell::RefCell;
use std::io::Read;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use atomos_http_agent::policy::Steps;
use atomos_http_agent::{Bound, Unread};
use atomos_uri::Reference;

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

/// A printer at one `ipps` address, asked through one client.
#[derive(Debug)]
pub struct Printer {
    client: atomos_https::Client,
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
        /// Why it does not read as a URI, where it does not.
        #[source]
        why: Option<atomos_uri::Error>,
    },
    /// The printer's address is an `ipp` URI, which IPPS alone refuses.
    #[error("{uri:?} is reached without TLS, which printing over IPPS alone refuses")]
    Unencrypted {
        /// The address given.
        uri: String,
    },
    /// Nothing sent: the printer could not be connected to, or the client
    /// refused its key or failed in TLS's handshake, before a byte of the
    /// request's IPP message was handed to the connection.
    #[error("the printer could not be reached")]
    Unsent(#[source] atomos_http_agent::Failure),
    /// No answer: the connection failed, or a step took too long, once the
    /// request's IPP message had begun to be sent.
    #[error("the printer's answer did not come")]
    Unreachable(#[source] atomos_http_agent::Failure),
    /// The document could not be read from the caller.
    #[error("the document could not be read")]
    Document(#[source] std::io::Error),
    /// An HTTP status other than 200.
    #[error("the printer answered with HTTP status {status}")]
    Answered {
        /// The status.
        status: u16,
    },
    /// An answer whose body was not read whole: longer than
    /// [`LONGEST_ANSWER`], cut short, still arriving when its time was
    /// over, or its connection failed -- as the one bounded read says why.
    #[error("the printer's answer could not be read whole within its bound")]
    Unread(#[source] Unread),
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

impl Error {
    /// Whether the printer certainly took nothing of the request: it was
    /// never sent -- the address refused, the request not written, or no
    /// byte of its IPP message handed to a connection ([`Error::Unsent`])
    /// -- or the printer answered it with a refusal: an HTTP status other
    /// than 200, or an IPP status of no success. Where this is false, the
    /// printer may have taken the request and acted on it, whatever came of
    /// its answer: it did not come, came cut short or late, or could not be
    /// read.
    #[must_use]
    pub fn took_nothing(&self) -> bool {
        match self {
            Self::Address { .. }
            | Self::Unencrypted { .. }
            | Self::Unwritable(_)
            | Self::Unsent(_)
            | Self::Answered { .. }
            | Self::Unusable(Unusable::Refused { .. }) => true,
            Self::Unreachable(_)
            | Self::Document(_)
            | Self::Unread(_)
            | Self::Mismatched { .. }
            | Self::Unusable(_) => false,
        }
    }
}

/// Which of a person's jobs Get-Jobs lists (RFC 8011 section 4.2.6.1,
/// `which-jobs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    /// The jobs not over: `not-completed`.
    NotCompleted,
    /// The jobs over -- completed, cancelled or aborted -- that the printer
    /// still keeps: `completed`.
    Completed,
}

impl Which {
    /// Its keyword.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::NotCompleted => "not-completed",
            Self::Completed => "completed",
        }
    }
}

impl Printer {
    /// The printer at `uri`, an `ipps` URI, asked through `client`, at the
    /// URI's host.
    ///
    /// # Errors
    ///
    /// [`Error::Unencrypted`] for an `ipp` URI, [`Error::Address`] for any
    /// other that is no `ipps` URI with a host.
    pub fn new(client: atomos_https::Client, uri: &str) -> Result<Self, Error> {
        let read = Uri::read(uri)?;
        let address = read.https();
        Ok(Self::asked_at(client, read, address))
    }

    /// The printer at `uri`, asked through `client` at `address`, one its
    /// host is at, which the caller chose: the requests name `uri` as their
    /// printer, and go to `address` at the URI's port and path. The client
    /// takes the printer by its key, so that the address it is reached at
    /// names it to nobody.
    #[must_use]
    pub fn at(client: atomos_https::Client, uri: &Uri, address: IpAddr) -> Self {
        let posted = uri.https_at(address);
        Self::asked_at(client, uri.clone(), posted)
    }

    /// The printer at `uri`, its requests posted to `address`.
    fn asked_at(client: atomos_https::Client, uri: Uri, address: String) -> Self {
        Self {
            client,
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

    /// `ticket`'s job created, its document to follow by
    /// [`Printer::send_document`]: Create-Job. The job, as the printer says
    /// it took it -- with no document, it prints nothing.
    ///
    /// # Errors
    ///
    /// [`Error`] where the printer could not be reached, refused the job,
    /// or its answer could not be used.
    pub fn create(&self, ticket: &Ticket) -> Result<Job, Error> {
        let mut operation = self.addressed(None, &ticket.user);
        operation.extend(ticket.creation_attributes());
        let answer = self.asked(
            Operation::CreateJob,
            operation,
            ticket.job_attributes(),
            None,
        )?;
        Ok(job::said(&answer)?)
    }

    /// The document of the job numbered `id`, which Create-Job made for
    /// `ticket`, sent as its one document and its last: Send-Document,
    /// `document` copied into the request as it is read. The job, as the
    /// printer says it took it.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] where `document` could not be read, and
    /// [`Error`] where the printer could not be reached, refused the
    /// document, or its answer could not be used.
    pub fn send_document(
        &self,
        id: i32,
        ticket: &Ticket,
        document: &mut dyn Read,
    ) -> Result<Job, Error> {
        let mut operation = self.addressed(Some(id), &ticket.user);
        operation.extend(ticket.document_attributes());
        operation.push(Attribute::new("last-document", vec![Value::Boolean(true)]));
        let answer = self.asked(
            Operation::SendDocument,
            operation,
            Vec::new(),
            Some(document),
        )?;
        Ok(job::said(&answer)?)
    }

    /// The jobs of `user` the printer lists as `which` says: Get-Jobs,
    /// with `my-jobs`, each with the attributes a job is read from.
    ///
    /// # Errors
    ///
    /// [`Error`] where the printer could not be reached, refused the
    /// request, or its answer could not be used.
    pub fn jobs(&self, user: &str, which: Which) -> Result<Vec<Job>, Error> {
        let mut operation = self.addressed(None, user);
        operation.extend([
            Attribute::new("which-jobs", vec![Value::keyword(which.word())]),
            Attribute::new("my-jobs", vec![Value::Boolean(true)]),
            Attribute::new(
                "requested-attributes",
                job::REQUESTED
                    .iter()
                    .map(|name| Value::keyword(name))
                    .collect(),
            ),
        ]);
        let answer = self.asked(Operation::GetJobs, operation, Vec::new(), None)?;
        Ok(job::listed(&answer)?)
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
        let mut body = Pulled {
            inner: head.as_slice().chain(Watched {
                inner: document,
                failure: Rc::clone(&failure),
            }),
            pulled: false,
        };
        let steps = Steps {
            resolve: None,
            connect: Some(self.answer),
            send: Some(self.answer),
            send_body: Some(self.document),
            answer: Some(self.answer),
        };
        let sent = self
            .client
            .post(&self.address)
            .steps(steps)
            .within(steps.total().saturating_add(self.answer))
            .header("Content-Type", "application/ipp")
            .send_from(&mut body, Bound::new(LONGEST_ANSWER, self.answer));
        if let Some(error) = failure.borrow_mut().take() {
            return Err(Error::Document(error));
        }
        // A request none of whose message was taken from it was sent to no
        // printer: the connection, or TLS over it, failed first.
        let pulled = body.pulled;
        let response = sent.map_err(|failure| {
            if pulled {
                Error::Unreachable(failure)
            } else {
                Error::Unsent(failure)
            }
        })?;
        match response.status() {
            200 => {}
            status => return Err(Error::Answered { status }),
        }
        let bytes = response.read().map_err(Error::Unread)?;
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

/// A request's body, read through, and whether anything was taken from it
/// yet: what the connection may have carried of it.
struct Pulled<R> {
    inner: R,
    pulled: bool,
}

impl<R: Read> Read for Pulled<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.pulled |= read > 0;
        Ok(read)
    }
}

/// A caller's document, read through, its first failure kept for the
/// caller: told apart from the connection's, which the client says too.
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

/// A printer's `ipps` URI (RFC 7472 section 4), read by atomos-uri's one
/// reader of URI references: its host -- a name, an IPv4 address or an
/// IPv6 address in brackets -- its port, 631 where it names none (an empty
/// one among them, RFC 3986 section 3.2.3), and its path, `/` where it
/// names none. A query or a fragment, which no printer's address carries,
/// user information and a zero port are refused, so that the address
/// posted to is the one the URI names; and so is an `ipp` URI
/// ([`Error::Unencrypted`]): printing is over IPPS alone.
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
        let refused = |why| Error::Address {
            uri: uri.to_owned(),
            why,
        };
        let reference = Reference::read(uri).map_err(|why| refused(Some(why)))?;
        match reference.scheme() {
            Some("ipps") => {}
            Some("ipp") => {
                return Err(Error::Unencrypted {
                    uri: uri.to_owned(),
                });
            }
            _ => return Err(refused(None)),
        }
        let authority = reference.authority().ok_or_else(|| refused(None))?;
        let (None, Some(host), None, None) = (
            authority.userinfo(),
            authority.host(),
            reference.query(),
            reference.fragment(),
        ) else {
            return Err(refused(None));
        };
        let port = match authority.port() {
            None => PORT,
            Some(0) => return Err(refused(None)),
            Some(port) => port,
        };
        let host = match host {
            atomos_uri::Host::Name(name) => Host::Name(name.as_str().to_owned()),
            atomos_uri::Host::V4(address) => Host::Address(IpAddr::V4(*address)),
            atomos_uri::Host::V6(address) => Host::Address(IpAddr::V6(*address)),
        };
        Ok(Self {
            text: uri.to_owned(),
            host,
            port,
            path: reference.origin_form(),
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use atomos_http_agent::{Came, Failure, Given, Late, Step, Unread};

    use super::{Error, Host, Uri, Which, numbered};
    use crate::Unusable;
    use crate::message::Malformed;
    use crate::status::Status;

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
        // An empty port is none (RFC 3986 section 3.2.3), and a host is
        // written as atomos-uri writes it.
        assert_eq!(
            address("ipps://Printer.LOCAL.:/ipp").ok(),
            Some("https://printer.local:631/ipp".to_owned())
        );
        let Err(refused) = address("ipps://printer:x/") else {
            panic!("a port that is no number reads");
        };
        assert_eq!(
            atomos_error::said(&refused),
            "\"ipps://printer:x/\" is no ipps address of a printer: the port \"x\" is no number \
             from 0 to 65535, at byte 15"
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
            "ipps://127.1/ipp",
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

    /// The printer's host and port the failures of these tests name.
    const AT: &str = "192.0.2.1:631";

    /// Half of a four-byte answer: what came of one cut short or late.
    const CAME: Came = Came {
        bytes: 2,
        of: Some(4),
    };

    /// The system's error of a connection that went.
    fn gone() -> std::io::Error {
        std::io::Error::other("gone")
    }

    /// The connection to [`AT`], broken.
    fn connection() -> Failure {
        Failure::Connection {
            at: AT.to_owned(),
            cause: gone(),
        }
    }

    /// `step` of a request to [`AT`] late, with what `came` of its answer.
    fn late(step: Step, came: Option<Came>) -> Late {
        Late {
            at: AT.to_owned(),
            step,
            given: Given::Step(Duration::ZERO),
            came,
        }
    }

    /// Verifies: REQ-PRINT-123 (a request is taken to have reached nothing
    /// only where it cannot have: never sent, or refused by the printer's
    /// own answer; every failure once its message began to be sent may
    /// have been acted on). Technique: equivalence partitioning, every
    /// variant of the error. Oracle: RFC 9110 and RFC 8011 -- an answer
    /// of a status but 200, or of an IPP status of no success, is the
    /// printer's refusal; and the client's own order: nothing of a request
    /// is sent before the connection and its TLS are made.
    #[test]
    fn a_request_took_nothing_only_where_it_cannot_have_reached_the_printer() {
        for (error, took_nothing) in [
            (
                Error::Address {
                    uri: "x".to_owned(),
                    why: None,
                },
                true,
            ),
            (
                Error::Unencrypted {
                    uri: "ipp://p/".to_owned(),
                },
                true,
            ),
            (Error::Unwritable(Malformed::Crowded), true),
            (Error::Unsent(connection()), true),
            (
                Error::Unsent(Failure::Late(late(Step::Connect, None))),
                true,
            ),
            (Error::Answered { status: 500 }, true),
            (
                Error::Unusable(Unusable::Refused {
                    status: Status(0x0507),
                }),
                true,
            ),
            (Error::Unreachable(connection()), false),
            (
                Error::Unreachable(Failure::Late(late(Step::Answer, None))),
                false,
            ),
            (Error::Document(gone()), false),
            (
                Error::Unread(Unread::Oversized {
                    at: AT.to_owned(),
                    most: 1,
                }),
                false,
            ),
            (
                Error::Unread(Unread::CutShort {
                    at: AT.to_owned(),
                    came: CAME,
                }),
                false,
            ),
            (
                Error::Unread(Unread::Late(late(Step::Body, Some(CAME)))),
                false,
            ),
            (Error::Unread(Unread::Broken(connection())), false),
            (Error::Unread(Unread::Untaken(gone())), false),
            (
                Error::Mismatched {
                    asked: 1,
                    answered: 2,
                },
                false,
            ),
            (
                Error::Unusable(Unusable::Malformed(Malformed::Crowded)),
                false,
            ),
            (
                Error::Unusable(Unusable::Missing {
                    attribute: "job-id",
                }),
                false,
            ),
        ] {
            assert_eq!(
                error.took_nothing(),
                took_nothing,
                "{}",
                atomos_error::said(&error)
            );
        }
        assert_eq!(
            atomos_error::said(&Error::Unsent(Failure::Unconnected {
                at: AT.to_owned(),
                cause: gone(),
            })),
            "the printer could not be reached: no connection to 192.0.2.1:631 could be made: \
             gone"
        );
        assert_eq!(
            atomos_error::said(&Error::Unreachable(Failure::Late(late(Step::Answer, None)))),
            "the printer's answer did not come: 192.0.2.1:631 had not begun its answer within \
             0 ms"
        );
        assert_eq!(
            [Which::NotCompleted, Which::Completed].map(Which::word),
            ["not-completed", "completed"]
        );
    }
}
