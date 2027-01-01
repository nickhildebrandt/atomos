// SPDX-License-Identifier: Apache-2.0

//! The client's half of the protocol, as an automaton its caller drives:
//! the directory, a nonce, the account, the order, each authorization and
//! its challenge, the finalization with a certificate signing request, and
//! the certificate (RFC 8555 section 7). The automaton holds no clock, no
//! socket and no key: it says what to send ([`Step::Send`]), how long to
//! wait ([`Step::Wait`]), which challenge to answer ([`Step::Answer`]), and
//! is handed each response and the moment it came, so that the caller's
//! transport -- atomos-https on a device -- its clock and its signer -- the
//! device's TPM -- are the caller's alone. What it sends is atomos-http's
//! request head and a body, and what it is handed atomos-http's response
//! head and a body: the one model of an HTTP message in atomos.
//!
//! Every response's `Replay-Nonce` is kept for the next request; a request
//! refused with `badNonce` is signed again with the nonce the refusal
//! carried, at most [`NONCE_RETRIES`] times in a row (RFC 8555 section
//! 6.5). A resource being processed is asked for again after the
//! `Retry-After` it gave -- read by atomos-http's one reader of it -- or
//! the plan's pause, at most the plan's patience times.
//!
//! The client binds no external account (RFC 8555 section 7.3.4): a device
//! is admitted by its TPM, never by a code it carries (Q-484), and an
//! external client that binds its account (roadmap M18.14) brings its own.

use std::collections::VecDeque;

use atomos_cryptography::base64::encode_url;
use atomos_cryptography::jose::{Signer, Unsigned};
use atomos_http::{Request, RequestLine, Response, Scheme, Target};
use jiff::Timestamp;

use crate::json::{self, Malformed};
use crate::jws;
use crate::key::KeyAuthorization;
use crate::media::{self, JOSE, PROBLEM};
use crate::nonce::{self, Nonce};
use crate::problem::{Kind, Problem};
use crate::renewal::CertificateIdentifier;
use crate::resource::{
    Authorization, ChallengeKind, Directory, Finalize, Identifier, NewAccount, NewOrder, Order,
    Token, Url,
};
use crate::status::{AuthorizationStatus, ChallengeStatus, OrderStatus};

/// The most times in a row a request is signed again after `badNonce`.
pub const NONCE_RETRIES: u32 = 3;

/// What the client is to get, and how.
#[derive(Debug)]
pub struct Plan {
    /// The directory's URL.
    pub directory: Url,
    /// What the certificate is to name.
    pub identifiers: Vec<Identifier>,
    /// The kind of challenge the caller answers.
    pub challenge: ChallengeKind,
    /// The certificate signing request, PKCS #10 in DER.
    pub request: Vec<u8>,
    /// The account's contacts.
    pub contact: Vec<String>,
    /// Whether the account agrees to the CA's terms of service.
    pub terms_of_service_agreed: bool,
    /// The certificate the new one replaces (RFC 9773 section 5).
    pub replaces: Option<CertificateIdentifier>,
    /// The profile it is to be issued under.
    pub profile: Option<String>,
    /// The seconds to wait where a response names no `Retry-After`.
    pub pause: u64,
    /// The most times one resource is asked for while it is processed.
    pub patience: u32,
}

/// A request to send: where, its head and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
    /// The URL it is sent to, as the CA named it: what a client of
    /// atomos-https asks.
    pub url: Url,
    /// Its head, as it is written on the connection: its method, the URL's
    /// path and query in origin form, `Host`, and a POST's `Content-Type`,
    /// [`JOSE`] (RFC 9112 section 3.2.1, RFC 8555 section 6.2). The fields
    /// that frame its body are the HTTP client's to write.
    pub head: Request,
    /// Its body: a POST's JWS, empty for a GET or a HEAD.
    pub body: Vec<u8>,
}

impl Exchange {
    /// A request by `method` to `url`, with `body` where it is a POST's:
    /// sent as [`JOSE`].
    ///
    /// # Errors
    ///
    /// [`Failure::Unaddressed`], where `url` is no `https` URL, or its path
    /// is none a request line holds.
    pub fn to(method: &str, url: Url, body: Option<Vec<u8>>) -> Result<Self, Failure> {
        let unaddressed = || Failure::Unaddressed { url: url.clone() };
        let Ok(Target::Absolute {
            scheme: Scheme::Https,
            authority,
            path,
        }) = Target::read(method, url.as_str())
        else {
            return Err(unaddressed());
        };
        // The path and query in origin form: `/` where the URL names no
        // path (RFC 9112 section 3.2.1).
        let rest = &url.as_str()[path..];
        let target = if rest.starts_with('/') {
            rest.to_owned()
        } else {
            format!("/{rest}")
        };
        let head = RequestLine::new(method, &target)
            .map(Request::new)
            .and_then(|head| head.with("Host", authority.to_string()))
            .and_then(|head| match body {
                Some(_) => head.with("Content-Type", JOSE),
                None => Ok(head),
            })
            .map_err(|_| unaddressed())?;
        Ok(Self {
            url,
            head,
            body: body.unwrap_or_default(),
        })
    }
}

/// What the caller is to do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send the request and hand its response to [`Client::receive`].
    Send(Exchange),
    /// Wait so many seconds, then call [`Client::resume`].
    Wait(u64),
    /// Make the answer to a challenge ready -- serve it, publish it, or
    /// attest -- then hand its payload to [`Client::answer`].
    Answer(Task),
    /// The certificate is issued.
    Done(Issued),
}

/// A challenge to answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    /// What it proves.
    pub identifier: Identifier,
    /// Its kind.
    pub kind: ChallengeKind,
    /// Its token.
    pub token: Token,
    /// The key authorization its answer holds: for `device-attest-01`,
    /// its digest is the TPM's qualifying data.
    pub key_authorization: KeyAuthorization,
}

/// The payload a challenge is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// An empty object: `http-01`, `dns-01` and `tls-alpn-01`, whose
    /// answer is served or published.
    Ready,
    /// `device-attest-01`'s attestation object, CBOR
    /// ([`crate::attestation::write`]).
    Attestation(Vec<u8>),
}

/// The certificate issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// The chain, PEM, the certificate first.
    pub chain: Vec<u8>,
    /// The account's URL.
    pub account: Url,
    /// The order's URL.
    pub order: Url,
}

atomos_error::error! {
    /// Why the client stopped.
    #[derive(Debug)]
    pub enum Failure {
        /// The server refused, with its problem.
        #[error("the CA refused {during}")]
        Refused {
            /// What was asked.
            during: &'static str,
            /// The problem.
            #[source]
            problem: Box<Problem>,
        },
        /// The CA named a URL no request can be sent to: no `https` URL, or
        /// one whose path no request line holds (RFC 8555 section 6.1).
        #[error("the CA named `{url}`, which is no https URL a request can be sent to")]
        Unaddressed {
            /// The URL.
            url: Url,
        },
        /// The response is not the object it should be.
        #[error("the CA's answer to {during} is not its object")]
        Malformed {
            /// What was asked.
            during: &'static str,
            /// Why.
            #[source]
            why: Malformed,
        },
        /// A header field the response must carry is missing.
        #[error("the CA's answer to {during} carries no `{field}`")]
        Missing {
            /// What was asked.
            during: &'static str,
            /// The field.
            field: &'static str,
        },
        /// An authorization offers no challenge of the plan's kind.
        #[error("the authorization of `{}` offers no `{}` challenge", identifier.value, kind.word())]
        NoChallenge {
            /// The kind.
            kind: ChallengeKind,
            /// The identifier.
            identifier: Identifier,
        },
        /// An order, an authorization or the challenge answered failed.
        #[error("the {what} is {status}")]
        Failed {
            /// "order", "authorization" or "challenge".
            what: &'static str,
            /// Its state.
            status: &'static str,
            /// Why, where the CA said.
            #[source]
            problem: Option<Box<Problem>>,
        },
        /// A resource stayed in processing past the plan's patience.
        #[error("the {0} was still processing after the plan's patience")]
        Impatient(&'static str),
        /// A request could not be signed.
        #[error("a request could not be signed")]
        Unsigned(#[source] Unsigned),
        /// The caller called out of turn.
        #[error("the client was not waiting for {0}")]
        OutOfTurn(&'static str),
    }
}

/// A POST to make: where, and what, and whether it is signed by the key
/// itself (a new account).
#[derive(Debug, Clone)]
struct Outgoing {
    url: Url,
    payload: Option<Vec<u8>>,
    by_key: bool,
    expect: Expect,
}

/// What the response being waited for answers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expect {
    Directory,
    Nonce,
    Account,
    Order,
    /// An authorization, asked for again after its challenge was answered
    /// where `answered`.
    Authorization {
        url: Url,
        answered: bool,
    },
    Challenge {
        authorization: Url,
    },
    /// The order, before finalization (`finalised` false) or after.
    OrderState {
        finalised: bool,
    },
    Certificate,
}

/// The client's automaton.
pub struct Client<S> {
    signer: S,
    plan: Plan,
    nonce: Option<Nonce>,
    directory: Option<Directory>,
    account: Option<Url>,
    order: Option<Url>,
    finalize: Option<Url>,
    authorizations: VecDeque<Url>,
    /// The POST last sent, to send again after `badNonce`, or the one to
    /// send once a nonce or a wait is had.
    outgoing: Option<Outgoing>,
    expect: Option<Expect>,
    /// The challenge being answered: its URL and its authorization's.
    answering: Option<(Url, Url)>,
    retries: u32,
    polls: u32,
}

impl<S> std::fmt::Debug for Client<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("plan", &self.plan)
            .field("account", &self.account)
            .field("order", &self.order)
            .field("expect", &self.expect)
            .finish_non_exhaustive()
    }
}

impl<S: Signer> Client<S> {
    /// A client that signs with `signer` and follows `plan`.
    pub const fn new(signer: S, plan: Plan) -> Self {
        Self {
            signer,
            plan,
            nonce: None,
            directory: None,
            account: None,
            order: None,
            finalize: None,
            authorizations: VecDeque::new(),
            outgoing: None,
            expect: None,
            answering: None,
            retries: 0,
            polls: 0,
        }
    }

    /// The first step: the directory asked for.
    ///
    /// # Errors
    ///
    /// [`Failure::Unaddressed`], where the plan's directory is no https
    /// URL.
    pub fn start(&mut self) -> Result<Step, Failure> {
        let exchange = Exchange::to("GET", self.plan.directory.clone(), None)?;
        self.expect = Some(Expect::Directory);
        Ok(Step::Send(exchange))
    }

    /// The step after `response` and its `body`, the response to the
    /// request last sent, which came at `now`: the moment a `Retry-After`
    /// is counted from.
    ///
    /// # Errors
    ///
    /// [`Failure`], where the client stops.
    pub fn receive(
        &mut self,
        response: &Response,
        body: &[u8],
        now: Timestamp,
    ) -> Result<Step, Failure> {
        let expect = self.expect.take().ok_or(Failure::OutOfTurn("a response"))?;
        let fields = response.fields();
        if let Some(nonce) = fields.text(nonce::HEADER).and_then(Nonce::read) {
            self.nonce = Some(nonce);
        }
        let during = expect.during();
        // A problem is said by an error's status or by its media type.
        if response.status() >= 400
            || fields
                .media_type()
                .is_some_and(|named| media::is(&named, PROBLEM))
        {
            return self.refused(response.status(), body, during);
        }
        self.retries = 0;
        let pause = self.pause(response, now);
        match expect {
            Expect::Directory => {
                let directory: Directory = read(during, body)?;
                self.new_account(directory)
            }
            Expect::Nonce => {
                let outgoing = self.outgoing.take().ok_or(Failure::OutOfTurn("a nonce"))?;
                if self.nonce.is_none() {
                    return Err(Failure::Missing {
                        during,
                        field: nonce::HEADER,
                    });
                }
                self.post(outgoing)
            }
            Expect::Account => {
                self.account = Some(located(response, during)?);
                let payload = NewOrder {
                    identifiers: self.plan.identifiers.clone(),
                    not_before: None,
                    not_after: None,
                    replaces: self.plan.replaces.as_ref().map(ToString::to_string),
                    profile: self.plan.profile.clone(),
                };
                let url = self.directory()?.new_order.clone();
                self.post(Outgoing {
                    url,
                    payload: Some(json::write(&payload)),
                    by_key: false,
                    expect: Expect::Order,
                })
            }
            Expect::Order => {
                self.order = Some(located(response, during)?);
                let order: Order = read(during, body)?;
                self.finalize = Some(order.finalize);
                self.authorizations = order.authorizations.into();
                self.next_authorization()
            }
            Expect::Authorization { url, answered } => {
                let authorization: Authorization = read(during, body)?;
                self.authorization(url, answered, &authorization, pause)
            }
            Expect::Challenge { authorization } => {
                self.polls = 0;
                self.wait(
                    pause,
                    Outgoing {
                        url: authorization.clone(),
                        payload: None,
                        by_key: false,
                        expect: Expect::Authorization {
                            url: authorization,
                            answered: true,
                        },
                    },
                )
            }
            Expect::OrderState { finalised } => {
                let order: Order = read(during, body)?;
                self.order_state(finalised, order, pause)
            }
            Expect::Certificate => Ok(Step::Done(Issued {
                chain: body.to_vec(),
                account: self
                    .account
                    .clone()
                    .ok_or(Failure::OutOfTurn("a certificate"))?,
                order: self
                    .order
                    .clone()
                    .ok_or(Failure::OutOfTurn("a certificate"))?,
            })),
        }
    }

    /// The step after a refusal of `status` whose body is `body`, during
    /// `during`: the request signed again where the CA refused its nonce,
    /// at most [`NONCE_RETRIES`] times in a row, else the CA's problem.
    fn refused(&mut self, status: u16, body: &[u8], during: &'static str) -> Result<Step, Failure> {
        let problem = Problem::read(body).unwrap_or_else(|_| Problem {
            status: Some(status),
            ..Problem::new(Kind::blank(), "no problem document")
        });
        if problem.kind == Kind::BadNonce
            && self.retries < NONCE_RETRIES
            && let Some(outgoing) = self.outgoing.take()
        {
            self.retries += 1;
            return self.post(outgoing);
        }
        Err(Failure::Refused {
            during,
            problem: Box::new(problem),
        })
    }

    /// The seconds to wait before a resource being processed is asked for
    /// again after `response`, which came at `now`: what its `Retry-After`
    /// says, or the plan's pause.
    fn pause(&self, response: &Response, now: Timestamp) -> u64 {
        let now = now.as_second().max(0).unsigned_abs();
        response
            .fields()
            .text("Retry-After")
            .and_then(|text| atomos_http::retry_after(text, now))
            .unwrap_or(self.plan.pause)
    }

    /// The step after the caller made the answer to the challenge of
    /// [`Step::Answer`] ready, with `payload`.
    ///
    /// # Errors
    ///
    /// [`Failure::OutOfTurn`], where no challenge was being answered.
    pub fn answer(&mut self, payload: Payload) -> Result<Step, Failure> {
        let (challenge, authorization) = self
            .answering
            .take()
            .ok_or(Failure::OutOfTurn("an answer"))?;
        let body = match payload {
            Payload::Ready => b"{}".to_vec(),
            Payload::Attestation(object) => json::write(&crate::resource::AttestationAnswer {
                att_obj: encode_url(&object),
            }),
        };
        self.post(Outgoing {
            url: challenge,
            payload: Some(body),
            by_key: false,
            expect: Expect::Challenge { authorization },
        })
    }

    /// The step after the wait of [`Step::Wait`].
    ///
    /// # Errors
    ///
    /// [`Failure::OutOfTurn`], where nothing was waited for.
    pub fn resume(&mut self) -> Result<Step, Failure> {
        let outgoing = self
            .outgoing
            .take()
            .ok_or(Failure::OutOfTurn("a resumption"))?;
        self.post(outgoing)
    }

    /// The account asked for, by the key itself, at `directory`'s
    /// `newAccount`.
    fn new_account(&mut self, directory: Directory) -> Result<Step, Failure> {
        let url = directory.new_account.clone();
        self.directory = Some(directory);
        let payload = NewAccount {
            contact: self.plan.contact.clone(),
            terms_of_service_agreed: self.plan.terms_of_service_agreed.then_some(true),
            only_return_existing: false,
            external_account_binding: None,
        };
        self.post(Outgoing {
            url,
            payload: Some(json::write(&payload)),
            by_key: true,
            expect: Expect::Account,
        })
    }

    /// The directory, read before anything else.
    fn directory(&self) -> Result<&Directory, Failure> {
        self.directory
            .as_ref()
            .ok_or(Failure::OutOfTurn("a directory"))
    }

    /// `outgoing` signed and sent, or a nonce asked for first.
    fn post(&mut self, outgoing: Outgoing) -> Result<Step, Failure> {
        let Some(nonce) = self.nonce.take() else {
            let url = self.directory()?.new_nonce.clone();
            let exchange = Exchange::to("HEAD", url, None)?;
            self.outgoing = Some(outgoing);
            self.expect = Some(Expect::Nonce);
            return Ok(Step::Send(exchange));
        };
        let account = if outgoing.by_key {
            None
        } else {
            Some(
                self.account
                    .as_ref()
                    .ok_or(Failure::OutOfTurn("an account"))?,
            )
        };
        let jws = jws::sign(
            &self.signer,
            account,
            &nonce,
            &outgoing.url,
            outgoing.payload.as_deref(),
        )
        .map_err(Failure::Unsigned)?;
        let exchange = Exchange::to("POST", outgoing.url.clone(), Some(json::write(&jws)))?;
        self.expect = Some(outgoing.expect.clone());
        self.outgoing = Some(outgoing);
        Ok(Step::Send(exchange))
    }

    /// `next` to be sent after `pause` seconds; past the plan's patience, a
    /// failure.
    fn wait(&mut self, pause: u64, next: Outgoing) -> Result<Step, Failure> {
        if self.polls >= self.plan.patience {
            return Err(Failure::Impatient(next.expect.during()));
        }
        self.polls += 1;
        self.outgoing = Some(next);
        Ok(Step::Wait(pause))
    }

    /// The next authorization asked for, or, with none left, the order.
    fn next_authorization(&mut self) -> Result<Step, Failure> {
        self.polls = 0;
        match self.authorizations.pop_front() {
            Some(url) => self.post(Outgoing {
                url: url.clone(),
                payload: None,
                by_key: false,
                expect: Expect::Authorization {
                    url,
                    answered: false,
                },
            }),
            None => self.post(Outgoing {
                url: self.order.clone().ok_or(Failure::OutOfTurn("an order"))?,
                payload: None,
                by_key: false,
                expect: Expect::OrderState { finalised: false },
            }),
        }
    }

    /// The step after the authorization at `url` was read.
    fn authorization(
        &mut self,
        url: Url,
        answered: bool,
        authorization: &Authorization,
        pause: u64,
    ) -> Result<Step, Failure> {
        match authorization.status {
            AuthorizationStatus::Valid => return self.next_authorization(),
            AuthorizationStatus::Pending => {}
            failed => {
                return Err(Failure::Failed {
                    what: "authorization",
                    status: failed.word(),
                    problem: authorization
                        .challenges
                        .iter()
                        .find_map(|challenge| challenge.error.clone())
                        .map(Box::new),
                });
            }
        }
        let challenge = authorization
            .challenges
            .iter()
            .find(|challenge| challenge.kind == self.plan.challenge)
            .ok_or_else(|| Failure::NoChallenge {
                kind: self.plan.challenge.clone(),
                identifier: authorization.identifier.clone(),
            })?;
        match (&challenge.token, challenge.status, answered) {
            // A server may leave the authorization pending for another
            // try; this client answers once, and its challenge failed.
            (_, ChallengeStatus::Invalid, _) => Err(Failure::Failed {
                what: "challenge",
                status: ChallengeStatus::Invalid.word(),
                problem: challenge.error.clone().map(Box::new),
            }),
            (Some(token), ChallengeStatus::Pending, false) => {
                self.answering = Some((challenge.url.clone(), url));
                Ok(Step::Answer(Task {
                    identifier: authorization.identifier.clone(),
                    kind: challenge.kind.clone(),
                    token: token.clone(),
                    key_authorization: KeyAuthorization::new(token, self.signer.key()),
                }))
            }
            (None, _, false) => Err(Failure::Missing {
                during: "an authorization",
                field: "token",
            }),
            _ => self.wait(
                pause,
                Outgoing {
                    url: url.clone(),
                    payload: None,
                    by_key: false,
                    expect: Expect::Authorization {
                        url,
                        answered: true,
                    },
                },
            ),
        }
    }

    /// The step after the order was read, before its finalization or
    /// after.
    fn order_state(&mut self, finalised: bool, order: Order, pause: u64) -> Result<Step, Failure> {
        let url = self.order.clone().ok_or(Failure::OutOfTurn("an order"))?;
        match (order.status, finalised) {
            (OrderStatus::Ready, false) => {
                self.polls = 0;
                let payload = Finalize {
                    csr: encode_url(&self.plan.request),
                };
                self.post(Outgoing {
                    url: self
                        .finalize
                        .clone()
                        .ok_or(Failure::OutOfTurn("an order"))?,
                    payload: Some(json::write(&payload)),
                    by_key: false,
                    expect: Expect::OrderState { finalised: true },
                })
            }
            (OrderStatus::Valid, true) => {
                let certificate = order.certificate.ok_or(Failure::Missing {
                    during: "an order",
                    field: "certificate",
                })?;
                self.post(Outgoing {
                    url: certificate,
                    payload: None,
                    by_key: false,
                    expect: Expect::Certificate,
                })
            }
            (OrderStatus::Pending, false) | (OrderStatus::Processing, true) => self.wait(
                pause,
                Outgoing {
                    url,
                    payload: None,
                    by_key: false,
                    expect: Expect::OrderState { finalised },
                },
            ),
            (status, _) => Err(Failure::Failed {
                what: "order",
                status: status.word(),
                problem: order.error.map(Box::new),
            }),
        }
    }
}

impl Expect {
    /// What it was asked, for a failure's words.
    const fn during(&self) -> &'static str {
        match self {
            Self::Directory => "the directory",
            Self::Nonce => "a nonce",
            Self::Account => "the account",
            Self::Order => "the order",
            Self::Authorization { .. } => "an authorization",
            Self::Challenge { .. } => "a challenge",
            Self::OrderState { .. } => "the order's state",
            Self::Certificate => "the certificate",
        }
    }
}

/// The object `body` holds, or a failure of `during`.
fn read<T: serde::de::DeserializeOwned>(during: &'static str, body: &[u8]) -> Result<T, Failure> {
    json::read_bytes(during, body).map_err(|why| Failure::Malformed { during, why })
}

/// The URL `response`'s `Location` names.
fn located(response: &Response, during: &'static str) -> Result<Url, Failure> {
    response
        .fields()
        .text("Location")
        .map(Url::new)
        .ok_or(Failure::Missing {
            during,
            field: "Location",
        })
}
