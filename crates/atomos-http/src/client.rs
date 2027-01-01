// SPDX-License-Identifier: Apache-2.0

//! Follows `ureq-proto`: `src/client/amended.rs`, `src/client/await100.rs`,
//! `src/client/mod.rs`, `src/client/prepare.rs`, `src/client/recvbody.rs`,
//! `src/client/recvresp.rs`, `src/client/sendbody.rs`, `src/client/sendreq.rs`,
//! `src/close_reason.rs`, `src/error.rs`; interim responses bounded, a switch
//! only when asked and after the `100` a request expected, bytes past an
//! answer closing the connection, and HTTP/1.1 alone are atomos's own.
//!
//! A client's side of HTTP/1.1 (RFC 9112 section 9), one exchange at a
//! time on one connection, as a machine of states each a type of its own:
//! a transition consumes the state it leaves, and a refusal consumes the
//! machine, so that a connection is used again only from a [`Done`] that
//! says it may be -- never after an error, an unread content or bytes
//! beyond an answer (Kettle's "HTTP/1.1 must die": no reuse of a
//! connection after an error). Adopted from ureq-proto's client
//! (decision 0395; its states `Prepare`, `SendRequest`, `Await100`,
//! `SendBody`, `RecvResponse`, `RecvBody` and `Cleanup`), read onto this
//! crate's one reader of heads and its strict framing.
//!
//! ```text
//!   Idle --request--> Requesting --send--> Sent: Awaiting --read--> Uploading --finish--+
//!                              |  (100)              ^               |
//!                              +--proceed------------+               v
//!                              Uploading -------------------> Receiving
//!                              Receiving --read--> Heard: Final --> Downloading --finish--> Done
//!                                                         Switched     Done
//! ```

use crate::authority::{Authority, Scheme};
use crate::content::{Decoder, Encoder, Malformed, Piece, Unwritten};
use crate::framing::{self, Delimitation, Framing, Method, Unframed};
use crate::grammar::Unended;
use crate::{Error, Fields, Head, Invalid, MessageLimits, Request, Response};

atomos_error::error! {
    /// Why a client gives an exchange up, and closes its connection.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Failed {
        /// An answer's head does not read.
        #[error("the answer's head does not read")]
        Head(#[source] Error),
        /// An answer's content is not framed as one reading allows.
        #[error("the answer's content is not framed as one reading allows")]
        Unframed(#[source] Unframed),
        /// An answer's content does not read.
        #[error("the answer's content does not read")]
        Content(#[source] Malformed),
        /// More interim answers than the limit.
        #[error("the server sent more than {most} interim answers")]
        Interim {
            /// The limit.
            most: usize,
        },
        /// A `101` to a request that offered no switch.
        #[error("the server switched protocols where the request offered no switch")]
        Unoffered,
        /// A `101` to a request that expected `100-continue`, before its `100`:
        /// a server that switches after `Expect: 100-continue` sends the `100`
        /// first (RFC 9110 section 7.8).
        #[error("the server switched protocols before the 100 Continue the request expected")]
        Uncontinued,
    }
}

/// Why a client's connection closes after an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Close {
    /// The request asked for it: [`Requesting::closing`].
    Client,
    /// The answer asked for it: `Connection: close`.
    Server,
    /// The content was cut off before it was sent whole: the server
    /// answered first.
    Unsent,
    /// The answer's content read to the connection's close.
    Delimited,
    /// Bytes came after the answer's end, which no request asked for.
    Excess,
    /// The connection became a tunnel: a `2xx` to `CONNECT`.
    Tunnel,
    /// The connection switched protocols: a `101`.
    Switched,
}

/// What an exchange carries from state to state.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Exchange {
    limits: MessageLimits,
    /// How far an answer's head not ended yet was read.
    unended: Unended,
    /// The request's method, as an answer's framing depends on it.
    method: Method,
    close: Option<Close>,
    upgrade: bool,
    /// Whether the request expected `100-continue` and no `100` has come.
    continuing: bool,
    interim: usize,
}

impl Exchange {
    fn closing(&mut self, reason: Close) {
        self.close.get_or_insert(reason);
    }
}

/// A connection that carries no exchange: a new one, or one an exchange
/// left fit for the next ([`Done::next`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Idle {
    limits: MessageLimits,
}

impl Idle {
    /// A new connection, its answers held to `limits`.
    #[must_use]
    pub fn new(limits: MessageLimits) -> Self {
        Self { limits }
    }

    /// `request`, its content framed as `framing` says, to be sent. Its
    /// head carries `Host` once, an authority as a server reads one, and
    /// none of the fields the machine writes itself: the framing's, the
    /// connection's, `Expect` and `Upgrade`. A `CONNECT` has no content
    /// (RFC 9110 section 9.3.6).
    ///
    /// # Errors
    ///
    /// [`Invalid::Framing`] for a field of the machine's own, or for
    /// content on a `CONNECT`; [`Invalid::FieldValue`] for no `Host`, more
    /// than one, or one that names no authority.
    pub fn request(self, request: Request, framing: Framing) -> Result<Requesting, Invalid> {
        framing::unowned(request.fields())?;
        let fields = request.fields();
        // The scheme drops a default port only: any judges the authority.
        let authority = fields
            .get("Host")
            .map(|host| Authority::read(host, Scheme::Https));
        if fields.count("Host") != 1 || !matches!(authority, Some(Ok(_))) {
            return Err(Invalid::FieldValue);
        }
        if request.method() == "CONNECT" && !framing.is_empty() {
            return Err(Invalid::Framing {
                name: framing.field(),
            });
        }
        Ok(Requesting {
            exchange: Exchange {
                limits: self.limits,
                unended: Unended::default(),
                method: Method::of(request.method()),
                close: None,
                upgrade: false,
                continuing: false,
                interim: 0,
            },
            request,
            framing,
            expect: false,
            upgrade: None,
        })
    }
}

/// A request, to be sent.
#[derive(Debug)]
pub struct Requesting {
    exchange: Exchange,
    request: Request,
    framing: Framing,
    expect: bool,
    upgrade: Option<String>,
}

/// What sending a request's head came to.
#[derive(Debug)]
pub enum Sent {
    /// The request expects `100-continue`: wait for it.
    Awaiting(Awaiting),
    /// The request's content goes out next.
    Uploading(Uploading),
    /// The request has no content: its answer comes next.
    Receiving(Receiving),
}

impl Requesting {
    /// The same, its connection closed after the exchange: `Connection:
    /// close` written with it.
    #[must_use]
    pub fn closing(mut self) -> Self {
        self.exchange.closing(Close::Client);
        self
    }

    /// The same, expecting `100-continue` before its content is sent
    /// (RFC 9110 section 10.1.1), where it has content.
    #[must_use]
    pub fn expecting(mut self) -> Self {
        self.expect = !self.framing.is_empty();
        self
    }

    /// The same, offering to switch to `protocol` (RFC 9110 section 7.8):
    /// `Upgrade` and `Connection: upgrade` written with it.
    ///
    /// # Errors
    ///
    /// [`Invalid::FieldValue`] for a protocol that is no field value.
    pub fn upgrading(mut self, protocol: &str) -> Result<Self, Invalid> {
        if protocol.is_empty() || !crate::grammar::value(protocol.as_bytes()) {
            return Err(Invalid::FieldValue);
        }
        self.upgrade = Some(protocol.to_owned());
        Ok(self)
    }

    /// The request's head written after `out`, the machine's own fields
    /// with it.
    #[must_use]
    pub fn send(self, out: &mut Vec<u8>) -> Sent {
        let mut exchange = self.exchange;
        self.request.write_open(out);
        self.framing.write(out);
        if self.expect {
            out.extend_from_slice(b"Expect: 100-continue\r\n");
        }
        match (&self.upgrade, exchange.close) {
            (Some(protocol), Some(_)) => {
                crate::write_field(out, b"Upgrade", protocol.as_bytes());
                out.extend_from_slice(b"Connection: upgrade, close\r\n");
            }
            (Some(protocol), None) => {
                crate::write_field(out, b"Upgrade", protocol.as_bytes());
                out.extend_from_slice(b"Connection: upgrade\r\n");
            }
            (None, Some(_)) => out.extend_from_slice(b"Connection: close\r\n"),
            (None, None) => {}
        }
        out.extend_from_slice(b"\r\n");
        exchange.upgrade = self.upgrade.is_some();
        exchange.continuing = self.expect;
        if self.framing.is_empty() {
            Sent::Receiving(Receiving { exchange })
        } else if self.expect {
            Sent::Awaiting(Awaiting {
                exchange,
                framing: self.framing,
            })
        } else {
            Sent::Uploading(Uploading {
                exchange,
                encoder: Encoder::new(self.framing),
            })
        }
    }
}

/// A request's head sent, its content held back for `100 Continue`.
#[derive(Debug)]
pub struct Awaiting {
    exchange: Exchange,
    framing: Framing,
}

/// What a wait for `100 Continue` came to.
#[derive(Debug)]
pub enum Awaited {
    /// Nothing whole yet, or an interim answer passed over: read again
    /// with what is left.
    Waiting {
        /// The state, to read on with.
        awaiting: Awaiting,
        /// How many bytes of the input were taken.
        taken: usize,
    },
    /// `100 Continue`: send the content.
    Continue {
        /// The state that sends it.
        uploading: Uploading,
        /// How many bytes of the input were taken.
        taken: usize,
    },
    /// The answer came before the content was sent: the content is not
    /// sent, and the connection closes after the answer.
    Answered(Heard),
}

impl Awaiting {
    /// The answer that begins `input`.
    ///
    /// # Errors
    ///
    /// [`Failed`]: as [`Receiving::read`] fails.
    pub fn read(self, input: &[u8]) -> Result<Awaited, Failed> {
        let Self {
            mut exchange,
            framing,
        } = self;
        if exchange.unended.waits(input, &exchange.limits.head) {
            return Ok(Awaited::Waiting {
                awaiting: Self { exchange, framing },
                taken: 0,
            });
        }
        let Some(whole) = Response::read(input, &exchange.limits.head).map_err(Failed::Head)?
        else {
            exchange.unended = Unended::after(input);
            return Ok(Awaited::Waiting {
                awaiting: Self { exchange, framing },
                taken: 0,
            });
        };
        exchange.unended = Unended::default();
        let status = whole.head.status();
        if status < 200 && status != 101 {
            framing::response(whole.head.fields(), status, exchange.method, 0)
                .map_err(Failed::Unframed)?;
            if status == 100 {
                exchange.continuing = false;
                return Ok(Awaited::Continue {
                    uploading: Uploading {
                        exchange,
                        encoder: Encoder::new(framing),
                    },
                    taken: whole.length,
                });
            }
            exchange.interim += 1;
            if exchange.interim > exchange.limits.interim {
                return Err(Failed::Interim {
                    most: exchange.limits.interim,
                });
            }
            return Ok(Awaited::Waiting {
                awaiting: Self { exchange, framing },
                taken: whole.length,
            });
        }
        exchange.closing(Close::Unsent);
        Receiving { exchange }.read(input).map(Awaited::Answered)
    }

    /// Send the content without waiting further: the server may not know
    /// `100-continue` (RFC 9110 section 10.1.1 lets a client wait no
    /// longer than it sees fit).
    #[must_use]
    pub fn proceed(self) -> Uploading {
        Uploading {
            exchange: self.exchange,
            encoder: Encoder::new(self.framing),
        }
    }
}

/// A request's content going out.
#[derive(Debug)]
pub struct Uploading {
    exchange: Exchange,
    encoder: Encoder,
}

impl Uploading {
    /// `data`, written after `out` as the request's framing frames it.
    ///
    /// # Errors
    ///
    /// [`Unwritten::Excess`]: more than the length the request said.
    pub fn write(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Unwritten> {
        self.encoder.write(data, out)
    }

    /// The content's end, written after `out`, `trailers` with it where it
    /// is chunked: the answer comes next.
    ///
    /// # Errors
    ///
    /// [`Unwritten`]: less than the length said, or trailers where the
    /// content is not chunked. The connection cannot be kept: close it.
    pub fn finish(self, trailers: &Fields, out: &mut Vec<u8>) -> Result<Receiving, Unwritten> {
        self.encoder.finish(trailers, out)?;
        Ok(Receiving {
            exchange: self.exchange,
        })
    }

    /// The content left unsent, for an answer that came while it went out
    /// (RFC 9112 section 9.5: a client stops sending content when a final
    /// answer comes): the connection closes after it.
    #[must_use]
    pub fn abandon(mut self) -> Receiving {
        self.exchange.closing(Close::Unsent);
        Receiving {
            exchange: self.exchange,
        }
    }
}

/// Waiting for an answer.
#[derive(Debug)]
pub struct Receiving {
    exchange: Exchange,
}

/// What a reading of an answer's head came to.
#[derive(Debug)]
pub enum Heard {
    /// Nothing whole yet, or an interim answer passed over: read again
    /// with what is left.
    Waiting {
        /// The state, to read on with.
        receiving: Receiving,
        /// How many bytes of the input were taken: an interim answer's.
        taken: usize,
    },
    /// The final answer, and its content's reader -- or, where it has no
    /// content, the exchange done.
    Final {
        /// The answer.
        response: Response,
        /// How many bytes of the input its head took.
        taken: usize,
        /// What comes next.
        next: Downloaded,
    },
    /// A `101` to the offer to switch: what follows its head is the new
    /// protocol's.
    Switched {
        /// The answer.
        response: Response,
        /// How many bytes of the input its head took.
        taken: usize,
    },
}

/// What follows a final answer's head.
#[derive(Debug)]
pub enum Downloaded {
    /// Its content comes.
    Content(Downloading),
    /// It has none: the exchange is done.
    Done(Done),
}

impl Receiving {
    /// The answer that begins `input`: interim ones passed over, up to the
    /// limit, a `101` taken only for an offer to switch, and only after the
    /// `100` a request that expected `100-continue` is owed.
    ///
    /// # Errors
    ///
    /// [`Failed`]: the head does not read, nor its framing, or the server
    /// sent too many interim answers, switched unasked or switched before
    /// the `100` it owed.
    pub fn read(self, input: &[u8]) -> Result<Heard, Failed> {
        let mut exchange = self.exchange;
        if exchange.unended.waits(input, &exchange.limits.head) {
            return Ok(Heard::Waiting {
                receiving: Self { exchange },
                taken: 0,
            });
        }
        let Some(whole) = Response::read(input, &exchange.limits.head).map_err(Failed::Head)?
        else {
            exchange.unended = Unended::after(input);
            return Ok(Heard::Waiting {
                receiving: Self { exchange },
                taken: 0,
            });
        };
        exchange.unended = Unended::default();
        let response = whole.head;
        let status = response.status();
        let fields = response.fields();
        let delimitation =
            framing::response(fields, status, exchange.method, exchange.limits.length)
                .map_err(Failed::Unframed)?;
        if status == 101 {
            if !exchange.upgrade {
                return Err(Failed::Unoffered);
            }
            // Whether the client waited for the `100` or sent the content
            // without it, the server owed it before the switch.
            if exchange.continuing {
                return Err(Failed::Uncontinued);
            }
            return Ok(Heard::Switched {
                response,
                taken: whole.length,
            });
        }
        if status < 200 {
            exchange.interim += 1;
            if exchange.interim > exchange.limits.interim {
                return Err(Failed::Interim {
                    most: exchange.limits.interim,
                });
            }
            if status == 100 {
                exchange.continuing = false;
            }
            return Ok(Heard::Waiting {
                receiving: Self { exchange },
                taken: whole.length,
            });
        }
        if exchange.method == Method::Connect && status < 300 {
            // The tunnel is what the connection carries now, whatever else
            // would have closed it.
            exchange.close = Some(Close::Tunnel);
        }
        if fields.lists("Connection", "close") {
            exchange.closing(Close::Server);
        }
        if delimitation == Delimitation::Close {
            exchange.closing(Close::Delimited);
        }
        let decoder = Decoder::new(delimitation, exchange.limits);
        let next = if decoder.ended() {
            Downloaded::Done(Done { exchange })
        } else {
            Downloaded::Content(Downloading { exchange, decoder })
        };
        Ok(Heard::Final {
            response,
            taken: whole.length,
            next,
        })
    }
}

/// An answer's content coming.
#[derive(Debug)]
pub struct Downloading {
    exchange: Exchange,
    decoder: Decoder,
}

impl Downloading {
    /// The content that begins `input` ([`Decoder::read`]).
    ///
    /// # Errors
    ///
    /// [`Failed::Content`]: the content does not read; close.
    pub fn read(&mut self, input: &[u8]) -> Result<Piece, Failed> {
        self.decoder.read(input).map_err(Failed::Content)
    }

    /// Whether the content has ended.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.decoder.ended()
    }

    /// The trailer section, once the content has ended.
    #[must_use]
    pub fn trailers(&self) -> &Fields {
        self.decoder.trailers()
    }

    /// The fewest bytes still certain to belong to the answer
    /// ([`Decoder::certain`]).
    #[must_use]
    pub fn certain(&self) -> u64 {
        self.decoder.certain()
    }

    /// The bytes still to come of a content whose framing states its
    /// length ([`Decoder::left`]).
    #[must_use]
    pub fn left(&self) -> Option<u64> {
        self.decoder.left()
    }

    /// Whether only the trailer section is left of the content
    /// ([`Decoder::trailing`]).
    #[must_use]
    pub fn trailing(&self) -> bool {
        self.decoder.trailing()
    }

    /// Whether the content ends with its connection's close alone
    /// ([`Decoder::close_delimited`]): known at the head, before any of it.
    #[must_use]
    pub fn close_delimited(&self) -> bool {
        self.decoder.close_delimited()
    }

    /// The connection closed: the end of a content read to the close, and
    /// of no other.
    ///
    /// # Errors
    ///
    /// [`Failed::Content`] with [`Malformed::Truncated`] where the content
    /// had not ended.
    pub fn close(mut self) -> Result<Done, Failed> {
        self.decoder.close().map_err(Failed::Content)?;
        Ok(Done {
            exchange: self.exchange,
        })
    }

    /// The exchange done, once the content has ended.
    ///
    /// # Errors
    ///
    /// [`Failed::Content`] with [`Malformed::Truncated`] where the content
    /// has not ended: read on, or close.
    pub fn finish(self) -> Result<Done, Failed> {
        if !self.decoder.ended() {
            return Err(Failed::Content(Malformed::Truncated));
        }
        Ok(Done {
            exchange: self.exchange,
        })
    }
}

/// An exchange done.
#[derive(Debug)]
pub struct Done {
    exchange: Exchange,
}

impl Done {
    /// Why the connection closes, where it does; none where it may carry
    /// the next request.
    #[must_use]
    pub fn close(&self) -> Option<Close> {
        self.exchange.close
    }

    /// The connection, fit for the next request, with `left` bytes
    /// already received beyond the answer: none may be, since no request
    /// asked for them (the client sends one request at a time), and the
    /// connection closes where some came.
    ///
    /// # Errors
    ///
    /// [`Close`]: why it is not fit; close it.
    pub fn next(self, left: usize) -> Result<Idle, Close> {
        match self.exchange.close {
            Some(reason) => Err(reason),
            None if left > 0 => Err(Close::Excess),
            None => Ok(Idle {
                limits: self.exchange.limits,
            }),
        }
    }
}
