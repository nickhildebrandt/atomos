// SPDX-License-Identifier: Apache-2.0

//! One connection's exchange: each request of the instance read as a
//! whole frame of the channel, asked of the issuer over its Varlink
//! interface for the context ID the kernel reported, and the issuer's
//! reply, read as an answer of the channel, handed back as its frame --
//! until the issuer gives its last answer, the instance closes, or the
//! connection's requests are used up.

use std::io::{self, Read, Write};
use std::time::Instant;

use atomos_instance_channel::issuer::{self, Unanswered};
use atomos_instance_channel::{Answer, Direction, HEADER, Header, Request};
use atomos_varlink::client::Client;

/// The most requests one connection carries: the enrolment and its proof.
pub const REQUESTS: usize = 2;

/// How an exchange ended, short of a fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The issuer gave its last answer: the certificates, or a refusal.
    Answered,
    /// The instance closed its connection between two requests.
    Closed,
    /// The connection carried its [`REQUESTS`], the last answered with a
    /// challenge.
    Exhausted,
}

atomos_error::error! {
    /// Why an exchange ended early.
    #[derive(Debug)]
    pub enum Fault {
        /// The instance sent bytes that are no request of the channel.
        #[error("the instance sent no request of the instance channel")]
        Request(#[source] atomos_instance_channel::Error),
        /// The issuer's reply is no answer of the channel.
        #[error("the issuer's reply is no answer of the instance channel")]
        Answer(#[source] Unanswered),
        /// The instance's connection failed, its bound passed among the ways.
        #[error("the instance's connection failed")]
        Instance(#[source] io::Error),
        /// The issuer's connection failed, ended or did not answer in time.
        #[error("the issuer's connection failed")]
        Issuer(#[source] atomos_varlink::connection::Error),
    }
}

/// A request of the channel read whole from `stream`: `None` where the
/// stream ended before its first byte. The first function of atomos a
/// guest's bytes reach, public so that its raw fuzz target hands it a
/// stream that is the input (C-FUZZ-2, `receive_instance_stream`); the
/// socket stays the program's.
///
/// # Errors
///
/// [`Fault::Request`] for a header or a frame that is no request of the
/// channel, its body's length past its kind's bound among them, before the
/// body is read; [`Fault::Instance`] for a stream that failed or ended
/// within the header or the body.
pub fn request(stream: &mut impl Read) -> Result<Option<Request>, Fault> {
    let mut first = Vec::with_capacity(HEADER);
    stream
        .by_ref()
        .take(u64::try_from(HEADER).unwrap_or(u64::MAX))
        .read_to_end(&mut first)
        .map_err(Fault::Instance)?;
    if first.is_empty() {
        return Ok(None);
    }
    let header: [u8; HEADER] = first
        .try_into()
        .map_err(|_| Fault::Instance(io::ErrorKind::UnexpectedEof.into()))?;
    let length = Header::read(header, Direction::Request)
        .map_err(Fault::Request)?
        .length;
    let mut whole = header.to_vec();
    whole.resize(HEADER + length, 0);
    stream
        .read_exact(&mut whole[HEADER..])
        .map_err(Fault::Instance)?;
    Request::read(&whole).map(Some).map_err(Fault::Request)
}

/// The exchange of one connection: the instance's requests, read from
/// `instance`, asked of the issuer over `issuer` as from the instance
/// whose context ID is `cid`, and its answers handed back -- every call
/// within what is left until `deadline`.
///
/// # Errors
///
/// [`Fault`]: a request or a reply that is no message of the channel, or
/// either connection failed.
pub fn relayed(
    instance: &mut (impl Read + Write),
    cid: u32,
    issuer: &mut Client,
    deadline: Instant,
) -> Result<Ended, Fault> {
    for _ in 0..REQUESTS {
        let Some(request) = request(instance)? else {
            return Ok(Ended::Closed);
        };
        // Sent and received each within what is left: the call's whole
        // wait ends with the exchange's deadline.
        issuer
            .send(
                &issuer::call(cid, &request),
                Vec::new(),
                deadline.saturating_duration_since(Instant::now()),
            )
            .map_err(Fault::Issuer)?;
        let reply = issuer
            .receive(deadline.saturating_duration_since(Instant::now()))
            .map_err(Fault::Issuer)?
            .reply;
        let answer = issuer::answer(&request, &reply).map_err(Fault::Answer)?;
        instance
            .write_all(&answer.encoded())
            .map_err(Fault::Instance)?;
        if !matches!(answer, Answer::Challenge(_)) {
            return Ok(Ended::Answered);
        }
    }
    Ok(Ended::Exhausted)
}
