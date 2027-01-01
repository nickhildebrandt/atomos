// SPDX-License-Identifier: Apache-2.0

//! NTS's key exchange as the time service makes it (RFC 8915 §4): a TCP
//! connection to port 4460, TLS 1.3 with `ntske/1` agreed over it
//! (atomos-cryptography's [`NtsClient`]), the request written in one go,
//! the answer read until its End of Message record, and the two keys drawn
//! from TLS's exporter -- every step within its bound, the socket read
//! through [`Uninterrupted`] (§5d rule 38).
//!
//! What the records say is atomos-ntp's ([`atomos_ntp::key_exchange`]);
//! this module carries them.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use atomos_cryptography::nts::{Algorithm, Key};
use atomos_cryptography::tls::{self, Dates, NtsClient, Stream, Uninterrupted, Validity};
use atomos_ntp::key_exchange::{self, Direction, Response};

/// What a key exchange agreed: the keys each way, the cookies, and where
/// to ask the time.
#[derive(Debug)]
pub struct Agreed {
    /// The key the client seals its requests with.
    pub client_to_server: Key,
    /// The key the server seals its answers with.
    pub server_to_client: Key,
    /// The cookies the server handed over, each good for one request.
    pub cookies: Vec<Vec<u8>>,
    /// The NTP server to ask: the one the answer names, or the key
    /// exchange's own.
    pub server: String,
    /// The port to ask it on.
    pub port: u16,
    /// How the server's certificate was taken: by the clock, or, while it
    /// is not set, within the window its chain's dates leave (decision
    /// 0207).
    pub validity: Validity,
}

atomos_error::error! {
    /// Why a key exchange came to nothing.
    #[derive(Debug)]
    pub enum Error {
        /// No TCP connection to the server.
        #[error("no connection to {address}")]
        Unconnected {
            /// The address asked.
            address: SocketAddr,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// TLS with the server failed: its certificate, its protocol, its
        /// handshake.
        #[error(transparent)]
        Tls(#[from] tls::Error),
        /// The request could not be sent, or the answer read.
        #[error("the key exchange's connection failed")]
        Carried(#[from] std::io::Error),
        /// The server closed before its answer ended.
        #[error("the server closed the key exchange before its answer ended")]
        Closed,
        /// The answer is none the client takes.
        #[error(transparent)]
        Answer(#[from] key_exchange::Error),
        /// A key drawn from the exporter is none of the algorithm's.
        #[error(transparent)]
        Key(#[from] atomos_cryptography::nts::Error),
    }
}

/// The key exchange with the server `name` at `address`, the whole of it
/// within `within` however the server trickles its answer, its certificate
/// judged by `dates` -- a `nearby` one, the clock of a machine of the
/// project, asked as atomos's machines ask each other, in the highest
/// post-quantum exchange alone, and any other as a server of the world's is
/// (decision 0066 as amended by D-20261227-1555-8).
///
/// # Errors
///
/// [`Error`], at the step that failed.
pub fn exchange(
    client: &NtsClient,
    name: &str,
    nearby: bool,
    address: SocketAddr,
    dates: Dates,
    within: Duration,
) -> Result<Agreed, Error> {
    let stream = TcpStream::connect_timeout(&address, within)
        .map_err(|source| Error::Unconnected { address, source })?;
    let mut bounded = Uninterrupted::new(stream, within);
    bounded.set_deadline(Some(Instant::now() + within));
    let (mut tls, validity) = if nearby {
        client.connect_own(name, bounded, dates)?
    } else {
        client.connect(name, bounded, dates)?
    };
    let response = exchanged(&mut tls)?;
    let agreed = agreed(name, &tls, response, validity)?;
    tls.close();
    Ok(agreed)
}

/// The request written over `stream` and the answer read back whole.
///
/// # Errors
///
/// [`Error::Carried`], [`Error::Closed`] or [`Error::Answer`].
pub fn exchanged(stream: &mut (impl Read + Write)) -> Result<Response, Error> {
    stream.write_all(&key_exchange::request()?)?;
    stream.flush()?;
    let mut answer = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        // Ended: read whole, with whatever came after End of Message,
        // which the server sends last (RFC 8915 section 4) -- bytes past it
        // make the answer no answer.
        if key_exchange::complete(&answer)?.is_some() {
            return Ok(key_exchange::read(&answer)?);
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(Error::Closed);
        }
        answer.extend_from_slice(&chunk[..read]);
    }
}

/// The keys `tls`'s exporter gives for what `response` agreed, and where
/// to ask the time -- the server and port the answer names, else `name`'s
/// and NTP's own -- over a connection whose certificate was taken as
/// `validity` says.
///
/// # Errors
///
/// [`Error::Tls`] where the exporter gives nothing, [`Error::Key`] where
/// what it gives is no key of the algorithm's.
pub fn agreed<S>(
    name: &str,
    tls: &Stream<S>,
    response: Response,
    validity: Validity,
) -> Result<Agreed, Error> {
    let key = |direction| -> Result<Key, Error> {
        let algorithm: Algorithm = response.algorithm;
        let drawn = tls.exported(
            key_exchange::EXPORTER_LABEL,
            &key_exchange::context(algorithm, direction),
            algorithm.key_length(),
        )?;
        Ok(Key::new(algorithm, drawn)?)
    };
    Ok(Agreed {
        client_to_server: key(Direction::ClientToServer)?,
        server_to_client: key(Direction::ServerToClient)?,
        server: response.server.clone().unwrap_or_else(|| name.to_owned()),
        port: response.port.unwrap_or(key_exchange::NTP_PORT),
        cookies: response.cookies,
        validity,
    })
}
