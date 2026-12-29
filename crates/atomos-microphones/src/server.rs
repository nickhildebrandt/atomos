// SPDX-License-Identifier: Apache-2.0

//! The sound server's sources, read over the `PulseAudio` protocol on
//! GLib's main loop: one connection to PipeWire's `PulseAudio` server, its
//! packets written and read by `atomos-pulseaudio` (decision 0241), GIO's
//! asynchronous reads and writes keeping the main thread free (the
//! rulebook, R12.1).
//!
//! The connection authenticates, names the client, and asks for the events
//! of the sources, the server's defaults and the cards -- not the sinks',
//! so that an output's volume moved reads nothing again; then reads the
//! server's state whole -- its defaults, its sources and its cards -- once
//! now and again after each event, an event that comes during a reading
//! reading it once more after it (decision 0266, amended 2026-12-28).
//! Every request is answered within [`ANSWER`], or the connection ends as
//! one whose server does not answer; a wait for the next event has no
//! end, as a server says nothing while nothing changes.
//!
//! It sends no change: which port a source uses is chosen in Settings and
//! the quick settings alone (the coordinator's ruling on finding 3 of the
//! soundnames review).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::Path;
use std::time::Duration;

use atomos_pulseaudio::cards::Card;
use atomos_pulseaudio::{
    self as pulse, DESCRIPTOR, Defaults, Device, Direction, Events, Packet, Request,
};
use gio::prelude::*;

/// The longest a request waits for its answer: a local server answers in
/// milliseconds; ten seconds is a server that hangs, as Settings bounds
/// its services' answers.
pub const ANSWER: Duration = Duration::from_secs(10);

/// What the server said of its sources, whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reading {
    /// Its defaults.
    pub defaults: Defaults,
    /// Its sources, the outputs' monitors among them.
    pub sources: Vec<Device>,
    /// Its cards, which name the sources.
    pub cards: Vec<Card>,
}

/// Why the sources could not be read, or are read no more.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket could not be reached, read or written.
    #[error("the sound server's socket failed")]
    Socket(#[source] glib::Error),
    /// The server ended the connection.
    #[error("the sound server ended the connection")]
    Ended,
    /// What came breaks the protocol.
    #[error("the sound server's packet breaks the protocol")]
    Protocol(#[from] pulse::Error),
    /// The server answered a request with an error.
    #[error("the sound server answered error {0}")]
    Failed(u32),
    /// The server answered a request not within [`ANSWER`].
    #[error("the sound server did not answer within {0:?}")]
    Silent(Duration),
}

/// A connection to the server, its requests tagged in order.
struct Connection {
    /// The socket.
    stream: gio::SocketConnection,
    /// The next request's tag.
    tag: u32,
}

impl Connection {
    /// `buffer` filled whole from the server.
    async fn filled<B: AsMut<[u8]> + Send + 'static>(&self, mut buffer: B) -> Result<B, Error> {
        let count = buffer.as_mut().len();
        let input = self.stream.input_stream();
        let result = input.read_all_future(buffer, glib::Priority::DEFAULT).await;
        let (read, filled, _) = result.map_err(|(_, error)| Error::Socket(error))?;
        if filled < count {
            return Err(Error::Ended);
        }
        Ok(read)
    }

    /// The next packet the server sends.
    async fn packet(&self) -> Result<Packet, Error> {
        let descriptor = self.filled([0; DESCRIPTOR]).await?;
        let length = pulse::length(&descriptor)?;
        Ok(pulse::read(&self.filled(vec![0; length]).await?)?)
    }

    /// `request` sent; its tag.
    async fn send(&mut self, request: &Request) -> Result<u32, Error> {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        self.stream
            .output_stream()
            .write_all_future(pulse::packet(request, tag), glib::Priority::DEFAULT)
            .await
            .map_err(|(_, error)| Error::Socket(error))?;
        Ok(tag)
    }

    /// The values of the reply to the request tagged `tag`, within
    /// [`ANSWER`]; whether an event came before it.
    async fn reply(&self, tag: u32) -> Result<(Vec<u8>, bool), Error> {
        let mut changed = false;
        let answered = async {
            loop {
                match self.packet().await? {
                    Packet::Reply {
                        tag: replied,
                        values,
                    } if replied == tag => return Ok(values),
                    Packet::Failed { tag: refused, code } if refused == tag => {
                        return Err(Error::Failed(code));
                    }
                    // Passed over but for an event: a change to read.
                    other => changed |= other == Packet::Event,
                }
            }
        };
        let values = glib::future_with_timeout(ANSWER, answered)
            .await
            .map_err(|_| Error::Silent(ANSWER))??;
        Ok((values, changed))
    }

    /// The values of the reply to `request`, sent; whether an event came
    /// before it.
    async fn asked(&mut self, request: &Request) -> Result<(Vec<u8>, bool), Error> {
        let tag = self.send(request).await?;
        self.reply(tag).await
    }

    /// The server's state read whole; whether an event came while it was
    /// read.
    async fn reading(&mut self) -> Result<(Reading, bool), Error> {
        let (defaults, first) = self.asked(&Request::Server).await?;
        let (sources, second) = self.asked(&Request::Devices(Direction::Input)).await?;
        let (cards, third) = self.asked(&Request::Cards).await?;
        Ok((
            Reading {
                defaults: pulse::defaults(&defaults)?,
                sources: pulse::devices(&sources, Direction::Input)?,
                cards: pulse::cards::cards(&cards)?,
            },
            first || second || third,
        ))
    }

    /// Waits for the server's next event.
    async fn event(&self) -> Result<(), Error> {
        while self.packet().await? != Packet::Event {}
        Ok(())
    }
}

/// Follows the server listening at `socket`: `read` with its state now and
/// after each change, until the connection fails; why it failed.
pub async fn followed(socket: &Path, read: impl Fn(Reading)) -> Error {
    let Err(error) = follow(socket, read).await;
    error
}

/// Follows the server listening at `socket`, as [`followed`] does.
async fn follow(socket: &Path, read: impl Fn(Reading)) -> Result<Infallible, Error> {
    let stream = gio::SocketClient::new()
        .connect_future(&gio::UnixSocketAddress::new(socket))
        .await
        .map_err(Error::Socket)?;
    let mut connection = Connection { stream, tag: 0 };
    let (version, _) = connection.asked(&Request::Authenticate).await?;
    pulse::version(&version)?;
    let name = BTreeMap::from([(
        String::from("application.name"),
        glib::prgname().map_or_else(String::new, |name| name.to_string()),
    )]);
    connection.asked(&Request::Name(name)).await?;
    connection
        .asked(&Request::Subscribe(Events::SOURCES.and(Events::CARDS)))
        .await?;
    loop {
        let (reading, changed) = connection.reading().await?;
        read(reading);
        if !changed {
            connection.event().await?;
        }
    }
}
