// SPDX-License-Identifier: GPL-3.0-or-later

//! A conversation with polkit's socket-activated helper, on GLib's main
//! loop: connected, opened with the account and the cookie, its lines read
//! as they come, each answer written and cleared from memory.
//!
//! The helper is reached by its socket alone (`/run/polkit/agent-helper.socket`
//! on a machine), which systemd listens on and starts one helper for each
//! connection; the agent starts no program (CONTRIBUTING §3). polkit's
//! set-user-ID helper, which polkit 126 has alone, is never started
//! (decision 0244).

use std::cell::RefCell;
use std::path::Path;

use atomos_polkit_agent_model::helper::{self, Lines, Said, Unwritable};
use atomos_secret::Bytes;
use gio::prelude::*;

use crate::fault;

/// How much is read at once.
const READ: usize = 1024;

atomos_error::error! {
    /// Why a conversation could not be opened or carried on.
    #[derive(Debug)]
    pub enum Error {
        /// The account or the cookie cannot be written.
        #[error("the authentication helper cannot be told the account and the cookie")]
        Opening(#[source] Unwritable),
        /// The socket could not be connected to.
        #[error("the authentication helper could not be reached")]
        Unreached(#[source] std::io::Error),
        /// A line could not be written.
        #[error("the authentication helper could not be written to")]
        Unwritten(#[source] std::io::Error),
    }
}

atomos_error::error! {
    /// Why the helper's lines ended without its last word.
    #[derive(Debug)]
    pub enum Lost {
        /// The helper closed the connection.
        #[error("the authentication helper closed the connection")]
        Closed,
        /// The connection could not be read.
        #[error("the authentication helper could not be read")]
        Unread(#[source] std::io::Error),
        /// The helper said a line that does not read.
        #[error("the authentication helper said what does not read")]
        Unreadable(#[source] helper::Error),
    }
}

/// One conversation with the helper.
#[derive(Debug)]
pub struct Conversation {
    stream: gio::SocketConnection,
    /// The reading, stopped as the conversation is closed.
    reading: RefCell<Option<glib::JoinHandle<()>>>,
}

impl Conversation {
    /// Connects to the helper at `socket` and opens the conversation for
    /// `account` and the request's `cookie`.
    ///
    /// # Errors
    ///
    /// [`Error`] where the opening cannot be written, the socket cannot be
    /// reached or written to.
    pub async fn open(socket: &Path, account: &str, cookie: &str) -> Result<Self, Error> {
        let opening = helper::opening(account, cookie).map_err(Error::Opening)?;
        let address = gio::UnixSocketAddress::new(socket);
        let stream = gio::SocketClient::new()
            .connect_future(&address)
            .await
            .map_err(|error| Error::Unreached(fault::from_glib(&error)))?;
        let conversation = Self {
            stream,
            reading: RefCell::new(None),
        };
        conversation.write(Bytes::from(opening)).await?;
        Ok(conversation)
    }

    /// Reads the helper's lines as they come, and hands each to `said`,
    /// until its last word (`SUCCESS` or `FAILURE`), or hands it why the
    /// lines ended before it.
    pub fn listen(&self, said: impl Fn(Result<Said, Lost>) + 'static) {
        let input = self.stream.input_stream();
        let reading = glib::MainContext::default().spawn_local(async move {
            let mut lines = Lines::default();
            let mut buffer = vec![0_u8; READ];
            loop {
                let (returned, count) = match input
                    .read_future(buffer, glib::Priority::DEFAULT)
                    .await
                {
                    Ok((_, 0)) => return said(Err(Lost::Closed)),
                    Ok(read) => read,
                    Err((_, error)) => return said(Err(Lost::Unread(fault::from_glib(&error)))),
                };
                for line in lines.read(&returned[..count]) {
                    let line = match line {
                        Ok(line) => line,
                        Err(error) => return said(Err(Lost::Unreadable(error))),
                    };
                    let last = matches!(line, Said::Success | Said::Failure);
                    said(Ok(line));
                    if last {
                        return;
                    }
                }
                buffer = returned;
            }
        });
        self.reading.replace(Some(reading));
    }

    /// Writes `line` to the helper -- the opening, or the answer to its
    /// prompt -- and clears it from memory once it is written.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritten`] where the connection cannot be written to.
    pub async fn write(&self, line: Bytes) -> Result<(), Error> {
        self.stream
            .output_stream()
            .write_all_future(Lent(line), glib::Priority::DEFAULT)
            .await
            .map(drop)
            .map_err(|(_, error)| Error::Unwritten(fault::from_glib(&error)))
    }

    /// Closes the conversation: the reading stops, and the helper sees the
    /// connection closed.
    pub fn close(&self) {
        if let Some(reading) = self.reading.take() {
            reading.abort();
        }
        let _ = self.stream.close(gio::Cancellable::NONE);
    }
}

impl Drop for Conversation {
    /// A conversation let go is closed.
    fn drop(&mut self) {
        self.close();
    }
}

/// A line lent to GIO for the length of one write: GIO reads it in place
/// and hands it back, and it is wiped when it goes.
struct Lent(Bytes);

impl AsRef<[u8]> for Lent {
    fn as_ref(&self) -> &[u8] {
        self.0.expose_secret()
    }
}
