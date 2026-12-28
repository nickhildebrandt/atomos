// SPDX-License-Identifier: Apache-2.0

//! A client's connection carried to Unbound: each query the client sends
//! written to Unbound, and Unbound's answer to it written back, one at a
//! time, until the client closes. DNS over a stream answers each query with
//! one message (RFC 7766 section 6.2.1.1), so a query is answered before
//! the next is read: a client that sends several at once has them answered
//! in turn, as RFC 7766 lets a server do. Each message is read and written
//! by DNS's one reader of a stream ([`atomos_dns::tcp`]), and passed on
//! untouched.

use std::io::{Read, Write};

use atomos_dns::tcp;

/// Why a connection ended before its client closed it.
#[derive(Debug, thiserror::Error)]
pub enum Unrelayed {
    /// The client's side failed: it cut a message short, or went silent
    /// past the stream's bound, or cut the connection.
    #[error("from the client")]
    Client(#[source] std::io::Error),
    /// Unbound's side failed.
    #[error("to Unbound")]
    Unbound(#[source] std::io::Error),
    /// Unbound closed the connection with a query unanswered.
    #[error("Unbound closed the connection without an answer")]
    Unanswered,
}

impl Unrelayed {
    /// Whether the client caused the end: what a client may do, said as a
    /// notice, never as a fault of the service.
    #[must_use]
    pub const fn the_client_s(&self) -> bool {
        matches!(self, Self::Client(_))
    }
}

/// The queries `client` sends, each carried to `unbound` and answered back:
/// how many were, once the client closed between two.
///
/// # Errors
///
/// [`Unrelayed`] for the side that failed.
pub fn relayed<C: Read + Write, U: Read + Write>(
    client: &mut C,
    unbound: &mut U,
) -> Result<u64, Unrelayed> {
    let mut answered = 0;
    while let Some(query) = tcp::read(client).map_err(Unrelayed::Client)? {
        tcp::write(unbound, &query).map_err(Unrelayed::Unbound)?;
        let answer = tcp::read(unbound)
            .map_err(Unrelayed::Unbound)?
            .ok_or(Unrelayed::Unanswered)?;
        tcp::write(client, &answer).map_err(Unrelayed::Client)?;
        answered += 1;
    }
    Ok(answered)
}

#[cfg(test)]
mod tests {
    //! The relay held to RFC 7766's one answer for one query (technique:
    //! state transitions of a connection -- queries answered in turn, the
    //! client's close between two, Unbound's close with a query open, a
    //! client cut short inside a frame -- with a scripted Unbound as the
    //! oracle).

    use std::io::{Cursor, Read, Write};

    use atomos_dns::tcp;

    use super::{Unrelayed, relayed};

    /// One side of a connection: what it will send, and what it was sent.
    struct Side {
        sends: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl Side {
        fn sending(messages: &[&[u8]]) -> Self {
            let mut sends = Vec::new();
            for message in messages {
                tcp::write(&mut sends, message).expect("framed");
            }
            Self {
                sends: Cursor::new(sends),
                sent: Vec::new(),
            }
        }

        fn received(&self) -> Vec<Vec<u8>> {
            let mut stream = Cursor::new(self.sent.clone());
            let mut out = Vec::new();
            while let Some(message) = tcp::read(&mut stream).expect("framed") {
                out.push(message);
            }
            out
        }
    }

    impl Read for Side {
        fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
            self.sends.read(buffer)
        }
    }

    impl Write for Side {
        fn write(&mut self, buffer: &[u8]) -> Result<usize, std::io::Error> {
            self.sent.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> Result<(), std::io::Error> {
            Ok(())
        }
    }

    #[test]
    fn each_query_is_carried_and_its_answer_carried_back_in_turn() {
        let mut client = Side::sending(&[b"first", b"second"]);
        let mut unbound = Side::sending(&[b"one", b"two"]);
        assert_eq!(relayed(&mut client, &mut unbound).expect("relayed"), 2);
        assert_eq!(unbound.received(), [b"first".to_vec(), b"second".to_vec()]);
        assert_eq!(client.received(), [b"one".to_vec(), b"two".to_vec()]);
    }

    #[test]
    fn a_client_that_asks_nothing_is_closed_with_nothing_carried() {
        let mut client = Side::sending(&[]);
        let mut unbound = Side::sending(&[]);
        assert_eq!(relayed(&mut client, &mut unbound).expect("relayed"), 0);
        assert_eq!(unbound.sent, Vec::<u8>::new());
    }

    #[test]
    fn unbound_closing_with_a_query_open_ends_the_connection_as_unbound_s() {
        let mut client = Side::sending(&[b"first", b"second"]);
        let mut unbound = Side::sending(&[b"one"]);
        let ended = relayed(&mut client, &mut unbound).expect_err("ended");
        assert!(
            matches!(ended, Unrelayed::Unanswered),
            "{}",
            atomos_error::said(&ended)
        );
        assert!(!ended.the_client_s());
        assert_eq!(client.received(), [b"one".to_vec()]);
    }

    #[test]
    fn a_client_cut_short_inside_a_frame_ends_the_connection_as_the_client_s() {
        let mut client = Side {
            sends: Cursor::new(vec![0, 9, 1]),
            sent: Vec::new(),
        };
        let mut unbound = Side::sending(&[]);
        let ended = relayed(&mut client, &mut unbound).expect_err("ended");
        assert!(ended.the_client_s(), "{}", atomos_error::said(&ended));
        assert!(
            matches!(&ended, Unrelayed::Client(cut) if cut.kind() == std::io::ErrorKind::UnexpectedEof),
            "{}",
            atomos_error::said(&ended)
        );
        assert_eq!(unbound.sent, Vec::<u8>::new());
    }
}
