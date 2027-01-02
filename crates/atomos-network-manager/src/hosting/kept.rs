// SPDX-License-Identifier: Apache-2.0

//! A line's kernel side kept across a restart of the reconciler (decision
//! 0145, item 5): in systemd's file-descriptor store, beside the model's
//! snapshot ([`crate::snapshot`]), three descriptors a line, each under a
//! name of its network's ([`names`]):
//!
//! - **its unit**, stored once it is made: a restart keeps the unit, and so
//!   its network card's index, its routes and the firewall's sets;
//! - **its session's `PPPoX` socket**, which holds the session's channel,
//!   while a session is connected: a restart keeps the session;
//! - **its record**, a sealed memfd: the call its next engine would be made
//!   ([`crate::engine::interface::serve_call`]) -- the session the kernel
//!   carries, the concentrator that last carried IP (quirk Q-1), a session
//!   left behind for its PADT (quirk Q-6) and the card's hardware address
//!   --, read back by the engine interface's own reader
//!   ([`crate::engine::interface::read_serve`]), so that no form of its own
//!   is kept.
//!
//! Each is stored anew under its name as it changes, what systemd held
//! under the name removed first. A restart takes them up
//! ([`super::Engines::take_up`]): the unit kept, the session resumed where
//! the kernel still carries it and ended by its PADT where it does not.
//! systemd's store is the running image's, emptied at every boot; the
//! service's unit keeps it across a restart of the service alone
//! (`FileDescriptorStorePreserve=restart`), and holds the model's two and
//! [`STORED_A_LINE`] for each line of the plan (`FileDescriptorStoreMax=`).

use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::os::fd::OwnedFd;

use atomos_network_plan::InterfaceName;
use atomos_varlink::message::Message;

use crate::engine::interface::{self, LONGEST_CALL, Line};
use crate::engine::slot::Slot;

/// What a line keeps in systemd's store at most: its unit, its session's
/// socket and its record.
pub const STORED_A_LINE: usize = 3;

/// What every name a line keeps begins with: no name of the model's
/// ([`crate::snapshot::NAMES`]).
const PREFIX: &str = "line.";

/// The names the line of `network` keeps its unit, its session's socket and
/// its record under.
#[must_use]
pub fn names(network: &InterfaceName) -> [String; STORED_A_LINE] {
    ["unit", "session", "record"].map(|what| format!("{PREFIX}{network}.{what}"))
}

/// Whether `name`, one systemd handed in, is a line's.
#[must_use]
pub fn is_a_line_s(name: &str) -> bool {
    name.starts_with(PREFIX)
}

/// The name a line's record is made with in memory, which `/proc` shows.
pub const MEMFD_NAME: &std::ffi::CStr = c"atomos-network-manager-line";

/// The record of the line `line` dialled over the card `over`: its next
/// call.
#[must_use]
pub fn record(over: &InterfaceName, line: &Line) -> Vec<u8> {
    interface::serve_call(over, &Slot::LINE, Some(line)).json()
}

atomos_error::error! {
    /// Why a line's record was not read.
    #[derive(Debug)]
    pub enum Unread {
        /// Its memfd could not be read.
        #[error("its record could not be read")]
        File(#[source] io::Error),
        /// It is longer than any call.
        #[error("its record is longer than any call, {LONGEST_CALL} bytes")]
        Long,
        /// It is no Varlink message.
        #[error("its record is no message")]
        Message(#[source] atomos_varlink::message::Error),
        /// It is no call of a line.
        #[error("its record is no call of a line: {0}")]
        Call(String),
        /// Its call names no line -- which the engine interface's reader
        /// refuses already where the call hands a line's slots.
        #[error("its record is no call of a line: it names none")]
        Unlined,
    }
}

/// The line the record in `memfd` holds.
///
/// # Errors
///
/// [`Unread`]: the memfd unread, longer than any call, or no call of a
/// line by the engine interface's reader.
pub fn read(memfd: OwnedFd) -> Result<Line, Unread> {
    let mut file = File::from(memfd);
    file.rewind().map_err(Unread::File)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(u64::try_from(LONGEST_CALL).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)
        .map_err(Unread::File)?;
    if bytes.len() > LONGEST_CALL {
        return Err(Unread::Long);
    }
    let Message::Call(call) = atomos_varlink::message::read(&bytes).map_err(Unread::Message)?
    else {
        return Err(Unread::Call("a reply".to_owned()));
    };
    let serve = interface::read_serve(&call, Slot::LINE.len())
        .map_err(|failure| Unread::Call(atomos_error::said(&failure)))?;
    serve.line.ok_or(Unread::Unlined)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_network_plan::Authentication;

    use super::{Line, is_a_line_s, names, read, record};

    fn line() -> Line {
        Line {
            network: "wan".to_owned().try_into().expect("a name"),
            hardware: [0x52, 0x54, 0, 0, 3, 1],
            account: "atomos".to_owned(),
            authentication: Authentication::Chap,
            larger_payload: false,
            preferred: Some([0x52, 0x54, 0, 0, 0x0f, 1]),
            resumed: None,
            left_behind: None,
        }
    }

    /// `bytes` in a memfd of the test's own.
    fn memfd(bytes: &[u8]) -> std::os::fd::OwnedFd {
        let memfd = atomos_syscall::fs::memfd_create(
            c"atomos-network-manager-test",
            atomos_syscall::fs::MemfdFlags::empty(),
        )
        .expect("a memfd");
        let mut file = std::fs::File::from(memfd);
        file.write_all(bytes).expect("written");
        file.into()
    }

    /// Verifies: REQ-NET-171. Technique: partition. Oracle: specification
    /// (decision 0145, item 5).
    ///
    /// A line's names are its network's, none the model's; its record is
    /// read back as the line it holds; one that is no line's call, too
    /// long or no message is refused naming why.
    #[test]
    fn a_line_s_record_is_read_back_as_its_line_and_nothing_else_is() {
        let network = line().network;
        assert_eq!(
            names(&network),
            ["line.wan.unit", "line.wan.session", "line.wan.record"]
        );
        assert!(names(&network).iter().all(|name| is_a_line_s(name)));
        assert!(crate::snapshot::NAMES.iter().all(|name| !is_a_line_s(name)));
        let over = "eth0".to_owned().try_into().expect("a name");
        assert_eq!(read(memfd(&record(&over, &line()))).expect("read"), line());
        let neighbours = crate::engine::interface::serve_call(
            &over,
            &[crate::engine::slot::Slot::Neighbours],
            None,
        );
        for (bytes, why) in [
            (neighbours.json(), "no call of a line"),
            (vec![b' '; super::LONGEST_CALL + 1], "longer than any call"),
            (b"no JSON".to_vec(), "no message"),
            (
                atomos_varlink::message::Reply::new(atomos_json::Map::new()).json(),
                "a reply",
            ),
        ] {
            let unread = read(memfd(&bytes)).expect_err(why);
            assert!(
                atomos_error::said(&unread).contains(why),
                "{why}: {unread:?}"
            );
        }
    }
}
