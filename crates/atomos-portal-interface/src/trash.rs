// SPDX-License-Identifier: Apache-2.0

//! The Trash portal, `org.freedesktop.portal.Trash` version 1, as both
//! sides speak it: its names, and `TrashFile`'s answer -- whether the file
//! handed over by its descriptor was moved to the person's trash.

use atomos_dbus::message::Message;
use atomos_namespace::{ReverseDomainName, Standard};

use crate::results::{self, Error};

/// The interface.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Trash");

/// Its version.
pub const VERSION: u32 = 1;

/// The method a file is trashed by.
pub const TRASH_FILE: &str = "TrashFile";

/// `TrashFile`'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trashed {
    /// The file was moved to the trash: `1`.
    Moved,
    /// It was not: `0`.
    Kept,
}

impl Trashed {
    /// The number the specification gives it.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Moved => 1,
            Self::Kept => 0,
        }
    }

    /// The answer `reply`, `TrashFile`'s, says.
    ///
    /// # Errors
    ///
    /// Where its body is not `(u)`, and [`Error::Outcome`] for a number
    /// the specification does not name.
    pub fn read(reply: &Message) -> Result<Self, Error> {
        let [code] = results::shaped(reply, "u")?;
        match results::typed(code.uint32(), reply, "u")? {
            1 => Ok(Self::Moved),
            0 => Ok(Self::Kept),
            other => Err(Error::Outcome(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::value::Value;

    use super::Trashed;
    use crate::results::Error;

    /// Requirement: `TrashFile`'s answer is read as the specification
    /// numbers it. Technique: partition (each number, one past them,
    /// another shape). Oracle: specification -- `u`, 1 trashed, 0 not.
    #[test]
    fn a_file_trashed_or_kept_is_read_by_its_number_and_no_other_number_is() {
        let reply = |body: Vec<Value>| {
            // A call that was sent: one with its serial.
            let call = Message::method_call("/c", "TrashFile")
                .and_then(|call| call.encode(std::num::NonZeroU32::MIN))
                .and_then(|bytes| Message::read(&bytes))
                .expect("a call");
            Message::method_return(&call)
                .and_then(|reply| reply.with_body(body))
                .expect("a reply")
        };
        for trashed in [Trashed::Moved, Trashed::Kept] {
            assert_eq!(
                Trashed::read(&reply(vec![Value::Uint32(trashed.code())])),
                Ok(trashed)
            );
        }
        assert_eq!(
            Trashed::read(&reply(vec![Value::Uint32(2)])),
            Err(Error::Outcome(2))
        );
        assert!(matches!(
            Trashed::read(&reply(vec![Value::Boolean(true)])),
            Err(Error::Signature { expected: "u", .. })
        ));
    }
}
