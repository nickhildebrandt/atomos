// SPDX-License-Identifier: Apache-2.0

//! The one accepting loop of the keyring's sockets while its vault is open:
//! what systemd asks a credential of ([`crate::give`]) and what a unit hands
//! over to keep ([`crate::keep`]), each answered in turn, and a connection
//! that could not be accepted waited out and said as
//! [`atomos_serving::accepting`] has it.

use std::cell::RefCell;
use std::time::Duration;

use atomos_journal::Journal;

/// Each of `connections` to `socket` answered by `answer`, and one that
/// could not be accepted waited out by `pause` and said in `journal`.
pub(crate) fn serve<S>(
    connections: impl IntoIterator<Item = Result<S, std::io::Error>>,
    socket: &str,
    answer: impl FnMut(S),
    pause: impl FnMut(Duration),
    journal: &RefCell<&mut dyn Journal>,
) {
    atomos_serving::accepting::serve(
        connections,
        socket,
        answer,
        pause,
        |priority, message, line| journal.borrow_mut().say(priority, message, line),
    );
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
    use atomos_journal::{Journal, Recording};

    use super::serve;

    /// Verifies: REQ-SERVING-2. Technique: scenario: out of descriptors
    /// twice, then a connection, then once more. Oracle: specification
    /// (each failure waited out, twice as long as the one before, a run
    /// begun again after the connection between -- and the connection
    /// answered, the keyring's journal saying each).
    #[test]
    fn a_connection_not_accepted_is_waited_out_and_the_next_answered() {
        let connections = vec![
            Err(std::io::Error::from_raw_os_error(24)),
            Err(std::io::Error::from_raw_os_error(24)),
            Ok("asked"),
            Err(std::io::Error::from_raw_os_error(24)),
        ];
        let (mut answered, mut paused) = (Vec::new(), Vec::new());
        let mut said = Recording::default();
        serve(
            connections,
            crate::keep::SOCKET,
            |stream| answered.push(stream),
            |pause: Duration| paused.push(pause.as_millis()),
            &RefCell::new(&mut said as &mut dyn Journal),
        );
        assert_eq!(answered, ["asked"]);
        assert_eq!(paused, [10, 20, 10]);
        // Each failure of a run said at its first and second, the run's end
        // when the connection came, each by its message.
        assert_eq!(
            said.said(),
            [
                CONNECTION_NOT_ACCEPTED.name,
                CONNECTION_NOT_ACCEPTED.name,
                ACCEPTING_AGAIN.name,
                CONNECTION_NOT_ACCEPTED.name
            ]
        );
    }
}
