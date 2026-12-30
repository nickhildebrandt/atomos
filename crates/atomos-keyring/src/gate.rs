// SPDX-License-Identifier: Apache-2.0

//! The device vault's gate, `atomos-device-vault-kept.service`
//! (D-20261225-0413-3): whether the keyring keeps the device vault at this
//! start, as its answer over [`decided`] says, and the status the unit ends
//! with for it; and the carrier of an administrator's give-up,
//! `atomos-device-vault-given-up@.service` (decision 0033 as amended
//! 2026-12-28), which carries the receiver's request to the keyring over
//! [`decided`] and its answer back.

use std::path::Path;
use std::process::ExitCode;

use atomos_journal::message::keyring::{
    KEYRING_DEVICE_VAULT_GATE_OPEN, KEYRING_DEVICE_VAULT_GATE_SHUT,
    KEYRING_DEVICE_VAULT_GATE_UNANSWERED, KEYRING_DEVICE_VAULT_UNCARRIED,
};
use atomos_journal::{Journal, Priority};
use atomos_keyring::decided;

/// What the device vault's two units run, by `command`, their one word, at
/// the keyring's socket: the gate's ([`decided::KEPT`], [`kept_said`]), and
/// the carrier's ([`decided::CARRY`], [`carried`]) over its standard input
/// and output, the connection the receiver handed it; none for another
/// word.
#[expect(
    clippy::disallowed_methods,
    reason = "the carrier's standard output is the connection the receiver handed it, the channel's own stream it answers on (CONTRIBUTING.md section 6b)"
)]
pub(crate) fn device_vault(command: &str, journal: &mut dyn Journal) -> Option<ExitCode> {
    let socket = Path::new(decided::SOCKET);
    match command {
        decided::KEPT => Some(kept_said(socket, journal)),
        decided::CARRY => {
            let streams = (std::io::stdin().lock(), std::io::stdout().lock());
            Some(carried(socket, streams, journal))
        }
        _ => None,
    }
}

/// What the device vault's gate, `atomos-device-vault-kept.service`, runs:
/// whether the keyring at `socket` keeps the device vault at this start
/// ([`decided`]) -- success where it does, [`decided::REFUSED`], said,
/// where it refused it -- the unit declares it its success, and what needs
/// the device vault then is not started, by its condition -- and failure
/// where the keyring did not answer. What it finds is said in `journal`.
pub(crate) fn kept_said(socket: &Path, journal: &mut dyn Journal) -> ExitCode {
    match decided::ask(socket, decided::KEPT) {
        Ok(Ok(_)) => {
            journal.say(
                Priority::Info,
                &KEYRING_DEVICE_VAULT_GATE_OPEN,
                "the device vault is kept: what takes from it starts",
            );
            ExitCode::SUCCESS
        }
        Ok(Err(_)) => {
            // The keyring's own entry says the cause and the way back; the
            // gate's says what it holds and points to that one, never
            // repeating it.
            journal.say(
                Priority::Notice,
                &KEYRING_DEVICE_VAULT_GATE_SHUT,
                "the device vault is refused at this start -- the keyring's entry of this \
                 start says why, and the way back -- so nothing that takes from it or keeps in \
                 it starts, and nothing failed",
            );
            // The machine's state, never the version's: declared the unit's
            // success, what needs the device vault skipped by its condition.
            ExitCode::from(decided::REFUSED)
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &KEYRING_DEVICE_VAULT_GATE_UNANSWERED,
                format_args!(
                    "the keyring at {} did not answer: {}",
                    socket.display(),
                    atomos_error::said(&error)
                ),
            );
            ExitCode::FAILURE
        }
    }
}

/// What an instance of `atomos-device-vault-given-up@.service` runs, its
/// `request` and `answer` the connection the receiver handed it: the
/// administrator's request carried to the keyring at `socket`, and its
/// answer back ([`decided::carried`]) -- success where the keyring
/// answered, a refusal among it, and failure, said in `journal`, where it
/// did not.
fn carried(
    socket: &Path,
    (request, answer): (impl std::io::Read, impl std::io::Write),
    journal: &mut dyn Journal,
) -> ExitCode {
    match decided::carried(request, answer, socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            journal.say(
                Priority::Error,
                &KEYRING_DEVICE_VAULT_UNCARRIED,
                format_args!(
                    "an administrator's question of the device vault was not carried to the \
                     keyring at {}: {}",
                    socket.display(),
                    atomos_error::said(&error)
                ),
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::process::ExitCode;

    use atomos_journal::Recording;

    use super::{carried, device_vault, kept_said};

    /// Verifies: D-20261225-0413-3. Technique: decision table over what the
    /// keyring answers the device vault's gate: kept, refused, and nothing
    /// -- no keyring at its socket, or one that says nothing. Oracle: the
    /// coordinator's rulings of 2026-12-27 and 2026-12-29 -- a refusal ends
    /// with the status the gate declares its success, 69, the machine's
    /// state and never the version's; a keyring that does not answer fails
    /// it.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_refusal_ends_declared_and_a_keyring_that_does_not_answer_fails() {
        let at =
            atomos_testkit::shallow::directory("keyring-gate").expect("a directory of its own");
        let answering = |name: &str, answer: &'static str| {
            let socket = at.path().join(name);
            let listener = UnixListener::bind(&socket).expect("bound");
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("asked");
                let mut question = String::new();
                stream.read_to_string(&mut question).expect("read");
                assert_eq!(question, "kept\n");
                stream.write_all(answer.as_bytes()).expect("answered");
            });
            socket
        };
        let mut heard = Recording::default();
        assert_eq!(
            kept_said(&answering("kept", "kept\n"), &mut heard),
            ExitCode::SUCCESS
        );
        assert_eq!(
            kept_said(
                &answering("refused", "refused: the device vault is lost\n"),
                &mut heard
            ),
            ExitCode::from(atomos_keyring::decided::REFUSED)
        );
        assert_eq!(
            kept_said(&at.path().join("nobody"), &mut heard),
            ExitCode::FAILURE
        );
        // A keyring that reads the question and says nothing did not answer:
        // never taken for a refusal.
        assert_eq!(
            kept_said(&answering("silent", ""), &mut heard),
            ExitCode::FAILURE
        );
        assert_eq!(
            heard.said(),
            [
                "keyring-device-vault-gate-open",
                "keyring-device-vault-gate-shut",
                "keyring-device-vault-gate-unanswered",
                "keyring-device-vault-gate-unanswered",
            ]
        );
    }

    /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348.
    /// Technique: decision table over what the carrier meets: a keyring
    /// that answers, none at its socket, and a word neither unit runs by.
    /// Oracle: specification: the keyring's answer is carried back whole and
    /// the carrier succeeds; a keyring that does not answer is said to the
    /// receiver as a refusal, said in the journal, and fails the carrier.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_give_up_is_carried_whole_or_refused_where_the_keyring_does_not_answer() {
        let at =
            atomos_testkit::shallow::directory("keyring-carried").expect("a directory of its own");
        let socket = at.path().join("keyring");
        let listener = UnixListener::bind(&socket).expect("bound");
        let keyring = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("asked");
            let mut question = String::new();
            stream.read_to_string(&mut question).expect("read");
            stream.write_all(b"given-up\n").expect("answered");
            question
        });
        let mut heard = Recording::default();
        let mut answer = Vec::new();
        assert_eq!(
            carried(&socket, (&b"statement ada\n"[..], &mut answer), &mut heard),
            ExitCode::SUCCESS
        );
        assert_eq!(keyring.join().expect("the keyring"), "statement ada\n");
        assert_eq!(answer, b"given-up\n");
        let nobody = at.path().join("nobody");
        let mut refused = Vec::new();
        assert_eq!(
            carried(&nobody, (&b"statement ada\n"[..], &mut refused), &mut heard),
            ExitCode::FAILURE
        );
        let refused = String::from_utf8(refused).expect("text");
        assert!(
            refused.starts_with(&format!(
                "refused: the keyring at {} did not answer: ",
                nobody.display()
            )),
            "{refused}"
        );
        assert_eq!(heard.said(), ["keyring-device-vault-uncarried"]);
        assert!(device_vault("forget", &mut heard).is_none());
    }
}
