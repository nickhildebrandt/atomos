// SPDX-License-Identifier: Apache-2.0

//! The program's course once it is not asked its version: the image's
//! admissions read, systemd's socket taken, connections answered until
//! none came for a while -- each failure said once and ended with status 1
//! (CONTRIBUTING §10). Apart from its process, so that a test runs it
//! whole: the admissions where the test laid them, a socket of its own.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_error::said;
use atomos_journal::message::device_signer::DEVICE_SIGNER_NOT_SERVING;
use atomos_journal::{Journal, Priority};

use crate::operations::Machine;
use crate::serving::{self, Signer};

/// The program run: the admissions at `admissions` read, `socket` taken as
/// the listening socket systemd handed on, and connections answered on
/// `machine` until none came for `idle`; each entry said to `journal`, an
/// instance of the catalogue's messages. Its exit status: 0 where it ended
/// for want of callers, 1 where it could not start or wait.
pub fn run(
    admissions: &Path,
    socket: Result<OwnedFd, std::io::Error>,
    machine: Machine,
    idle: Duration,
    journal: &mut dyn Journal,
) -> u8 {
    let admissions = match serving::admissions(admissions) {
        Ok(admissions) => admissions,
        Err(error) => {
            journal.say(
                Priority::Error,
                &DEVICE_SIGNER_NOT_SERVING,
                format!("its admissions could not be read: {}", said(&error)),
            );
            return 1;
        }
    };
    let listener = match socket {
        Ok(socket) => UnixListener::from(socket),
        Err(error) => {
            journal.say(
                Priority::Error,
                &DEVICE_SIGNER_NOT_SERVING,
                format!("systemd's socket is not there: {}", said(&error)),
            );
            return 1;
        }
    };
    let signer = Signer::new(listener, admissions, PathBuf::from("/proc"), machine);
    match signer.serve(
        idle,
        &mut |served| {
            journal.say(served.priority, served.message, served.line);
        },
        &mut atomos_journal::notify::Systemd::of_the_process(),
    ) {
        Ok(()) => 0,
        Err(error) => {
            journal.say(
                Priority::Error,
                &DEVICE_SIGNER_NOT_SERVING,
                format!("its socket could not be waited on: {}", said(&error)),
            );
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::time::Duration;

    use atomos_journal::{Priority, Recording};

    use super::run;
    use crate::operations::Machine;

    /// A machine whose TPM no test reaches: no caller asks it.
    fn machine(directory: &Path) -> Machine {
        Machine::new(
            atomos_cryptography::tpm::Device::Emulator { port: 1 },
            directory.join("root"),
            None,
        )
    }

    /// The program run on `socket` with the admissions at `admissions`,
    /// waiting `idle` for a caller: its status and what it said, each
    /// entry's priority, message and text.
    fn ran(
        admissions: &Path,
        socket: Result<OwnedFd, std::io::Error>,
        idle: Duration,
    ) -> (u8, Vec<(Priority, &'static str, String)>) {
        let directory = tempfile::tempdir().expect("a directory");
        let mut journal = Recording::default();
        let status = run(
            admissions,
            socket,
            machine(directory.path()),
            idle,
            &mut journal,
        );
        let said = journal
            .entries
            .into_iter()
            .map(|entry| {
                (
                    entry.priority,
                    entry.message.map_or("-", |message| message.name),
                    entry.text,
                )
            })
            .collect();
        (status, said)
    }

    /// Verifies: REQ-TPM-12. Technique: scenario, fault-injection. Oracle: specification.
    #[test]
    fn the_program_ends_where_it_cannot_start_and_once_no_caller_came_for_a_while() {
        let directory = tempfile::tempdir().expect("a directory");
        let admitted = directory.path().join("admitted");
        let socket = directory.path().join("socket");
        let listening =
            || OwnedFd::from(std::os::unix::net::UnixListener::bind(&socket).expect("listening"));
        // No admissions where the image keeps them: said, status 1.
        let (status, said) = ran(&admitted, Ok(listening()), Duration::ZERO);
        assert_eq!(status, 1);
        assert_eq!(
            said,
            [(
                Priority::Error,
                "device-signer-not-serving",
                format!(
                    "its admissions could not be read: {} could not be read: No such file or \
                     directory (os error 2)",
                    admitted.display()
                )
            )]
        );
        // Admissions, and no socket handed on (EBADF): said, status 1.
        std::fs::write(&admitted, "a.service journal-anchor.create\n").expect("written");
        let (status, said) = ran(
            &admitted,
            Err(std::io::Error::from_raw_os_error(9)),
            Duration::ZERO,
        );
        assert_eq!(status, 1);
        assert_eq!(
            said,
            [(
                Priority::Error,
                "device-signer-not-serving",
                "systemd's socket is not there: Bad file descriptor (os error 9)".to_owned()
            )]
        );
        // Its socket, and no caller within the idle while -- none at all --:
        // nothing said, status 0.
        std::fs::remove_file(&socket).expect("removed");
        assert_eq!(
            ran(&admitted, Ok(listening()), Duration::ZERO),
            (0, Vec::new())
        );
        // A caller waiting on its socket, in no unit the admissions name:
        // refused unread, said to the program's journal, status 0 once no
        // other came (REQ-TPM-9's judgement).
        std::fs::remove_file(&socket).expect("removed");
        let handed = listening();
        let caller = std::os::unix::net::UnixStream::connect(&socket).expect("connected");
        let (status, said) = ran(&admitted, Ok(handed), Duration::ZERO);
        drop(caller);
        assert_eq!(status, 0);
        let [(priority, message, line)] = said.as_slice() else {
            panic!("one entry: {said:?}");
        };
        assert_eq!(
            (*priority, *message),
            (Priority::Warning, "device-signer-caller-refused")
        );
        assert!(line.contains("refused"), "{line}");
        // A socket shut down beneath it -- its peer gone --: said, status 1.
        let (handed, peer) = std::os::unix::net::UnixStream::pair().expect("a pair");
        drop(peer);
        let (status, said) = ran(&admitted, Ok(OwnedFd::from(handed)), Duration::ZERO);
        assert_eq!(status, 1);
        assert_eq!(
            said,
            [(
                Priority::Error,
                "device-signer-not-serving",
                "its socket could not be waited on: it was shut down".to_owned()
            )]
        );
    }
}
