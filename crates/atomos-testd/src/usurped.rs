// SPDX-License-Identifier: Apache-2.0

//! The time service's steerer asked as a synchronising process taken over
//! would ask it, as `steer-ahead <seconds>` (decision 0207, amended
//! 2026-12-30): the clock stepped `<seconds>` ahead, marked synchronised,
//! and its time asked to be kept at once -- what the QEMU test of the
//! steerer's own hold runs as the synchronising account, that account's
//! own process stopped, so that the steerer answers it as it answers that
//! process (it answers the socket's owner alone). Each request and what
//! the steerer answered is said on a line of its own; a steerer it cannot
//! reach is its failure.
//!
//! The daemon links nothing of the time service's (its `Cargo.toml`), so
//! it writes the steerer's messages itself, as the steerer's protocol
//! lays them out (`atomos_time::steering`, 24 bytes: a kind, seven bytes
//! of nought, two signed 64-bit numbers big-endian) -- held to the time
//! service's own writing of them by its test, which links it.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use atomos_syscall::net::{
    AddressFamily, RecvFlags, SocketAddrUnix, SocketType, connect, recv, send, socket,
};

/// The verb, as the daemon is run with it.
pub(crate) const VERB: &str = "steer-ahead";

/// The steerer's socket (`atomos_time::steering::SOCKET`).
const SOCKET: &str = "/run/atomos-time/steer";

/// Nanoseconds in a second.
const NANOSECONDS: i64 = 1_000_000_000;

/// The length of every message of the steerer's, either way.
const MESSAGE: usize = 24;

/// What is asked, in turn: the step's kind, its nanoseconds; the clock's
/// state, synchronised with no leap second ahead; the time kept.
const fn requests(nanoseconds: i64) -> [(&'static str, u8, i64); 3] {
    [
        ("a step ahead", 2, nanoseconds),
        ("synchronised", 4, 0),
        ("the time kept", 8, 0),
    ]
}

/// `steer-ahead <seconds>`: the steerer at its socket asked ([`asked`]),
/// each answer written to `out`, the daemon's standard output.
pub(crate) fn steer_ahead(arguments: &[String], out: &mut impl Write) -> ExitCode {
    crate::program::exited(VERB, asked(arguments, Path::new(SOCKET), out))
}

/// A request of `kind` with its number `first`, as the steerer reads it.
fn written(kind: u8, first: i64) -> [u8; MESSAGE] {
    let mut message = [0; MESSAGE];
    message[0] = kind;
    message[8..16].copy_from_slice(&first.to_be_bytes());
    message
}

/// What the steerer's `reply` says: made, with the clock's seconds after
/// it, or refused, with its code -- the steerer's `Refusal` -- and the
/// kernel's error number where it gave one.
fn read(reply: &[u8]) -> String {
    let mut first = [0; 8];
    first.copy_from_slice(&reply[8..16]);
    let first = i64::from_be_bytes(first);
    match reply[0] {
        0 => format!("made, the clock at {first} s since 1970"),
        code => format!("refused, code {code}, error number {first}"),
    }
}

/// The steerer at `socket` asked to step the clock the seconds `arguments`
/// name ahead, to mark it synchronised, and to keep its time, in turn --
/// each request and its answer, made or refused, written to `out`.
fn asked(arguments: &[String], socket_at: &Path, out: &mut impl Write) -> Result<(), String> {
    let usage = || format!("usage: {VERB} <seconds>");
    let [seconds] = arguments else {
        return Err(usage());
    };
    let seconds: i64 = seconds.parse().map_err(|_| usage())?;
    let failed = |error: atomos_syscall_process::Errno| atomos_error::said(&error);
    let connection = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).map_err(failed)?;
    let address = SocketAddrUnix::new(socket_at).map_err(failed)?;
    connect(&connection, &address).map_err(failed)?;
    for (what, kind, first) in requests(seconds.saturating_mul(NANOSECONDS)) {
        send(&connection, &written(kind, first)).map_err(failed)?;
        let mut reply = [0; MESSAGE + 1];
        let (put, came) = recv(&connection, &mut reply, RecvFlags::TRUNC).map_err(failed)?;
        let whole = (came == MESSAGE).then(|| &reply[..put.min(MESSAGE)]);
        let reply = whole.ok_or_else(|| format!("{what}: an answer of {came} bytes"))?;
        writeln!(out, "{what}: {}", read(reply)).map_err(|error| atomos_error::said(&error))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use atomos_journal::Recording;
    use atomos_journal::notify::Systemd;
    use atomos_syscall::net::{
        AddressFamily, Shutdown, SocketAddrUnix, SocketType, bind, listen, shutdown, socket,
    };
    use atomos_time::steering::{
        Bounds, Change, Kernel, Leap, Moment, Refusal, Reply, Request, Steerer,
    };

    use super::{NANOSECONDS, SOCKET, asked, read, requests, written};

    /// A kernel whose wall clock reads 2027-01-01, and moves by the steps
    /// it is asked for, marked synchronised as it is told; its boot's time
    /// stands still.
    #[derive(Debug, Default)]
    struct Stood {
        wall: i64,
        marked: bool,
    }

    impl Kernel for Stood {
        fn now(&mut self) -> Result<Moment, i32> {
            Ok(Moment::whole(1_798_761_600 + self.wall / NANOSECONDS))
        }

        fn marked_synchronised(&mut self) -> Result<bool, i32> {
            Ok(self.marked)
        }

        fn boottime(&mut self) -> Result<i64, i32> {
            Ok(0)
        }

        fn change(&mut self, change: Change) -> Result<(), i32> {
            // Asked for steps and marks alone.
            if let Change::Step(nanoseconds) = change {
                self.wall += nanoseconds;
                self.marked = false;
            }
            if let Change::Status(leap) = change {
                self.marked = leap != Leap::Unsynchronised;
            }
            Ok(())
        }
    }

    /// Verifies: REQ-TIME-160. Technique: differential. Oracle: the time
    /// service's own writing and reading of the steerer's messages: the
    /// daemon's are the same bytes, and the refusal of the steerer's hold
    /// is read by its code.
    #[test]
    fn the_steerer_s_messages_are_written_as_the_time_service_writes_them() {
        let [step, mark, keep] = requests(5 * NANOSECONDS);
        assert_eq!(
            written(step.1, step.2),
            Request::Step(5 * NANOSECONDS).written()
        );
        assert_eq!(written(mark.1, mark.2), Request::Leap(Leap::None).written());
        assert_eq!(written(keep.1, keep.2), Request::Vouch.written());
        assert_eq!(SOCKET, atomos_time::steering::SOCKET);
        assert_eq!(
            read(&Reply::Refused(Refusal::Unheld).written()),
            "refused, code 16, error number 0"
        );
        assert_eq!(
            read(&Reply::Applied(Moment::whole(1_798_761_600)).written()),
            "made, the clock at 1798761600 s since 1970"
        );
    }

    /// Verifies: REQ-TIME-160. Technique: scenario -- the time service's
    /// own steerer of an image of 2026-12-01, which read no record, asked
    /// a day ahead; nobody to ask; arguments that are no number of seconds.
    /// Oracle: specification: each request is read as one message, the
    /// step and the mark are made and the keeping refused (no record, code
    /// 14; the hold's refusal, 16, is the QEMU test's, whose steerer reads
    /// the TPM's), each said; a steerer not reached and a usage are
    /// failures.
    #[test]
    fn a_taken_over_asking_is_said_request_by_request() {
        let directory = atomos_testkit::shallow::directory("testd-steer").expect("a directory");
        let path = directory.path().join("steer");
        let listener = socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        bind(&listener, &SocketAddrUnix::new(&path).expect("an address")).expect("bound");
        listen(&listener, 1).expect("listening");
        let owner = atomos_time::program::owner(&path).expect("the owner");
        let mut steerer = Steerer::new(Stood::default(), Bounds::of_the_image(1_796_083_200));
        let mut journal = Recording::default();
        let mut out = Vec::new();
        let came = std::thread::scope(|scope| {
            let answering = scope.spawn(|| {
                atomos_time::program::steer(
                    &listener,
                    owner,
                    &mut steerer,
                    (&mut journal, &mut Systemd::default()),
                )
            });
            let came = asked(&["86400".to_owned()], &path, &mut out);
            shutdown(&listener, Shutdown::Both).expect("shut");
            assert_eq!(
                answering.join().expect("the steerer ends"),
                ExitCode::FAILURE
            );
            came
        });
        assert_eq!(came, Ok(()));
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "a step ahead: made, the clock at 1798848000 s since 1970\n\
             synchronised: made, the clock at 1798848000 s since 1970\n\
             the time kept: refused, code 14, error number 0\n"
        );
        // Nobody to ask, and no number.
        let gone = directory.path().join("gone");
        assert!(asked(&["1".to_owned()], &gone, &mut Vec::new()).is_err());
        for arguments in [&[][..], &["soon".to_owned()][..]] {
            assert_eq!(
                asked(arguments, &path, &mut Vec::new()),
                Err("usage: steer-ahead <seconds>".to_owned())
            );
        }
    }
}
