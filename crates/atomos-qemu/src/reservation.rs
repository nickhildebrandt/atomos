// SPDX-License-Identifier: Apache-2.0

//! The memory a machine is given, reserved before it starts from the run
//! that admits the tests beside it: admission by reservation.
//!
//! A host that runs many machines at once -- the CI's acceptance tests,
//! each booting machines of its own -- has to know what each machine
//! holds before it starts, not after: a machine's memory is given it by the
//! host as its kernel first touches it, and atomos's kernel touches all of
//! it as it starts (`init_on_free=1` clears every page it frees, and at boot
//! it frees them all). A run that admitted its tests by what each held the
//! last time let twenty-one start in 241.9 GiB whose machines then asked
//! for more than that together, and the host's kernel killed one at random
//! (atomos-build17, 2026-12-24, after a plane machine's floor became 16 GiB,
//! Q-513).
//!
//! So both sides that start machines reserve their memory first
//! ([`Reservation::named_by`]) where their run names a broker of the host's
//! memory in their environment ([`BROKER`], and the test's account at it in
//! [`ACCOUNT`]) -- the whole of what each machine is given and what its
//! QEMU and its TPM hold of their own beside it ([`needed`]), never a figure
//! of an earlier run -- and hold the reservation until the machines have
//! ended:
//! `atomos test` the memory of every machine a boot of its starts, in one
//! request before the first of them, and the acceptance tests' harness each
//! machine's as it starts it. The broker answers when the memory is free:
//! machines whose memory does not fit beside the others wait for room
//! instead of starting. Where no broker is named -- a person running
//! `atomos test`, a test run by itself -- nothing is reserved, and the
//! machines start at once.
//!
//! A request says what the test's other reservations do while it waits
//! ([`Beside`]): the harness's machines are held while the test asks for
//! the next, so a test that holds some and waits for another may wait on
//! itself, and the broker refuses it where nothing else will end; each
//! world of `atomos test`'s steps reserves its boot's machines apart
//! ([`Beside::Apart`]), and the other worlds end without it, so its
//! request waits for them, and is never refused for them.
//!
//! A test declares its machines first, before it starts any
//! ([`Reservation::declared_by`]): what all of them it starts at once are
//! given together, and their QEMUs' own, from what its own code gives them
//! -- the memory of each and how many at once (`atomos_testkit::qemu`'s
//! `Machines`). The broker admits the test's machines by that declaration
//! before any of them starts, and refuses a machine whose reservation would
//! take its test past it: what a test's machines need is never a guess of
//! the run's, nor learnt by their running out of room. A request asking
//! apart is refused as past the declaration only where it alone is: it
//! waits within it for the test's other worlds to end -- but is refused
//! where what it would wait for was not asked apart, which stands until it
//! is up, and once it has waited as long as its test's deadline.
//!
//! ## The protocol
//!
//! A reservation is one connection to the broker's Unix socket, a stream:
//! the machine's side writes one line, `reserve <account> <mebibytes>`, or
//! `reserve <account> <mebibytes> apart` ([`Beside::Apart`]), and reads
//! one line back, `granted` once the memory is its, or
//! `refused <why>` where it never can be. A granted reservation is held
//! for as long as the connection is open; closing it -- the
//! [`Reservation`] dropped, or the process ending however it ends -- gives
//! the memory back. A declaration is the same, its line `declare <account>
//! <mebibytes>`, granted once the run has room for all of it, and held as
//! long. Its other side is the CI's driver (`atomos_ci::admission`).

use std::io::{BufRead as _, BufReader, Write as _};
use std::num::NonZeroU64;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::machine::Display;

/// What a machine's QEMU and its TPM's emulator hold of their own beside
/// the memory the machine is given, in mebibytes, where nothing shows on
/// its screen: the most measured, rounded up to a whole sixteen
/// (measurement 0436).
pub const OWN: u64 = 64;

/// What QEMU holds beside [`OWN`] for a machine with a display adapter, in
/// mebibytes: the adapter's memory -- the most measured of a desktop's
/// QEMU and its TPM's emulator, 85 MiB, less [`OWN`], rounded up to a whole
/// sixteen (measurement 0436).
pub const OWN_SHOWN: u64 = 32;

/// What QEMU holds beside [`OWN`] for a machine whose screen draws in 3D,
/// in mebibytes: virglrenderer's context, llvmpipe's buffers on vgem's
/// node and `egl-headless`'s read-back pictures -- the most of eight
/// desktops' QEMUs, idle beside one another, 3,969,760 KiB for 3 GiB
/// given (vgemroute, 2026-12-24, `side-samples.txt`), less the memory
/// given and [`OWN`], rounded up to a whole sixteen.
pub const OWN_DRAWN: u64 = 752;

/// What a machine given `memory` mebibytes, showing on `display`, is
/// reserved at: all of it -- its kernel touches every page as it starts --
/// and what its QEMU and its TPM hold of their own ([`OWN`], [`OWN_SHOWN`],
/// [`OWN_DRAWN`]).
#[must_use]
pub fn needed(memory: NonZeroU64, display: Display) -> u64 {
    let shown = match display {
        Display::None => 0,
        Display::VirtioVga => OWN_SHOWN,
        Display::VirtioVgaGl => OWN_DRAWN,
    };
    memory.get().saturating_add(OWN).saturating_add(shown)
}

/// The variable that names the broker's socket.
pub const BROKER: &str = "ATOMOS_MEMORY_BROKER";

/// The variable that names the account the test's machines are reserved
/// under, at the broker [`BROKER`] names.
pub const ACCOUNT: &str = "ATOMOS_MEMORY_ACCOUNT";

/// The word a machine's request starts with.
pub const RESERVE: &str = "reserve";

/// The word a request ends with where the test's other reservations end
/// without it ([`Beside::Apart`]).
pub const APART: &str = "apart";

/// What the test's other reservations do while a request of it waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Beside {
    /// They may be held until it is granted: the acceptance tests'
    /// harness holds the machines it started while it starts the next, so
    /// a test that waits for room only its own machines hold waits on
    /// itself, and is refused.
    Held,
    /// They end without it: each world of `atomos test`'s steps reserves
    /// its own boot's machines, and holds nothing while it waits, so the
    /// other worlds' ends free the room it waits for.
    Apart,
}

/// The word a test's declaration of its machines starts with.
pub const DECLARE: &str = "declare";

/// The broker's answer to a request it granted.
pub const GRANTED: &str = "granted";

/// The word the broker's answer to a request it refused starts with.
pub const REFUSED: &str = "refused";

/// Why the memory of a machine could not be reserved.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A broker is named, and no account at it.
    #[error("{BROKER} names a broker of the host's memory, and {ACCOUNT} no account at it")]
    Unaccounted,
    /// The broker could not be reached, or the request not written.
    #[error("the broker of the host's memory at {} could not be asked", broker.display())]
    Unreachable {
        /// Its socket.
        broker: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The broker ended the connection without an answer.
    #[error("the broker of the host's memory at {} ended before it answered", broker.display())]
    Unanswered {
        /// Its socket.
        broker: PathBuf,
    },
    /// The broker refused the reservation, or the declaration.
    #[error("the broker of the host's memory refused {mebibytes} MiB: {why}")]
    Refused {
        /// What was asked.
        mebibytes: u64,
        /// What it said.
        why: String,
    },
    /// The broker answered what no broker answers.
    #[error("the broker of the host's memory answered {answer:?}")]
    Unread {
        /// What it answered.
        answer: String,
    },
}

/// What the environment's variable `name` names, read by `variable`: none
/// where it is unset or set empty.
fn named(
    variable: impl Fn(&str) -> Option<std::ffi::OsString>,
    name: &str,
) -> Option<std::ffi::OsString> {
    variable(name).filter(|value| !value.is_empty())
}

/// Whether the environment's variables, each read by `variable`, name a
/// broker ([`BROKER`]) -- as [`Reservation::named_by`] reads them: the
/// memory of the machines its caller starts is then the broker's to admit,
/// and they wait for it there.
#[must_use]
pub fn brokered(variable: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    named(variable, BROKER).is_some()
}

/// The memory of machines, reserved -- held until this is dropped -- or
/// none where no broker was named.
#[derive(Debug)]
pub struct Reservation {
    /// The connection the reservation is held by.
    held: Option<UnixStream>,
}

impl Reservation {
    /// `mebibytes` -- what the machines about to start are given together
    /// -- reserved at the broker the environment's variables name
    /// ([`BROKER`], [`ACCOUNT`]), each read by `variable` -- the process's
    /// own, `std::env::var_os`, as its caller starts machines: once the
    /// broker grants them, which is when they are free; at once and nothing
    /// reserved where no broker is named. One set empty names nothing, and
    /// an account that is no UTF-8 none. What the test's other
    /// reservations do while it waits is said by `beside`.
    ///
    /// # Errors
    ///
    /// As [`Reservation::taken`].
    pub fn named_by(
        (mebibytes, beside): (u64, Beside),
        variable: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Self, Error> {
        Self::taken(
            (mebibytes, beside),
            named(&variable, BROKER).map(PathBuf::from).as_deref(),
            named(&variable, ACCOUNT).and_then(|account| account.into_string().ok()),
        )
    }

    /// `mebibytes` -- what every machine a test starts at once is given
    /// together, and their QEMUs' own ([`needed`]) -- declared at the
    /// broker the environment's variables name, each read by `variable`,
    /// as [`Reservation::named_by`] reads them, before the test starts any
    /// of them: once the broker grants it, which is when its run has room
    /// for all of it; at once and nothing declared where no broker is
    /// named. Held until this is dropped; a machine whose reservation would
    /// take the test past it is refused.
    ///
    /// # Errors
    ///
    /// As [`Reservation::taken`].
    pub fn declared_by(
        mebibytes: u64,
        variable: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Self, Error> {
        Self::asked(
            (DECLARE, mebibytes, ""),
            named(&variable, BROKER).map(PathBuf::from).as_deref(),
            named(&variable, ACCOUNT).and_then(|account| account.into_string().ok()),
        )
    }

    /// `mebibytes` reserved at `broker` under `account`, the test's other
    /// reservations doing as `beside` says while it waits, waited for until
    /// the broker grants them; nothing reserved where `broker` is none.
    ///
    /// # Errors
    ///
    /// [`Error::Unaccounted`] where a broker is named without an account,
    /// [`Error::Unreachable`] where it cannot be asked, [`Error::Refused`]
    /// where it refuses, [`Error::Unanswered`] where it ends without an
    /// answer, and [`Error::Unread`] where it answers what no broker does.
    pub fn taken(
        (mebibytes, beside): (u64, Beside),
        broker: Option<&Path>,
        account: Option<String>,
    ) -> Result<Self, Error> {
        let mark = match beside {
            Beside::Held => "",
            Beside::Apart => APART,
        };
        Self::asked((RESERVE, mebibytes, mark), broker, account)
    }

    /// `mebibytes` asked of `broker` under `account` by the request that
    /// starts with `verb`, [`RESERVE`] or [`DECLARE`], and ends with `mark`
    /// where it is not empty ([`APART`]), as [`Reservation::taken`] asks.
    fn asked(
        (verb, mebibytes, mark): (&str, u64, &str),
        broker: Option<&Path>,
        account: Option<String>,
    ) -> Result<Self, Error> {
        let Some(broker) = broker else {
            return Ok(Self { held: None });
        };
        let account = account.ok_or(Error::Unaccounted)?;
        let unreachable = |source| Error::Unreachable {
            broker: broker.to_path_buf(),
            source,
        };
        let mut stream = UnixStream::connect(broker).map_err(unreachable)?;
        let mark = if mark.is_empty() {
            String::new()
        } else {
            format!(" {mark}")
        };
        stream
            .write_all(format!("{verb} {account} {mebibytes}{mark}\n").as_bytes())
            .map_err(unreachable)?;
        let mut answer = String::new();
        BufReader::new(&stream)
            .read_line(&mut answer)
            .map_err(unreachable)?;
        let answer = answer.strip_suffix('\n').ok_or(Error::Unanswered {
            broker: broker.to_path_buf(),
        })?;
        if answer == GRANTED {
            return Ok(Self { held: Some(stream) });
        }
        match answer.strip_prefix(REFUSED) {
            Some(why) => Err(Error::Refused {
                mebibytes,
                why: why.trim_start().to_owned(),
            }),
            None => Err(Error::Unread {
                answer: answer.to_owned(),
            }),
        }
    }

    /// Whether memory is held: none where no broker was named.
    #[must_use]
    pub fn held(&self) -> bool {
        self.held.is_some()
    }
}

impl Drop for Reservation {
    /// The memory given back, and known to be before this returns: its side
    /// of the connection ended, and the broker's end read, which the broker
    /// closes only once it has taken the end in. So a machine started after
    /// another's reservation is dropped asks after that one was given back,
    /// in the broker's order too -- each connection is read on a thread of
    /// its own there -- and is never counted beside it against its test's
    /// declaration. A broker that is gone has nothing to wait for.
    fn drop(&mut self) {
        if let Some(held) = self.held.take() {
            let _ = held.shutdown(std::net::Shutdown::Write);
            let _ = std::io::copy(&mut &held, &mut std::io::sink());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::Path;

    use super::{Beside, Error, GRANTED, Reservation};

    /// A broker at `socket` that answers its first request `answer`, and
    /// then says how long the connection was held: what it read, and
    /// whether the reservation's side closed it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn broker(socket: &Path, answer: &'static str) -> std::thread::JoinHandle<(String, bool)> {
        let listener = UnixListener::bind(socket).expect("a socket of the test's own");
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a reservation connects");
            let mut reader = BufReader::new(&stream);
            let mut request = String::new();
            reader.read_line(&mut request).expect("a request");
            (&stream).write_all(answer.as_bytes()).expect("answered");
            // Its side ended once it answered, so that a machine waiting
            // for an answer it never gives reads the end.
            stream
                .shutdown(std::net::Shutdown::Write)
                .expect("its side ended");
            let mut rest = Vec::new();
            let closed = reader.read_to_end(&mut rest).is_ok() && rest.is_empty();
            (request, closed)
        })
    }

    /// Verifies: REQ-CI-641. Technique: partition (each display; the
    /// largest memory). Oracle: specification: a machine is reserved at the
    /// whole memory it is given and QEMU's own beside it, never less.
    #[test]
    fn a_machine_is_reserved_at_all_it_is_given_and_what_qemu_holds_of_its_own() {
        use crate::machine::{Display, mebibytes};
        let plane = mebibytes(16_384);
        assert_eq!(super::needed(plane, Display::None), 16_384 + super::OWN);
        assert_eq!(
            super::needed(mebibytes(1536), Display::VirtioVga),
            1536 + super::OWN + super::OWN_SHOWN
        );
        assert_eq!(
            super::needed(mebibytes(3072), Display::VirtioVgaGl),
            3072 + super::OWN + super::OWN_DRAWN
        );
        // The measured most beside the memory given fits what is reserved.
        assert!(
            3_969_760_u64.div_ceil(1024) <= super::needed(mebibytes(3072), Display::VirtioVgaGl)
        );
        assert_eq!(
            super::needed(std::num::NonZeroU64::MAX, Display::VirtioVga),
            u64::MAX,
            "never wraps to less"
        );
    }

    /// Verifies: REQ-CI-641. Technique: state transition, and partition
    /// over what the test's other reservations do. Oracle: specification
    /// (the protocol in the module's documentation).
    #[test]
    fn a_granted_reservation_is_held_until_it_is_dropped_and_asks_by_its_account() {
        let directory = atomos_testkit::shallow::directory("qemu-broker").expect("a directory");
        for (beside, asked) in [
            (Beside::Held, "reserve 7 16384\n"),
            (Beside::Apart, "reserve 7 16384 apart\n"),
        ] {
            let socket = directory.path().join(format!("{beside:?}"));
            let broker = broker(&socket, "granted\n");
            let reservation =
                Reservation::taken((16_384, beside), Some(&socket), Some("7".to_owned()))
                    .expect("granted");
            assert!(reservation.held());
            drop(reservation);
            let (request, closed) = broker.join().expect("the broker ran");
            assert_eq!(request, asked);
            assert!(closed, "the reservation's end is the connection's");
        }
        assert_eq!(GRANTED, "granted");
    }

    /// Verifies: REQ-CI-641. Technique: state transition (a reservation
    /// dropped). Oracle: specification: its drop returns only once the
    /// broker has taken in its end, so that the next request is read after.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_reservation_dropped_is_given_back_before_its_drop_returns() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let directory = atomos_testkit::shallow::directory("qemu-broker").expect("a directory");
        let socket = directory.path().join("broker");
        let listener = UnixListener::bind(&socket).expect("a socket of the test's own");
        let taken_in = std::sync::Arc::new(AtomicBool::new(false));
        let noted = std::sync::Arc::clone(&taken_in);
        let broker = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a reservation connects");
            let mut reader = BufReader::new(&stream);
            let mut request = String::new();
            reader.read_line(&mut request).expect("a request");
            (&stream).write_all(b"granted\n").expect("answered");
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).expect("its end");
            // Taken in before the broker's end is closed.
            noted.store(true, Ordering::SeqCst);
            drop(stream);
        });
        let reservation =
            Reservation::taken((64, Beside::Held), Some(&socket), Some("2".to_owned()))
                .expect("granted");
        drop(reservation);
        assert!(
            taken_in.load(Ordering::SeqCst),
            "given back before the drop returned"
        );
        broker.join().expect("the broker ran");
    }

    /// Verifies: REQ-CI-641. Technique: partition -- unset, set empty, an
    /// account alone, a broker. Oracle: specification: no broker named,
    /// nothing reserved, and none said to be named ([`super::brokered`]).
    #[test]
    fn without_a_broker_nothing_is_reserved_and_the_machine_starts_at_once() {
        let reservation =
            Reservation::taken((16_384, Beside::Held), None, None).expect("nothing to ask");
        assert!(!reservation.held());
        let none = Reservation::named_by((16_384, Beside::Held), |_| None).expect("none named");
        assert!(!none.held());
        let empty = Reservation::named_by((16_384, Beside::Held), |_| Some(OsString::new()))
            .expect("empty");
        assert!(!empty.held(), "a variable set empty names no broker");
        assert!(!super::brokered(|_| None));
        assert!(!super::brokered(|_| Some(OsString::new())));
        assert!(
            !super::brokered(|name| (name == super::ACCOUNT).then(|| OsString::from("3"))),
            "an account alone names no broker"
        );
        assert!(super::brokered(|name| {
            (name == super::BROKER).then(|| OsString::from("/run/broker"))
        }));
    }

    /// Verifies: REQ-CI-641. Technique: partition. Oracle: specification:
    /// what the machines are given is what is reserved, under the account
    /// the environment names.
    #[test]
    fn machines_reserve_and_tests_declare_what_they_are_given_under_the_account_their_environment_names()
     {
        let directory = atomos_testkit::shallow::directory("qemu-broker").expect("a directory");
        let socket = directory.path().join("broker");
        let reserving = broker(&socket, "granted\n");
        let reservation = Reservation::named_by((17_920, Beside::Apart), |name| match name {
            super::BROKER => Some(socket.clone().into_os_string()),
            super::ACCOUNT => Some(OsString::from("3")),
            _ => None,
        })
        .expect("granted");
        drop(reservation);
        let (request, _) = reserving.join().expect("the broker ran");
        assert_eq!(request, "reserve 3 17920 apart\n");
        let declaring_at = directory.path().join("declaring");
        let declaring = broker(&declaring_at, "granted\n");
        let declared = Reservation::declared_by(17_920, |name| match name {
            super::BROKER => Some(declaring_at.clone().into_os_string()),
            super::ACCOUNT => Some(OsString::from("3")),
            _ => None,
        })
        .expect("granted");
        assert!(declared.held());
        drop(declared);
        let (request, closed) = declaring.join().expect("the broker ran");
        assert_eq!(
            request, "declare 3 17920\n",
            "a declaration by its own word"
        );
        assert!(closed, "held until it is dropped");
        let none = Reservation::declared_by(17_920, |_| None).expect("none named");
        assert!(!none.held(), "nothing declared where no broker is named");
        let unaccounted = Reservation::named_by((17_920, Beside::Apart), |name| {
            (name == super::BROKER).then(|| socket.clone().into_os_string())
        })
        .expect_err("a broker without an account");
        assert!(matches!(unaccounted, Error::Unaccounted));
    }

    /// Verifies: REQ-CI-641. Technique: partition over the
    /// broker's answers. Oracle: specification.
    #[test]
    fn a_refusal_an_end_without_an_answer_and_a_foreign_answer_are_each_said() {
        let directory = atomos_testkit::shallow::directory("qemu-broker").expect("a directory");
        let asked = |name: &str, answer: &'static str| {
            let socket = directory.path().join(name);
            let broker = broker(&socket, answer);
            let taken =
                Reservation::taken((512, Beside::Held), Some(&socket), Some("1".to_owned()));
            drop(broker.join());
            taken.map(|_| ())
        };
        let refused = asked("refused", "refused nothing will free\n").expect_err("refused");
        assert!(
            matches!(&refused, Error::Refused { mebibytes: 512, why } if why == "nothing will free"),
            "{refused:?}"
        );
        let unanswered = asked("unanswered", "").expect_err("no answer");
        assert!(
            matches!(unanswered, Error::Unanswered { .. }),
            "{unanswered:?}"
        );
        let unread = asked("unread", "perhaps\n").expect_err("no broker's word");
        assert!(
            matches!(&unread, Error::Unread { answer } if answer == "perhaps"),
            "{unread:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            "the broker of the host's memory refused 512 MiB: nothing will free"
        );
    }

    /// Verifies: REQ-CI-641. Technique: partition. Oracle:
    /// specification: a broker named is asked, or the start fails.
    #[test]
    fn a_broker_named_without_an_account_or_out_of_reach_fails_the_start() {
        let directory = atomos_testkit::shallow::directory("qemu-broker").expect("a directory");
        let socket = directory.path().join("nobody");
        let unaccounted =
            Reservation::taken((1, Beside::Held), Some(&socket), None).expect_err("no account");
        assert!(matches!(unaccounted, Error::Unaccounted));
        let unreachable =
            Reservation::taken((1, Beside::Held), Some(&socket), Some("1".to_owned()))
                .expect_err("nobody listens");
        assert!(
            atomos_error::said(&unreachable).starts_with(&format!(
                "the broker of the host's memory at {} could not be asked",
                socket.display()
            )),
            "{unreachable:?}"
        );
    }
}
