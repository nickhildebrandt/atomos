// SPDX-License-Identifier: Apache-2.0

//! The synchronising process's side of the steerer's socket (decision
//! 0207): what the controller decides put as the steerer's requests, asked
//! of a steerer the test stands up over a model of the kernel, and every
//! way the steerer can fail to answer.

mod common;

use std::os::fd::OwnedFd;
use std::path::PathBuf;

use atomos_journal::message::time::CLOCK_RAISED;
use atomos_journal::notify::Systemd;
use atomos_journal::{Priority, Recording};
use atomos_ntp::algorithm::ClockAction;
use atomos_ntp::packet::NtpLeapIndicator;
use atomos_ntp::time::NtpDuration;
use atomos_syscall::net::{RecvFlags, Shutdown, accept, recv, shutdown};
use atomos_time::program;
use atomos_time::steered::{ANSWERED_WITHIN, Error, Steered, request};
use atomos_time::steering::{Bounds, Leap, Moment, Refusal, Reply, Request, Steerer};

use common::steering::{Model, NANOSECONDS, listening, socket_path};

/// A listening `SOCK_SEQPACKET` socket in a directory of the test's own,
/// bound through the directory's descriptor (§5d rule 31), and the path a
/// client connects to -- under `/proc/self/fd`, which this process alone
/// reads as the directory.
fn listening_alone() -> (tempfile::TempDir, std::fs::File, OwnedFd, PathBuf) {
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let (listener, opened) = listening(directory.path());
    let path = socket_path(&opened);
    (directory, opened, listener, path)
}

/// Verifies: REQ-TIME-44. Technique: partition. Oracle: specification.
#[test]
fn the_controller_s_decisions_are_the_steerer_s_requests() {
    assert_eq!(
        request(ClockAction::Step(NtpDuration::from_seconds(-2.5))),
        Request::Step(-2_500_000_000)
    );
    assert_eq!(
        request(ClockAction::Frequency(12e-6)),
        Request::Frequency(12e-6)
    );
    assert_eq!(
        request(ClockAction::ErrorEstimates {
            dispersion: NtpDuration::from_seconds(0.001),
            delay: NtpDuration::from_seconds(0.02),
            offset: NtpDuration::ZERO,
        }),
        Request::Errors {
            estimated: 1_000_000,
            maximum: 11_000_000
        }
    );
    // An offset still being slewed away counts to the most the clock is
    // off, so that nothing waits on it as synchronised before it is gone.
    assert_eq!(
        request(ClockAction::ErrorEstimates {
            dispersion: NtpDuration::from_seconds(0.001),
            delay: NtpDuration::from_seconds(0.02),
            offset: NtpDuration::from_seconds(0.9),
        }),
        Request::Errors {
            estimated: 1_000_000,
            maximum: 911_000_000
        }
    );
    for (indicator, leap) in [
        (NtpLeapIndicator::NoWarning, Leap::None),
        (NtpLeapIndicator::Leap61, Leap::Insert),
        (NtpLeapIndicator::Leap59, Leap::Delete),
        (NtpLeapIndicator::Unknown, Leap::Unsynchronised),
        (NtpLeapIndicator::Unsynchronised, Leap::Unsynchronised),
    ] {
        assert_eq!(request(ClockAction::Leap(indicator)), Request::Leap(leap));
    }
}

/// Verifies: REQ-TIME-27, REQ-TIME-31. Technique: scenario. Oracle: specification.
#[test]
fn a_request_is_answered_with_the_moment_after_it_or_its_refusal() {
    let (directory, opened, listener, path) = listening_alone();
    let owner = program::owner(&directory.path().join("steer")).expect("the owner");
    let mut model = Steerer::new(
        Model {
            wall: 1_800_000_000 * NANOSECONDS,
            ..Model::default()
        },
        Bounds::of_the_image(1_796_083_200),
    );
    std::thread::scope(|scope| {
        let steering = scope.spawn(|| {
            program::steer(
                &listener,
                owner,
                &mut model,
                (&mut Recording::default(), &mut Systemd::default()),
            )
        });
        let mut steered = Steered::connect(&path).expect("connected");
        // A step to before the image's date is refused; then one step, the
        // clock not yet set.
        let back = -3_916_801 * NANOSECONDS;
        let error = steered.ask(Request::Step(back)).expect_err("too early");
        assert!(
            matches!(
                error,
                Error::Refused {
                    source: Refusal::BeforeTheEpoch,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert!(!error.in_doubt());
        assert!(
            error
                .to_string()
                .contains("refused a step of -3916801000000000 ns"),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            steered
                .ask(Request::Step(3 * NANOSECONDS))
                .expect("stepped"),
            Moment {
                seconds: 1_800_000_003,
                nanoseconds: 0
            }
        );
        drop(steered);
        shutdown(&listener, Shutdown::Both).expect("shut");
        let _ = steering.join();
    });
    drop(opened);
}

/// Verifies: REQ-TIME-72. Technique: scenario. Oracle: specification.
#[test]
fn a_raise_to_the_time_saved_is_answered_once_and_leaves_the_boot_s_step() {
    let (directory, opened, listener, path) = listening_alone();
    let owner = program::owner(&directory.path().join("steer")).expect("the owner");
    let mut model = Steerer::new(
        Model {
            wall: 1_800_000_000 * NANOSECONDS,
            ..Model::default()
        },
        Bounds::of_the_image(1_796_083_200),
    );
    let saved = Moment {
        seconds: 1_800_003_600,
        nanoseconds: 0,
    };
    let mut journal = Recording::default();
    std::thread::scope(|scope| {
        let steering = scope.spawn(|| {
            program::steer(
                &listener,
                owner,
                &mut model,
                (&mut journal, &mut Systemd::default()),
            )
        });
        let mut steered = Steered::connect(&path).expect("connected");
        assert_eq!(
            steered.ask(Request::Raise { to: saved }).expect("raised"),
            saved
        );
        let error = steered
            .ask(Request::Raise { to: saved })
            .expect_err("once a boot");
        assert!(
            matches!(
                error,
                Error::Refused {
                    source: Refusal::AlreadyRaised,
                    ..
                }
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert!(
            error
                .to_string()
                .contains("refused a raise to 2027-01-15T09:00:00Z"),
            "{}",
            atomos_error::said(&error)
        );
        // The boot's one step is still the synchroniser's.
        assert_eq!(
            steered.ask(Request::Step(-NANOSECONDS)).expect("stepped"),
            Moment {
                seconds: 1_800_003_599,
                nanoseconds: 0
            }
        );
        drop(steered);
        shutdown(&listener, Shutdown::Both).expect("shut");
        let _ = steering.join();
    });
    drop(opened);
    // The raise said once, its refusal after it, the step recorded.
    assert_eq!(
        journal.said()[..3],
        ["clock-raised", "clock-change-refused", "clock-stepped"],
        "{journal:?}"
    );
    assert_eq!(journal.of(&CLOCK_RAISED)[0].priority, Priority::Notice);
}

/// Verifies: REQ-TIME-31, REQ-TIME-192. Technique: fault-injection. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_steerer_that_is_not_there_or_silent_or_gone_is_said_so() {
    let error = Steered::connect(std::path::Path::new("/nonexistent/steer")).expect_err("absent");
    assert!(
        matches!(error, Error::Unreached(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!error.in_doubt());

    let (_directory, _opened, listener, path) = listening_alone();
    let mut steered = Steered::connect(&path).expect("connected");
    let accepted = accept(&listener).expect("accepted");
    // The first request answered, so that the next is held to the second
    // an answer takes rather than the time a start takes.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut request = [0_u8; 32];
            recv(&accepted, &mut request, RecvFlags::empty()).expect("read");
            atomos_syscall::net::send(&accepted, &Reply::Applied(MOMENT).written())
                .expect("answered");
        });
        assert_eq!(steered.ask(Request::Release).expect("answered"), MOMENT);
    });
    // Silent: the request read and never answered.
    let error = steered.ask(Request::Release).expect_err("silent");
    assert!(
        matches!(error, Error::Silent),
        "{}",
        atomos_error::said(&error)
    );
    assert!(error.in_doubt());
    let mut request = [0_u8; 32];
    assert_eq!(
        recv(&accepted, &mut request, RecvFlags::empty())
            .expect("read")
            .0,
        24
    );
    // Closed: the request read, and the connection closed unanswered.
    let error = std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut request = [0_u8; 32];
            recv(&accepted, &mut request, RecvFlags::empty()).expect("read");
            // Shut down, which acts on the socket however many descriptors
            // name it, then closed.
            shutdown(&accepted, Shutdown::Both).expect("shut down");
            drop(accepted);
        });
        steered.ask(Request::Release).expect_err("closed")
    });
    assert!(
        matches!(error, Error::Closed),
        "{}",
        atomos_error::said(&error)
    );
    assert!(error.in_doubt());
    // Gone: a request on a closed connection is not sent, and so not made.
    let error = steered.ask(Request::Release).expect_err("gone");
    assert!(
        matches!(error, Error::Unsent(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!error.in_doubt());
}

/// A moment a test's steerer answers with.
const MOMENT: Moment = Moment {
    seconds: 1_800_000_000,
    nanoseconds: 0,
};

/// Verifies: REQ-TIME-192. Technique: boundary. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_connection_s_first_request_waits_for_the_steerer_s_start_too() {
    // systemd starts the steerer on the connection, so its first answer
    // comes after the start: here later than an answer is given at most.
    let (_directory, _opened, listener, path) = listening_alone();
    let mut steered = Steered::connect(&path).expect("connected");
    std::thread::scope(|scope| {
        scope.spawn(|| {
            #[expect(
                clippy::disallowed_methods,
                reason = "the subject is a while: the steerer's start delayed past the time an answer is given at most, as systemd's start of it on the connection is"
            )]
            std::thread::sleep(ANSWERED_WITHIN + ANSWERED_WITHIN / 2);
            let accepted = accept(&listener).expect("accepted");
            let mut request = [0_u8; 32];
            recv(&accepted, &mut request, RecvFlags::empty()).expect("read");
            atomos_syscall::net::send(&accepted, &Reply::Applied(MOMENT).written())
                .expect("answered");
        });
        assert_eq!(
            steered
                .ask(Request::Release)
                .expect("answered after the start"),
            MOMENT
        );
    });
}

/// Verifies: REQ-TIME-31. Technique: fault-injection. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn an_answer_that_is_no_reply_is_refused_as_such() {
    let (_directory, _opened, listener, path) = listening_alone();
    let mut steered = Steered::connect(&path).expect("connected");
    let accepted = accept(&listener).expect("accepted");
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut request = [0_u8; 32];
            recv(&accepted, &mut request, RecvFlags::empty()).expect("read");
            atomos_syscall::net::send(&accepted, &[1, 2, 3]).expect("answered");
        });
        let error = steered.ask(Request::Release).expect_err("no reply");
        assert!(
            matches!(error, Error::Malformed(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert!(error.in_doubt());
    });
}
