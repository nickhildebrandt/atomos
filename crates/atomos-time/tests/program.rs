// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`'s roles as their units run them (decision 0207): the
//! configuration checked, the status printed, the wait for the kernel's
//! word, and the steerer answering on a socket of the test's own, over a
//! model of the kernel.

mod common;

use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::time::Duration;

use atomos_syscall::net::{RecvFlags, recv, send};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_time::configuration::{Configuration, Server};
use atomos_time::program::{self, Context};
use atomos_time::steering::{Bounds, Change, Leap, Moment, Refusal, Reply, Request, Steerer};
use atomos_time::waiting::Woken;
use atomos_time_record::{Source, State, Status};

use common::directory::workspace;
use common::steering::{Model, NANOSECONDS, connected, listening};

fn context(directory: &std::path::Path) -> Context {
    Context {
        configuration: directory.join("time.yaml"),
        status: directory.join("status"),
        socket: directory.join("steer"),
        resolvers: directory.join("resolv.conf"),
        suffixes: std::path::PathBuf::from(atomos_publicsuffix::DEBIAN),
        key_exchange: atomos_ntp::key_exchange::PORT,
        saved: directory.join("clock"),
    }
}

/// Verifies: REQ-TIME-37, REQ-TIME-176. Technique: partition. Oracle: specification.
#[test]
fn a_written_configuration_is_checked_as_the_service_reads_it() {
    let directory = workspace();
    let context = context(directory.path());
    let configuration = Configuration {
        servers: vec![
            Server {
                name: "ptbtime1.ptb.de".to_owned(),
                nearby: false,
            },
            Server {
                name: "ntppool3.time.nl".to_owned(),
                nearby: false,
            },
        ],
        hypervisor: None,
        epoch: 1_765_843_200,
    };
    std::fs::write(&context.configuration, configuration.written()).expect("written");
    let mut journal = Vec::new();
    assert_eq!(
        program::check(&context.configuration, &context.suffixes, &mut journal),
        ExitCode::SUCCESS
    );
    let said = String::from_utf8(journal).expect("text");
    assert!(said.starts_with("<6>atomos-time: "), "{said}");
    assert!(
        said.contains(
            "2 server(s) of 2 known operator(s), 0 of none known, 2 known operator(s) and 0 of \
             none known to agree"
        ),
        "{said}"
    );
    // The image's dates: its own, and its horizon five years on.
    assert!(
        said.contains("no clock before 1765843200 or after 1923696000"),
        "{said}"
    );
    assert!(said.contains("the hypervisor's clock unread"), "{said}");

    // A hypervisor's clock read is said so.
    let guest = Configuration {
        hypervisor: Some(atomos_time::configuration::Hypervisor::Kvm),
        ..configuration
    };
    std::fs::write(&context.configuration, guest.written()).expect("written");
    let mut journal = Vec::new();
    assert_eq!(
        program::check(&context.configuration, &context.suffixes, &mut journal),
        ExitCode::SUCCESS
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("clock read")
    );
}

/// Verifies: REQ-TIME-176, REQ-TIME-183. Technique: fault-injection, partition. Oracle: specification.
#[test]
fn a_configuration_missing_or_wrong_is_refused_with_its_cause() {
    let directory = workspace();
    let context = context(directory.path());
    let mut journal = Vec::new();
    assert_eq!(
        program::check(&context.configuration, &context.suffixes, &mut journal),
        ExitCode::FAILURE
    );
    let said = String::from_utf8(journal).expect("text");
    assert!(said.starts_with("<3>atomos-time: "), "{said}");
    assert!(said.contains("could not be read"), "{said}");
    std::fs::write(&context.configuration, "epoch: -1\n").expect("written");
    let mut journal = Vec::new();
    assert_eq!(
        program::check(&context.configuration, &context.suffixes, &mut journal),
        ExitCode::FAILURE
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("before 1970")
    );
}

/// Verifies: REQ-TIME-37. Technique: fault-injection. Oracle: specification.
#[test]
fn a_public_suffix_list_missing_or_none_is_refused_with_its_cause() {
    // Without the list no operator can be told, and the check says so.
    let directory = workspace();
    let context = context(directory.path());
    std::fs::write(&context.configuration, "epoch: 1\n").expect("written");
    let missing = directory.path().join("missing.dat");
    let mut journal = Vec::new();
    assert_eq!(
        program::check(&context.configuration, &missing, &mut journal),
        ExitCode::FAILURE
    );
    let said = String::from_utf8(journal).expect("text");
    assert!(said.contains("missing.dat could not be read"), "{said}");
    let empty = directory.path().join("empty.dat");
    std::fs::write(&empty, "// no rule\n").expect("written");
    let mut journal = Vec::new();
    assert_eq!(
        program::check(&context.configuration, &empty, &mut journal),
        ExitCode::FAILURE
    );
    let said = String::from_utf8(journal).expect("text");
    assert!(
        said.contains("empty.dat is no Public Suffix List"),
        "{said}"
    );
}

/// Verifies: REQ-TIME-249. Technique: partition. Oracle: specification.
#[test]
fn the_status_is_printed_whole_or_its_absence_said() {
    let directory = workspace();
    let context = context(directory.path());
    let (mut out, mut journal) = (Vec::new(), Vec::new());
    assert_eq!(
        program::status(&context, &mut out, &mut journal),
        ExitCode::FAILURE
    );
    assert_eq!(out, b"");
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("no status of the time service")
    );

    std::fs::write(&context.status, "synchronised perhaps\n").expect("written");
    let (mut out, mut journal) = (Vec::new(), Vec::new());
    assert_eq!(
        program::status(&context, &mut out, &mut journal),
        ExitCode::FAILURE
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("is no status record")
    );

    let record = Status {
        synchronised: true,
        offset: Some(5),
        uncertainty: Some(9),
        quorum: 2,
        sources: vec![Source {
            name: "ptbtime1.ptb.de".to_owned(),
            operator: Some("ptb.de".to_owned()),
            state: State::Agreeing,
            offset: Some(5),
            uncertainty: Some(9),
            reason: None,
        }],
        ..Status::default()
    };
    std::fs::write(&context.status, record.written()).expect("written");
    let (mut out, mut journal) = (Vec::new(), Vec::new());
    assert_eq!(
        program::status(&context, &mut out, &mut journal),
        ExitCode::SUCCESS
    );
    assert_eq!(String::from_utf8(out).expect("text"), record.written());
    assert_eq!(journal, b"");
}

/// Standard output that takes nothing.
struct Full;

impl std::io::Write for Full {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Verifies: REQ-TIME-249. Technique: fault-injection. Oracle: specification.
#[test]
fn a_status_that_cannot_be_printed_fails() {
    let directory = workspace();
    let context = context(directory.path());
    std::fs::write(&context.status, Status::default().written()).expect("written");
    assert_eq!(
        program::status(&context, &mut Full, &mut Vec::new()),
        ExitCode::FAILURE
    );
}

/// A waiter's wakings as a test lays them out, and how many were asked.
struct Wakings {
    /// What each waking answers, in turn.
    answers: Vec<Result<bool, Errno>>,
    /// How many were asked.
    asked: usize,
    /// Whether anything can set the clock, as the synchroniser said.
    settable: bool,
}

impl Wakings {
    fn of(answers: &[Result<bool, Errno>]) -> Self {
        Self {
            answers: answers.to_vec(),
            asked: 0,
            settable: true,
        }
    }
}

impl Woken for Wakings {
    fn settable(&self) -> bool {
        self.settable
    }

    fn woken(&mut self, _within: Duration) -> Result<bool, Errno> {
        let answer = self.answers[self.asked];
        self.asked += 1;
        answer
    }
}

/// Verifies: REQ-TIME-41. Technique: state-transition. Oracle: specification.
#[test]
fn the_wait_ends_at_the_first_look_where_the_kernel_says_synchronised_already() {
    // The marker made, and the clock synchronised, before the waiter
    // watched: the first look releases it, no waking asked.
    let mut wakings = Wakings::of(&[]);
    let mut journal = Vec::new();
    assert_eq!(
        program::wait(
            Timeout::Answer.duration(),
            &mut || Ok((false, 2_000)),
            &mut wakings,
            &mut journal
        ),
        ExitCode::SUCCESS
    );
    assert_eq!(wakings.asked, 0);
}

/// Verifies: REQ-TIME-41. Technique: state-transition. Oracle: specification.
#[test]
fn the_wait_looks_again_at_each_waking_until_the_kernel_says_synchronised() {
    // A marker made while the kernel does not say so yet -- a waking
    // that does not release -- and then a waking with the kernel saying it.
    let mut asked = 0;
    let mut read = || {
        asked += 1;
        Ok(if asked < 3 {
            (true, 16_000_000)
        } else {
            (false, 2_000)
        })
    };
    let mut wakings = Wakings::of(&[Ok(true), Ok(true)]);
    let mut journal = Vec::new();
    assert_eq!(
        program::wait(
            Timeout::Answer.duration(),
            &mut read,
            &mut wakings,
            &mut journal
        ),
        ExitCode::SUCCESS
    );
    assert_eq!((asked, wakings.asked), (3, 2));
    let said = String::from_utf8(journal).expect("text");
    assert!(
        said.contains("synchronised, within 2000 microseconds"),
        "{said}"
    );
}

/// Verifies: REQ-TIME-41. Technique: state-transition. Oracle: specification.
#[test]
fn a_marker_without_the_kernel_s_word_releases_no_waiter() {
    // Woken twice -- the marker -- and the kernel never saying the clock
    // is synchronised: the waiter's time runs out all the same.
    let mut asked = 0;
    let mut read = || {
        asked += 1;
        Ok((true, 16_000_000))
    };
    let mut wakings = Wakings::of(&[Ok(true), Ok(true), Ok(false)]);
    let mut journal = Vec::new();
    assert_eq!(
        program::wait(
            Timeout::Answer.duration(),
            &mut read,
            &mut wakings,
            &mut journal
        ),
        ExitCode::from(atomos_time::waiting::NOT_YET)
    );
    assert_eq!((asked, wakings.asked), (3, 3));
}

/// Verifies: REQ-TIME-42. Technique: partition. Oracle: specification.
#[test]
fn a_waiter_told_that_nothing_can_set_the_clock_ends_at_once_never_synchronised() {
    // The kernel looked at first: a clock synchronised still releases it.
    let mut unsettable = Wakings::of(&[]);
    unsettable.settable = false;
    let mut journal = Vec::new();
    assert_eq!(
        program::wait(
            Timeout::Answer.duration(),
            &mut || Ok((false, 2_000)),
            &mut unsettable,
            &mut journal
        ),
        ExitCode::SUCCESS
    );
    // Not synchronised, and nothing can set it: ended as its time ran out,
    // at once, with no waking asked, and said why.
    let mut journal = Vec::new();
    let started = std::time::Instant::now();
    assert_eq!(
        program::wait(
            Timeout::Answer.duration(),
            &mut || Ok((true, 16_000_000)),
            &mut unsettable,
            &mut journal
        ),
        ExitCode::from(atomos_time::waiting::NOT_YET)
    );
    assert!(started.elapsed() < Timeout::Answer.duration());
    assert_eq!(unsettable.asked, 0);
    let said = String::from_utf8(journal).expect("text");
    assert!(
        said.contains("nothing this machine reaches can set it"),
        "{said}"
    );
    // On the machine: the synchroniser's marker beside its record.
    let root = workspace();
    let directory = root.path().join("atomos-time");
    std::fs::create_dir(&directory).expect("made");
    std::fs::write(directory.join(atomos_time::waiting::UNSETTABLE), "").expect("marked");
    let mut journal = Vec::new();
    assert_eq!(
        program::wait_on(
            &directory,
            Timeout::Answer.duration(),
            &mut || Ok((true, 16_000_000)),
            &mut journal
        ),
        ExitCode::from(atomos_time::waiting::NOT_YET)
    );
}

/// Verifies: REQ-TIME-200, REQ-TIME-43. Technique: fault-injection, partition. Oracle: specification.
#[test]
fn the_wait_gives_up_when_its_time_is_up_or_the_kernel_will_not_say() {
    let mut journal = Vec::new();
    assert_eq!(
        program::wait(
            Duration::ZERO,
            &mut || Ok((true, 0)),
            &mut Wakings::of(&[Ok(false)]),
            &mut journal
        ),
        ExitCode::from(atomos_time::waiting::NOT_YET)
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("not synchronised after 0 s")
    );
    let mut journal = Vec::new();
    assert_eq!(
        program::wait(
            Timeout::Answer.duration(),
            &mut || Err(Errno::PERM),
            &mut Wakings::of(&[]),
            &mut journal
        ),
        ExitCode::FAILURE
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("would not say")
    );
    let mut journal = Vec::new();
    assert_eq!(
        program::wait(
            Timeout::Answer.duration(),
            &mut || Ok((true, 0)),
            &mut Wakings::of(&[Err(Errno::BADF)]),
            &mut journal
        ),
        ExitCode::FAILURE
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("the clock's changes could not be waited for")
    );
}

/// Verifies: REQ-TIME-164, REQ-TIME-41. Technique: scenario. Oracle: specification.
#[test]
fn a_waiter_on_the_machine_is_released_by_the_service_started_again_and_marking() {
    // The time service's runtime directory not there as the waiter starts,
    // made, taken away and made again -- the service restarted -- and its
    // marker made as the kernel says the clock is synchronised: the waiter
    // is woken by it, long before its time is up.
    let root = workspace();
    let directory = root.path().join("atomos-time");
    let synchronised = std::sync::atomic::AtomicBool::new(false);
    let started = std::time::Instant::now();
    let (waited, journal) = std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            let mut journal = Vec::new();
            let waited = program::wait_on(
                &directory,
                Timeout::Answer.duration(),
                &mut || {
                    Ok(if synchronised.load(std::sync::atomic::Ordering::SeqCst) {
                        (false, 2_000)
                    } else {
                        (true, 16_000_000)
                    })
                },
                &mut journal,
            );
            (waited, journal)
        });
        std::fs::create_dir(&directory).expect("made");
        std::fs::remove_dir(&directory).expect("taken away");
        std::fs::create_dir(&directory).expect("made again");
        synchronised.store(true, std::sync::atomic::Ordering::SeqCst);
        std::fs::write(directory.join(atomos_time::waiting::MARKER), "").expect("marked");
        waiter.join().expect("the waiter ends")
    });
    assert_eq!(waited, ExitCode::SUCCESS);
    assert!(started.elapsed() < Timeout::Answer.duration());
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("the clock is synchronised")
    );
}

/// Verifies: REQ-TIME-200, REQ-TIME-164. Technique: fault-injection, partition. Oracle: specification.
#[test]
fn a_waiter_on_the_machine_runs_out_or_fails_where_nothing_can_be_watched() {
    let root = workspace();
    let mut journal = Vec::new();
    assert_eq!(
        program::wait_on(
            &root.path().join("atomos-time"),
            Duration::ZERO,
            &mut || Ok((true, 0)),
            &mut journal
        ),
        ExitCode::from(atomos_time::waiting::NOT_YET)
    );
    let mut journal = Vec::new();
    assert_eq!(
        program::wait_on(
            &root.path().join("missing").join("atomos-time"),
            Timeout::Answer.duration(),
            &mut || Ok((true, 0)),
            &mut journal
        ),
        ExitCode::FAILURE
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("the clock's changes could not be watched")
    );
}

/// What the steerer answers `request` on `client`, as bytes go.
fn asked(client: &OwnedFd, request: &[u8]) -> Option<Reply> {
    send(client, request).expect("sent");
    let mut reply = [0_u8; 32];
    let (put, _) = recv(client, &mut reply, RecvFlags::empty()).ok()?;
    (put > 0).then(|| Reply::read(&reply[..put]).expect("a reply"))
}

/// Verifies: REQ-TIME-26, REQ-TIME-29, REQ-TIME-160, REQ-TIME-82. Technique: partition, scenario. Oracle: specification.
#[test]
fn the_steerer_answers_its_socket_s_owner_and_holds_the_bounds() {
    let directory = workspace();
    let (listener, opened) = listening(directory.path());
    let owner = program::owner(&directory.path().join("steer")).expect("the owner");
    let mut steerer = Steerer::new(
        Model {
            wall: 1_800_000_000 * NANOSECONDS,
            changes: Vec::new(),
        },
        Bounds::of_the_image(1_700_000_000),
    );
    let mut journal = Vec::new();
    let answered = std::thread::scope(|scope| {
        let steering = scope.spawn(|| program::steer(&listener, owner, &mut steerer, &mut journal));
        let client = connected(&opened);
        let answers = [
            asked(&client, &Request::Frequency(1e-6).written()),
            asked(&client, &Request::Frequency(1.0).written()),
            asked(&client, &Request::Step(2 * NANOSECONDS).written()),
            asked(&client, &Request::Leap(Leap::None).written()),
            asked(&client, &[9; 3]),
        ];
        drop(client);
        // A peer that is not the owner: closed unanswered. And then the
        // listener shut, which ends the steerer.
        let stranger = connected(&opened);
        drop(stranger);
        atomos_syscall::net::shutdown(&listener, atomos_syscall::net::Shutdown::Both)
            .expect("shut");
        let ended = steering.join().expect("the steerer ends");
        (answers, ended)
    });
    let (answers, ended) = answered;
    assert!(matches!(answers[0], Some(Reply::Applied(_))));
    assert_eq!(answers[1], Some(Reply::Refused(Refusal::TooFast)));
    assert_eq!(
        answers[2],
        Some(Reply::Applied(Moment {
            seconds: 1_800_000_002,
            nanoseconds: 0
        }))
    );
    assert!(matches!(answers[3], Some(Reply::Applied(_))));
    assert_eq!(answers[4], Some(Reply::Refused(Refusal::Malformed)));
    assert_eq!(ended, ExitCode::FAILURE);
    let said = String::from_utf8(journal).expect("text");
    assert!(
        said.contains("<5>atomos-time: the clock stepped by 2000000000"),
        "{said}"
    );
    assert!(
        said.contains("refused a frequency correction of 1000000.000 ppm"),
        "{said}"
    );
    assert!(
        said.contains("synchronised, no leap second ahead"),
        "{said}"
    );
    assert!(
        said.contains("a request that is none, of 3 bytes"),
        "{said}"
    );
    assert!(said.contains("no connection can be taken"), "{said}");
    assert_eq!(
        steerer.kernel().changes,
        vec![
            Change::Frequency(1e-6),
            Change::Step(2 * NANOSECONDS),
            Change::Status(Leap::None)
        ]
    );
}

/// Verifies: REQ-TIME-26. Technique: partition. Oracle: specification.
#[test]
fn the_steerer_closes_a_stranger_s_connection_unanswered() {
    let directory = workspace();
    let (listener, opened) = listening(directory.path());
    let owner = program::owner(&directory.path().join("steer")).expect("the owner");
    let mut steerer = Steerer::new(Model::default(), Bounds::of_the_image(0));
    let mut journal = Vec::new();
    let answer = std::thread::scope(|scope| {
        let steering = scope
            .spawn(|| program::steer(&listener, owner.wrapping_add(1), &mut steerer, &mut journal));
        // The steerer may close the connection before the request is sent,
        // or after it came: either way nothing is answered.
        let client = connected(&opened);
        let sent = send(&client, &Request::Release.written());
        let mut reply = [0_u8; 32];
        let answer = recv(&client, &mut reply, RecvFlags::empty()).map(|(put, _)| put);
        atomos_syscall::net::shutdown(&listener, atomos_syscall::net::Shutdown::Both)
            .expect("shut");
        assert_eq!(steering.join().expect("ends"), ExitCode::FAILURE);
        (sent, answer)
    });
    let (sent, answer) = answer;
    assert!(
        sent.is_err() || answer.is_err() || answer == Ok(0),
        "{answer:?}"
    );
    assert_eq!(steerer.kernel().changes, []);
    let said = String::from_utf8(journal).expect("text");
    assert!(said.contains("not the socket's owner"), "{said}");
}

/// Verifies: REQ-TIME-26. Technique: decision-table. Oracle: specification.
///
/// Conditions: A, the file at the steerer's socket path is the socket
/// itself -- not a link to it, not a file put in its place -- so that its
/// owner is named; B, the caller `atomos-peer` names is that owner.
/// Outcomes: the request answered and made; the connection closed
/// unanswered; no connection taken at all, the steerer ending with
/// `is no socket` said.
///
/// | row | A          | B     | outcome           |
/// |   1 | the socket | owner | answered          |
/// |   2 | the socket | other | closed unanswered |
/// |   3 | a link     | owner | none taken        |
/// |   4 | a file     | owner | none taken        |
///
/// MC/DC: A decides alone by rows 1 and 3 (and 1 and 4), B by rows 1 and
/// 2. B has no value where A is false: no owner is named to compare the
/// caller with, by construction. A third condition, the caller not named
/// by `atomos-peer` (`User::of` failing), cannot decide alone: it fails
/// only for a descriptor that is no socket, and `accept` hands sockets
/// alone. The test runs as one account, so row 2 hands the steerer an
/// owner other than the socket's, as `steer_handed` hands it the one
/// `owner` reads; rows 1, 3 and 4 run `steer_handed` whole. Each row's
/// request is queued, and the listener shut, before the steerer runs: it
/// takes what is queued and ends, with no thread and no wait.
#[test]
fn the_steerer_answers_the_owner_of_the_socket_at_its_path_alone() {
    #[derive(Debug, Clone, Copy)]
    enum Place {
        Socket,
        Link,
        File,
    }
    #[derive(Debug, PartialEq, Eq)]
    enum Outcome {
        Answered,
        ClosedUnanswered,
        NoneTaken,
    }
    let model = || Model {
        wall: 1_800_000_000 * NANOSECONDS,
        changes: Vec::new(),
    };
    for (row, place, caller_is_owner, expected) in [
        (1, Place::Socket, true, Outcome::Answered),
        (2, Place::Socket, false, Outcome::ClosedUnanswered),
        (3, Place::Link, true, Outcome::NoneTaken),
        (4, Place::File, true, Outcome::NoneTaken),
    ] {
        let directory = workspace();
        let mut context = context(directory.path());
        let configuration = Configuration {
            servers: Vec::new(),
            hypervisor: None,
            epoch: 1_700_000_000,
        };
        std::fs::write(&context.configuration, configuration.written()).expect("written");
        let bound = directory.path().join("bound");
        std::fs::create_dir(&bound).expect("a directory");
        let (listener, opened) = listening(&bound);
        match place {
            Place::Socket => context.socket = bound.join("steer"),
            Place::Link => {
                std::os::unix::fs::symlink(bound.join("steer"), &context.socket).expect("a link");
            }
            Place::File => std::fs::write(&context.socket, "").expect("a file"),
        }
        let client = connected(&opened);
        send(&client, &Request::Release.written()).expect("sent");
        atomos_syscall::net::shutdown(&client, atomos_syscall::net::Shutdown::Write)
            .expect("the caller's end");
        atomos_syscall::net::shutdown(&listener, atomos_syscall::net::Shutdown::Both)
            .expect("shut");
        let mut journal = Vec::new();
        let ended = if caller_is_owner {
            program::steer_handed(&context, Ok(listener), model(), &mut journal)
        } else {
            let owner = program::owner(&context.socket).expect("the owner");
            let mut steerer = Steerer::new(model(), Bounds::of_the_image(configuration.epoch));
            let ended =
                program::steer(&listener, owner.wrapping_add(1), &mut steerer, &mut journal);
            assert_eq!(steerer.kernel().changes, [], "row {row}");
            ended
        };
        let mut reply = [0_u8; 32];
        let answer = recv(&client, &mut reply, RecvFlags::DONTWAIT)
            .ok()
            .filter(|(put, _)| *put > 0)
            .map(|(put, _)| Reply::read(&reply[..put]).expect("a reply"));
        let said = String::from_utf8(journal).expect("text");
        let outcome = match (
            answer,
            said.contains("not the socket's owner"),
            said.contains("is no socket"),
        ) {
            (Some(Reply::Applied(_)), false, false) => Some(Outcome::Answered),
            (None, true, false) => Some(Outcome::ClosedUnanswered),
            (None, false, true) => Some(Outcome::NoneTaken),
            _ => None,
        };
        assert_eq!(
            outcome,
            Some(expected),
            "row {row}, {place:?}: {answer:?} {said}"
        );
        assert_eq!(ended, ExitCode::FAILURE, "row {row}");
    }
}

/// Verifies: REQ-TIME-190. Technique: fault-injection. Oracle: specification.
#[test]
fn the_owner_of_a_socket_that_is_not_there_cannot_be_named() {
    let directory = workspace();
    let error = program::owner(&directory.path().join("absent")).expect_err("absent");
    assert!(
        error.to_string().contains("could not be read"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-TIME-190. Technique: fault-injection, partition. Oracle: specification.
#[test]
fn a_link_or_a_file_in_the_socket_s_place_names_no_owner() {
    // The directory is the synchronising account's: what it puts in the
    // socket's place -- a link to another's socket, or a file -- is never
    // taken for the socket, so it names whom the steerer answers no more.
    let directory = workspace();
    let (_listener, _opened) = listening(directory.path());
    let socket = directory.path().join("steer");
    let linked = directory.path().join("linked");
    std::os::unix::fs::symlink(&socket, &linked).expect("a link");
    let file = directory.path().join("file");
    std::fs::write(&file, "").expect("a file");
    for path in [linked, file] {
        let error = program::owner(&path).expect_err("no socket");
        assert!(
            error.to_string().ends_with("is no socket"),
            "{}",
            atomos_error::said(&error)
        );
    }
    assert!(program::owner(&socket).is_ok());
}

/// Verifies: REQ-TIME-53, REQ-TIME-165, REQ-TIME-172, REQ-TIME-45. Technique: partition. Oracle: specification.
#[test]
fn the_machine_s_places_are_those_its_units_name() {
    let context = Context::of_the_machine();
    assert_eq!(
        context.configuration.to_str(),
        Some("/etc/atomos/time.yaml")
    );
    assert_eq!(context.status.to_str(), Some("/run/atomos-time/status"));
    assert_eq!(context.socket.to_str(), Some("/run/atomos-time/steer"));
    assert_eq!(context.resolvers.to_str(), Some("/etc/resolv.conf"));
    // systemd-timesyncd's file, as systemd names it.
    assert_eq!(
        context.saved.to_str(),
        Some("/var/lib/systemd/timesync/clock")
    );
}

/// Verifies: REQ-TIME-26, REQ-TIME-27, REQ-TIME-190. Technique: fault-injection, scenario. Oracle: specification.
#[test]
fn the_steerer_takes_its_one_socket_and_the_configuration_s_epoch() {
    let directory = workspace();
    let context = context(directory.path());
    let model = || Model {
        wall: 1_800_000_000 * NANOSECONDS,
        changes: Vec::new(),
    };
    let ended = |listened, journal: &mut Vec<u8>| {
        program::steer_handed(&context, listened, model(), journal)
    };
    // No configuration: nothing taken.
    let mut journal = Vec::new();
    assert_eq!(
        ended(Err(std::io::Error::from_raw_os_error(9)), &mut journal),
        ExitCode::FAILURE
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("could not be read")
    );
    let configuration = Configuration {
        servers: Vec::new(),
        hypervisor: None,
        epoch: 1_765_843_200,
    };
    std::fs::write(&context.configuration, configuration.written()).expect("written");
    // What systemd handed could not be taken.
    let mut journal = Vec::new();
    assert_eq!(
        ended(Err(std::io::Error::from_raw_os_error(9)), &mut journal),
        ExitCode::FAILURE
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("the socket systemd hands the steerer")
    );
    // A socket whose file is gone has no owner to answer.
    let elsewhere = directory.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("a directory");
    let (unnamed, held) = listening(&elsewhere);
    drop(held);
    std::fs::remove_file(elsewhere.join("steer")).expect("removed");
    let mut journal = Vec::new();
    assert_eq!(ended(Ok(unnamed), &mut journal), ExitCode::FAILURE);
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("steer could not be read")
    );

    // The socket's file there, and what was handed no listening socket.
    let (listener, opened) = listening(directory.path());
    let mut journal = Vec::new();
    let file = OwnedFd::from(std::fs::File::open(&context.configuration).expect("a file"));
    assert_eq!(ended(Ok(file), &mut journal), ExitCode::FAILURE);
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("no connection can be taken")
    );

    // One socket, its file there: a step back before the epoch refused.
    let shut = listener.try_clone().expect("a second descriptor");
    let mut journal = Vec::new();
    let (answer, ended) = std::thread::scope(|scope| {
        let steering = scope.spawn(|| ended(Ok(listener), &mut journal));
        let client = connected(&opened);
        let answer = asked(
            &client,
            &Request::Step(-100_000_000 * NANOSECONDS).written(),
        );
        drop(client);
        atomos_syscall::net::shutdown(&shut, atomos_syscall::net::Shutdown::Both).expect("shut");
        (answer, steering.join().expect("the steerer ends"))
    });
    assert_eq!(answer, Some(Reply::Refused(Refusal::BeforeTheEpoch)));
    assert_eq!(ended, ExitCode::FAILURE);
}
