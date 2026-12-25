// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`'s roles as their units run them (decision 0207): the
//! configuration checked, the status printed, the wait for the kernel's
//! word, and the steerer answering on a socket of the test's own, over a
//! model of the kernel.

mod common;

use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::time::Duration;

use atomos_journal::message::time::{
    CLOCK_CHANGE_REFUSED, CLOCK_STATUS_SET, CLOCK_STEPPED, STEERING_PEER_REFUSED,
    STEERING_REQUEST_FAILED, TIME_CONFIGURATION_CHECKED, TIME_SERVICE_ENDED,
};
use atomos_journal::{Priority, Recorded, Recording};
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

/// The one entry `journal` holds, of the message named `name` at
/// `priority`.
fn the_one(journal: &Recording, name: &str, priority: Priority) -> Recorded {
    let [entry] = journal.entries.as_slice() else {
        panic!("one entry: {journal:?}");
    };
    assert_eq!(journal.said(), [name], "{journal:?}");
    assert_eq!(entry.priority, priority, "{journal:?}");
    entry.clone()
}

/// The numbers `text` holds, in order: the data an entry said on a stream
/// carries in its text alone.
fn numbers(text: &str) -> Vec<u64> {
    text.split(|character: char| !character.is_ascii_digit())
        .filter_map(|number| number.parse().ok())
        .collect()
}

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
    let mut journal = Recording::default();
    assert_eq!(
        program::check(&context.configuration, &context.suffixes, &mut journal),
        ExitCode::SUCCESS
    );
    let unread = the_one(&journal, TIME_CONFIGURATION_CHECKED.name, Priority::Info);
    // Its servers, of how many operators, none of none known, the quorum of
    // known operators and of none known, and the image's dates: its own,
    // and its horizon five years on.
    let said = numbers(&unread.text);
    assert_eq!(
        said[said.len().saturating_sub(7)..],
        [2, 2, 0, 2, 0, 1_765_843_200, 1_923_696_000],
        "{unread:?}"
    );

    // A hypervisor's clock read is said so.
    let guest = Configuration {
        hypervisor: Some(atomos_time::configuration::Hypervisor::Kvm),
        ..configuration
    };
    std::fs::write(&context.configuration, guest.written()).expect("written");
    let mut journal = Recording::default();
    assert_eq!(
        program::check(&context.configuration, &context.suffixes, &mut journal),
        ExitCode::SUCCESS
    );
    let read = the_one(&journal, TIME_CONFIGURATION_CHECKED.name, Priority::Info);
    assert_eq!(numbers(&read.text), numbers(&unread.text));
    assert_ne!(read.text, unread.text);
}

#[test]
fn a_configuration_missing_or_wrong_is_refused_with_its_cause() {
    let directory = workspace();
    let context = context(directory.path());
    let mut journal = Recording::default();
    assert_eq!(
        program::check(&context.configuration, &context.suffixes, &mut journal),
        ExitCode::FAILURE
    );
    let missing = the_one(&journal, "time-configuration-unreadable", Priority::Error);
    assert!(missing.text.contains("time.yaml"), "{missing:?}");
    std::fs::write(&context.configuration, "epoch: -1\n").expect("written");
    let mut journal = Recording::default();
    assert_eq!(
        program::check(&context.configuration, &context.suffixes, &mut journal),
        ExitCode::FAILURE
    );
    the_one(&journal, "time-configuration-unreadable", Priority::Error);
}

#[test]
fn a_public_suffix_list_missing_or_none_is_refused_with_its_cause() {
    // Without the list no operator can be told, and the check says so.
    let directory = workspace();
    let context = context(directory.path());
    std::fs::write(&context.configuration, "epoch: 1\n").expect("written");
    let missing = directory.path().join("missing.dat");
    let mut journal = Recording::default();
    assert_eq!(
        program::check(&context.configuration, &missing, &mut journal),
        ExitCode::FAILURE
    );
    let said = the_one(&journal, "time-configuration-unreadable", Priority::Error);
    assert!(said.text.contains("missing.dat"), "{said:?}");
    let empty = directory.path().join("empty.dat");
    std::fs::write(&empty, "// no rule\n").expect("written");
    let mut journal = Recording::default();
    assert_eq!(
        program::check(&context.configuration, &empty, &mut journal),
        ExitCode::FAILURE
    );
    let said = the_one(&journal, "time-configuration-unreadable", Priority::Error);
    assert!(said.text.contains("empty.dat"), "{said:?}");
}

#[test]
fn the_status_is_printed_whole_or_its_absence_said() {
    let directory = workspace();
    let context = context(directory.path());
    let (mut out, mut journal) = (Vec::new(), Recording::default());
    assert_eq!(
        program::status(&context, &mut out, &mut journal),
        ExitCode::FAILURE
    );
    assert_eq!(out, b"");
    the_one(&journal, "time-status-unreadable", Priority::Error);

    std::fs::write(&context.status, "synchronised perhaps\n").expect("written");
    let (mut out, mut journal) = (Vec::new(), Recording::default());
    assert_eq!(
        program::status(&context, &mut out, &mut journal),
        ExitCode::FAILURE
    );
    the_one(&journal, "time-status-unreadable", Priority::Error);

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
    let (mut out, mut journal) = (Vec::new(), Recording::default());
    assert_eq!(
        program::status(&context, &mut out, &mut journal),
        ExitCode::SUCCESS
    );
    assert_eq!(String::from_utf8(out).expect("text"), record.written());
    assert!(journal.entries.is_empty(), "{journal:?}");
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

#[test]
fn a_status_that_cannot_be_printed_fails() {
    let directory = workspace();
    let context = context(directory.path());
    std::fs::write(&context.status, Status::default().written()).expect("written");
    assert_eq!(
        program::status(&context, &mut Full, &mut Recording::default()),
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

#[test]
fn the_wait_ends_at_the_first_look_where_the_kernel_says_synchronised_already() {
    // The marker made, and the clock synchronised, before the waiter
    // watched: the first look releases it, no waking asked.
    let mut wakings = Wakings::of(&[]);
    let mut journal = Recording::default();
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
    let mut journal = Recording::default();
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
    let said = the_one(&journal, "clock-synchronised", Priority::Info);
    assert_eq!(numbers(&said.text), [2000], "{said:?}");
}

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
    let mut journal = Recording::default();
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

#[test]
fn a_waiter_told_that_nothing_can_set_the_clock_ends_at_once_never_synchronised() {
    // The kernel looked at first: a clock synchronised still releases it.
    let mut unsettable = Wakings::of(&[]);
    unsettable.settable = false;
    let mut journal = Recording::default();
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
    let mut journal = Recording::default();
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
    the_one(&journal, "clock-not-synchronised", Priority::Warning);
    // On the machine: the synchroniser's marker beside its record.
    let root = workspace();
    let directory = root.path().join("atomos-time");
    std::fs::create_dir(&directory).expect("made");
    std::fs::write(directory.join(atomos_time::waiting::UNSETTABLE), "").expect("marked");
    let mut journal = Recording::default();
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

#[test]
fn the_wait_gives_up_when_its_time_is_up_or_the_kernel_will_not_say() {
    let mut journal = Recording::default();
    assert_eq!(
        program::wait(
            Duration::ZERO,
            &mut || Ok((true, 0)),
            &mut Wakings::of(&[Ok(false)]),
            &mut journal
        ),
        ExitCode::from(atomos_time::waiting::NOT_YET)
    );
    let said = the_one(&journal, "clock-not-synchronised", Priority::Warning);
    assert_eq!(numbers(&said.text), [0], "{said:?}");
    let mut journal = Recording::default();
    assert_eq!(
        program::wait(
            Timeout::Answer.duration(),
            &mut || Err(Errno::PERM),
            &mut Wakings::of(&[]),
            &mut journal
        ),
        ExitCode::FAILURE
    );
    the_one(&journal, "clock-state-unreadable", Priority::Error);
    let mut journal = Recording::default();
    assert_eq!(
        program::wait(
            Timeout::Answer.duration(),
            &mut || Ok((true, 0)),
            &mut Wakings::of(&[Err(Errno::BADF)]),
            &mut journal
        ),
        ExitCode::FAILURE
    );
    the_one(&journal, "clock-changes-unwatched", Priority::Error);
}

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
            let mut journal = Recording::default();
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
    the_one(&journal, "clock-synchronised", Priority::Info);
}

#[test]
fn a_waiter_on_the_machine_runs_out_or_fails_where_nothing_can_be_watched() {
    let root = workspace();
    let mut journal = Recording::default();
    assert_eq!(
        program::wait_on(
            &root.path().join("atomos-time"),
            Duration::ZERO,
            &mut || Ok((true, 0)),
            &mut journal
        ),
        ExitCode::from(atomos_time::waiting::NOT_YET)
    );
    let mut journal = Recording::default();
    assert_eq!(
        program::wait_on(
            &root.path().join("missing").join("atomos-time"),
            Timeout::Answer.duration(),
            &mut || Ok((true, 0)),
            &mut journal
        ),
        ExitCode::FAILURE
    );
    the_one(&journal, "clock-changes-unwatched", Priority::Error);
}

/// What the steerer answers `request` on `client`, as bytes go.
fn asked(client: &OwnedFd, request: &[u8]) -> Option<Reply> {
    send(client, request).expect("sent");
    let mut reply = [0_u8; 32];
    let (put, _) = recv(client, &mut reply, RecvFlags::empty()).ok()?;
    (put > 0).then(|| Reply::read(&reply[..put]).expect("a reply"))
}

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
    let mut journal = Recording::default();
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
    // The frequency refused, the step and the status recorded with their
    // data, the request that is none, the stranger, and the end.
    assert_eq!(
        journal.said(),
        [
            CLOCK_CHANGE_REFUSED.name,
            CLOCK_STEPPED.name,
            CLOCK_STATUS_SET.name,
            STEERING_REQUEST_FAILED.name,
            TIME_SERVICE_ENDED.name
        ],
        "{journal:?}"
    );
    let stepped = journal.of(&CLOCK_STEPPED);
    assert_eq!(stepped[0].priority, Priority::Notice);
    assert_eq!(
        stepped[0].fields,
        [(
            "ATOMOS_STEP_NANOSECONDS".to_owned(),
            "2000000000".to_owned()
        )]
    );
    assert_eq!(
        journal.of(&CLOCK_STATUS_SET)[0].fields,
        [("ATOMOS_CLOCK_STATUS".to_owned(), "synchronised".to_owned())]
    );
    assert_eq!(journal.of(&TIME_SERVICE_ENDED)[0].priority, Priority::Error);
    assert_eq!(
        steerer.kernel().changes,
        vec![
            Change::Frequency(1e-6),
            Change::Step(2 * NANOSECONDS),
            Change::Status(Leap::None)
        ]
    );
}

#[test]
fn the_steerer_closes_a_stranger_s_connection_unanswered() {
    let directory = workspace();
    let (listener, opened) = listening(directory.path());
    let owner = program::owner(&directory.path().join("steer")).expect("the owner");
    let mut steerer = Steerer::new(Model::default(), Bounds::of_the_image(0));
    let mut journal = Recording::default();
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
    assert_eq!(
        journal.said(),
        [STEERING_PEER_REFUSED.name, TIME_SERVICE_ENDED.name],
        "{journal:?}"
    );
    assert_eq!(journal.entries[0].priority, Priority::Warning);
}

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

#[test]
fn the_steerer_takes_its_one_socket_and_the_configuration_s_epoch() {
    let directory = workspace();
    let context = context(directory.path());
    let model = || Model {
        wall: 1_800_000_000 * NANOSECONDS,
        changes: Vec::new(),
    };
    let ended = |listened, journal: &mut Recording| {
        program::steer_handed(&context, listened, model(), journal)
    };
    // No configuration: nothing taken.
    let mut journal = Recording::default();
    assert_eq!(
        ended(Err(std::io::Error::from_raw_os_error(9)), &mut journal),
        ExitCode::FAILURE
    );
    the_one(&journal, "time-configuration-unreadable", Priority::Error);
    let configuration = Configuration {
        servers: Vec::new(),
        hypervisor: None,
        epoch: 1_765_843_200,
    };
    std::fs::write(&context.configuration, configuration.written()).expect("written");
    // What systemd handed could not be taken.
    let mut journal = Recording::default();
    assert_eq!(
        ended(Err(std::io::Error::from_raw_os_error(9)), &mut journal),
        ExitCode::FAILURE
    );
    the_one(&journal, "time-service-not-started", Priority::Error);
    // A socket whose file is gone has no owner to answer.
    let elsewhere = directory.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("a directory");
    let (unnamed, held) = listening(&elsewhere);
    drop(held);
    std::fs::remove_file(elsewhere.join("steer")).expect("removed");
    let mut journal = Recording::default();
    assert_eq!(ended(Ok(unnamed), &mut journal), ExitCode::FAILURE);
    let unnamed = the_one(&journal, "time-service-not-started", Priority::Error);
    assert!(unnamed.text.contains("steer"), "{unnamed:?}");

    // The socket's file there, and what was handed no listening socket.
    let (listener, opened) = listening(directory.path());
    let mut journal = Recording::default();
    let file = OwnedFd::from(std::fs::File::open(&context.configuration).expect("a file"));
    assert_eq!(ended(Ok(file), &mut journal), ExitCode::FAILURE);
    the_one(&journal, "time-service-ended", Priority::Error);

    // One socket, its file there: a step back before the epoch refused.
    let shut = listener.try_clone().expect("a second descriptor");
    let mut journal = Recording::default();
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
