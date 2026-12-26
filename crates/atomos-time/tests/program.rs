// SPDX-License-Identifier: Apache-2.0

//! `atomos-time`'s roles as their units run them (decision 0207): the
//! configuration checked, the status printed and the wait for a
//! synchronised clock, each asked of a time service's interface the test
//! serves, and the steerer answering on a socket of the test's own, over a
//! model of the kernel.

mod common;

use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::time::Duration;

use atomos_syscall::net::{RecvFlags, recv, send};
use atomos_testkit::timeout::Timeout;
use atomos_time::configuration::{Configuration, Server};
use atomos_time::program::{self, Context};
use atomos_time::steering::{Bounds, Change, Leap, Moment, Refusal, Reply, Request, Steerer};
use atomos_time_interface::server::Product;
use atomos_time_interface::serving::Serving;
use atomos_time_interface::{INTERFACE, Source, Standing, State, Synchronisation};

use common::directory::workspace;
use common::steering::{Model, NANOSECONDS, connected, listening};

/// A directory of the test's own in the system's temporary one, where the
/// interface's socket is bound: shallow enough for its address under every
/// build, the coverage build's among them (§5d rule 31).
fn shallow() -> tempfile::TempDir {
    atomos_testkit::shallow::directory("time-interface").expect("a directory")
}

fn context(directory: &std::path::Path) -> Context {
    Context {
        configuration: directory.join("time.yaml"),
        runtime: directory.to_owned(),
        interface: directory.join(INTERFACE),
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

/// The time service's interface served at `context`'s place, answering
/// with `said` until the test publishes another.
fn interface_served_at(context: &Context, said: Synchronisation) -> Serving {
    Serving::started(
        std::os::unix::net::UnixListener::bind(&context.interface).expect("bound"),
        Product {
            name: "a test",
            version: "0",
        },
        said,
        Box::new(drop),
    )
    .expect("served")
}

/// A synchronised clock of one server, within 9 microseconds.
fn synchronised() -> Synchronisation {
    Synchronisation {
        standing: Standing::Synchronised,
        offset: Some(5),
        uncertainty: Some(9_000),
        quorum: 1,
        sources: vec![Source {
            name: "ptbtime1.ptb.de".to_owned(),
            operator: Some("ptb.de".to_owned()),
            state: State::Agreeing,
            offset: Some(5),
            uncertainty: Some(9_000),
            reason: None,
        }],
        ..Synchronisation::default()
    }
}

/// What a journal said.
fn text(journal: Vec<u8>) -> String {
    String::from_utf8(journal).expect("text")
}

#[test]
fn the_status_is_asked_and_printed_whole_or_its_absence_said() {
    let directory = shallow();
    let context = context(directory.path());
    // No service there: nothing printed, and why.
    let (mut out, mut journal) = (Vec::new(), Vec::new());
    assert_eq!(
        program::status(&context.interface, &mut out, &mut journal),
        ExitCode::FAILURE
    );
    assert_eq!(out, b"");
    assert!(text(journal).contains("<3>atomos-time: no status of the time service at "));
    // Served: printed as the service says it.
    let serving = interface_served_at(&context, synchronised());
    let (mut out, mut journal) = (Vec::new(), Vec::new());
    assert_eq!(
        program::status(&context.interface, &mut out, &mut journal),
        ExitCode::SUCCESS
    );
    assert_eq!(text(out), synchronised().written());
    assert_eq!(journal, b"");
    drop(serving);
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
    let directory = shallow();
    let context = context(directory.path());
    let _serving = interface_served_at(&context, Synchronisation::default());
    assert_eq!(
        program::status(&context.interface, &mut Full, &mut Vec::new()),
        ExitCode::FAILURE
    );
}

#[test]
fn the_wait_ends_at_once_where_the_service_says_the_clock_synchronised() {
    let directory = shallow();
    let context = context(directory.path());
    let _serving = interface_served_at(&context, synchronised());
    let mut journal = Vec::new();
    assert_eq!(
        atomos_time::waiting::wait(&context.interface, Timeout::Answer.duration(), &mut journal),
        ExitCode::SUCCESS
    );
    assert!(
        text(journal)
            .contains("<6>atomos-time: the clock is synchronised, within 9 microseconds\n")
    );
}

#[test]
fn the_wait_follows_each_change_until_the_service_says_synchronised() {
    // Unset, then in holdover, then synchronised: told each in turn, the
    // waiter released by the last, long before its time is up.
    let directory = shallow();
    let context = context(directory.path());
    let serving = interface_served_at(&context, Synchronisation::default());
    let started = std::time::Instant::now();
    let (waited, journal) = std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            let mut journal = Vec::new();
            let waited = atomos_time::waiting::wait(
                &context.interface,
                Timeout::Answer.duration(),
                &mut journal,
            );
            (waited, journal)
        });
        serving.publish(Synchronisation {
            standing: Standing::Holdover,
            ..Synchronisation::default()
        });
        serving.publish(synchronised());
        waiter.join().expect("the waiter ends")
    });
    assert_eq!(waited, ExitCode::SUCCESS, "{}", text(journal));
    assert!(started.elapsed() < Timeout::Answer.duration());
}

#[test]
fn a_waiter_told_that_nothing_can_set_the_clock_ends_at_once_never_synchronised() {
    let directory = shallow();
    let context = context(directory.path());
    let _serving = interface_served_at(
        &context,
        Synchronisation {
            standing: Standing::Unsettable {
                reason: "no server to ask, and no hypervisor's clock".to_owned(),
            },
            ..Synchronisation::default()
        },
    );
    let mut journal = Vec::new();
    let started = std::time::Instant::now();
    assert_eq!(
        atomos_time::waiting::wait(&context.interface, Timeout::Answer.duration(), &mut journal),
        ExitCode::from(atomos_time::waiting::NOT_YET)
    );
    assert!(started.elapsed() < Timeout::Answer.duration());
    assert!(text(journal).contains(
        "<4>atomos-time: the clock is not synchronised, and nothing this machine reaches can \
             set it: no server to ask, and no hypervisor's clock\n"
    ));
}

#[test]
fn the_wait_gives_up_when_its_time_is_up_or_no_service_answers() {
    let directory = shallow();
    let context = context(directory.path());
    // No service: a failure, said.
    let mut journal = Vec::new();
    assert_eq!(
        atomos_time::waiting::wait(&context.interface, Duration::ZERO, &mut journal),
        ExitCode::FAILURE
    );
    assert!(text(journal).contains("would not say how the clock stands"),);
    // A clock not set, asked for no time at all: told how it stands now,
    // and not yet.
    let _serving = interface_served_at(&context, Synchronisation::default());
    let mut journal = Vec::new();
    assert_eq!(
        atomos_time::waiting::wait(&context.interface, Duration::ZERO, &mut journal),
        ExitCode::from(atomos_time::waiting::NOT_YET)
    );
    assert!(text(journal).contains("not synchronised after 0 s"));
}

/// A journal whose every write is handed on as it is made, so that a test
/// hears a waiter's lines while it waits.
struct Heard(std::sync::mpsc::Sender<Vec<u8>>);

impl std::io::Write for Heard {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .send(bytes.to_vec())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_wait_with_no_bound_ends_well_only_once_the_service_says_synchronised() {
    // Requirement: the coordinator's ruling of 2026-12-26 and its
    // follow-up -- `atomos-time wait` with no bound, what reaches
    // `atomos-time-synchronised.target`, ends well at synchronised alone,
    // past the word that nothing can set the clock, which ends the bounded
    // wait at once (above); waits for a service whose socket is not there
    // yet, saying so once and once that it is back; and fails where it
    // cannot even wait for the socket. Technique: state transitions -- no
    // socket, the socket bound and saying unsettable, then synchronised.
    // Oracle: the exit status and the journal, whole; the interface's own
    // tests hold the wait through each state and a socket stopped.
    let directory = shallow();
    let context = context(directory.path());
    // Its socket's directory not there, nor that one's parent: nothing to
    // wait on, a failure, said.
    let mut journal = Vec::new();
    assert_eq!(
        atomos_time::waiting::until_synchronised(
            &directory.path().join("gone/away/socket"),
            &mut journal
        ),
        ExitCode::FAILURE
    );
    assert!(text(journal).contains("would not say how the clock stands"));
    let (heard, lines) = std::sync::mpsc::channel();
    let waited = std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            atomos_time::waiting::until_synchronised(&context.interface, &mut Heard(heard))
        });
        // Said away once, before the service is there at all.
        let mut said = Vec::new();
        while !String::from_utf8_lossy(&said).contains('\n') {
            said.extend(
                lines
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("away said"),
            );
        }
        let serving = interface_served_at(
            &context,
            Synchronisation {
                standing: Standing::Unsettable {
                    reason: "no server to ask, and the hypervisor's clock unread".to_owned(),
                },
                ..Synchronisation::default()
            },
        );
        // The hypervisor's clock read after all: synchronised.
        serving.publish(synchronised());
        let waited = waiter.join().expect("the waiter ends");
        drop(serving);
        (waited, said)
    });
    let (waited, mut said) = waited;
    said.extend(lines.try_iter().flatten());
    let journal = text(said);
    assert_eq!(waited, ExitCode::SUCCESS, "{journal}");
    // Three lines for the whole of it: away once, why; back once; and the
    // clock.
    let at = context.interface.display();
    let lines: Vec<&str> = journal.lines().collect();
    assert_eq!(lines.len(), 3, "{journal}");
    assert!(
        lines[0].starts_with(&format!(
            "<4>atomos-time: the time service at {at} is away, and is waited for: "
        )),
        "{journal}"
    );
    assert_eq!(
        lines[1..],
        [
            format!("<6>atomos-time: the time service at {at} is back"),
            "<6>atomos-time: the clock is synchronised, within 9 microseconds".to_owned(),
        ],
        "{journal}"
    );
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
    assert_eq!(context.runtime.to_str(), Some("/run/atomos-time"));
    assert_eq!(
        context.interface.to_str(),
        Some("/run/atomos-time/de.ts13.atomos.Time")
    );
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
