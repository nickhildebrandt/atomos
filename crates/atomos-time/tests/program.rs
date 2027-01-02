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
use atomos_time::configuration::{Configuration, Server};
use atomos_time::program::{self, Context};
use atomos_time::steering::{Bounds, Change, Leap, Moment, Refusal, Reply, Request, Steerer};
use atomos_time_record::{BootMoment, Source, State, Status};

use common::directory::workspace;
use common::steering::{Model, NANOSECONDS, Record, connected, listening};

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
        granted: directory.join("granted"),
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
                name: "time.cloudflare.com".to_owned(),
                nearby: false,
            },
        ],
        hypervisor: None,
        epoch: 1_765_843_200,
        names_over_tls: None,
    };
    std::fs::write(&context.configuration, configuration.written()).expect("written");
    let mut journal = Recording::default();
    assert_eq!(
        program::check(&context.configuration, &context.suffixes, &mut journal),
        ExitCode::SUCCESS
    );
    let unread = the_one(&journal, TIME_CONFIGURATION_CHECKED.id, Priority::Info);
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
    let read = the_one(&journal, TIME_CONFIGURATION_CHECKED.id, Priority::Info);
    assert_eq!(numbers(&read.text), numbers(&unread.text));
    assert_ne!(read.text, unread.text);
}

/// Verifies: REQ-TIME-176, REQ-TIME-183. Technique: fault-injection, partition. Oracle: specification.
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

/// Verifies: REQ-TIME-37. Technique: fault-injection. Oracle: specification.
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

/// Verifies: REQ-TIME-249. Technique: partition. Oracle: specification.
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

/// Verifies: REQ-TIME-249. Technique: fault-injection. Oracle: specification.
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

/// The moment of the trust tests: 2027-01-01, in nanoseconds since 1970,
/// two hours into the boot.
const TRUSTED_NOW: BootMoment = BootMoment {
    realtime: 1_798_761_600 * NANOSECONDS,
    boottime: 7200 * NANOSECONDS,
};

/// A record of a clock that keeps time at [`TRUSTED_NOW`], which this boot
/// last trusted `before` nanoseconds of both clocks earlier.
fn kept_since(before: i64) -> Status {
    Status {
        synchronised: true,
        stratum: 2,
        root_delay: Some(10_000_000),
        root_dispersion: Some(2_000_000),
        updated: Some(TRUSTED_NOW.realtime),
        trusted: Some(BootMoment {
            realtime: TRUSTED_NOW.realtime - before,
            boottime: TRUSTED_NOW.boottime - before,
        }),
        ..Status::default()
    }
}

/// `atomos-time trusted` asked at `reading` with `record` at the status
/// record's place, none where it is `None`: its exit status, what it told
/// and what it said.
fn asked_trusted(
    record: Option<&str>,
    reading: Result<BootMoment, Errno>,
) -> (ExitCode, String, String) {
    let directory = workspace();
    let context = context(directory.path());
    if let Some(record) = record {
        std::fs::write(&context.status, record).expect("written");
    }
    let (mut out, mut journal) = (Vec::new(), Vec::new());
    let status = program::trusted(&context, reading, &mut out, &mut journal);
    (
        status,
        String::from_utf8(out).expect("text"),
        String::from_utf8(journal).expect("text"),
    )
}

/// Verifies: M10.54, decision 0207. Technique: equivalence classes of the answer. Oracle:
/// the ruling's three answers.
#[test]
fn the_trusted_time_is_told_in_seconds_and_a_jump_or_none_said_with_its_own_exit_status() {
    // Trusted: the time in whole seconds, nothing said.
    let (status, out, journal) = asked_trusted(
        Some(&kept_since(3600 * NANOSECONDS).written()),
        Ok(TRUSTED_NOW),
    );
    assert_eq!(status, ExitCode::SUCCESS);
    assert_eq!(out, "1798761600\n");
    assert_eq!(journal, "");

    // Ten years ahead of the boot's last trusted moment an hour ago, the
    // record keeping time by the clock it jumped to: the time told all the
    // same, for what is dated by it, and the jump said.
    let decade = 3652 * 86_400 * NANOSECONDS;
    let mut jumped = kept_since(3600 * NANOSECONDS);
    if let Some(trusted) = jumped.trusted.as_mut() {
        trusted.realtime -= decade;
    }
    let (status, out, journal) = asked_trusted(Some(&jumped.written()), Ok(TRUSTED_NOW));
    assert_eq!(status, ExitCode::from(program::JUMPED));
    assert_eq!(out, "1798761600\n");
    assert_eq!(
        journal,
        format!(
            "<4>[time-clock-jumped] {}, {} s past the time since its last trusted moment: nothing is \
             destroyed by the clock until the next boot\n",
            program::CLOCK_JUMPED,
            decade / NANOSECONDS
        )
    );
    // The record says the boot jumped, the clock within steering now.
    let said_jumped = Status {
        jumped: true,
        ..kept_since(NANOSECONDS)
    };
    let (status, out, journal) = asked_trusted(Some(&said_jumped.written()), Ok(TRUSTED_NOW));
    assert_eq!(status, ExitCode::from(program::JUMPED));
    assert_eq!(out, "1798761600\n");
    assert_eq!(
        journal,
        format!(
            "<4>[time-clock-jumped] {}: nothing is destroyed by the clock until the next boot\n",
            program::CLOCK_JUMPED
        )
    );

    // No time trusted, each way, said with why: nothing told.
    let unsynchronised = Status {
        synchronised: false,
        ..kept_since(NANOSECONDS)
    }
    .written();
    let never = Status {
        trusted: None,
        ..kept_since(NANOSECONDS)
    }
    .written();
    // Set back a day since the boot's last trusted moment an hour ago.
    let mut set_back = kept_since(3600 * NANOSECONDS);
    if let Some(trusted) = set_back.trusted.as_mut() {
        trusted.realtime += 86_400 * NANOSECONDS;
    }
    let set_back = set_back.written();
    for (record, reading, why) in [
        (None, Ok(TRUSTED_NOW), "could not be read"),
        (
            Some(set_back.as_str()),
            Ok(TRUSTED_NOW),
            "the clock was set back in this boot further than the time service steers it",
        ),
        (
            Some("synchronised perhaps\n"),
            Ok(TRUSTED_NOW),
            "is no status record",
        ),
        (
            Some(unsynchronised.as_str()),
            Ok(TRUSTED_NOW),
            "the time service keeps no time now",
        ),
        (
            Some(never.as_str()),
            Ok(TRUSTED_NOW),
            "the time service has trusted no time in this boot",
        ),
        (
            Some(unsynchronised.as_str()),
            Err(Errno::INVAL),
            "the clocks could not be read",
        ),
    ] {
        let (status, out, journal) = asked_trusted(record, reading);
        assert_eq!(status, ExitCode::from(program::UNTRUSTED), "{why}");
        assert_eq!(out, "");
        assert!(
            journal.starts_with(&format!(
                "<4>[time-not-trusted] {}, as ",
                program::NO_TRUSTED_TIME
            )) && journal.contains(why)
                && journal.ends_with(": nothing is destroyed by the clock\n"),
            "{journal}"
        );
    }
}

#[test]
fn a_trusted_time_that_cannot_be_told_is_no_trusted_time() {
    let directory = workspace();
    let context = context(directory.path());
    std::fs::write(&context.status, kept_since(NANOSECONDS).written()).expect("written");
    let mut journal = Vec::new();
    assert_eq!(
        program::trusted(&context, Ok(TRUSTED_NOW), &mut Full, &mut journal),
        ExitCode::from(program::UNTRUSTED)
    );
    assert!(
        String::from_utf8(journal)
            .expect("text")
            .contains("as its time could not be told")
    );
}

#[test]
fn the_end_of_a_wait_is_said_at_its_weight_and_given_as_the_exit_status() {
    // Requirement: decision 0207 -- `atomos-time wait` ends well only where
    // the kernel says the clock is synchronised; a wait whose time ran out,
    // or that nothing can end, ends with its own status, the unit's
    // `SuccessExitStatus=`, and a failed one fails with 255, the one status
    // a unit's `ExecCondition=` fails by rather than skip (REQ-TIME-200, as
    // amended 2027-01-01 on the review of the brief floodkept), each said
    // in the journal at its weight. Technique: every end of the shared wait
    // (`atomos_time_record::waiting`), and each failure with its cause.
    // Oracle: the status the time module's unit counts as no failure,
    // `NOT_YET`; systemd.service(5), which skips a unit whose condition
    // exits 1 to 254 and fails it on 255; and the catalogue's message of
    // each end at its priority.
    use atomos_syscall::malformed::Unreadable;
    use atomos_time_record::waiting::{Error, Waited};
    let ended = |waited| {
        let mut journal = Recording::default();
        let status = program::said_waited(waited, &mut journal);
        (status, journal)
    };
    let (status, said) = ended(Ok(Waited::Synchronised {
        maximum_error: 2_000,
    }));
    assert_eq!(status, ExitCode::SUCCESS);
    let entry = the_one(&said, "clock-synchronised", Priority::Info);
    assert_eq!(numbers(&entry.text), [2000], "{entry:?}");
    for waited in [
        Waited::Unsettable,
        Waited::Elapsed {
            within: Duration::ZERO,
        },
    ] {
        let (status, said) = ended(Ok(waited));
        assert_eq!(status, ExitCode::from(atomos_time::program::NOT_YET));
        let entry = the_one(&said, "clock-not-synchronised", Priority::Warning);
        assert_eq!(entry.text, waited.to_string());
    }
    // A failure of its own is a failed condition, never a skip.
    assert_eq!(program::UNWAITED, 255);
    let (status, said) = ended(Err(Error::Unwatched(Errno::NOENT)));
    assert_eq!(status, ExitCode::from(program::UNWAITED));
    let entry = the_one(&said, "clock-changes-unwatched", Priority::Error);
    assert_eq!(
        entry.text,
        "the clock's changes could not be watched: No such file or directory (os error 2)"
    );
    let (status, said) = ended(Err(Error::Unheard(Unreadable::Kernel(Errno::BADF))));
    assert_eq!(status, ExitCode::from(program::UNWAITED));
    let entry = the_one(&said, "clock-changes-unwatched", Priority::Error);
    assert_eq!(
        entry.text,
        "what the clock's changes told could not be read: the kernel refused the read: Bad file \
         descriptor (os error 9)"
    );
    let (status, said) = ended(Err(Error::Unread(Errno::NOENT)));
    assert_eq!(status, ExitCode::from(program::UNWAITED));
    the_one(&said, "clock-state-unreadable", Priority::Error);
}

#[test]
fn the_machine_s_waiter_asked_once_answers_as_the_kernel_says_the_clock_stands() {
    // Requirement: decisions 0078 and 0207 -- the one wait for the clock,
    // `atomos-time wait`'s and the updater's check's, asks the kernel by
    // the time service's rule and watches the time service's runtime
    // directory. Technique: the waiter run on this host with no time to
    // wait, its answer compared with the kernel's word read beside it.
    // Oracle: `atomos_syscall::time::synchronised` over
    // `atomos_time_record::waiting::synchronisation`, as the kernel says it now.
    let (unsynchronised, maximum_error) = atomos_time_record::waiting::synchronisation()
        .expect("the kernel says how the clock stands");
    let set = atomos_syscall::time::synchronised(unsynchronised, maximum_error);
    let mut journal = Recording::default();
    let waited = program::wait_on_the_machine(Duration::ZERO, &mut journal);
    if set {
        assert_eq!(waited, ExitCode::SUCCESS, "{journal:?}");
        the_one(&journal, "clock-synchronised", Priority::Info);
    } else {
        assert_eq!(
            waited,
            ExitCode::from(atomos_time::program::NOT_YET),
            "{journal:?}"
        );
        the_one(&journal, "clock-not-synchronised", Priority::Warning);
    }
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
            CLOCK_CHANGE_REFUSED.id,
            CLOCK_STEPPED.id,
            CLOCK_STATUS_SET.id,
            STEERING_REQUEST_FAILED.id,
            TIME_SERVICE_ENDED.id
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

/// Verifies: REQ-TIME-26. Technique: partition. Oracle: specification.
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
        [STEERING_PEER_REFUSED.id, TIME_SERVICE_ENDED.id],
        "{journal:?}"
    );
    assert_eq!(journal.entries[0].priority, Priority::Warning);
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
            names_over_tls: None,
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
            program::steer_handed(
                &context,
                Ok(listener),
                (model(), Box::new(Record::default())),
                &mut journal,
            )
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

/// Verifies: REQ-TIME-28, REQ-TIME-32. Technique: scenario, fault-injection
/// -- a steerer that stepped the clock ends as a crash ends it, and one
/// started again in the same boot is asked a second step. Oracle:
/// specification (decision 0207, amended 2026-12-29): what it granted is
/// read back from its mark, and the forged second step is refused.
#[test]
fn a_steerer_started_again_after_a_crash_refuses_a_second_step() {
    let directory = workspace();
    let context = context(directory.path());
    let configuration = Configuration {
        servers: Vec::new(),
        hypervisor: None,
        epoch: 1_700_000_000,
        names_over_tls: None,
    };
    std::fs::write(&context.configuration, configuration.written()).expect("written");
    // Each start: the socket bound afresh, a step queued, the listener
    // shut so that the steerer takes what is queued and ends.
    let started = |run: &str| {
        let bound = directory.path().join(run);
        std::fs::create_dir(&bound).expect("a directory");
        let (listener, opened) = listening(&bound);
        let context = Context {
            socket: bound.join("steer"),
            ..context.clone()
        };
        let client = connected(&opened);
        send(&client, &Request::Step(2 * NANOSECONDS).written()).expect("sent");
        atomos_syscall::net::shutdown(&client, atomos_syscall::net::Shutdown::Write)
            .expect("the caller's end");
        atomos_syscall::net::shutdown(&listener, atomos_syscall::net::Shutdown::Both)
            .expect("shut");
        let mut journal = Recording::default();
        let model = Model {
            wall: 1_800_000_000 * NANOSECONDS,
            changes: Vec::new(),
        };
        assert_eq!(
            program::steer_handed(
                &context,
                Ok(listener),
                (model, Box::new(Record::default())),
                &mut journal,
            ),
            ExitCode::FAILURE,
            "{run}: ended as its listener was shut"
        );
        let mut reply = [0_u8; 32];
        let (put, _) = recv(&client, &mut reply, RecvFlags::DONTWAIT).expect("answered");
        (Reply::read(&reply[..put]).expect("a reply"), journal)
    };
    let held = |journal: &Recording| {
        journal
            .of(&atomos_journal::message::time::CLOCK_GRANTS_HELD)
            .first()
            .map_or_else(String::new, |said| said.text.clone())
    };
    let (first, journal) = started("first");
    assert!(matches!(first, Reply::Applied(_)), "{first:?} {journal:?}");
    assert!(
        held(&journal).contains("nothing granted this boot yet"),
        "{journal:?}"
    );
    let (again, journal) = started("again");
    assert_eq!(again, Reply::Refused(Refusal::AlreadySet), "{journal:?}");
    assert!(
        held(&journal).contains("started again this boot"),
        "{journal:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&context.granted).expect("the mark"),
        "set yes\nraised none\n"
    );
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
    assert_eq!(
        context.granted.to_str(),
        Some("/run/atomos-time-steer/granted")
    );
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
    let ended = |listened, journal: &mut Recording| {
        program::steer_handed(
            &context,
            listened,
            (model(), Box::new(Record::default())),
            journal,
        )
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
        names_over_tls: None,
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
    // The floor taken as it starts, and then no connection.
    assert_eq!(
        journal.said(),
        [
            "clock-grants-held",
            "clock-floor-held",
            "time-service-ended"
        ],
        "{journal:?}"
    );
    assert_eq!(
        journal.of(&TIME_SERVICE_ENDED)[0].priority,
        Priority::Error,
        "{journal:?}"
    );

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
    assert_eq!(answer, Some(Reply::Refused(Refusal::BeforeTheFloor)));
    assert_eq!(ended, ExitCode::FAILURE);
}

/// The steerer of `context`, started with the TPM's record `record`, asked
/// `requests` on one connection: its answers, and what it said.
fn steered_with(
    context: &Context,
    record: Record,
    requests: &[Request],
) -> (Vec<Option<Reply>>, Recording) {
    let directory = workspace();
    let (listener, opened) = listening(directory.path());
    let mut context = context.clone();
    context.socket = directory.path().join("steer");
    // Each start the boot's first: a mark of its own.
    context.granted = directory.path().join("granted");
    let shut = listener.try_clone().expect("a second descriptor");
    let model = Model {
        wall: 1_800_000_000 * NANOSECONDS,
        changes: Vec::new(),
    };
    let mut journal = Recording::default();
    let answers = std::thread::scope(|scope| {
        let steering = scope.spawn(|| {
            program::steer_handed(
                &context,
                Ok(listener),
                (model, Box::new(record)),
                &mut journal,
            )
        });
        let client = connected(&opened);
        let answers = requests
            .iter()
            .map(|request| asked(&client, &request.written()))
            .collect();
        drop(client);
        atomos_syscall::net::shutdown(&shut, atomos_syscall::net::Shutdown::Both).expect("shut");
        assert_eq!(
            steering.join().expect("the steerer ends"),
            ExitCode::FAILURE
        );
        answers
    });
    (answers, journal)
}

/// Verifies: REQ-TIME-266, REQ-TIME-269. Technique: decision-table -- the
/// record holding a time after the image's date, holding none, and
/// missing. Oracle: specification (decision 0207, *The floor the machine
/// vouches for*): the steerer takes the floor as it starts and says it,
/// tells it whoever asks, and refuses a step below it; a record missing is
/// said, and the image's date alone bounds the clock.
#[test]
fn the_steerer_takes_the_floor_the_tpm_s_record_holds_as_it_starts() {
    let directory = workspace();
    let context = context(directory.path());
    let image = 1_765_843_200;
    let configuration = Configuration {
        servers: Vec::new(),
        hypervisor: None,
        epoch: image,
        names_over_tls: None,
    };
    std::fs::write(&context.configuration, configuration.written()).expect("written");
    let vouched: i64 = 1_799_000_000;
    // Back to a day before the time vouched for, from 1_800_000_000.
    let back = Request::Step((vouched - 86_400 - 1_800_000_000) * NANOSECONDS);
    for (record, floor, refused, said) in [
        (
            Record::holding(Some(vouched.cast_unsigned())),
            vouched,
            true,
            vec![
                "clock-grants-held",
                "clock-floor-held",
                "clock-step-refused",
                "time-service-ended",
            ],
        ),
        (
            Record::holding(None),
            image,
            false,
            vec![
                "clock-grants-held",
                "clock-floor-held",
                "clock-stepped",
                "time-service-ended",
            ],
        ),
        (
            Record::missing(),
            image,
            false,
            vec![
                "vouched-time-failed",
                "clock-grants-held",
                "clock-floor-held",
                "clock-stepped",
                "time-service-ended",
            ],
        ),
    ] {
        let (answers, journal) = steered_with(&context, record, &[Request::Floor, back]);
        assert_eq!(
            answers[0],
            Some(Reply::Applied(Moment::whole(floor))),
            "{journal:?}"
        );
        assert_eq!(
            answers[1] == Some(Reply::Refused(Refusal::BeforeTheFloor)),
            refused,
            "{journal:?}"
        );
        assert_eq!(journal.said(), said, "{journal:?}");
        let held = &journal.of(&atomos_journal::message::time::CLOCK_FLOOR_HELD)[0];
        assert_eq!(held.priority, Priority::Info);
        assert!(
            held.text.contains(&Moment::whole(floor).to_string()),
            "{held:?}"
        );
    }
}
