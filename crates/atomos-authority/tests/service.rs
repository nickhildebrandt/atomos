// SPDX-License-Identifier: Apache-2.0

//! The authority on a system bus of the test's own
//! (`atomos_authority::service`): polkit's interface answered, each check
//! decided for processes that truly run -- this test process as the
//! caller, `cat` processes as the subjects -- whose users, groups and
//! sessions the test writes in the files the authority reads, and every
//! check recorded.

mod common;

use std::time::{Duration, Instant};

use atomos_authority::interface::{INTERFACE, PATH, REASON, error};
use atomos_authority::resolve::Process;
use atomos_authority::service::{self, BACKEND};
use atomos_authority_model::action::Standing;
use atomos_authority_model::bus::NAME;
use atomos_authority_model::decide::{Caller, Checker, Subject, checker};
use atomos_authority_model::subject::Details;
use atomos_authority_model::temporary::Temporary;
use atomos_dbus::message::Flags;
use atomos_dbus::specified::{self, PROPERTIES};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;
use atomos_testkit::peers::own_uid;
use atomos_testkit::timeout::Timeout;

use common::{
    ADMINISTRATOR, CHVT, PATIENCE, PERSON, Running, Seat, Stage, UNITS, answered, asked, call_on,
    check, details, own, process, result, served, settings, subject, table,
};

/// logind's power-off, which the tests' mechanism does not own.
const POWER_OFF: &str = "org.freedesktop.login1.power-off";

/// When this test process started, as the files the authority reads say.
const OWN_START: u64 = 5;

/// When a subject process started, as the files say.
const START: u64 = 77;

/// The reason a check that would ask a person is refused with, while no
/// protected dialog exists.
const NO_DIALOG: &str = "nobody is present to authenticate: the protected dialog is not there";

/// run0's details, as systemd passes them for a transient unit.
fn run0() -> Value {
    details(&[
        ("unit", "run-p4711-i4712.service"),
        ("verb", "start"),
        (
            "polkit.message",
            "Authentication is required to manage units.",
        ),
    ])
}

/// Verifies: REQ-SEC-241, REQ-PERM-246. run0's check -- systemd, root,
/// asks for the process that runs run0, at no seat as over SSH -- is
/// refused at once, saying what to do instead, for the account a project
/// would list as its administrator and for a person, both in the group
/// `sudo` (breaker: neither a list nor a group elevates): no prompt is
/// asked, and none is skipped. Each check is one access record.
/// Technique: decision table of the subject. Oracle: D-20261231-0133 (the
/// administrator's one way to root is the certificate check at the
/// screen, refused until it stands).
#[test]
fn run0_s_check_is_refused_at_once_to_the_would_be_administrator_as_to_a_person() {
    let administrator = Running::start();
    let person = Running::start();
    let refused = "the action grants root, which nobody is given here until the certificate \
                   check at the screen stands: do it as root";
    for (subject, uid) in [(&administrator, ADMINISTRATOR), (&person, PERSON)] {
        let mut stage = Stage::new();
        stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::None);
        stage.stand(subject.pid(), START, uid, &[uid, 27], Seat::Remote);
        let config = settings(table(), &stage);
        let (ended, said, _) = served(&config, Temporary::default(), |client| {
            let began = Instant::now();
            let answer = asked(
                client,
                "CheckAuthorization",
                check(process(subject.pid(), START), UNITS, run0()),
            )
            .expect("answered");
            // At once: never a wait for a person nobody will ask.
            assert!(began.elapsed() < Timeout::Answer.duration());
            let (authorised, challenge, details) = result(&answer);
            assert!(!authorised, "{uid}");
            assert!(!challenge);
            assert_eq!(details, [(REASON.to_owned(), refused.to_owned())]);
        });
        ended.expect("served until the bus ended");
        let account = if uid == ADMINISTRATOR { "ada" } else { "bob" };
        let record = format!(
            "access: {account} (uid {uid}), process {} authorise {UNITS}: refuse (project)",
            subject.pid()
        );
        assert_eq!(said.matches("access: ").count(), 1, "{said}");
        assert!(said.contains(&record), "{said}");
    }
}

/// Verifies: REQ-SEC-240. A subject named by its number is the process
/// that number names only where it started when the caller says: a
/// recycled number, one no process has, and a subject of no kind the
/// authority resolves are refused as failures, each saying why; a subject
/// named by a pidfd the call carries, or by its connection's unique name,
/// is the process the descriptor names; and a refusal is said in the
/// journal by its reason. Technique: partition of the subject's forms,
/// with breakers. Oracle: the CVE-2013-4288 and
/// CVE-2019-6133 classes -- a number alone names whichever process holds
/// it by the time it is read.
#[test]
fn a_subject_is_the_process_the_kernel_names_and_a_recycled_number_is_refused() {
    let subject_process = Running::start();
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::None);
    stage.stand(
        subject_process.pid(),
        START,
        PERSON,
        &[PERSON],
        Seat::Active,
    );
    let config = settings(table(), &stage);
    let pid = subject_process.pid();
    let (ended, said, _) = served(&config, Temporary::default(), |client| {
        assert_eq!(
            refused(client, process(pid, START + 1)),
            format!(
                "the subject did not resolve: process {pid} did not start at {}: its number \
                 names another process",
                START + 1
            )
        );
        // The number and its start time, but another user than the one the
        // process runs as: refused, whom it runs as unsaid.
        assert_eq!(
            refused(
                client,
                subject(
                    "unix-process",
                    vec![
                        ("pid", Value::Uint32(pid)),
                        ("start-time", Value::Uint64(START)),
                        ("uid", Value::Int32(0)),
                    ]
                )
            ),
            format!("the subject did not resolve: process {pid} does not run as user 0")
        );
        // The highest number Linux gives is 4194304: no process has more.
        let absent = refused(client, process(4_194_305, START));
        assert!(
            absent
                .starts_with("the subject did not resolve: process 4194305 could not be opened: "),
            "{absent}"
        );
        assert_eq!(
            refused(
                client,
                subject("unix-session", vec![("session-id", Value::from("1"))])
            ),
            "the subject did not resolve: the subject does not read: the subject's kind \
             \"unix-session\" is none the authority resolves: unix-process and system-bus-name are"
        );
        // By a pidfd: the person's process in the active session, which
        // the decided rule lets switch the console.
        let pidfd = Pid::from_raw(pid.cast_signed())
            .and_then(|pid| atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).ok())
            .expect("a pidfd");
        let carried = call_on(
            PATH,
            INTERFACE,
            "CheckAuthorization",
            check(
                subject("unix-process", vec![("pidfd", Value::UnixFd(0))]),
                CHVT,
                details(&[]),
            ),
        )
        .with_fds(vec![pidfd]);
        let (authorised, _, _) = result(&answered(client, &carried).expect("answered"));
        assert!(authorised);
    });
    ended.expect("served");
    assert!(
        said.contains(&format!(
            "access: bob (uid {PERSON}), process {pid} authorise {CHVT}: allow (project)"
        )),
        "{said}"
    );
    assert!(said.contains(&format!(
        "access: an unresolved subject authorise {CHVT}: refuse (failure)"
    )));
    // A subject refused is said by its reason, and by nothing of the
    // process's own.
    assert!(
        said.contains(&format!(
            "a check's subject refused: process {pid} did not start at {}: its number names \
             another process",
            START + 1
        )),
        "{said}"
    );
}

/// Verifies: REQ-SEC-240. A process named by its number alone, or with a
/// start time of 0 -- polkit's "look it up" --, is refused before the
/// kernel is asked, as whichever process holds the number by then could be
/// read; and the refusal is said in the journal by its reason, never by
/// anything of the process's. Technique: partition of the fields given
/// beside the number. Oracle: the coordinator's ruling of 2026-12-31; the
/// CVE-2013-4288 class.
#[test]
fn a_process_named_by_its_number_alone_is_refused_and_said() {
    let subject_process = Running::start();
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::None);
    stage.stand(
        subject_process.pid(),
        START,
        PERSON,
        &[PERSON],
        Seat::Active,
    );
    let config = settings(table(), &stage);
    let pid = subject_process.pid();
    let (ended, said, _) = served(&config, Temporary::default(), |client| {
        for fields in [
            vec![("pid", Value::Uint32(pid))],
            vec![
                ("pid", Value::Uint32(pid)),
                ("start-time", Value::Uint64(0)),
            ],
            vec![("pid", Value::Uint32(pid)), ("uid", Value::Int32(0))],
        ] {
            assert_eq!(
                refused(client, subject("unix-process", fields)),
                "the subject did not resolve: the subject does not read: the subject names its \
                 process neither by a pidfd nor by its pid and start time"
            );
        }
    });
    ended.expect("served");
    assert!(
        said.contains(
            "a check's subject refused: the subject does not read: the subject names its \
             process neither by a pidfd nor by its pid and start time"
        ),
        "{said}"
    );
}

/// Verifies: REQ-SEC-240. An action named by a text that is no action's
/// identifier -- a line feed and a record of its own among it -- is
/// refused, and its one access record names it by [`service::UNNAMED`],
/// never by the caller's text (breaker: the text repeated writes a second
/// record into the journal's line). Technique: example of an injection.
/// Oracle: finding foldtrainx2-auth-1; polkit(8)'s action identifiers.
#[test]
fn an_action_no_identifier_names_is_recorded_without_the_caller_s_text() {
    let subject_process = Running::start();
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::None);
    stage.stand(
        subject_process.pid(),
        START,
        PERSON,
        &[PERSON],
        Seat::Active,
    );
    let config = settings(table(), &stage);
    let pid = subject_process.pid();
    let forged =
        format!("{CHVT}\naccess: root (uid 0), process 1 authorise {CHVT}: allow (project)");
    let (ended, said, _) = served(&config, Temporary::default(), |client| {
        let answer = asked(
            client,
            "CheckAuthorization",
            check(process(pid, START), &forged, details(&[])),
        )
        .expect("answered");
        let (authorised, _, _) = result(&answer);
        assert!(!authorised);
    });
    ended.expect("served");
    assert_eq!(said.matches("access: ").count(), 1, "{said}");
    assert!(
        said.contains(&format!(
            "access: bob (uid {PERSON}), process {pid} authorise {}: refuse",
            service::UNNAMED
        )),
        "{said}"
    );
    assert!(!said.contains("access: root"), "{said}");
}

/// The reason the authority gives for refusing `named` the console switch.
fn refused(client: &mut atomos_dbus::connection::Connection, named: Value) -> String {
    let answer = asked(
        client,
        "CheckAuthorization",
        check(named, CHVT, details(&[])),
    )
    .expect("answered");
    let (authorised, _, details) = result(&answer);
    assert!(!authorised);
    details
        .into_iter()
        .find(|(key, _)| key == REASON)
        .map(|(_, reason)| reason)
        .expect("a reason")
}

/// Verifies: REQ-SEC-240. A process that runs as more than one user -- a
/// set-user-ID program's between its exec and its own `setuid(2)` -- is
/// nobody, and a connection whose process runs as another user than it
/// connected as is refused. Technique: fault injection, with breakers.
/// Oracle: the CVE-2019-6133 class -- a request sent before the exec of a
/// set-user-ID program must not be decided for as its new user.
#[test]
fn a_process_that_runs_as_more_than_one_user_is_nobody() {
    let mixed = Running::start();
    let mixed_pid = mixed.pid();
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::None);
    stage.stand(mixed_pid, START, PERSON, &[PERSON], Seat::Active);
    std::fs::write(
        stage.proc.join(mixed_pid.to_string()).join("status"),
        format!(
            "Uid:\t{PERSON}\t0\t0\t0\nGid:\t{PERSON}\t{PERSON}\t{PERSON}\t{PERSON}\nGroups:\t \n"
        ),
    )
    .expect("its status");
    let config = settings(table(), &stage);
    let (ended, _, _) = served(&config, Temporary::default(), |client| {
        assert_eq!(
            refused(client, process(mixed_pid, START)),
            "the subject did not resolve: the process's real, effective, saved and file system \
             users or groups differ: it is decided for as none of them"
        );
    });
    ended.expect("served");
    // This process, which the files say is root now, connected as its own
    // user: as the caller it is nobody, and its check is refused before it
    // is decided (breaker: a caller judged by its files alone would be
    // root, and check for anyone).
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, 0, &[0], Seat::None);
    let config = settings(table(), &stage);
    let (ended, said, _) = served(&config, Temporary::default(), |client| {
        let unique = client.unique_name().to_string();
        assert_eq!(
            refused(
                client,
                subject(
                    "system-bus-name",
                    vec![("name", Value::from(unique.as_str()))]
                )
            ),
            format!(
                "who asks could not be told: the connection's process runs as user 0, and \
                 connected as {}",
                own_uid()
            )
        );
    });
    ended.expect("served");
    assert!(
        said.contains(&format!(
            "access: an unresolved subject authorise {CHVT}: refuse (failure)"
        )),
        "{said}"
    );
}

/// Verifies: REQ-SEC-9. A caller who is neither root nor the action's
/// owner -- the tests' mechanism, for logind's power-off, which it does not
/// own -- checks for its own process alone: for another process, PID 1
/// among them, or with details, it is refused (breakers); for itself,
/// named by its connection's unique name as systemd's clients name it, it
/// is answered. Technique: partition of callers and subjects. Oracle:
/// polkit's rule as decision 0297 narrows it.
#[test]
fn a_caller_that_is_no_mechanism_checks_for_its_own_process_alone() {
    let another = Running::start();
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    stage.stand(another.pid(), START, PERSON, &[PERSON], Seat::Active);
    stage.stand(1, 1, 0, &[0], Seat::None);
    let config = settings(table(), &stage);
    let (ended, _, _) = served(&config, Temporary::default(), |client| {
        let unique = client.unique_name().to_string();
        let reason = |client: &mut atomos_dbus::connection::Connection, named, shown| {
            let answer = asked(client, "CheckAuthorization", check(named, POWER_OFF, shown))
                .expect("answered");
            let (authorised, _, details) = result(&answer);
            (authorised, details)
        };
        let another_s = "the caller may not ask this check: only root and the action's owners \
                         check for another process";
        for named in [process(another.pid(), START), process(1, 1)] {
            assert_eq!(
                reason(client, named, details(&[])),
                (false, vec![(REASON.to_owned(), another_s.to_owned())])
            );
        }
        let itself = subject(
            "system-bus-name",
            vec![("name", Value::from(unique.as_str()))],
        );
        assert_eq!(
            reason(client, itself.clone(), details(&[("unit", "a.service")])),
            (
                false,
                vec![(
                    REASON.to_owned(),
                    "the caller may not ask this check: only root and the action's owners pass \
                     details"
                        .to_owned()
                )]
            )
        );
        assert_eq!(reason(client, itself, details(&[])), (true, Vec::new()));
    });
    ended.expect("served");
}

/// Verifies: REQ-SEC-242. logind's console switch, asked by logind (the
/// tests' mechanism stands for it) for the person at the active session,
/// is the decided rule's yes; for everyone else -- a session behind
/// another at the seat, where logind's own default would say yes, a login
/// at no seat and a process of no session, an app's, where it would ask an
/// administrator -- the decided rule's no, also for the account a project
/// would list as its administrator (breaker: no list comes before a rule's
/// refusal). And a caller's check of
/// its own process for an action the image lacks is a presence check,
/// which no dialog answers yet, while another process's is refused, as the
/// action has no owner. Technique: decision table of the subject's
/// standing. Oracle: decision 0293's rule 2 ("refused to everyone else"),
/// logind's shipped defaults for `org.freedesktop.login1.chvt` (`allow_any`
/// `auth_admin_keep`, `allow_inactive` and `allow_active` `yes`, as systemd
/// v263 ships them: src/login/org.freedesktop.login1.policy:405-413), and
/// decision 0297 point 4.
#[test]
fn the_console_switch_follows_the_session_and_an_unknown_action_is_a_presence_check() {
    let active = Running::start();
    let behind = Running::start();
    let remote = Running::start();
    let app = Running::start();
    let administrator = Running::start();
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::None);
    stage.stand(active.pid(), START, PERSON, &[PERSON], Seat::Active);
    stage.stand(behind.pid(), START, PERSON, &[PERSON], Seat::Behind);
    stage.stand(remote.pid(), START, PERSON, &[PERSON], Seat::Remote);
    stage.stand(app.pid(), START, PERSON, &[PERSON], Seat::None);
    stage.stand(
        administrator.pid(),
        START,
        ADMINISTRATOR,
        &[ADMINISTRATOR],
        Seat::None,
    );
    let config = settings(table(), &stage);
    let (ended, said, _) = served(&config, Temporary::default(), |client| {
        let answered_for = |client: &mut atomos_dbus::connection::Connection, pid, action| {
            let answer = asked(
                client,
                "CheckAuthorization",
                check(process(pid, START), action, details(&[])),
            )
            .expect("answered");
            result(&answer)
        };
        assert_eq!(
            answered_for(client, active.pid(), CHVT),
            (true, false, Vec::new())
        );
        for (whom, pid) in [
            ("behind", behind.pid()),
            ("remote", remote.pid()),
            ("app", app.pid()),
            ("administrator", administrator.pid()),
        ] {
            assert_eq!(
                answered_for(client, pid, CHVT),
                (
                    false,
                    false,
                    vec![(
                        REASON.to_owned(),
                        "the action is not authorised for a subject standing so".to_owned()
                    )]
                ),
                "{whom}"
            );
        }
        assert_eq!(
            answered_for(client, active.pid(), "org.example.Absent.do").2,
            vec![(
                REASON.to_owned(),
                "the caller may not ask this check: only root and the action's owners check for \
                 another process"
                    .to_owned()
            )]
        );
    });
    ended.expect("served");
    assert!(said.contains(&format!(
        "process {} authorise {CHVT}: allow (project)",
        active.pid()
    )));
    for pid in [behind.pid(), remote.pid(), app.pid(), administrator.pid()] {
        assert!(
            said.contains(&format!("process {pid} authorise {CHVT}: refuse (project)")),
            "{said}"
        );
    }
    // The caller's own process, for an action the image lacks.
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    let config = settings(table(), &stage);
    let (ended, _, _) = served(&config, Temporary::default(), |client| {
        let answer = asked(
            client,
            "CheckAuthorization",
            check(
                process(own(), OWN_START),
                "org.example.Absent.do",
                details(&[]),
            ),
        )
        .expect("answered");
        assert_eq!(
            result(&answer),
            (
                false,
                false,
                vec![(REASON.to_owned(), NO_DIALOG.to_owned())]
            )
        );
    });
    ended.expect("served");
}

/// Verifies: REQ-SEC-242. No check waits, so a cancellation finds none,
/// whichever sender names whichever identifier; the agents' methods are
/// not supported, as there are no agents. Technique: each method once.
/// Oracle: polkit's interface description, and decision 0297 point 4.
#[test]
fn nothing_waits_to_be_cancelled_and_no_agent_is_registered() {
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    let config = settings(table(), &stage);
    let (ended, _, _) = served(&config, Temporary::default(), |client| {
        assert_eq!(
            asked(
                client,
                "CancelCheckAuthorization",
                vec![Value::from("cancel-1")]
            ),
            Err((
                error::FAILED.word().to_owned(),
                "no check of the caller's is pending as \"cancel-1\": every check is answered \
                 at once"
                    .to_owned()
            ))
        );
        let own_process = process(own(), OWN_START);
        for (member, body) in [
            (
                "RegisterAuthenticationAgent",
                vec![own_process.clone(), Value::from("C"), Value::from("/agent")],
            ),
            (
                "UnregisterAuthenticationAgent",
                vec![own_process.clone(), Value::from("/agent")],
            ),
            (
                "RegisterAuthenticationAgentWithOptions",
                vec![
                    own_process.clone(),
                    Value::from("C"),
                    Value::from("/agent"),
                    details(&[]),
                ],
            ),
            (
                "AuthenticationAgentResponse",
                vec![Value::from("cookie"), own_process.clone()],
            ),
            (
                "AuthenticationAgentResponse2",
                vec![
                    Value::from(PERSON),
                    Value::from("cookie"),
                    own_process.clone(),
                ],
            ),
        ] {
            let (name, _) = asked(client, member, body).expect_err("refused");
            assert_eq!(name, error::NOT_SUPPORTED.word(), "{member}");
        }
    });
    ended.expect("served");
}

/// Verifies: REQ-SEC-242. The interface as its description gives it: the
/// introspection, and the three properties, each read alone and all of
/// them together, and none of another interface. Technique: each member.
/// Oracle: polkit's `org.freedesktop.PolicyKit1.Authority.xml`.
#[test]
fn the_interface_and_its_properties_are_polkit_s() {
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    let config = settings(table(), &stage);
    let (ended, _, _) = served(&config, Temporary::default(), |client| {
        let introspected = answered(
            client,
            &call_on(PATH, specified::INTROSPECTABLE, "Introspect", vec![]),
        )
        .expect("introspected");
        assert_eq!(
            introspected,
            vec![Value::from(atomos_authority::interface::DESCRIBED)]
        );
        let get = |client: &mut atomos_dbus::connection::Connection, name: &str| {
            answered(
                client,
                &call_on(
                    PATH,
                    PROPERTIES,
                    "Get",
                    vec![Value::from(INTERFACE.word()), Value::from(name)],
                ),
            )
        };
        assert_eq!(
            get(client, "BackendName"),
            Ok(vec![Value::Variant(Box::new(Value::from(BACKEND)))])
        );
        assert_eq!(
            get(client, "BackendFeatures"),
            Ok(vec![Value::Variant(Box::new(Value::Uint32(1)))])
        );
        assert_eq!(
            get(client, "Version"),
            Err((
                specified::UNKNOWN_PROPERTY.word().to_owned(),
                format!("there is no property \"Version\" of \"{INTERFACE}\" here")
            ))
        );
        let all = answered(
            client,
            &call_on(
                PATH,
                PROPERTIES,
                "GetAll",
                vec![Value::from(INTERFACE.word())],
            ),
        )
        .expect("every property");
        let [Value::Array(all)] = all.as_slice() else {
            panic!("{all:?}");
        };
        assert_eq!(all.items().len(), 3);
        let none = answered(
            client,
            &call_on(PATH, PROPERTIES, "GetAll", vec![Value::from("org.example")]),
        )
        .expect("no property");
        let [Value::Array(none)] = none.as_slice() else {
            panic!("{none:?}");
        };
        assert_eq!(none.items(), []);
    });
    ended.expect("served");
}

/// Verifies: REQ-SEC-242. A `Set`, a method of no such name and arguments
/// of another signature are refused under the errors the bus names them
/// by; `Peer.Ping` is answered, and a call that asks no answer gets none
/// while the next is answered. Technique: each member, with its malformed
/// forms. Oracle: polkit's interface description and the D-Bus
/// specification.
#[test]
fn what_the_interface_does_not_hold_is_refused_and_a_ping_answered() {
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    let config = settings(table(), &stage);
    let (ended, _, _) = served(&config, Temporary::default(), |client| {
        let (name, _) = answered(
            client,
            &call_on(
                PATH,
                PROPERTIES,
                "Set",
                vec![
                    Value::from(INTERFACE.word()),
                    Value::from("BackendName"),
                    Value::Variant(Box::new(Value::from("x"))),
                ],
            ),
        )
        .expect_err("refused");
        assert_eq!(name, specified::PROPERTY_READ_ONLY.word());
        let (name, text) = asked(client, "Grant", vec![]).expect_err("refused");
        assert_eq!(
            (name.as_str(), text.as_str()),
            (
                specified::UNKNOWN_METHOD.word(),
                "there is no method \"Grant\" here"
            )
        );
        for (member, body, expected) in [
            (
                "CheckAuthorization",
                vec![Value::from("x")],
                "(sa{sv})sa{ss}us",
            ),
            ("CancelCheckAuthorization", vec![Value::Uint32(1)], "s"),
            ("EnumerateActions", vec![], "s"),
            (
                "EnumerateTemporaryAuthorizations",
                vec![Value::from("x")],
                "(sa{sv})",
            ),
            (
                "RevokeTemporaryAuthorizationById",
                vec![Value::Uint32(1)],
                "s",
            ),
        ] {
            let (name, text) = asked(client, member, body).expect_err("refused");
            assert_eq!(name, specified::INVALID_ARGS.word(), "{member}");
            assert!(
                text.ends_with(&format!("not ({expected})")),
                "{member}: {text}"
            );
        }
        assert_eq!(
            answered(client, &call_on(PATH, specified::PEER, "Ping", vec![])),
            Ok(Vec::new())
        );
        // A call that asks no answer is answered with none, and the next
        // is answered all the same.
        let quiet =
            call_on(PATH, specified::PEER, "Ping", vec![]).with_flags(Flags::NO_REPLY_EXPECTED);
        client.send(&quiet, PATIENCE).expect("sent");
        assert_eq!(
            answered(client, &call_on(PATH, specified::PEER, "Ping", vec![])),
            Ok(Vec::new())
        );
    });
    ended.expect("served");
}

/// Verifies: REQ-SEC-242. Every action of the table, described in the
/// locale asked where its file translated it, its implicit authorisations
/// in polkit's numbers. Technique: a locale, its language, and one of
/// neither. Oracle: the tests' actions' files and polkit's
/// `PolkitImplicitAuthorization`.
#[test]
fn every_action_is_described_in_the_locale_asked() {
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    let config = settings(table(), &stage);
    let (ended, _, _) = served(&config, Temporary::default(), |client| {
        for (locale, text) in [
            ("de_DE.UTF-8", "Sitzung wechseln"),
            ("de", "Sitzung wechseln"),
            ("fr_FR", "Change Session"),
        ] {
            let actions =
                asked(client, "EnumerateActions", vec![Value::from(locale)]).expect("answered");
            let [Value::Array(actions)] = actions.as_slice() else {
                panic!("{actions:?}");
            };
            assert_eq!(actions.items().len(), 7);
            let chvt = actions
                .items()
                .iter()
                .find_map(|action| match action {
                    Value::Struct(fields) if fields.first() == Some(&Value::from(CHVT)) => {
                        Some(fields.clone())
                    }
                    _ => None,
                })
                .expect("logind's console switch");
            assert_eq!(chvt[1], Value::from(text), "{locale}");
            // auth_admin_keep, yes, yes.
            assert_eq!(
                chvt[6..9],
                [Value::Uint32(4), Value::Uint32(5), Value::Uint32(5)]
            );
        }
    });
    ended.expect("served");
}

/// A temporary authorisation kept for `subject`'s process and user, of
/// run0's action and details, from 900.
fn kept(subject: Process, uid: u32) -> Temporary<Process> {
    let table = table();
    let shown = Details::from([("unit".to_owned(), "run-p1.service".to_owned())]);
    let named = Subject {
        process: subject,
        uid,
        groups: std::collections::BTreeSet::new(),
        standing: Standing::Active,
    };
    let root = Caller {
        process: Process { pid: 1, start: 1 },
        uid: 0,
    };
    let Ok(Checker::Mechanism(proof)) = checker(&table, &root, &named, UNITS, &shown) else {
        panic!("root is a mechanism");
    };
    let mut temporary = Temporary::default();
    temporary.keep(proof, 900);
    temporary
}

/// Verifies: REQ-SEC-6. The authorisations kept are their own person's to
/// list and end: another user lists and ends none of them, and an
/// identifier that is not the caller's is refused (breakers). Technique:
/// each method by another than the owner. Oracle: polkit's interface
/// description, and decision 0297 point 4.
#[test]
fn kept_authorisations_are_refused_to_another_user() {
    let administrator = Running::start();
    let subject_process = Process {
        pid: administrator.pid(),
        start: START,
    };
    let named = process(administrator.pid(), START);
    // Another user lists nothing of hers.
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    stage.stand(
        administrator.pid(),
        START,
        ADMINISTRATOR,
        &[ADMINISTRATOR],
        Seat::Active,
    );
    let config = settings(table(), &stage);
    let (ended, _, kept_still) = served(&config, kept(subject_process, ADMINISTRATOR), |client| {
        for member in [
            "EnumerateTemporaryAuthorizations",
            "RevokeTemporaryAuthorizations",
        ] {
            let (name, _) = asked(client, member, vec![named.clone()]).expect_err("refused");
            assert_eq!(name, error::NOT_AUTHORISED.word(), "{member}");
        }
        assert_eq!(
            asked(
                client,
                "RevokeTemporaryAuthorizationById",
                vec![Value::from("tmpauthz1")]
            ),
            Err((
                error::FAILED.word().to_owned(),
                "no temporary authorisation \"tmpauthz1\" is the caller's".to_owned()
            ))
        );
    });
    ended.expect("served");
    assert_eq!(kept_still.of_user(ADMINISTRATOR, 901).count(), 1);
}

/// Verifies: REQ-SEC-6. Her own authorisations are listed with their
/// subject and times, and ended by their identifier or all at once, each
/// end told by `Changed`. Technique: each method by the owner. Oracle:
/// polkit's interface description.
#[test]
fn kept_authorisations_are_listed_and_ended_by_their_own_person() {
    let administrator = Running::start();
    let subject_process = Process {
        pid: administrator.pid(),
        start: START,
    };
    let named = process(administrator.pid(), START);
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    stage.stand(
        administrator.pid(),
        START,
        own_uid(),
        &[own_uid()],
        Seat::Active,
    );
    let config = settings(table(), &stage);
    let (ended, _, left) = served(&config, kept(subject_process, own_uid()), |client| {
        let changed = atomos_dbus::matching::MatchRule::new()
            .kind(atomos_dbus::message::Kind::Signal)
            .path(PATH)
            .and_then(|rule| rule.interface(INTERFACE.word()))
            .and_then(|rule| rule.member("Changed"))
            .expect("a rule");
        client.add_match(&changed, PATIENCE).expect("matched");
        let listed = asked(
            client,
            "EnumerateTemporaryAuthorizations",
            vec![named.clone()],
        )
        .expect("listed");
        let [Value::Array(listed)] = listed.as_slice() else {
            panic!("{listed:?}");
        };
        let [Value::Struct(first)] = listed.items() else {
            panic!("{listed:?}");
        };
        assert_eq!(first[0], Value::from("tmpauthz1"));
        assert_eq!(first[1], Value::from(UNITS));
        assert_eq!(first[3..5], [Value::Uint64(900), Value::Uint64(1_200)]);
        assert_eq!(
            asked(
                client,
                "RevokeTemporaryAuthorizationById",
                vec![Value::from("tmpauthz1")]
            ),
            Ok(Vec::new())
        );
        // The bus's own signals come first: its `NameAcquired`.
        let told = std::iter::from_fn(|| client.receive(PATIENCE).expect("received"))
            .find(|message| {
                message
                    .interface()
                    .is_some_and(|interface| *interface == INTERFACE)
            })
            .expect("a signal");
        assert_eq!(
            told.member().map(ToString::to_string),
            Some("Changed".to_owned())
        );
        assert_eq!(
            asked(client, "RevokeTemporaryAuthorizations", vec![named.clone()]),
            Ok(Vec::new())
        );
    });
    ended.expect("served");
    assert_eq!(left.of_user(own_uid(), 901).count(), 0);
}

/// Verifies: REQ-SEC-6. Every authorisation of her own ends at once, when
/// she asks. Technique: one method by the owner. Oracle: polkit's
/// interface description.
#[test]
fn kept_authorisations_end_all_at_once_on_their_person_s_word() {
    let administrator = Running::start();
    let subject_process = Process {
        pid: administrator.pid(),
        start: START,
    };
    let named = process(administrator.pid(), START);
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    stage.stand(
        administrator.pid(),
        START,
        own_uid(),
        &[own_uid()],
        Seat::Active,
    );
    let config = settings(table(), &stage);
    let (ended, _, left) = served(&config, kept(subject_process, own_uid()), |client| {
        assert_eq!(
            asked(client, "RevokeTemporaryAuthorizations", vec![named.clone()]),
            Ok(Vec::new())
        );
    });
    ended.expect("served");
    assert_eq!(left.of_user(own_uid(), 901).count(), 0);
}

/// Verifies: REQ-SEC-242. The service waits on the bus's word of who calls
/// within its bounds, and is held by no caller: a call past the number of
/// calls one connection may have waiting, or whose body is larger than the
/// bytes one call may be (finding foldtrainx2-auth-2; one of exactly that
/// many waits), is refused at once, the bus unasked, and a call whose
/// caller the bus has not told within the bound
/// is refused as one whose caller is untold -- while a call that needs
/// nothing of the bus is answered all the same (breaker: one loop held by
/// its own question to the bus answers nobody else). Technique: each bound
/// at zero. Oracle: polkit's `NotAuthorized` for a caller it cannot tell,
/// and the bus's `LimitsExceeded`.
#[test]
fn the_calls_waiting_on_the_bus_are_held_to_their_bounds() {
    let mut stage = Stage::new();
    stage.stand(own(), OWN_START, own_uid(), &[own_uid()], Seat::Active);
    let mut config = settings(table(), &stage);
    config.bounds.of_one = 0;
    let (ended, said, _) = served(&config, Temporary::default(), |client| {
        let (name, text) = asked(
            client,
            "CheckAuthorization",
            check(process(own(), OWN_START), CHVT, details(&[])),
        )
        .expect_err("refused");
        assert_eq!(
            (name.as_str(), text.as_str()),
            (
                specified::LIMITS_EXCEEDED.word(),
                "0 calls of the connection's, or 256 in all, wait on the bus already"
            )
        );
        assert_eq!(
            answered(client, &call_on(PATH, specified::PEER, "Ping", vec![])),
            Ok(Vec::new())
        );
    });
    ended.expect("served");
    assert_eq!(said, "");
    let small = check(process(own(), OWN_START), CHVT, details(&[]));
    let length = atomos_dbus::message::Message::method_call(PATH, "CheckAuthorization")
        .and_then(|call| call.with_body(small.clone()))
        .expect("a call")
        .body_length()
        .expect("measured");
    let mut config = settings(table(), &stage);
    config.bounds.bytes = length;
    let (ended, _, _) = served(&config, Temporary::default(), |client| {
        assert!(asked(client, "CheckAuthorization", small.clone()).is_ok());
        let (name, text) = asked(
            client,
            "CheckAuthorization",
            check(process(own(), OWN_START), CHVT, details(&[("unit", "a")])),
        )
        .expect_err("refused");
        assert_eq!(name, specified::LIMITS_EXCEEDED.word(), "{text}");
        assert_eq!(
            text,
            format!("the call's body is larger than the {length} bytes a call that waits may be")
        );
    });
    ended.expect("served");
    let mut config = settings(table(), &stage);
    config.bounds.within = Duration::ZERO;
    let (ended, said, _) = served(&config, Temporary::default(), |client| {
        let reason = refused(client, process(own(), OWN_START));
        assert!(
            reason.starts_with(
                "who asks could not be told: the bus could not be asked who it is: the bus did \
                 not answer within "
            ),
            "{reason}"
        );
        let (name, text) = asked(
            client,
            "EnumerateTemporaryAuthorizations",
            vec![subject(
                "system-bus-name",
                vec![("name", Value::from(client.unique_name().to_string()))],
            )],
        )
        .expect_err("refused");
        assert_eq!(name, error::NOT_AUTHORISED.word(), "{text}");
    });
    ended.expect("served");
    assert!(
        said.contains(&format!(
            "access: example-mechanism (uid {}), process {} authorise {CHVT}: refuse (failure)",
            own_uid(),
            own()
        )),
        "{said}"
    );
    // The bus asked of a connection nobody holds refuses to tell, and the
    // refusal is the subject's, said as the bus said it.
    let config = settings(table(), &stage);
    let (ended, _, _) = served(&config, Temporary::default(), |client| {
        let reason = refused(
            client,
            subject("system-bus-name", vec![("name", Value::from(":1.9999"))]),
        );
        assert!(
            reason.contains(
                "the bus could not be asked who it is: the call was refused as \
                 org.freedesktop.DBus.Error."
            ),
            "{reason}"
        );
    });
    ended.expect("served");
}

/// Verifies: REQ-SEC-4. A caller the bus cannot tell, whose process's
/// files do not read, is refused as a failure and recorded so; the service
/// whose name another owns does not serve. Technique: fault injection.
/// Oracle: the CVE-2021-3560 class -- an error on the way never grants.
#[test]
fn a_caller_that_cannot_be_told_is_refused_and_a_taken_name_serves_nothing() {
    // No file of this process written: the caller does not resolve. A
    // subject that does, to ask for its kept authorisations.
    let subject_process = Running::start();
    let subject_pid = subject_process.pid();
    let mut stage = Stage::new();
    stage.stand(subject_pid, START, PERSON, &[PERSON], Seat::Active);
    let config = settings(table(), &stage);
    let (ended, said, _) = served(&config, Temporary::default(), |client| {
        let answer = asked(
            client,
            "CheckAuthorization",
            check(process(1, 1), CHVT, details(&[])),
        )
        .expect("answered");
        let (authorised, _, details) = result(&answer);
        assert!(!authorised);
        assert!(
            details[0].1.starts_with("who asks could not be told: "),
            "{details:?}"
        );
        let (name, _) = asked(
            client,
            "RevokeTemporaryAuthorizationById",
            vec![Value::from("tmpauthz1")],
        )
        .expect_err("refused");
        assert_eq!(name, error::NOT_AUTHORISED.word());
        // Kept authorisations: neither a subject that does not resolve nor
        // a caller that cannot be told is answered.
        // The first fails at the subject's files, the second at the caller's.
        for (subject, unread) in [(process(1, 1), 1), (process(subject_pid, START), own())] {
            let (name, why) = asked(client, "EnumerateTemporaryAuthorizations", vec![subject])
                .expect_err("refused");
            assert_eq!(name, error::NOT_AUTHORISED.word(), "{why}");
            assert!(why.contains(&format!("/{unread}/")), "{why}");
        }
    });
    ended.expect("served");
    assert!(
        said.contains(&format!("authorise {CHVT}: refuse (failure)")),
        "{said}"
    );
    // The name another's.
    let mut bus = atomos_testkit::bus::Bus::configured(
        "authority",
        atomos_testkit::bus::Configuration::system().owning(NAME),
    );
    let mut first =
        atomos_dbus::connection::Connection::open(bus.address(), PATIENCE).expect("a connection");
    first
        .request_name(
            const { ReverseDomainName::standard(Standard::FreeDesktop, NAME) },
            4,
            PATIENCE,
        )
        .expect("owned");
    let mut second =
        atomos_dbus::connection::Connection::open(bus.address(), PATIENCE).expect("a connection");
    let taken = service::serve(
        &mut second,
        &config,
        &mut Temporary::default(),
        &mut Vec::new(),
        || panic!("never ready"),
    )
    .expect_err("taken");
    assert_eq!(
        atomos_error::said(&taken),
        "org.freedesktop.PolicyKit1 is owned by another process"
    );
    bus.stop();
}

/// Verifies: REQ-SEC-242. Each implicit authorisation is said by the
/// number polkit's interface gives it. Technique: exhaustive over the six.
/// Oracle: polkit's `PolkitImplicitAuthorization`.
#[test]
fn each_implicit_authorisation_is_said_by_polkit_s_number() {
    use atomos_authority::interface::implicit;
    use atomos_authority_model::action::Implicit;
    let said: Vec<(Implicit, u32)> = Implicit::ALL
        .into_iter()
        .map(|each| (each, implicit(each)))
        .collect();
    let mut expected = vec![
        (Implicit::No, 0),
        (Implicit::AuthSelf, 1),
        (Implicit::AuthAdmin, 2),
        (Implicit::AuthSelfKeep, 3),
        (Implicit::AuthAdminKeep, 4),
        (Implicit::Yes, 5),
    ];
    expected.sort_by_key(|(each, _)| Implicit::ALL.iter().position(|known| known == each));
    assert_eq!(said, expected);
}

/// Verifies: REQ-SEC-242. The system bus's policy of the authority's name:
/// its own account alone owns it, and every account may call it.
/// Technique: the policy read whole. Oracle: dbus-daemon(1)'s `<policy>`
/// elements, as polkit's own `org.freedesktop.PolicyKit1.conf` grants them.
#[test]
fn the_bus_lets_the_authority_s_account_alone_own_its_name() {
    let policy = atomos_authority_model::bus::policy("atomos-authority");
    assert!(policy.starts_with("<!-- Written by atomos: "), "{policy}");
    assert!(
        policy.ends_with(
            "<busconfig>\n  <policy user=\"atomos-authority\">\n    <allow \
             own=\"org.freedesktop.PolicyKit1\"/>\n  </policy>\n  <policy \
             context=\"default\">\n    <allow send_destination=\"org.freedesktop.PolicyKit1\"/>\n  \
             </policy>\n</busconfig>\n"
        ),
        "{policy}"
    );
}
