// SPDX-License-Identifier: Apache-2.0

//! A process resolved through the kernel and logind
//! (`atomos_authority::resolve`): the start time and identity read from
//! its files whatever its command says, its standing from its session's
//! record, and every file that does not read, and a process that ended, a
//! failure that says which.

mod common;

use std::collections::BTreeSet;
use std::process::Stdio;

use atomos_authority::resolve::status::Identity;
use atomos_authority::resolve::{Unresolved, judged, stat, status};
use atomos_authority_model::action::Standing;
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;
use proptest::prelude::*;

use common::{PERSON, Running, Seat, Stage};

/// A pidfd of process `pid`.
fn pidfd(pid: u32) -> std::os::fd::OwnedFd {
    Pid::from_raw(pid.cast_signed())
        .and_then(|pid| atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).ok())
        .expect("a pidfd")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-240. A process's start time is the 22nd field of
    /// its `stat` after the command's last parenthesis, whatever the
    /// command holds -- parentheses and spaces among it, which a program
    /// chooses for itself. Technique: property over commands and times.
    /// Oracle: proc(5)'s `/proc/<pid>/stat`.
    #[test]
    fn the_start_time_is_read_after_the_command_whatever_it_holds(
        command in "[ -~]{0,32}",
        start in any::<u64>(),
    ) {
        let stat = format!(
            "4711 ({command}) S 1 4711 4711 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 {start} \
             9000000 300\n"
        );
        prop_assert_eq!(stat::read(&stat), Some(start));
    }

    /// Verifies: REQ-SEC-240. A process's users, groups and supplementary
    /// groups are what `status` says; it has one identity only where the
    /// four of each agree -- a set-user-ID program's, whose real and
    /// effective users differ, has none (breaker: the CVE-2019-6133 class,
    /// a request made before the exec of a set-user-ID program). Technique:
    /// property over the IDs. Oracle: proc(5)'s `/proc/<pid>/status`.
    #[test]
    fn a_process_has_one_identity_only_where_its_users_and_groups_agree(
        users in any::<[u32; 4]>(),
        groups in any::<[u32; 4]>(),
        supplementary in proptest::collection::btree_set(any::<u32>(), 0..8),
    ) {
        let said = |ids: [u32; 4]| ids.map(|id| id.to_string()).join("\t");
        let listed: Vec<String> = supplementary.iter().map(u32::to_string).collect();
        let text = format!(
            "Name:\tx\nUid:\t{}\nGid:\t{}\nGroups:\t{} \n",
            said(users),
            said(groups),
            listed.join(" ")
        );
        let read = status::read(&text);
        prop_assert_eq!(
            &read,
            &Some(Identity { users, groups, supplementary: supplementary.clone() })
        );
        let agree = users.iter().all(|each| *each == users[0])
            && groups.iter().all(|each| *each == groups[0]);
        let mut every = supplementary;
        every.insert(groups[0]);
        prop_assert_eq!(
            read.and_then(|identity| identity.single()),
            agree.then_some((users[0], every))
        );
    }
}

/// Verifies: REQ-SEC-240. Files that say nothing of what is read --
/// `stat` without a start time, `status` without a line or with what is no
/// ID -- read as nothing. Technique: boundary. Oracle: proc(5).
#[test]
fn files_that_do_not_say_it_read_as_nothing() {
    assert_eq!(stat::read("4711 (x) S 1"), None);
    assert_eq!(stat::read("no parenthesis at all"), None);
    assert_eq!(
        stat::read("1 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 later 0"),
        None
    );
    for text in [
        "Gid:\t1\t1\t1\t1\nGroups:\t \n",
        "Uid:\t1\t1\t1\t1\nGroups:\t \n",
        "Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\n",
        "Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\nGroups:\tten \n",
        "Uid:\t1\nGid:\t1\t1\t1\t1\nGroups:\t \n",
        "Uid:\t1\t1\t1\t1\nGid:\t1\t1\t1\t1\nGroups:\t\n",
    ] {
        assert_eq!(status::read(text), None, "{text:?}");
    }
    // The set-user-ID program between its exec and its own setuid(2).
    let mixed = status::read("Uid:\t1001\t0\t0\t0\nGid:\t1001\t1001\t1001\t1001\nGroups:\t \n")
        .expect("read");
    assert_eq!(mixed.single(), None);
    assert_eq!(
        status::read("Uid:\t2\t2\t2\t2\nGid:\t4\t4\t4\t4\nGroups:\t \n")
            .and_then(|identity| identity.single()),
        Some((2, BTreeSet::from([4])))
    );
}

/// Verifies: REQ-SEC-240. A process stands as its session's record says:
/// the active session of a seat, one behind it, or none of a seat's -- an
/// SSH login, a session whose record is gone, one that is another user's,
/// and a process in no session. Technique: decision table of the session.
/// Oracle: polkit's reading of sd-login (`sd_session_get_seat`,
/// `sd_session_is_active`).
#[test]
fn a_process_stands_where_its_session_s_record_says() {
    let running = Running::start();
    let pid = running.pid();
    let file = pidfd(pid);
    for (seat, standing) in [
        (Seat::Active, Standing::Active),
        (Seat::Behind, Standing::Inactive),
        (Seat::Remote, Standing::Any),
        (Seat::None, Standing::Any),
    ] {
        let mut stage = Stage::new();
        stage.stand(pid, 9, PERSON, &[PERSON, 27], seat);
        let subject = stage.machine().subject(&file).expect("resolved");
        assert_eq!(subject.standing, standing, "{seat:?}");
        assert_eq!(subject.uid, PERSON);
        assert_eq!(subject.groups, BTreeSet::from([PERSON, 27]));
        assert_eq!(subject.process.start, 9);
    }
    // The record gone, and a record that is another user's.
    let mut stage = Stage::new();
    stage.stand(pid, 9, PERSON, &[PERSON], Seat::Active);
    std::fs::remove_file(stage.roots.sessions.join("1")).expect("removed");
    let gone = stage.machine().subject(&file).expect("resolved");
    assert_eq!(gone.standing, Standing::Any);
    let mut stage = Stage::new();
    stage.stand(pid, 9, PERSON, &[PERSON], Seat::Active);
    let record = stage.roots.sessions.join("1");
    let text = std::fs::read_to_string(&record).expect("the record");
    std::fs::write(&record, text.replace(&format!("UID={PERSON}"), "UID=1000")).expect("another's");
    // The control group still names the person's own slice: a record of
    // another user's is no session of theirs.
    let foreign = stage.machine().subject(&file).expect("resolved");
    assert_eq!(foreign.standing, Standing::Any);
}

/// Verifies: REQ-SEC-240. A process named by its pid and start time, or by
/// a pidfd, is resolved only where it runs as the user its mechanism gave:
/// one that
/// runs as another by now -- it executed another user's program since it
/// asked, an exec race -- is refused, and whom it runs as is not said; a
/// user not given holds nothing (breaker: the check left out resolves the
/// process of another user, and this test is red). Technique: equivalence
/// classes of the user given -- the process's, another, none -- by both
/// forms. Oracle:
/// polkit's check of a `unix-process` subject's `uid` since
/// CVE-2018-1116.
#[test]
fn a_process_named_by_the_caller_runs_as_the_user_its_mechanism_gave() {
    let running = Running::start();
    let pid = running.pid();
    let mut stage = Stage::new();
    stage.stand(pid, 9, PERSON, &[PERSON], Seat::Active);
    let same = stage
        .machine()
        .started(pid, 9, Some(PERSON))
        .expect("resolved");
    assert_eq!(same.uid, PERSON);
    let unsaid = stage.machine().started(pid, 9, None).expect("resolved");
    assert_eq!(unsaid.uid, PERSON);
    // Handed as a pidfd: the same hold.
    let file = pidfd(pid);
    let handed = stage
        .machine()
        .handed(&file, Some(PERSON))
        .expect("resolved");
    assert_eq!(handed.uid, PERSON);
    let refused = stage
        .machine()
        .handed(&file, Some(0))
        .expect_err("another user's");
    assert_eq!(
        atomos_error::said(&refused),
        format!("process {pid} does not run as user 0")
    );
    let other = stage
        .machine()
        .started(pid, 9, Some(0))
        .expect_err("another user's");
    assert!(
        matches!(other, Unresolved::OtherUser { pid: found, given: 0 } if found == pid),
        "{other:?}"
    );
    assert_eq!(
        atomos_error::said(&other),
        format!("process {pid} does not run as user 0")
    );
}

/// Verifies: REQ-SEC-240. The login screen's process -- the Greeter, in a
/// session of class `greeter` on the first console under its own account
/// -- stands as the session's record says: in the active session of its
/// seat while the login screen is shown, so that Power Off and Restart,
/// which the authority grants the active local session, reach the login
/// screen; behind the active one once a person's session is in front
/// (clarity round 14, G14-1). Technique: decision table of the class and
/// the state. Oracle: polkit's reading of sd-login, which asks the seat
/// and the state and never the class (`sd_session_get_seat`,
/// `sd_session_is_active`).
#[test]
fn the_login_screen_s_process_stands_in_its_active_session() {
    const GREETER: u32 = 991;
    let running = Running::start();
    let pid = running.pid();
    let file = pidfd(pid);
    for (seat, standing) in [
        (Seat::Active, Standing::Active),
        (Seat::Behind, Standing::Inactive),
    ] {
        let mut stage = Stage::new();
        stage.stand(pid, 9, GREETER, &[GREETER], seat);
        let record = stage.roots.sessions.join("1");
        let text = std::fs::read_to_string(&record).expect("the record");
        assert!(text.contains("CLASS=user\n"), "{text}");
        std::fs::write(&record, text.replace("CLASS=user\n", "CLASS=greeter\n"))
            .expect("the greeter's");
        let subject = stage.machine().subject(&file).expect("resolved");
        assert_eq!(subject.standing, standing, "{seat:?}");
        assert_eq!(subject.uid, GREETER);
    }
}

/// Verifies: REQ-SEC-240. A part of a person's session's programs -- a
/// system unit directly in the person's session slice, as the shell's
/// panel -- stands in the person's display session, as logind's record of
/// the person names it; without a record, a display session or with a name
/// that is no session's, in none; and an app, in the person's apps' slice,
/// in none whatever the record says (decision 0293). Technique: decision
/// table of the placement and the record. Oracle: polkit's fallback from
/// `sd_pid_get_session` to `sd_uid_get_display`.
#[test]
fn a_part_of_a_session_stands_in_its_person_s_display_session() {
    let running = Running::start();
    let pid = running.pid();
    let file = pidfd(pid);
    let part = format!(
        "/user.slice/user-{PERSON}.slice/{}/atomos-shell-panel.service",
        atomos_peer::unit::session_slice(PERSON)
    );
    let app = format!("/user.slice/user-{PERSON}.slice/user-{PERSON}-app.slice/app-a.service");
    // The session manager's place: a unit of the image's in the person's
    // account slice. The person's own manager there is none of the
    // session's, nor is a group below it.
    let account = format!("/user.slice/user-{PERSON}.slice/atomos-session-manager.service");
    let own_manager = format!("/user.slice/user-{PERSON}.slice/user@{PERSON}.service");
    let below = format!("{own_manager}/app.slice/app-a.service");
    let other = "/user.slice/user-1.slice/atomos-session-manager.service".to_owned();
    for (group, user, standing) in [
        (
            &account,
            Some("STATE=active\nDISPLAY=1\n"),
            Standing::Active,
        ),
        (
            &own_manager,
            Some("STATE=active\nDISPLAY=1\n"),
            Standing::Any,
        ),
        (&below, Some("STATE=active\nDISPLAY=1\n"), Standing::Any),
        (&other, Some("STATE=active\nDISPLAY=1\n"), Standing::Any),
        (&part, Some("STATE=active\nDISPLAY=1\n"), Standing::Active),
        (&part, None, Standing::Any),
        (&part, Some("STATE=active\n"), Standing::Any),
        (&part, Some("STATE=active\nDISPLAY=../1\n"), Standing::Any),
        (&part, Some("STATE=active\nDISPLAY=2\n"), Standing::Any),
        (&app, Some("STATE=active\nDISPLAY=1\n"), Standing::Any),
    ] {
        let mut stage = Stage::new();
        stage.stand(pid, 9, PERSON, &[PERSON], Seat::Active);
        atomos_testkit::peers::placed(&stage.proc, pid, group);
        if let Some(user) = user {
            std::fs::write(stage.roots.users.join(PERSON.to_string()), user).expect("the record");
        }
        let subject = stage.machine().subject(&file).expect("resolved");
        assert_eq!(subject.standing, standing, "{group} {user:?}");
    }
}

/// Verifies: REQ-SEC-240. Every file that cannot be read or does not read
/// as the kernel or logind writes it, a descriptor that is no pidfd, and a
/// process that ended while it was read, is a failure that says which --
/// never a subject. Technique: fault injection, each file in turn. Oracle:
/// the CVE-2021-3560 class -- an error on the way never resolves.
#[test]
fn every_file_that_does_not_read_and_a_process_gone_are_failures() {
    let running = Running::start();
    let pid = running.pid();
    let file = pidfd(pid);
    let said = |stage: &Stage| {
        atomos_error::said(&stage.machine().subject(&file).expect_err("unresolved"))
    };
    // Nothing written.
    let stage = Stage::new();
    let process = stage.proc.join(pid.to_string());
    assert!(said(&stage).starts_with(&format!(
        "{} could not be read: ",
        process.join("stat").display()
    )));
    for (name, written) in [
        ("stat", "a stat without its fields"),
        ("status", "Uid:\tnone\n"),
        ("cgroup", "1:name=systemd:/\n"),
    ] {
        let mut stage = Stage::new();
        stage.stand(pid, 9, PERSON, &[PERSON], Seat::Active);
        let path = stage.proc.join(pid.to_string()).join(name);
        std::fs::write(&path, written).expect("written");
        assert_eq!(
            said(&stage),
            format!(
                "{} is not in the form its writer, the kernel or logind, writes",
                path.display()
            )
        );
    }
    let mut stage = Stage::new();
    stage.stand(pid, 9, PERSON, &[PERSON], Seat::Active);
    let record = stage.roots.sessions.join("1");
    std::fs::write(&record, "UID=nobody\n").expect("written");
    assert_eq!(
        said(&stage),
        format!(
            "{} is not in the form its writer, the kernel or logind, writes",
            record.display()
        )
    );
    std::fs::remove_file(&record).expect("removed");
    std::fs::create_dir(&record).expect("a directory where the record was");
    assert!(said(&stage).starts_with(&format!("{} could not be read: ", record.display())));
    // A descriptor of a file, no process.
    let stage = Stage::new();
    let null = std::fs::File::open("/dev/null").expect("a file");
    assert_eq!(
        atomos_error::said(&stage.machine().subject(&null).expect_err("unresolved")),
        "the descriptor names no process: the descriptor's information has no Pid line: it is \
         no pidfd"
    );
    // A process that has ended, not yet reaped: its files still there.
    let mut ended = atomos_testkit::run::command("true")
        .stdin(Stdio::null())
        .spawn()
        .expect("true");
    let ended_pid = ended.id();
    let ended_file = pidfd(ended_pid);
    let mut stage = Stage::new();
    stage.stand(ended_pid, 9, PERSON, &[PERSON], Seat::None);
    let mut readable = [atomos_syscall::event::PollFd::new(
        &ended_file,
        atomos_syscall::event::PollFlags::IN,
    )];
    let bound = atomos_syscall::time::Timespec {
        tv_sec: i64::try_from(atomos_testkit::timeout::Timeout::Start.duration().as_secs())
            .expect("seconds"),
        tv_nsec: 0,
    };
    assert_eq!(
        atomos_syscall::event::poll(&mut readable, Some(&bound)).expect("polled"),
        1,
        "it ended within its bound"
    );
    let gone = stage
        .machine()
        .subject(&ended_file)
        .expect_err("unresolved");
    assert!(matches!(gone, Unresolved::Gone), "{gone:?}");
    ended.wait().expect("reaped");
    // A number no process has, and one whose process started otherwise.
    let stage = Stage::new();
    assert!(
        atomos_error::said(
            &stage
                .machine()
                .started(4_194_305, 1, None)
                .expect_err("unresolved")
        )
        .starts_with("process 4194305 could not be opened: ")
    );
    let mut stage = Stage::new();
    stage.stand(pid, 9, PERSON, &[PERSON], Seat::None);
    assert!(stage.machine().started(pid, 9, None).is_ok());
    let restarted = stage
        .machine()
        .started(pid, 10, None)
        .expect_err("unresolved");
    assert_eq!(
        atomos_error::said(&restarted),
        format!("process {pid} did not start at 10: its number names another process")
    );
    drop(stage);
}

/// Verifies: REQ-SEC-240. A process's user is judged from three readings
/// -- its start time, who it runs as, its start time again -- and taken
/// only where the two start times agree: a number another process took
/// between asking and judging, read as its start time the second time, is
/// refused, as is a process that runs as more than one user (breaker: the
/// comparison taken out judges the other process's user, and this test is
/// red). Technique: decision table of the second start time and the
/// identity. Oracle: the coordinator's ruling of 2026-12-31 (a start time
/// compared before and after the user is read; the CVE-2013-4288 class).
#[test]
fn a_number_taken_between_asking_and_judging_is_refused() {
    let one = |user: u32| Identity {
        users: [user; 4],
        groups: [user; 4],
        supplementary: BTreeSet::new(),
    };
    let (uid, groups) = judged(9, &one(PERSON), 9).expect("one process throughout");
    assert_eq!(uid, PERSON);
    assert_eq!(groups, BTreeSet::from([PERSON]));
    // Root's process, which took the number after the first reading.
    let taken = judged(9, &one(0), 10).expect_err("another process");
    assert!(matches!(taken, Unresolved::Gone), "{taken:?}");
    let earlier = judged(10, &one(0), 9).expect_err("another process");
    assert!(matches!(earlier, Unresolved::Gone), "{earlier:?}");
    // A set-user-ID program between its start and its own setuid(2).
    let mut mixed = one(PERSON);
    mixed.users[1] = 0;
    let both = judged(9, &mixed, 9).expect_err("two users");
    assert!(matches!(both, Unresolved::Mixed), "{both:?}");
}
