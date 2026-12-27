// SPDX-License-Identifier: Apache-2.0

//! Where a process runs, told by its pidfd (decisions 0227, 0216 amended
//! 2026-12-22): the group file of the process the kernel names, read under
//! the test's own directory of processes, and the process still there --
//! in a person's own manager, or in the system's -- or refused where it
//! ended, its descriptor names no process, or its group file does not
//! read.

use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_error::said;
use atomos_peer::Caller;
use atomos_peer::Refusal;
use atomos_peer::unit::{
    Placement, Principal, TERMINAL_PREFIX, Unidentified, Whereabouts, holder, system, whereabouts,
};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;
use atomos_testkit::peers::own_uid;
use atomos_testkit::run::{ended, reaped, test_started};
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

/// The variable the child runs with: it runs the test that tells this
/// process, which ends at once.
const CHILD: &str = "ATOMOS_PEER_PLACED_CHILD";

/// The test the child runs.
const TOLD: &str = "a_caller_of_another_user_is_refused_before_anything_is_read";

/// What an app's process's group file says, user 1000's.
const APP: &str = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.x.service\n";

/// A pidfd of this test's own process.
fn own_pidfd() -> OwnedFd {
    let pid = atomos_syscall::process::getpid().expect("this process");
    atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd")
}

/// A directory of processes that says process `pid`'s group file is `text`.
fn processes(pid: u32, text: &str) -> tempfile::TempDir {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    std::fs::create_dir(directory.path().join(pid.to_string())).expect("the process's");
    std::fs::write(directory.path().join(pid.to_string()).join("cgroup"), text).expect("written");
    directory
}

/// Whether `told`, a principal or its refusal said whole, is `expected`:
/// the principal itself, or a refusal whose text begins so.
fn reads_as(told: Result<Principal, Unidentified>, expected: &Result<Principal, &str>) -> bool {
    match (told.map_err(|refusal| said(&refusal)), expected) {
        (Ok(principal), Ok(expected)) => principal == *expected,
        (Err(why), Err(beginning)) => why.starts_with(beginning),
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => false,
    }
}

/// Verifies: REQ-PERM-80, REQ-PERM-84, REQ-DOC-2. Technique: partition, decision-table. Oracle: specification.
///
/// Every service of the person's tells who asks it by the user and the
/// pidfd its broker names, through atomos-peer. The classes, callers of
/// user 1000's own service: an app's own unit, an instance and a scope of
/// the app's, a service of the session's, a terminal's shell, a login's
/// session, a process outside the person's manager, another user's manager
/// and session, a unit where apps run that is no app's; each read as asked
/// only this time and as granted. The oracle: decisions 0216 and 0227 as
/// amended -- an app's unit in the apps' slice is that app, its own unit
/// alone granted (decision 0274), anything else there refused, every other
/// process of the person's the host (Q-575).
#[test]
fn a_caller_is_placed_in_a_unit_a_session_or_elsewhere_and_read_as_its_principal() {
    let pid = std::process::id();
    let manager = "0::/user.slice/user-1000.slice/user@1000.service";
    let app = Ok(Principal::App("org.x".to_owned()));
    let host = Ok(Principal::Host);
    let unit = |slices: &[&str], unit: &str| {
        Whereabouts::Unit(Placement {
            slices: slices.iter().map(|slice| (*slice).to_owned()).collect(),
            unit: unit.to_owned(),
        })
    };
    let terminal = format!("{}{}.service", TERMINAL_PREFIX, "7f".repeat(16));
    let instance = "it runs as no app where apps run: app.slice/app-org.x@2.service bears the name \
                    of the app org.x and is not its own unit";
    let scope = "it runs as no app where apps run: app.slice/app-org.x-7.scope bears the name of \
                 the app org.x and is not its own unit";
    let no_app = "it runs as no app where apps run: app.slice/run-u7.scope is in the apps' slice";
    let cases = [
        (
            APP.to_owned(),
            unit(&["app.slice"], "app-org.x.service"),
            app.clone(),
            app.clone(),
        ),
        (
            format!("{manager}/app.slice/app-org.x@2.service\n"),
            unit(&["app.slice"], "app-org.x@2.service"),
            app.clone(),
            Err(instance),
        ),
        (
            format!("{manager}/app.slice/app-org.x-7.scope\n"),
            unit(&["app.slice"], "app-org.x-7.scope"),
            app.clone(),
            Err(scope),
        ),
        (
            format!("{manager}/session.slice/atomos-portal.service\n"),
            unit(&["session.slice"], "atomos-portal.service"),
            host.clone(),
            host.clone(),
        ),
        (
            format!("{manager}/app.slice/{terminal}\n"),
            unit(&["app.slice"], &terminal),
            host.clone(),
            host.clone(),
        ),
        (
            "0::/user.slice/user-1000.slice/session-3.scope\n".to_owned(),
            Whereabouts::Session("3".to_owned()),
            host.clone(),
            host.clone(),
        ),
        (
            "0::/system.slice/cron.service\n".to_owned(),
            Whereabouts::Elsewhere("/system.slice/cron.service".to_owned()),
            host.clone(),
            host.clone(),
        ),
        (
            "0::/user.slice/user-1001.slice/user@1001.service/app.slice/app-org.x.service\n"
                .to_owned(),
            Whereabouts::Elsewhere(
                "/user.slice/user-1001.slice/user@1001.service/app.slice/app-org.x.service"
                    .to_owned(),
            ),
            host.clone(),
            host.clone(),
        ),
        (
            "0::/user.slice/user-1001.slice/session-3.scope\n".to_owned(),
            Whereabouts::Elsewhere("/user.slice/user-1001.slice/session-3.scope".to_owned()),
            host.clone(),
            host.clone(),
        ),
        (
            format!("{manager}/app.slice/run-u7.scope\n"),
            unit(&["app.slice"], "run-u7.scope"),
            Err(no_app),
            Err(no_app),
        ),
    ];
    for (text, expected, asked, granted) in cases {
        let processes = processes(pid, &text);
        let told = whereabouts(1000, &own_pidfd(), 1000, processes.path())
            .map_err(|refusal| said(&refusal));
        assert_eq!(told, Ok(expected.clone()), "{text}");
        assert!(reads_as(expected.principal(), &asked), "{text}");
        assert!(reads_as(expected.granted(), &granted), "{text}");
    }
    // The placement is the unit's alone.
    assert_eq!(
        unit(&["app.slice"], "app-org.x.service").placement(),
        Some(&Placement {
            slices: vec!["app.slice".to_owned()],
            unit: "app-org.x.service".to_owned(),
        })
    );
    assert_eq!(Whereabouts::Session("3".to_owned()).placement(), None);
    assert_eq!(Whereabouts::Elsewhere("/".to_owned()).placement(), None);
}

/// Verifies: REQ-PERM-80. Technique: partition. Oracle: specification.
///
/// A person's service serves the person alone (decision 0216: the boundary
/// is the user): a caller of another user, with no file of processes to
/// read, is refused before anything is read, and said.
#[test]
fn a_caller_of_another_user_is_refused_before_anything_is_read() {
    let refused = whereabouts(1001, &own_pidfd(), 1000, Path::new("/nonexistent"));
    assert!(
        matches!(refused, Err(Unidentified::Stranger { user: 1001 })),
        "{refused:?}"
    );
    assert_eq!(
        refused.map_err(|refusal| said(&refusal)),
        Err("it runs as user 1001, not as the person".to_owned())
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PERM-80. Technique: property. Oracle: specification.
    ///
    /// Over every pair of users, the caller is refused exactly where its
    /// user is not the service's, and placed where it is.
    #[test]
    fn a_caller_is_refused_exactly_where_its_user_is_not_the_service_s(
        uid in any::<u32>(),
        other in any::<u32>(),
        same in any::<bool>(),
    ) {
        // The same user half the time, another the rest: both classes
        // reached.
        let user = if same || other == uid { uid } else { other };
        let processes = processes(std::process::id(), "0::/system.slice/cron.service\n");
        let told = whereabouts(user, &own_pidfd(), uid, processes.path());
        if user == uid {
            prop_assert!(matches!(told, Ok(Whereabouts::Elsewhere(_))), "{told:?}");
        } else {
            prop_assert!(
                matches!(told, Err(Unidentified::Stranger { user: named }) if named == user),
                "{told:?}"
            );
        }
    }
}

/// Verifies: REQ-PERM-78. Technique: fault-injection. Oracle: specification.
///
/// Each way a caller's place cannot be read -- a file of no unified
/// hierarchy, a slice of the manager, a path that climbs, no file, a
/// descriptor that is no pidfd -- is refused as unplaced, and said.
#[test]
fn a_process_whose_group_does_not_read_is_not_placed() {
    let pid = std::process::id();
    let unplaced =
        |pidfd: &OwnedFd, processes: &Path| match whereabouts(1000, pidfd, 1000, processes) {
            Err(Unidentified::Unplaced(refusal)) => refusal,
            other => panic!("unplaced, not {other:?}"),
        };
    let legacy = processes(pid, "1:name=systemd:/user.slice\n");
    assert!(matches!(
        unplaced(&own_pidfd(), legacy.path()),
        Refusal::Unplaced(_)
    ));
    // A group of the person's manager that is no unit's: a slice of it.
    let slice = processes(
        pid,
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice\n",
    );
    assert!(matches!(
        unplaced(&own_pidfd(), slice.path()),
        Refusal::Unplaced(_)
    ));
    // A group seen from another namespace, which climbs.
    let climbing = processes(pid, "0::/../../app.slice/app-org.x.service\n");
    assert!(matches!(
        unplaced(&own_pidfd(), climbing.path()),
        Refusal::Unplaced(_)
    ));
    let missing = Path::new("/nonexistent");
    assert!(matches!(
        unplaced(&own_pidfd(), missing),
        Refusal::Unreadable { .. }
    ));
    // A descriptor that is no pidfd names no process.
    let file: OwnedFd = std::fs::File::open("/dev/null").expect("opened").into();
    assert!(matches!(
        unplaced(&file, legacy.path()),
        Refusal::Unnamed(_)
    ));
    assert!(
        said(&whereabouts(1000, &file, 1000, legacy.path()).expect_err("unplaced"))
            .starts_with("where its process runs could not be read: ")
    );
}

/// Verifies: REQ-PERM-77. Technique: fault-injection. Oracle: specification.
///
/// A caller that ended before it was read, not yet waited for, is refused
/// as gone though its file says where it ran.
#[test]
fn a_process_that_ended_is_not_placed_though_its_file_says_where() {
    let child = test_started(TOLD, CHILD, "1").expect("started");
    let pid = child.id();
    // Ended and not yet waited for, the child is a zombie its pidfd names.
    assert!(
        ended(&child, Timeout::Start).expect("waited for"),
        "the child ended"
    );
    let number = Pid::from_raw(i32::try_from(pid).expect("a process number")).expect("not zero");
    let pidfd = atomos_syscall::process::pidfd_open(number, PidfdFlags::empty()).expect("a pidfd");
    let processes = processes(pid, APP);
    assert!(matches!(
        whereabouts(1000, &pidfd, 1000, processes.path()),
        Err(Unidentified::Unplaced(Refusal::Gone))
    ));
    let mut child = child;
    assert!(
        reaped(&mut child, Timeout::Answer)
            .expect("waited for")
            .success()
    );
}

/// What a system unit's process's group file says.
const SYSTEM: &str = "0::/system.slice/atomos-wireguard.service\n";

// Requirement: the keyring tells which system unit asks it by the process
// the kernel names (Q-128, decision 0216 amended 2026-12-22). Technique:
// equivalence classes of the group a caller is in; oracle: systemd's
// placement (systemd.unit(5): a unit's group below its slices).
#[test]
fn a_caller_in_a_system_unit_is_placed_in_it_and_a_person_s_unit_of_that_name_is_not() {
    let pid = std::process::id();
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    // Each judgment takes the caller, its pidfd closed as it ends.
    let placed = |processes: &Path| {
        Caller::of(&ours)
            .expect("named")
            .system_unit(processes)
            .map(|judged| judged.verdict().clone().map(|placement| placement.unit))
    };
    let system_s = processes(pid, SYSTEM);
    let judged = Caller::of(&ours)
        .expect("named")
        .system_unit(system_s.path())
        .map_err(|refusal| said(&refusal))
        .expect("judged");
    assert_eq!(
        judged.verdict(),
        &Some(Placement {
            slices: vec!["system.slice".to_owned()],
            unit: "atomos-wireguard.service".to_owned(),
        })
    );
    // The process as numbered while it was judged, and its user.
    assert_eq!(judged.pid(), pid);
    assert_eq!(judged.user().uid(), own_uid());
    // A person's unit of the same name is none of the system's, nor is a
    // group a delegated system unit made.
    let person = processes(
        pid,
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/atomos-wireguard.service\n",
    );
    assert!(matches!(placed(person.path()), Ok(None)));
    let delegated = processes(pid, "0::/system.slice/atomos-wireguard.service/payload\n");
    assert!(matches!(placed(delegated.path()), Ok(None)));
    // A slice holds no unit's process; a file that does not read refuses.
    let slice = processes(pid, "0::/system.slice\n");
    assert!(matches!(placed(slice.path()), Ok(None)));
    let legacy = processes(pid, "1:name=systemd:/system.slice/a.service\n");
    assert!(matches!(placed(legacy.path()), Err(Refusal::Unplaced(_))));
    assert!(matches!(
        system(&own_pidfd(), Path::new("/nonexistent")),
        Err(Refusal::Unreadable { .. })
    ));
}

// Requirement: a person's own service tells which of the person's units
// connected to its socket by the process the kernel names (decisions 0227,
// 0242, 0216 amended 2026-12-22). Technique: equivalence classes -- an
// app's unit, a unit outside the person's manager, a slice of it; oracle:
// systemd's placement of a user unit below `user@<uid>.service`.
#[test]
fn a_caller_is_placed_in_its_own_user_s_manager() {
    let pid = std::process::id();
    let uid = own_uid();
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let placed_by = |text: &str| {
        let written = processes(pid, text);
        Caller::of(&ours)
            .expect("named")
            .placed(written.path())
            .map(|judged| {
                (
                    judged.pid(),
                    judged.verdict().clone().map(|placement| placement.unit),
                )
            })
    };
    let app =
        format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-org.x.service\n");
    assert_eq!(
        placed_by(&app).map_err(|refusal| said(&refusal)),
        Ok((pid, Some("app-org.x.service".to_owned())))
    );
    assert!(matches!(
        placed_by("0::/system.slice/cron.service\n"),
        Ok((_, None))
    ));
    let slice = format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice\n");
    assert!(matches!(placed_by(&slice), Err(Refusal::Unplaced(_))));
}

// Requirement: a process is counted to the system unit that holds it --
// a person's to their manager, one in a group a delegated unit made to
// that unit -- however its own group is called (decision 0216 amended
// 2026-12-22, the test daemon's count of the machine's units). Technique:
// equivalence classes of systemd's group layout; oracle: systemd.unit(5),
// "Slice=", "Delegate=".
#[test]
fn a_process_is_counted_to_the_system_unit_that_holds_it() {
    let pid = std::process::id();
    let held = |text: &str| {
        let written = processes(pid, text);
        holder(&own_pidfd(), written.path())
            .map(|placement| placement.map(|placement| placement.unit))
    };
    for (text, unit) in [
        (
            "0::/system.slice/atomos-wireguard.service\n",
            Some("atomos-wireguard.service"),
        ),
        (
            "0::/system.slice/atomos-wireguard.service/payload\n",
            Some("atomos-wireguard.service"),
        ),
        (
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/atomos-wireguard.service\n",
            Some("user@1000.service"),
        ),
        ("0::/init.scope\n", Some("init.scope")),
        ("0::/system.slice\n", None),
        ("0::/\n", None),
    ] {
        assert_eq!(
            held(text).map_err(|refusal| said(&refusal)),
            Ok(unit.map(str::to_owned)),
            "{text}"
        );
    }
    assert!(matches!(
        held("0::/../x.service\n"),
        Err(Refusal::Unplaced(_))
    ));
}

// Requirement: a system unit's caller is judged as the process that
// connected, never by its number (R22.35). Technique: a process ended,
// not yet waited for, whose number the files place in a system unit;
// oracle: the pidfd is readable once its process ended (pidfd_open(2)).
#[test]
fn a_process_that_ended_is_not_the_system_unit_its_file_says() {
    let child = test_started(TOLD, CHILD, "1").expect("started");
    let pid = child.id();
    assert!(
        ended(&child, Timeout::Start).expect("waited for"),
        "the child ended"
    );
    let number = Pid::from_raw(i32::try_from(pid).expect("a process number")).expect("not zero");
    let pidfd = atomos_syscall::process::pidfd_open(number, PidfdFlags::empty()).expect("a pidfd");
    let processes = processes(pid, SYSTEM);
    assert!(matches!(
        system(&pidfd, processes.path()),
        Err(Refusal::Gone)
    ));
    let mut child = child;
    assert!(
        reaped(&mut child, Timeout::Answer)
            .expect("waited for")
            .success()
    );
}
