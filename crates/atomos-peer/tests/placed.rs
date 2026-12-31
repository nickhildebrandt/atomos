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
use atomos_peer::unit::{Placement, holder, placed, system};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;
use atomos_testkit::run::{ended, test_started};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_bus::peers::own_uid;

/// The variable the child runs with: it runs the test that tells this
/// process, which ends at once.
const CHILD: &str = "ATOMOS_PEER_PLACED_CHILD";

/// The test the child runs.
const TOLD: &str = "a_process_in_an_app_s_unit_is_placed_in_it";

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

#[test]
fn a_process_in_an_app_s_unit_is_placed_in_it() {
    let pid = std::process::id();
    let processes = processes(pid, APP);
    assert_eq!(
        placed(&own_pidfd(), 1000, processes.path()).map_err(|refusal| said(&refusal)),
        Ok(Some(Placement {
            slices: vec!["app.slice".to_owned()],
            unit: "app-org.x.service".to_owned(),
        }))
    );
    // Of another user's manager, it runs outside this one's.
    assert_eq!(
        placed(&own_pidfd(), 1001, processes.path()).map_err(|refusal| said(&refusal)),
        Ok(None)
    );
}

#[test]
fn a_process_whose_group_does_not_read_is_not_placed() {
    let pid = std::process::id();
    let legacy = processes(pid, "1:name=systemd:/user.slice\n");
    assert!(matches!(
        placed(&own_pidfd(), 1000, legacy.path()),
        Err(Refusal::Unplaced(_))
    ));
    let missing = Path::new("/nonexistent");
    assert!(matches!(
        placed(&own_pidfd(), 1000, missing),
        Err(Refusal::Unreadable { .. })
    ));
    // A descriptor that is no pidfd names no process.
    let file: OwnedFd = std::fs::File::open("/dev/null").expect("opened").into();
    assert!(matches!(
        placed(&file, 1000, legacy.path()),
        Err(Refusal::Unnamed(_))
    ));
}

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
        placed(&pidfd, 1000, processes.path()),
        Err(Refusal::Gone)
    ));
    // Its file gone, as it goes once it is waited for between the
    // descriptor's number read and the file read: gone, not unreadable.
    let emptied = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    assert!(matches!(
        placed(&pidfd, 1000, emptied.path()),
        Err(Refusal::Gone)
    ));
    let mut child = child;
    assert!(child.wait().expect("waited for").success());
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

// Requirement: a caller judged by the program it runs is judged by the
// link of the process its pidfd names, read while that pidfd is held and
// the process still there once read (the coordinator's ruling of
// 2026-12-30 on testd's opening). Technique: equivalence classes -- a
// program the link names, a link that does not read; oracle: proc(5),
// `/proc/<pid>/exe`.
#[test]
fn a_caller_in_a_system_unit_is_told_with_the_program_it_runs() {
    let pid = std::process::id();
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let system_s = processes(pid, SYSTEM);
    let link = system_s.path().join(pid.to_string()).join("exe");
    std::os::unix::fs::symlink("/usr/bin/atomos-compositor", &link).expect("linked");
    let judged = Caller::of(&ours)
        .expect("named")
        .system_unit_running(system_s.path())
        .map_err(|refusal| said(&refusal))
        .expect("judged");
    let (placement, program) = judged.verdict();
    assert_eq!(
        placement.as_ref().map(|placement| placement.unit.as_str()),
        Some("atomos-wireguard.service")
    );
    assert_eq!(program, Path::new("/usr/bin/atomos-compositor"));
    assert_eq!(judged.pid(), pid);
    // A link that does not read is said, never a program of no name.
    std::fs::remove_file(&link).expect("removed");
    assert!(matches!(
        Caller::of(&ours)
            .expect("named")
            .system_unit_running(system_s.path()),
        Err(Refusal::Unreadable { path, .. }) if path == link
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
    assert!(child.wait().expect("waited for").success());
}
