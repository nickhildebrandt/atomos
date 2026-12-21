// SPDX-License-Identifier: Apache-2.0

//! Where a process runs, told by its pidfd (decision 0227): the group file
//! of the process the kernel names, read under the test's own directory of
//! processes, and the process still there -- or refused where it ended, its
//! descriptor names no process, or its group file does not read.

use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_error::said;
use atomos_peer::Refusal;
use atomos_peer::unit::{Placement, placed};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall_process::process::Pid;
use atomos_testkit::run::{ended, test_started};
use atomos_testkit::timeout::Timeout;

/// The variable the child runs with: it runs the test that tells this
/// process, which ends at once.
const CHILD: &str = "ATOMOS_PEER_PLACED_CHILD";

/// The test the child runs.
const TOLD: &str = "a_process_in_an_app_s_unit_is_placed_in_it";

/// What an app's process's group file says, user 1000's.
const APP: &str =
    "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-atomos-org.x@1.service\n";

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
            unit: "app-atomos-org.x@1.service".to_owned(),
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
    let mut child = child;
    assert!(child.wait().expect("waited for").success());
}
