// SPDX-License-Identifier: Apache-2.0

//! What naming a caller holds open (the coordinator's decision of
//! 2026-12-22 on decision 0216): a service that judges the user alone opens
//! nothing of the process, and one that judges the process holds its pidfd
//! no longer than the judgment. The one test of its own program, so that
//! no other test opens or closes a descriptor while it counts them.

use std::os::unix::net::UnixStream;

use atomos_peer::{Caller, User};
use atomos_testkit::peers::{own_uid, placed};

/// The descriptors this process holds open.
fn open() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("the descriptors")
        .count()
}

// Requirement: a caller judged by its user alone holds no descriptor of
// its process, a caller judged by its process holds its pidfd only until
// the judgment ends (decision 0216 amended 2026-12-22), and one kept past
// its judgment -- the compositor's, with its connection -- until it is
// dropped (as amended 2026-12-23, point 1). Technique:
// the descriptors counted around each step, in a program of this test
// alone; oracle: the kernel's table of this process's descriptors
// (`/proc/self/fd`, proc(5)).
#[test]
fn a_user_opens_nothing_and_a_caller_holds_its_process_only_until_it_is_judged() {
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    let processes = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let pid = std::process::id();
    placed(processes.path(), pid, "/system.slice/atomos-wake.service");
    let before = open();
    let user = User::of(&ours).expect("named");
    assert_eq!(open(), before, "naming the user opens nothing");
    assert_eq!(user.uid(), own_uid());
    let caller = Caller::of(&ours).expect("named");
    assert_eq!(open(), before + 1, "a caller holds its process's pidfd");
    let judged = caller.system_unit(processes.path()).expect("judged");
    assert_eq!(open(), before, "the judgment closed the pidfd");
    assert_eq!(judged.pid(), pid);
    assert_eq!(judged.user(), user);
    assert_eq!(
        judged
            .verdict()
            .as_ref()
            .map(|placement| placement.unit.as_str()),
        Some("atomos-wake.service")
    );
    let kept = Caller::of(&ours).expect("named");
    let judged = kept.system_unit_kept(processes.path()).expect("judged");
    assert_eq!(open(), before + 1, "a caller kept holds its pidfd on");
    assert_eq!(judged.pid(), pid);
    drop(kept);
    assert_eq!(open(), before, "dropped, it closed the pidfd");
}
