// SPDX-License-Identifier: Apache-2.0

//! The fence as its unit runs it ([`program::fence_main`]), asked to stop a
//! pod the kernel does not say stopped within the holder's margin: it asks
//! the kernel to reset the machine, and says the refusal where one comes.
//! The test runs in a user namespace of its own with every capability given
//! up ([`atomos_testkit::network_namespace::run`]): there the kernel refuses
//! `reboot(2)` (`EPERM`) whoever runs it, so the request is real and its
//! refusal certain -- and the test checks that before it asks.

use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::ExitCode;

use atomos_holder::fence::{Reply, Request};
use atomos_holder::program;
use atomos_journal::Priority;
use atomos_kubernetes::pod::Uid;
use atomos_testkit::network_namespace::Test;

fn main() -> ExitCode {
    atomos_testkit::network_namespace::run(&[], TESTS)
}

/// This target's tests, each named as its function is.
const TESTS: &[Test] = &[Test {
    name: "a_kill_not_confirmed_asks_the_kernel_to_reset_the_machine_and_says_its_refusal",
    body: a_kill_not_confirmed_asks_the_kernel_to_reset_the_machine_and_says_its_refusal,
}];

/// Verifies: REQ-REPLICATION-17. Technique: fault-injection. Oracle: specification.
fn a_kill_not_confirmed_asks_the_kernel_to_reset_the_machine_and_says_its_refusal() {
    // No capability at all, in a user namespace that is not the machine's:
    // a reset is refused, never made.
    let status = std::fs::read_to_string("/proc/self/status").expect("the process's status");
    assert!(
        status
            .lines()
            .any(|line| line.split_whitespace().eq(["CapEff:", "0000000000000000"])),
        "the test holds a capability: it does not ask for a reset"
    );
    let uid = Uid::read("7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3a").expect("a uid");
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("workload-kubepods.slice");
    let group = root.join(format!("workload-kubepods-pod{}.slice", uid.escaped()));
    std::fs::create_dir_all(&group).expect("made");
    // Populated, and never a change the kernel signals: not confirmed.
    for (file, content) in [
        ("cgroup.freeze", "0"),
        ("cgroup.kill", ""),
        ("cgroup.events", "populated 1\n"),
    ] {
        std::fs::write(group.join(file), content).expect("written");
    }
    let socket = directory.path().join("fence");
    let _listener = UnixListener::bind(&socket).expect("bound");
    let (served, asking) = UnixStream::pair().expect("a pair");
    // The asker's deadline a moment from now: the group is waited for no
    // longer, and the reset asked for.
    let deadline = program::boot_clock()
        .uptime()
        .saturating_add(std::time::Duration::from_millis(20));
    (&asking)
        .write_all(
            &Request::Fence {
                uids: vec![uid],
                deadline,
            }
            .written(),
        )
        .expect("sent");
    asking.shutdown(std::net::Shutdown::Write).expect("ended");
    let mut lines = Vec::new();
    assert_eq!(
        program::fence_main(
            &socket,
            &root,
            served.as_fd(),
            &mut |priority: Priority, text: &str| lines.push((priority, text.to_owned())),
        ),
        // The fence could not do what it is for: a failure, which its unit
        // answers with the machine's reset.
        ExitCode::FAILURE
    );
    drop(served);
    let mut reply = Vec::new();
    (&asking).read_to_end(&mut reply).expect("read");
    assert!(
        matches!(Reply::read(&reply), Ok(Reply::Unconfirmed)),
        "{reply:?}"
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, Priority::Emergency);
    assert!(
        lines[0].1.contains("and the machine's reset was refused"),
        "{lines:?}"
    );
}
