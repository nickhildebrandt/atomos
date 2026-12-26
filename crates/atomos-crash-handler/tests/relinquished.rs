// SPDX-License-Identifier: Apache-2.0

//! What the handler gives up before it parses anything, in a process of
//! its own: the test's, which has no other test to take it from.
//!
//! Requirement (crashsecrets): the handler parses the crashed process's
//! files as its own account's, holding no capability, and gains none by
//! executing a program. Technique: the functions run, then the process's
//! state read back. Oracle: getuid(2), capget(2) and
//! `PR_GET_NO_NEW_PRIVS`. The account's user taken from root's is the QEMU
//! tests' to show, by journald's `_UID` of the entry the handler sends
//! (`crates/atomos-cli/tests/acceptance/crashes.rs`): a test's process is
//! no root to give it up.

use atomos_crash_handler::program::{capabilities_relinquished, relinquished};
use atomos_syscall::process::{Gid, Uid, geteuid, getgid, getuid};
use atomos_syscall::thread::{CapabilitySet, capabilities, no_new_privs};
use atomos_syscall_process::Errno;

#[test]
fn root_s_user_is_given_up_only_with_its_groups_and_every_capability_after() {
    // Root leaves its groups and takes the account's IDs; anybody else may
    // not leave its groups, and keeps its user as it was.
    let (user, group) = (getuid(), getgid());
    let account = (
        Uid::of_account(user.as_raw()),
        Gid::of_account(group.as_raw()),
    );
    let expected = if geteuid().is_root() {
        Ok(())
    } else {
        Err(Errno::PERM)
    };
    assert_eq!(relinquished(account.0, account.1), expected);
    assert_eq!((getuid(), getgid()), (user, group));
    capabilities_relinquished().expect("given up");
    let held = capabilities().expect("read");
    assert_eq!(
        [held.effective, held.permitted, held.inheritable],
        [CapabilitySet::empty(); 3]
    );
    assert_eq!(no_new_privs(), Ok(true));
}
