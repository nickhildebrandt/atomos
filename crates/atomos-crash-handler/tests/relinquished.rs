// SPDX-License-Identifier: Apache-2.0

//! What the handler gives up before it starts its reading helper, in a
//! process of its own: the test's, which has no other test to take it from.
//!
//! Requirement (crashsecrets; crashsecrets2, coretech-r35): the handler
//! leaves its groups and takes its own account's user and group before the
//! reading helper is started, and gives up nothing else by hand -- its
//! capabilities go with root's user, and `no_new_privs` and the rest are
//! the helper's own layers. Technique: the function run, then the
//! process's state read back. Oracle: getuid(2), getgid(2),
//! `PR_GET_NO_NEW_PRIVS`. The account's user taken from root's is the QEMU
//! tests' to show, by journald's `_UID` of the entry the handler sends
//! (`crates/atomos-cli/tests/acceptance/crashes.rs`): a test's process is
//! no root to give it up.

use atomos_crash_handler::program::relinquished;
use atomos_syscall::process::{Gid, Uid, geteuid, getgid, getuid};
use atomos_syscall::thread::no_new_privs;
use atomos_syscall_process::Errno;

#[test]
fn root_s_user_is_given_up_with_its_groups_and_nothing_else_is_set_by_hand() {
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
    let before = no_new_privs();
    assert_eq!(relinquished(account.0, account.1), expected);
    assert_eq!((getuid(), getgid()), (user, group));
    assert_eq!(no_new_privs(), before);
}
