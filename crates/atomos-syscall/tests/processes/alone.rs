// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::fs::alone` in a process of its own: a directory a user
//! keeps to themself, judged on a file system that refuses every write --
//! a read-only bind in a mount namespace of the child's, which refuses a
//! change of a directory's mode (`EROFS`) as a full ZFS pool refuses it
//! (`ENOSPC`).

use std::os::unix::fs::PermissionsExt as _;

use atomos_error::said;
use atomos_syscall::fs::{ALONE, Laid, NotAlone, alone};
use atomos_syscall::mount::{
    MountFlags, MountPropagationFlags, mount_bind, mount_change, mount_remount_bind,
};
use atomos_syscall::process::geteuid;
use atomos_syscall_process::Errno;
use atomos_test_harness::Failed;

use crate::thread::in_namespaces;
use crate::{DIRECTORY, Part, Start, Test, check, ran, the_test_s_directory};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[Test {
    name: "a_directory_found_the_user_s_alone_is_taken_where_nothing_may_be_written",
    body: a_directory_found_the_user_s_alone_is_taken_where_nothing_may_be_written,
}];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[Part {
    name: "judged_read_only",
    run: judged_read_only,
}];

/// Verifies: REQ-SECRETS-83, REQ-SECRETS-84. Technique: boundary. Oracle:
/// specification.
///
/// A directory that is there is read and never written, so that a program
/// that needs nothing written to start starts on a file system that takes
/// no write (secretsroom: the Secret Service on a full home). The boundary:
/// a file system that refuses every write -- mount(2)'s `MS_RDONLY` refuses
/// a change of a directory's mode with `EROFS`, which the control shows.
/// Found, or refused with what differs, never `EROFS`, which only a write
/// would have met; what is not there could not be made.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_directory_found_the_user_s_alone_is_taken_where_nothing_may_be_written() -> Result<(), Failed>
{
    let directory = tempfile::tempdir().map_err(|error| said(&error))?;
    let held = directory.path().join("held");
    for (name, mode) in [("kept", ALONE), ("opened", 0o755)] {
        let place = held.join(name);
        std::fs::create_dir_all(&place).map_err(|error| said(&error))?;
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(mode))
            .map_err(|error| said(&error))?;
    }
    let start = Start::bare().set(DIRECTORY, directory.path().to_string_lossy());
    ran("judged_read_only", start)?.passed()
}

#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn judged_read_only() -> Result<(), String> {
    let held = the_test_s_directory()?.join("held");
    in_namespaces()?;
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|error| format!("/ made private: {}", said(&error)))?;
    mount_bind(&held, &held).map_err(|error| format!("bound: {}", said(&error)))?;
    // The bind keeps the flags the mount it was bound from is locked with
    // in a namespace of a user's (mount(2), `EPERM`): `nosuid` and `nodev`.
    mount_remount_bind(
        &held,
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
    )
    .map_err(|error| format!("remounted read-only: {}", said(&error)))?;
    // The control: the file system refuses the write a start used to make.
    let (kept, opened) = (held.join("kept"), held.join("opened"));
    let set = std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(ALONE))
        .map_err(|error| Errno::from_io_error(&error));
    check(set == Err(Some(Errno::ROFS)), || {
        format!("the mode set again on a read-only mount: {set:?}")
    })?;
    let own = geteuid();
    let found = alone(&kept, own);
    check(found == Ok(Laid::Found), || {
        format!("the user's alone, on a read-only mount: {found:?}")
    })?;
    let refused = alone(&opened, own);
    check(refused == Err(NotAlone::Mode { found: 0o755 }), || {
        format!("opened to others, on a read-only mount: {refused:?}")
    })?;
    let unmade = alone(&held.join("absent"), own);
    check(unmade == Err(NotAlone::Unmade(Errno::ROFS)), || {
        format!("not there, on a read-only mount: {unmade:?}")
    })
}
