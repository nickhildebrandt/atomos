// SPDX-License-Identifier: Apache-2.0

//! `atomos_syscall::mount` in a process of its own: file systems mounted,
//! bound, moved and unmounted in a mount namespace of the child's, and the
//! same refused to a child without a capability.

use atomos_error::said;
use atomos_syscall::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_change, mount_move,
    mount_remount, mount_remount_bind, unmount,
};
use atomos_syscall_process::Errno;
use atomos_test_harness::Failed;

use crate::thread::{in_namespaces, without_capabilities};
use crate::{DIRECTORY, Part, Start, Test, check, ran, the_test_s_directory};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_file_system_is_mounted_bound_moved_and_unmounted_in_a_namespace",
        body: a_file_system_is_mounted_bound_moved_and_unmounted_in_a_namespace,
    },
    Test {
        name: "a_tmpfs_remounted_holds_what_its_new_options_say",
        body: a_tmpfs_remounted_holds_what_its_new_options_say,
    },
    Test {
        name: "mounting_without_the_right_to_is_refused",
        body: mounting_without_the_right_to_is_refused,
    },
    Test {
        name: "a_bind_is_remounted_read_only_and_says_so",
        body: a_bind_is_remounted_read_only_and_says_so,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "mounted_in_namespace",
        run: mounted_in_namespace,
    },
    Part {
        name: "remounted_with_options",
        run: remounted_with_options,
    },
    Part {
        name: "mounting_refused",
        run: mounting_refused,
    },
    Part {
        name: "remounted_read_only",
        run: remounted_read_only,
    },
    Part {
        name: "remounting_refused",
        run: remounting_refused,
    },
];

/// `Ok` where `answered` is, else what failed at `step`.
fn done(step: &str, answered: Result<(), Errno>) -> Result<(), String> {
    answered.map_err(|error| format!("{step}: {}", said(&error)))
}

/// Technique: state transition (mounted, bound, moved, unmounted, mounted
/// read-only, detached, unmounted twice); oracle: mount(2) -- a bind shows
/// the tree at a second place, a move takes it from the first, `MS_RDONLY`
/// refuses a write -- and umount2(2) -- `EINVAL` for a target that is no
/// mount point.
fn a_file_system_is_mounted_bound_moved_and_unmounted_in_a_namespace() -> Result<(), Failed> {
    let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .map_err(|error| said(&error))?;
    for name in ["first", "second", "moved"] {
        std::fs::create_dir(directory.path().join(name)).map_err(|error| said(&error))?;
    }
    let start = Start::bare().set(DIRECTORY, directory.path().to_string_lossy());
    ran("mounted_in_namespace", start)?.passed()
}

fn mounted_in_namespace() -> Result<(), String> {
    let directory = the_test_s_directory()?;
    let (first, second, moved) = (
        directory.join("first"),
        directory.join("second"),
        directory.join("moved"),
    );
    in_namespaces()?;
    done(
        "/ made private",
        mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        ),
    )?;
    done(
        "a tmpfs mounted",
        mount(
            "tmpfs",
            &first,
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC | MountFlags::STRICTATIME,
            c"mode=0700,size=1m",
        ),
    )?;
    std::fs::write(first.join("inside"), b"x")
        .map_err(|error| format!("written: {}", said(&error)))?;
    done("bound", mount_bind(&first, &second))?;
    check(second.join("inside").exists(), || {
        "not seen bound".to_owned()
    })?;
    done("moved", mount_move(&second, &moved))?;
    check(
        moved.join("inside").exists() && !second.join("inside").exists(),
        || "not moved".to_owned(),
    )?;
    done("unmounted", unmount(&moved, UnmountFlags::NOFOLLOW))?;
    check(!moved.join("inside").exists(), || {
        "still mounted".to_owned()
    })?;
    done(
        "mounted read-only",
        mount("tmpfs", &second, "tmpfs", MountFlags::RDONLY, ""),
    )?;
    check(std::fs::write(second.join("x"), b"x").is_err(), || {
        "written to a read-only mount".to_owned()
    })?;
    done("detached", unmount(&second, UnmountFlags::DETACH))?;
    done(
        "the first unmounted",
        unmount(&first, UnmountFlags::empty()),
    )?;
    let again = unmount(&first, UnmountFlags::empty());
    check(again == Err(Errno::INVAL), || {
        format!("unmounted twice: {again:?}")
    })
}

/// Verifies: Q-308. Technique: boundary (its files, one more; less than it
/// holds); oracle: specification (tmpfs(5), `nr_inodes=`) -- a tmpfs holds
/// the files it was given and no more, its root one of them, and a remount
/// gives it more, never less than it holds.
fn a_tmpfs_remounted_holds_what_its_new_options_say() -> Result<(), Failed> {
    let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .map_err(|error| said(&error))?;
    std::fs::create_dir(directory.path().join("room")).map_err(|error| said(&error))?;
    let start = Start::bare().set(DIRECTORY, directory.path().to_string_lossy());
    ran("remounted_with_options", start)?.passed()
}

fn remounted_with_options() -> Result<(), String> {
    let place = the_test_s_directory()?.join("room");
    let made = |name: &str| std::fs::write(place.join(name), b"").is_ok();
    in_namespaces()?;
    done(
        "/ made private",
        mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        ),
    )?;
    done(
        "a tmpfs of two files mounted",
        mount("tmpfs", &place, "tmpfs", MountFlags::empty(), "nr_inodes=2"),
    )?;
    check(made("one") && !made("two"), || {
        "not two files, its root one of them".to_owned()
    })?;
    done("remounted to three", mount_remount(&place, "nr_inodes=3"))?;
    check(made("two") && !made("three"), || {
        "not three files after the remount".to_owned()
    })?;
    let less = mount_remount(&place, "nr_inodes=2");
    check(less == Err(Errno::INVAL), || {
        format!("remounted to less than it holds: {less:?}")
    })?;
    done("unmounted", unmount(&place, UnmountFlags::empty()))
}

/// Technique: partition (each call, without `CAP_SYS_ADMIN`; a path with a
/// NUL); oracle: mount(2) and umount2(2) -- `EPERM` without the capability
/// -- and the path's contract that a NUL inside is `EINVAL` before the
/// kernel is asked.
fn mounting_without_the_right_to_is_refused() -> Result<(), Failed> {
    // In a process that dropped every capability, as the build sandbox
    // leaves its programs.
    let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .map_err(|error| said(&error))?;
    let start = Start::bare().set(DIRECTORY, directory.path().to_string_lossy());
    ran("mounting_refused", start)?.passed()?;
    assert_eq!(
        mount("tmpfs", "/no\0where", "tmpfs", MountFlags::empty(), ""),
        Err(Errno::INVAL)
    );
    Ok(())
}

fn mounting_refused() -> Result<(), String> {
    let place = the_test_s_directory()?;
    without_capabilities()?;
    for (call, answered) in [
        (
            "mount",
            mount("tmpfs", &place, "tmpfs", MountFlags::empty(), ""),
        ),
        ("mount_bind", mount_bind(&place, &place)),
        ("mount_move", mount_move(&place, &place)),
        (
            "mount_change",
            mount_change(&place, MountPropagationFlags::PRIVATE),
        ),
        ("mount_remount", mount_remount(&place, "")),
        ("unmount", unmount(&place, UnmountFlags::empty())),
    ] {
        check(answered == Err(Errno::PERM), || {
            format!("{call}: {answered:?}")
        })?;
    }
    Ok(())
}

/// Technique: state transition (bound, remounted read-only), then
/// partition (without `CAP_SYS_ADMIN`); oracle: mount(2) -- a bind
/// remounted read-only refuses a write through it and says so in
/// `statvfs`'s flags, while its source stays writable, and a process
/// without the right to remount is refused (`EPERM`).
fn a_bind_is_remounted_read_only_and_says_so() -> Result<(), Failed> {
    let directory = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
        "CARGO_TARGET_TMPDIR"
    ))
    .map_err(|error| said(&error))?;
    for name in ["source", "target"] {
        std::fs::create_dir(directory.path().join(name)).map_err(|error| said(&error))?;
    }
    let start = || Start::bare().set(DIRECTORY, directory.path().to_string_lossy());
    ran("remounted_read_only", start())?.passed()?;
    ran("remounting_refused", start())?.passed()
}

fn remounted_read_only() -> Result<(), String> {
    let directory = the_test_s_directory()?;
    let (source, target) = (directory.join("source"), directory.join("target"));
    in_namespaces()?;
    done(
        "/ made private",
        mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        ),
    )?;
    done("bound", mount_bind(&source, &target))?;
    let flags = MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV;
    done("remounted read-only", mount_remount_bind(&target, flags))?;
    check(std::fs::write(target.join("x"), b"x").is_err(), || {
        "written through a read-only bind".to_owned()
    })?;
    check(std::fs::write(source.join("x"), b"x").is_ok(), || {
        "the source not written".to_owned()
    })?;
    check(
        atomos_syscall::fs::statvfs(&target).is_ok_and(|room| room.f_flag.contains(flags)),
        || "the bind's flags not said".to_owned(),
    )?;
    check(
        atomos_syscall::fs::statvfs(&source)
            .is_ok_and(|room| !room.f_flag.contains(MountFlags::RDONLY)),
        || "the source said read-only".to_owned(),
    )
}

fn remounting_refused() -> Result<(), String> {
    let directory = the_test_s_directory()?;
    without_capabilities()?;
    let target = directory.join("target");
    let answered = mount_remount_bind(&target, MountFlags::RDONLY);
    check(answered == Err(Errno::PERM), || {
        format!("mount_remount_bind: {answered:?}")
    })
}
