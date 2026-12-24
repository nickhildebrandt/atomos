// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::mount` in a process of its own: file systems mounted,
//! bound, moved and unmounted in a mount namespace of the child's, and the
//! same refused to a child without a capability.

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;

use atomos_error::said;
use atomos_syscall::fs::{CWD, Mode, OFlags};
use atomos_syscall::io::take_inherited;
use atomos_syscall::mount::{
    MountAttributes, MountFlags, MountPropagationFlags, UnmountFlags, fsconfig_create,
    fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen, mount, mount_bind, mount_change,
    mount_move, mount_remount, mount_remount_bind, move_mount_attach, unmount,
};
use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg};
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
    Test {
        name: "a_file_system_made_from_its_context_is_detached_until_attached",
        body: a_file_system_made_from_its_context_is_detached_until_attached,
    },
    Test {
        name: "what_the_file_system_does_not_know_is_refused",
        body: what_the_file_system_does_not_know_is_refused,
    },
    Test {
        name: "mounting_by_a_context_without_the_right_to_is_refused",
        body: mounting_by_a_context_without_the_right_to_is_refused,
    },
    Test {
        name: "a_mount_made_in_one_user_namespace_is_attached_in_another",
        body: a_mount_made_in_one_user_namespace_is_attached_in_another,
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
    Part {
        name: "made_from_a_context",
        run: made_from_a_context,
    },
    Part {
        name: "unknown_to_the_file_system",
        run: unknown_to_the_file_system,
    },
    Part {
        name: "context_mounting_refused",
        run: context_mounting_refused,
    },
    Part {
        name: "mount_handed",
        run: mount_handed,
    },
    Part {
        name: "mount_attached",
        run: mount_attached,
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
    let directory = tempfile::tempdir().map_err(|error| said(&error))?;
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
    let directory = tempfile::tempdir().map_err(|error| said(&error))?;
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
    let directory = tempfile::tempdir().map_err(|error| said(&error))?;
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
    let directory = tempfile::tempdir().map_err(|error| said(&error))?;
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

/// A tmpfs of a mebibyte made by its context and mounted detached with
/// `attributes`.
fn context_tmpfs(attributes: MountAttributes) -> Result<OwnedFd, String> {
    let context = fsopen("tmpfs").map_err(|error| format!("fsopen: {}", said(&error)))?;
    done("its size", fsconfig_set_string(&context, "size", "1m"))?;
    done("made", fsconfig_create(&context))?;
    fsmount(&context, attributes).map_err(|error| format!("fsmount: {}", said(&error)))
}

/// Whether `contents` was written to a new file `name` in `directory`.
fn written_beneath(directory: &OwnedFd, name: &str, contents: &[u8]) -> bool {
    atomos_syscall::fs::openat(
        directory,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        Mode::from_raw_mode(0o600),
    )
    .is_ok_and(|file| std::fs::File::from(file).write_all(contents).is_ok())
}

/// What the file `name` in `directory` holds, read through it.
fn read_beneath(directory: &OwnedFd, name: &str) -> Option<Vec<u8>> {
    let file = atomos_syscall::fs::openat(directory, name, OFlags::RDONLY, Mode::empty()).ok()?;
    let mut contents = Vec::new();
    std::fs::File::from(file).read_to_end(&mut contents).ok()?;
    Some(contents)
}

/// The one stream the test handed its child at descriptor 3, as systemd
/// hands a socket.
fn handed_stream() -> Result<UnixStream, String> {
    let mut inherited = take_inherited(&[]).map_err(|error| said(&error))?;
    let mut listening = inherited.listening();
    check(listening.len() == 1, || {
        format!("{} descriptors handed, not one", listening.len())
    })?;
    listening
        .pop()
        .map(|(_, stream)| UnixStream::from(stream))
        .ok_or_else(|| "nothing handed".to_owned())
}

/// Technique: state transition (made, reached through its descriptor
/// alone, attached in the child's tree, refused where the target is of
/// another namespace's tree); oracle: fsopen(2), fsmount(2) and
/// `move_mount(2)` -- a detached mount is in no tree until it is moved, a
/// target in another mount namespace is `EINVAL`, an absolute target
/// ignores the directory, and `MOUNT_ATTR_RDONLY` refuses a write with
/// `EROFS`.
///
/// Verifies: decision 0334 (a view is mounted detached and attached where
/// the app's helper names).
fn a_file_system_made_from_its_context_is_detached_until_attached() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| said(&error))?;
    for name in ["attached", "working", "read-only"] {
        std::fs::create_dir(directory.path().join(name)).map_err(|error| said(&error))?;
    }
    let start = Start::bare().set(DIRECTORY, directory.path().to_string_lossy());
    ran("made_from_a_context", start)?.passed()?;
    // The mounts were the child's namespace's alone.
    if directory.path().join("attached/inside").exists() {
        return Err("the child's mount is seen outside its namespace".into());
    }
    Ok(())
}

fn made_from_a_context() -> Result<(), String> {
    let directory = the_test_s_directory()?;
    let (attached, working, read_only) = (
        directory.join("attached"),
        directory.join("working"),
        directory.join("read-only"),
    );
    // Opened before the namespace is made: a place in another namespace's
    // tree than the child's, which `move_mount(2)` refuses.
    let outside = std::fs::File::open(&directory).map_err(|error| said(&error))?;
    in_namespaces()?;
    let place = std::fs::File::open(&directory).map_err(|error| said(&error))?;
    let mount =
        context_tmpfs(MountAttributes::NOSUID | MountAttributes::NODEV | MountAttributes::NOEXEC)?;
    // Reached through its descriptor alone, in no tree.
    check(
        written_beneath(&mount, "inside", b"made")
            && read_beneath(&mount, "inside").as_deref() == Some(b"made".as_slice()),
        || "not reached through its descriptor".to_owned(),
    )?;
    check(!attached.join("inside").exists(), || {
        "in a tree before it was attached".to_owned()
    })?;
    let elsewhere = move_mount_attach(&mount, &outside, "attached");
    check(elsewhere == Err(Errno::INVAL), || {
        format!("attached in another namespace's tree: {elsewhere:?}")
    })?;
    done("attached", move_mount_attach(&mount, &place, "attached"))?;
    check(
        std::fs::read(attached.join("inside")).ok().as_deref() == Some(b"made".as_slice()),
        || "not seen where it was attached".to_owned(),
    )?;
    // The working directory, carried into the namespace by unshare(2)
    // with the rest of the tree.
    std::env::set_current_dir(&directory).map_err(|error| said(&error))?;
    let mount = context_tmpfs(MountAttributes::empty())?;
    check(written_beneath(&mount, "here", b"working"), || {
        "not written".to_owned()
    })?;
    done(
        "attached beneath the working directory",
        move_mount_attach(&mount, CWD, "working"),
    )?;
    check(
        std::fs::read(working.join("here")).ok().as_deref() == Some(b"working".as_slice()),
        || "not seen beneath the working directory".to_owned(),
    )?;
    // An absolute target: the directory, of the other namespace's tree, is
    // not consulted.
    let mount = context_tmpfs(MountAttributes::RDONLY)?;
    done(
        "attached by an absolute path",
        move_mount_attach(&mount, &outside, &read_only),
    )?;
    let refused = std::fs::write(read_only.join("file"), b"x");
    check(
        refused
            .as_ref()
            .is_err_and(|error| error.raw_os_error() == Some(libc::EROFS)),
        || format!("written to a read-only mount: {refused:?}"),
    )
}

/// Technique: partition (a file system the kernel does not know; an option
/// it does not know, a flag, a string option set as a flag, a flag it does
/// not know); oracle: fsopen(2) -- `ENODEV` -- and fsconfig(2) -- `EINVAL`
/// for what the file system does not take.
fn what_the_file_system_does_not_know_is_refused() -> Result<(), Failed> {
    ran("unknown_to_the_file_system", Start::bare())?.passed()
}

fn unknown_to_the_file_system() -> Result<(), String> {
    in_namespaces()?;
    let unknown = fsopen("no-such-fs").map(drop);
    check(unknown == Err(Errno::NODEV), || {
        format!("an unknown file system: {unknown:?}")
    })?;
    let context = fsopen("tmpfs").map_err(|error| format!("fsopen: {}", said(&error)))?;
    for (what, answered, expected) in [
        (
            "an unknown option",
            fsconfig_set_string(&context, "no-such-option", "1"),
            Err(Errno::INVAL),
        ),
        // A flag tmpfs takes, unprivileged as here.
        ("a flag", fsconfig_set_flag(&context, "inode64"), Ok(())),
        // An option that takes a string is no flag.
        (
            "a string option as a flag",
            fsconfig_set_flag(&context, "size"),
            Err(Errno::INVAL),
        ),
        (
            "an unknown flag",
            fsconfig_set_flag(&context, "no-such-flag"),
            Err(Errno::INVAL),
        ),
    ] {
        check(answered == expected, || format!("{what}: {answered:?}"))?;
    }
    Ok(())
}

/// Technique: partition (each call, without `CAP_SYS_ADMIN`; attributes
/// this crate does not name); oracle: fsopen(2), fsmount(2) and
/// `move_mount(2)` -- `EPERM` without the capability -- and the function's
/// contract that an attribute it does not name is `EINVAL` before the
/// kernel is asked.
fn mounting_by_a_context_without_the_right_to_is_refused() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| said(&error))?;
    let start = Start::bare().set(DIRECTORY, directory.path().to_string_lossy());
    ran("context_mounting_refused", start)?.passed()
}

fn context_mounting_refused() -> Result<(), String> {
    // Attributes this crate does not name -- an ID-mapped mount, which
    // asks for a user namespace's descriptor this call does not take --
    // are refused before the kernel is asked: it would refuse the process
    // without a capability for want of the right to.
    let idmapped = MountAttributes::from_bits_retain(0x0010_0000);
    let file = std::fs::File::open(the_test_s_directory()?).map_err(|error| said(&error))?;
    without_capabilities()?;
    for (call, answered, expected) in [
        ("fsopen", fsopen("tmpfs").map(drop), Errno::PERM),
        (
            "fsmount",
            fsmount(&file, MountAttributes::RDONLY).map(drop),
            Errno::PERM,
        ),
        (
            "fsmount of an attribute not named",
            fsmount(&file, idmapped).map(drop),
            Errno::INVAL,
        ),
        (
            "move_mount",
            move_mount_attach(&file, &file, "x"),
            Errno::PERM,
        ),
    ] {
        check(answered == Err(expected), || {
            format!("{call}: {answered:?}")
        })?;
    }
    Ok(())
}

/// Technique: state transition (made in one namespace, handed over a Unix
/// socket, attached in a sibling's); oracle: fsmount(2) and `move_mount(2)`
/// -- a detached mount is a descriptor any process that holds it may
/// attach in its own tree -- as the store makes a view in a namespace of
/// its own and an app's sandbox attaches it (decision 0334).
fn a_mount_made_in_one_user_namespace_is_attached_in_another() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| said(&error))?;
    std::fs::create_dir(directory.path().join("attached")).map_err(|error| said(&error))?;
    let (store, sandbox) = UnixStream::pair().map_err(|error| said(&error))?;
    ran("mount_handed", handing(&store, directory.path()))?.passed()?;
    ran("mount_attached", handing(&sandbox, directory.path()))?.passed()?;
    if directory.path().join("attached/inside").exists() {
        return Err("the sandbox's mount is seen outside its namespace".into());
    }
    Ok(())
}

/// How a child is started with `stream` at descriptor 3, as systemd hands
/// a socket, and the test's `directory`.
fn handing<'a>(stream: &'a UnixStream, directory: &std::path::Path) -> Start<'a> {
    let mut start = Start::bare()
        .with(stream.as_fd(), 3)
        .set("LISTEN_FDS", "1")
        .set(DIRECTORY, directory.to_string_lossy());
    start.as_systemd_starts = true;
    start
}

fn mount_handed() -> Result<(), String> {
    let store = handed_stream()?;
    in_namespaces()?;
    let mount = context_tmpfs(MountAttributes::NOSUID | MountAttributes::NODEV)?;
    check(written_beneath(&mount, "inside", b"handed"), || {
        "not written".to_owned()
    })?;
    let sent = sendmsg(&store, b"m", &[mount.as_fd()], SendFlags::empty());
    check(sent == Ok(1), || format!("not handed: {sent:?}"))
}

fn mount_attached() -> Result<(), String> {
    let sandbox = handed_stream()?;
    let directory = the_test_s_directory()?;
    in_namespaces()?;
    // Opened in the sandbox's own tree, where it attaches.
    let place = std::fs::File::open(&directory).map_err(|error| said(&error))?;
    let mut byte = [0_u8; 1];
    let received = recvmsg(&sandbox, &mut byte, RecvFlags::empty())
        .map_err(|error| format!("recvmsg: {}", said(&error)))?;
    check(
        received.length == 1 && received.descriptors.len() == 1,
        || format!("received {received:?}"),
    )?;
    let mount = received
        .descriptors
        .first()
        .ok_or_else(|| "no descriptor".to_owned())?;
    done("attached", move_mount_attach(mount, &place, "attached"))?;
    check(
        std::fs::read(directory.join("attached/inside"))
            .ok()
            .as_deref()
            == Some(b"handed".as_slice()),
        || "not seen where it was attached".to_owned(),
    )
}
