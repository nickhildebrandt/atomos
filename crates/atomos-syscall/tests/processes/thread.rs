// SPDX-License-Identifier: Apache-2.0

//! `atomos_syscall::thread` in a process of its own: namespaces left,
//! capabilities taken out, the bounding set lowered, `no_new_privs` set, the
//! thread named and the groups left -- each asked of a child, whose one
//! thread the kernel lets leave its namespaces, and whose changes end with
//! it.

use atomos_error::said;
use atomos_syscall::process::{Gid, Uid, getegid, geteuid, getgid, getpid, getuid};
use atomos_syscall::thread::{
    CapabilitySet, CapabilitySets, capabilities, gettid, give_up_capabilities, no_new_privs,
    remove_capability_from_bounding_set, set_capabilities, set_identity, set_name,
    set_no_new_privs, setgroups,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::{UnshareFlags, unshare};
use atomos_test_harness::Failed;

use crate::{Part, Start, Test, check, ran, wire};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_user_namespace_makes_the_thread_root_with_every_capability_in_it",
        body: a_user_namespace_makes_the_thread_root_with_every_capability_in_it,
    },
    Test {
        name: "capabilities_are_taken_out_and_never_put_back",
        body: capabilities_are_taken_out_and_never_put_back,
    },
    Test {
        name: "the_bounding_set_loses_one_capability_at_a_time",
        body: the_bounding_set_loses_one_capability_at_a_time,
    },
    Test {
        name: "capabilities_given_up_leave_every_set_and_the_bounding_set_empty",
        body: capabilities_given_up_leave_every_set_and_the_bounding_set_empty,
    },
    Test {
        name: "capabilities_given_up_without_setpcap_leave_the_bounding_set",
        body: capabilities_given_up_without_setpcap_leave_the_bounding_set,
    },
    Test {
        name: "no_new_privileges_once_set_stays_set",
        body: no_new_privileges_once_set_stays_set,
    },
    Test {
        name: "a_thread_s_name_is_what_proc_shows",
        body: a_thread_s_name_is_what_proc_shows,
    },
    Test {
        name: "the_groups_are_left_only_with_the_right_to",
        body: the_groups_are_left_only_with_the_right_to,
    },
    Test {
        name: "a_thread_s_id_is_its_own_and_the_first_s_the_process_s",
        body: a_thread_s_id_is_its_own_and_the_first_s_the_process_s,
    },
    Test {
        name: "an_identity_is_taken_only_where_it_may_be",
        body: an_identity_is_taken_only_where_it_may_be,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "namespace_root",
        run: namespace_root,
    },
    Part {
        name: "capabilities_taken",
        run: capabilities_taken,
    },
    Part {
        name: "bounding_set_lowered",
        run: bounding_set_lowered,
    },
    Part {
        name: "capabilities_given_up",
        run: capabilities_given_up,
    },
    Part {
        name: "given_up_without_setpcap",
        run: given_up_without_setpcap,
    },
    Part {
        name: "no_new_privs_set",
        run: no_new_privs_set,
    },
    Part {
        name: "named",
        run: named,
    },
    Part {
        name: "groups_left",
        run: groups_left,
    },
    Part {
        name: "groups_kept_in_namespace",
        run: groups_kept_in_namespace,
    },
    Part {
        name: "first_thread_id",
        run: first_thread_id,
    },
    Part {
        name: "identity_taken_again",
        run: identity_taken_again,
    },
    Part {
        name: "identity_not_mapped",
        run: identity_not_mapped,
    },
];

/// A test's namespaces: this process -- a child, with no other thread --
/// given a user namespace in which it is root, mapped to its user and
/// group, and a mount namespace of its own; why not, where it was not.
///
/// # Errors
///
/// The call or the write that failed.
pub(crate) fn in_namespaces() -> Result<(), String> {
    let (user, group) = (geteuid().as_raw(), getegid().as_raw());
    unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
        .map_err(|error| format!("namespaces of its own: {}", said(&error)))?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("0 {user} 1")),
        ("/proc/self/gid_map", format!("0 {group} 1")),
    ] {
        std::fs::write(file, written).map_err(|error| format!("{file}: {}", said(&error)))?;
    }
    Ok(())
}

/// A test's process without a capability left: every capability given up
/// by the one way, [`give_up_capabilities`]; why not, where it was not.
///
/// # Errors
///
/// What the kernel answered.
pub(crate) fn without_capabilities() -> Result<(), String> {
    give_up_capabilities().map_err(|error| format!("every capability given up: {}", said(&error)))
}

/// The capabilities held, or why not.
fn capabilities_held() -> Result<CapabilitySets, String> {
    capabilities().map_err(|error| format!("the capabilities: {}", said(&error)))
}

/// The thread's bounding set, as proc(5)'s `CapBnd` line of
/// `/proc/self/status` says it, or why not.
fn bounding() -> Result<CapabilitySet, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("/proc/self/status: {}", said(&error)))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapBnd:"))
        .and_then(|bits| u64::from_str_radix(bits.trim(), 16).ok())
        .map(CapabilitySet::from_bits_retain)
        .ok_or_else(|| format!("no bounding set: {status}"))
}

/// The loopback of the thread's network namespace brought up, which takes
/// `CAP_NET_ADMIN` there (rtnetlink(7)) -- in a namespace of its own, the
/// loopback is the first card; why not, where it was refused.
fn loopback_brought_up() -> Result<(), String> {
    let up = libc::IFF_UP.cast_unsigned();
    wire::new_link(0, &wire::link_message(1, up, up))
}

/// Technique: state transition (a process entering a user namespace of
/// its own); oracle: `user_namespaces(7)` -- the first process of a new user
/// namespace holds every capability in it -- and the `uid_map` that makes
/// its user root there.
fn a_user_namespace_makes_the_thread_root_with_every_capability_in_it() -> Result<(), Failed> {
    ran("namespace_root", Start::bare())?.passed()
}

fn namespace_root() -> Result<(), String> {
    in_namespaces()?;
    check(geteuid().is_root(), || {
        format!("user {} in the namespace", geteuid().as_raw())
    })?;
    let held = capabilities_held()?;
    check(
        held.effective
            .contains(CapabilitySet::SYS_ADMIN | CapabilitySet::NET_ADMIN)
            && held.permitted == held.effective,
        || format!("{held:?}"),
    )
}

/// Technique: state transition (held, taken out, asked back); oracle:
/// capset(2) and capabilities(7) -- a capability is added to the permitted
/// set only where it is already held there, `EPERM` otherwise.
fn capabilities_are_taken_out_and_never_put_back() -> Result<(), Failed> {
    ran("capabilities_taken", Start::bare())?.passed()
}

fn capabilities_taken() -> Result<(), String> {
    let taken = CapabilitySet::SYS_ADMIN | CapabilitySet::BPF;
    in_namespaces()?;
    let before = capabilities_held()?;
    set_capabilities(CapabilitySets {
        effective: before.effective - taken,
        permitted: before.permitted - taken,
        inheritable: before.inheritable,
    })
    .map_err(|error| format!("taken out: {}", said(&error)))?;
    let now = capabilities_held()?;
    check(
        !now.effective.intersects(taken) && !now.permitted.intersects(taken),
        || format!("still held: {now:?}"),
    )?;
    // Put back, it is refused: it is no longer permitted.
    let back = set_capabilities(before);
    check(back == Err(Errno::PERM), || format!("put back: {back:?}"))
}

/// Technique: boundary (one capability, two, none) and state transition
/// (with `CAP_SETPCAP`, then without any); oracle: prctl(2)'s
/// `PR_CAPBSET_DROP` -- `EPERM` without `CAP_SETPCAP` -- proc(5)'s `CapBnd`
/// line, and the function's contract that a set of other than one
/// capability is `EINVAL` before the kernel is asked.
fn the_bounding_set_loses_one_capability_at_a_time() -> Result<(), Failed> {
    ran("bounding_set_lowered", Start::bare())?.passed()
}

fn bounding_set_lowered() -> Result<(), String> {
    in_namespaces()?;
    remove_capability_from_bounding_set(CapabilitySet::SYS_MODULE)
        .map_err(|error| format!("CAP_SYS_MODULE dropped: {}", said(&error)))?;
    let bounding = bounding()?;
    check(!bounding.contains(CapabilitySet::SYS_MODULE), || {
        format!("CAP_SYS_MODULE still bounds: {bounding:?}")
    })?;
    for refused in [
        CapabilitySet::SYS_ADMIN | CapabilitySet::BPF,
        CapabilitySet::empty(),
    ] {
        let answered = remove_capability_from_bounding_set(refused);
        check(answered == Err(Errno::INVAL), || {
            format!("{refused:?}: {answered:?}")
        })?;
    }
    without_capabilities()?;
    let answered = remove_capability_from_bounding_set(CapabilitySet::SYS_TIME);
    check(answered == Err(Errno::PERM), || {
        format!("without CAP_SETPCAP: {answered:?}")
    })
}

/// Technique: state transition (every capability held in a user namespace
/// of its own, then given up); oracle: capabilities(7) -- the three sets and
/// the bounding set empty -- and rtnetlink(7): bringing the loopback up,
/// which takes `CAP_NET_ADMIN`, done before and refused after.
fn capabilities_given_up_leave_every_set_and_the_bounding_set_empty() -> Result<(), Failed> {
    ran("capabilities_given_up", Start::bare())?.passed()
}

fn capabilities_given_up() -> Result<(), String> {
    in_namespaces()?;
    unshare(UnshareFlags::NEWNET)
        .map_err(|error| format!("a network of its own: {}", said(&error)))?;
    loopback_brought_up()?;
    without_capabilities()?;
    let now = capabilities_held()?;
    check(
        now.effective.is_empty() && now.permitted.is_empty() && now.inheritable.is_empty(),
        || format!("still held: {now:?}"),
    )?;
    let bounding = bounding()?;
    check(bounding.is_empty(), || {
        format!("still bounds: {bounding:?}")
    })?;
    check(loopback_brought_up().is_err(), || {
        "the loopback brought up with every capability given up".to_owned()
    })
}

/// Technique: partition (given up with `CAP_SETPCAP` put aside); oracle:
/// prctl(2)'s `PR_CAPBSET_DROP`, which takes `CAP_SETPCAP` -- every set
/// emptied, the bounding set left as it was.
fn capabilities_given_up_without_setpcap_leave_the_bounding_set() -> Result<(), Failed> {
    ran("given_up_without_setpcap", Start::bare())?.passed()
}

fn given_up_without_setpcap() -> Result<(), String> {
    in_namespaces()?;
    let held = capabilities_held()?;
    let before = bounding()?;
    check(before.contains(CapabilitySet::SYS_ADMIN), || {
        format!("bounded before: {before:?}")
    })?;
    set_capabilities(CapabilitySets {
        effective: held.effective - CapabilitySet::SETPCAP,
        ..held
    })
    .map_err(|error| format!("CAP_SETPCAP put aside: {}", said(&error)))?;
    without_capabilities()?;
    let now = capabilities_held()?;
    check(now.effective.is_empty() && now.permitted.is_empty(), || {
        format!("still held: {now:?}")
    })?;
    let after = bounding()?;
    check(after == before, || {
        format!("the bounding set {before:?} became {after:?}")
    })
}

/// Technique: state transition (clear, set, asked clear again); oracle:
/// prctl(2)'s `PR_SET_NO_NEW_PRIVS` -- once set it cannot be unset, `EINVAL`
/// for a nought.
fn no_new_privileges_once_set_stays_set() -> Result<(), Failed> {
    ran("no_new_privs_set", Start::bare())?.passed()
}

fn no_new_privs_set() -> Result<(), String> {
    let before = no_new_privs();
    check(before == Ok(false), || format!("before: {before:?}"))?;
    set_no_new_privs(true).map_err(|error| format!("set: {}", said(&error)))?;
    let after = no_new_privs();
    check(after == Ok(true), || format!("after: {after:?}"))?;
    let cleared = set_no_new_privs(false);
    check(cleared == Err(Errno::INVAL), || {
        format!("cleared: {cleared:?}")
    })
}

/// Technique: boundary (a name past the 15 bytes the kernel keeps);
/// oracle: prctl(2)'s `PR_SET_NAME` -- cut to 16 bytes with the NUL -- and
/// proc(5)'s `comm`, which shows it with a newline.
fn a_thread_s_name_is_what_proc_shows() -> Result<(), Failed> {
    ran("named", Start::bare())?.passed()
}

fn named() -> Result<(), String> {
    set_name(c"atomos-syscall-named").map_err(|error| format!("named: {}", said(&error)))?;
    let name = std::fs::read_to_string("/proc/thread-self/comm")
        .map_err(|error| format!("its comm: {}", said(&error)))?;
    check(name == "atomos-syscall-\n", || format!("named {name:?}"))
}

/// Technique: partition (root of the machine, any other user, root of a
/// user namespace whose `setgroups` is denied); oracle: setgroups(2) --
/// `EPERM` without `CAP_SETGID` -- and `user_namespaces(7)` -- `EPERM` once
/// `/proc/<pid>/setgroups` says `deny`.
fn the_groups_are_left_only_with_the_right_to() -> Result<(), Failed> {
    // Root on the machine may leave its groups; anybody else, and root
    // of a user namespace whose `setgroups` is denied, may not.
    ran("groups_left", Start::bare())?.passed()?;
    ran("groups_kept_in_namespace", Start::bare())?.passed()
}

fn groups_left() -> Result<(), String> {
    // The child's user is the test's: an `execve` keeps it.
    let expected = if geteuid().is_root() {
        Ok(())
    } else {
        Err(Errno::PERM)
    };
    let left = setgroups(&[]);
    check(left == expected, || format!("{left:?}, not {expected:?}"))
}

fn groups_kept_in_namespace() -> Result<(), String> {
    in_namespaces()?;
    let left = setgroups(&[getegid()]);
    check(left == Err(Errno::PERM), || format!("{left:?}"))
}

/// Technique: partition (two threads of a process; the one thread of
/// another); oracle: gettid(2) -- each thread its own ID, and the thread
/// of a process with one the process's ID.
fn a_thread_s_id_is_its_own_and_the_first_s_the_process_s() -> Result<(), Failed> {
    let main = gettid().map_err(|error| format!("its ID: {}", said(&error)))?;
    let other = std::thread::spawn(gettid)
        .join()
        .map_err(|_| "the thread did not end")?
        .map_err(|error| format!("its ID: {}", said(&error)))?;
    assert_ne!(main, other);
    ran("first_thread_id", Start::bare())?.passed()
}

fn first_thread_id() -> Result<(), String> {
    let (thread, process) = (gettid(), getpid());
    check(thread == process, || format!("{thread:?} of {process:?}"))
}

/// Technique: state transition (a child takes its own IDs again, which
/// needs no right) and boundary (root of a user namespace that maps its one
/// ID asks for an ID the namespace does not map); oracle: setresuid(2) and
/// setresgid(2) -- getuid, geteuid and getgid after, and `EINVAL` for an ID
/// not mapped (crashsecrets: a root process gives its user and group up for
/// an account's, process-wide).
fn an_identity_is_taken_only_where_it_may_be() -> Result<(), Failed> {
    ran("identity_taken_again", Start::bare())?.passed()?;
    ran("identity_not_mapped", Start::bare())?.passed()
}

fn identity_taken_again() -> Result<(), String> {
    let (user, group) = (getuid(), getgid());
    set_identity(
        Uid::of_account(user.as_raw()),
        Gid::of_account(group.as_raw()),
    )
    .map_err(|error| format!("its own IDs taken again: {}", said(&error)))?;
    check(
        getuid() == user && geteuid() == user && getgid() == group,
        || format!("{:?} {:?} {:?}", getuid(), geteuid(), getgid()),
    )
}

fn identity_not_mapped() -> Result<(), String> {
    in_namespaces()?;
    let taken = set_identity(Uid::of_account(1), Gid::of_account(1));
    check(taken == Err(Errno::INVAL) && getuid().is_root(), || {
        format!("{taken:?}, user {}", getuid().as_raw())
    })
}
