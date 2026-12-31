// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::thread` in a process of its own: namespaces left,
//! capabilities taken out, the bounding set lowered, `no_new_privs` set, the
//! thread named and the groups left -- each asked of a child, whose one
//! thread the kernel lets leave its namespaces, and whose changes end with
//! it.

use atomos_error::said;
use atomos_syscall::process::{getegid, geteuid, getpid};
use atomos_syscall::seccomp::{Action, seccomp_set_mode_filter};
use atomos_syscall::thread::{
    CapabilitySet, CapabilitySets, capabilities, gettid, give_up_capabilities, no_new_privs,
    remove_capability_from_bounding_set, set_capabilities, set_effective_capabilities, set_name,
    set_no_new_privs, setgroups,
};
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::{UnshareFlags, unshare};
use atomos_test_harness::Failed;

use crate::seccomp::answering;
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
        name: "the_effective_set_is_emptied_and_raised_again_within_the_permitted_one",
        body: the_effective_set_is_emptied_and_raised_again_within_the_permitted_one,
    },
    Test {
        name: "a_capability_not_permitted_is_refused_effective_and_nothing_changes",
        body: a_capability_not_permitted_is_refused_effective_and_nothing_changes,
    },
    Test {
        name: "an_effective_set_already_as_asked_is_left_without_a_capset",
        body: an_effective_set_already_as_asked_is_left_without_a_capset,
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
        name: "capabilities_given_up_by_a_thread_that_holds_none_make_no_capset",
        body: capabilities_given_up_by_a_thread_that_holds_none_make_no_capset,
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
        name: "effective_lowered_and_raised",
        run: effective_lowered_and_raised,
    },
    Part {
        name: "effective_not_permitted",
        run: effective_not_permitted,
    },
    Part {
        name: "effective_unchanged",
        run: effective_unchanged,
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
        name: "given_up_holding_none",
        run: given_up_holding_none,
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

/// A test's process without a capability left: every one given up by the
/// one way, [`give_up_capabilities`]; why not, where they were not.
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

/// The thread's bounding set, as `/proc/self/status` says it (its `CapBnd`
/// line, proc(5)); why not, where it says none.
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
/// `CAP_NET_ADMIN` there (rtnetlink(7)): in a namespace of its own, the
/// loopback is the first card. Why not, where it was not.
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

#[expect(
    clippy::disallowed_methods,
    reason = "the call's own tests, each in a child of its own: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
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

/// The effective set made `effective` by the one way,
/// [`set_effective_capabilities`]; why not, where it was not.
#[expect(
    clippy::disallowed_methods,
    reason = "the tests of set_effective_capabilities, each in a child of its own (ci/owners.tsv)"
)]
fn made_effective(effective: CapabilitySet) -> Result<(), Errno> {
    set_effective_capabilities(effective)
}

/// Verifies: REQ-PERM-292. Technique: state-transition. Oracle: specification.
///
/// Every capability of a user namespace effective, none, then one raised
/// again: capget(2) -- the effective set as asked each time, the permitted
/// and inheritable sets as they were -- and capabilities(7): a capability
/// the permitted set holds may be made effective again.
fn the_effective_set_is_emptied_and_raised_again_within_the_permitted_one() -> Result<(), Failed> {
    ran("effective_lowered_and_raised", Start::bare())?.passed()
}

fn effective_lowered_and_raised() -> Result<(), String> {
    in_namespaces()?;
    let before = capabilities_held()?;
    check(before.permitted.contains(CapabilitySet::SYS_ADMIN), || {
        format!("permitted before: {before:?}")
    })?;
    for effective in [CapabilitySet::empty(), CapabilitySet::SYS_ADMIN] {
        made_effective(effective).map_err(|error| format!("{effective:?}: {}", said(&error)))?;
        let now = capabilities_held()?;
        check(
            now == CapabilitySets {
                effective,
                ..before
            },
            || format!("{effective:?} asked, {now:?} held, {before:?} before"),
        )?;
    }
    Ok(())
}

/// Verifies: REQ-PERM-292. Technique: boundary. Oracle: specification.
///
/// A capability just out of the permitted set, asked beside one in it:
/// capabilities(7) and capset(2) -- only a capability of the permitted set
/// is made effective, `EPERM` otherwise -- and capget(2): the sets as they
/// were after the refusal.
fn a_capability_not_permitted_is_refused_effective_and_nothing_changes() -> Result<(), Failed> {
    ran("effective_not_permitted", Start::bare())?.passed()
}

#[expect(
    clippy::disallowed_methods,
    reason = "the call's own tests, each in a child of its own: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
fn effective_not_permitted() -> Result<(), String> {
    in_namespaces()?;
    let held = capabilities_held()?;
    set_capabilities(CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: held.permitted - CapabilitySet::BPF,
        inheritable: held.inheritable,
    })
    .map_err(|error| format!("CAP_BPF taken out: {}", said(&error)))?;
    let before = capabilities_held()?;
    let asked = made_effective(CapabilitySet::SYS_ADMIN | CapabilitySet::BPF);
    check(asked == Err(Errno::PERM), || {
        format!("CAP_BPF asked, not permitted: {asked:?}")
    })?;
    let after = capabilities_held()?;
    check(after == before, || format!("{after:?}, not {before:?}"))
}

/// Verifies: REQ-PERM-292. Technique: state-transition. Oracle: specification.
///
/// A filter that answers `capset(2)` with `ENOSYS`, then the effective set
/// asked as it is, beyond the permitted set, and otherwise: seccomp(2) --
/// the filter answers every `capset` made -- so the set asked as it is
/// answers success with no call made, a set beyond the permitted one
/// `EPERM` with no call made either, where the kernel asked would have
/// given the filter's `ENOSYS`, and a set asked otherwise the filter's
/// `ENOSYS`, the call made.
fn an_effective_set_already_as_asked_is_left_without_a_capset() -> Result<(), Failed> {
    ran("effective_unchanged", Start::bare())?.passed()
}

#[expect(
    clippy::disallowed_methods,
    reason = "the call's own tests, each in a child of its own: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
fn effective_unchanged() -> Result<(), String> {
    in_namespaces()?;
    let every = capabilities_held()?;
    set_capabilities(CapabilitySets {
        effective: every.effective - CapabilitySet::BPF,
        permitted: every.permitted - CapabilitySet::BPF,
        inheritable: every.inheritable,
    })
    .map_err(|error| format!("CAP_BPF taken out: {}", said(&error)))?;
    let held = capabilities_held()?;
    set_no_new_privs(true).map_err(|error| format!("no_new_privs: {}", said(&error)))?;
    seccomp_set_mode_filter(&answering("capset", Action::Unsupported)?)
        .map_err(|error| format!("the filter: {}", said(&error)))?;
    let unchanged = made_effective(held.effective);
    check(unchanged == Ok(()), || {
        format!("{:?} asked as held: {unchanged:?}", held.effective)
    })?;
    let beyond = made_effective(CapabilitySet::SYS_ADMIN | CapabilitySet::BPF);
    check(beyond == Err(Errno::PERM), || {
        format!("CAP_BPF asked, not permitted, before the kernel is asked: {beyond:?}")
    })?;
    let changed = made_effective(CapabilitySet::SYS_ADMIN);
    check(changed == Err(Errno::NOSYS), || {
        format!("CAP_SYS_ADMIN alone asked: {changed:?}")
    })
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
    let bounds = bounding()?;
    check(!bounds.contains(CapabilitySet::SYS_MODULE), || {
        format!("CAP_SYS_MODULE still bounds: {bounds:?}")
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
/// of its own, then given up); oracle: capabilities(7) -- the three sets
/// and the bounding set empty after, and a call that takes `CAP_NET_ADMIN`,
/// made before, refused after.
fn capabilities_given_up_leave_every_set_and_the_bounding_set_empty() -> Result<(), Failed> {
    ran("capabilities_given_up", Start::bare())?.passed()
}

fn capabilities_given_up() -> Result<(), String> {
    in_namespaces()?;
    unshare(UnshareFlags::NEWNET)
        .map_err(|error| format!("a network of its own: {}", said(&error)))?;
    loopback_brought_up().map_err(|why| format!("before: {why}"))?;
    without_capabilities()?;
    let now = capabilities_held()?;
    check(
        now.effective.is_empty() && now.permitted.is_empty() && now.inheritable.is_empty(),
        || format!("still held: {now:?}"),
    )?;
    let bounds = bounding()?;
    check(bounds.is_empty(), || format!("still bounds: {bounds:?}"))?;
    check(loopback_brought_up().is_err(), || {
        "the loopback brought up after every capability was given up".to_owned()
    })
}

/// Technique: state transition (`CAP_SETPCAP` taken out of the effective
/// set, then every capability given up); oracle: prctl(2)'s
/// `PR_CAPBSET_DROP` -- the bounding set changes only with `CAP_SETPCAP`
/// -- so every set is emptied and the bounding set is left as it was.
fn capabilities_given_up_without_setpcap_leave_the_bounding_set() -> Result<(), Failed> {
    ran("given_up_without_setpcap", Start::bare())?.passed()
}

#[expect(
    clippy::disallowed_methods,
    reason = "the call's own tests, each in a child of its own: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
fn given_up_without_setpcap() -> Result<(), String> {
    in_namespaces()?;
    let held = capabilities_held()?;
    let before = bounding()?;
    check(before.contains(CapabilitySet::SYS_ADMIN), || {
        format!("bounds before: {before:?}")
    })?;
    set_capabilities(CapabilitySets {
        effective: held.effective - CapabilitySet::SETPCAP,
        ..held
    })
    .map_err(|error| format!("CAP_SETPCAP taken out: {}", said(&error)))?;
    without_capabilities()?;
    let now = capabilities_held()?;
    check(now.effective.is_empty() && now.permitted.is_empty(), || {
        format!("still held: {now:?}")
    })?;
    let after = bounding()?;
    check(after == before, || {
        format!("bounds {after:?}, not {before:?}")
    })
}

/// Verifies: REQ-PERM-292. Technique: state-transition. Oracle: specification.
///
/// Every set emptied, whatever the process was started with (a build
/// machine's unit may give an inheritable capability), then a filter that
/// answers `capset(2)` with `ENOSYS`: every capability given up by a
/// thread that holds none answers success with no call made -- the
/// function's contract, which a unit that refuses `@privileged` relies on
/// -- where a call made would have given the filter's `ENOSYS`.
fn capabilities_given_up_by_a_thread_that_holds_none_make_no_capset() -> Result<(), Failed> {
    ran("given_up_holding_none", Start::bare())?.passed()
}

#[expect(
    clippy::disallowed_methods,
    reason = "the call's own tests, each in a child of its own: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
fn given_up_holding_none() -> Result<(), String> {
    let none = CapabilitySet::empty();
    set_capabilities(CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })
    .map_err(|error| format!("every set emptied: {}", said(&error)))?;
    set_no_new_privs(true).map_err(|error| format!("no_new_privs: {}", said(&error)))?;
    seccomp_set_mode_filter(&answering("capset", Action::Unsupported)?)
        .map_err(|error| format!("the filter: {}", said(&error)))?;
    let given_up = give_up_capabilities();
    check(given_up == Ok(()), || {
        format!("given up, holding none: {given_up:?}")
    })?;
    // The filter answers a call made: the sets set as they are.
    let set = set_capabilities(CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    });
    check(set == Err(Errno::NOSYS), || format!("set as held: {set:?}"))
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
