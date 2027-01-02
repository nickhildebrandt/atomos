// SPDX-License-Identifier: Apache-2.0

//! A crash is no way past the lock, and the lock's record is no person's
//! to reach (the security review's S3, decision 0365), held on a desktop
//! machine: the compositor killed by its person comes back as its record
//! says, and nothing of hers reaches the record, the session's seat while
//! its compositor holds it, or a new run of the session's unit.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_journal::message::compositor::{COMPOSITOR_STARTS_LOCKED, COMPOSITOR_STARTS_UNLOCKED};
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::compositor;
use super::desktop::{as_ada, instances_of, unit_property};
use super::login::logged_in;

/// What `ada` -- any program of hers -- tries on the running machine to
/// reach the lock's record or the session's seat (decision 0365), each way
/// on a line of its own with what refused it: the compositor's program's
/// mode and owner, and its bytes read; the compositor's descriptors
/// listed, its record -- at 3 in a compositor systemd started again --
/// opened anew for writing, its memory opened; systemd's descriptors
/// listed; a compositor of her own started on the session, as the
/// session's compositor is, its last line of error and its exit status;
/// the session's unit restarted, its failure reset and the unit started,
/// each with its exit status and what systemctl said; and the unit's main
/// process before all this and after it.
const REACHING_THE_RECORD: &str = "\
    pid=$(systemctl show -p MainPID --value atomos-desktop@ada.service); \
    stat -c 'program %a %U' /usr/lib/atomos/atomos-compositor; \
    echo \"read $( (cat /usr/lib/atomos/atomos-compositor > /dev/null) 2>&1)\"; \
    echo \"descriptors $( (ls /proc/$pid/fd > /dev/null) 2>&1)\"; \
    echo \"record $( (: 9<> /proc/$pid/fd/3) 2>&1)\"; \
    echo \"memory $( (: 9<> /proc/$pid/mem) 2>&1)\"; \
    echo \"manager $( (ls /proc/1/fd > /dev/null) 2>&1)\"; \
    session=$(loginctl list-sessions --no-legend --no-pager | \
        while read -r id uid user seat rest; do [ \"$seat\" = seat0 ] && echo \"$id\"; done); \
    echo \"session $session\"; runtime=$(mktemp -d); \
    second=$(XDG_SESSION_ID=$session RUNTIME_DIRECTORY=$runtime timeout 60 \
        /usr/lib/atomos/atomos-compositor --device /dev/dri/card0 2>&1); \
    echo \"second $? $(printf '%s\\n' \"$second\" | grep '^<3>' | tail -n 1)\"; \
    printf '%s\\n' \"$second\" | grep -c '^<6>\\[[a-z-]*\\] serving ' | sed 's/^/served /'; \
    rm -r \"$runtime\"; \
    for asked in restart reset-failed start; do \
        told=$(systemctl --no-ask-password \"$asked\" atomos-desktop@ada.service 2>&1); \
        echo \"$asked $? $told\"; \
    done; \
    echo \"main $pid $(systemctl show -p MainPID --value atomos-desktop@ada.service)\"";

/// No program of the person's reaches the lock's record, nor takes the
/// session's seat from its compositor while it holds it, nor begins a new
/// run of the session's unit (decision 0365), on the running machine, once
/// its compositor was started again and holds the record systemd handed it
/// at 3: the compositor's program is executable and not readable by `ada`,
/// root's; its descriptors -- the record among them -- and its memory are
/// refused to her for want of permission, and so are systemd's; a
/// compositor of her own started on the session ends without serving,
/// logind refusing it the session's control, which the session's
/// compositor holds; the unit's restart, the reset of its failure and its
/// start, by which a new run with no record would begin, are refused to
/// her; and the session's compositor serves on, never started again.
///
/// A regression net, not the proof of the change: these probes run long
/// after the compositor made itself undumpable by its own call, so the
/// descriptors and the record are refused on a readable program too, its
/// memory by Yama's `ptrace_scope` -- 1 on a machine with a desktop session
/// (`hardening:ptrace`, Q-577), under which a process attaches only to what
/// it started, or to what runs in a user namespace it holds
/// `CAP_SYS_PTRACE` in, and PID 1 started the compositor in the machine's
/// -- and
/// systemd's by its owner, root. Of these lines only the program's mode
/// and its bytes refused tell the change apart. The moment between the
/// exec and the program's first instruction, in which the record would
/// fall to her, is held open by the compositor's program tests alone
/// (`tests/program.rs`, with their breaker on a readable program).
pub(crate) fn no_program_of_hers_reaches_the_lock_s_record(port: u16, key: &Path) {
    let before = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read");
    let (_, said) = logged_in(port, key, REACHING_THE_RECORD);
    let tried = |way: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(&format!("{way} ")))
            .unwrap_or_else(|| panic!("{way} not tried: {said}"))
            .trim()
            .to_owned()
    };
    assert_eq!(tried("program"), "711 root", "{said}");
    for way in ["read", "descriptors", "record", "memory", "manager"] {
        let refused = tried(way);
        assert!(
            refused.ends_with("Permission denied"),
            "{way} was not refused for want of permission: {refused}\n{said}"
        );
    }
    assert!(!tried("session").is_empty(), "{said}");
    let second = tried("second");
    assert!(
        second.starts_with("1 <3>")
            && second.contains("give the compositor control of its session"),
        "a second compositor of hers was not refused the session's control: {second}\n{said}"
    );
    assert_eq!(tried("served"), "0", "{said}");
    // systemctl's exit status for a job refused is the LSB init scripts'
    // "insufficient privilege", 4; a call that starts no job fails with 1.
    for (asked, status, what) in [
        ("restart", 4, "restart atomos-desktop@ada.service"),
        (
            "reset-failed",
            1,
            "reset failed state of unit atomos-desktop@ada.service",
        ),
        ("start", 4, "start atomos-desktop@ada.service"),
    ] {
        assert_eq!(
            tried(asked),
            format!("{status} Failed to {what}: Access denied"),
            "the unit's {asked} was not refused her\n{said}"
        );
    }
    let main = tried("main");
    let (was, is) = main.split_once(' ').unwrap_or((&main, ""));
    assert_eq!(
        was, is,
        "the session's compositor was started again: {said}"
    );
    let after = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read again");
    for line in ["NFileDescriptorStore=1", "ActiveState=active"] {
        assert!(after.lines().any(|kept| kept == line), "{line}: {after}");
    }
    let restarts = |read: &str| {
        read.lines()
            .find(|line| line.starts_with("NRestarts="))
            .map(str::to_owned)
    };
    assert_eq!(restarts(&after), restarts(&before), "{after}");
    println!("the lock's record out of ada's reach; a second compositor of hers: {second}");
}

/// What `ada` reads of the session's unit: what systemd keeps for its
/// compositor across a restart, and how often it was started again.
const THE_UNIT_S_STORE: &str = "systemctl show -p FileDescriptorStoreMax -p NFileDescriptorStore \
     -p NRestarts -p ActiveState atomos-desktop@ada.service";

/// A crash is no way past the lock (the security review's S3), and none
/// into it either, held on the machine: systemd keeps the compositor's
/// record of its lock -- one descriptor, in the session unit's store of
/// one -- and the compositor killed by `SIGKILL`, by `ada` whose process it is,
/// is started again, takes the record back, says that it starts unlocked
/// as the session was -- an entry of [`COMPOSITOR_STARTS_UNLOCKED`] more,
/// none of [`COMPOSITOR_STARTS_LOCKED`] --, and keeps the record; the screen shows the session
/// again, not a lock's solid colour. The case of a session killed while
/// locked needs a lock client on the machine (roadmap M22.109); the
/// compositor's own tests hold it (`tests/lock.rs`).
pub(crate) fn a_killed_compositor_takes_its_lock_s_record_back(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    // The session's own picture before the kill: its top bar drawn across
    // its background, and no window, as the session opens no app at login
    // -- waited for, as the bar's clock may change.
    let before = super::desktop_shell::bar_drawn(
        machine,
        "the session's own picture before its compositor is killed",
    );
    let kept = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read");
    for line in [
        "FileDescriptorStoreMax=1",
        "NFileDescriptorStore=1",
        "ActiveState=active",
    ] {
        assert!(kept.lines().any(|kept| kept == line), "{line}: {kept}");
    }
    let restarts = |said: &str| {
        unit_property(said, "NRestarts")
            .and_then(|count| count.parse::<u32>().ok())
            .unwrap_or_else(|| panic!("no restarts said: {said}"))
    };
    let first = restarts(&kept);
    let starts = [&COMPOSITOR_STARTS_UNLOCKED, &COMPOSITOR_STARTS_LOCKED];
    let started = compositor::read_by_root(port, root, &starts)
        .unwrap_or_else(|| panic!("the compositor's journal could not be read"));
    let unlocked = instances_of(&started, &COMPOSITOR_STARTS_UNLOCKED);
    as_ada(
        port,
        key,
        "kill -KILL \"$(systemctl show -p MainPID --value atomos-desktop@ada.service)\"",
        "the compositor killed",
    );
    let again_started = compositor::awaited(
        machine,
        (port, root),
        &starts,
        Timeout::Boot.duration(),
        |entries| instances_of(entries, &COMPOSITOR_STARTS_UNLOCKED) > unlocked,
    );
    assert_eq!(
        instances_of(&again_started, &COMPOSITOR_STARTS_LOCKED),
        instances_of(&started, &COMPOSITOR_STARTS_LOCKED),
        "{}",
        compositor::Listing(&again_started)
    );
    let again = as_ada(port, key, THE_UNIT_S_STORE, "the unit's store read again");
    assert_eq!(restarts(&again), first + 1, "{again}");
    for line in ["NFileDescriptorStore=1", "ActiveState=active"] {
        assert!(again.lines().any(|kept| kept == line), "{line}: {again}");
    }
    // The session's own picture, its top bar drawn over its background by
    // the shell the session starts again for the new compositor, as before
    // -- never the one colour of a lock held by no lock screen, which is
    // the background's alone, and which a locked compositor never leaves.
    let (colour_before, share_before) = before.commonest();
    let (colour, share) = super::desktop_shell::bar_drawn(
        machine,
        "the session's own picture once its compositor was killed and is back",
    )
    .commonest();
    println!(
        "killed and back: the commonest colour {colour:?} at {share:.3} of the screen, \
         {colour_before:?} at {share_before:.3} before"
    );
}
