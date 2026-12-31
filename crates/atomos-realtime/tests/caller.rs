// SPDX-License-Identifier: Apache-2.0

//! Who may ask (`atomos_realtime::caller`): this test process, named by a
//! pidfd as the bus names a caller, judged against the files that say who
//! it is -- its control group's processes, logind's records of its person
//! and of its sessions -- written under the test's own directory.

mod common;

use std::path::Path;

use atomos_peer::{Roots, group_of};
use atomos_realtime::caller::{
    Asker, COMPOSITOR_PRIORITY, DESKTOP_SESSION, PULSE_SERVER, Refusal, SOUND_SERVER, asker,
};
use atomos_testkit_bus::peers::{own_uid, written};

use common::{desktop, own_pidfd, record};

/// Roots under `at` that say this process runs in the person's `unit`
/// group (a path from the hierarchy's root), the person's record `person`,
/// and logind's record of their desktop session `c1` on seat0, in front of
/// the machine, with no process of its own yet.
fn rooted(at: &Path, unit: &str, person: &str) -> Roots {
    std::fs::remove_dir_all(at).ok();
    let uid = own_uid();
    let written = written(at, (uid, std::process::id()), &[unit], Some("active"));
    std::fs::write(written.users.join(uid.to_string()), person).expect("the person's record");
    std::fs::write(written.sessions.join("c1"), desktop(uid, 7, "active")).expect("a record");
    Roots {
        groups: written.groups,
        users: written.users,
        sessions: written.sessions,
    }
}

/// The person at seat0's screen -- their display session `c1` --, and
/// logged in over SSH besides.
const SEATED: &str = "STATE=active\nDISPLAY=c1\nSESSIONS=4 c1\nSEATS=seat0\n";

/// The person logged in over SSH alone.
const REMOTE: &str = "STATE=active\nSESSIONS=4\n";

/// Writes logind's record of session `c1` of this process's user, opened
/// through `service`, led by `leader`, on seat0 and in the foreground
/// (`active`) or behind another, its scope holding this process.
fn in_a_session(roots: &Roots, service: &str, leader: u32, active: bool) {
    let uid = own_uid();
    let state = if active { "active" } else { "online" };
    std::fs::write(
        roots.sessions.join("c1"),
        record(uid, service, leader, state),
    )
    .expect("a record");
    let scope = roots
        .groups
        .join(format!("user.slice/user-{uid}.slice/session-c1.scope"));
    std::fs::create_dir_all(&scope).expect("a scope");
    std::fs::write(
        scope.join("cgroup.procs"),
        format!("{}\n", std::process::id()),
    )
    .expect("its processes");
}

#[test]
fn the_sound_server_of_the_person_at_a_seat_s_screen_may_ask() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    // PipeWire, and its server of PulseAudio's protocol.
    for unit in [SOUND_SERVER, PULSE_SERVER] {
        let roots = rooted(directory.path(), &group_of(uid, &unit), SEATED);
        assert_eq!(
            asker(&own_pidfd(), pid, uid, &roots).ok(),
            Some(Asker::SoundServer),
            "{unit:?}"
        );
    }
    assert_eq!(Asker::SoundServer.who(), "the sound server");
    assert_eq!(Asker::SoundServer.most_priority(), 20);
    assert_eq!(
        group_of(uid, &PULSE_SERVER),
        format!(
            "/user.slice/user-{uid}.slice/user@{uid}.service/session.slice/pipewire-pulse.service"
        )
    );
    assert_eq!(
        group_of(uid, &SOUND_SERVER),
        format!("/user.slice/user-{uid}.slice/user@{uid}.service/session.slice/pipewire.service")
    );
}

#[test]
fn the_sound_server_of_a_person_at_no_screen_is_refused_and_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    let roots = rooted(directory.path(), &group_of(uid, &SOUND_SERVER), REMOTE);
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        format!("user {uid} is at no seat's screen")
    );
    // A record of the person that cannot be read is said, not taken for
    // none.
    let record = roots.users.join(uid.to_string());
    std::fs::remove_file(&record).expect("removed");
    std::fs::create_dir(&record).expect("a directory in its place");
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert!(matches!(refused, Refusal::Untold(_)), "{refused:?}");
}

/// The person's desktop `c1` and their text console's session `c2`, both
/// on seat0.
const DESKTOP_AND_CONSOLE: &str = "STATE=active\nDISPLAY=c1\nSESSIONS=c1 c2\nSEATS=seat0\n";

/// Writes logind's record of the text console's session `c2` of `uid`'s,
/// opened by `login(1)` on seat0 at the machine, in `state`, as systemd
/// 263 writes it, and its scope, in `uid`'s slice, holding its leader.
fn at_the_console(roots: &Roots, uid: u32, state: &str) {
    std::fs::write(
        roots.sessions.join("c2"),
        format!(
            "UID={uid}\nSTATE={state}\nREMOTE=0\nCLASS=user\nSCOPE=session-c2.scope\n\
             SEAT=seat0\nSERVICE=login\nLEADER=9\n"
        ),
    )
    .expect("a record");
    let scope = roots
        .groups
        .join(format!("user.slice/user-{uid}.slice/session-c2.scope"));
    std::fs::create_dir_all(&scope).expect("a scope");
    std::fs::write(scope.join("cgroup.procs"), "9\n").expect("its processes");
}

/// The roots of [`rooted`] for this process in the person's `unit`, their
/// desktop `c1` behind another session.
fn desktop_behind(at: &Path, unit: &atomos_peer::UserUnit<'_>) -> Roots {
    let uid = own_uid();
    let roots = rooted(at, &group_of(uid, unit), DESKTOP_AND_CONSOLE);
    std::fs::write(roots.sessions.join("c1"), desktop(uid, 7, "online")).expect("a record");
    roots
}

/// The sound server of the person at a text console, their desktop behind
/// it, may ask: a session of theirs, whichever, in front of a seat is the
/// person in front (decision 0253, as the coordinator ruled on
/// 2026-12-28) -- PipeWire, and its server of PulseAudio's protocol.
#[test]
fn the_sound_server_of_the_person_at_a_text_console_may_ask_with_the_desktop_behind() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    for unit in [SOUND_SERVER, PULSE_SERVER] {
        let roots = desktop_behind(directory.path(), &unit);
        at_the_console(&roots, uid, "active");
        assert_eq!(
            asker(&own_pidfd(), pid, uid, &roots).ok(),
            Some(Asker::SoundServer),
            "{unit:?}"
        );
    }
}

/// The sound server of a person while another person's session is in
/// front of the seat, theirs behind it, is refused and said.
#[test]
fn the_sound_server_of_a_person_while_another_is_in_front_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    let roots = desktop_behind(directory.path(), &SOUND_SERVER);
    at_the_console(&roots, uid.wrapping_add(1), "active");
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        format!("user {uid} is at no seat's screen")
    );
}

/// The sound server of a person while nobody of theirs is in front of the
/// seat -- their desktop and their console both switched away from -- is
/// refused and said.
#[test]
fn the_sound_server_while_nobody_is_in_front_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    let roots = desktop_behind(directory.path(), &SOUND_SERVER);
    at_the_console(&roots, uid, "online");
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        format!("user {uid} is at no seat's screen")
    );
}

#[test]
fn anybody_else_is_refused_and_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    let other = atomos_peer::UserUnit {
        slice: "app.slice",
        name: "app-org.example.Player.service",
    };
    // WirePlumber, which asks as well and moves no sound.
    let wireplumber = atomos_peer::UserUnit {
        slice: "session.slice",
        name: "wireplumber.service",
    };
    let neither = format!(
        "process {pid} of user {uid} is neither the compositor of a session at a seat's screen \
         nor that person's sound server"
    );
    // A process of another unit of the person's, and a process in a
    // session of another PAM service's -- a login over SSH.
    for unit in [wireplumber, other] {
        let roots = rooted(directory.path(), &group_of(uid, &unit), SEATED);
        let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
        assert_eq!(atomos_error::said(&refused), neither, "{unit:?}");
    }
    let roots = rooted(directory.path(), &group_of(uid, &other), SEATED);
    in_a_session(&roots, "sshd", pid, true);
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert_eq!(atomos_error::said(&refused), neither);
    // The person not logged in at all, as logind keeps no record of.
    std::fs::remove_file(roots.users.join(uid.to_string())).expect("removed");
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert_eq!(atomos_error::said(&refused), neither);
}

#[test]
fn the_compositor_of_the_session_at_a_seat_s_screen_may_ask() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    let roots = rooted(directory.path(), "/system.slice/elsewhere.service", REMOTE);
    in_a_session(&roots, DESKTOP_SESSION.service, pid, true);
    let compositor = asker(&own_pidfd(), pid, uid, &roots).expect("may ask");
    assert_eq!(
        compositor,
        Asker::Compositor {
            session: "c1".to_owned()
        }
    );
    assert_eq!(compositor.who(), "the compositor of session c1");
    // Its KMS thread's priority, R22.47's, and no more.
    assert_eq!(compositor.most_priority(), COMPOSITOR_PRIORITY);
    assert_eq!(COMPOSITOR_PRIORITY, 1);
    assert_eq!(
        (DESKTOP_SESSION.class, DESKTOP_SESSION.service),
        ("user", "atomos-desktop")
    );
}

#[test]
fn a_compositor_behind_another_session_or_another_process_of_its_session_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    let roots = rooted(directory.path(), "/system.slice/elsewhere.service", SEATED);
    in_a_session(&roots, DESKTOP_SESSION.service, pid, false);
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        "session c1 is not in the foreground of a seat"
    );
    // A process the compositor started, in its session's scope.
    in_a_session(&roots, DESKTOP_SESSION.service, pid + 1, true);
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        format!("process {pid} is not the leader of session c1, its compositor")
    );
}

#[test]
fn a_caller_that_cannot_be_told_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    let roots = rooted(directory.path(), &group_of(uid, &SOUND_SERVER), SEATED);
    // A descriptor that is no pidfd names no process.
    let file = std::fs::File::open("/dev/null").expect("a file");
    let refused = asker(&file, pid, uid, &roots).expect_err("refused");
    assert!(matches!(refused, Refusal::Untold(_)), "{refused:?}");
    assert_eq!(
        atomos_error::said(&refused).split(':').next(),
        Some("who the caller is could not be told")
    );
    // The sound server itself, its display session's record unreadable:
    // whether its person is in front cannot be told, and is not taken for no.
    let session = roots.sessions.join("c1");
    std::fs::remove_file(&session).expect("removed");
    std::fs::create_dir(&session).expect("a directory in its place");
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert!(matches!(refused, Refusal::Untold(_)), "{refused:?}");
    std::fs::remove_dir(&session).expect("removed");
    std::fs::write(&session, desktop(uid, 7, "active")).expect("a record");
    assert_eq!(
        asker(&own_pidfd(), pid, uid, &roots).ok(),
        Some(Asker::SoundServer)
    );
    // A sound server's group whose processes do not read.
    std::fs::write(
        roots
            .groups
            .join(group_of(uid, &SOUND_SERVER).trim_start_matches('/'))
            .join("cgroup.procs"),
        "not a number\n",
    )
    .expect("written");
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert!(matches!(refused, Refusal::Untold(_)), "{refused:?}");
}
