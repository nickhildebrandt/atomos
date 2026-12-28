// SPDX-License-Identifier: Apache-2.0

//! Who may ask (`atomos_realtime::caller`): this test process, named by a
//! pidfd as the bus names a caller, judged against the files that say who
//! it is -- its control group's processes, logind's records of its person
//! and of its sessions -- written under the test's own directory.

mod common;

use std::path::Path;

use atomos_peer::{DESKTOP_SESSION, Roots, group_of};
use atomos_realtime::caller::{
    Asker, COMPOSITOR_PRIORITY, PULSE_SERVER, Refusal, SOUND_SERVER, asker,
};
use atomos_testkit::peers::{own_uid, written};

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
        let roots = rooted(directory.path(), &unit.group(uid), SEATED);
        assert_eq!(
            asker(&own_pidfd(), pid, uid, &roots).ok(),
            Some(Asker::SoundServer),
            "{unit:?}"
        );
    }
    // Judged by the one name of each that the media module writes its unit
    // by, checked as the build makes it.
    assert_eq!(
        [SOUND_SERVER, PULSE_SERVER],
        [
            atomos_peer::SessionUnit::Person(atomos_peer::unit::PIPEWIRE),
            atomos_peer::SessionUnit::Person(atomos_peer::unit::PIPEWIRE_PULSE),
        ]
    );
    assert_eq!(Asker::SoundServer.who(), "the sound server");
    assert_eq!(Asker::SoundServer.most_priority(), 20);
    assert_eq!(
        PULSE_SERVER.group(uid),
        format!(
            "/user.slice/user-{uid}.slice/user-{uid}-session.slice/pipewire-pulse@{uid}.service"
        )
    );
    assert_eq!(
        SOUND_SERVER.group(uid),
        format!("/user.slice/user-{uid}.slice/user-{uid}-session.slice/pipewire@{uid}.service")
    );
}

#[test]
fn the_sound_server_of_a_person_at_no_screen_is_refused_and_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    let roots = rooted(directory.path(), &SOUND_SERVER.group(uid), REMOTE);
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert_eq!(
        atomos_error::said(&refused),
        format!("user {uid} is at no seat's screen")
    );
    // A record of the person that cannot be read names no display
    // session: the sound server is at no seat's screen, as with none.
    let record = roots.users.join(uid.to_string());
    std::fs::remove_file(&record).expect("removed");
    std::fs::create_dir(&record).expect("a directory in its place");
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert!(matches!(refused, Refusal::Unseated { .. }), "{refused:?}");
}

/// Verifies: REQ-PERM-170. Technique: partition -- each state logind
/// records of a person who is not logged in, and no record at all: what
/// the judge of a person's session service refused before the person in
/// front judged it (`NotLoggedIn`). Oracle: specification -- roadmap
/// M22.238 as amended 2026-12-28: a sound server whose person has no
/// display session is at no seat's screen.
#[test]
fn the_sound_server_of_a_person_not_logged_in_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let pid = std::process::id();
    for state in ["lingering", "closing", "offline"] {
        let roots = rooted(
            directory.path(),
            &SOUND_SERVER.group(uid),
            &format!("STATE={state}\n"),
        );
        let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
        assert!(matches!(refused, Refusal::Unseated { .. }), "{state}: {refused:?}");
    }
    let roots = rooted(directory.path(), &SOUND_SERVER.group(uid), SEATED);
    std::fs::remove_file(roots.users.join(uid.to_string())).expect("no record");
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert!(matches!(refused, Refusal::Unseated { .. }), "{refused:?}");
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
    let wireplumber = atomos_peer::SessionUnit::Person(atomos_peer::unit::WIREPLUMBER);
    let neither = format!(
        "process {pid} of user {uid} is neither the compositor of a session at a seat's screen \
         nor that person's sound server"
    );
    // A process of another unit of the person's, and a process in a
    // session of another PAM service's -- a login over SSH.
    for group in [wireplumber.group(uid), group_of(uid, &other)] {
        let roots = rooted(directory.path(), &group, SEATED);
        let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
        assert_eq!(atomos_error::said(&refused), neither, "{group}");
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
fn a_unit_named_as_the_sound_server_outside_its_root_owned_group_is_refused() {
    // Requirement (R22.35, decision 0216; the brief sessionunits: "a client
    // in a same-named unit outside the slices is refused by atomos-peer"):
    // realtime is granted to a process of the sound server's own group,
    // root's in the person's session slice, and never by a unit's name --
    // the person's own manager still runs, and the person may write a
    // `pipewire.service` of her own for it. Technique: equivalence
    // partitioning of where a unit of the sound server's name runs: in
    // each slice of the person's own manager and directly below it, beside
    // the session slice in her user slice, in the session slice by the
    // template's bare name, and another person's instance; the server's
    // own group the control. Oracle: systemd.special(7) and user@.service(5)
    // -- a person's manager and its slices are groups the person owns;
    // decision 0216 -- the grant is the root-owned group's alone.
    let directory = tempfile::tempdir().expect("a directory");
    let uid = own_uid();
    let other = uid.wrapping_add(1);
    let pid = std::process::id();
    let neither = format!(
        "process {pid} of user {uid} is neither the compositor of a session at a seat's screen \
         nor that person's sound server"
    );
    for server in [SOUND_SERVER, PULSE_SERVER] {
        let name = server.name();
        let stem = name.trim_end_matches(".service");
        let manager = format!("/user.slice/user-{uid}.slice/user@{uid}.service");
        for group in [
            format!("{manager}/session.slice/{name}"),
            format!("{manager}/app.slice/{name}"),
            format!("{manager}/{name}"),
            format!("/user.slice/user-{uid}.slice/{stem}@{uid}.service"),
            format!("/user.slice/user-{uid}.slice/user-{uid}-session.slice/{name}"),
            format!(
                "/user.slice/user-{other}.slice/user-{other}-session.slice/{stem}@{other}.service"
            ),
        ] {
            let roots = rooted(directory.path(), &group, SEATED);
            let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
            assert_eq!(atomos_error::said(&refused), neither, "{group}");
        }
        let roots = rooted(directory.path(), &server.group(uid), SEATED);
        assert_eq!(
            asker(&own_pidfd(), pid, uid, &roots).ok(),
            Some(Asker::SoundServer),
            "{name}"
        );
    }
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
    let roots = rooted(directory.path(), &SOUND_SERVER.group(uid), SEATED);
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
            .join(SOUND_SERVER.group(uid).trim_start_matches('/'))
            .join("cgroup.procs"),
        "not a number\n",
    )
    .expect("written");
    let refused = asker(&own_pidfd(), pid, uid, &roots).expect_err("refused");
    assert!(matches!(refused, Refusal::Untold(_)), "{refused:?}");
}
