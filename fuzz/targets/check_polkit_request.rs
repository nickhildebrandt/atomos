// SPDX-License-Identifier: GPL-3.0-or-later

//! A request polkitd makes of the polkit agent, judged as the agent judges
//! it (decision 0244; §7: every parser boundary): the subject's groups as
//! the kernel writes them (`/proc/<pid>/cgroup`), a user's record as
//! systemd's user database answers it (decision 0317), which an identity
//! is named from, and the request's action, cookie and subject. The input
//! is cut at its NUL bytes into those parts. Each part is read or refused,
//! never a panic; a placement (`atomos-peer`'s reader of a process's group)
//! is the person's own slice; an identity named from a record is that
//! user, by the name the helper can be given, and the one chosen first is
//! among those named; a request judged has a user and a cookie the helper
//! can be given.

use atomos_peer::unit;
use atomos_polkit_agent_model::accounts::{self, Identity};
use atomos_polkit_agent_model::helper;
use atomos_polkit_agent_model::request::{Request, SUBJECT_PID};
use atomos_user_database::user;

/// One run.
fn exercise(data: &[u8]) {
    let mut parts = data
        .split(|byte| *byte == 0)
        .map(|part| String::from_utf8_lossy(part).into_owned());
    let cgroup = parts.next().unwrap_or_default();
    let record = parts.next().unwrap_or_default();
    let action = parts.next().unwrap_or_default();
    let cookie = parts.next().unwrap_or_default();
    let pid = parts.next().unwrap_or_default();
    // The subject placed as the agent places it, by atomos-peer's reader.
    if let Ok(group) = unit::group(&cgroup) {
        assert!(group.path().starts_with('/'));
        if let Some(id) = group.session(1000) {
            assert_eq!(
                group.path(),
                format!("/user.slice/user-1000.slice/session-{id}.scope")
            );
        }
        if let Ok(Some(_)) = group.manager(1000) {
            assert!(
                group
                    .path()
                    .starts_with("/user.slice/user-1000.slice/user@1000.service/")
            );
        }
    }
    // The identity a record names: that user, by a name the helper takes.
    let named: Vec<Identity> = user::read(record.as_bytes())
        .iter()
        .map(Identity::of)
        .collect();
    for (identity, user) in named.iter().zip(user::read(record.as_bytes())) {
        assert_eq!(identity.uid, user.uid);
        assert_eq!(identity.account, user.name);
        assert!(!identity.name.is_empty());
        assert!(helper::opening(&identity.account, "cookie").is_ok());
    }
    if let Some(chosen) = accounts::chosen(&named, 1000) {
        assert!(chosen < named.len());
    }
    let judged = Request::judged(
        action,
        String::new(),
        String::new(),
        vec![(SUBJECT_PID.to_owned(), pid)],
        cookie,
        &[Some(1000), None],
    );
    if let Ok(request) = judged {
        assert_eq!(request.users, [1000]);
        assert!(helper::opening("ada", &request.cookie).is_ok());
        assert!(request.subject().is_none_or(|subject| subject > 0));
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_polkit_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
