// SPDX-License-Identifier: GPL-3.0-or-later

//! A request polkitd makes of the polkit agent, judged as the agent judges
//! it (decision 0244; §7: every parser boundary): the subject's groups as
//! the kernel writes them (`/proc/<pid>/cgroup`), the account database the
//! identities are named from, and the request's action, cookie and
//! subject. The input is cut at its NUL bytes into those parts. Each part
//! is read or refused, never a panic; a placement (`atomos-peer`'s reader
//! of a process's group) is the person's own slice; every identity named is one asked for, and the one chosen first
//! is among them; the account found as polkitd's is a user the file
//! names; a request judged has a user and a cookie the helper can be
//! given.

use atomos_peer::unit;
use atomos_polkit_agent_model::accounts;
use atomos_polkit_agent_model::helper;
use atomos_polkit_agent_model::request::{Request, SUBJECT_PID};

/// One run.
fn exercise(data: &[u8]) {
    let mut parts = data
        .split(|byte| *byte == 0)
        .map(|part| String::from_utf8_lossy(part).into_owned());
    let cgroup = parts.next().unwrap_or_default();
    let passwd = parts.next().unwrap_or_default();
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
    let uids = [1000, 0, 1001];
    let named = accounts::identities(&passwd, &uids);
    for identity in &named {
        assert!(uids.contains(&identity.uid));
        assert!(helper::opening(&identity.account, "cookie").is_ok());
    }
    // polkitd's account, as the agent finds it: a user the file names.
    if let Some(authority) = accounts::uid(&passwd, &action) {
        assert!(!accounts::identities(&passwd, &[authority]).is_empty());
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
