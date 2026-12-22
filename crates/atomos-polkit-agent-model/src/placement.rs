// SPDX-License-Identifier: GPL-3.0-or-later

//! Where a process is: the control group the kernel says it is in
//! (`/proc/<pid>/cgroup`, the unified hierarchy's `0::` line), placed as
//! sd-login places it for polkitd.
//!
//! polkitd hands a request to the agent of the subject's session. It finds
//! that session as `sd_pid_get_session(3)` finds it, by the process's
//! group: in a session's scope, `session-<id>.scope` in its person's slice,
//! the process is that session's. A process of the person's own service
//! manager -- an app started by D-Bus activation, a shell the Console's
//! host service started -- is in no session's scope, and polkitd then
//! takes the person's display session (`sd_uid_get_display(3)`,
//! `polkitbackendsessionmonitor-systemd.c`). The agent places a request's
//! subject the same way, and refuses one that is neither in its own
//! session's scope nor its person's manager's while its session is the
//! display session (decision 0244).

/// Where a process is, for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// In the scope of one of the person's sessions: its unit's name,
    /// `session-<id>.scope`.
    Scope(String),
    /// In the person's service manager's subtree, `user@<uid>.service`.
    Manager,
    /// Anywhere else: another person's, the system's, or a group of the
    /// person's slice that is neither.
    Elsewhere,
}

/// Why a process's groups do not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No line of the unified hierarchy, `0::`.
    #[error("the process's control groups name no group of the unified hierarchy")]
    Unified,
}

/// The process's group in the unified hierarchy, from its
/// `/proc/<pid>/cgroup`: the path of its `0::` line.
///
/// # Errors
///
/// [`Error::Unified`] where no line is the unified hierarchy's, or its path
/// is not absolute.
pub fn group(cgroup: &str) -> Result<&str, Error> {
    cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .filter(|path| path.starts_with('/'))
        .ok_or(Error::Unified)
}

/// Where the group `path` is, for the person of user `uid`.
#[must_use]
pub fn placement(path: &str, uid: u32) -> Placement {
    let slice = format!("/user.slice/user-{uid}.slice/");
    let Some(within) = path.strip_prefix(&slice) else {
        return Placement::Elsewhere;
    };
    let manager = format!("user@{uid}.service");
    if within == manager
        || within
            .strip_prefix(&manager)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        return Placement::Manager;
    }
    // A session's scope is not delegated: its processes are in it, never
    // in a group beneath it.
    let scope = within
        .strip_prefix("session-")
        .and_then(|rest| rest.strip_suffix(".scope"))
        .filter(|id| !id.is_empty() && !id.contains('/'));
    match scope {
        Some(_) => Placement::Scope(within.to_owned()),
        None => Placement::Elsewhere,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Placement, group, placement};

    #[test]
    fn the_unified_hierarchy_s_line_is_read() {
        assert_eq!(
            group("0::/user.slice/user-1000.slice/session-3.scope\n"),
            Ok("/user.slice/user-1000.slice/session-3.scope")
        );
        assert_eq!(
            group("12:pids:/user.slice\n1:name=systemd:/x\n0::/system.slice/polkit.service\n"),
            Ok("/system.slice/polkit.service")
        );
        assert_eq!(group("1:name=systemd:/x\n"), Err(Error::Unified));
        assert_eq!(group("0::relative\n"), Err(Error::Unified));
        assert_eq!(group(""), Err(Error::Unified));
    }

    #[test]
    fn a_session_s_process_is_in_its_scope() {
        assert_eq!(
            placement("/user.slice/user-1000.slice/session-3.scope", 1000),
            Placement::Scope("session-3.scope".to_owned())
        );
        assert_eq!(
            placement("/user.slice/user-1000.slice/session-c1.scope", 1000),
            Placement::Scope("session-c1.scope".to_owned())
        );
    }

    #[test]
    fn a_process_of_the_person_s_manager_is_the_manager_s() {
        for path in [
            "/user.slice/user-1000.slice/user@1000.service",
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-x.scope",
            "/user.slice/user-1000.slice/user@1000.service/init.scope",
        ] {
            assert_eq!(placement(path, 1000), Placement::Manager, "{path}");
        }
    }

    #[test]
    fn anything_else_is_elsewhere() {
        for path in [
            "/",
            "/system.slice/polkit.service",
            "/user.slice/user-1001.slice/session-3.scope",
            "/user.slice/user-1001.slice/user@1001.service/app.slice",
            "/user.slice/user-1000.slice/user@1000.servicex",
            "/user.slice/user-1000.slice/user@1001.service",
            "/user.slice/user-1000.slice/session-.scope",
            "/user.slice/user-1000.slice/session-3.scope/beneath",
            "/user.slice/user-1000.slice/other.scope",
            "/user.slice/user-1000.slice",
            "/user.slice/user-10000.slice/session-3.scope",
        ] {
            assert_eq!(placement(path, 1000), Placement::Elsewhere, "{path}");
        }
    }

    proptest! {
        #[test]
        fn a_placement_is_the_person_s_own(path in "[a-z0-9@./\\-]{0,80}", uid in 0_u32..3) {
            match placement(&path, uid) {
                Placement::Scope(scope) => {
                    prop_assert_eq!(path, format!("/user.slice/user-{uid}.slice/{scope}"));
                }
                Placement::Manager => {
                    let manager = format!("/user.slice/user-{uid}.slice/user@{uid}.service");
                    let beneath = format!("{manager}/");
                    prop_assert!(path == manager || path.starts_with(&beneath));
                }
                Placement::Elsewhere => {}
            }
        }
    }
}
