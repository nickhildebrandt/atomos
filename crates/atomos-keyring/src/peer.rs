// SPDX-License-Identifier: Apache-2.0

//! Who is on the other end of one of the keyring's sockets, as the kernel says
//! (Q-128): the process, the user it runs as, and the unit systemd started it
//! in -- never what it says it is.

use std::os::unix::net::UnixStream;

/// The process on the other end of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// Its process id.
    pub process: u32,
    /// Its user's id.
    pub user: u32,
}

/// The kernel could not be asked who is on the other end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("who asked could not be told: {why}")]
pub struct Untold {
    /// What the kernel said.
    pub why: atomos_syscall_process::Errno,
}

/// The process on the other end of `stream`, as the kernel says.
///
/// # Errors
///
/// [`Untold`], where the kernel could not be asked.
pub fn of(stream: &UnixStream) -> Result<Peer, Untold> {
    let peer =
        atomos_syscall::net::sockopt::socket_peercred(stream).map_err(|why| Untold { why })?;
    Ok(Peer {
        process: peer
            .pid
            .and_then(|pid| u32::try_from(pid.as_raw_nonzero().get()).ok())
            .unwrap_or(0),
        user: peer.uid.as_raw(),
    })
}

/// The unit process `pid` is in, as the kernel's control group for it says:
/// the last part of its path, where that is a unit's name.
#[must_use]
pub fn unit_of(pid: u32) -> Option<String> {
    let groups = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    unit_in(&groups)
}

/// The unit a control group file names, as [`unit_of`] reads it.
fn unit_in(groups: &str) -> Option<String> {
    let path = groups.lines().find_map(|line| line.strip_prefix("0::"))?;
    let unit = path.rsplit('/').next()?;
    [".service", ".scope"]
        .iter()
        .any(|kind| unit.len() > kind.len() && unit.ends_with(kind))
        .then(|| unit.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{unit_in, unit_of};

    #[test]
    fn a_process_that_is_not_there_is_in_no_unit() {
        // Process 0 is the kernel's own, and has no file under /proc.
        assert_eq!(unit_of(0), None);
        // This test's own is read as the kernel says, whatever it says.
        let own = std::fs::read_to_string(format!("/proc/{}/cgroup", std::process::id()))
            .expect("this process's control group");
        assert_eq!(unit_of(std::process::id()), unit_in(&own));
    }

    #[test]
    fn the_unit_is_the_control_group_systemd_started_it_in() {
        assert_eq!(
            unit_in("0::/system.slice/sshd-keygen.service\n").as_deref(),
            Some("sshd-keygen.service")
        );
        assert_eq!(
            unit_in("0::/user.slice/user-1000.slice/session-2.scope\n").as_deref(),
            Some("session-2.scope")
        );
        // A machine whose kernel still mounts a version 1 hierarchy beside it
        // lists that first.
        assert_eq!(
            unit_in("1:net_cls:/\n0::/system.slice/ssh.service\n").as_deref(),
            Some("ssh.service")
        );
        for groups in [
            "0::/\n",
            "0::/system.slice\n",
            "1:name=x:/a.service\n",
            "0::/.service\n",
        ] {
            assert_eq!(unit_in(groups), None, "{groups:?}");
        }
    }

    proptest::proptest! {
        /// Whatever the control group file says, what is read is a unit's
        /// name from the line of the unified hierarchy, or nothing.
        #[test]
        fn any_control_group_file_is_read_or_not(groups in "(0::)?[^\n]{0,80}(\n[^\n]{0,40}){0,3}") {
            if let Some(unit) = unit_in(&groups) {
                proptest::prop_assert!([".service", ".scope"].iter().any(|kind| unit.ends_with(kind)));
                proptest::prop_assert!(!unit.contains('/'));
                proptest::prop_assert!(groups.contains(&unit));
            }
        }
    }
}
