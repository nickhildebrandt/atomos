// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Who may observe the session (the session road, D-20261227-1526-4): root,
//! in the one system unit the machine's test fitting names, and nothing
//! else -- one rule of `atomos-peer`'s, [`atomos_peer::Rule::SystemUnit`] of
//! [`atomos_peer::SystemUnit::Slice`] run as root,
//! judged as every service's callers are ([`atomos_peer::Caller::admitted`]).
//!
//! **Declared, or nothing is served.** The road is a fitting of a test
//! image's (`atomos_test_image::fitting::Fitting::Road`): its marker,
//! [`atomos_image_names::ROAD`], laid over the root by the test's layer,
//! names the test agent's unit by its group, `<slice>/<unit>`. The
//! compositor reads it from that path below the verified root alone
//! ([`declared`]) -- never from `/run` or `/etc` -- and without it binds no
//! socket: a shipped image has no marker there. **The marker is no
//! boundary:** the root is a writable overlay over the verified image, so
//! root may lay a file at that path while the machine runs. It decides
//! only whether the socket exists; who may observe is the admission's
//! alone, below, which holds whatever the marker says.
//!
//! **Judged once, as it is accepted, before a byte is read**
//! ([`admitted`]): the kernel names the process that connected by its user
//! and its pidfd (`SO_PEERCRED`, `SO_PEERPIDFD`); the user must be root,
//! and -- both hold, or nothing is served -- the process must be one the
//! named unit's own group lists (`<slice>/<unit>/cgroup.procs`, the slice
//! nested by its name's dashes as systemd places it), still there once
//! judged ([`Agent::rule`]). The compositor runs as the person, under
//! `ProtectProc=invisible`, and sees no root process's `/proc`: the
//! group's list, which everyone may read, is what tells it. Every other
//! connection -- the person's own processes, a root process of another
//! unit -- is closed unread, and said.

use std::os::unix::net::UnixStream;
use std::path::Path;

use atomos_peer::{Account, Caller, Refusal, Roots, Rule, SystemUnit};

/// The unit the road names, which alone may observe: its slice and its
/// name in the system's service manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    /// The slice, as `atomos-test.slice`.
    pub slice: String,
    /// The unit, as `atomos-testd.service`.
    pub unit: String,
}

impl Agent {
    /// The one rule that admits an observer: a process of root's in the
    /// agent's unit, in its slice of the system's manager -- the one kind
    /// of a caller in a system unit (coretech-r116 N-E1).
    #[must_use]
    pub fn rule(&self) -> Rule<'_> {
        Rule::SystemUnit(SystemUnit::Slice(&self.slice, &self.unit, Account::Root))
    }
}

/// The agent the road under `root` declares -- the marker at
/// [`atomos_image_names::ROAD`] below it, `/` on a machine --, and none
/// where it declares none: no marker there, or one that names no unit.
#[must_use]
pub fn declared(root: &Path) -> Option<Agent> {
    let text = std::fs::read_to_string(root.join(atomos_image_names::ROAD.trim_start_matches('/')))
        .ok()?;
    atomos_image_names::read_road(&text).map(|(slice, unit)| Agent {
        slice: slice.to_owned(),
        unit: unit.to_owned(),
    })
}

/// The process at the other end of `stream`, by its number while it was
/// judged, where it may observe: root's, in `agent`'s unit as the groups
/// under `roots` list it ([`Agent::rule`]).
///
/// # Errors
///
/// [`Refusal`]: a user other than root, a process the unit's group does
/// not list, or one that could not be told.
pub fn admitted(stream: &UnixStream, agent: &Agent, roots: &Roots) -> Result<u32, Refusal> {
    let admitted = Caller::of(stream)?.admitted(roots, &[agent.rule()])?;
    // The rule reads the process: its number is the admission's.
    admitted.pid().ok_or(Refusal::Gone)
}

#[cfg(test)]
mod tests {
    //! Requirement: the observation is served only where the road is
    //! declared, from the verified root's path alone, and only to root in
    //! the unit it names (D-20261227-1526-4, roadmap M22.709). Technique:
    //! equivalence partitioning of where a marker lies and what it says,
    //! and of who connects. Oracle: the marker's one form, and the unit's
    //! own group's `cgroup.procs`.

    use std::path::Path;

    use atomos_peer::{Refusal, Roots};

    use super::{Agent, admitted, declared};

    /// The marker `text` written at `path` below `root`.
    fn marked(root: &Path, path: &str, text: &str) {
        let at = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("laid out");
        std::fs::write(at, text).expect("written");
    }

    #[test]
    fn the_road_is_read_from_the_root_s_test_layer_path_alone() {
        let root = tempfile::tempdir().expect("a directory");
        // Nothing there: nothing declared.
        assert_eq!(declared(root.path()), None);
        // A marker elsewhere -- where a running machine writes -- is
        // ignored, whatever it names.
        let road = "atomos-test.slice/atomos-testd.service\n";
        for elsewhere in [
            "/run/atomos/test-road",
            "/etc/atomos/test-road",
            "/run/atomos-desktop/test-road",
            "/usr/lib/atomos/test-road.d/road",
        ] {
            marked(root.path(), elsewhere, road);
        }
        assert_eq!(declared(root.path()), None);
        // At its path, it names the agent.
        marked(root.path(), atomos_image_names::ROAD, road);
        assert_eq!(
            declared(root.path()),
            Some(Agent {
                slice: "atomos-test.slice".to_owned(),
                unit: "atomos-testd.service".to_owned(),
            })
        );
        // One there that names no unit declares nothing.
        marked(
            root.path(),
            atomos_image_names::ROAD,
            "atomos-testd.service\n",
        );
        assert_eq!(declared(root.path()), None);
    }

    /// The agent the tests admit.
    fn agent() -> Agent {
        Agent {
            slice: "atomos-test.slice".to_owned(),
            unit: "atomos-testd.service".to_owned(),
        }
    }

    /// Roots whose agent's group lists `procs`.
    fn listing(at: &Path, procs: &str) -> Roots {
        let groups = at.join("groups");
        let group = groups.join("atomos.slice/atomos-test.slice/atomos-testd.service");
        std::fs::create_dir_all(&group).expect("a group");
        std::fs::write(group.join("cgroup.procs"), procs).expect("its processes");
        Roots {
            groups,
            users: at.join("users"),
            sessions: at.join("sessions"),
        }
    }

    /// The verdict on process 4242 of `uid` under `roots`, by the agent's
    /// rule, said.
    fn verdict(uid: u32, roots: &Roots) -> Result<usize, String> {
        atomos_peer::judged_process(uid, 4242, roots, &[agent().rule()])
            .map_err(|refusal| atomos_error::said(&refusal))
    }

    #[test]
    fn a_process_that_is_not_root_is_refused_before_its_unit_is_asked() {
        // The person's own, and any user but root: refused, even where
        // the agent's group lists the process, and no process named.
        let at = tempfile::tempdir().expect("a directory");
        let listed = listing(&at.path().join("listed"), "4242\n");
        for uid in [1000, 990, 65_534, u32::MAX] {
            assert_eq!(
                verdict(uid, &listed),
                Err(format!(
                    "a process of user {uid} is admitted by none of the rules: \
                     atomos-testd.service runs as root, not as user {uid}"
                ))
            );
        }
        // Over a real socket, the test's own process -- the person's on a
        // build machine -- connected to the compositor.
        let uid = atomos_syscall::process::getuid().as_raw();
        let roots = listing(&at.path().join("own"), &format!("{}\n", std::process::id()));
        let (near, _far) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let admitted = admitted(&near, &agent(), &roots);
        assert_eq!(
            admitted.map_err(|refusal| atomos_error::said(&refusal)),
            if uid == 0 {
                Ok(std::process::id())
            } else {
                Err(format!(
                    "a process of user {uid} is admitted by none of the rules: \
                     atomos-testd.service runs as root, not as user {uid}"
                ))
            }
        );
    }

    #[test]
    fn root_is_admitted_where_the_agent_s_group_lists_it_alone() {
        let at = tempfile::tempdir().expect("a directory");
        assert_eq!(
            verdict(0, &listing(&at.path().join("listed"), "7\n4242\n")),
            Ok(0)
        );
        // A root process of another unit: the agent's group lists it not.
        assert_eq!(
            verdict(0, &listing(&at.path().join("other"), "7\n")),
            Err(
                "process 4242 of user 0 is admitted by none of the rules: not in \
                 atomos-testd.service of atomos-test.slice"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_connection_whose_peer_cannot_be_told_is_refused() {
        // A descriptor that is no socket: the kernel names nobody.
        let file = std::fs::File::open("/dev/null").expect("opened");
        let stream = std::os::unix::net::UnixStream::from(std::os::fd::OwnedFd::from(file));
        let at = tempfile::tempdir().expect("a directory");
        let refusal = admitted(&stream, &agent(), &listing(at.path(), "1\n")).expect_err("refused");
        assert!(matches!(refusal, Refusal::Untold(_)), "{refusal:?}");
    }
}
