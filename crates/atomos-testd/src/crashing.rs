// SPDX-License-Identifier: Apache-2.0

//! Services crashing (Q-266 as the owner widened it on 2026-12-20, roadmap
//! M0.78): every system service of the machine's own killed as a crash
//! kills it, one right after another, waiting for none -- told on the
//! daemon's line, `crash`, as a disturbance, after which every claim that
//! held is asked again.
//!
//! A service of the machine's own is a unit placed in a layer's slice,
//! the base's or the workload's (decision 0152): every unit atomos writes
//! is placed in one, and a unit nobody placed in the base is in the
//! workload. The test's own units run in a slice of their own and are no
//! service of the machine's; systemd's own and the distribution's run
//! outside the layers, and so does a person's session, in the user slice,
//! which is the desktop's to stop. A scope in a layer -- what a container
//! or a session started there -- is no service, and what runs inside it is
//! its own; neither is killed.
//!
//! Each is killed by the kernel and not by systemd: every process of its
//! control group sent `SIGKILL` at once by writing `1` to the group's
//! `cgroup.kill` (cgroup v2, the kernel's cgroup-v2.rst), so that systemd
//! sees the service's processes end by a signal, as at a crash, and not
//! a stop it was asked for -- and starts it again as the unit's `Restart=`
//! says, or leaves it failed. What comes back is the round's to ask.

use std::path::Path;

use atomos_test_world::crash::Crashed;

/// Where the machine's control groups are, cgroup v2's one tree.
pub(crate) const GROUPS: &str = "/sys/fs/cgroup";

/// The layers' slices beneath [`GROUPS`]: the base's and the workload's
/// (`atomos_config::layers`), each the root of the services in it.
const LAYERS: [&str; 2] = ["base.slice", "workload.slice"];

/// What a service's control group is named after: its unit.
const SERVICE: &str = ".service";

/// What a slice's control group is named after, which groups others.
const SLICE: &str = ".slice";

/// Every service in the layers' slices under `groups` killed, each by its
/// control group's `cgroup.kill`: the units killed, in order -- or why one
/// could not be. A slice that is not there holds no service; a service's
/// group gone between its listing and its kill -- it ended meanwhile --
/// was not killed, and is not said.
pub(crate) fn crashed(groups: &Path) -> Result<Vec<String>, String> {
    let mut services = Vec::new();
    for layer in LAYERS {
        services_under(&groups.join(layer), &mut services)?;
    }
    services.sort();
    let mut killed = Vec::with_capacity(services.len());
    for (unit, group) in services {
        let kill = group.join("cgroup.kill");
        // Written where the kernel has it, never made: a group without it
        // is gone, as the attack round reads a group gone (`attacks::gone`).
        let written = std::fs::OpenOptions::new()
            .write(true)
            .open(&kill)
            .and_then(|mut file| std::io::Write::write_all(&mut file, b"1"));
        match written {
            Ok(()) => killed.push(unit),
            Err(why) if crate::attacks::gone(&why) => {}
            Err(why) => {
                return Err(format!("{}: {}", kill.display(), atomos_error::said(&why)));
            }
        }
    }
    Ok(killed)
}

/// Every service's control group beneath `at`, by its unit, added to
/// `found`: a group named `<unit>.service` at any depth, slices passed
/// through and scopes not. A slice that is not there holds none.
fn services_under(at: &Path, found: &mut Vec<(String, std::path::PathBuf)>) -> Result<(), String> {
    let entries = match std::fs::read_dir(at) {
        Ok(entries) => entries,
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(why) => return Err(format!("{}: {}", at.display(), atomos_error::said(&why))),
    };
    for entry in entries {
        let entry =
            entry.map_err(|why| format!("{}: {}", at.display(), atomos_error::said(&why)))?;
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(SERVICE) {
            found.push((name, entry.path()));
        } else if name.ends_with(SLICE) {
            services_under(&entry.path(), found)?;
        }
    }
    Ok(())
}

/// The line that says which services were killed, or why not, as
/// `atomos_test_world::crash` writes it.
pub(crate) fn said(crashed: Result<Vec<String>, String>) -> String {
    crashed.map_or_else(
        |why| Crashed::failed(&why),
        |units| Crashed { units }.written(),
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{crashed, said};

    /// A control group of the test's own at `at` under `groups`, with its
    /// `cgroup.kill` as the kernel has it, never written.
    fn group(groups: &Path, at: &str) {
        let group = groups.join(at);
        std::fs::create_dir_all(&group).expect("a directory of the test's own");
        std::fs::write(group.join("cgroup.kill"), "").expect("written");
    }

    /// Verifies: REQ-TEST-889, Q-266, roadmap M0.78. Technique:
    /// scenario, the machine's control groups stood in for by a tree of the
    /// test's own. Oracle: specification: every service in the base's and
    /// the workload's slices, at any depth, killed by its `cgroup.kill`, and
    /// nothing else -- the test's own units, systemd's, a slice, a scope and
    /// what runs inside one.
    #[test]
    fn every_service_of_the_layers_is_killed_by_the_kernel_and_nothing_else() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let groups = at.path();
        for service in [
            "base.slice/base-network.slice/NetworkManager.service",
            "base.slice/base-trust.slice/atomos-keyring.service",
            "base.slice/atomos-sentinel.service",
            "workload.slice/workload-web.slice/web.service",
            "workload.slice/k3s.service",
        ] {
            group(groups, service);
        }
        for other in [
            "atomos-test.slice/atomos-testd.service",
            "system.slice/systemd-journald.service",
            "init.scope",
            "workload.slice/session-1.scope",
            "workload.slice/container.scope/payload.slice/inner.service",
        ] {
            group(groups, other);
        }
        std::fs::create_dir_all(groups.join("base.slice/base-clock.slice")).expect("a slice");
        // The control files beside them, and a file named as a group, are
        // no group.
        std::fs::write(groups.join("base.slice/cgroup.procs"), "").expect("a control file");
        std::fs::write(groups.join("base.slice/stray.service"), "").expect("a file");
        let killed = crashed(groups);
        assert_eq!(
            killed,
            Ok(vec![
                "NetworkManager.service".to_owned(),
                "atomos-keyring.service".to_owned(),
                "atomos-sentinel.service".to_owned(),
                "k3s.service".to_owned(),
                "web.service".to_owned(),
            ])
        );
        for service in [
            "base.slice/base-network.slice/NetworkManager.service",
            "workload.slice/k3s.service",
        ] {
            assert_eq!(
                std::fs::read_to_string(groups.join(service).join("cgroup.kill")).expect("read"),
                "1",
                "{service}"
            );
        }
        for other in [
            "atomos-test.slice/atomos-testd.service",
            "system.slice/systemd-journald.service",
            "workload.slice/session-1.scope",
            "workload.slice/container.scope/payload.slice/inner.service",
        ] {
            assert_eq!(
                std::fs::read_to_string(groups.join(other).join("cgroup.kill")).expect("read"),
                "",
                "{other}"
            );
        }
        assert_eq!(
            said(killed),
            "TESTD crashed NetworkManager.service atomos-keyring.service \
             atomos-sentinel.service k3s.service web.service"
        );
    }

    /// Technique: boundary -- a machine whose layers hold no service, and
    /// one without the slices. Oracle: specification: nothing killed, said
    /// so.
    #[test]
    fn a_machine_whose_layers_hold_no_service_has_nothing_killed() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(crashed(at.path()), Ok(Vec::new()));
        std::fs::create_dir_all(at.path().join("base.slice/base-clock.slice")).expect("a slice");
        assert_eq!(said(crashed(at.path())), "TESTD crashed");
    }

    /// Technique: fault injection -- a group whose kill is refused, one
    /// gone before its kill, and a slice that cannot be listed. Oracle:
    /// specification: a refusal is said with why, after a tab; a group gone
    /// is a service that ended, not killed and not said.
    #[test]
    fn a_kill_refused_is_said_and_a_group_gone_is_passed_over() {
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let groups = at.path();
        // Gone: a group whose `cgroup.kill` is no longer there.
        std::fs::create_dir_all(groups.join("base.slice/ended.service")).expect("a group");
        group(groups, "base.slice/kept.service");
        assert_eq!(crashed(groups), Ok(vec!["kept.service".to_owned()]));
        // Refused: its `cgroup.kill` a directory, which no write opens.
        std::fs::create_dir_all(groups.join("workload.slice/refused.service/cgroup.kill"))
            .expect("a directory in its place");
        let refused = said(crashed(groups));
        assert!(
            refused.starts_with("TESTD crashed failed\t")
                && refused.contains("refused.service/cgroup.kill: "),
            "{refused}"
        );
        // A slice that is a file: it cannot be listed.
        let other = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(other.path().join("base.slice"), "").expect("a file in its place");
        let unlisted = said(crashed(other.path()));
        assert!(
            unlisted.starts_with("TESTD crashed failed\t") && unlisted.contains("base.slice: "),
            "{unlisted}"
        );
    }
}
