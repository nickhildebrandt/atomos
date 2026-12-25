// SPDX-License-Identifier: Apache-2.0

//! The `AppArmor` profile a build's programs are put under where atomos runs
//! under its own, and Ubuntu's switch that restricts user namespaces: why a
//! security module refuses the sandbox is the probe's cause table
//! (`probe.rs`).

use std::path::Path;

use atomos_error::said;

use super::Error;

/// Ubuntu's switch (on by default from 24.04): an unconfined
/// program may make a user namespace, but `AppArmor` takes every capability in
/// it away unless the program's own profile allows it with `userns`.
pub(super) const APPARMOR_RESTRICTS: &str =
    "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// The profile the programs of a build run under where `AppArmor` confines
/// atomos with the profile it ships (packaging/apparmor/atomos).
const SANDBOXED: &str = "atomos-sandboxed";

/// Where this thread runs under atomos's own profile -- its label, read from
/// `current` -- ask for every program it starts to run under [`SANDBOXED`],
/// by writing `exec` (`aa_change_onexec`). Every child it forks inherits the
/// request. Elsewhere nothing is asked: unconfined, or under a profile of
/// somebody else's, the programs are what this thread is. A profile that
/// cannot be changed to -- the one shipped before it had two -- refuses the
/// build, saying how to install the current one.
pub(super) fn confine_the_programs(current: &Path, exec: &Path) -> Result<(), Error> {
    let label = std::fs::read_to_string(current).unwrap_or_default();
    let profile = label.trim_end_matches(['\n', '\0']).trim();
    let profile = profile.split(" (").next().unwrap_or(profile);
    if profile != "atomos" {
        return Ok(());
    }
    std::fs::write(exec, format!("exec {SANDBOXED}")).map_err(|error| Error::SetUp {
        step: super::Step::Confined,
        errno: error.raw_os_error(),
        why: format!(
            "atomos runs under its AppArmor profile, and the programs it runs could not be put \
             under {SANDBOXED}: {}. The profile installed is older than this atomos: \
             install packaging/apparmor/atomos again as /etc/apparmor.d/atomos and load it with \
             `apparmor_parser -r /etc/apparmor.d/atomos` as root (docs/cli.md, \"Ubuntu\")",
            said(&error)
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::confine_the_programs;

    #[test]
    fn the_programs_are_put_under_the_sandboxed_profile_only_from_atomos_s_own() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-confine-")
            .tempdir()
            .expect("a directory of the test's own");
        let dir = temporary.path();
        let (current, exec) = (dir.join("current"), dir.join("exec"));
        for (label, asked) in [
            ("unconfined\n", false),
            ("claude-desktop (unconfined)\n", false),
            ("atomos-sandboxed (enforce)\n", false),
            ("atomos (unconfined)\n", true),
            ("atomos\0", true),
        ] {
            let _ = std::fs::remove_file(&exec);
            std::fs::write(&current, label).expect("a label");
            confine_the_programs(&current, &exec).expect(label);
            assert_eq!(
                std::fs::read_to_string(&exec).ok().as_deref(),
                asked.then_some("exec atomos-sandboxed"),
                "{label:?}"
            );
        }
        // No label to read is no confinement.
        confine_the_programs(&dir.join("none"), &exec).expect("unconfined");
        // A profile that cannot be changed to refuses the build, with the way.
        std::fs::write(&current, "atomos (unconfined)\n").expect("a label");
        let said = confine_the_programs(&current, &dir.join("no/such/exec"))
            .expect_err("refused")
            .to_string();
        assert!(said.contains("apparmor_parser -r"), "{said}");
    }
}
