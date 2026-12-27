// SPDX-License-Identifier: Apache-2.0

//! The recipe's mapping: the person building, as root, and no other id.
//!
//! Roadmap M24.6, reviving decision 0050's single id: a recipe's
//! programs build, and give nothing away -- owners and modes are data the
//! recipe declares ([`atomos_modulekit::facility::Declared`]). So the user
//! namespace they run in maps one id of each kind, the builder's own, and
//! that the kernel lets any process write for a namespace it owns, with no
//! helper and no privilege (`user_namespaces(7)`, "Defining user and group
//! ID mappings"): one line, the writer's own effective id, and for groups
//! only once `setgroups(2)` is denied in it, so that nobody in it can drop a
//! group the builder holds to reach what the group is refused.
//!
//! No set-user-ID program is asked, so the mapping holds where one runs
//! without its privilege: under `no_new_privs` -- an agent's session, a CI
//! job's container with `no-new-privileges`, a systemd unit with
//! `NoNewPrivileges=yes` -- and on a machine without `/etc/subuid` or the
//! `uidmap` package.

use std::path::Path;

/// The one line of a map that makes `own` root in the namespace: inside 0,
/// outside `own`, one id.
fn line(own: u32) -> String {
    format!("0 {own} 1\n")
}

/// Give the namespace of the process whose `/proc` directory is `process`
/// its two maps: the builder's effective user and group id, as root.
/// `setgroups` is denied first, which the kernel asks before an
/// unprivileged process may write a group map.
///
/// # Errors
///
/// The first file the kernel refused, naming it: a process that is not in a
/// namespace this one owns, or one that has its maps already.
pub(super) fn map(process: &Path) -> Result<(), std::io::Error> {
    let write = |name: &str, contents: &str| {
        let path = process.join(name);
        std::fs::write(&path, contents).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("{}: {}", path.display(), atomos_error::said(&error)),
            )
        })
    };
    write("setgroups", "deny")?;
    write(
        "uid_map",
        &line(atomos_syscall::process::geteuid().as_raw()),
    )?;
    write(
        "gid_map",
        &line(atomos_syscall::process::getegid().as_raw()),
    )
}

#[cfg(test)]
mod tests {
    /// The map is the one line `user_namespaces(7)` lets an unprivileged
    /// process write: inside 0, outside its own id, a count of one
    /// (requirement M24.6; technique: example; oracle: the manual page's
    /// format, `<inside> <outside> <count>`).
    ///
    /// Verifies: C-SANDBOX-3.
    #[test]
    fn the_map_makes_the_builder_root_and_maps_nobody_else() {
        assert_eq!(super::line(1000), "0 1000 1\n");
        assert_eq!(super::line(0), "0 0 1\n");
    }

    /// A process whose maps cannot be written -- here none, a directory that
    /// is no process's -- is refused at the first file, which the error
    /// names (technique: error guessing; oracle: the path refused).
    #[test]
    fn a_map_that_cannot_be_written_names_the_file_refused() {
        let error = super::map(std::path::Path::new("/nonexistent/atomos-process"))
            .expect_err("no such process");
        let said = atomos_error::said(&error);
        assert!(
            said.starts_with("/nonexistent/atomos-process/setgroups: "),
            "{said}"
        );
    }
}
