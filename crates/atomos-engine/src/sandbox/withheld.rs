// SPDX-License-Identifier: Apache-2.0

//! What the programs are kept from for good before the first of them starts
//! ([`withhold_from_the_programs`]): another user namespace, the capabilities
//! [`WITHHELD`], and privilege gained by running a file.

use std::path::Path;

use super::Error;
use super::probe::Step;
use super::steps::InStep as _;

/// How many user namespaces may be made in the sandbox's, as its own `/proc`
/// says it: a limit of the namespace's own, which its root may lower, and
/// raise again only with `CAP_SYS_RESOURCE` (`user_namespaces(7)`).
pub(super) const USER_NAMESPACES: &str = "/proc/sys/user/max_user_namespaces";

/// The capabilities the namespace's root holds that no maintainer script
/// needs, and that reach kernel code an unprivileged program cannot: over the
/// sandbox's own mounts and namespaces (`CAP_SYS_ADMIN`), its empty network,
/// the kernel's modules, raw devices, the clock, a reboot, BPF and
/// performance counters, a security module's policy -- the set the `AppArmor`
/// profile `atomos-sandboxed` denies too -- `CAP_SYS_RESOURCE`, which
/// would raise the limit [`USER_NAMESPACES`] sets, and `CAP_SYS_PTRACE`,
/// without which no program opens the memory, the descriptors or the root
/// of the process that starts them through proc(5) -- it is not dumpable
/// -- which in a recipe's build answers for the machine with the build's
/// descriptors and a thread outside the programs' Landlock domain
/// (sandbox-security.md, R20); `ptrace` itself no program has (the deny
/// filter). Its own reads and writes of the programs need none: they are
/// its user's, dumpable, and hold no capability it lacks.
const WITHHELD: atomos_syscall::thread::CapabilitySet =
    atomos_syscall::thread::CapabilitySet::SYS_ADMIN
        .union(atomos_syscall::thread::CapabilitySet::NET_ADMIN)
        .union(atomos_syscall::thread::CapabilitySet::NET_RAW)
        .union(atomos_syscall::thread::CapabilitySet::SYS_MODULE)
        .union(atomos_syscall::thread::CapabilitySet::SYS_RAWIO)
        .union(atomos_syscall::thread::CapabilitySet::SYS_TIME)
        .union(atomos_syscall::thread::CapabilitySet::SYS_BOOT)
        .union(atomos_syscall::thread::CapabilitySet::BPF)
        .union(atomos_syscall::thread::CapabilitySet::PERFMON)
        .union(atomos_syscall::thread::CapabilitySet::MAC_ADMIN)
        .union(atomos_syscall::thread::CapabilitySet::MAC_OVERRIDE)
        .union(atomos_syscall::thread::CapabilitySet::SYS_RESOURCE)
        .union(atomos_syscall::thread::CapabilitySet::SYS_PTRACE);

/// What the namespace's root could do and the programs may not, taken away
/// for good before the first of them starts (sandbox-security.md, R6), each
/// by the kernel:
///
/// - **another user namespace**, which takes no capability and in which a
///   program would be root again: its namespace's limit, at `limit`, is 0;
/// - **the capabilities [`WITHHELD`]**: out of the bounding set, so no
///   program regains one, by `execve` or otherwise -- mounting and every
///   other kind of namespace among them -- and out of this process's own
///   sets, so that a program which attaches to the process that starts it,
///   as root of the namespace may, finds none of them there to borrow;
/// - **privilege gained by running a file**: `no_new_privs`, so a program
///   that became an account of the image becomes nobody else by a
///   set-user-ID or set-group-ID file or file capabilities.
#[expect(
    clippy::disallowed_methods,
    reason = "the engine withholds from its programs every capability but those it keeps: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
)]
pub(super) fn withhold_from_the_programs(limit: &Path) -> Result<(), Error> {
    let namespaces = || std::fs::write(limit, b"0");
    let capabilities = || {
        WITHHELD.iter().try_for_each(|capability| {
            atomos_syscall::thread::remove_capability_from_bounding_set(capability)
                .map_err(std::io::Error::from)
        })
    };
    let own = || {
        let held = atomos_syscall::thread::capabilities()?;
        atomos_syscall::thread::set_capabilities(atomos_syscall::thread::CapabilitySets {
            effective: held.effective.difference(WITHHELD),
            permitted: held.permitted.difference(WITHHELD),
            inheritable: held.inheritable.difference(WITHHELD),
        })
        .map_err(std::io::Error::from)
    };
    let privileges =
        || atomos_syscall::thread::set_no_new_privs(true).map_err(std::io::Error::from);
    let steps: [(&str, &dyn Fn() -> std::io::Result<()>); 4] = [
        ("making another user namespace", &namespaces),
        ("the capabilities the namespace's root has", &capabilities),
        ("the capabilities of the process that starts them", &own),
        ("gaining privileges by running a file", &privileges),
    ];
    for (what, step) in steps {
        step().in_step(
            Step::Withheld,
            format_args!("the programs could not be kept from {what}"),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::withhold_from_the_programs;

    #[test]
    fn what_cannot_be_withheld_from_the_programs_stops_the_run_naming_it() {
        // A limit that cannot be written: here a directory, in the sandbox a
        // `/proc` without the namespace's sysctls.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-withheld-")
            .tempdir()
            .expect("a directory of the test's own");
        let said = withhold_from_the_programs(temporary.path())
            .expect_err("a directory is no limit")
            .to_string();
        assert!(
            said.contains("could not be kept from making another user namespace"),
            "{said}"
        );
        // And capabilities this process may not drop, outside a namespace of
        // its own -- asked on a thread of its own, which nothing else runs on.
        let limit = temporary.path().join("limit");
        let said = std::thread::spawn(move || withhold_from_the_programs(&limit))
            .join()
            .expect("a thread")
            .expect_err("unprivileged, out here")
            .to_string();
        assert!(
            said.contains("the capabilities the namespace's root has"),
            "{said}"
        );
    }
}
