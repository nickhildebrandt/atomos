// SPDX-License-Identifier: Apache-2.0

//! The sandbox's own `/sys`: an empty filesystem, read-only, with nothing of
//! the build machine's in it.

use std::path::Path;

use atomos_error::said;

use super::{Error, denied};

/// What the sandbox's `/sys` is mounted with: read-only, and without
/// set-user-ID programs, devices or programs at all.
const SEALED: atomos_syscall::mount::MountFlags = atomos_syscall::mount::MountFlags::RDONLY
    .union(atomos_syscall::mount::MountFlags::NOSUID)
    .union(atomos_syscall::mount::MountFlags::NODEV)
    .union(atomos_syscall::mount::MountFlags::NOEXEC);

/// An empty `/sys` of the sandbox's own at `sys`: a tmpfs, mounted
/// [`SEALED`], with nothing in it and room for nothing.
///
/// Why not the machine's `/sys`, bound in: a bind of it brings every file
/// system the machine mounted inside it, each to be made read-only on its
/// own, and a mount below a directory the person building may not enter
/// cannot be -- tracefs under a debugfs of mode 0700, wherever debugging
/// tools are in use, stopped every build there (2026-12-17).
///
/// Why not a sysfs of the sandbox's own network namespace, as an OCI
/// runtime mounts one: the kernel mounts one in a user namespace only where
/// a sysfs of the machine's is in sight whole, with nothing mounted over a
/// part of it that hides what is there and no flag weaker than the one it
/// has locked (`mount_too_revealing` in fs/namespace.c) -- which a
/// container's masks of `/sys/firmware`, or lxcfs's of the processors,
/// refuse -- and it shows the build machine's devices: its maker, model and
/// firmware's version, its disks, its processors, which a maintainer script
/// could write into an image (the review of 2026-12-17, M4).
///
/// An empty one is what nothing of the machine's decides: a tmpfs any user
/// namespace mounts, and the same on every build machine. The images of the
/// four representative configurations built with it, with a sysfs of the
/// sandbox's own and with the machine's bound in are each the same bytes
/// ([measurement 0099]): no package's script asked `/sys` for anything that
/// went into an image.
///
/// [measurement 0099]: ../../../../docs/measurements/0099-an-empty-sys-in-the-build-sandbox.md
pub(super) fn a_sys_of_its_own(sys: &Path) -> Result<(), Error> {
    atomos_syscall::mount::mount(
        "tmpfs",
        sys,
        "tmpfs",
        SEALED,
        c"mode=0555,size=4k,nr_inodes=1",
    )
    .map_err(|error| Error::SetUp {
        step: super::Step::System,
        errno: Some(error.raw_os_error()),
        why: format!(
            "/sys could not be made in the tree: {}. An empty filesystem is mounted there, in \
                 the sandbox's own namespaces: what refuses it is what refuses those{}",
            said(&error),
            denied(error)
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::{SEALED, a_sys_of_its_own};

    #[test]
    fn a_sys_refused_says_what_refuses_the_sandbox_s_namespaces() {
        // The tests run unprivileged, outside a namespace of their own: as
        // a kernel that refuses user namespaces leaves the sandbox.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-sys-")
            .tempdir()
            .expect("a directory of the test's own");
        let refused = a_sys_of_its_own(temporary.path()).expect_err("unprivileged, out here");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(
                "build.sandbox: the sandbox could not be set up: /sys could not be made in the \
                 tree:"
            ),
            "{said}"
        );
        assert!(said.contains("Operation not permitted"), "{said}");
        assert!(said.contains("a kernel with unprivileged"), "{said}");
    }

    /// The flags as mount(8) and the mount table write them.
    fn written(flags: atomos_syscall::mount::MountFlags) -> String {
        use atomos_syscall::mount::MountFlags;
        [
            (MountFlags::RDONLY, "ro"),
            (MountFlags::NOSUID, "nosuid"),
            (MountFlags::NODEV, "nodev"),
            (MountFlags::NOEXEC, "noexec"),
        ]
        .iter()
        .filter(|(flag, _)| flags.contains(*flag))
        .map(|(_, word)| *word)
        .collect::<Vec<_>>()
        .join(",")
    }

    /// Where the oracle's inner run is told the directory to mount on.
    const PLACE: &str = "ATOMOS_ORACLE_SYS";

    /// The product's own [`a_sys_of_its_own`], run by the oracle below in
    /// the namespaces it made -- a user namespace whose root it is, and a
    /// mount and network namespace of that one's -- on the directory
    /// [`PLACE`] names; nothing where it names none, as in every ordinary
    /// run of the tests.
    #[test]
    #[ignore = "a measurement: run it with --ignored when ATOMOS_ORACLE_SYS names a directory, \
                in namespaces the oracle made"]
    fn a_sys_of_its_own_mounted_where_the_oracle_says() {
        let Some(place) = std::env::var_os(PLACE) else {
            return;
        };
        a_sys_of_its_own(std::path::Path::new(&place)).expect("an empty /sys, mounted");
    }

    /// The machine of measurement 0099
    /// (docs/measurements/0099-an-empty-sys-in-the-build-sandbox.md), made in a
    /// user namespace: a mount below
    /// `/sys` under a directory of mode 0700 whose owner the sandbox's
    /// namespace does not map, as tracefs under debugfs is, and
    /// `/sys/firmware` masked, as a container's runtime masks it. There,
    /// the two ways before fail -- a recursive bind of `/sys` cannot be made
    /// read-only (the incident's `EACCES`), and the kernel refuses a sysfs of
    /// the sandbox's own (`EPERM`) -- the breakers, which show the machine
    /// is one the old ways fail on; and the product's own
    /// [`a_sys_of_its_own`], run in a sandbox's namespaces by this test's
    /// binary, mounts its `/sys`: one mount, read-only, empty.
    #[test]
    #[ignore = "an oracle: needs unshare, newuidmap, newgidmap and mount, and the mechanism stage \
                runs it"]
    fn a_sys_of_its_own_mounts_where_the_machine_s_cannot_be_bound_or_shown() {
        let myself = std::env::current_exe().expect("this test's binary");
        let script = r#"set -eu
            mount -t tmpfs -o mode=0700,uid=1,gid=1 tmpfs /sys/kernel/debug
            mkdir /sys/kernel/debug/tracing
            mount -t tmpfs tmpfs /sys/kernel/debug/tracing
            mount -t tmpfs -o ro tmpfs /sys/firmware
            exec unshare --user --map-root-user --mount --net sh -euc '
                if ls /sys/kernel/debug/tracing >/dev/null 2>&1; then
                    echo "the mount below /sys can be entered"; exit 1
                fi
                bound=$(mktemp -d)
                mount --rbind /sys "$bound"
                if said=$(mount -o remount,bind,ro,nosuid,nodev,noexec \
                    "$bound/kernel/debug/tracing" 2>&1); then
                    echo "the mount below /sys was made read-only"; exit 1
                fi
                # EACCES, which mount(8) says as a mount it cannot make
                # read-only: the incident.
                case "$said" in
                    *"read-only"*) echo "bound: refused" ;;
                    *) echo "bound: $said" ;;
                esac
                shown=$(mktemp -d)
                if said=$(mount -t sysfs -o ro,nosuid,nodev,noexec sysfs "$shown" 2>&1); then
                    echo "a sysfs was mounted over the masked one"; exit 1
                fi
                # EPERM, which mount(8) says as a permission denied.
                case "$said" in
                    *"ermission denied"*|*"not permitted"*) echo "shown: refused" ;;
                    *) echo "shown: $said" ;;
                esac
                own=$(mktemp -d)
                ATOMOS_ORACLE_SYS="$own" "$1" --exact --ignored --quiet \
                    sandbox::system::tests::a_sys_of_its_own_mounted_where_the_oracle_says \
                    >/dev/null
                echo "mounts $(grep -c " $own[ /]" /proc/self/mountinfo)"
                grep " $own " /proc/self/mountinfo | sed "s/.* - \([^ ]*\) .*/type \1/"
                echo "options $(grep " $own " /proc/self/mountinfo | cut -d" " -f6)"
                echo "holds $(ls -A "$own" | wc -l)"
                if touch "$own/written" 2>/dev/null; then echo "written"; exit 1; fi
            ' inner "$1""#;
        let out = atomos_testkit::run::command("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--map-auto",
                "--mount",
                "sh",
                "-c",
                script,
                "outer",
            ])
            .arg(&myself)
            .output()
            .expect("unshare runs");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{said}");
        assert_eq!(
            said,
            format!(
                "bound: refused\nshown: refused\nmounts 1\ntype tmpfs\noptions {},relatime\nholds \
                 0\n",
                written(SEALED)
            )
        );
    }
}
