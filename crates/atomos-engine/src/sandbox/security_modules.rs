// SPDX-License-Identifier: Apache-2.0

//! What the machine's security modules make of the sandbox: why they may
//! refuse it a user namespace -- a kernel's switch, `SELinux`, a
//! container's seccomp profile, Ubuntu's `AppArmor` restriction -- said with
//! where to look, and the `AppArmor` profile a build's programs are put under
//! where atomos runs under its own.

use std::path::Path;

use atomos_error::said;

use super::Error;

/// The causes worth naming, given whether `SELinux` enforces, this process's
/// own label, whether it runs in a container and whether the kernel has
/// Ubuntu's switch: the usual one first, then those this machine makes
/// possible, each with where to look.
pub(super) fn refusers(
    enforcing: Option<&str>,
    label: Option<&str>,
    container: bool,
    restricting: bool,
) -> String {
    let mut said =
        String::from("a kernel with unprivileged user namespaces turned off is the usual reason");
    if container {
        said.push_str(
            "; this runs in a container, whose seccomp profile may refuse user namespaces \
             (Docker's default one does, Podman's does not)",
        );
    }
    if enforcing.map(str::trim) == Some("1") {
        said.push_str(
            "; SELinux enforces here, and a policy that refuses this program's domain a user \
             namespace says so in the audit log (`ausearch -m avc -ts recent`)",
        );
    }
    match label.map(profile_of) {
        // SELinux's own labels are contexts, user:role:type:level.
        Some(profile) if profile.contains(':') => {}
        Some("unconfined" | "unprivileged_userns") | None if restricting => said.push_str(
            "; AppArmor may restrict them here (Ubuntu): the profile atomos ships allows it one \
             (the atomos Manual, \"Requirements\", \"Ubuntu's restriction of user namespaces\")",
        ),
        Some("unconfined" | "unprivileged_userns") | None => {}
        Some(profile) => {
            said.push_str("; this process runs under the AppArmor profile ");
            said.push_str(profile);
            said.push_str(", which has to allow it `userns`");
        }
    }
    said
}

/// Ubuntu's switch (on by default from 23.10): an unconfined
/// program may make a user namespace, but `AppArmor` takes every capability in
/// it away unless the program's own profile allows it with `userns`.
pub(super) const APPARMOR_RESTRICTS: &str =
    "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// Where the profile atomos ships attaches to atomos, said as its readers
/// install it: the places root alone writes, and no others.
const INSTALLED: &str = "/usr/local/bin/atomos, /usr/bin/atomos or /usr/lib/atomos/atomos";

/// Why `AppArmor` will not let this process have the sandbox, if it will not:
/// given what the switch holds and this process's own `AppArmor` label.
///
/// A process under a profile of its own may have been given `userns` -- the
/// profile atomos ships does exactly that -- and is let through; one that is
/// unconfined, or already in the profile Ubuntu moves such processes into, is
/// refused before anything starts, with the supported way out.
pub(super) fn restricted_by_apparmor(switch: Option<&str>, label: Option<&str>) -> Option<String> {
    if switch.map(str::trim) != Some("1") {
        return None;
    }
    let label = label.map_or("unconfined", trimmed);
    if !matches!(profile_of(label), "unconfined" | "unprivileged_userns") {
        return None;
    }
    Some(format!(
        "{APPARMOR_RESTRICTS} is 1 and atomos runs as {label:?}: AppArmor lets an unconfined \
         program make a user namespace but takes every capability in it away, and the sandbox \
         is one. The supported way is the AppArmor profile atomos ships, which allows it the \
         user namespace for its sandbox alone: install it as /etc/apparmor.d/atomos, with atomos \
         at {INSTALLED}, where root alone writes it, and load it with `apparmor_parser -r \
         /etc/apparmor.d/atomos` as root (the atomos Manual, \"Requirements\", \"Ubuntu's \
         restriction of user namespaces\")"
    ))
}

/// The profile the programs of a build run under where `AppArmor` confines
/// atomos with the profile it ships (packaging/apparmor/atomos).
const SANDBOXED: &str = "atomos-sandboxed";

/// The profile atomos's sandbox runs under there: the child profile `atomos`
/// moves this program into as atomos starts it again for the sandbox, the
/// one of the three that may make a user namespace.
const SANDBOX: &str = "atomos//sandbox";

/// Where this thread runs under the sandbox's profile -- its label, read
/// from `current` -- ask for every program it starts to run under
/// [`SANDBOXED`] too, stacked on it, by writing `exec`
/// (`aa_stack_onexec`): stacked, because `no_new_privs` is set by then, and
/// `AppArmor` lets a process under it move only into what confines it as much
/// again. Every child it forks inherits the request. Elsewhere nothing is
/// asked: unconfined, or under a profile of somebody else's, the programs
/// are what this thread is. Under `atomos` itself, the profile shipped
/// before the sandbox had one of its own, the build is refused, saying how
/// to install the current one, as it is where the request cannot be made.
pub(super) fn confine_the_programs(current: &Path, exec: &Path) -> Result<(), Error> {
    let label = std::fs::read_to_string(current).unwrap_or_default();
    let profile = profile_of(&label);
    let older = |why: String| Error::Unavailable {
        why: format!(
            "atomos runs under its AppArmor profile, and the programs it runs could not be put \
             under {SANDBOXED}: {why}. The profile installed is older than this atomos: install \
             packaging/apparmor/atomos again as /etc/apparmor.d/atomos and load it with \
             `apparmor_parser -r /etc/apparmor.d/atomos` as root (the atomos Manual, \
             \"Requirements\", \"Ubuntu's restriction of user namespaces\")"
        ),
    };
    match profile {
        SANDBOX => {
            std::fs::write(exec, format!("stack {SANDBOXED}")).map_err(|error| older(said(&error)))
        }
        "atomos" => Err(older(format!(
            "its sandbox runs under {profile:?}, not under {SANDBOX:?}"
        ))),
        _ => Ok(()),
    }
}

/// Refused where this process runs under the sandbox's profile -- its
/// label, read from `current` -- and was asked for anything but the inside
/// of a sandbox (`inside`). The profile `atomos` moves every start of this
/// program by the command line into the sandbox's, whatever it was asked:
/// anybody who can run atomos can start it so, through the command line of
/// another atomos -- a variable's command, code they load into it -- with
/// the arguments they choose; and what this program starts under that
/// profile before the sandbox stacks [`SANDBOXED`] on it holds the user
/// namespace. So nothing but the inside runs under it: the command line asks
/// first, before it reads its arguments (REQ-SEC-11).
pub(super) fn only_the_inside(current: &Path, inside: bool) -> Result<(), Error> {
    let label = std::fs::read_to_string(current).unwrap_or_default();
    if inside || profile_of(&label) != SANDBOX {
        return Ok(());
    }
    Err(Error::Unavailable {
        why: format!(
            "atomos runs under the AppArmor profile {SANDBOX}, which is its sandbox's alone: \
             under it, atomos starts nothing but the inside of a sandbox, as a build starts it, \
             since what else it ran there would hold the user namespace the profile lends the \
             sandbox (the atomos Manual, \"Requirements\", \"Ubuntu's restriction of user \
             namespaces\")"
        ),
    })
}

/// The profile of the `AppArmor` label `label`, as `attr/apparmor/current`
/// says it: without its mode, ` (enforce)`, and the line's end.
fn profile_of(label: &str) -> &str {
    let label = trimmed(label);
    label.split(" (").next().unwrap_or(label)
}

/// The `AppArmor` label `label` without the line's end `attr/apparmor/current`
/// gives it, its mode kept.
fn trimmed(label: &str) -> &str {
    label.trim_end_matches(['\n', '\0']).trim()
}

#[cfg(test)]
mod tests {
    use atomos_error::said;

    use super::{confine_the_programs, only_the_inside, refusers, restricted_by_apparmor};

    #[test]
    fn under_the_sandbox_s_profile_atomos_runs_nothing_but_the_inside() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-inside-")
            .tempdir()
            .expect("a directory of the test's own");
        let current = temporary.path().join("current");
        for (label, inside, refused) in [
            ("atomos//sandbox (enforce)\n", false, true),
            ("atomos//sandbox (complain)\0", false, true),
            ("atomos//sandbox (enforce)\n", true, false),
            ("atomos (enforce)\n", false, false),
            // A build's program, stacked, as the kernel orders the stack.
            (
                "atomos-sandboxed//&atomos//sandbox (enforce)\n",
                false,
                false,
            ),
            ("unconfined\n", false, false),
        ] {
            std::fs::write(&current, label).expect("a label");
            let ran = only_the_inside(&current, inside);
            assert_eq!(ran.is_err(), refused, "{label:?}, inside: {inside}");
            if let Err(error) = ran {
                let said = said(&error);
                assert!(
                    said.contains("the AppArmor profile atomos//sandbox"),
                    "{said}"
                );
            }
        }
        // No label to read -- no AppArmor -- is no refusal.
        only_the_inside(&temporary.path().join("none"), false).expect("no AppArmor");
        // And as this process asks it, unconfined where the tests run.
        super::super::only_the_inside_under_its_profile(false).expect("not under the profile");
    }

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
            ("atomos//sandbox (enforce)\n", true),
            ("atomos//sandbox (complain)\0", true),
        ] {
            let _ = std::fs::remove_file(&exec);
            std::fs::write(&current, label).expect("a label");
            confine_the_programs(&current, &exec).expect(label);
            assert_eq!(
                std::fs::read_to_string(&exec).ok().as_deref(),
                asked.then_some("stack atomos-sandboxed"),
                "{label:?}"
            );
        }
        // No label to read is no confinement.
        confine_the_programs(&dir.join("none"), &exec).expect("unconfined");
        // A profile that cannot be changed to refuses the build, with the way.
        std::fs::write(&current, "atomos//sandbox (enforce)\n").expect("a label");
        let said = confine_the_programs(&current, &dir.join("no/such/exec"))
            .expect_err("refused")
            .to_string();
        assert!(said.contains("apparmor_parser -r"), "{said}");
        // The profile shipped before the sandbox had one of its own: refused,
        // with the way, and nothing asked.
        let _ = std::fs::remove_file(&exec);
        std::fs::write(&current, "atomos (unconfined)\n").expect("a label");
        let said = confine_the_programs(&current, &exec)
            .expect_err("refused")
            .to_string();
        assert!(said.contains("not under \"atomos//sandbox\""), "{said}");
        assert!(said.contains("apparmor_parser -r"), "{said}");
        assert!(!exec.exists());
    }

    #[test]
    fn the_places_a_refusal_names_are_where_the_shipped_profile_attaches() {
        let profile = include_str!("../../../../packaging/apparmor/atomos");
        let attachment = profile
            .lines()
            .find_map(|line| line.strip_prefix("profile atomos "))
            .and_then(|rest| rest.split_whitespace().next())
            .expect("the profile atomos, attached");
        let (head, rest) = attachment
            .split_once('{')
            .expect("its places, alternatives");
        let (alternatives, tail) = rest.split_once('}').expect("closed");
        let places: Vec<String> = alternatives
            .split(',')
            .map(|place| format!("{head}{place}{tail}"))
            .collect();
        let [first, second, third] = places.as_slice() else {
            panic!("three places: {places:?}");
        };
        assert_eq!(super::INSTALLED, format!("{first}, {second} or {third}"));
        // The sandbox's profile is the child the command line moves into.
        assert!(
            profile.contains(&format!("{attachment} Cx -> sandbox,")),
            "{profile}"
        );
        assert!(profile.contains("\n  profile sandbox "), "{profile}");
        // Named where it attaches and where the command line moves into the
        // sandbox's, and nowhere else: the sandbox's `/** ix` runs this
        // program in its own profile already, and a rule of its own for it
        // would be a second way to say so.
        let named: Vec<&str> = profile
            .lines()
            .filter(|line| line.contains(attachment))
            .collect();
        assert_eq!(named.len(), 2, "{named:#?}");
    }

    #[test]
    fn a_namespace_refused_names_what_on_this_machine_may_refuse_it() {
        let plain = refusers(None, Some("unconfined\n"), false, false);
        assert!(plain.starts_with("a kernel with unprivileged user namespaces turned off"));
        assert!(
            !plain.contains("SELinux") && !plain.contains("container"),
            "{plain}"
        );
        let all = refusers(Some("1\n"), Some("snap.thing (enforce)\n"), true, true);
        assert!(all.contains("Docker's default one does"), "{all}");
        assert!(all.contains("ausearch -m avc"), "{all}");
        assert!(all.contains("AppArmor profile snap.thing"), "{all}");
        // An SELinux context is no AppArmor profile.
        let selinux = refusers(
            Some("1"),
            Some("unconfined_u:unconfined_r:unconfined_t:s0"),
            false,
            false,
        );
        assert!(!selinux.contains("AppArmor"), "{selinux}");
        // Ubuntu's switch, and atomos unconfined: the profile named.
        let ubuntu = refusers(None, None, false, true);
        assert!(ubuntu.contains("the profile atomos ships"), "{ubuntu}");
        // And as this machine says it, where a mount is refused.
        assert!(super::super::refusing_namespaces().starts_with("a kernel with unprivileged"));
        assert!(
            super::super::denied(atomos_syscall_process::Errno::ACCESS)
                .contains("a kernel with unprivileged")
        );
        assert_eq!(
            super::super::denied(atomos_syscall_process::Errno::NOENT),
            ""
        );
    }

    #[test]
    fn apparmor_s_restriction_refuses_only_an_unconfined_atomos() {
        // No switch (Debian, Fedora), or the switch off: nothing to say.
        assert_eq!(restricted_by_apparmor(None, Some("unconfined\n")), None);
        assert_eq!(
            restricted_by_apparmor(Some("0\n"), Some("unconfined\n")),
            None
        );
        // On, and atomos unconfined or already moved into Ubuntu's profile
        // for such programs: refused, with the way out.
        for label in [
            "unconfined\n",
            "unprivileged_userns (enforce)\n",
            "unprivileged_userns\0",
        ] {
            let said = restricted_by_apparmor(Some("1\n"), Some(label)).expect(label);
            assert!(said.contains("/etc/apparmor.d/atomos"), "{said}");
            assert!(said.contains("apparmor_parser -r"), "{said}");
            assert!(said.contains(super::INSTALLED), "{said}");
        }
        // No label to read is no AppArmor of its own for this process.
        assert!(restricted_by_apparmor(Some("1"), None).is_some());
        // Under a profile of its own -- the one atomos ships, or a site's --
        // which may allow the namespace: let through.
        assert_eq!(
            restricted_by_apparmor(Some("1\n"), Some("atomos (unconfined)\n")),
            None
        );
        assert_eq!(
            restricted_by_apparmor(Some("1"), Some("claude-desktop (unconfined)")),
            None
        );
    }
}
