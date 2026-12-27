// SPDX-License-Identifier: Apache-2.0

//! What the machine's security modules make of the sandbox: why they may
//! refuse it a user namespace -- a kernel's switch, `SELinux`, a
//! container's seccomp profile, Ubuntu's `AppArmor` restriction -- said with
//! where to look, and the `AppArmor` profile a build's programs are put under
//! where atomos runs under its own.

use std::fmt::Write as _;
use std::path::Path;

use atomos_error::said;
use atomos_syscall_process::Errno;

use super::Error;

/// What the kernel's file at `path` holds, or none where the kernel has no
/// such file (`ENOENT`): a switch of a kernel built without it, a security
/// module's directory of one it was built without. Any other failure is
/// the error, never taken for an absent file.
///
/// # Errors
///
/// What reading the file failed with, but `ENOENT`.
pub(super) fn present(path: &Path) -> Result<Option<String>, std::io::Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// This thread's `AppArmor` label as `current` (its `attr/apparmor/current`)
/// says it, or none where the kernel runs no `AppArmor`: the file absent, a
/// kernel built without it, or the kernel's `EINVAL` for it, its answer
/// where `AppArmor` is built in but not among the security modules it runs
/// (`security_getprocattr`, no module to answer). Any other failure is the
/// error: a label that cannot be read is never taken for `unconfined`.
///
/// # Errors
///
/// What reading the label failed with, but those two answers.
pub(super) fn label(current: &Path) -> Result<Option<String>, std::io::Error> {
    without_apparmor(present(current))
}

/// A label's read, `read`, with the kernel's `EINVAL` taken for no
/// `AppArmor` ([`label`]).
fn without_apparmor(
    read: Result<Option<String>, std::io::Error>,
) -> Result<Option<String>, std::io::Error> {
    match read {
        Err(error) if Errno::from_io_error(&error) == Some(Errno::INVAL) => Ok(None),
        read => read,
    }
}

/// What a refusal for a file of the kernel's that could not be read adds:
/// what the person can do about it (§6, "every refusal says what can be
/// done").
const UNREAD: &str = ", and the sandbox starts nothing it cannot judge: atomos reads it \
     from /proc as the kernel mounts it, which has to be readable to the user running atomos -- \
     no hidepid=, no security module refusing it";

/// This thread's `AppArmor` label read from `current`, or the sandbox
/// refused, saying where it could not be read and why.
fn label_or_refused(current: &Path) -> Result<Option<String>, Error> {
    label(current).map_err(|error| {
        super::unavailable(
            format_args!(
                "atomos's AppArmor label could not be read from {}, and what it may run under \
                 its profile is decided by it{UNREAD}",
                current.display()
            ),
            &error,
        )
    })
}

/// What the kernel and its security modules say before the sandbox starts
/// anything, each file read under `root` -- the machine's `/`, or a
/// test's: a kernel switch that turns unprivileged user namespaces off, or
/// `AppArmor`'s restriction of an unconfined atomos, refuses it, saying
/// what to do; and so does a file of theirs that could not be read.
pub(super) fn refused_at_the_start(root: &Path) -> Result<(), Error> {
    let under = |path: &str| root.join(path.trim_start_matches('/'));
    for (switch, means) in [
        (
            "/proc/sys/kernel/unprivileged_userns_clone",
            "unprivileged user namespaces are turned off",
        ),
        (
            "/proc/sys/user/max_user_namespaces",
            "no user namespaces may be made",
        ),
    ] {
        let value = present(&under(switch)).map_err(|error| {
            super::unavailable(
                format_args!("the kernel's switch {switch} could not be read{UNREAD}"),
                &error,
            )
        })?;
        if value.is_some_and(|value| value.trim() == "0") {
            return Err(Error::Unavailable {
                why: format!(
                    "{switch} is 0: {means}, and the sandbox is one. It is a setting of the build \
                     machine's kernel (sysctl)"
                ),
            });
        }
    }
    let switch = present(&under(APPARMOR_RESTRICTS)).map_err(|error| {
        super::unavailable(
            format_args!("AppArmor's switch {APPARMOR_RESTRICTS} could not be read{UNREAD}"),
            &error,
        )
    })?;
    let label = own_label_in(root).map_err(|error| {
        super::unavailable(
            format_args!("atomos's own AppArmor label could not be read{UNREAD}"),
            &error,
        )
    })?;
    match restricted_by_apparmor(switch.as_deref(), label.as_deref()) {
        Some(why) => Err(Error::Unavailable { why }),
        None => Ok(()),
    }
}

/// This process's own label, read under `root` -- the machine's `/`, or
/// a test's: `AppArmor`'s, or, on a kernel older than the security
/// modules' own directories (Linux 5.8), the one `attr/current` gives,
/// whichever module answers there ([`label`]).
fn own_label_in(root: &Path) -> Result<Option<String>, std::io::Error> {
    match label(&root.join("proc/self/attr/apparmor/current"))? {
        Some(label) => Ok(Some(label)),
        None => label(&root.join("proc/self/attr/current")),
    }
}

/// What on this machine may be refusing a user namespace, said where making
/// one failed: what the kernel and its security modules make of it here --
/// and a file that says it that could not be read, said as such.
pub(super) fn refusing_namespaces() -> String {
    refusing_namespaces_in(Path::new("/"))
}

/// [`refusing_namespaces`], each file read under `root`: the machine's
/// `/`, or a test's.
fn refusing_namespaces_in(root: &Path) -> String {
    let under = |path: &str| root.join(path.trim_start_matches('/'));
    let mut unread = String::new();
    let mut known = |what: &str, answer: Result<Option<String>, std::io::Error>| {
        answer.unwrap_or_else(|error| {
            let _ = write!(unread, "; {what} could not be read: {}", said(&error));
            None
        })
    };
    let enforcing = known(
        "SELinux's /sys/fs/selinux/enforce",
        present(&under("/sys/fs/selinux/enforce")),
    );
    let label = known("this process's own label", own_label_in(root));
    let mut found = |path: &str| {
        under(path).try_exists().unwrap_or_else(|error| {
            let _ = write!(
                unread,
                "; whether {path} exists could not be read: {}",
                said(&error)
            );
            false
        })
    };
    let container = ["/.dockerenv", "/run/.containerenv"]
        .into_iter()
        .any(&mut found);
    let restricting = found(APPARMOR_RESTRICTS);
    let mut causes = refusers(
        enforcing.as_deref(),
        label.as_deref(),
        container,
        restricting,
    );
    causes.push_str(&unread);
    causes
}

/// The causes worth naming, given whether `SELinux` enforces, this process's
/// own label, whether it runs in a container and whether the kernel has
/// Ubuntu's switch: the usual one first, then those this machine makes
/// possible, each with where to look.
fn refusers(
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
             (docs/cli.md, \"Ubuntu\")",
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
const APPARMOR_RESTRICTS: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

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
fn restricted_by_apparmor(switch: Option<&str>, label: Option<&str>) -> Option<String> {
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
         /etc/apparmor.d/atomos` as root (docs/cli.md, \"Ubuntu\")"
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
/// are what this thread is, and where the kernel runs no `AppArmor`
/// ([`label`]). Under `atomos` itself, the profile shipped
/// before the sandbox had one of its own, the build is refused, saying how
/// to install the current one, as it is where the request cannot be made.
/// A label that cannot be read refuses the build: whether to stack is
/// decided by it.
pub(super) fn confine_the_programs(current: &Path, exec: &Path) -> Result<(), Error> {
    let Some(label) = label_or_refused(current)? else {
        return Ok(());
    };
    let profile = profile_of(&label);
    let older = |why: String| Error::Unavailable {
        why: format!(
            "atomos runs under its AppArmor profile, and the programs it runs could not be put \
             under {SANDBOXED}: {why}. The profile installed is older than this atomos: install \
             packaging/apparmor/atomos again as /etc/apparmor.d/atomos and load it with \
             `apparmor_parser -r /etc/apparmor.d/atomos` as root (docs/cli.md, \"Ubuntu\")"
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
/// first, before it reads its arguments (REQ-SEC-11). A label that cannot be
/// read is refused too, for anything but the inside: it may be the
/// sandbox's.
pub(super) fn only_the_inside(current: &Path, inside: bool) -> Result<(), Error> {
    if inside {
        return Ok(());
    }
    let Some(label) = label_or_refused(current)? else {
        return Ok(());
    };
    if profile_of(&label) != SANDBOX {
        return Ok(());
    }
    Err(Error::Unavailable {
        why: format!(
            "atomos runs under the AppArmor profile {SANDBOX}, which is its sandbox's alone: \
             under it, atomos starts nothing but the inside of a sandbox, as a build starts it, \
             since what else it ran there would hold the user namespace the profile lends the \
             sandbox (docs/cli.md, \"Ubuntu\")"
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

    use super::{
        APPARMOR_RESTRICTS, confine_the_programs, label, only_the_inside, own_label_in,
        refused_at_the_start, refusers, refusing_namespaces_in, restricted_by_apparmor,
        without_apparmor,
    };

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
        // A label that cannot be read may be the sandbox's: refused, said
        // with where and why; the inside itself is not asked.
        let unreadable = temporary.path().join("unreadable");
        std::fs::create_dir(&unreadable).expect("a directory where the label is");
        let said = said(&only_the_inside(&unreadable, false).expect_err("refused"));
        assert!(
            said.contains(&format!(
                "atomos's AppArmor label could not be read from {}",
                unreadable.display()
            )),
            "{said}"
        );
        assert!(said.contains("Is a directory"), "{said}");
        only_the_inside(&unreadable, true).expect("the inside");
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
        // A label that cannot be read refuses the build, said with where
        // and why, and nothing is asked: it may be the sandbox's, whose
        // programs would then run under it unstacked.
        let _ = std::fs::remove_file(&exec);
        let unreadable = dir.join("unreadable");
        std::fs::create_dir(&unreadable).expect("a directory where the label is");
        let said = said(&confine_the_programs(&unreadable, &exec).expect_err("refused"));
        assert!(
            said.starts_with(&format!(
                "the sandbox could not be set up: atomos's AppArmor label could not be read \
                 from {}",
                unreadable.display()
            )),
            "{said}"
        );
        assert!(said.contains("Is a directory"), "{said}");
        assert!(!exec.exists());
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

    /// Verifies: REQ-SEC-11. Technique: partition (the read's answers).
    /// Oracle: specification -- the kernel's own answers for no `AppArmor`,
    /// `ENOENT` where it is not built in and `EINVAL` where it is not active
    /// (`security_getprocattr`'s default), and a label otherwise. A security
    /// invariant (class S): a label not read is never taken for
    /// `unconfined`, since what the sandbox runs and stacks is decided by it.
    #[test]
    fn only_the_kernel_s_answers_for_no_apparmor_are_taken_for_none() {
        use std::io::{Error, ErrorKind};

        let errno =
            |errno: atomos_syscall_process::Errno| Error::from_raw_os_error(errno.raw_os_error());
        let read = |text: &str| Ok(Some(text.to_owned()));
        assert_eq!(
            without_apparmor(read("unconfined\n")).expect("a label"),
            Some("unconfined\n".to_owned())
        );
        assert_eq!(without_apparmor(Ok(None)).expect("absent"), None);
        assert_eq!(
            without_apparmor(Err(errno(atomos_syscall_process::Errno::INVAL))).expect("not active"),
            None
        );
        for refused in [
            atomos_syscall_process::Errno::ACCESS,
            atomos_syscall_process::Errno::PERM,
            atomos_syscall_process::Errno::IO,
            atomos_syscall_process::Errno::NOMEM,
        ] {
            let error = without_apparmor(Err(errno(refused))).expect_err("an error");
            assert_eq!(error.raw_os_error(), Some(refused.raw_os_error()));
        }
        // And as the file answers: absent, a label, and a directory where
        // it is, which no kernel answers for no AppArmor.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-label-")
            .tempdir()
            .expect("a directory of the test's own");
        assert_eq!(label(&temporary.path().join("none")).expect("absent"), None);
        let current = temporary.path().join("current");
        std::fs::write(&current, "atomos (enforce)\n").expect("a label");
        assert_eq!(
            label(&current).expect("read").as_deref(),
            Some("atomos (enforce)\n")
        );
        assert_eq!(
            label(temporary.path()).expect_err("a directory").kind(),
            ErrorKind::IsADirectory
        );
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

    /// Verifies: REQ-SEC-11. Technique: partition, fault-injection. Oracle: specification.
    /// What may refuse a user namespace, read under a root of the test's
    /// own: a label only the older `attr/current` holds is read there, and
    /// every file that could not be read -- the `SELinux` switch a directory,
    /// a container's marker and `AppArmor`'s switch under a file -- is named
    /// with why, never taken for absent.
    #[test]
    fn what_may_refuse_a_namespace_names_each_file_it_could_not_read() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-refusers-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        std::fs::create_dir_all(root.join("sys/fs/selinux/enforce")).expect("a directory");
        std::fs::create_dir_all(root.join("proc/self/attr")).expect("attr");
        std::fs::write(
            root.join("proc/self/attr/current"),
            "snap.thing (enforce)\n",
        )
        .expect("a label");
        std::fs::write(root.join("run"), "").expect("a file where /run is");
        std::fs::write(root.join("proc/sys"), "").expect("a file where /proc/sys is");
        assert_eq!(
            own_label_in(root).expect("read").as_deref(),
            Some("snap.thing (enforce)\n")
        );
        let said = refusing_namespaces_in(root);
        assert!(
            said.contains("this process runs under the AppArmor profile snap.thing"),
            "{said}"
        );
        for unread in [
            "; SELinux's /sys/fs/selinux/enforce could not be read: ",
            "; whether /run/.containerenv exists could not be read: ",
            "; whether /proc/sys/kernel/apparmor_restrict_unprivileged_userns exists could not \
             be read: ",
        ] {
            assert!(said.contains(unread), "{unread}: {said}");
        }
        // Read whole, nothing is said unread.
        let whole = refusing_namespaces_in(&root.join("nowhere"));
        assert!(!whole.contains("could not be read"), "{whole}");
    }

    /// Verifies: REQ-SEC-11. Technique: partition, fault-injection. Oracle: specification.
    /// What the kernel says before the sandbox starts, read under a root of
    /// the test's own: nothing to say; each switch of the kernel's at 0;
    /// `AppArmor`'s restriction of an unconfined atomos; and each of the
    /// files that could not be read -- each refused, naming what and what
    /// to do, a file unread never taken for absent.
    #[test]
    fn the_start_is_refused_by_a_switch_off_or_a_file_that_could_not_be_read() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-start-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        refused_at_the_start(root).expect("nothing to say");
        let refused =
            |root: &std::path::Path| said(&refused_at_the_start(root).expect_err("refused"));
        for switch in [
            "proc/sys/kernel/unprivileged_userns_clone",
            "proc/sys/user/max_user_namespaces",
        ] {
            let path = root.join(switch);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("its directory");
            std::fs::write(&path, "0\n").expect("off");
            let said = refused(root);
            assert!(
                said.starts_with(&format!(
                    "the sandbox could not be set up: /{switch} is 0: "
                )),
                "{said}"
            );
            std::fs::remove_file(&path).expect("removed");
            std::fs::create_dir(&path).expect("a directory where the switch is");
            let said = refused(root);
            assert!(
                said.starts_with(&format!(
                    "the sandbox could not be set up: the kernel's switch /{switch} could not be \
                     read, and the sandbox starts \
                     nothing it cannot judge: "
                )),
                "{said}"
            );
            assert!(said.ends_with("Is a directory (os error 21)"), "{said}");
            std::fs::remove_dir(&path).expect("removed");
        }
        let restricts = root.join(APPARMOR_RESTRICTS.trim_start_matches('/'));
        std::fs::create_dir(&restricts).expect("a directory where AppArmor's switch is");
        assert!(
            refused(root).starts_with(&format!(
                "the sandbox could not be set up: AppArmor's switch {APPARMOR_RESTRICTS} could \
                 not be read"
            )),
            "{}",
            refused(root)
        );
        std::fs::remove_dir(&restricts).expect("removed");
        let current = root.join("proc/self/attr/apparmor/current");
        std::fs::create_dir_all(&current).expect("a directory where the label is");
        assert!(
            refused(root).starts_with(
                "the sandbox could not be set up: atomos's own AppArmor label could not be read"
            ),
            "{}",
            refused(root)
        );
        // Restricted, and atomos unconfined: refused with the way.
        std::fs::remove_dir(&current).expect("removed");
        std::fs::write(&current, "unconfined\n").expect("a label");
        std::fs::write(&restricts, "1\n").expect("restricted");
        assert_eq!(
            refused(root),
            format!(
                "the sandbox could not be set up: {}",
                restricted_by_apparmor(Some("1\n"), Some("unconfined\n")).expect("restricted")
            )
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
