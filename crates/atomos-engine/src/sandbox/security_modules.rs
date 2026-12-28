// SPDX-License-Identifier: Apache-2.0

//! The `AppArmor` profile a build's programs are put under where atomos runs
//! under its own, and Ubuntu's switch that restricts user namespaces: why a
//! security module refuses the sandbox is the probe's cause table
//! (`probe.rs`). Each reads the kernel's files by [`present`] and
//! [`label`]: only a file that is not there -- and, for the label, the
//! kernel's own answer where `AppArmor` is not active -- means absent;
//! every other failure is an error of its own, said whole, never a default
//! in its place.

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

/// What a refusal for a label that could not be read adds: what the person
/// can do about it (§6, "every refusal says what can be done").
const UNREAD: &str = ", and the sandbox starts nothing it cannot judge: atomos reads it \
     from /proc as the kernel mounts it, which has to be readable to the user running atomos -- \
     no hidepid=, no security module refusing it";

/// What a label that could not be read from `current` decides.
fn unread_label(current: &Path, decides: &str) -> String {
    format!(
        "atomos's AppArmor label could not be read from {}, and {decides} is decided by \
         it{UNREAD}",
        current.display()
    )
}

/// Ubuntu's switch (on by default from 23.10): an unconfined
/// program may make a user namespace, but `AppArmor` takes every capability in
/// it away unless the program's own profile allows it with `userns`.
pub(super) const APPARMOR_RESTRICTS: &str =
    "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// Where the profile atomos ships attaches to atomos, said as its readers
/// install it: the places root alone writes, and no others.
pub(super) const INSTALLED: &str =
    "/usr/local/bin/atomos, /usr/bin/atomos or /usr/lib/atomos/atomos";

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
/// ([`label`]). Under `atomos` itself, the profile shipped before the
/// sandbox had one of its own, the build is refused, saying how to install
/// the current one, as it is where the request cannot be made. A label
/// that cannot be read refuses the build: whether to stack is decided by
/// it.
pub(super) fn confine_the_programs(current: &Path, exec: &Path) -> Result<(), Error> {
    let read = label(current).map_err(|error| Error::SetUp {
        step: super::Step::Confined,
        errno: error.raw_os_error(),
        why: format!(
            "{}: {}",
            unread_label(current, "whether the programs it runs are stacked"),
            said(&error)
        ),
    })?;
    let Some(label) = read else {
        return Ok(());
    };
    let profile = profile_of(&label);
    let older = |why: String, errno: Option<i32>| Error::SetUp {
        step: super::Step::Confined,
        errno,
        why: format!(
            "atomos runs under its AppArmor profile, and the programs it runs could not be put \
             under {SANDBOXED}: {why}. The profile installed is older than this atomos: install \
             packaging/apparmor/atomos again as /etc/apparmor.d/atomos and load it with \
             `apparmor_parser -r /etc/apparmor.d/atomos` as root (the atomos Manual, \
             \"Requirements\", \"Ubuntu's restriction of user namespaces\")"
        ),
    };
    match programs_under(&label) {
        Programs::Stacked => std::fs::write(exec, format!("stack {SANDBOXED}"))
            .map_err(|error| older(said(&error), error.raw_os_error())),
        Programs::Older => Err(older(
            format!("its sandbox runs under {profile:?}, not under {SANDBOX:?}"),
            None,
        )),
        Programs::Unchanged => Ok(()),
    }
}

/// What the programs a build runs are put under, by the `AppArmor` label
/// `label` this thread runs under: the decision of
/// [`confine_the_programs`], apart from the files it reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Programs {
    /// [`SANDBOXED`], stacked on the sandbox's profile.
    Stacked,
    /// Nothing: atomos runs under the profile shipped before the sandbox
    /// had one of its own, and the build is refused.
    Older,
    /// What this thread is: unconfined, or a profile of somebody else's.
    Unchanged,
}

/// What the programs a build runs are put under where this thread runs
/// under `label`, as `attr/apparmor/current` says it.
fn programs_under(label: &str) -> Programs {
    match profile_of(label) {
        SANDBOX => Programs::Stacked,
        "atomos" => Programs::Older,
        _ => Programs::Unchanged,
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
    let read = label(current).map_err(|error| {
        super::unavailable(
            unread_label(current, "what it may run under its profile"),
            &error,
        )
    })?;
    if read.is_none_or(|label| runs(&label)) {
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

/// Whether atomos runs what it was asked, the inside of a sandbox aside,
/// where it runs under the `AppArmor` label `label`, as
/// `attr/apparmor/current` says it: under anything but the sandbox's
/// profile alone -- the decision of [`only_the_inside`] over the label it
/// reads, which it reads only where it was asked for anything but the
/// inside.
fn runs(label: &str) -> bool {
    profile_of(label) != SANDBOX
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
    use atomos_testkit::decision_table::{Condition, judge};

    use super::{
        Programs, confine_the_programs, label, only_the_inside, programs_under, runs,
        without_apparmor,
    };

    /// The profiles of a label: none -- an empty label; no `AppArmor` at all
    /// is told by `label` before either verdict --, unconfined, the
    /// profile shipped before the sandbox had one, the sandbox's, the
    /// programs', the programs' stacked on the sandbox's as the kernel
    /// orders a stack and the other way round, a name that begins as the
    /// sandbox's, a child of the sandbox's, and somebody else's.
    const PROFILES: [&str; 10] = [
        "",
        "unconfined",
        "atomos",
        "atomos//sandbox",
        "atomos-sandboxed",
        "atomos-sandboxed//&atomos//sandbox",
        "atomos//sandbox//&atomos-sandboxed",
        "atomos//sandboxed",
        "atomos//sandbox//inner",
        "claude-desktop",
    ];

    /// The index of the sandbox's own profile among [`PROFILES`].
    const SANDBOX_ALONE: usize = 3;

    /// The index of the profile shipped before the sandbox had one.
    const SHIPPED_BEFORE: usize = 2;

    /// The label's mode, as the kernel writes it after the profile -- a
    /// stack of profiles in more than one mode `mixed`.
    const MODES: [&str; 6] = [
        "",
        " (enforce)",
        " (complain)",
        " (kill)",
        " (unconfined)",
        " (mixed)",
    ];

    /// The ends `attr/apparmor/current` gives a label.
    const ENDS: [&str; 4] = ["", "\n", "\0", "\n\0"];

    /// Verifies: REQ-SEC-11. Technique: decision-table, exhaustive. Oracle: specification.
    /// Both verdicts by every label -- every profile, alone and stacked, in
    /// every mode, with every end the kernel gives it --: under the
    /// sandbox's profile alone atomos runs nothing but the inside, which
    /// [`only_the_inside`] lets through before it reads any label, and
    /// stacks the programs' profile on what it starts; under the profile
    /// shipped before the sandbox had one the build is refused; under any
    /// other label nothing is asked, and everything runs. The expected
    /// verdicts are REQ-SEC-11's, each
    /// profile told by its level, never parsed; the label's form is
    /// apparmor(7)'s. The profile that lent the namespace to atomos as a
    /// whole is the class the verdict let through before.
    #[test]
    fn under_the_sandbox_s_profile_alone_only_the_inside_runs_and_what_it_starts_is_stacked() {
        let conditions = [
            Condition {
                name: "profile",
                levels: &PROFILES,
            },
            Condition {
                name: "mode",
                levels: &MODES,
            },
            Condition {
                name: "end",
                levels: &["none", "newline", "nul", "newline and nul"],
            },
        ];
        let judged = judge(
            &conditions,
            |rule| {
                let label = format!("{}{}{}", PROFILES[rule[0]], MODES[rule[1]], ENDS[rule[2]]);
                (programs_under(&label), runs(&label))
            },
            |rule| {
                let programs = match rule[0] {
                    SANDBOX_ALONE => Programs::Stacked,
                    SHIPPED_BEFORE => Programs::Older,
                    _ => Programs::Unchanged,
                };
                (programs, rule[0] != SANDBOX_ALONE)
            },
        )
        .unwrap_or_else(|disagreement| panic!("{}", said(&disagreement)));
        assert_eq!(judged.rules(), 240);
        // The profile turns the verdicts; the mode and the end turn no
        // rule.
        for (condition, turns) in [("profile", true), ("mode", false), ("end", false)] {
            assert_eq!(
                judged.pair(condition).map(|pair| pair.is_some()),
                Ok(turns),
                "{condition}"
            );
        }
    }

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
        // A label that cannot be read refuses the build at the step that
        // confines the programs, said with where and why, and nothing is
        // asked: it may be the sandbox's, whose programs would then run
        // under it unstacked.
        let _ = std::fs::remove_file(&exec);
        let unreadable = dir.join("unreadable");
        std::fs::create_dir(&unreadable).expect("a directory where the label is");
        let refused = confine_the_programs(&unreadable, &exec).expect_err("refused");
        let super::Error::SetUp {
            step: super::super::Step::Confined,
            errno,
            ..
        } = &refused
        else {
            panic!("refused at the step that confines the programs: {refused:?}");
        };
        assert_eq!(
            *errno,
            Some(atomos_syscall_process::Errno::ISDIR.raw_os_error())
        );
        let said = said(&refused);
        assert!(
            said.contains(&format!(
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

    /// Verifies: REQ-SEC-11. Technique: partition (the read's answers).
    /// Oracle: specification -- the kernel's own answers for no `AppArmor`,
    /// `ENOENT` where it is not built in and `EINVAL` where it is not active
    /// (`security_getprocattr`'s default), and a label otherwise. A security
    /// invariant (class S): a label not read is never taken for
    /// `unconfined`, since what the sandbox runs and stacks is decided by it.
    #[test]
    fn only_the_kernel_s_answers_for_no_apparmor_are_taken_for_none() {
        use std::io::{Error, ErrorKind};

        use atomos_syscall_process::Errno;

        let errno = |errno: Errno| Error::from_raw_os_error(errno.raw_os_error());
        let read = |text: &str| Ok(Some(text.to_owned()));
        assert_eq!(
            without_apparmor(read("unconfined\n")).expect("a label"),
            Some("unconfined\n".to_owned())
        );
        assert_eq!(without_apparmor(Ok(None)).expect("absent"), None);
        assert_eq!(
            without_apparmor(Err(errno(Errno::INVAL))).expect("not active"),
            None
        );
        for refused in [Errno::ACCESS, Errno::PERM, Errno::IO, Errno::NOMEM] {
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
}
