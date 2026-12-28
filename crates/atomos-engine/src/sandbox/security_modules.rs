// SPDX-License-Identifier: Apache-2.0

//! The `AppArmor` profile a build's programs are put under where atomos runs
//! under its own, and Ubuntu's switch that restricts user namespaces: why a
//! security module refuses the sandbox is the probe's cause table
//! (`probe.rs`).

use std::path::Path;

use atomos_error::said;

use super::Error;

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
/// are what this thread is. Under `atomos` itself, the profile shipped
/// before the sandbox had one of its own, the build is refused, saying how
/// to install the current one, as it is where the request cannot be made.
pub(super) fn confine_the_programs(current: &Path, exec: &Path) -> Result<(), Error> {
    let label = std::fs::read_to_string(current).unwrap_or_default();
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
/// first, before it reads its arguments (REQ-SEC-11).
pub(super) fn only_the_inside(current: &Path, inside: bool) -> Result<(), Error> {
    let label = std::fs::read_to_string(current).unwrap_or_default();
    if runs(&label, inside) {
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

/// Whether atomos runs what it was asked where it runs under the `AppArmor`
/// label `label`, as `attr/apparmor/current` says it: anything but under
/// the sandbox's profile alone, and there the inside of a sandbox
/// (`inside`) alone -- the decision of [`only_the_inside`], apart from the
/// file it reads.
fn runs(label: &str, inside: bool) -> bool {
    inside || profile_of(label) != SANDBOX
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

    use super::{Programs, confine_the_programs, only_the_inside, programs_under, runs};

    /// The profiles of a label: none -- no `AppArmor` --, unconfined, the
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
    /// every mode, with every end the kernel gives it -- and whether a
    /// sandbox's inside was asked: under the sandbox's profile alone atomos
    /// runs nothing but the inside and stacks the programs' profile on what
    /// it starts; under the profile shipped before the sandbox had one the
    /// build is refused; under any other label nothing is asked, and
    /// everything runs. The expected verdicts are REQ-SEC-11's, each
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
            Condition {
                name: "inside",
                levels: &["no", "yes"],
            },
        ];
        let judged = judge(
            &conditions,
            |rule| {
                let label = format!("{}{}{}", PROFILES[rule[0]], MODES[rule[1]], ENDS[rule[2]]);
                (programs_under(&label), runs(&label, rule[3] == 1))
            },
            |rule| {
                let programs = match rule[0] {
                    SANDBOX_ALONE => Programs::Stacked,
                    SHIPPED_BEFORE => Programs::Older,
                    _ => Programs::Unchanged,
                };
                (programs, rule[0] != SANDBOX_ALONE || rule[3] == 1)
            },
        )
        .unwrap_or_else(|disagreement| panic!("{}", said(&disagreement)));
        assert_eq!(judged.rules(), 480);
        // The profile and the request turn the verdicts; the mode and the
        // end turn no rule.
        for (condition, turns) in [
            ("profile", true),
            ("mode", false),
            ("end", false),
            ("inside", true),
        ] {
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
}
