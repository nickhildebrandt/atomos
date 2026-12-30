// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask __workspaces USER` ([`run`]): where the QEMU tests'
//! workspaces of a user lie for this checkout, as `atomos_test_workspaces`
//! makes them (roadmap M0.550).

use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_output::Output;

use crate::task::{Misread, operand};

/// `cargo xtask __workspaces USER`: where the QEMU tests' workspaces of the
/// user its operand names, a user ID, lie for this checkout -- the user's
/// directory and the prefix every workspace's name of this checkout begins
/// with there, a tab between them, as `atomos_test_workspaces` makes them,
/// the one place the test harness makes them by too (roadmap M0.550). What
/// a script asks that looks for them: a red run's evidence copied home, a
/// sweep of the workspaces left. It says `/var/tmp`'s, which every machine
/// the tests run on has (FHS 3.0, 5.15); the harness takes the system's
/// temporary directory only on a machine without one, where no script
/// looks.
pub(super) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let user: atomos_task_grammar::grammar::User = operand(invocation, 0)?;
    output.answer(&workspaces_of(user.0));
    Ok(ExitCode::SUCCESS)
}

/// What `__workspaces` says for the user `user`: the user's directory of
/// workspaces and this checkout's prefix, a tab between, a line.
fn workspaces_of(user: u32) -> String {
    let under = std::path::Path::new(atomos_test_workspaces::WORKSPACES);
    format!(
        "{}\t{}\n",
        atomos_test_workspaces::users(under, user).display(),
        atomos_test_workspaces::checkout_prefix(atomos_test_workspaces::CHECKOUT)
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::process::ExitCode;

    use atomos_output::Output;

    use super::workspaces_of;
    use crate::task::tests::refusal;
    use crate::task::{USAGE, dispatch};

    /// Verifies: REQ-CI-6120. Technique: partition -- one user ID, none,
    /// two, a word that is no number, a signed one, and one past a user
    /// ID's 32 bits. Oracle: specification -- the user's directory and this
    /// checkout's prefix the harness makes its workspaces by, and the usage
    /// error and its status otherwise.
    #[test]
    fn the_workspaces_command_says_the_user_s_directory_and_the_checkout_s_prefix() {
        let prefix = atomos_test_workspaces::checkout_prefix(atomos_test_workspaces::CHECKOUT);
        assert_eq!(
            workspaces_of(1044),
            format!("/var/tmp/atomos-qemu-1044\t{prefix}\n")
        );
        let (output, kept) = Output::kept(false);
        let command = |words: &[&str]| {
            dispatch(
                ["xtask", "__workspaces"]
                    .iter()
                    .chain(words)
                    .map(OsString::from)
                    .collect(),
                &output,
            )
        };
        assert_eq!(command(&["0"]), ExitCode::SUCCESS);
        assert_eq!(
            kept.answered(),
            format!("/var/tmp/atomos-qemu-0\t{prefix}\n")
        );
        for misused in [
            &[][..],
            &["1044", "1045"][..],
            &["lane44"][..],
            &["-1"][..],
            &["+1044"][..],
            &["4294967296"][..],
        ] {
            let (said, status) = refusal(&[&["__workspaces"][..], misused].concat());
            assert_eq!(status, USAGE, "{misused:?}: {said}");
            assert!(said.starts_with("cargo xtask: "), "{misused:?}: {said}");
        }
    }
}
