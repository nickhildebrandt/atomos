// SPDX-License-Identifier: Apache-2.0

//! `confinement <landlock or seccomp>`: whether the running kernel lays,
//! for a process without privileges, the two layers a helper of the
//! desktop's confines itself with (decision 0139) -- what the claims
//! `hardening:confinement/landlock` and `hardening:confinement/seccomp` run,
//! each in a transient unit of a user of its own that holds no capability.
//!
//! The kernel is asked as a helper asks it: Landlock for its ABI, which a
//! kernel built without it or started without it does not answer, and one
//! below [`LANDLOCK_ABI`] does not answer as a helper needs; and a seccomp
//! filter installed under `no_new_privs`, the one way a process without
//! `CAP_SYS_ADMIN` may install one. The filter allows every call: what is
//! asked is that one installs, not what it refuses, which the confinement
//! crate's own tests ask.

use atomos_confinement::layers::LANDLOCK_ABI;
use atomos_syscall::landlock::landlock_abi_version;
use atomos_syscall::seccomp::{Action, Instruction, seccomp_set_mode_filter};
use atomos_syscall::thread::{CapabilitySets, capabilities, set_no_new_privs};
use atomos_syscall_process::Errno;

/// The layer whose claim asks for the kernel's Landlock ABI.
pub(crate) const LANDLOCK: &str = "landlock";

/// The layer whose claim installs a seccomp filter.
pub(crate) const SECCOMP: &str = "seccomp";

/// What kept a layer from being laid.
#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("confinement <{LANDLOCK} or {SECCOMP}>")]
    Usage,
    #[error("the kernel speaks no Landlock")]
    Unspoken(#[source] Errno),
    #[error("the kernel speaks Landlock ABI {0}, and a helper needs {LANDLOCK_ABI}")]
    Older(u32),
    #[error("the process's capabilities could not be read")]
    Unread(#[source] Errno),
    #[error(
        "the process holds the capabilities {0:?}, and a filter it installs says nothing of one \
         that holds none"
    )]
    Privileged(atomos_syscall::thread::CapabilitySet),
    #[error("no_new_privs could not be set")]
    Privileges(#[source] Errno),
    #[error("the kernel installed no filter")]
    Uninstalled(#[source] Errno),
    #[error("what was found could not be written")]
    Unwritten(#[source] std::io::Error),
}

/// `confinement <layer>`, run: what the kernel answered, on standard
/// output, or why the layer could not be laid, on standard error.
pub(crate) fn asked(arguments: &[String]) -> Result<(), String> {
    told(laid(arguments))
}

/// What a command of the harness's found, written as a line of its own to
/// standard output, or why nothing was found, said whole -- the one writer
/// of this command's answers and of `opened-beneath`'s
/// (`crate::opened_beneath`).
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn told(found: Result<String, impl std::error::Error>) -> Result<(), String> {
    written(found, std::io::Stdout::lock(&std::io::stdout()))
}

/// [`told`], to `out`.
fn written(
    found: Result<String, impl std::error::Error>,
    mut out: impl std::io::Write,
) -> Result<(), String> {
    let found = found.map_err(|error| atomos_error::said(&error))?;
    writeln!(out, "{found}").map_err(|error| atomos_error::said(&Error::Unwritten(error)))
}

/// [`asked`]: what was found.
fn laid(arguments: &[String]) -> Result<String, Error> {
    match arguments {
        [layer] if layer == LANDLOCK => spoken(landlock_abi_version()),
        [layer] if layer == SECCOMP => installed(capabilities()),
        _ => Err(Error::Usage),
    }
}

/// The kernel's answer to a question for its Landlock ABI, held to the one a
/// helper needs.
fn spoken(version: Result<u32, Errno>) -> Result<String, Error> {
    let version = version.map_err(Error::Unspoken)?;
    if version < LANDLOCK_ABI {
        return Err(Error::Older(version));
    }
    Ok(format!(
        "the kernel speaks Landlock ABI {version}; a helper needs {LANDLOCK_ABI}"
    ))
}

/// A filter that allows every call installed on the calling thread, by a
/// process that holds the capabilities `held`, after it set `no_new_privs`
/// -- refused to one that holds any, effective or permitted, whose install
/// would prove nothing of a helper's.
fn installed(held: Result<CapabilitySets, Errno>) -> Result<String, Error> {
    let held = held.map_err(Error::Unread)?;
    let any = held.effective | held.permitted;
    if !any.is_empty() {
        return Err(Error::Privileged(any));
    }
    set_no_new_privs(true).map_err(Error::Privileges)?;
    seccomp_set_mode_filter(&[Instruction::give(Action::Allow)]).map_err(Error::Uninstalled)?;
    Ok("a process without capabilities installed a seccomp filter under no_new_privs".to_owned())
}

#[cfg(test)]
mod tests {
    use atomos_syscall::thread::{CapabilitySet, CapabilitySets};
    use atomos_syscall_process::Errno;

    use super::{Error, LANDLOCK, SECCOMP};

    fn arguments(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn a_kernel_is_held_to_the_landlock_abi_a_helper_needs() {
        assert_eq!(
            super::spoken(Ok(6)).expect("the ABI a helper needs"),
            "the kernel speaks Landlock ABI 6; a helper needs 6"
        );
        assert!(super::spoken(Ok(7)).is_ok());
        assert!(matches!(super::spoken(Ok(5)), Err(Error::Older(5))));
        // A kernel started without Landlock, and one built without it.
        for errno in [Errno::OPNOTSUPP, Errno::NOSYS] {
            assert!(matches!(
                super::spoken(Err(errno)),
                Err(Error::Unspoken(said)) if said == errno
            ));
        }
    }

    #[test]
    fn this_kernel_speaks_the_landlock_a_helper_needs_and_says_so() {
        // Linux 6.12, which every host of the project's and the image run.
        let said = super::laid(&arguments(&[LANDLOCK])).expect("the ABI a helper needs");
        assert!(
            said.starts_with("the kernel speaks Landlock ABI "),
            "{said}"
        );
        assert_eq!(super::asked(&arguments(&[LANDLOCK])), Ok(()));
    }

    #[test]
    fn a_filter_is_installed_only_by_a_process_that_holds_no_capability() {
        let held = |effective| {
            Ok(CapabilitySets {
                effective,
                permitted: effective,
                inheritable: CapabilitySet::empty(),
            })
        };
        assert!(matches!(
            super::installed(held(CapabilitySet::SYS_ADMIN)),
            Err(Error::Privileged(set)) if set == CapabilitySet::SYS_ADMIN
        ));
        // One held but not raised is held all the same.
        assert!(matches!(
            super::installed(Ok(CapabilitySets {
                effective: CapabilitySet::empty(),
                permitted: CapabilitySet::NET_ADMIN,
                inheritable: CapabilitySet::empty(),
            })),
            Err(Error::Privileged(set)) if set == CapabilitySet::NET_ADMIN
        ));
        assert!(matches!(
            super::installed(Err(Errno::PERM)),
            Err(Error::Unread(Errno::PERM))
        ));
        // And installed for good, on a thread of the test's own: one that
        // allows every call, which the thread then makes as before.
        let came = std::thread::spawn(move || {
            let came = super::installed(held(CapabilitySet::empty()));
            (
                came,
                atomos_syscall::thread::no_new_privs(),
                std::fs::read("/proc/thread-self/status"),
            )
        })
        .join()
        .expect("the thread");
        let (came, unprivileged, status) = came;
        assert_eq!(
            came.expect("installed"),
            "a process without capabilities installed a seccomp filter under no_new_privs"
        );
        assert_eq!(unprivileged, Ok(true));
        let status = String::from_utf8(status.expect("read under the filter")).expect("text");
        assert!(
            status.lines().any(|line| line == "Seccomp:\t2"),
            "the thread is filtered:\n{status}"
        );
    }

    #[test]
    fn the_subcommand_installs_a_filter_where_the_process_holds_no_capability() {
        let held = atomos_syscall::thread::capabilities().expect("read");
        let unprivileged = (held.effective | held.permitted).is_empty();
        let came = std::thread::spawn(|| super::laid(&arguments(&[SECCOMP])))
            .join()
            .expect("the thread");
        match came {
            Ok(said) => {
                assert!(unprivileged, "installed holding capabilities");
                assert_eq!(
                    said,
                    "a process without capabilities installed a seccomp filter under no_new_privs"
                );
            }
            Err(error) => {
                assert!(!unprivileged, "{}", atomos_error::said(&error));
                assert!(matches!(error, Error::Privileged(_)));
            }
        }
    }

    #[test]
    fn a_layer_nobody_names_is_said_how_it_is_asked_for() {
        for words in [&[][..], &["landlock", "seccomp"], &["apparmor"]] {
            assert!(matches!(super::laid(&arguments(words)), Err(Error::Usage)));
        }
        assert_eq!(
            super::asked(&arguments(&["apparmor"])),
            Err("confinement <landlock or seccomp>".to_owned())
        );
    }

    /// The one writer of the commands' answers: what was found written as a
    /// line of its own; why nothing was found said whole, nothing written;
    /// and an output that takes nothing said as what could not be done.
    #[test]
    fn what_was_found_and_could_not_be_written_is_said() {
        /// A standard output that takes nothing.
        struct Closed;
        impl std::io::Write for Closed {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut out = Vec::new();
        assert_eq!(
            super::written(Ok::<_, Error>("found".to_owned()), &mut out),
            Ok(())
        );
        assert_eq!(out, b"found\n");
        let mut out = Vec::new();
        assert_eq!(
            super::written(Err::<String, _>(Error::Usage), &mut out),
            Err("confinement <landlock or seccomp>".to_owned())
        );
        assert_eq!(out, b"");
        let unwritten = super::written(Ok::<_, Error>("found".to_owned()), Closed);
        assert!(
            unwritten
                .as_ref()
                .is_err_and(|said| said.starts_with("what was found could not be written")),
            "{unwritten:?}"
        );
    }

    #[test]
    fn each_failure_is_said_as_what_could_not_be_done() {
        let said = |error: &Error| atomos_error::said(error);
        for (error, text) in [
            (Error::Usage, "confinement <landlock or seccomp>"),
            (
                Error::Unspoken(Errno::OPNOTSUPP),
                "the kernel speaks no Landlock",
            ),
            (
                Error::Older(5),
                "the kernel speaks Landlock ABI 5, and a helper needs 6",
            ),
            (
                Error::Unread(Errno::PERM),
                "the process's capabilities could not be read",
            ),
            (
                Error::Privileged(CapabilitySet::SYS_ADMIN),
                "the process holds the capabilities",
            ),
            (
                Error::Privileges(Errno::INVAL),
                "no_new_privs could not be set",
            ),
            (
                Error::Uninstalled(Errno::ACCESS),
                "the kernel installed no filter",
            ),
            (
                Error::Unwritten(std::io::ErrorKind::BrokenPipe.into()),
                "what was found could not be written",
            ),
        ] {
            assert!(said(&error).starts_with(text), "{}", said(&error));
        }
    }
}
