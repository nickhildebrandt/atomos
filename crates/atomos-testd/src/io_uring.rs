// SPDX-License-Identifier: Apache-2.0

//! `io-uring <privileged or unprivileged>`: whether the running kernel
//! refuses `io_uring` to a process, by its own switch -- what the claims
//! `hardening:io_uring/refused/privileged` and
//! `hardening:io_uring/refused/unprivileged` run, each in a transient unit
//! of its own: root's, holding every capability, and the overflow user's,
//! holding none (D-20261227-1555-9).
//!
//! The kernel is asked as a program would ask it, by `io_uring_setup(2)`,
//! and the claim holds only where it answers `EPERM`: the answer of
//! `kernel.io_uring_disabled` at 2, which refuses every process. Two things
//! are held of the asking process first, so that the answer is the
//! switch's and no other's: that it is under no seccomp filter -- a
//! filter's refusal says nothing of the kernel's switch -- and that it
//! holds exactly what its side names: `CAP_SYS_ADMIN`, which the switch's
//! value 1 still lets through, for the privileged side, and no capability
//! at all for the other.

use atomos_syscall::system::io_uring_creatable;
use atomos_syscall::thread::{CapabilitySet, CapabilitySets, capabilities};
use atomos_syscall_process::Errno;

/// The side asked as root, holding `CAP_SYS_ADMIN`.
pub(crate) const PRIVILEGED: &str = "privileged";

/// The side asked by a process that holds no capability.
pub(crate) const UNPRIVILEGED: &str = "unprivileged";

/// Where the kernel says the calling thread's seccomp mode.
const STATUS: &str = "/proc/thread-self/status";

atomos_error::error! {
    /// What kept the kernel's refusal from being seen.
    #[derive(Debug)]
    enum Error {
        #[error("io-uring <{PRIVILEGED} or {UNPRIVILEGED}>")]
        Usage,
        #[error("the process's capabilities could not be read")]
        Unread(#[source] Errno),
        #[error(
            "the process holds no CAP_SYS_ADMIN, which the switch's value 1 lets through: its \
             refusal says nothing of a privileged process's"
        )]
        Unprivileged,
        #[error(
            "the process holds the capabilities {0:?}, and its refusal says nothing of a process \
             that holds none"
        )]
        Privileged(CapabilitySet),
        #[error("the kernel's word on the process's seccomp mode could not be read")]
        Status(#[source] std::io::Error),
        #[error("the kernel says no seccomp mode of the process")]
        Unsaid,
        #[error(
            "the process is under seccomp mode {0}, whose refusal is a filter's, not the kernel's \
             switch"
        )]
        Filtered(String),
        #[error("the kernel created an io_uring instance for the process")]
        Created,
        #[error("the kernel answered io_uring_setup otherwise than with the EPERM of its switch")]
        Answered(#[source] Errno),
        #[error("what was found could not be written")]
        Unwritten(#[source] std::io::Error),
    }
}

/// `io-uring <side>`, run: what the kernel answered, on standard output, or
/// why it was not its switch's refusal, on standard error.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn asked(arguments: &[String]) -> Result<(), String> {
    side(arguments)
        .and_then(|privileged| {
            refused(
                privileged,
                capabilities(),
                std::fs::read_to_string(STATUS),
                io_uring_creatable(),
                std::io::stdout().lock(),
            )
        })
        .map_err(|error| atomos_error::said(&error))
}

/// The side `arguments` name: whether the process is asked as the
/// privileged one.
fn side(arguments: &[String]) -> Result<bool, Error> {
    match arguments {
        [side] if side == PRIVILEGED => Ok(true),
        [side] if side == UNPRIVILEGED => Ok(false),
        _ => Err(Error::Usage),
    }
}

/// [`asked`] of a process of the side `privileged` says that holds `held`,
/// whose status is `status`, and that the kernel answered `answered`: what
/// was found written to `out`.
fn refused(
    privileged: bool,
    held: Result<CapabilitySets, Errno>,
    status: Result<String, std::io::Error>,
    answered: Result<(), Errno>,
    mut out: impl std::io::Write,
) -> Result<(), Error> {
    let held = held.map_err(Error::Unread)?;
    let any = held.effective | held.permitted;
    if privileged && !held.effective.contains(CapabilitySet::SYS_ADMIN) {
        return Err(Error::Unprivileged);
    }
    if !privileged && !any.is_empty() {
        return Err(Error::Privileged(any));
    }
    unfiltered(&status.map_err(Error::Status)?)?;
    // `EPERM` alone: every image lays Debian's kernel, which has io_uring,
    // until M24.13 lays the line's, built without it. Then the answer
    // expected (`ENOSYS`) is derived from that kernel's configuration
    // (M24.13 waits for it); until then any other answer is a fault said.
    match answered {
        Err(Errno::PERM) => {}
        Ok(()) => return Err(Error::Created),
        Err(errno) => return Err(Error::Answered(errno)),
    }
    let holding = if privileged {
        "holding CAP_SYS_ADMIN"
    } else {
        "holding no capability"
    };
    writeln!(
        out,
        "the kernel refused io_uring_setup with EPERM to a process {holding}, under no seccomp \
         filter"
    )
    .map_err(Error::Unwritten)
}

/// That the thread whose `status` this is runs under no seccomp filter:
/// its `Seccomp:` line says mode 0.
fn unfiltered(status: &str) -> Result<(), Error> {
    let mode = status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp:"))
        .map(str::trim)
        .ok_or(Error::Unsaid)?;
    if mode == "0" {
        Ok(())
    } else {
        Err(Error::Filtered(mode.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::thread::{CapabilitySet, CapabilitySets, set_capabilities};
    use atomos_syscall_process::Errno;

    use super::{Error, PRIVILEGED, UNPRIVILEGED};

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

    fn arguments(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Sets holding `effective`, raised and permitted alike.
    fn holding(effective: CapabilitySet) -> CapabilitySets {
        CapabilitySets {
            effective,
            permitted: effective,
            inheritable: CapabilitySet::empty(),
        }
    }

    /// A thread's status as the kernel writes it, under seccomp mode `mode`.
    fn status(mode: &str) -> String {
        format!("Name:\tatomos-testd\nNoNewPrivs:\t0\nSeccomp:\t{mode}\nSeccomp_filters:\t0\n")
    }

    /// The side `privileged` says asked of a process holding `held`, whose
    /// seccomp mode is `mode` and that the kernel answered `answered`: the
    /// verdict, and what was written.
    fn asked(
        privileged: bool,
        held: CapabilitySet,
        mode: &str,
        answered: Result<(), Errno>,
    ) -> (Result<(), Error>, String) {
        let mut out = Vec::new();
        let verdict = super::refused(
            privileged,
            Ok(holding(held)),
            Ok(status(mode)),
            answered,
            &mut out,
        );
        (verdict, String::from_utf8(out).expect("text"))
    }

    /// Verifies: REQ-SEC-251. Technique: decision-table. Oracle: specification.
    ///
    /// Every rule of the verdict's table: the side and what its process
    /// holds, its seccomp mode, and the kernel's answer -- held only where
    /// the process is the side's, unfiltered, and refused `EPERM`, which is
    /// the switch's answer; each other cell said as what it is.
    #[test]
    fn a_refusal_holds_only_where_it_is_the_switch_s_to_the_side_s_process() {
        let admin = CapabilitySet::SYS_ADMIN | CapabilitySet::NET_ADMIN;
        let none = CapabilitySet::empty();
        // The two rules that hold.
        let (verdict, said) = asked(true, admin, "0", Err(Errno::PERM));
        assert!(verdict.is_ok());
        assert_eq!(
            said,
            "the kernel refused io_uring_setup with EPERM to a process holding CAP_SYS_ADMIN, \
             under no seccomp filter\n"
        );
        let (verdict, said) = asked(false, none, "0", Err(Errno::PERM));
        assert!(verdict.is_ok());
        assert_eq!(
            said,
            "the kernel refused io_uring_setup with EPERM to a process holding no capability, \
             under no seccomp filter\n"
        );
        // A side asked by a process that is not the side's.
        assert!(matches!(
            asked(true, CapabilitySet::NET_ADMIN, "0", Err(Errno::PERM)).0,
            Err(Error::Unprivileged)
        ));
        assert!(matches!(
            asked(false, CapabilitySet::NET_ADMIN, "0", Err(Errno::PERM)).0,
            Err(Error::Privileged(set)) if set == CapabilitySet::NET_ADMIN
        ));
        // One held but not raised is held all the same.
        assert!(matches!(
            super::refused(
                false,
                Ok(CapabilitySets {
                    effective: none,
                    permitted: CapabilitySet::SYS_ADMIN,
                    inheritable: none,
                }),
                Ok(status("0")),
                Err(Errno::PERM),
                Vec::new(),
            ),
            Err(Error::Privileged(set)) if set == CapabilitySet::SYS_ADMIN
        ));
        // A filter's refusal, strict mode's and a filter's alike.
        for mode in ["1", "2"] {
            assert!(matches!(
                asked(false, none, mode, Err(Errno::PERM)).0,
                Err(Error::Filtered(said)) if said == mode
            ));
        }
        // An instance made, and a kernel built without io_uring.
        for (privileged, held) in [(true, admin), (false, none)] {
            assert!(matches!(
                asked(privileged, held, "0", Ok(())).0,
                Err(Error::Created)
            ));
            assert!(matches!(
                asked(privileged, held, "0", Err(Errno::NOSYS)).0,
                Err(Error::Answered(Errno::NOSYS))
            ));
        }
        // Nothing written where it did not hold.
        assert_eq!(asked(true, admin, "0", Ok(())).1, "");
    }

    /// Verifies: REQ-SEC-251. Technique: fault-injection. Oracle: specification.
    ///
    /// Every failure to see the process as it is, injected where it occurs:
    /// its capabilities unread, its status unread or silent on seccomp, the
    /// answer unwritten -- each said as what could not be done, never a
    /// verdict.
    #[test]
    fn what_could_not_be_read_or_written_is_no_verdict() {
        let none = || Ok(holding(CapabilitySet::empty()));
        let refused = |held, status, out: &mut dyn std::io::Write| {
            super::refused(false, held, status, Err(Errno::PERM), out)
        };
        assert!(matches!(
            refused(Err(Errno::PERM), Ok(status("0")), &mut Vec::new()),
            Err(Error::Unread(Errno::PERM))
        ));
        assert!(matches!(
            refused(
                none(),
                Err(std::io::ErrorKind::NotFound.into()),
                &mut Vec::new()
            ),
            Err(Error::Status(_))
        ));
        assert!(matches!(
            refused(none(), Ok("Name:\tx\n".to_owned()), &mut Vec::new()),
            Err(Error::Unsaid)
        ));
        assert!(matches!(
            refused(none(), Ok(status("0")), &mut Closed),
            Err(Error::Unwritten(_))
        ));
    }

    /// Verifies: REQ-SEC-251. Technique: partition. Oracle: specification.
    ///
    /// Each side by its name, and none, two or one nobody names: said how
    /// the command is called, before anything is asked of the kernel.
    #[test]
    fn a_side_nobody_names_is_said_how_it_is_asked_for() {
        assert!(matches!(super::side(&arguments(&[PRIVILEGED])), Ok(true)));
        assert!(matches!(
            super::side(&arguments(&[UNPRIVILEGED])),
            Ok(false)
        ));
        for words in [&[][..], &[PRIVILEGED, UNPRIVILEGED], &["root"]] {
            assert!(matches!(super::side(&arguments(words)), Err(Error::Usage)));
        }
        assert_eq!(
            super::asked(&arguments(&["root"])),
            Err("io-uring <privileged or unprivileged>".to_owned())
        );
    }

    /// Verifies: REQ-SEC-251. Technique: partition. Oracle: observation.
    ///
    /// The subcommand run whole on this machine's kernel, by a thread that
    /// gave up every capability: its verdict is what the kernel's switch,
    /// read from procfs, says a process without a capability is answered --
    /// held where the switch refuses it, an instance said where it does not,
    /// another answer said where the kernel has no `io_uring` -- or, where
    /// the thread runs under a seccomp filter of the harness's, that filter
    /// said. The switch's other values are the claims' rows on a booted
    /// image, whose breaker sets it.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test empties a thread's sets to ask the kernel's switch as an unprivileged process: atomos_syscall::thread::set_capabilities, the one way a thread's three capability sets are set (ci/owners.tsv, D-20261231-0912)"
    )]
    fn the_subcommand_asks_this_kernel_as_its_switch_says() {
        let switch = std::fs::read_to_string("/proc/sys/kernel/io_uring_disabled");
        let group = std::fs::read_to_string("/proc/sys/kernel/io_uring_group");
        let (dropped, status, verdict) = std::thread::spawn(|| {
            let dropped = set_capabilities(holding(CapabilitySet::empty()));
            let status = std::fs::read_to_string("/proc/thread-self/status");
            (dropped, status, super::asked(&arguments(&[UNPRIVILEGED])))
        })
        .join()
        .expect("the thread");
        assert_eq!(dropped, Ok(()));
        let mode = status
            .expect("the thread's status")
            .lines()
            .find_map(|line| line.strip_prefix("Seccomp:"))
            .map(|mode| mode.trim().to_owned())
            .expect("a seccomp mode");
        let said = |error: Error| Err(atomos_error::said(&error));
        if mode != "0" {
            assert_eq!(verdict, said(Error::Filtered(mode)));
            return;
        }
        match switch.as_deref().map(str::trim) {
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
                assert_eq!(verdict, said(Error::Answered(Errno::NOSYS)));
            }
            Ok("0") => assert_eq!(verdict, said(Error::Created)),
            Ok("2") => assert_eq!(verdict, Ok(())),
            // Let through by its group alone, which -1 is none of.
            Ok("1")
                if group
                    .as_deref()
                    .map(str::trim)
                    .is_ok_and(|group| group == "-1") =>
            {
                assert_eq!(verdict, Ok(()));
            }
            Ok("1") => assert!(
                verdict == Ok(()) || verdict == said(Error::Created),
                "{verdict:?}"
            ),
            Ok(other) => panic!("io_uring_disabled is {other}, which the kernel never holds"),
        }
    }

    /// Verifies: REQ-SEC-251. Technique: partition. Oracle: specification.
    ///
    /// Each failure is said as what could not be done.
    #[test]
    fn each_failure_is_said_as_what_kept_the_refusal_from_being_seen() {
        let said = |error: &Error| atomos_error::said(error);
        for (error, text) in [
            (Error::Usage, "io-uring <privileged or unprivileged>"),
            (
                Error::Unread(Errno::PERM),
                "the process's capabilities could not be read",
            ),
            (
                Error::Unprivileged,
                "the process holds no CAP_SYS_ADMIN, which the switch's value 1 lets through",
            ),
            (
                Error::Privileged(CapabilitySet::SYS_ADMIN),
                "the process holds the capabilities",
            ),
            (
                Error::Status(std::io::ErrorKind::NotFound.into()),
                "the kernel's word on the process's seccomp mode could not be read",
            ),
            (
                Error::Unsaid,
                "the kernel says no seccomp mode of the process",
            ),
            (
                Error::Filtered("2".to_owned()),
                "the process is under seccomp mode 2, whose refusal is a filter's",
            ),
            (
                Error::Created,
                "the kernel created an io_uring instance for the process",
            ),
            (
                Error::Answered(Errno::NOSYS),
                "the kernel answered io_uring_setup otherwise than with the EPERM of its switch",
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
