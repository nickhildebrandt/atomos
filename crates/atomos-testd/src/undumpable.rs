// SPDX-License-Identifier: Apache-2.0

//! A secret holder of the person's own, for the QEMU test `workflows`
//! (finding attack-r48-1; `docs/modules/hardening.md`, "Who may trace a
//! process"): `hold-undumpable` makes itself undumpable, as each secret
//! holder of class T does (decision 0139), says so and holds until it is
//! stopped -- with `--own-namespace` after a user namespace of its own made
//! after its exec, as the document store makes one.
//!
//! The kernel judges an undumpable process by the user namespace its
//! program was executed in (`mm->user_ns`), and Yama by the namespace of
//! its credentials: the test tries the holder executed in the machine's
//! namespace, in one of hers (`unshare --user`), and making its own after
//! its exec.

use std::path::PathBuf;
use std::process::ExitCode;

use atomos_syscall::process::{getgid, getuid, set_dumpable};
use atomos_syscall_process::Errno;
use atomos_syscall_process::thread::{UnshareFlags, unshare};

use crate::threads::{SIGTERM, Stop};

/// What `hold-undumpable` says where its arguments are not its own.
const USAGE: &str = "hold-undumpable: usage: hold-undumpable [--own-namespace]";

/// Where a holder's program is judged: in the namespace it was executed in,
/// or in one it made of its own after its exec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holding {
    /// It makes no namespace.
    AsExecuted,
    /// It makes a user namespace of its own after its exec
    /// (`--own-namespace`).
    InItsOwnNamespace,
}

/// How `arguments` ask the holder to hold, where they are its own.
fn holding(arguments: &[String]) -> Option<Holding> {
    match arguments {
        [] => Some(Holding::AsExecuted),
        [own] if own == "--own-namespace" => Some(Holding::InItsOwnNamespace),
        _ => None,
    }
}

/// The files of `/proc/self` a new user namespace is mapped by, each with
/// what is written to it, as `unshare --user --map-current-user` writes
/// them: no group dropped (`setgroups` denied, which an unprivileged map
/// needs), and the person's user `uid` and group `gid` alone mapped, each
/// to itself.
fn maps(uid: u32, gid: u32) -> [(&'static str, String); 3] {
    [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{uid} {uid} 1")),
        ("/proc/self/gid_map", format!("{gid} {gid} 1")),
    ]
}

/// The calls of the kernel's the holder makes, each a function of its own,
/// so that a test answers for one where the kernel would refuse it.
struct Calls {
    /// How it learns it is stopped.
    stop: &'static Stop,
    /// `unshare(CLONE_NEWUSER)`.
    unshared: fn() -> Result<(), Errno>,
    /// A file of `/proc/self` written whole.
    written: fn(&str, &str) -> std::io::Result<()>,
    /// `prctl(PR_SET_DUMPABLE, 0)`.
    undumpable: fn() -> Result<(), Errno>,
    /// The user namespace it is in, as `/proc/self/ns/user` names it.
    namespace: fn() -> std::io::Result<PathBuf>,
}

/// The kernel's own calls.
const KERNEL: Calls = Calls {
    stop: &SIGTERM,
    unshared: || unshare(UnshareFlags::NEWUSER),
    written: |file, contents| std::fs::write(file, contents),
    undumpable: || set_dumpable(false),
    namespace: || std::fs::read_link("/proc/self/ns/user"),
};

/// The calling process, which has no other thread, in a user namespace of
/// its own, mapped as [`maps`] says, by `calls`.
fn own_namespace(calls: &Calls) -> Result<(), String> {
    let (uid, gid) = (getuid().as_raw(), getgid().as_raw());
    (calls.unshared)()
        .map_err(|error| format!("no user namespace was made: {}", atomos_error::said(&error)))?;
    for (file, contents) in maps(uid, gid) {
        (calls.written)(file, &contents)
            .map_err(|error| format!("{file}: {}", atomos_error::said(&error)))?;
    }
    Ok(())
}

/// `hold-undumpable [--own-namespace]`: the holder, undumpable, until it
/// is stopped, as [`held`] holds.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn hold_undumpable(arguments: &[String]) -> ExitCode {
    let Some(holding) = holding(arguments) else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    crate::exited("hold-undumpable", held(holding, &KERNEL))
}

/// Undumpable, after a namespace of its own where `holding` says so, by
/// `calls`: its process and the user namespace it is in said,
/// `atomos-testd holds, undumpable, pid <pid> in user:[<inode>]`, and held
/// until it is stopped, which is said on the way out; the step that
/// failed and why, where one did.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn held(holding: Holding, calls: &Calls) -> Result<(), String> {
    let signals = calls.stop.armed().map_err(|error| {
        format!(
            "SIGTERM could not be read from a signalfd: {}",
            atomos_error::said(&error)
        )
    })?;
    if holding == Holding::InItsOwnNamespace {
        own_namespace(calls)?;
    }
    (calls.undumpable)()
        .map_err(|error| format!("not made undumpable: {}", atomos_error::said(&error)))?;
    let namespace = (calls.namespace)()
        .map_err(|error| format!("its user namespace unread: {}", atomos_error::said(&error)))?;
    println!(
        "atomos-testd holds, undumpable, pid {} in {}",
        std::process::id(),
        namespace.display()
    );
    calls.stop.until(&signals).map_err(|error| {
        format!(
            "the stop could not be waited for: {}",
            atomos_error::said(&error)
        )
    })?;
    println!("atomos-testd held until it was stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::fd::{BorrowedFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    use atomos_syscall_process::Errno;

    use super::{Calls, Holding, held, holding, maps};
    use crate::threads::Stop;

    /// A stop's descriptor with nothing to read yet: a socket of a pair whose
    /// other end stays open, read without waiting (`EAGAIN`).
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the form of a stop's descriptor as `Stop` holds it, which the kernel's may refuse"
    )]
    fn empty() -> Result<OwnedFd, Errno> {
        let (ours, theirs) = UnixStream::pair().expect("a pair of sockets");
        ours.set_nonblocking(true).expect("read without waiting");
        std::mem::forget(theirs);
        Ok(OwnedFd::from(ours))
    }

    /// A wait for a stop the kernel refuses (`EIO`).
    fn refused(_: BorrowedFd<'_>) -> Result<(), Errno> {
        Err(Errno::IO)
    }

    /// A stop whose wait is refused once its descriptor has nothing to read.
    const EMPTY: Stop = Stop {
        made: empty,
        waited: refused,
    };

    /// A stop whose descriptor cannot be made: no descriptor left
    /// (`EMFILE`).
    const NO_DESCRIPTOR: Stop = Stop {
        made: || Err(Errno::MFILE),
        waited: refused,
    };

    /// Every call answered as the kernel answers one that succeeds, the
    /// stop's wait refused; none of them done.
    const ANSWERED: Calls = Calls {
        stop: &EMPTY,
        unshared: || Ok(()),
        written: |_, _| Ok(()),
        undumpable: || Ok(()),
        namespace: || Ok(PathBuf::from("user:[4026531837]")),
    };

    /// Partition over the step that fails: each said with the kernel's
    /// answer, and nothing held after it. The calls are a test's own, so
    /// the test's process is neither made undumpable nor moved into a
    /// namespace.
    #[test]
    fn a_step_the_kernel_refuses_is_said_and_ends_the_holding() {
        let cases: [(Holding, Calls, &str); 6] = [
            (
                Holding::AsExecuted,
                Calls {
                    stop: &NO_DESCRIPTOR,
                    ..ANSWERED
                },
                "SIGTERM could not be read from a signalfd: ",
            ),
            (
                Holding::InItsOwnNamespace,
                Calls {
                    unshared: || Err(Errno::NOSPC),
                    ..ANSWERED
                },
                "no user namespace was made: ",
            ),
            (
                Holding::InItsOwnNamespace,
                Calls {
                    written: |_, _| Err(std::io::ErrorKind::PermissionDenied.into()),
                    ..ANSWERED
                },
                "/proc/self/setgroups: ",
            ),
            (
                Holding::AsExecuted,
                Calls {
                    undumpable: || Err(Errno::INVAL),
                    ..ANSWERED
                },
                "not made undumpable: ",
            ),
            (
                Holding::AsExecuted,
                Calls {
                    namespace: || Err(std::io::ErrorKind::NotFound.into()),
                    ..ANSWERED
                },
                "its user namespace unread: ",
            ),
            (
                Holding::InItsOwnNamespace,
                ANSWERED,
                "the stop could not be waited for: ",
            ),
        ];
        for (holding, calls, said) in cases {
            let why = held(holding, &calls).expect_err(said);
            assert!(why.starts_with(said), "{why}");
            assert!(why.len() > said.len(), "{why}: the kernel's answer said");
        }
    }

    /// The words of `line`, each a `String`, as the program is given them.
    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn the_holder_holds_as_executed_or_in_its_own_namespace_and_takes_nothing_else() {
        assert_eq!(holding(&words("")), Some(Holding::AsExecuted));
        assert_eq!(
            holding(&words("--own-namespace")),
            Some(Holding::InItsOwnNamespace)
        );
        for other in ["--own", "--own-namespace --own-namespace", "60"] {
            assert_eq!(holding(&words(other)), None, "{other}");
        }
    }

    #[test]
    fn a_namespace_maps_the_person_alone_to_herself() {
        assert_eq!(
            maps(1000, 1001),
            [
                ("/proc/self/setgroups", "deny".to_owned()),
                ("/proc/self/uid_map", "1000 1000 1".to_owned()),
                ("/proc/self/gid_map", "1001 1001 1".to_owned()),
            ]
        );
    }
}
