// SPDX-License-Identifier: Apache-2.0

//! The seccomp filter: the calls handed to the answering thread, the calls
//! refused as a kernel without them refuses them, and the flags the reviewed
//! kernel does not have.

use std::io;

use libseccomp::{ScmpAction, ScmpFilterContext, ScmpSyscall};
use rustix::io::Errno;

use super::{
    ASKING, AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_REMOVEDIR, AT_STATX_SYNC_TYPE, AT_SYMLINK_FOLLOW,
    AT_SYMLINK_NOFOLLOW, CAPABLE, CHANGING, CLONE_THREAD, CLONING, CREATING, CREATING_OPENS,
    ENDING, FORKING, HIDING, MOVING, NAMESPACES, NEWEST_REVIEWED, NEWTIME, O_CREAT, PEERING,
    PRCTL_WATCHED, REFUSED_UP_TO, RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT, ROOTING,
    SIGNALLING, SO_PEERCRED, SOL_SOCKET, SURFACE, SWITCHING, TELLING, UNSEEN,
};

/// Every call the filter hands to the answering thread unconditionally.
fn watched() -> impl Iterator<Item = &'static &'static str> {
    CHANGING
        .iter()
        .chain(TELLING)
        .chain(SWITCHING)
        .chain(HIDING)
        .chain(ASKING)
        .chain(CREATING)
        .chain(CAPABLE)
        .chain(MOVING)
        .chain(ENDING)
        .chain(ROOTING)
        .chain(FORKING)
        .chain(SIGNALLING)
}

/// A call the filter names, as this machine's libseccomp numbers it.
///
/// Every name here is a call x86-64 has had since Linux 5.6 and libseccomp
/// 2.5 knows ([`ready`] asks for both), so a name libseccomp cannot number
/// is a libseccomp older than it says -- and a call left unwatched would let
/// owners past the filter. Refused, never skipped.
fn call(name: &str) -> io::Result<ScmpSyscall> {
    ScmpSyscall::from_name(name).map_err(|error| {
        io::Error::other(format!(
            "the owners' filter: libseccomp does not know the system call {name} ({error}); a \
             newer libseccomp is needed"
        ))
    })
}

/// Refuse every call numbered in `numbers` as a kernel without it would.
fn refuse(
    filter: &mut ScmpFilterContext,
    numbers: std::ops::RangeInclusive<i32>,
) -> io::Result<()> {
    let nosys = ScmpAction::Errno(Errno::NOSYS.raw_os_error());
    for number in numbers {
        filter
            .add_rule(nosys, ScmpSyscall::from_raw_syscall(number))
            .map_err(|error| {
                io::Error::other(format!(
                    "the owners' filter: refusing the system call numbered {number}: {error}"
                ))
            })?;
    }
    Ok(())
}

/// The filter: the watched calls handed to the answering thread, the calls it
/// cannot see refused, and every call newer than [`NEWEST_REVIEWED`] refused.
pub(super) fn filter() -> io::Result<ScmpFilterContext> {
    let failed = |what: &str, error: &dyn std::fmt::Display| {
        io::Error::other(format!("the owners' filter: {what}: {error}"))
    };
    let nosys = ScmpAction::Errno(Errno::NOSYS.raw_os_error());
    let mut filter =
        ScmpFilterContext::new(ScmpAction::Allow).map_err(|error| failed("a filter", &error))?;
    // A program of another architecture -- i386's chown32 and stat64 --
    // would change and read owners past this filter. Refused whole, as a
    // kernel without that architecture would, rather than half-watched.
    filter
        .set_act_badarch(nosys)
        .map_err(|error| failed("other architectures", &error))?;
    // A program waiting for an answer is not woken by a signal to ask
    // again (5.19 on; an older kernel asks again, which is only slower).
    let _ = filter.set_ctl_waitkill(true);
    // Several hundred rules: looked up as a tree rather than one by one,
    // so a call passes in a few comparisons.
    filter
        .set_ctl_optimize(2)
        .map_err(|error| failed("its lookup", &error))?;
    for name in watched() {
        filter
            .add_rule(ScmpAction::Notify, call(name)?)
            .map_err(|error| failed(name, &error))?;
    }
    for (name, flags) in CREATING_OPENS {
        filter
            .add_rule_conditional(
                ScmpAction::Notify,
                call(name)?,
                &[libseccomp::ScmpArgCompare::new(
                    *flags,
                    libseccomp::ScmpCompareOp::MaskedEqual(O_CREAT),
                    O_CREAT,
                )],
            )
            .map_err(|error| failed(name, &error))?;
    }
    filter
        .add_rule_conditional(
            ScmpAction::Notify,
            call(CLONING)?,
            &[libseccomp::ScmpArgCompare::new(
                0,
                libseccomp::ScmpCompareOp::MaskedEqual(CLONE_THREAD),
                0,
            )],
        )
        .map_err(|error| failed(CLONING, &error))?;
    filter
        .add_rule_conditional(
            ScmpAction::Notify,
            call(PEERING)?,
            &[
                libseccomp::ScmpArgCompare::new(1, libseccomp::ScmpCompareOp::Equal, SOL_SOCKET),
                libseccomp::ScmpArgCompare::new(2, libseccomp::ScmpCompareOp::Equal, SO_PEERCRED),
            ],
        )
        .map_err(|error| failed(PEERING, &error))?;
    for option in PRCTL_WATCHED {
        filter
            .add_rule_conditional(
                ScmpAction::Notify,
                call("prctl")?,
                &[libseccomp::ScmpArgCompare::new(
                    0,
                    libseccomp::ScmpCompareOp::Equal,
                    option,
                )],
            )
            .map_err(|error| failed("prctl", &error))?;
    }
    for name in UNSEEN {
        filter
            .add_rule(nosys, call(name)?)
            .map_err(|error| failed(name, &error))?;
    }
    let eperm = ScmpAction::Errno(Errno::PERM.raw_os_error());
    for name in SURFACE {
        filter
            .add_rule(eperm, call(name)?)
            .map_err(|error| failed(name, &error))?;
    }
    // A refusal outranks a question: a `clone` that makes a namespace is
    // refused, not asked about.
    for flag in NAMESPACES {
        for name in ["clone", "unshare"] {
            if name == "clone" && flag == NEWTIME {
                continue;
            }
            filter
                .add_rule_conditional(
                    eperm,
                    call(name)?,
                    &[libseccomp::ScmpArgCompare::new(
                        0,
                        libseccomp::ScmpCompareOp::MaskedEqual(flag),
                        flag,
                    )],
                )
                .map_err(|error| failed(name, &error))?;
        }
    }
    refuse(&mut filter, NEWEST_REVIEWED + 1..=REFUSED_UP_TO)?;
    Ok(filter)
}

/// Every call the answering thread can be asked, for its names.
pub(super) fn answerable() -> impl Iterator<Item = &'static str> {
    watched()
        .copied()
        .chain(CREATING_OPENS.iter().map(|(name, _)| *name))
        .chain(std::iter::once("prctl"))
        .chain(std::iter::once(CLONING))
        .chain(std::iter::once(PEERING))
}

/// Whether a watched call carries a flag the reviewed kernel does not have
/// ([`NEWEST_REVIEWED`]): answered `EINVAL`, as that kernel would, rather than
/// taken for what the flags it has would mean -- a newer flag on an old call
/// is a new call, as much as a new number is.
pub(super) fn flags_refused(name: &str, a: &[u64; 6]) -> bool {
    let (at, reviewed) = match name {
        "fchownat" | "execveat" => (4, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH),
        "newfstatat" => (3, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH),
        "statx" => (
            2,
            AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE,
        ),
        "linkat" => (4, AT_SYMLINK_FOLLOW | AT_EMPTY_PATH),
        "renameat2" => (4, RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT),
        "unlinkat" => (2, AT_REMOVEDIR),
        _ => return false,
    };
    // An int, whatever the rest of the register holds.
    a[at] & u64::from(u32::MAX) & !reviewed != 0
}

#[cfg(test)]
mod tests {
    use libseccomp::{ScmpAction, ScmpFilterContext};
    use rustix::io::Errno;

    use super::{answerable, call, filter, flags_refused, refuse};
    use crate::sandbox::owners::{NEWEST_REVIEWED, SURFACE, UNSEEN};

    #[test]
    fn every_call_watched_is_one_reviewed_and_numbered() {
        // A watched call past the reviewed ones would be refused instead of
        // answered; a name libseccomp cannot number would not be watched.
        for name in answerable().chain(UNSEEN.iter().chain(SURFACE).copied()) {
            let number = i32::from(call(name).expect(name));
            assert!(number <= NEWEST_REVIEWED, "{name} is {number}");
        }
        let said = call("no_such_call").expect_err("not a call").to_string();
        assert!(said.contains("no_such_call"), "{said}");
        // Linux 6.12's newest, where this machine's libseccomp knows it.
        if let Ok(newest) = libseccomp::ScmpSyscall::from_name("mseal") {
            assert_eq!(i32::from(newest), NEWEST_REVIEWED);
        }
    }

    #[test]
    fn the_filter_fits_in_a_kernel_filter_and_looks_up_as_a_tree() {
        // A classic BPF program holds at most 4096 instructions of 8 bytes.
        let built = filter().expect("the filter");
        let (reader, writer) = rustix::pipe::pipe().expect("a pipe");
        let size = std::thread::scope(|scope| {
            let read = scope.spawn(move || {
                let mut all = Vec::new();
                std::io::Read::read_to_end(&mut std::fs::File::from(reader), &mut all)
                    .expect("read");
                all.len()
            });
            built.export_bpf(&writer).expect("exported");
            drop(writer);
            read.join().expect("the reader")
        });
        let instructions = size / 8;
        assert!(instructions > 0 && instructions < 4096, "{instructions}");
    }

    #[test]
    fn a_refused_call_is_one_the_kernel_does_not_have() {
        // In a thread of its own, which the filter stays with: a call refused
        // by number answers as a kernel without it would, and the rest pass.
        let getcwd = i32::from(call("getcwd").expect("getcwd"));
        let (refused, passed) = std::thread::spawn(move || {
            let mut alone = ScmpFilterContext::new(ScmpAction::Allow).expect("a filter");
            refuse(&mut alone, getcwd..=getcwd).expect("refused");
            alone.load().expect("loaded");
            (
                rustix::process::getcwd(Vec::new()).map(drop),
                rustix::process::getpid(),
            )
        })
        .join()
        .expect("the thread");
        assert_eq!(refused, Err(Errno::NOSYS));
        assert_eq!(passed, rustix::process::getpid());
        assert!(
            rustix::process::getcwd(Vec::new()).is_ok(),
            "this thread unfiltered"
        );
    }

    #[test]
    fn a_newer_flag_is_refused_as_the_reviewed_kernel_refuses_it() {
        let with = |at: usize, value: u64| {
            let mut a = [0u64; 6];
            a[at] = value;
            a
        };
        // AT_EXECVE_CHECK (Linux 6.14) is a new call, not an exec.
        assert!(flags_refused("execveat", &with(4, 0x1_0000)));
        assert!(!flags_refused("execveat", &with(4, 0x1000 | 0x100)));
        // An int: what is above it in the register is no flag.
        assert!(!flags_refused("fchownat", &with(4, 0xffff_ffff_0000_0100)));
        assert!(flags_refused("fchownat", &with(4, 0x800)));
        assert!(!flags_refused("statx", &with(2, 0x6000 | 0x800)));
        assert!(flags_refused("renameat2", &with(4, 8)));
        assert!(flags_refused("unlinkat", &with(2, 0x100)));
        assert!(!flags_refused("chown", &with(4, u64::MAX)));
    }
}
