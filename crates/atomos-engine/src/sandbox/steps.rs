// SPDX-License-Identifier: Apache-2.0

//! How a step of the sandbox's set-up fails -- the step, the kernel's
//! answer and why, kept for the probe to name ([`Error::SetUp`]) -- and the
//! steps a run proves on its way that no system call of the set-up's own
//! would: the attributes the upper layer needs, on its file system and on
//! the sandbox's own tmpfs, and the work file system's change times
//! (M15.54, build-host B2).

use std::path::Path;

use atomos_error::said;

use super::probe::{self, Machine};
use super::{Error, Fingerprint, Step};

/// What the sandbox names the file it proves the upper layer's attributes
/// on, beside the layers ([`attributes_kept`]).
const ATTRIBUTES: &str = "attributes";

/// The attribute in the `user.` namespace the sandbox sets to prove a file
/// system keeps them, and takes away again.
const PROVEN: &str = "user.atomos.proven";

/// `security.capability` as a package's file carries it -- `CAP_NET_RAW`
/// permitted, as Debian's `ping` has it -- in the second revision of
/// `struct vfs_cap_data` (`<linux/capability.h>`): its revision word
/// (`VFS_CAP_REVISION_2`), then the permitted and inheritable sets of the
/// first 32 capabilities and of the next 32, each little-endian. Set by the
/// namespace's root, the kernel writes it as the third revision, naming
/// that root (`cap_convert_nscap`).
const CAPABILITY: [u8; 20] = {
    let mut value = [0u8; 20];
    let revision = 0x0200_0000_u32.to_le_bytes();
    let permitted = (1_u32 << 13).to_le_bytes();
    let mut index = 0;
    while index < 4 {
        value[index] = revision[index];
        value[4 + index] = permitted[index];
        index += 1;
    }
    value
};

/// What the probe's last step says of the change times `measured` on the
/// file system `work` is on: none where they are fine enough, else the
/// kernel's answer, if any, and why.
pub(super) fn timestamped(
    work: &Path,
    measured: &Result<Option<std::time::Duration>, std::io::Error>,
) -> Option<(Option<i32>, String)> {
    match measured {
        Err(error) => Some((
            error.raw_os_error(),
            format!(
                "the change times of {} could not be measured: {}",
                work.display(),
                said(error)
            ),
        )),
        Ok(Some(unit)) if !probe::fine_enough(*unit) => Some((
            None,
            format!(
                "{} keeps change times in units of {unit:?}, and the guard of the layer below \
                 the programs needs {:?} or finer to see every change: keep the cache on a file \
                 system that keeps the kernel's clock -- ext4 with 256-byte inodes, XFS, Btrfs, \
                 tmpfs",
                work.display(),
                Fingerprint::SETTLE / 2
            ),
        )),
        Ok(_) => None,
    }
}

/// The file system the upper layer is on keeps what the programs' files
/// carry: `user.` attributes, in which overlayfs keeps its own record of
/// the layer in a user namespace (`userxattr`), and file capabilities,
/// which a package's `setcap` sets and dpkg keeps
/// ([`tree::read_upper`]). Set by the namespace's root on a file of the
/// sandbox's own beside the layers, on their file system, and taken away:
/// refused where the file system cannot (build-host #11, #13).
pub(super) fn attributes_kept(root: &Path) -> Result<(), Error> {
    let file = root.join(ATTRIBUTES);
    let _ = std::fs::remove_file(&file);
    std::fs::write(&file, b"").in_step(
        Step::Attributes,
        format_args!("{} could not be made", file.display()),
    )?;
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the probe's own file, made just above, marked to prove the root keeps attributes"
    )]
    let set = atomos_syscall::fs::lsetxattr(&file, PROVEN, b"1")
        .in_step(
            Step::Attributes,
            format_args!(
                "{} keeps no `user.` attributes, in which the overlay keeps its record of the \
                 layer",
                root.display()
            ),
        )
        .and_then(|()| {
            atomos_syscall::fs::lsetxattr(&file, "security.capability", &CAPABILITY).in_step(
                Step::Attributes,
                format_args!(
                    "{} keeps no file capabilities (`security.capability`) set in a user \
                     namespace, which a package's files carry",
                    root.display()
                ),
            )
        });
    let _ = std::fs::remove_file(&file);
    set
}

/// The sandbox's own tmpfs keeps `user.` attributes: what an upper layer on
/// a tmpfs needs, which tmpfs does from Linux 6.6 on -- Q-308's floor for a
/// build machine, said as the capability it is, not as a version (Q-318).
/// Set on its `/dev`, which is in no image, and taken away.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: a mark set on the sandbox's own tmpfs and taken away, to prove it keeps attributes"
)]
pub(super) fn memory_keeps_attributes(dev: &Path) -> Result<(), Error> {
    let what = "the sandbox's own tmpfs keeps no `user.` attributes, which a build's upper layer \
                in memory needs";
    atomos_syscall::fs::lsetxattr(dev, PROVEN, b"1").in_step(Step::MemoryAttributes, what)?;
    atomos_syscall::fs::lremovexattr(dev, PROVEN).in_step(Step::MemoryAttributes, what)
}

/// What the kernel answered, where an error is its answer to a system call.
pub(super) trait Answered: std::error::Error {
    /// The number errno(3) gives it.
    fn errno(&self) -> Option<i32>;
}

impl Answered for atomos_syscall_process::Errno {
    fn errno(&self) -> Option<i32> {
        Some(self.raw_os_error())
    }
}

impl Answered for std::io::Error {
    fn errno(&self) -> Option<i32> {
        self.raw_os_error()
    }
}

/// A step of the sandbox's set-up that failed, said as [`unavailable`] says
/// it, with the step and the kernel's answer kept ([`Error::SetUp`]).
pub(super) trait InStep<T> {
    /// The value, or the step refused: `what` could not be done.
    fn in_step(self, step: Step, what: impl std::fmt::Display) -> Result<T, Error>;
}

impl<T, E: Answered> InStep<T> for Result<T, E> {
    fn in_step(self, step: Step, what: impl std::fmt::Display) -> Result<T, Error> {
        self.map_err(|error| Error::SetUp {
            step,
            errno: error.errno(),
            why: format!("{what}: {}", said(&error)),
        })
    }
}

/// The step an error of a run's set-up was met at, and what the kernel
/// answered: its own where it names them, the ids' where this process
/// cannot map them, the tree's where it could not be written out or read
/// back, the read-back's where what was read back does not hold -- the
/// layer below changed, or a recipe's declaration refused -- and the
/// start's for everything else: a build machine below the floor, refused
/// before anything is laid, and the sandbox's process not started, or not
/// spoken to. A run that failed with its room said is
/// where its failure was.
pub(super) fn located(error: &Error) -> (Step, Option<i32>) {
    match error {
        Error::SetUp { step, errno, .. } => (*step, *errno),
        Error::Held { failed, .. } => located(failed),
        Error::Unready(_) => (Step::Ids, None),
        Error::Io { source, .. } => (Step::Tree, source.raw_os_error()),
        Error::LowerLayerChanged { .. }
        | Error::DeclaredSetId { .. }
        | Error::DeclaredTwice { .. }
        | Error::DeclaredLink { .. }
        | Error::Unmade { .. } => (Step::ReadBack, None),
        Error::Refused { .. } | Error::Programs { .. } => (Step::HandedBack, None),
        Error::Unavailable { .. }
        | Error::Jobs(_)
        | Error::FirstProcess { .. }
        | Error::BelowTheFloor { .. } => (Step::Started, None),
    }
}

/// The failure beneath what a run's programs held of their room
/// ([`Error::Held`]): what a reader says that names the failure alone --
/// the probe, whose run of nothing held nothing worth saying.
pub(super) fn unheld(error: Error) -> Error {
    match error {
        Error::Held { failed, .. } => unheld(*failed),
        other => other,
    }
}

/// What may be behind a mount refused inside the namespace: nothing to add
/// for most errors, and for a refusal (`EPERM`, `EACCES`) what on this machine
/// takes capabilities away there -- Ubuntu's `AppArmor` moves an unconfined
/// program's namespace into a profile that refuses every mount.
pub(super) fn denied(error: atomos_syscall_process::Errno) -> String {
    if matches!(
        error,
        atomos_syscall_process::Errno::PERM | atomos_syscall_process::Errno::ACCESS
    ) {
        format!("; {}", refusing_namespaces())
    } else {
        String::new()
    }
}

/// What on this machine may be refusing a user namespace, said where making
/// one failed: what the kernel and its security modules make of it here.
pub(super) fn refusing_namespaces() -> String {
    probe::refusing_namespaces_on(&Machine::read(Path::new("/")))
}

#[cfg(test)]
mod tests {
    /// Requirement: a set-up step that fails keeps its step and the kernel's
    /// answer, from a system call's error and from an I/O error alike, and
    /// every error of a run is located at a step (M15.54, B2). Technique:
    /// partition over the error's kinds. Oracle: the steps' definitions.
    #[test]
    fn a_step_that_fails_keeps_its_step_and_the_kernel_s_answer() {
        use atomos_syscall_process::Errno;

        use super::super::{Error, Step};
        use super::{InStep as _, located, unheld};
        let refused: Result<(), Errno> = Err(Errno::PERM);
        let error = refused
            .in_step(Step::Mounts, "made private")
            .expect_err("failed");
        assert_eq!(
            located(&error),
            (Step::Mounts, Some(Errno::PERM.raw_os_error()))
        );
        assert!(
            atomos_error::said(&error)
                .starts_with("build.sandbox: the sandbox could not be set up: made private: ")
        );
        let missing: Result<(), std::io::Error> = Err(std::io::Error::from_raw_os_error(2));
        let error = missing.in_step(Step::Overlay, "laid").expect_err("failed");
        assert_eq!(located(&error), (Step::Overlay, Some(2)));
        let untold: Result<(), std::io::Error> = Err(std::io::Error::other("no number"));
        let error = untold.in_step(Step::Name, "named").expect_err("failed");
        assert_eq!(located(&error), (Step::Name, None));
        let io = Error::Io {
            path: "/tree".to_owned(),
            source: std::io::Error::from_raw_os_error(28),
        };
        assert_eq!(located(&io), (Step::Tree, Some(28)));
        let started = Error::Unavailable {
            why: "not started".to_owned(),
        };
        assert_eq!(located(&started), (Step::Started, None));
        let below = Error::BelowTheFloor {
            release: "6.1.0".to_owned(),
            floor: "6.6".to_owned(),
        };
        assert_eq!(located(&below), (Step::Started, None));
        // After the programs: the tree handed back, and read back.
        let refused = Error::Refused {
            program: "dpkg".to_owned(),
            status: "exit status: 1".to_owned(),
        };
        assert_eq!(located(&refused), (Step::HandedBack, None));
        let changed = Error::LowerLayerChanged {
            difference: "usr/bin/dpkg".to_owned(),
        };
        assert_eq!(located(&changed), (Step::ReadBack, None));
        // A failure said with what its programs held of their room is
        // where the failure was.
        let held = Error::Held {
            failed: Box::new(refused),
            said: "they held 1 MiB".to_owned(),
        };
        assert_eq!(located(&held), (Step::HandedBack, None));
        assert!(
            matches!(unheld(held), Error::Refused { ref program, .. } if program == "dpkg"),
            "the failure beneath its room"
        );
        // Each of them after the mapping, which the ids' row is judged by.
        for step in [Step::Told, Step::Inside, Step::HandedBack, Step::ReadBack] {
            assert!(step > Step::Mapping, "{step}");
        }
        assert!(Step::Timestamps < Step::Mapping && Step::Started < Step::Mapping);
    }

    /// Requirement: the attributes the upper layer needs are proven on its
    /// file system and on the sandbox's own tmpfs, and a place that cannot
    /// carry them fails its own step (M15.54 B2, Q-308). Technique:
    /// partition -- a place that is not there. Oracle: setxattr(2)'s
    /// `ENOENT`.
    #[test]
    fn the_attributes_are_refused_at_their_own_step_where_they_cannot_be_set() {
        use super::super::Step;
        use super::{attributes_kept, located, memory_keeps_attributes};
        let directory = tempfile::tempdir().expect("a directory");
        let absent = directory.path().join("absent");
        let error = attributes_kept(&absent).expect_err("refused");
        assert_eq!(located(&error), (Step::Attributes, Some(2)));
        let error = memory_keeps_attributes(&absent).expect_err("refused");
        assert_eq!(located(&error), (Step::MemoryAttributes, Some(2)));
        assert!(
            atomos_error::said(&error)
                .contains("the sandbox's own tmpfs keeps no `user.` attributes"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Requirement: the probe's last step fails on change times too coarse
    /// for the guard, or not measured, and passes otherwise (build-host
    /// #14). Technique: boundary at the guard's half settling time, and the
    /// error. Oracle: [`super::super::Fingerprint::SETTLE`].
    #[test]
    fn change_times_too_coarse_or_unmeasured_fail_the_last_step() {
        use std::time::Duration;
        let work = std::path::Path::new("/cache");
        let half = super::super::Fingerprint::SETTLE / 2;
        assert_eq!(super::timestamped(work, &Ok(Some(half))), None);
        assert_eq!(super::timestamped(work, &Ok(None)), None);
        let (errno, said) = super::timestamped(work, &Ok(Some(half + Duration::from_nanos(1))))
            .expect("too coarse");
        assert_eq!(errno, None);
        assert!(
            said.starts_with("/cache keeps change times in units of"),
            "{said}"
        );
        let (errno, said) =
            super::timestamped(work, &Err(std::io::Error::from_raw_os_error(28))).expect("failed");
        assert_eq!(errno, Some(28));
        assert!(
            said.starts_with("the change times of /cache could not be measured: "),
            "{said}"
        );
    }

    /// Requirement: a mount refused inside the namespace says what on this
    /// machine may refuse it, and nothing for any other answer.
    /// Technique: partition over the answers. Oracle: mount(2).
    #[test]
    fn a_refused_mount_says_what_may_refuse_it_and_another_answer_nothing() {
        use atomos_syscall_process::Errno;
        for refusal in [Errno::PERM, Errno::ACCESS] {
            assert!(
                super::denied(refusal)
                    .starts_with("; a kernel with unprivileged user namespaces turned off"),
                "{refusal:?}"
            );
        }
        assert_eq!(super::denied(Errno::INVAL), "");
    }
}
