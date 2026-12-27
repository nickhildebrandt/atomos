// SPDX-License-Identifier: Apache-2.0

//! What a build host needs before a build's first step, checked at once and
//! said by name with what to change, never found later as a failure deep
//! in a step: Linux 6.6 or newer (the owner's Q-308: the build's upper
//! layers are bounded tmpfs mounts, each with its own bound), and secret
//! memory, `memfd_secret(2)`, which every secret a build holds is kept in
//! -- the vault's, the commands each part of the sandbox is handed -- and
//! which a kernel offers by default from Linux 6.5, from 5.14 only when
//! started with `secretmem.enable=1`, and a container only where its system
//! call filter allows the call (decision 0156 as amended 2026-12-27) --,
//! and a memory-lock limit that secret memory is counted against of at
//! least [`MEMORY_LOCK`].

use atomos_syscall::process::{Resource, getrlimit};
use atomos_syscall_process::Errno;
use atomos_syscall_process::memory::{self, Secret};

/// Where the kernel says its release.
const RELEASE: &str = "/proc/sys/kernel/osrelease";

/// The oldest Linux a build runs on, as its major and minor number
/// (Q-308).
pub const FLOOR: (u32, u32) = (6, 6);

/// The least memory-lock limit (`RLIMIT_MEMLOCK`) a build runs under, in
/// bytes: systemd's default, 8 MiB (`DefaultLimitMEMLOCK`), which every
/// unit and session it starts has unless it is lowered. A limit
/// below it is refused at once rather than met by a secret deep in a step
/// (the self-review of 2026-12-27: a container's 64 KiB passed a check of
/// one page, and the build's first whole read of a file would not).
pub const MEMORY_LOCK: u64 = 8 << 20;

/// Why this host builds nothing.
#[derive(Debug, thiserror::Error)]
pub enum Unfit {
    /// The kernel's release could not be read.
    #[error("the kernel's release could not be read from {RELEASE}")]
    Unread(#[source] std::io::Error),
    /// The kernel is older than the floor, or says a release that is no
    /// Linux version.
    #[error(
        "this host runs Linux {release}, and a build needs Linux {}.{} or newer (Q-308): build on a host with a newer kernel",
        FLOOR.0,
        FLOOR.1
    )]
    Kernel {
        /// The release, as the kernel says it.
        release: String,
    },
    /// The kernel offers the build no secret memory.
    #[error(
        "this host offers no secret memory, which a build keeps every secret in: build on Linux 6.5 or newer (or 5.14 or newer started with secretmem.enable=1), and in a container only where its seccomp profile allows memfd_secret"
    )]
    Unoffered(#[source] memory::Error),
    /// The memory-lock limit leaves the build no secret memory.
    #[error(
        "this host's memory-lock limit leaves a build no secret memory, which it keeps every secret in: raise RLIMIT_MEMLOCK (ulimit -l) to 8 MiB, systemd's default"
    )]
    Unlocked(#[source] memory::Error),
    /// The memory-lock limit is below [`MEMORY_LOCK`].
    #[error(
        "this host's memory-lock limit is {limit} bytes, and a build keeps its secrets in up to 8 MiB of secret memory, which counts against it: raise RLIMIT_MEMLOCK (ulimit -l 8192), systemd's default"
    )]
    Limited {
        /// The limit, in bytes.
        limit: u64,
    },
    /// The memory-lock limit could not be read.
    #[error("this process's memory-lock limit could not be read")]
    Unasked(#[source] Errno),
    /// Secret memory the kernel offers could not be made: no descriptor
    /// or no memory left.
    #[error("secret memory could not be made on this host")]
    Unmade(#[source] memory::Error),
}

/// Whether this host can build: its kernel at or above [`FLOOR`], secret
/// memory to be had, and a memory-lock limit of at least [`MEMORY_LOCK`].
///
/// # Errors
///
/// [`Unfit`]: what this host lacks, and what to change.
pub fn checked() -> Result<(), Unfit> {
    let release = std::fs::read_to_string(RELEASE).map_err(Unfit::Unread)?;
    released(release.trim())?;
    Secret::new(0).map(drop).map_err(lacking)?;
    limited(
        getrlimit(Resource::MemoryLock)
            .map_err(Unfit::Unasked)?
            .current,
    )
}

/// Whether the memory-lock limit `current` -- `None` for none -- is at
/// least [`MEMORY_LOCK`].
fn limited(current: Option<u64>) -> Result<(), Unfit> {
    match current {
        Some(limit) if limit < MEMORY_LOCK => Err(Unfit::Limited { limit }),
        _ => Ok(()),
    }
}

/// Whether `release` -- `6.12.122+deb13-cloud-amd64` -- is at or above
/// [`FLOOR`].
fn released(release: &str) -> Result<(), Unfit> {
    let mut numbers = release
        .split(|character: char| !character.is_ascii_digit())
        .map(str::parse::<u32>);
    match (numbers.next(), numbers.next()) {
        (Some(Ok(major)), Some(Ok(minor))) if (major, minor) >= FLOOR => Ok(()),
        _ => Err(Unfit::Kernel {
            release: release.to_owned(),
        }),
    }
}

/// What secret memory's refusal means for a build.
fn lacking(error: memory::Error) -> Unfit {
    match error {
        memory::Error::Unlocked { .. } => Unfit::Unlocked(error),
        memory::Error::Unoffered(_) => Unfit::Unoffered(error),
        memory::Error::Unmade { .. } => Unfit::Unmade(error),
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::memory;

    use super::{MEMORY_LOCK, Unfit, checked, lacking, limited, released};

    /// Requirement: a build host runs Linux 6.6 or newer (the owner's
    /// Q-308). Technique: boundary -- the last release below the floor, the
    /// floor, a release above it in each number, and what is no release.
    /// Oracle: the owner's floor.
    #[test]
    fn a_kernel_below_linux_6_6_or_no_release_at_all_is_refused_by_name() {
        for fit in [
            "6.6",
            "6.6.0",
            "6.12.122+deb13-cloud-amd64",
            "7.0",
            "10.1-rc2",
        ] {
            assert!(released(fit).is_ok(), "{fit}");
        }
        for unfit in ["6.5.13", "5.19", "2.6.32", "6", "", "linux", "6.x"] {
            let said = released(unfit).expect_err(unfit).to_string();
            assert_eq!(
                said,
                format!(
                    "this host runs Linux {unfit}, and a build needs Linux 6.6 or newer (Q-308): \
                     build on a host with a newer kernel"
                )
            );
        }
    }

    /// The host the test runs on builds: its kernel is above the floor,
    /// and it offers secret memory.
    #[test]
    fn this_host_is_fit_to_build() {
        checked().expect("fit");
    }

    /// Secret memory refused is said with what to change: the kernel or the
    /// container's filter for a call missing or refused, the limit for a
    /// limit met.
    #[test]
    fn secret_memory_refused_says_what_to_change() {
        let unoffered = lacking(memory::Error::Unoffered(Errno::NOSYS)).to_string();
        assert!(unoffered.contains("Linux 6.5 or newer"), "{unoffered}");
        assert!(
            unoffered.contains("seccomp profile allows memfd_secret"),
            "{unoffered}"
        );
        assert!(matches!(
            lacking(memory::Error::Unmade {
                length: 0,
                source: Errno::NOMEM
            }),
            Unfit::Unmade(_)
        ));
        let unlocked = lacking(memory::Error::Unlocked { length: 4096 }).to_string();
        assert!(unlocked.contains("raise RLIMIT_MEMLOCK"), "{unlocked}");
    }

    /// Requirement: a build runs under a memory-lock limit of at least
    /// systemd's default, refused by name below it. Technique: boundary --
    /// one byte below the bound, the bound, none at all. Oracle: systemd's
    /// `DefaultLimitMEMLOCK`, 8 MiB.
    #[test]
    fn a_memory_lock_limit_below_eight_mebibytes_is_refused_with_what_to_change() {
        assert!(limited(None).is_ok());
        assert!(limited(Some(MEMORY_LOCK)).is_ok());
        assert_eq!(
            limited(Some(MEMORY_LOCK - 1))
                .expect_err("short")
                .to_string(),
            "this host's memory-lock limit is 8388607 bytes, and a build keeps its secrets in up \
             to 8 MiB of secret memory, which counts against it: raise RLIMIT_MEMLOCK (ulimit -l \
             8192), systemd's default"
        );
    }
}
